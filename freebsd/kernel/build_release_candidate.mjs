#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Assemble an isolated, self-contained FreeBSD/Wasm release-candidate package
// in `freebsd/kernel/out/release-candidate/` (override: FBSD_RELEASE_CANDIDATE_OUT).
//
// Properties:
//   - Explicit distribution file allowlist (no PLAN.md, no legacy GPL source/docs,
//     no freebsd/boot.json, no freebsd/serve.ts, no pnpm dist, no el0-test,
//     no dev-only root-dev.tar or official root-official.tar, no omitted NSH
//     syntax/math assets).
//   - Owned staging via mktemp + `.fbsd-release-candidate-owned` marker + atomic
//     swap (refuses to overwrite an unrelated existing directory).
//   - Self-contained Node (`bin/run_node.mjs`) and Browser (`bin/serve_browser.mjs`,
//     `bin/smoke_browser.mjs`) entry points with zero parent-repo references.
//   - Complete bundled verbatim license texts (`LICENSES/*`) and `NOTICES.txt`.
//   - Machine-readable SPDX 2.3 (`sbom/spdx-2.3.json`) and CycloneDX 1.5
//     (`sbom/cyclonedx-1.5.json`) SBOMs covering every component and every file
//     with exact SHA-256 hashes.
//   - Runs the fail-closed aggregate release gate (`release_gate.mjs`), binding
//     independent kernel gate reports ONLY when hashes match, and recording the
//     current fail-closed rejection for unresolved root final ELF binding and
//     unresolved NSH closure (`gates/aggregate_gate_report.json`).

import { createHash } from "node:crypto";
import {
	chmodSync,
	copyFileSync,
	existsSync,
	lstatSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import * as evidence from "./evidence.mjs";
import { auditNodeHostClosure, hasExactMitSpdxHeader, resolveAuditedJsFile, SMALL_HOST, SYSTEM_HOST } from "./host_allowlist.mjs";
import { buildHostContractDocument } from "./host_contract.mjs";
import {
	ALLOWED_NSH_SPDX_LICENSES,
	ALLOWED_SPDX_LICENSES,
	deriveCanonicalSpdxFromNshPackagesTsv,
	deriveCanonicalSpdxFromReportLicenses,
	evaluateReleaseGate,
	hashFile,
	parseKernelNoticesTsv,
	parseRootNoticesTsv,
	rootScopedCopyleft,
	systemLicenseInfos,
	systemLicenses,
	systemRootDisk,
	walkBundleFiles,
} from "./release_gate.mjs";
import { verifyCandidateArtifacts } from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
const MARKER_NAME = ".fbsd-release-candidate-owned";

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const outDir = path.resolve(getArg("--out") ?? process.env.FBSD_RELEASE_CANDIDATE_OUT ?? path.join(OUT, "release-candidate"));
const manifestPath = path.resolve(getArg("--manifest") ?? path.join(HERE, "candidate_manifest_stock.json"));
const wasmPath = path.resolve(getArg("--wasm") ?? evidence.KERNEL);
// The complete system instead of a root in initrd.tar: freebsd/system/build.sh's directory
// ($FREEBSD_ROOT_WORK/system), of which system.kwsparse and inventory/ are used.
const systemDir = getArg("--system") ?? null;
if (systemDir && ["--initrd", "--root-closure-dir", "--pkgset-dir", "--data-disk-template"].some((a) => getArg(a))) {
	throw new Error("--system: the complete system has its own root, packages and disk");
}
const systemInventoryDir = systemDir ? path.join(systemDir, "inventory") : null;
const initrdPath = systemDir ? null : path.resolve(getArg("--initrd") ?? evidence.MINIMAL_ROOT);
const nshDir = path.resolve(getArg("--nsh-dir") ?? evidence.NSH_CANDIDATE);
const kernelGateDir = getArg("--kernel-gate-dir") ?? evidence.KERNEL_GATE;
const rootClosureDir = systemDir ? null : getArg("--root-closure-dir") ?? evidence.MINIMAL_CLOSURE;
// The package set fbsd-pkg installs (freebsd/root/build.sh pkgset: files/, closure/, MANIFEST.tsv),
// shipped at pkg/ for the interactive root only; release_gate.mjs gate 8 checks it.
const pkgsetDir = getArg("--pkgset-dir") ?? null;
// The data disk template (freebsd/root/build.sh datadisk: kwdata-ufs.img.gz), shipped at
// disk/ for the interactive root only and pinned in PIN.json data_disk; the page writes it
// into a new, empty disk store, so the guest never formats one (unkernel's template).
const dataDiskTemplate = getArg("--data-disk-template") ?? null;
const nshGateDir = getArg("--nsh-gate-dir") ?? evidence.NSH_GATE;

const kernelWork = process.env.FBSD_KERNEL_WORK || "/private/tmp/freebsd-kernel-p0";
const rustupDir = process.env.FBSD_RUSTUP_HOME || "/tmp/armuser-wasm64-p0/rustup";
const nshHome = process.env.FBSD_NSH_HOME || path.join(os.homedir(), ".nsh");

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

// Fail closed before touching anything if target exists without ownership marker.
if (existsSync(outDir)) {
	if (!existsSync(path.join(outDir, MARKER_NAME))) {
		console.error(`build_release_candidate.mjs: refusing to overwrite existing directory without ${MARKER_NAME}: ${outDir}`);
		process.exit(1);
	}
}

// 1. Audit host closure & candidate artifacts before staging.
const pin = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));
const host = systemDir ? SYSTEM_HOST : SMALL_HOST;
const hostClosure = auditNodeHostClosure(ROOT, host);
const verified = verifyCandidateArtifacts({
	repoRoot: ROOT,
	manifestPath,
	wasmPath,
	initrdPath,
});
if (!systemDir && (!verified.initrdBytes || !verified.initrdSha256)) {
	throw new Error("Release candidate requires a manifest-declared stock initrd.tar");
}
// Debug-stripped kernel: when PIN.json pins kernel_gate.derivation, the shipped kernel must be
// that derived module and --kernel-derivation-dir must hold its kernel-derivation/1 report.
// The kernel gate report then describes the gated original (gatedWasmSha); release_gate.mjs
// re-verifies the derivation authoritatively.
const kernelDerivationDir = getArg("--kernel-derivation-dir") ?? evidence.KERNEL_DERIVATION;
let gatedWasmSha = verified.wasmSha256;
if (pin.kernel_gate?.derivation) {
	if (!kernelDerivationDir) throw new Error("PIN.json pins kernel_gate.derivation: --kernel-derivation-dir is required");
	const dsumPath = path.join(kernelDerivationDir, "summary.json");
	const derivPath = path.join(kernelDerivationDir, "derivation.json");
	if (!lstatRegularOrAbsent(dsumPath, "kernel derivation summary.json")) {
		throw new Error(`Missing kernel derivation summary.json at ${dsumPath}`);
	}
	if (!lstatRegularOrAbsent(derivPath, "kernel derivation derivation.json")) {
		throw new Error(`Missing kernel derivation derivation.json at ${derivPath}`);
	}
	const dsumRaw = readFileSync(dsumPath);
	if (sha256Hex(dsumRaw) !== pin.kernel_gate.derivation.summary_sha256) {
		throw new Error("kernel derivation summary.json does not match PIN.json kernel_gate.derivation.summary_sha256");
	}
	const deriv = JSON.parse(readFileSync(derivPath, "utf8"));
	if (deriv.schema !== "kernel-derivation/1" || deriv.status !== "pass"
		|| deriv.derived?.sha256 !== verified.wasmSha256 || deriv.derived?.sha256 !== pin.kernel_gate.derivation.derived_sha256
		|| (typeof pin.kernel_gate.derivation.derived_bytes === "number" && deriv.derived?.bytes !== pin.kernel_gate.derivation.derived_bytes)
		|| deriv.source?.sha256 !== pin.kernel_gate.kernel32_sha256) {
		throw new Error("kernel derivation does not bind the shipped kernel to the pinned gated kernel32");
	}
	gatedWasmSha = deriv.source.sha256;
} else if (kernelDerivationDir) {
	throw new Error("--kernel-derivation-dir given but PIN.json has no kernel_gate.derivation");
}
if (!existsSync(path.join(nshDir, ".fbsd-nsh-candidate-owned"))) {
	throw new Error(`Missing verified asset-minimal NSH candidate at ${nshDir}; run freebsd/kernel/build_nsh_candidate.sh first`);
}

// 2. Locate all required verbatim license files (fail closed if any missing).
// Primary paths are the staged build/source trees; ONLY when a primary path is
// absent (ENOENT) do we fall back explicitly to the provenance-audited,
// hash-pinned copy inside the verified component gate report
// (`kernelGateDir/notices/ship/**`, `rootClosureDir/notices/files/COPYRIGHT`,
// `nshGateDir/notices/nsh-base-0.9.0/LICENSE-APACHE`).
// A present-but-corrupted or symlink primary ALWAYS fails closed.
// Every gate-report fallback authenticates the report's `summary.json` against
// checked-in `PIN.json` (`gate_summary_sha256`) FIRST, then requires the
// reported notice digest and actual regular-file bytes to match.
const rustTc = path.join(rustupDir, "toolchains", `${pin.rust_wasm64.channel}-aarch64-apple-darwin`);
const armuserUnpack = path.join(kernelWork, "armuser", "unpack", `armuser-${pin.armuser.commit}`);

// Match initrd against trusted PIN.json root_gate profiles (minimal / interactive).
let matchedRootProfile = null;
let matchedRootPin = null;
if (!systemDir && pin.root_gate && typeof pin.root_gate === "object") {
	for (const [profName, profSpec] of Object.entries(pin.root_gate)) {
		if (profSpec && profSpec.initrd_sha256 === verified.initrdSha256) {
			matchedRootProfile = profName;
			matchedRootPin = profSpec;
			break;
		}
	}
}
if (!systemDir && (!matchedRootProfile || !matchedRootPin)) {
	throw new Error(
		`Refusing unpinned root profile: initrd sha256=${verified.initrdSha256} does not match any profile in PIN.json root_gate`,
	);
}
const isInteractiveRoot = matchedRootProfile === "interactive";
if (dataDiskTemplate) {
	if (!isInteractiveRoot) throw new Error("--data-disk-template: only the interactive root has a data disk");
	const dd = pin.data_disk;
	if (!dd || !/^[0-9a-f]{64}$/.test(dd.template_gz_sha256 ?? "") || !/^[0-9a-f]{64}$/.test(dd.image_sha256 ?? "") || !(dd.image_bytes > 0)) {
		throw new Error("--data-disk-template: PIN.json has no data_disk { template_gz_sha256, image_sha256, image_bytes }");
	}
	const gz = readFileSync(dataDiskTemplate);
	const img = zlib.gunzipSync(gz);
	if (sha256Hex(gz) !== dd.template_gz_sha256 || sha256Hex(img) !== dd.image_sha256 || img.length !== dd.image_bytes) {
		throw new Error(`${dataDiskTemplate} is not the data disk template PIN.json data_disk pins`);
	}
}

function assertSha256Hex(val, label) {
	if (typeof val !== "string" || !/^[0-9a-f]{64}$/.test(val)) {
		throw new Error(`Missing or invalid 64-hex pinned sha256 for ${label}: ${JSON.stringify(val)}`);
	}
	return val;
}

function lstatRegularOrAbsent(filePath, label) {
	let st;
	try {
		st = lstatSync(filePath);
	} catch (err) {
		if (err && err.code === "ENOENT") return null;
		throw new Error(`Failed to lstat ${label} (${filePath}): ${err.message}`);
	}
	if (st.isSymbolicLink() || !st.isFile()) {
		throw new Error(`Refusing symlink or non-regular file for ${label}: ${filePath}`);
	}
	return st;
}

function loadPinVerifiedGateSummary(gateDir, expectedSummarySha, label) {
	const pinnedSha = assertSha256Hex(expectedSummarySha, `${label} gate_summary_sha256`);
	if (!gateDir) return null;
	const sumPath = path.join(gateDir, "summary.json");
	const st = lstatRegularOrAbsent(sumPath, `${label} summary.json`);
	if (!st) {
		throw new Error(`Missing ${label} summary.json at ${sumPath}`);
	}
	const raw = readFileSync(sumPath);
	const gotSha = sha256Hex(raw);
	if (gotSha !== pinnedSha) {
		throw new Error(
			`${label} summary.json sha256=${gotSha} does not match checked-in PIN.json gate_summary_sha256=${pinnedSha} (${sumPath})`,
		);
	}
	return JSON.parse(raw.toString("utf8"));
}

const verifiedKernelSummary = loadPinVerifiedGateSummary(
	kernelGateDir,
	pin.kernel_gate?.gate_summary_sha256,
	"kernel gate",
);
const verifiedRootSummary = systemDir
	? loadPinVerifiedGateSummary(systemInventoryDir, pin.system?.inventory_summary_sha256, "system inventory")
	: loadPinVerifiedGateSummary(
		rootClosureDir,
		matchedRootPin.gate_summary_sha256,
		`root gate (${matchedRootProfile})`,
	);
const verifiedNshSummary = loadPinVerifiedGateSummary(
	nshGateDir,
	pin.nsh_web?.gate_summary_sha256,
	"nsh gate",
);

function expectedNoticeShaFromGate(spec) {
	if (spec.gateSource === "kernel") {
		return verifiedKernelSummary?.notices?.files?.[spec.gateNoticeKey] ?? null;
	}
	if (spec.gateSource === "root") {
		if (systemDir) return verifiedRootSummary.reports?.COPYRIGHT ?? null;
		return verifiedRootSummary?.notices?.files?.[spec.gateNoticeKey] ?? null;
	}
	if (spec.gateSource === "nsh") {
		return verifiedNshSummary?.report_files?.[spec.gateNoticeKey] ?? null;
	}
	return null;
}

function resolveVerbatimLicenseSource(spec) {
	// 1. Check primary path first. If present (even if symlink/corrupt), NEVER fall back.
	if (spec.primarySrc) {
		const st = lstatRegularOrAbsent(spec.primarySrc, `primary ${spec.dest}`);
		if (st) {
			const gotSha = sha256Hex(readFileSync(spec.primarySrc));
			if (spec.expectedSha256 && gotSha !== spec.expectedSha256) {
				throw new Error(`Primary ${spec.dest} (${spec.primarySrc}) sha256=${gotSha}, expected ${spec.expectedSha256}`);
			}
			if (spec.gateNoticeKey) {
				const gateSha = expectedNoticeShaFromGate(spec);
				if (gateSha && gotSha !== gateSha) {
					throw new Error(
						`Primary ${spec.dest} (${spec.primarySrc}) sha256=${gotSha} does not match gate-pinned ${gateSha}`,
					);
				}
			}
			return {
				dest: spec.dest,
				src: spec.primarySrc,
				spdx: spec.spdx,
				resolved_via: spec.primaryLabel ?? "primary_source",
				sha256: gotSha,
			};
		}
	}

	// 2. Primary is absent (ENOENT): allow explicit fallback ONLY to the
	//    PIN-authenticated gate-report notice copy with matching declared hash.
	if (!spec.gateSrc) {
		throw new Error(`Missing required verbatim license source for ${spec.dest}: primary=${spec.primarySrc ?? "<none>"} absent and no gate fallback configured`);
	}
	const gateSt = lstatRegularOrAbsent(spec.gateSrc, `gate fallback ${spec.dest}`);
	if (!gateSt) {
		throw new Error(
			`Missing required verbatim license source for ${spec.dest}: primary=${spec.primarySrc ?? "<none>"} and gate_fallback=${spec.gateSrc} both absent`,
		);
	}
	const expectedGateSha = expectedNoticeShaFromGate(spec);
	assertSha256Hex(expectedGateSha, `${spec.gateSource} gate notice ${spec.gateNoticeKey} for ${spec.dest}`);
	const gotSha = sha256Hex(readFileSync(spec.gateSrc));
	if (gotSha !== expectedGateSha) {
		throw new Error(
			`Gate-report license fallback sha256 mismatch for ${spec.dest}: ${spec.gateSrc} sha256=${gotSha}, expected ${expectedGateSha}`,
		);
	}
	if (spec.expectedSha256 && gotSha !== spec.expectedSha256) {
		throw new Error(
			`Gate-report license fallback sha256 mismatch against PIN for ${spec.dest}: ${spec.gateSrc} sha256=${gotSha}, expected ${spec.expectedSha256}`,
		);
	}
	return {
		dest: spec.dest,
		src: spec.gateSrc,
		spdx: spec.spdx,
		resolved_via: `${spec.gateSource}_gate_notices`,
		sha256: gotSha,
	};
}

const VERBATIM_LICENSE_SPECS = [
	{
		dest: "LICENSES/FREEBSD-16-COPYRIGHT.txt",
		primarySrc: path.join(kernelWork, "src-staged", "COPYRIGHT"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "stage", "COPYRIGHT") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/stage/COPYRIGHT",
		spdx: "BSD-2-Clause",
	},
	{
		dest: "LICENSES/FREEBSD-15.2-COPYRIGHT.txt",
		primarySrc: null,
		gateSrc: systemDir ? path.join(systemInventoryDir, "COPYRIGHT") : rootClosureDir ? path.join(rootClosureDir, "notices", "files", "COPYRIGHT") : null,
		gateSource: "root",
		gateNoticeKey: "notices/files/COPYRIGHT",
		spdx: "BSD-2-Clause",
	},
	{
		dest: "LICENSES/ARMUSER-LICENSE.txt",
		primarySrc: path.join(armuserUnpack, "LICENSE"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "armuser", "LICENSE") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/armuser/LICENSE",
		spdx: "MIT",
	},
	{
		dest: "LICENSES/ARMUSER-THIRD-PARTY-NOTICES.txt",
		primarySrc: path.join(armuserUnpack, "THIRD-PARTY-NOTICES"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "armuser", "THIRD-PARTY-NOTICES") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/armuser/THIRD-PARTY-NOTICES",
		spdx: "MIT",
	},
	{
		dest: "LICENSES/CONCURRENCYKIT-LICENSE.txt",
		primarySrc: path.join(HERE, "license", "evidence", "ck", "LICENSE"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "lic", "evidence", "ck", "LICENSE") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/lic/evidence/ck/LICENSE",
		spdx: "BSD-2-Clause",
	},
	{
		dest: "LICENSES/RUST-APACHE-2.0.txt",
		primarySrc: path.join(rustTc, "share", "doc", "rust", "licenses", "Apache-2.0.txt"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "rustdoc", "licenses", "Apache-2.0.txt") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/rustdoc/licenses/Apache-2.0.txt",
		spdx: "Apache-2.0",
	},
	{
		dest: "LICENSES/RUST-MIT.txt",
		primarySrc: path.join(rustTc, "share", "doc", "rust", "licenses", "MIT.txt"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "rustdoc", "licenses", "MIT.txt") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/rustdoc/licenses/MIT.txt",
		spdx: "MIT",
	},
	{
		dest: "LICENSES/RUST-LLVM-EXCEPTION.txt",
		primarySrc: path.join(rustTc, "share", "doc", "rust", "licenses", "LLVM-exception.txt"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "rustdoc", "licenses", "LLVM-exception.txt") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/rustdoc/licenses/LLVM-exception.txt",
		spdx: "LLVM-exception",
	},
	{
		dest: "LICENSES/RUST-COMPILER-BUILTINS-LICENSE.txt",
		primarySrc: path.join(rustTc, "lib", "rustlib", "src", "rust", "library", "compiler-builtins", "LICENSE.txt"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "rustlib", "compiler-builtins", "LICENSE.txt") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/rustlib/compiler-builtins/LICENSE.txt",
		spdx: "MIT OR Apache-2.0",
	},
	{
		dest: "LICENSES/RUST-COPYRIGHT-LIBRARY.html",
		primarySrc: path.join(rustTc, "share", "doc", "rust", "COPYRIGHT-library.html"),
		gateSrc: kernelGateDir ? path.join(kernelGateDir, "notices", "ship", "rustdoc", "COPYRIGHT-library.html") : null,
		gateSource: "kernel",
		gateNoticeKey: "notices/ship/rustdoc/COPYRIGHT-library.html",
		spdx: "MIT OR Apache-2.0",
	},
	{
		dest: "LICENSES/NSH-LICENSE-APACHE.txt",
		primarySrc: nshGateDir ? path.join(nshGateDir, "notices", "nsh-base-0.9.0", "LICENSE-APACHE") : path.join(nshHome, "LICENSE-APACHE"),
		primaryLabel: nshGateDir ? "nsh_gate_notices" : "nsh_home",
		gateSrc: null,
		gateSource: "nsh",
		gateNoticeKey: "notices/nsh-base-0.9.0/LICENSE-APACHE",
		spdx: "Apache-2.0",
		expectedSha256: assertSha256Hex(pin.nsh_web?.license_apache_sha256, "pin.nsh_web.license_apache_sha256"),
	},
];

const VERBATIM_LICENSE_SOURCES = VERBATIM_LICENSE_SPECS.map(resolveVerbatimLicenseSource);

// 3. Stage into owned mktemp directory on the same parent filesystem for atomic swap.
mkdirSync(path.dirname(outDir), { recursive: true });
const stageDir = mkdtempSync(path.join(path.dirname(outDir), ".fbsd-rc-stage-"));

function copyRegularFile(src, dst) {
	const st = lstatSync(src);
	if (st.isSymbolicLink() || !st.isFile()) {
		throw new Error(`Refusing non-regular/symlink source: ${src}`);
	}
	mkdirSync(path.dirname(dst), { recursive: true });
	copyFileSync(src, dst);
}

try {
	mkdirSync(path.join(stageDir, "bin"), { recursive: true });
	mkdirSync(path.join(stageDir, "js", "core"), { recursive: true });
	mkdirSync(path.join(stageDir, "nsh"), { recursive: true });
	mkdirSync(path.join(stageDir, "LICENSES"), { recursive: true });
	mkdirSync(path.join(stageDir, "sbom"), { recursive: true });
	mkdirSync(path.join(stageDir, "gates"), { recursive: true });

	// 3a. Kernel, stock initrd, PIN.json, self-contained manifest.json.
	copyRegularFile(wasmPath, path.join(stageDir, "kernel32.wasm"));
	let rootDisk = null, systemRel = null;	// the system's disk, as systemRootDisk() has it
	if (systemDir) {
		const src = path.join(systemDir, "system.kwsparse");
		systemRel = `system/fbsd-${hashFile(src).sha256.slice(0, 16)}.kwsparse`;
		copyRegularFile(src, path.join(stageDir, systemRel));
		rootDisk = systemRootDisk(stageDir, systemRel, hashFile(path.join(stageDir, systemRel)), verifiedRootSummary.image_sha256);
		copyRegularFile(path.join(systemInventoryDir, "system-notices.txt"), path.join(stageDir, "LICENSES", "system-notices.txt"));
	} else copyRegularFile(initrdPath, path.join(stageDir, "initrd.tar"));
	copyRegularFile(path.join(HERE, "PIN.json"), path.join(stageDir, "PIN.json"));

	const bundleManifest = {
		...verified.manifest,
		provenance: {
			...verified.manifest.provenance,
			pin_file: "PIN.json",
		},
		kernel: {
			...verified.manifest.kernel,
			file: "kernel32.wasm",
		},
		...(systemDir ? { initrd: undefined, root_closure_gate: "system_inventory", system: rootDisk } : {
			initrd: {
				...verified.manifest.initrd,
				file: "initrd.tar",
			},
		}),
	};
	writeFileSync(path.join(stageDir, "manifest.json"), JSON.stringify(bundleManifest, null, 2) + "\n");

	// Versioned MIT typed host contract bound to exact kernel32.wasm & initrd.tar bytes.
	const hostContractDoc = buildHostContractDocument({
		wasmBytes: verified.wasmBytes,
		wasmSha256: verified.wasmSha256,
		...(systemDir ? { rootDisk } : {
			initrdBytes: verified.initrdBytes,
			initrdSha256: verified.initrdSha256,
			cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
			memoryMiB: 256,
		}),
		pin,
	});
	writeFileSync(path.join(stageDir, "host_contract.json"), JSON.stringify(hostContractDoc, null, 2) + "\n");

	// 3b. The exact MIT host closure (host_allowlist.mjs).
	for (const rel of host.files) {
		const resolved = resolveAuditedJsFile(ROOT, "/js/" + rel, host);
		if (!resolved) throw new Error(`Host file not exact-MIT or missing: js/${rel}`);
		copyRegularFile(resolved.path, path.join(stageDir, "js", rel));
	}

	// 3c. Production asset-minimal NSH site (excluding .fbsd-nsh-candidate-owned).
	function copyNshTree(srcDir, dstDir, relPrefix) {
		for (const name of readdirSync(srcDir).sort()) {
			if (name === ".fbsd-nsh-candidate-owned") continue;
			if (name.startsWith(".")) throw new Error(`Unexpected dotfile in NSH candidate: ${relPrefix}${name}`);
			if (/nsh-(syntaxes|math)\./i.test(name)) throw new Error(`Forbidden omitted NSH asset present: ${relPrefix}${name}`);
			const s = path.join(srcDir, name);
			const d = path.join(dstDir, name);
			const st = lstatSync(s);
			if (st.isSymbolicLink()) throw new Error(`Refusing symlink in NSH candidate: ${relPrefix}${name}`);
			if (st.isDirectory()) {
				mkdirSync(d, { recursive: true });
				copyNshTree(s, d, `${relPrefix}${name}/`);
			} else if (st.isFile()) {
				copyFileSync(s, d);
			}
		}
	}
	copyNshTree(nshDir, path.join(stageDir, "nsh"), "");

	// Verify every shipped nsh/**/*.br and nsh/**/*.gz decodes byte-exact to its raw sibling.
	const stagedNshRoot = path.join(stageDir, "nsh");
	const stagedNshWalk = walkBundleFiles(stagedNshRoot);
	for (const rel of stagedNshWalk.files) {
		const isBr = rel.endsWith(".br");
		const isGz = rel.endsWith(".gz");
		if (!isBr && !isGz) continue;
		const rawRel = rel.slice(0, -3);
		const rawAbs = path.join(stagedNshRoot, rawRel);
		if (!existsSync(rawAbs)) {
			throw new Error(`Orphan compressed NSH asset without raw sibling: nsh/${rel}`);
		}
		const compBuf = readFileSync(path.join(stagedNshRoot, rel));
		const rawBuf = readFileSync(rawAbs);
		const decoded = isBr ? zlib.brotliDecompressSync(compBuf) : zlib.gunzipSync(compBuf);
		if (!decoded.equals(rawBuf)) {
			throw new Error(`Compressed NSH asset does not decode byte-exact to raw sibling: nsh/${rel}`);
		}
	}

	// 3d. Bundled verbatim licenses + ALMANACK-MIT.txt + NSH transitive crate notices + consolidated NOTICES.txt.
	for (const item of VERBATIM_LICENSE_SOURCES) {
		copyRegularFile(item.src, path.join(stageDir, item.dest));
	}

	// Copy verbatim transitive NSH notices from the hash-bound terminal-page gate dir (if present).
	let bundledNshNoticeCount = 0;
	let bundledNshPkgCount = 0;
	let nshGatePassedForPackaging = false;
	let nshSpdxDerived = null;
	const nshFileLicenseBySubpath = new Map();
	if (nshGateDir && existsSync(path.join(nshGateDir, "summary.json")) && existsSync(path.join(nshGateDir, "packages.tsv")) && existsSync(path.join(nshGateDir, "files.tsv"))) {
		const nsum = JSON.parse(readFileSync(path.join(nshGateDir, "summary.json"), "utf8"));
		if (
			nsum.schema === "nsh-gate-report/1" &&
			nsum.status === "pass" &&
			nsum.vetoes === 0 &&
			nsum.source?.features === pin.nsh_web.profile &&
			nsum.runtime?.sha256 === pin.nsh_web.nsh_browser_wasm_sha256
		) {
			nshSpdxDerived = deriveCanonicalSpdxFromNshPackagesTsv(path.join(nshGateDir, "packages.tsv"));
			nshGatePassedForPackaging = true;
			bundledNshPkgCount = nshSpdxDerived.package_count;

			const filesLines = readFileSync(path.join(nshGateDir, "files.tsv"), "utf8").split(/\r?\n/).filter(Boolean);
			for (const line of filesLines.slice(1)) {
				const cols = line.split("\t");
				if (cols.length < 4) continue;
				const sub = cols[0];
				const licLabel = cols[3];
				if (licLabel.includes("the app")) {
					nshFileLicenseBySubpath.set(sub, "MIT");
				} else if (licLabel.includes("Apache-2.0")) {
					nshFileLicenseBySubpath.set(sub, "Apache-2.0");
				} else if (licLabel.includes("Rust closure")) {
					nshFileLicenseBySubpath.set(sub, nshSpdxDerived.spdx_expression);
				} else {
					throw new Error(`Unrecognized NSH files.tsv license label for ${sub}: ${licLabel}`);
				}
			}

			const nshNoticesSrc = path.join(nshGateDir, "notices");
			if (!existsSync(nshNoticesSrc)) {
				throw new Error(`Missing NSH gate notices directory: ${nshNoticesSrc}`);
			}
			for (const [pkgKey, noticeFiles] of nshSpdxDerived.notice_files_by_pkg) {
				const pkgDir = path.join(nshNoticesSrc, pkgKey);
				if (!existsSync(pkgDir)) {
					throw new Error(`Missing NSH gate notice directory for package ${pkgKey}: ${pkgDir}`);
				}
				const actualFiles = readdirSync(pkgDir).sort();
				if (actualFiles.length === 0) {
					throw new Error(`Empty NSH gate notice directory for package ${pkgKey}: ${pkgDir}`);
				}
				for (const nf of noticeFiles) {
					if (!actualFiles.some((af) => af === nf || af.endsWith(`__${nf}`))) {
						throw new Error(`Missing expected notice ${nf} in ${pkgDir}`);
					}
				}
				for (const af of actualFiles) {
					if (af.startsWith(".")) throw new Error(`Unexpected dotfile in NSH notices: ${pkgKey}/${af}`);
					const s = path.join(pkgDir, af);
					const d = path.join(stageDir, "LICENSES", "nsh-notices", pkgKey, af);
					copyRegularFile(s, d);
					bundledNshNoticeCount++;
				}
			}
		}
	}

	writeFileSync(path.join(stageDir, "LICENSES", "ALMANACK-MIT.txt"), `MIT License

Copyright (c) 2026 Almanack LLC
Copyright (c) 2026 Steven Ng (MIT js/core host SDK modules)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`);

	// Copy verbatim authoritative kernel source & shipped notices from kernelGateDir/notices/** if present.
	// (If absent, do NOT fabricate notices; release_gate.mjs fails closed with missing_kernel_notices_evidence.)
	let bundledKernelNoticeCount = 0;
	let kernelNoticesSummaryLine = "(Independent kernel gate kernel-notices/1 bundle not present at packaging time; aggregate release gate FAILS CLOSED.)";
	if (kernelGateDir && existsSync(path.join(kernelGateDir, "summary.json")) && existsSync(path.join(kernelGateDir, "notices"))) {
		const ksum = JSON.parse(readFileSync(path.join(kernelGateDir, "summary.json"), "utf8"));
		if (ksum.kernel32_sha256 === gatedWasmSha && ksum.status === "pass" && ksum.vetoes === 0) {
			const kernelNoticesSrc = path.join(kernelGateDir, "notices");
			const knWalk = walkBundleFiles(kernelNoticesSrc);
			if (knWalk.symlinks.length > 0 || knWalk.special.length > 0) {
				throw new Error(`Refusing symlink/special file in kernel gate notices/: ${[...knWalk.symlinks, ...knWalk.special].join(", ")}`);
			}
			const declaredFiles = ksum.notices?.files ?? null;
			for (const rel of knWalk.files) {
				if (rel.split("/").some((seg) => seg.startsWith("."))) {
					throw new Error(`Unexpected dotfile in kernel gate notices/: ${rel}`);
				}
				const srcAbs = path.join(kernelNoticesSrc, rel);
				if (declaredFiles) {
					const wantSha = declaredFiles[`notices/${rel}`];
					if (wantSha && sha256Hex(readFileSync(srcAbs)) !== wantSha) {
						throw new Error(`Kernel notice sha256 mismatch while packaging notices/${rel}`);
					}
				}
				copyRegularFile(srcAbs, path.join(stageDir, "LICENSES", "kernel-notices", rel));
				bundledKernelNoticeCount++;
			}
			kernelNoticesSummaryLine = `Bundled ${bundledKernelNoticeCount} verbatim kernel source, SPDX license template, and shipped license notice files in LICENSES/kernel-notices/ (schema ${ksum.notices?.schema ?? "unknown"}, 0 vetoes, 0 problems).`;
		}
	}

	// Copy verbatim authoritative root source notices from rootClosureDir/notices/** if present.
	// (If absent, do NOT fabricate notices; release_gate.mjs fails closed with missing_root_notices_evidence.)
	let bundledRootNoticeCount = 0;
	if (rootClosureDir && existsSync(path.join(rootClosureDir, "notices"))) {
		const rootNoticesSrc = path.join(rootClosureDir, "notices");
		const rnWalk = walkBundleFiles(rootNoticesSrc);
		if (rnWalk.symlinks.length > 0 || rnWalk.special.length > 0) {
			throw new Error(`Refusing symlink/special file in root closure notices/: ${[...rnWalk.symlinks, ...rnWalk.special].join(", ")}`);
		}
		for (const rel of rnWalk.files) {
			if (rel.split("/").some((seg) => seg.startsWith("."))) {
				throw new Error(`Unexpected dotfile in root closure notices/: ${rel}`);
			}
			copyRegularFile(path.join(rootNoticesSrc, rel), path.join(stageDir, "LICENSES", "root-notices", rel));
			bundledRootNoticeCount++;
		}
	}

	// The package set: pkg/ (its files and MANIFEST.tsv) and its notices in LICENSES/pkg-notices/.
	let bundledPkgNoticeCount = 0, bundledPkgFileCount = 0;
	if (pkgsetDir) {
		if (!isInteractiveRoot) throw new Error("--pkgset-dir: only the interactive root has fbsd-pkg");
		const filesSrc = path.join(pkgsetDir, "files"), noticesSrc = path.join(pkgsetDir, "closure", "notices");
		for (const [src, destTop] of [[filesSrc, ["pkg"]], [noticesSrc, ["LICENSES", "pkg-notices"]]]) {
			const w = walkBundleFiles(src);
			if (w.symlinks.length > 0 || w.special.length > 0) throw new Error(`Refusing symlink/special file in ${src}`);
			for (const rel of w.files) {
				if (rel.split("/").some((seg) => seg.startsWith("."))) throw new Error(`Unexpected dotfile in ${src}: ${rel}`);
				copyRegularFile(path.join(src, rel), path.join(stageDir, ...destTop, rel));
				if (destTop[0] === "pkg") bundledPkgFileCount++; else bundledPkgNoticeCount++;
			}
		}
		copyRegularFile(path.join(pkgsetDir, "MANIFEST.tsv"), path.join(stageDir, "pkg", "MANIFEST.tsv"));
	}
	if (dataDiskTemplate) copyRegularFile(dataDiskTemplate, path.join(stageDir, "disk", "kwdata-ufs.img.gz"));

	const hostNoticeLine = systemDir
		? `- Host (js/): ${host.files.length} files, exact full SPDX-License-Identifier: MIT.`
		: "- Host (js/core/*.ts, js/node/net.ts, js/fbsd/tty-host.mjs, js/fbsd/idb-disk.mjs, js/fbsd/file-disk.mjs, js/fbsd/full-sync.mjs): 44 files, exact full SPDX-License-Identifier: MIT.";
	const rootProgramDesc = isInteractiveRoot
		? "init, sh, uname, reboot, reroot_seed, stty, nvi, mount, and termcap.db"
		: "init, sh, uname, reboot, reroot_seed";
	const rootNoticeStatusLine = systemDir
		? `- System (${systemRel}): FreeBSD 15.2, built from source. Its licenses are those of the inventory of freebsd/system (0 problems); the ${verifiedRootSummary.notices.texts} distinct notices of what was compiled or generated are in LICENSES/system-notices.txt, each after the names of its files. Files that are in the image as they are in the source have their notices themselves.`
		: bundledRootNoticeCount > 0
		? `- Userland root (initrd.tar ${verified.initrdSha256}): hash-bound to independent root closure + final ELF binding + ${bundledRootNoticeCount} verbatim source notice files bundled in LICENSES/root-notices/ (0 vetoes, 0 unresolved inputs, 0 tar problems across ${rootProgramDesc}).`
		: `- Userland root (initrd.tar ${verified.initrdSha256}): root closure + ELF binding have 0 vetoes, BUT authoritative per-source root notice bundle + hash inventory (e.g. contrib/gdtoa/dtoa.c Lucent Technologies HPND-style notice) is MISSING; aggregate release gate FAILS CLOSED until bundled verbatim in LICENSES/root-notices/.`;

	const nshNoticeStatusLine = nshGatePassedForPackaging
		? `- NSH Web UI (nsh/, source-built terminal-page runtime ${pin.nsh_web.nsh_browser_wasm_sha256}): hash-bound to passing independent NSH 0.9.0 terminal-page gate (0 vetoes, 108/108 shipped files reproduced byte-for-byte, ${bundledNshPkgCount} audited Rust/std packages, ${bundledNshNoticeCount} verbatim notice files bundled in LICENSES/nsh-notices/ + LICENSES/NSH-LICENSE-APACHE.txt).`
		: `- NSH Web UI (nsh/): Apache-2.0 runtime license bundled (LICENSES/NSH-LICENSE-APACHE.txt); independent NSH 0.9.0 gate NOT passed at packaging time (fail-closed).`;

	const kernelNoticeStatusLine = bundledKernelNoticeCount > 0
		? `- Kernel (kernel32.wasm ${verified.wasmSha256}${gatedWasmSha !== verified.wasmSha256 ? `, debug-stripped with pinned llvm-objcopy --strip-debug from gated ${gatedWasmSha} (kernel-derivation/1)` : ""}): hash-bound to independent kernel closure + relink/re-lowering + ${bundledKernelNoticeCount} verbatim source/template/shipped notice files bundled in LICENSES/kernel-notices/ (0 vetoes, 0 problems; incl. sys/kern/kern_ntptime.c University of Delaware & sys/kern/subr_rman.c M.I.T. notices).`
		: `- Kernel (kernel32.wasm ${verified.wasmSha256}): kernel closure has 0 vetoes, BUT authoritative per-source kernel-notices/1 bundle is MISSING; aggregate release gate FAILS CLOSED until bundled verbatim in LICENSES/kernel-notices/.`;

	const noticesScopeLine = systemDir
		? "Scope: Complete FreeBSD system on Wasm, candidate bundle"
		: isInteractiveRoot
		? "Scope: Interactive terminal/vi FreeBSD/Wasm candidate bundle"
		: "Scope: Minimal static quick-shell FreeBSD/Wasm candidate bundle";

	writeFileSync(path.join(stageDir, "NOTICES.txt"), `FreeBSD/Wasm Release-Candidate Binary Distribution Notices
==========================================================
${noticesScopeLine}
(authoritative gate verdict in gates/aggregate_gate_report.json).

Bundled verbatim license texts in LICENSES/:
${VERBATIM_LICENSE_SOURCES.map((l) => `- ${l.dest} (${l.spdx})`).join("\n")}
- LICENSES/ALMANACK-MIT.txt (MIT)
${bundledKernelNoticeCount > 0 ? `- LICENSES/kernel-notices/** (${bundledKernelNoticeCount} verbatim FreeBSD/Wasm kernel source, template, and shipped license notice files)` : "- LICENSES/kernel-notices/** (MISSING — aggregate gate FAILS CLOSED until authoritative kernel-notices/1 notices are generated and bundled)"}
${systemDir ? `- LICENSES/system-notices.txt (the notices of the system's disk)
- The disk's /usr/share/certs/ and /etc/ssl/: Mozilla's root certificates as FreeBSD extracts them, MPL-2.0, the bundle's one
  copyleft component. They are their own Source Code Form. The license's text is in LICENSES/system-notices.txt.` : bundledRootNoticeCount > 0 ? `- LICENSES/root-notices/** (${bundledRootNoticeCount} verbatim FreeBSD root source notice files)` : "- LICENSES/root-notices/** (MISSING — aggregate gate FAILS CLOSED until authoritative root notices are generated and bundled)"}${existsSync(path.join(stageDir, "LICENSES", "root-notices", "files", "secure", "caroot", "trusted")) ? `
- initrd.tar's /usr/share/certs/cert.pem (the CA bundle): Mozilla's root certificates as FreeBSD extracts them, MPL-2.0, the
  bundle's one copyleft file. It is its own Source Code Form: the PEM files of LICENSES/root-notices/files/secure/caroot/trusted/,
  concatenated in name order, each with its notice naming the license (http://mozilla.org/MPL/2.0/). The license's
  text: LICENSES/root-notices/files/freebsd/root/caroot/MPL-2.0.txt.` : ""}
${nshGatePassedForPackaging ? `- LICENSES/nsh-notices/** (${bundledNshNoticeCount} verbatim notice files across ${bundledNshPkgCount} NSH/std/compile-time packages; see sbom/spdx-2.3.json)` : ""}

Derived FreeBSD arm64 Notice (retained from sys/arm64/arm64/trap.c & vm_machdep.c):
  Copyright (c) 2014 Andrew Turner
  All rights reserved.
  Redistribution and use in source and binary forms, with or without modification,
  are permitted under the BSD-2-Clause license terms (see LICENSES/FREEBSD-16-COPYRIGHT.txt).

Component Notice Status:
${kernelNoticeStatusLine}
${rootNoticeStatusLine}
${hostNoticeLine}
${nshNoticeStatusLine}

------------------------------------------------------------------------
Kernel Closure Gate Notices Summary
------------------------------------------------------------------------
${kernelNoticesSummaryLine}
`);

	// 3e. Self-contained Node & Browser entry points (zero parent-repo dependencies).
	copyRegularFile(path.join(HERE, "host_allowlist.mjs"), path.join(stageDir, "bin", "host_allowlist.mjs"));
	copyRegularFile(path.join(HERE, "wisp_relay.mjs"), path.join(stageDir, "bin", "wisp_relay.mjs"));
	copyRegularFile(path.join(HERE, "host_contract.mjs"), path.join(stageDir, "bin", "host_contract.mjs"));
	const rangeTs = path.join(ROOT, "web/server/range.ts");	// serve_browser.mjs sends a system's disk with it
	if (!hasExactMitSpdxHeader(readFileSync(rangeTs, "utf8"))) throw new Error(`not exact-MIT: ${rangeTs}`);
	copyRegularFile(rangeTs, path.join(stageDir, "bin", "range.ts"));

	writeFileSync(path.join(stageDir, "bin", "verify_bundle.mjs"), `// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
// Self-contained bundle verifier for isolated FreeBSD/Wasm release-candidate packages.

import { createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, readSync } from "node:fs";
import path from "node:path";

import { auditNodeHostClosure, bundleHost } from "./host_allowlist.mjs";
import { checkHostRuntimeCapabilities, verifyHostContractAgainstArtifacts } from "./host_contract.mjs";

export const POLICY_ALLOWED_WASM_IMPORTS = Object.freeze([
	"env.memory",
	"unkernel.wasm_driver_block_info",
	"unkernel.wasm_driver_block_reap",
	"unkernel.wasm_driver_block_submit",
	"unkernel.wasm_driver_console_size",
	"unkernel.wasm_driver_net_init",
	"unkernel.wasm_driver_net_recv",
	"unkernel.wasm_driver_net_rx_len",
	"unkernel.wasm_driver_net_send",
	"unkernel.wasm_switch_to",
	"unkernel.wasm_sync_begin",
	"unkernel.wasm_sync_end",
	"wasi_snapshot_preview1.args_get",
	"wasi_snapshot_preview1.args_sizes_get",
	"wasi_snapshot_preview1.clock_time_get",
	"wasi_snapshot_preview1.fd_close",
	"wasi_snapshot_preview1.fd_filestat_get",
	"wasi_snapshot_preview1.fd_prestat_dir_name",
	"wasi_snapshot_preview1.fd_prestat_get",
	"wasi_snapshot_preview1.fd_read",
	"wasi_snapshot_preview1.fd_write",
	"wasi_snapshot_preview1.path_open",
	"wasi_snapshot_preview1.poll_oneoff",
	"wasi_snapshot_preview1.proc_exit",
	"wasi_snapshot_preview1.random_get",
	"wasi_snapshot_preview1.sched_yield",
]);

const POLICY_IMPORT_SET = new Set(POLICY_ALLOWED_WASM_IMPORTS);
const REQUIRED_EXPORTS = ["_start", "__heap_base", "__indirect_function_table", "ret_from_fork", "wasm_host_irqs"];

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

/** The complete system's disk (system/), read in pieces: it must be manifest.json's, and named after its content. */
function verifySystemDisk(bundleRoot, system) {
	const hash = createHash("sha256"), buf = Buffer.allocUnsafe(1 << 20), fd = openSync(path.join(bundleRoot, system.file), "r");
	let bytes = 0, logical = 0;
	try {
		for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; bytes += n) {
			if (bytes === 0) logical = Number(buf.readBigUInt64LE(8));
			hash.update(buf.subarray(0, n));
		}
	} finally {
		closeSync(fd);
	}
	const sha256 = hash.digest("hex");
	if (sha256 !== system.sha256 || bytes !== system.bytes || system.file !== \`system/fbsd-\${sha256.slice(0, 16)}.kwsparse\`) throw new Error(\`\${system.file} digest/size mismatch with manifest.json\`);
	return { file: system.file, bytes, sha256, logical_bytes: logical, image_sha256: system.image_sha256 };
}

export function verifySelfContainedBundle(bundleRoot) {
	const closure = auditNodeHostClosure(bundleRoot, bundleHost(bundleRoot));
	const manifestPath = path.join(bundleRoot, "manifest.json");
	const pinPath = path.join(bundleRoot, "PIN.json");
	if (!existsSync(manifestPath)) throw new Error(\`Missing manifest.json in \${bundleRoot}\`);
	if (!existsSync(pinPath)) throw new Error(\`Missing PIN.json in \${bundleRoot}\`);

	const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
	const pin = JSON.parse(readFileSync(pinPath, "utf8"));
	if (manifest.build_mode !== "candidate") throw new Error(\`Invalid build_mode: \${manifest.build_mode}\`);
	if (manifest.provenance?.armuser_commit !== pin.armuser?.commit) throw new Error("PIN/manifest armuser_commit mismatch");

	const wasmPath = path.join(bundleRoot, manifest.kernel.file);
	const wasmBytes = readFileSync(wasmPath);
	const system = manifest.system ? verifySystemDisk(bundleRoot, manifest.system) : null;
	const initrdBytes = system ? null : readFileSync(path.join(bundleRoot, manifest.initrd.file));
	const wasmSha256 = sha256Hex(wasmBytes);
	const initrdSha256 = system ? null : sha256Hex(initrdBytes);

	if (wasmBytes.length !== manifest.kernel.bytes || wasmSha256 !== manifest.kernel.sha256) {
		throw new Error("kernel32.wasm digest/size mismatch with manifest.json");
	}
	if (!system && (initrdBytes.length !== manifest.initrd.bytes || initrdSha256 !== manifest.initrd.sha256)) {
		throw new Error("initrd.tar digest/size mismatch with manifest.json");
	}
	for (const pat of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
		if (wasmBytes.includes(Buffer.from(pat))) throw new Error(\`Forbidden injection string in kernel32.wasm: \${pat}\`);
	}
	const mod = new WebAssembly.Module(wasmBytes);
	const imports = WebAssembly.Module.imports(mod).map((i) => \`\${i.module}.\${i.name}\`).sort();
	for (const imp of imports) {
		if (!POLICY_IMPORT_SET.has(imp)) throw new Error(\`Forbidden Wasm import: \${imp}\`);
	}
	const exports = WebAssembly.Module.exports(mod).map((e) => e.name).sort();
	const expSet = new Set(exports);
	for (const req of REQUIRED_EXPORTS) {
		if (!expSet.has(req)) throw new Error(\`Missing required Wasm export: \${req}\`);
	}
	if (expSet.has("kw_resume")) throw new Error("Forbidden Wasm export kw_resume");

	// Verify delivered MIT typed host contract against actual Wasm binary sections.
	const contractPath = path.join(bundleRoot, "host_contract.json");
	if (!existsSync(contractPath)) throw new Error(\`Missing host_contract.json in \${bundleRoot}\`);
	const hostContract = JSON.parse(readFileSync(contractPath, "utf8"));
	const contractCheck = verifyHostContractAgainstArtifacts({
		contract: hostContract,
		wasmBytes,
		initrdBytes: initrdBytes ?? Buffer.alloc(0),
		rootDisk: system,
		pin,
	});
	if (!contractCheck.valid) {
		throw new Error(\`host_contract.json verification failed: \${contractCheck.errors.join("; ")}\`);
	}

	return { closure, manifest, hostContract, wasmBytes, wasmSha256, initrdBytes, initrdSha256, system, imports, exports };
}

export async function verifyHostEngineForBundle(hostContract) {
	const capCheck = await checkHostRuntimeCapabilities(hostContract);
	if (!capCheck.engine_supported) {
		throw new Error(\`Host engine lacks required capabilities: \${capCheck.engine_missing.join(", ")}\`);
	}
	return capCheck;
}
`);

	writeFileSync(path.join(stageDir, "bin", "run_node.mjs"), `#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
// Self-contained Node entry point for the isolated FreeBSD/Wasm release-candidate bundle.
//
//   node bin/run_node.mjs [--out FILE]
//       the smoke test: boots, runs a trap, a pipeline and uname, powers off
//   node bin/run_node.mjs --interactive [--no-net | --net-wisp URL]
//       [--data FILE | --disk FILE] [--input TEXT] [--timeout SECONDS] [--cmdline CMDLINE]
//       the console on this terminal, as unkernel's CLI (js/cli.ts) has it:
//       raw mode when stdin is a TTY, the terminal's size (and its changes)
//       as the console's, Ctrl-] quits. A piped stdin is the console's input.
//
// The guest's network is on, as on the NSH page and in unkernel's CLI (the
// host contract's network is optional: network_default false is what a
// host may assume of the kernel): TCP and UDP over this machine's sockets
// (js/node/net.ts directBackend), or through a Wisp server (--net-wisp URL).
// The gateway 10.0.2.2 is this machine's 127.0.0.1 (hostLoopback), except
// its port 80, which answers fbsd-pkg's default repository
// (http://10.0.2.2/pkg) from this bundle's pkg/ (the files pkg/MANIFEST.tsv
// names) and nothing else; fbsd-ttyd's ports stay in this process
// (js/fbsd/tty-host.mjs). --no-net boots without wn0.
//
// --data FILE attaches the persistent data disk, which the interactive
// root's /.profile mounts on /data (dataup) with HOME=/data/home. A missing
// FILE is made from this bundle's template (disk/kwdata-ufs.img.gz, an empty
// UFS2), as unkernel's --data is: the guest never formats a disk, and without
// the template the system boots without /data. As in unkernel, nothing locks
// FILE: do not run two at a time on one FILE, that corrupts it.
// Halt with \`kill -USR2 1\` (or poweroff) to unmount it clean. Ctrl-] and
// SIGINT, SIGTERM and SIGHUP first have the guest save what it has written
// (js/fbsd/full-sync.mjs, at most 5 seconds; a second one quits at once, but
// not a second SIGHUP). So does a closed terminal or a reader that went away.
// The exit status is 0 only after the guest halted itself and every write and
// flush of FILE succeeded. After a quit,
// dataup checks the disk with fsck_ffs -p on the next boot.
//
// In the bundle of the complete system (system/) the guest starts from its own
// disk and logs its user in on the console. --disk FILE is that disk, written
// in place: a missing FILE is made from the shipped one (it has the disk's full
// size, 2 GiB). Without --disk, what the guest writes stays in memory and is gone
// at the end. Halt with \`su root -c "shutdown -p now"\`; the rest is as --data
// has it. There is no --data and no fbsd-pkg: use FreeBSD's pkg.
//
// --input TEXT is typed into the console once the kernel asks for the
// single-user shell, or the complete system shows its prompt: \\n is Enter, ^C Ctrl-C, {N} a pause of N seconds, {sync}
// a full sync of /data, waited for.
// --timeout stops the kernel after SECONDS.

import { closeSync, existsSync, lstatSync, openSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { bundleHost } from "./host_allowlist.mjs";
import { verifyHostEngineForBundle, verifySelfContainedBundle } from "./verify_bundle.mjs";

const BUNDLE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

// Audit local MIT host closure + manifest + typed host_contract.json + JSPI round-trip BEFORE importing js/core/kernel.ts.
const verified = verifySelfContainedBundle(BUNDLE_ROOT);
await verifyHostEngineForBundle(verified.hostContract);
const lp = verified.hostContract.launch_parameters;

const cmdline = getArg("--cmdline") ?? lp.cmdline;
const interactive = process.argv.includes("--interactive");
const outJson = getArg("--out") ?? null;
const system = verified.system;	// the complete system's disk, or null
const timeoutMs = Number(process.env.FBSD_BOOT_TIMEOUT_MS ?? (system ? 180000 : 30000));
if (getArg(system ? "--data" : "--disk")) {
	console.error(system ? "--data: the complete system has its own disk (--disk FILE)" : "--disk: only the bundle of the complete system has one");
	process.exit(2);
}

const { Kernel } = await import("../js/core/kernel.ts");

const mod = new WebAssembly.Module(verified.wasmBytes);
const decoder = new TextDecoder();
const encoder = new TextEncoder();

// The data disk's size: the page's (DATA_DISK_BYTES), and the template's.
const DATA_DISK_BYTES = 64 * 1024 * 1024;
const GATEWAY_HOST = "127.0.0.1", PKG_PORT = 80, PKG_NAME = "pkg.freebsd.local";

/** fbsd-pkg's repository: the files pkg/MANIFEST.tsv names, nothing else. */
function pkgResponse(req) {
	const p = new URL(req.url).pathname;
	const notFound = () => new Response("not found\\n", { status: 404 });
	if ((req.method !== "GET" && req.method !== "HEAD") || !p.startsWith("/pkg/")) return notFound();
	const name = p.slice("/pkg/".length);
	const pkgRoot = path.join(BUNDLE_ROOT, "pkg");
	const manifestPath = path.join(pkgRoot, "MANIFEST.tsv");
	if (!/^[A-Za-z0-9._+-]+$/.test(name) || name.startsWith(".") || !existsSync(manifestPath)) return notFound();
	const listed = readFileSync(manifestPath, "utf8").split("\\n").some((l) => !l.startsWith("#") && l.split("\\t")[2] === name);
	const full = path.join(pkgRoot, name);
	if (!listed || !existsSync(full)) return notFound();
	const st = lstatSync(full);
	if (st.isSymbolicLink() || !st.isFile()) return notFound();
	const body = readFileSync(full);
	return new Response(req.method === "HEAD" ? null : body, {
		headers: { "content-type": name.endsWith(".txt") ? "text/plain; charset=utf-8" : "application/octet-stream", "content-length": String(body.length) },
	});
}

/** The guest's network: fbsd-ttyd's ports here, the gateway's port 80 as pkg/, the rest out. */
async function nodeNetwork(wispUrl) {
	const [{ NetStack }, { FbsdTtyHost }, { fetchRoutes }, { wispBackend }, { directBackend }] = await Promise.all([
		import("../js/core/net.ts"),
		import("../js/fbsd/tty-host.mjs"),
		import("../js/core/net-fetch.ts"),
		import("../js/core/net-wisp.ts"),
		import("../js/node/net.ts"),
	]);
	const tty = new FbsdTtyHost();
	const out = wispUrl ? wispBackend(wispUrl, { log: (m) => process.stderr.write(\`[wisp] \${m}\\n\`) }) : directBackend();
	const routes = fetchRoutes(undefined, { [PKG_NAME]: pkgResponse });
	const [pkgIp] = await routes.lookup(PKG_NAME);
	const backend = tty.backend({
		connect: (addr, ev) => !system && addr.host === GATEWAY_HOST && addr.port === PKG_PORT
			? routes.connect({ host: pkgIp, port: PKG_PORT }, ev)
			: out.connect(addr, ev),
		lookup: (name) => out.lookup(name),
		udp: out.udp ? (addr, ev) => out.udp(addr, ev) : undefined,
		close: () => { routes.close?.(); out.close?.(); },
	});
	return { net: new NetStack({ backend, hostLoopback: true }), tty };
}

/** --data FILE: this bundle's data disk in a file, made from its template when missing. */
async function nodeDataDisk(file) {
	const { openFbsdFileDisk } = await import("../js/fbsd/file-disk.mjs");
	const tplPath = path.join(BUNDLE_ROOT, "disk", "kwdata-ufs.img.gz");
	let template = null;
	if (!existsSync(file)) {
		try {
			template = zlib.gunzipSync(readFileSync(tplPath));
			if (template.length !== DATA_DISK_BYTES) throw new Error(\`\${template.length} bytes, not \${DATA_DISK_BYTES}\`);
		} catch (e) {
			process.stderr.write(\`[host] cannot make \${file} from the template \${tplPath}: \${e.message}: booting without /data\\n\`);
			return null;
		}
	}
	const opened = openFbsdFileDisk(path.resolve(file), { template, sizeBytes: DATA_DISK_BYTES });
	if (opened.created) process.stderr.write(\`[host] made \${file} (from the bundle's template)\\n\`);
	return opened;
}

/** The complete system's disk: FILE, made from the shipped one when missing, or that one with the changes in memory. */
async function nodeSystemDisk(file) {
	const shipped = path.join(BUNDLE_ROOT, system.file);
	if (file) {
		const [{ createImageFromKwsparse }, { FbsdFileDisk }] = await Promise.all([import("../js/node/disk.ts"), import("../js/fbsd/file-disk.mjs")]);
		if (!existsSync(file)) {
			await createImageFromKwsparse(path.resolve(file), readFileSync(shipped));
			process.stderr.write(\`[host] made \${file} (from the bundle's disk)\\n\`);
		}
		const disk = new FbsdFileDisk(path.resolve(file));	// it remembers a write that failed
		return { disk, name: file, release: () => disk.close() };
	}
	const [{ CowDisk }, { openSparseBase }, { readAt }] = await Promise.all([import("../js/core/block.ts"), import("../js/fbsd/sparse-base.mjs"), import("../js/node/disk.ts")]);
	const fd = openSync(shipped, "r");
	const base = await openSparseBase({
		size: system.bytes,
		read(off, len) {
			const b = new Uint8Array(len);
			if (readAt(fd, b, off) !== len) throw new Error(\`\${shipped} is cut off\`);
			return b;
		},
	});
	return { disk: new CowDisk(base), name: null, release: () => closeSync(fd) };
}

/** --input TEXT as console bytes, pauses and syncs: \\n Enter, ^C Ctrl-C, {N} N seconds, {sync}. */
function inputSteps(text) {
	const steps = [];
	const re = /\\{(\\d+(?:\\.\\d+)?|sync)\\}/g;
	let last = 0, m;
	const push = (s) => { if (s) steps.push(s.replace(/\\\\n/g, "\\r").replace(/\\^C/g, "\\x03")); };
	while ((m = re.exec(text))) {
		push(text.slice(last, m.index));
		steps.push(m[1] === "sync" ? { sync: true } : Number(m[1]) * 1000);
		last = re.lastIndex;
	}
	push(text.slice(last));
	return steps;
}

if (interactive) {
	const noNet = process.argv.includes("--no-net");
	const wispUrl = getArg("--net-wisp") ?? null;
	const dataFile = getArg("--data") ?? null;
	const input = getArg("--input") ?? null;
	const timeoutS = getArg("--timeout") !== undefined ? Number(getArg("--timeout")) : null;
	const { FullSync } = await import("../js/fbsd/full-sync.mjs");
	const network = noNet ? null : await nodeNetwork(wispUrl);
	const data = system ? await nodeSystemDisk(getArg("--disk") ?? null) : dataFile ? await nodeDataDisk(dataFile) : null;
	const kept = system ? data.name : data?.disk ? "/data" : null;	// what must be saved before a quit
	let steps = input !== null ? inputSteps(input) : null;
	let seen = "";
	const typeSteps = async () => {
		const s = steps;
		steps = null;
		for (const st of s) {
			if (typeof st === "number") await new Promise((r) => setTimeout(r, st));
			else if (st.sync) {
				const r = await sync.run({ timeout: 10000 });
				process.stderr.write(\`\\n[host] sync: \${r.ok ? "saved" : \`not saved (\${r.reason})\`}\\n\`);
			}
			else kernel.sendInput(encoder.encode(st));
		}
	};
	const kernel = new Kernel({
		module: mod,
		memoryMiB: lp.memory_mib.tested_profile,
		cmdline,
		initrd: system ? null : new Uint8Array(verified.initrdBytes),
		cpus: lp.cpus,
		jit: lp.jit,
		net: network?.net,
		disks: data?.disk ? [data.disk] : undefined,
		write: (chunk) => {
			process.stdout.write(chunk);
			if (steps) {
				seen = (seen + decoder.decode(chunk, { stream: true })).slice(-4096);
				if (/Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(seen) || (system && /\\$ $/.test(seen))) void typeSteps();
			}
		},
		log: (msg) => process.stderr.write(\`[host] \${msg}\\n\`),
	});
	const applySize = () => {
		if (process.stdout.isTTY && process.stdout.columns > 0 && process.stdout.rows > 0) {
			kernel.setConsoleSize(process.stdout.columns, process.stdout.rows);
		}
	};
	applySize();
	const prevRaw = Boolean(process.stdin.isTTY && process.stdin.isRaw);
	let sync = null, quitting = false, forced = false;
	let unsaved = null;	// why the save at quit is not known to be complete
	const quit = (reason, { again = true } = {}) => {
		if (quitting && !again) return;
		if (quitting || !sync) {
			if (quitting) {
				forced = true;
				process.stderr.write("[host] quitting now, without waiting for the save\\n");
				unsaved = "stopped without waiting for the save";
			}
			return void kernel.stop({ reason });
		}
		quitting = true;
		unsaved = "stopped before the save ended";
		if (kept) process.stderr.write(\`\\n[host] saving \${kept}\\n\`);
		void sync.run({ timeout: 5000 }).then((r) => {
			if (!forced) unsaved = r.ok ? null : r.reason;
			kernel.stop({ reason });
		});
	};
	const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
	// A closing terminal can send SIGHUP twice (the system and the shell).
	const onSignal = (name) => quit(\`quit (\${name})\`, { again: name !== "SIGHUP" });
	// It also fails the console's next read or write. Without a listener that
	// ends the process before the guest has saved; they stay until it exits.
	const onGone = () => quit("quit (the console is gone)", { again: false });
	for (const s of [process.stdin, process.stdout, process.stderr]) s.on("error", onGone);
	const onData = (buf) => {
		// Ctrl-] quits, as in unkernel's CLI (a TTY only: a pipe's bytes are the guest's).
		if (process.stdin.isTTY && buf.includes(0x1d)) return quit("quit (Ctrl-])");
		kernel.sendInput(new Uint8Array(buf));
	};
	const onResize = () => applySize();
	const timer = timeoutS !== null && timeoutS > 0 ? setTimeout(() => kernel.stop({ reason: "timeout" }), timeoutS * 1000) : null;
	let res;
	try {
		if (process.stdin.isTTY) process.stdin.setRawMode(true);
		if (process.stdin.isTTY || input === null) {
			process.stdin.resume();
			process.stdin.on("data", onData);
		}
		if (process.stdout.isTTY) process.stdout.on("resize", onResize);
		for (const name of signals) process.on(name, onSignal);
		const exited = kernel.boot();
		sync = new FullSync(kernel, exited);
		res = await exited;
	} finally {
		if (timer) clearTimeout(timer);
		process.stdin.off("data", onData);
		for (const name of signals) process.off(name, onSignal);
		if (process.stdout.isTTY) process.stdout.off("resize", onResize);
		if (process.stdin.isTTY) {
			try { process.stdin.setRawMode(prevRaw); } catch {}
		}
		process.stdin.pause();
		network?.tty.dropAll();
		network?.net.close?.();
		data?.release();
	}
	// A guest that halted itself has unmounted its disk, also when a quit was waiting;
	// its status does not tell of a write that failed, which the disk remembers.
	const lost = kept ? (data.disk.failure?.message ?? (res.kind === "halt" ? null : unsaved)) : null;
	if (lost) process.stderr.write(\`\\n[host] \${kept}: not everything may be saved (\${lost})\\n\`);
	process.stderr.write(\`\\n[release-candidate-node] exited: kind=\${res.kind} code=\${res.code} reason=\${res.reason}\\n\`);
	process.exit(res.kind === "halt" && res.code === 0 && !lost ? 0 : 1);
}

let consoleText = "";
let sentNewline = false;
let sentCmds = false;
let sentPoweroff = false;
let tPoweroff = null;
const smokeCmd = [
	"trap 'printf \\"%s_%s\\\\n\\" TRAP USR1_OK' USR1; kill -USR1 $$",
	"(echo PIPE_A; echo PIPE_B) | (read x; read y; printf \\"PIPE_OK=%s+%s\\\\n\\" \\"$x\\" \\"$y\\")",
	"printf \\"UNAME_S=%s\\\\nUNAME_M=%s\\\\n\\" \\"$(/usr/bin/uname -s)\\" \\"$(/usr/bin/uname -m)\\"",
].join("; ") + "\\n";
const poweroffCmd = system ? "su root -c 'shutdown -p now'\\n" : 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1\\n';
const prompt = system ? /\\$ $/ : /(?:^|\\n)# (?=$|\\r|\\n|\\[)/;
if (system) sentNewline = true;	// it logs its user in by itself
const smokeDisk = system ? await nodeSystemDisk(null) : null;

const kernel = new Kernel({
	module: mod,
	memoryMiB: lp.memory_mib.tested_profile,
	cmdline,
	initrd: system ? null : new Uint8Array(verified.initrdBytes),
	disks: smokeDisk ? [smokeDisk.disk] : undefined,
	cpus: lp.cpus,
	jit: lp.jit,
	write: (chunk) => {
		const s = decoder.decode(chunk, { stream: true });
		consoleText += s;
		if (!sentNewline && /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(consoleText)) {
			sentNewline = true;
			setTimeout(() => kernel.sendInput(encoder.encode("\\n")), 50);
		} else if (sentNewline && !sentCmds && prompt.test(consoleText)) {
			sentCmds = true;
			setTimeout(() => kernel.sendInput(encoder.encode(smokeCmd)), 50);
		} else if (sentCmds && !sentPoweroff && /^UNAME_M=arm64\\r?$/m.test(consoleText)) {
			sentPoweroff = true;
			setTimeout(() => {
				tPoweroff = performance.now();
				kernel.sendInput(encoder.encode(poweroffCmd));
			}, 20);
		}
	},
	log: () => {},
});

const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), timeoutMs);
const t0 = performance.now();
const exitResult = await kernel.boot();
const tEnd = performance.now();
clearTimeout(timer);
const elapsedMs = Math.round(tEnd - t0);
const shutdownMs = tPoweroff !== null ? Math.round(tEnd - tPoweroff) : null;

const checks = {
	closure_exact_mit_only: verified.closure.exact_mit_spdx_only === true && verified.closure.file_count === bundleHost(BUNDLE_ROOT).files.length,
	banner_present: /FreeBSD 16\\.0-CURRENT UNKERNEL_SLICE arm64/.test(consoleText),
	...(system ? { ufs_root_mounted: /Trying to mount root from ufs:\\/dev\\/wd0/.test(consoleText) } : { tarfs_root_mounted: /Trying to mount root from tarfs:\\/dev\\/md0/.test(consoleText) }),
	sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\\r?$/m.test(consoleText),
	forked_pipeline_ok: /^PIPE_OK=PIPE_A\\+PIPE_B\\r?$/m.test(consoleText),
	uname_s_freebsd: /^UNAME_S=FreeBSD\\r?$/m.test(consoleText),
	uname_m_arm64: /^UNAME_M=arm64\\r?$/m.test(consoleText),
	all_buffers_synced: /All buffers synced\\./.test(consoleText),
	no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
	clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
};
const passed = Object.values(checks).every(Boolean);
const report = {
	runner: "release-candidate-standalone-node",
	bundle_root: BUNDLE_ROOT,
	wasm_sha256: verified.wasmSha256,
	...(system ? { system_disk_sha256: system.sha256 } : { initrd_sha256: verified.initrdSha256 }),
	elapsed_ms: elapsedMs,
	shutdown_ms: shutdownMs,
	exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
	checks,
	passed,
};
if (outJson) writeFileSync(path.resolve(outJson), JSON.stringify(report, null, 2) + "\\n");
console.log(JSON.stringify(report, null, 2));
if (!passed) process.exit(1);
`);

	writeFileSync(path.join(stageDir, "bin", "serve_browser.mjs"), `#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
// Self-contained browser server for the isolated FreeBSD/Wasm release-candidate bundle.

import { createHash } from "node:crypto";
import { createReadStream, existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { bundleHost, resolveAuditedJsFile } from "./host_allowlist.mjs";
import { distroReply } from "./range.ts";
import { verifySelfContainedBundle } from "./verify_bundle.mjs";
import { attachWispRelay } from "./wisp_relay.mjs";

const BUNDLE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const MIME = {
	".html": "text/html; charset=utf-8",
	".js": "application/javascript; charset=utf-8",
	".mjs": "application/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".svg": "image/svg+xml",
	".png": "image/png",
	".woff2": "font/woff2",
	".ttf": "font/ttf",
	".bin": "application/octet-stream",
};

const ALREADY_COMPRESSED_EXTS = new Set([".br", ".gz", ".png", ".woff2", ".jpg", ".jpeg", ".webp"]);

export function negotiateEncoding(acceptEncodingHeader) {
	if (!acceptEncodingHeader || typeof acceptEncodingHeader !== "string") return "identity";
	const qByEnc = new Map();
	for (const part of acceptEncodingHeader.split(",")) {
		const [rawEnc, ...params] = part.trim().toLowerCase().split(";");
		if (!rawEnc) continue;
		let q = 1;
		for (const prm of params) {
			const m = prm.trim().match(/^q=([0-9.]+)$/);
			if (m) q = Number(m[1]);
		}
		if (!Number.isFinite(q) || q < 0) continue;
		qByEnc.set(rawEnc, q);
	}
	const qBr = qByEnc.has("br") ? qByEnc.get("br") : 0;
	const qGz = qByEnc.has("gzip") ? qByEnc.get("gzip") : 0;
	if (qBr > 0 && qBr >= qGz) return "br";
	if (qGz > 0) return "gzip";
	return "identity";
}

function compressBuffer(rawBuf, enc) {
	if (enc === "br") {
		return zlib.brotliCompressSync(rawBuf, {
			params: {
				[zlib.constants.BROTLI_PARAM_QUALITY]: 6,
				[zlib.constants.BROTLI_PARAM_LGWIN]: 22,
				[zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_GENERIC,
			},
		});
	}
	if (enc === "gzip") {
		return zlib.gzipSync(rawBuf, { level: 6 });
	}
	return rawBuf;
}

// wisp: the guest network's relay at /wisp/ (wisp_relay.mjs), on unless false;
// an object is passed to attachWispRelay (a test's testHostMap). The guest's
// CA bundle is the interactive root's own (/usr/share/certs/cert.pem).
// The complete system's disk (system/) is sent by ranges as unkernel's server sends a
// distro image (range.ts, its web/server/range.ts), and never read whole.
export function createBundleServer({ bundleRoot = BUNDLE_ROOT, cmdline = null, onRequest = null, compression = true, wisp = true } = {}) {
	const verified = verifySelfContainedBundle(bundleRoot);
	const host = bundleHost(bundleRoot), system = verified.system;
	const lp = verified.hostContract.launch_parameters;
	const resolvedCmdline = cmdline ?? lp.cmdline;
	const nshRoot = realpathSync(path.join(bundleRoot, "nsh"));
	// The page's files by their exact names. The file system takes other spellings too (more
	// slashes, other capitals), and what is kept for each address would then have no limit.
	const nshFiles = new Set(readdirSync(nshRoot, { recursive: true }).map((f) => f.split(path.sep).join("/")));
	// The data disk template (interactive bundle): its bytes as verifySelfContainedBundle checked them.
	const dataDiskPath = path.join(bundleRoot, "disk", "kwdata-ufs.img.gz");
	const dataDiskBuf = existsSync(dataDiskPath) ? readFileSync(dataDiskPath) : null;
	const bootJsonBuf = Buffer.from(JSON.stringify({
		schema: verified.manifest.schema,
		policy: verified.manifest.policy,
		release_compliance_gate: verified.manifest.release_compliance_gate,
		cmdline: resolvedCmdline,
		...(system ? {} : { memoryMiB: lp.memory_mib.tested_profile }),	// the page chooses for the system
		kernel: { file: "/kernel32.wasm", bytes: verified.wasmBytes.length, sha256: verified.wasmSha256 },
		...(system ? { system: { file: "/" + system.file } } : { initrd: { file: "/initrd.tar", bytes: verified.initrdBytes.length, sha256: verified.initrdSha256 } }),
		...(dataDiskBuf ? { dataDisk: { file: "/disk/kwdata-ufs.img.gz", bytes: dataDiskBuf.length, sha256: createHash("sha256").update(dataDiskBuf).digest("hex") } } : {}),
	}));
	const compressedCache = new Map();
	// As unkernel's server: the bundle's files never change under a running server, so
	// they are "no-cache" with a strong ETag of the bytes sent ("<sha256>-<size hex>"),
	// and a revalidation gets 304; a reload still checks every file. Everything else
	// (candidate-boot.json, errors) stays "no-store".
	const etagCache = new WeakMap();
	const etagOf = (buf) => {
		let e = etagCache.get(buf);
		if (!e) {
			e = \`"\${createHash("sha256").update(buf).digest("hex")}-\${buf.length.toString(16)}"\`;
			etagCache.set(buf, e);
		}
		return e;
	};
	const cacheablePath = (p) => p === "/kernel32.wasm" || p === "/initrd.tar" ||
		p.startsWith("/js/") || p.startsWith("/nsh/") || p.startsWith("/disk/") || p.startsWith("/pkg/");

	const getCachedCompressed = (cacheKey, rawBuf, enc) => {
		const k = \`\${enc}:\${cacheKey}\`;
		let hit = compressedCache.get(k);
		if (!hit) {
			hit = compressBuffer(rawBuf, enc);
			compressedCache.set(k, hit);
		}
		return hit;
	};

	// Precompress large immutable artifacts (kernel32.wasm & initrd.tar) before listen()
	// so the first HTTP request never pays synchronous Brotli/gzip compression latency.
	// Pre-strip and precompress all allowlisted MIT host modules before listen()
	// (keeps resolveAuditedJsFile lstat/realpath checks both at startup and per request).
	const strippedJsCache = new Map();
	for (const rel of host.files) {
		const urlPath = "/js/" + rel;
		const resolved = resolveAuditedJsFile(bundleRoot, urlPath, host);
		if (!resolved) throw new Error(\`Missing allowlisted js/core file at startup: \${urlPath}\`);
		const strippedBuf = Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }), "utf8");
		strippedJsCache.set(urlPath, strippedBuf);
		if (compression && strippedBuf.length >= 256) {
			for (const enc of ["br", "gzip"]) {
				getCachedCompressed(urlPath, strippedBuf, enc);
			}
		}
	}

	if (compression) {
		for (const enc of ["br", "gzip"]) {
			getCachedCompressed("/kernel32.wasm", verified.wasmBytes, enc);
			if (!system) getCachedCompressed("/initrd.tar", verified.initrdBytes, enc);
		}
	}

	const server = createServer((req, res) => {
		// Any page can make a browser send a request: nothing here may throw.
		const p = URL.parse(req.url ?? "/", "http://127.0.0.1")?.pathname ?? null;
		const chosenEnc = compression ? negotiateEncoding(req.headers["accept-encoding"]) : "identity";

		const finishRaw = (status, body, contentType = "text/plain; charset=utf-8", extraHeaders = {}, contentEncoding = null) => {
			const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
			const cacheable = status === 200 && cacheablePath(p);
			const headers = {
				"content-type": contentType,
				"content-length": String(buf.length),
				"cache-control": cacheable ? "no-cache" : "no-store",
				"x-content-type-options": "nosniff",
				...extraHeaders,
			};
			if (contentEncoding) headers["content-encoding"] = contentEncoding;
			if (cacheable) {
				const etag = etagOf(buf);
				headers.etag = etag;
				if (req.headers["if-none-match"] === etag) {
					delete headers["content-length"];
					delete headers["content-type"];
					res.writeHead(304, headers);
					res.end();
					if (onRequest) onRequest({ path: p, status: 304, contentEncoding: contentEncoding ?? "identity", wireBytes: 0 });
					return;
				}
			}
			res.writeHead(status, headers);
			res.end(buf);
			if (onRequest) onRequest({ path: p, status, contentEncoding: contentEncoding ?? "identity", wireBytes: buf.length });
		};

		const finishCompressible = (cacheKey, rawBody, contentType, precompressedPath = null) => {
			const rawBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody);
			const vary = { vary: "Accept-Encoding" };
			if (chosenEnc === "identity") {
				return finishRaw(200, rawBuf, contentType, vary, null);
			}
			if (precompressedPath) {
				const st = lstatSync(precompressedPath);
				if (!st.isSymbolicLink() && st.isFile()) {
					const realPre = realpathSync(precompressedPath);
					if (realPre.startsWith(nshRoot + path.sep)) {
						return finishRaw(200, readFileSync(realPre), contentType, vary, chosenEnc);
					}
				}
			}
			if (rawBuf.length < 256) {
				return finishRaw(200, rawBuf, contentType, vary, null);
			}
			const comp = getCachedCompressed(cacheKey, rawBuf, chosenEnc);
			if (comp.length < rawBuf.length) {
				return finishRaw(200, comp, contentType, vary, chosenEnc);
			}
			return finishRaw(200, rawBuf, contentType, vary, null);
		};

		if (p === null) return finishRaw(400, "Bad Request");
		if (p === "/favicon.ico") {
			res.writeHead(204, { "cache-control": "no-store" });
			res.end();
			if (onRequest) onRequest({ path: p, status: 204, contentEncoding: "identity", wireBytes: 0 });
			return;
		}
		if (p === "/candidate-boot.json") return finishCompressible(p, bootJsonBuf, "application/json; charset=utf-8");
		if (p === "/kernel32.wasm") return finishCompressible(p, verified.wasmBytes, "application/wasm");
		if (system && p === "/" + system.file) {
			// It answers for the suffixes of whole images only.
			const r = distroReply(path.join(bundleRoot, system.file), path.posix.basename(p, ".kwsparse") + ".ufs", req.method, (h) => req.headers[h]);
			res.writeHead(r.status, r.headers);
			if (onRequest) onRequest({ path: p, status: r.status, contentEncoding: "identity", wireBytes: typeof r.body === "object" ? r.body.end - r.body.start + 1 : 0 });
			if (typeof r.body !== "object") return void res.end(r.body);
			return void createReadStream(r.body.file, { start: r.body.start, end: r.body.end }).on("error", () => res.destroy()).pipe(res);
		}
		if (!system && p === "/initrd.tar") return finishCompressible(p, verified.initrdBytes, "application/octet-stream");
		if (p.startsWith("/js/")) {
			const resolved = resolveAuditedJsFile(bundleRoot, p, host);
			if (!resolved) return finishRaw(403, "Forbidden (outside audited MIT js/core allowlist)");
			const stripped = strippedJsCache.get(p) ?? Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }), "utf8");
			return finishCompressible(p, stripped, "application/javascript; charset=utf-8");
		}
		if (p === "/disk/kwdata-ufs.img.gz" && dataDiskBuf) return finishRaw(200, dataDiskBuf, "application/gzip");
		// fbsd-pkg's package set (interactive bundle): the files pkg/MANIFEST.tsv names, nothing else.
		if (p.startsWith("/pkg/")) {
			const name = p.slice("/pkg/".length);
			const pkgRoot = path.join(bundleRoot, "pkg");
			const manifestPath = path.join(pkgRoot, "MANIFEST.tsv");
			if (!/^[A-Za-z0-9._+-]+$/.test(name) || name.startsWith(".") || !existsSync(manifestPath)) return finishRaw(404, "Not found");
			const listed = readFileSync(manifestPath, "utf8").split("\\n").some((l) => !l.startsWith("#") && l.split("\\t")[2] === name);
			const full = path.join(pkgRoot, name);
			if (!listed || !existsSync(full)) return finishRaw(404, "Not found");
			const st = lstatSync(full);
			if (st.isSymbolicLink() || !st.isFile()) return finishRaw(403, "Forbidden");
			return finishRaw(200, readFileSync(full), name.endsWith(".txt") ? "text/plain; charset=utf-8" : "application/octet-stream");
		}
		if (p === "/" || p === "/nsh" || p === "/nsh/" || p.startsWith("/nsh/")) {
			if (p === "/" || p === "/nsh") {
				res.writeHead(302, { location: "/nsh/" });
				res.end();
				if (onRequest) onRequest({ path: p, status: 302, contentEncoding: "identity", wireBytes: 0 });
				return;
			}
			const rel = p === "/nsh/" ? "index.html" : p.slice("/nsh/".length);
			if (!rel || rel.includes("..") || rel.includes("\\\\") || rel.split("/").some((seg) => seg.startsWith("."))) {
				return finishRaw(403, "Forbidden");
			}
			const full = path.join(nshRoot, rel);
			if (!nshFiles.has(rel) || !existsSync(full)) return finishRaw(404, "Not found");
			const st = lstatSync(full);
			if (st.isSymbolicLink() || !st.isFile()) return finishRaw(403, "Forbidden");
			const realFull = realpathSync(full);
			if (!realFull.startsWith(nshRoot + path.sep)) return finishRaw(403, "Forbidden");
			const ext = path.extname(realFull).toLowerCase();
			const mime = MIME[ext] ?? "application/octet-stream";
			if (ALREADY_COMPRESSED_EXTS.has(ext)) {
				return finishRaw(200, readFileSync(realFull), mime);
			}
			const sibExt = chosenEnc === "br" ? ".br" : chosenEnc === "gzip" ? ".gz" : null;
			const sibPath = sibExt && existsSync(realFull + sibExt) ? realFull + sibExt : null;
			return finishCompressible(p, readFileSync(realFull), mime, sibPath);
		}
		return finishRaw(404, "Not found");
	});
	// Without the relay nothing listens for "upgrade", and Node answers one as any other request.
	const relay = wisp === false ? null : attachWispRelay(server, typeof wisp === "object" ? wisp : {});
	return { server, verified, relay };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
	const idx = process.argv.indexOf("--port");
	const port = idx > 0 ? Number(process.argv[idx + 1]) : 8732;
	const { server, verified } = createBundleServer({ wisp: process.argv.includes("--no-net") ? false : { log: (m) => console.log(m) } });
	server.listen(port, "127.0.0.1", () => {
		console.log(\`[release-candidate] serving http://127.0.0.1:\${port}/nsh/ (kernel=\${verified.wasmSha256.slice(0, 12)} \${verified.system ? \`system=\${verified.system.sha256.slice(0, 12)}\` : \`initrd=\${verified.initrdSha256.slice(0, 12)}\`})\`);
	});
}
`);

	writeFileSync(path.join(stageDir, "bin", "smoke_browser.mjs"), `#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
// Self-contained Headless Chromium CDP smoke for the isolated release-candidate bundle.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createBundleServer } from "./serve_browser.mjs";

const BUNDLE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const system = existsSync(path.join(BUNDLE_ROOT, "system"));
const timeoutMs = Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (system ? 180000 : 45000));

const httpRequests = [];
const { server, verified } = createBundleServer({
	bundleRoot: BUNDLE_ROOT,
	cmdline: system ? null : "-s vfs.root.mountfrom=tarfs:/dev/md0",
	onRequest: (rec) => httpRequests.push(rec),
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { port } = server.address();
const targetUrl = \`http://127.0.0.1:\${port}/nsh/\`;
const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-rc-chrome-"));

const child = spawn(chromeBin, [
	"--headless=new",
	"--disable-gpu",
	"--no-first-run",
	"--no-default-browser-check",
	"--window-size=1280,800",
	"--remote-debugging-port=0",
	\`--user-data-dir=\${path.join(tmpDir, "profile")}\`,
	"--enable-features=WebAssemblyJSPromiseIntegration",
	"about:blank",
], { stdio: ["ignore", "pipe", "pipe"], detached: true });

const killGroup = (sig) => {
	try { process.kill(-child.pid, sig); } catch {}
	try { child.kill(sig); } catch {}
};

let stderrBuf = "";
let wsRes, wsRej;
const wsUrlPromise = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
child.stderr.on("data", (chunk) => {
	stderrBuf += chunk.toString("utf8");
	const m = stderrBuf.match(/DevTools listening on (ws:\\/\\/[^\\s]+)/);
	if (m) wsRes(m[1]);
});
child.once("error", (e) => wsRej(e));
child.once("exit", (c, s) => wsRej(new Error(\`Chrome exited early (code=\${c}, sig=\${s})\`)));

class CdpClient {
	constructor(ws) {
		this.ws = ws; this.nextId = 1; this.pending = new Map(); this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id) {
				const p = this.pending.get(msg.id);
				if (p) { this.pending.delete(msg.id); msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result); }
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
	send(method, params = {}) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			this.pending.set(id, { resolve, reject });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() { try { this.ws.close(); } catch {} }
}
async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((res, rej) => { ws.addEventListener("open", res, { once: true }); ws.addEventListener("error", rej, { once: true }); });
	return new CdpClient(ws);
}

const deadline = Date.now() + timeoutMs;
const consoleEvents = [];
const pageExceptions = [];
let browserCdp = null, pageCdp = null;
try {
	const browserWsUrl = await Promise.race([wsUrlPromise, new Promise((_, rej) => setTimeout(() => rej(new Error("DevTools timeout")), 10000))]);
	browserCdp = await connectWs(browserWsUrl);
	const { targetInfos } = await browserCdp.send("Target.getTargets");
	const pageTarget = targetInfos.find((t) => t.type === "page");
	const hostPort = browserWsUrl.match(/^ws:\\/\\/([^/]+)/)[1];
	pageCdp = await connectWs(\`ws://\${hostPort}/devtools/page/\${pageTarget.targetId}\`);
	await pageCdp.send("Page.enable");
	await pageCdp.send("Runtime.enable");
	pageCdp.on("Runtime.consoleAPICalled", (p) => consoleEvents.push({ type: p.type, text: (p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" ") }));
	pageCdp.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.text ?? "exception"));

	const t0 = performance.now();
	await pageCdp.send("Page.navigate", { url: targetUrl });
	const evalVal = async (expr) => (await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;
	const waitUntil = async (label, pred) => {
		while (Date.now() < deadline) { const v = await pred(); if (v) return v; await new Promise((r) => setTimeout(r, 80)); }
		throw new Error(\`Timeout waiting for \${label}\`);
	};
	const sendEnter = async () => {
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
	};
	if (system) await waitUntil("the user's prompt", async () => /user@freebsd:~ \\$/.test(await evalVal("document.body ? document.body.innerText : ''")));
	else {
		await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(await evalVal("document.body ? document.body.innerText : ''")));
		await new Promise((r) => setTimeout(r, 150));
		await sendEnter();
		await waitUntil("sh prompt", async () => /^#\\s*$/m.test(await evalVal("document.body ? document.body.innerText : ''")));
	}
	await pageCdp.send("Input.insertText", { text: "printf \\"UNAME_S=%s\\\\nUNAME_M=%s\\\\n\\" \\"$(/usr/bin/uname -s)\\" \\"$(/usr/bin/uname -m)\\"" });
	await sendEnter();
	await waitUntil("UNAME_M=arm64", async () => /^UNAME_M=arm64$/m.test(await evalVal("document.body ? document.body.innerText : ''")));
	await pageCdp.send("Input.insertText", { text: system ? "su root -c 'shutdown -p now'" : 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1' });
	const tPoweroff = performance.now();
	await sendEnter();
	const finalDom = await waitUntil("exited: halt (code 0)", async () => {
		const txt = await evalVal("document.body ? document.body.innerText : ''");
		return txt.includes("exited: halt (code 0)") ? txt : null;
	});
	const tEnd = performance.now();
	const elapsedMs = Math.round(tEnd - t0);
	const shutdownMs = Math.round(tEnd - tPoweroff);
	const httpErrors = httpRequests.filter((r) => r.status >= 400);
	const anyOmitted = httpRequests.some((r) => /syntaxes|math/i.test(r.path));
	const checks = {
		uname_s_freebsd: /^UNAME_S=FreeBSD$/m.test(finalDom),
		uname_m_arm64: /^UNAME_M=arm64$/m.test(finalDom),
		all_buffers_synced: /All buffers synced\\./.test(finalDom),
		no_guest_udf_fault: !/armuser: guest fault/.test(finalDom),
		nsh_ui_clean_halt_exit_0: finalDom.includes("exited: halt (code 0)"),
		zero_http_errors: httpErrors.length === 0,
		zero_omitted_asset_fetches: !anyOmitted,
		zero_page_exceptions: pageExceptions.length === 0,
		zero_console_errors_or_warnings: consoleEvents.filter((e) => e.type === "error" || e.type === "warning").length === 0,
	};
	const passed = Object.values(checks).every(Boolean);
	console.log(JSON.stringify({
		runner: "release-candidate-standalone-browser",
		bundle_root: BUNDLE_ROOT,
		wasm_sha256: verified.wasmSha256,
		...(system ? { system_disk_sha256: verified.system.sha256 } : { initrd_sha256: verified.initrdSha256 }),
		elapsed_ms: elapsedMs,
		shutdown_ms: shutdownMs,
		http_request_count: httpRequests.length,
		checks,
		passed,
	}, null, 2));
	if (!passed) process.exit(1);
} finally {
	pageCdp?.close();
	browserCdp?.close();
	killGroup("SIGTERM");
	await new Promise((r) => { const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 1000); k.unref(); child.once("exit", () => { clearTimeout(k); r(); }); });
	try { child.stdout?.destroy(); child.stderr?.destroy(); child.unref(); } catch {}
	server.closeAllConnections();
	await new Promise((r) => { const k = setTimeout(r, 500); k.unref(); server.close(() => { clearTimeout(k); r(); }); });
	try { server.unref(); } catch {}
	try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
}
`);
	chmodSync(path.join(stageDir, "bin", "run_node.mjs"), 0o755);
	chmodSync(path.join(stageDir, "bin", "serve_browser.mjs"), 0o755);
	chmodSync(path.join(stageDir, "bin", "smoke_browser.mjs"), 0o755);

	const readmeProfileLabel = isInteractiveRoot
		? "interactive terminal/vi FreeBSD/Wasm candidate"
		: "minimal static quick-shell FreeBSD/Wasm candidate";
	const readmeRootDesc = systemDir ? null : isInteractiveRoot
		? `interactive bootstrap static root \`${verified.initrdSha256.slice(0, 8)}…\` (init, sh, uname, reboot, reroot_seed, stty, nvi, mount, termcap.db) with ${bundledRootNoticeCount} verbatim`
		: `stock bootstrap static root \`${verified.initrdSha256.slice(0, 8)}…\` with ${bundledRootNoticeCount} verbatim`;
	const readmeFollowups = isInteractiveRoot
		? "Project-level follow-ups outside this interactive bundle (final formal 20+20\n> performance baseline and IME/mobile browser evidence) remain tracked separately."
		: "Project-level follow-ups outside this minimal static\n> quick-shell bundle (licensed interactive `vi` root, final formal 20+20\n> performance baseline, and IME/mobile browser evidence) remain tracked separately.";
	const readmeInitrdBullet = isInteractiveRoot
		? `Interactive bootstrap FreeBSD 15.2 static arm64 root with \`stty\`, \`vi\` (\`nvi\`), \`mount\`, and \`termcap.db\``
		: `Stock bootstrap FreeBSD 15.2 static arm64 root`;

	const readmeComplianceBanner = (nshGatePassedForPackaging && bundledKernelNoticeCount > 0 && bundledRootNoticeCount > 0)
		? `> **Scope & Compliance Notice:** This self-contained bundle packages the
> **${readmeProfileLabel}** (kernel \`${verified.wasmSha256.slice(0, 8)}…\`
> with ${bundledKernelNoticeCount} verbatim kernel source/template/shipped notices,
> ${readmeRootDesc}
> root source notices, exact-MIT 44-file host, and source-built \`terminal-page\`
> NSH 0.9.0 UI \`${pin.nsh_web.nsh_browser_wasm_sha256.slice(0, 8)}…\` with ${bundledNshNoticeCount}
> verbatim notice files across ${bundledNshPkgCount} audited packages). See
> \`gates/aggregate_gate_report.json\` for the authoritative fail-closed
> 7-gate verdict. ${readmeFollowups}`
		: `> **Compliance Notice (FAIL-CLOSED):** This bundle is a **release candidate**
> whose aggregate release gate (\`gates/aggregate_gate_report.json\`) currently
> **FAILS CLOSED** because ${bundledKernelNoticeCount === 0 ? "authoritative per-source FreeBSD/Wasm kernel notices (`kernel-notices/1`) are not yet generated and bundled in `LICENSES/kernel-notices/`" : bundledRootNoticeCount === 0 ? "authoritative per-source FreeBSD root notices (`root-notices/1`) are not yet generated and bundled in `LICENSES/root-notices/`" : "the independent NSH 0.9.0 closure gate did not pass at packaging time"}.
> Do NOT treat this bundle as release-approved until \`release_approved: true\`
> in \`gates/aggregate_gate_report.json\`.`;

	writeFileSync(path.join(stageDir, "README.md"), systemDir ? `<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD on Wasm: the complete system

A release candidate: \`gates/aggregate_gate_report.json\` has the verdict of the
release gate, and nothing else has.

FreeBSD 15.2 for arm64, built from source, on the FreeBSD/Wasm kernel. It starts
into multi-user mode and logs its user in on the console. \`su\` needs no
password; \`pkg install\` takes packages from FreeBSD's repository.

\`\`\`sh
node bin/serve_browser.mjs --port 8732                # then open http://127.0.0.1:8732/nsh/ in Chrome
node bin/run_node.mjs --interactive --disk my.img     # on this terminal; my.img is made if missing
node bin/run_node.mjs                                 # smoke test in Node
node bin/smoke_browser.mjs                            # smoke test in headless Chrome
\`\`\`

It needs Node 24, or Chrome (WebAssembly JSPI). It is tested with ${hostContractDoc.launch_parameters.memory_mib.tested_profile} MiB of guest memory;
the page chooses by the machine, and takes less where that is refused.

| Host | Network | What the guest writes |
| --- | --- | --- |
| The page | on (Wisp relay at \`/wisp/\`; \`?net=0\` or \`serve_browser.mjs --no-net\`: off) | kept in this browser (IndexedDB); one tab at a time |
| \`run_node.mjs --interactive\` | on (this machine's sockets, or \`--net-wisp URL\`; \`--no-net\`: off) | in \`--disk FILE\`, in place, else in memory |
| \`run_node.mjs\` | off | in memory |

Do not run two at a time on one FILE. Halt with \`su root -c "shutdown -p now"\`.

## Contents

- \`kernel32.wasm\`: the kernel (\`${verified.wasmSha256}\`)
- \`${systemRel}\`: the system's disk, ${rootDisk.logical_bytes / 2 ** 30} GiB of UFS2 without its empty blocks (\`${rootDisk.sha256}\`); \`host_contract.json\` describes the format
- \`manifest.json\`, \`PIN.json\`, \`host_contract.json\`: hashes, pinned sources, and the interface a host must have
- \`js/\` (${host.files.length} files, MIT) and \`bin/\`: the hosts
- \`nsh/\`: the page (NSH ${pin.nsh_web.version})
- \`LICENSES/\`, \`NOTICES.txt\`, \`sbom/\`: licenses and notices; \`LICENSES/system-notices.txt\` has the system's
- \`distribution_allowlist.json\`, \`gates/aggregate_gate_report.json\`: every file with its hash, and the gate's report
` : `<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD/Wasm Release-Candidate Bundle

${readmeComplianceBanner}

## Contents

- \`kernel32.wasm\` — Clean candidate FreeBSD/Wasm kernel with MIT \`armuser-core\` (\`${verified.wasmSha256}\`, ${verified.wasmBytes.length} B)
- \`initrd.tar\` — ${readmeInitrdBullet} (\`${verified.initrdSha256}\`, ${verified.initrdBytes.length} B)
- \`manifest.json\`, \`PIN.json\` & \`host_contract.json\` — Artifact digests, pinned upstream provenance, and versioned MIT typed host contract (memory32, typed imports/exports, JSPI continuation & capability semantics)
- \`js/core/*.ts\`, \`js/node/net.ts\`, \`js/fbsd/tty-host.mjs\`, \`js/fbsd/idb-disk.mjs\`, \`js/fbsd/file-disk.mjs\`, \`js/fbsd/full-sync.mjs\` — Audited 44-file exact-MIT host runtime closure
- \`nsh/\` — Source-built \`terminal-page\` NSH 0.9.0 Terminal site (108 files; syntax, math, and zstd natively omitted)
- \`bin/run_node.mjs\` — Self-contained Node entry: a smoke test by default; \`--interactive\` is the console on this terminal with the network (\`--no-net\`, \`--net-wisp URL\`) and, with \`--data FILE\`, the persistent data disk (see its header)
- \`bin/serve_browser.mjs\` & \`bin/smoke_browser.mjs\` — Self-contained browser server and Headless Chromium smoke
- \`bin/wisp_relay.mjs\` — The guest network: a Wisp v1 relay at \`/wisp/\` for the page's own origin, to public addresses only (\`serve_browser.mjs --no-net\` turns it off)
- \`LICENSES/\` & \`NOTICES.txt\` — Bundled verbatim license texts (incl. \`LICENSES/nsh-notices/\` transitive crate notices) and notices
- \`sbom/spdx-2.3.json\` & \`sbom/cyclonedx-1.5.json\` — Official-schema-validated file & component SBOMs
- \`distribution_allowlist.json\` & \`gates/aggregate_gate_report.json\` — Explicit allowlist and aggregate release gate report

## Host profiles

\`host_contract.json\` describes the kernel's interface: its network and block
devices are optional (\`network_default\` and \`persistence_default\` are false,
what a host may assume of the kernel). Each host here then picks its own
defaults:

| Host | Network | Data disk |
| --- | --- | --- |
| The NSH page (\`bin/serve_browser.mjs\`) | on (Wisp relay at \`/wisp/\`; \`?net=0\` off) | on in the interactive bundle (IndexedDB \`fbsd-disk:data-v1\`; \`?disk=0\` off) |
| \`bin/run_node.mjs --interactive\` | on (this machine's sockets, or \`--net-wisp URL\`; \`--no-net\` off) | only with \`--data FILE\` |
| \`bin/run_node.mjs\` (smoke) | off | off |

The disks' backends are host files outside the contract: \`js/fbsd/idb-disk.mjs\`
and \`js/fbsd/file-disk.mjs\` over \`js/core/block.ts\`, audited in the host closure.

## Running Standalone

\`\`\`sh
node bin/run_node.mjs
node bin/run_node.mjs --interactive --data freebsd-data.img
node bin/serve_browser.mjs --port 8732
node bin/smoke_browser.mjs
\`\`\`
`);

	// 4. Derive exact SPDX expressions dynamically from bound kernel and root gate reports
	//    (never hard-code abbreviated license lists or use NOASSERTION on passed components).
	if (!kernelGateDir || !existsSync(path.join(kernelGateDir, "summary.json"))) {
		throw new Error(`Exact SBOM derivation requires hash-bound kernel gate summary.json in ${kernelGateDir}`);
	}
	const ksumForSbom = JSON.parse(readFileSync(path.join(kernelGateDir, "summary.json"), "utf8"));
	if (ksumForSbom.kernel32_sha256 !== gatedWasmSha) {
		throw new Error(`Kernel gate summary kernel32_sha256 (${ksumForSbom.kernel32_sha256}) != gated kernel32 ${gatedWasmSha}`);
	}
	const parsedKernelTsvForSbom = parseKernelNoticesTsv(path.join(kernelGateDir, "notices.tsv"));
	const kernelSpdxDerived = deriveCanonicalSpdxFromReportLicenses([ksumForSbom.licenses], {
		allowedLicenses: new Set([...ALLOWED_SPDX_LICENSES, ...parsedKernelTsvForSbom.activeScopedTokens]),
	});

	// The complete system's expression, from the inventory's tables.
	const systemLic = systemDir ? systemLicenses(systemInventoryDir) : null;
	const systemSpdx = systemLic ? deriveCanonicalSpdxFromReportLicenses([systemLic.licenses], { allowedLicenses: systemLic.allowed, scopedCopyleft: systemLic.copyleft }) : null;
	if (!systemDir && (!rootClosureDir || !existsSync(path.join(rootClosureDir, "summary.json")))) {
		throw new Error(`Exact SBOM derivation requires hash-bound root closure summary.json in ${rootClosureDir}`);
	}
	const rsumForSbom = systemDir ? { "root-tar": { files: {} } } : JSON.parse(readFileSync(path.join(rootClosureDir, "summary.json"), "utf8"));
	if (!systemDir && rsumForSbom["root-tar"]?.sha256 !== verified.initrdSha256) {
		throw new Error(`Root closure summary root-tar sha256 (${rsumForSbom["root-tar"]?.sha256}) != ${verified.initrdSha256}`);
	}
	const rootTarEntries = Object.values(rsumForSbom["root-tar"].files ?? {});
	const rootProgSet = new Set(
		rootTarEntries
			.filter((v) => v && typeof v === "object" && v.kind === "program" && typeof v.program === "string")
			.map((v) => v.program),
	);
	if (rootProgSet.has("init")) rootProgSet.add("reroot_seed");
	const rootLicenseMaps = [...rootProgSet].sort().map((p) => {
		if (!rsumForSbom[p]?.licenses) throw new Error(`Root closure summary missing licenses for ${p}`);
		return rsumForSbom[p].licenses;
	});
	// Parse root notices.tsv to enforce path-scoped allowlist AND include `kind: "data"` licenses.
	const parsedRootTsvForSbom = systemDir ? { activeScopedTokens: systemLic.allowed } : parseRootNoticesTsv(path.join(rootClosureDir, "notices.tsv"));
	const rootDataEntries = rootTarEntries.filter((v) => v && typeof v === "object" && v.kind === "data");
	for (const de of rootDataEntries) {
		const dn = parsedRootTsvForSbom.dataLicensesBySource.get(de.source);
		if (!dn) throw new Error(`Root notices.tsv missing data license for ${de.source}`);
		rootLicenseMaps.push({ [dn.license]: 1 });
	}
	// A generated file's inputs are notices.tsv's "data" rows (as release_gate.mjs counts them).
	if (rootTarEntries.some((v) => v && typeof v === "object" && v.kind === "generated")) {
		for (const dn of parsedRootTsvForSbom.dataLicensesBySource.values()) rootLicenseMaps.push({ [dn.license]: 1 });
	}
	const rootCopyleft = systemDir ? systemLic.copyleft : rootScopedCopyleft({
		activeScopedTokens: parsedRootTsvForSbom.activeScopedTokens,
		rootTarFiles: rsumForSbom["root-tar"].files,
		initrdSha: sha256Hex(readFileSync(initrdPath)),
		trustedPin: pin,
	});
	const rootRepoEntries = rootTarEntries.filter((v) => v && typeof v === "object" && v.kind === "repo");
	for (const re of rootRepoEntries) {
		if (typeof re.license !== "string" || !re.license.trim()) {
			throw new Error(`Root repo entry missing license for ${re.source}`);
		}
		rootLicenseMaps.push({ [re.license.trim()]: 1 });
	}
	const rootSpdxDerived = systemSpdx ?? deriveCanonicalSpdxFromReportLicenses(rootLicenseMaps, {
		scopedCopyleft: rootCopyleft,
		allowedLicenses: new Set([...ALLOWED_SPDX_LICENSES, ...parsedRootTsvForSbom.activeScopedTokens]),
	});
	// The package set's expression, from its closure's programs (as the root's).
	let pkgSpdxDerived = null, parsedPkgTsvForSbom = null, pkgProgs = [];
	if (pkgsetDir) {
		const psum = JSON.parse(readFileSync(path.join(pkgsetDir, "closure", "summary.json"), "utf8"));
		pkgProgs = Object.keys(psum).filter((k) => !["root-tar", "notices", "report_files"].includes(k)).sort();
		parsedPkgTsvForSbom = parseRootNoticesTsv(path.join(pkgsetDir, "closure", "notices.tsv"));
		pkgSpdxDerived = deriveCanonicalSpdxFromReportLicenses(pkgProgs.map((p) => psum[p].licenses), {
			allowedLicenses: new Set([...ALLOWED_SPDX_LICENSES, ...parsedPkgTsvForSbom.activeScopedTokens]),
		});
	}
	const bundleRootSpdxDerived = nshSpdxDerived
		? deriveCanonicalSpdxFromReportLicenses(
			[{
				[kernelSpdxDerived.spdx_expression]: 1,
				[rootSpdxDerived.spdx_expression]: 1,
				[nshSpdxDerived.spdx_expression]: 1,
				...(pkgSpdxDerived ? { [pkgSpdxDerived.spdx_expression]: 1 } : {}),
				MIT: 1,
			}],
			{
				scopedCopyleft: rootCopyleft,
				allowedLicenses: new Set([
					...ALLOWED_NSH_SPDX_LICENSES,
					...parsedKernelTsvForSbom.activeScopedTokens,
					...parsedRootTsvForSbom.activeScopedTokens,
					...(parsedPkgTsvForSbom?.activeScopedTokens ?? []),
				]),
			},
		)
		: null;

	const licenseFileSpdxByDest = new Map([
		...VERBATIM_LICENSE_SOURCES.map((l) => [l.dest, l.spdx]),
		["LICENSES/ALMANACK-MIT.txt", "MIT"],
		["NOTICES.txt", "MIT"],
	]);

	// 4b. Build explicit distribution_allowlist.json over all staged shipped files.
	const stagedWalk = walkBundleFiles(stageDir);
	if (stagedWalk.symlinks.length > 0 || stagedWalk.special.length > 0) {
		throw new Error(`Refusing symlinks/special files in staged bundle`);
	}

	function classifyFile(rel) {
		if (rel === "kernel32.wasm") return { component: "freebsd-wasm-kernel", license: kernelSpdxDerived.spdx_expression };
		if (rel === "initrd.tar") return { component: "freebsd-15.2-stock-root", license: rootSpdxDerived.spdx_expression };
		if (rel === systemRel) return { component: "freebsd-15.2-system", license: rootSpdxDerived.spdx_expression };
		if (rel === "LICENSES/system-notices.txt") return { component: "bundled-licenses-and-notices", license: rootSpdxDerived.spdx_expression };
		if (systemDir && rel.startsWith("js/")) return { component: "unkernel-js-core-host", license: "MIT" };
		if (rel.startsWith("js/core/") || rel === "js/node/net.ts" || rel === "js/fbsd/tty-host.mjs" || rel === "js/fbsd/idb-disk.mjs" || rel === "js/fbsd/file-disk.mjs" || rel === "js/fbsd/full-sync.mjs") return { component: "unkernel-js-core-host", license: "MIT" };
		if (rel.startsWith("nsh/")) {
			const sub = rel.slice("nsh/".length);
			const nshLic = nshFileLicenseBySubpath.get(sub) ?? "NOASSERTION";
			return { component: "nsh-web-minimal", license: nshLic };
		}
		if (rel.startsWith("LICENSES/kernel-notices/")) {
			return { component: "bundled-licenses-and-notices", license: kernelSpdxDerived.spdx_expression };
		}
		if (rel.startsWith("LICENSES/root-notices/")) {
			return { component: "bundled-licenses-and-notices", license: rootSpdxDerived.spdx_expression };
		}
		if (rel.startsWith("LICENSES/pkg-notices/") || /^pkg\/NOTICES-[^/]*\.txt$/.test(rel)) {
			return { component: "bundled-licenses-and-notices", license: pkgSpdxDerived.spdx_expression };
		}
		if (rel === "pkg/MANIFEST.tsv") return { component: "freebsd-15.2-pkgset", license: "MIT" };
		if (rel === "disk/kwdata-ufs.img.gz") return { component: "freebsd-data-disk-template", license: "MIT" };
		if (rel.startsWith("pkg/")) return { component: "freebsd-15.2-pkgset", license: pkgSpdxDerived.spdx_expression };
		if (rel.startsWith("LICENSES/nsh-notices/") && nshSpdxDerived) {
			const pkgKey = rel.slice("LICENSES/nsh-notices/".length).split("/")[0];
			const pkgLic = nshSpdxDerived.package_spdx_map.get(pkgKey);
			if (!pkgLic) throw new Error(`Missing packages.tsv license for bundled NSH notice ${rel}`);
			return { component: "bundled-licenses-and-notices", license: pkgLic };
		}
		if (licenseFileSpdxByDest.has(rel)) return { component: "bundled-licenses-and-notices", license: licenseFileSpdxByDest.get(rel) };
		return { component: "release-bundle-runtime", license: "MIT" };
	}

	const allowlistFiles = [], sha1Of = new Map();
	for (const rel of stagedWalk.files) {
		const { bytes, sha256, sha1 } = hashFile(path.join(stageDir, rel));
		const meta = classifyFile(rel);
		sha1Of.set(rel, sha1);
		allowlistFiles.push({
			path: rel,
			bytes,
			sha256,
			component: meta.component,
			license_declared: meta.license,
		});
	}

	writeFileSync(path.join(stageDir, "distribution_allowlist.json"), JSON.stringify({
		schema: "al-kernel.freebsd-wasm.distribution-allowlist.v1",
		source_date_epoch: pin.reproducible.source_date_epoch,
		file_count: allowlistFiles.length,
		files: allowlistFiles,
	}, null, 2) + "\n");

	// 5. Generate SPDX 2.3.1 JSON and CycloneDX 1.5 JSON SBOMs validated against official schemas,
	//    with exact file & component hashes, real per-file copyrightText, and real SPDX packageVerificationCode.
	const createdIso = new Date(pin.reproducible.source_date_epoch * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
	const sanitizeId = (s) => s.replace(/[^A-Za-z0-9.-]/g, "-");

	function extractFileCopyright(rel, meta) {
		if (rel === "kernel32.wasm") {
			return "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 1979-1994 The Regents of the University of California; Copyright (c) 2014 Andrew Turner; Copyright (c) 2026 Stanislav Sedov; Copyright (c) 2026 Almanack LLC; ryo-rm/armuser contributors (see NOTICES.txt)";
		}
		if (rel === "initrd.tar") {
			return "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 1979-1994 The Regents of the University of California; Copyright (c) 2026 Almanack LLC (see LICENSES/FREEBSD-15.2-COPYRIGHT.txt)";
		}
		if (rel === systemRel) {
			return "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 1979-1994 The Regents of the University of California; and others (see LICENSES/system-notices.txt)";
		}
		if (rel === "LICENSES/system-notices.txt") return "See LICENSES/system-notices.txt (the notices of the system's disk)";
		if (rel === "disk/kwdata-ufs.img.gz") {
			return "Copyright (C) 2026 Almanack LLC (an empty UFS2 file system made by makefs from freebsd/root/datadisk.spec)";
		}
		if (rel.startsWith("pkg/") && rel !== "pkg/MANIFEST.tsv" && !rel.startsWith("pkg/NOTICES-")) {
			return "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 1979-1994 The Regents of the University of California (see pkg/NOTICES-15.2.0.txt and LICENSES/pkg-notices/)";
		}
		if (rel.endsWith(".gz") || rel.endsWith(".br") || rel.endsWith(".wasm") || rel.endsWith(".bin") || rel.endsWith(".png") || rel.endsWith(".woff2")) {
			return meta.component === "nsh-web-minimal"
				? "See LICENSES/NSH-LICENSE-APACHE.txt and nsh/browser.51da39d2f0/LICENSES.txt"
				: "See NOTICES.txt";
		}
		const buf = readFileSync(path.join(stageDir, rel));
		const head = buf.subarray(0, Math.min(buf.length, 4096)).toString("utf8");
		const hits = [];
		for (const line of head.split(/\r?\n/)) {
			const cleaned = line.replace(/^\s*(?:\/\/|\/\*|\*|#|<!--)\s*/, "").replace(/\s*(?:\*\/|-->)\s*$/, "").trim();
			if (/^Copyright\b/i.test(cleaned) && cleaned.length <= 200) {
				if (!hits.includes(cleaned)) hits.push(cleaned);
				if (hits.length >= 4) break;
			}
		}
		if (hits.length > 0) return hits.join("; ");
		if (rel.startsWith("LICENSES/kernel-notices/")) return `See ${rel} (FreeBSD/Wasm kernel source notice)`;
		if (rel.startsWith("LICENSES/root-notices/")) return `See ${rel} (FreeBSD root source notice)`;
		if (rel.startsWith("LICENSES/pkg-notices/")) return `See ${rel} (FreeBSD package set source notice)`;
		if (rel.startsWith("pkg/NOTICES-")) return "Copyright (c) 1992-2026 The FreeBSD Project; see the notices in this file";
		if (rel.startsWith("LICENSES/nsh-notices/")) return `See ${rel} (NSH transitive package notice)`;
		if (meta.component === "nsh-web-minimal") return "See LICENSES/NSH-LICENSE-APACHE.txt, LICENSES/nsh-notices/, and nsh/browser.51da39d2f0/LICENSES.txt";
		return "Copyright (C) 2026 Almanack LLC";
	}

	const fileSha1s = [];
	const spdxFiles = allowlistFiles.map((f, idx) => {
		const sha1 = sha1Of.get(f.path);
		fileSha1s.push(sha1);
		return {
			fileName: `./${f.path}`,
			SPDXID: `SPDXRef-File-${idx + 1}-${sanitizeId(path.basename(f.path))}`,
			checksums: [
				{ algorithm: "SHA1", checksumValue: sha1 },
				{ algorithm: "SHA256", checksumValue: f.sha256 },
			],
			licenseConcluded: f.license_declared,
			licenseInfoInFiles: [f.license_declared],
			copyrightText: extractFileCopyright(f.path, { component: f.component }),
			comment: `component=${f.component} bytes=${f.bytes}`,
		};
	});
	// SPDX 2.3 Section 3.9: Package Verification Code = SHA1(concat(sorted(file_sha1s))).
	const pkgVerificationHash = createHash("sha1").update(fileSha1s.sort().join(""), "ascii").digest("hex");

	const spdxPackages = [
		{
			name: "freebsd-wasm-release-candidate",
			SPDXID: "SPDXRef-Package-Root",
			versionInfo: `0.1.0-rc.${verified.wasmSha256.slice(0, 12)}`,
			downloadLocation: "NOASSERTION",
			filesAnalyzed: true,
			packageVerificationCode: {
				packageVerificationCodeValue: pkgVerificationHash,
			},
			licenseConcluded: bundleRootSpdxDerived ? bundleRootSpdxDerived.spdx_expression : "NOASSERTION",
			licenseDeclared: bundleRootSpdxDerived ? bundleRootSpdxDerived.spdx_expression : "NOASSERTION",
			copyrightText: "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 2026 Almanack LLC; see NOTICES.txt",
		},
		{
			name: "freebsd-wasm-kernel",
			SPDXID: "SPDXRef-Package-Kernel",
			versionInfo: `16.0-CURRENT-${pin.freebsd_wasm_bsd_base.commit.slice(0, 12)}`,
			downloadLocation: pin.freebsd_wasm_bsd_base.repo,
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: verified.wasmSha256 }],
			licenseConcluded: kernelSpdxDerived.spdx_expression,
			licenseDeclared: kernelSpdxDerived.spdx_expression,
			copyrightText: "Copyright (c) 1992-2026 The FreeBSD Project; Copyright (c) 2014 Andrew Turner; Copyright (c) 2026 Almanack LLC",
			comment: `Derived dynamically from kclosure.py summary.json (${kernelSpdxDerived.raw_grant_count} distinct grant expressions across ${ksumForSbom.files} files, 0 vetoes).`,
		},
		{
			name: "armuser-core",
			SPDXID: "SPDXRef-Package-Armuser",
			versionInfo: pin.armuser.commit.slice(0, 12),
			downloadLocation: pin.armuser.url,
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: pin.armuser.tarball_sha256 }],
			licenseConcluded: "MIT",
			licenseDeclared: "MIT",
			copyrightText: "See LICENSES/ARMUSER-LICENSE.txt and LICENSES/ARMUSER-THIRD-PARTY-NOTICES.txt",
		},
		systemDir ? {
			name: "freebsd-15.2-system",
			SPDXID: "SPDXRef-Package-RootFS",
			versionInfo: "15.2-RELEASE-arm64",
			downloadLocation: "https://github.com/freebsd/freebsd-src.git",
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: rootDisk.sha256 }],
			licenseConcluded: rootSpdxDerived.spdx_expression,
			licenseDeclared: rootSpdxDerived.spdx_expression,
			copyrightText: "Copyright (c) 1992-2026 The FreeBSD Project; and others, see LICENSES/system-notices.txt",
			comment: `Derived from the tables of freebsd/system/inventory.py (${rootSpdxDerived.raw_grant_count} distinct grant expressions, 0 problems), whose summary.json PIN.json system.inventory_summary_sha256 names.`,
		} : {
			name: "freebsd-15.2-stock-root",
			SPDXID: "SPDXRef-Package-RootFS",
			versionInfo: "15.2-RELEASE-static-arm64",
			downloadLocation: "https://github.com/freebsd/freebsd-src.git",
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: verified.initrdSha256 }],
			licenseConcluded: rootSpdxDerived.spdx_expression,
			licenseDeclared: rootSpdxDerived.spdx_expression,
			copyrightText: "Copyright (c) 1992-2026 The FreeBSD Project; see NOTICES.txt and LICENSES/FREEBSD-15.2-COPYRIGHT.txt",
			comment: `Derived dynamically from freebsd/root/closure.py --root-tar summary.json (${rootSpdxDerived.raw_grant_count} distinct grant expressions across ${[...rootProgSet].sort().join(", ")}, 0 vetoes, 0 tar problems).`,
		},
		...(pkgSpdxDerived ? [{
			name: "freebsd-15.2-pkgset",
			SPDXID: "SPDXRef-Package-PkgSet",
			versionInfo: "15.2-RELEASE-static-arm64",
			downloadLocation: "https://github.com/freebsd/freebsd-src.git",
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: sha256Hex(readFileSync(path.join(pkgsetDir, "closure", "summary.json"))) }],
			licenseConcluded: pkgSpdxDerived.spdx_expression,
			licenseDeclared: pkgSpdxDerived.spdx_expression,
			copyrightText: "Copyright (c) 1992-2026 The FreeBSD Project; see pkg/NOTICES-15.2.0.txt and LICENSES/pkg-notices/",
			comment: `fbsd-pkg's package set (pkg/: ${pkgProgs.join(", ")}). Derived from freebsd/root/build.sh pkgset's closure summary.json, whose sha256 is this package's checksum (${pkgSpdxDerived.raw_grant_count} distinct grant expressions, 0 vetoes).`,
		}] : []),
		{
			name: "unkernel-js-core-host",
			SPDXID: "SPDXRef-Package-HostSDK",
			versionInfo: `${host.files.length}-file-mit-closure`,
			downloadLocation: "NOASSERTION",
			filesAnalyzed: false,
			licenseConcluded: "MIT",
			licenseDeclared: "MIT",
			copyrightText: "Copyright (c) 2026 Steven Ng; Copyright (c) 2026 Almanack LLC",
		},
		{
			name: "nsh-web-minimal",
			SPDXID: "SPDXRef-Package-NshWeb",
			versionInfo: `${pin.nsh_web.version}-${pin.nsh_web.commit}-${pin.nsh_web.profile}`,
			downloadLocation: "NOASSERTION",
			filesAnalyzed: false,
			checksums: [{ algorithm: "SHA256", checksumValue: pin.nsh_web.nsh_browser_wasm_sha256 }],
			licenseConcluded: nshSpdxDerived ? nshSpdxDerived.spdx_expression : "NOASSERTION",
			licenseDeclared: nshSpdxDerived ? nshSpdxDerived.spdx_expression : "NOASSERTION",
			copyrightText: nshSpdxDerived
				? "See LICENSES/NSH-LICENSE-APACHE.txt, LICENSES/nsh-notices/, and nsh/browser.51da39d2f0/LICENSES.txt"
				: "See LICENSES/NSH-LICENSE-APACHE.txt (independent NSH 0.9.0 closure gate currently vetoed/unresolved)",
			...(nshSpdxDerived
				? {
					comment: `Derived dynamically from nshclosure.py terminal-page packages.tsv (${nshSpdxDerived.package_count} packages, ${bundledNshNoticeCount} verbatim notice files bundled, 0 vetoes).`,
				}
				: {}),
		},
	];

	const spdxRelationships = [
		{ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-Package-Root" },
		...spdxPackages.slice(1).map((p) => ({
			spdxElementId: "SPDXRef-Package-Root",
			relationshipType: "CONTAINS",
			relatedSpdxElement: p.SPDXID,
		})),
		...spdxFiles.map((f) => ({
			spdxElementId: "SPDXRef-Package-Root",
			relationshipType: "CONTAINS",
			relatedSpdxElement: f.SPDXID,
		})),
	];

	const spdxDoc = {
		spdxVersion: "SPDX-2.3",
		dataLicense: "CC0-1.0",
		SPDXID: "SPDXRef-DOCUMENT",
		name: "freebsd-wasm-release-candidate",
		documentNamespace: `https://almanack.local/spdx/freebsd-wasm-rc-${verified.wasmSha256.slice(0, 16)}-${(rootDisk?.sha256 ?? verified.initrdSha256).slice(0, 16)}`,
		creationInfo: {
			created: createdIso,
			creators: ["Tool: al-kernel-build_release_candidate.mjs"],
			licenseListVersion: "3.24",
		},
		hasExtractedLicensingInfos: systemDir ? systemLicenseInfos(systemInventoryDir) : [
			{
				licenseId: "LicenseRef-BSD-4.3TAHOE",
				name: "BSD 4.3 Tahoe License (FreeBSD)",
				extractedText: "FreeBSD 4.3BSD-Tahoe permissive notice as carried in pinned FreeBSD 15.2-RELEASE sources (see LICENSES/FREEBSD-15.2-COPYRIGHT.txt).",
			},
			{
				licenseId: "LicenseRef-public-domain",
				name: "Public Domain Dedication (FreeBSD)",
				extractedText: "Public domain dedication as carried in pinned FreeBSD kernel/userland sources (see NOTICES.txt).",
			},
		],
		packages: spdxPackages,
		files: spdxFiles,
		relationships: spdxRelationships,
	};
	writeFileSync(path.join(stageDir, "sbom", "spdx-2.3.json"), JSON.stringify(spdxDoc, null, 2) + "\n");

	const cdxDoc = {
		bomFormat: "CycloneDX",
		specVersion: "1.5",
		serialNumber: `urn:uuid:00000000-0000-4000-8000-${verified.wasmSha256.slice(0, 12)}`,
		version: 1,
		metadata: {
			timestamp: createdIso,
			tools: [{ vendor: "Almanack LLC", name: "build_release_candidate.mjs", version: "1.0.0" }],
			component: {
				type: "application",
				"bom-ref": "pkg:generic/freebsd-wasm-release-candidate",
				name: "freebsd-wasm-release-candidate",
				version: `0.1.0-rc.${verified.wasmSha256.slice(0, 12)}`,
				...(bundleRootSpdxDerived ? { licenses: [{ expression: bundleRootSpdxDerived.spdx_expression }] } : {}),
			},
		},
		components: [
			{
				type: "operating-system",
				"bom-ref": "comp:freebsd-wasm-kernel",
				name: "freebsd-wasm-kernel",
				version: `16.0-CURRENT-${pin.freebsd_wasm_bsd_base.commit.slice(0, 12)}`,
				hashes: [{ alg: "SHA-256", content: verified.wasmSha256 }],
				licenses: [{ expression: kernelSpdxDerived.spdx_expression }],
			},
			{
				type: "library",
				"bom-ref": "comp:armuser-core",
				name: "armuser-core",
				version: pin.armuser.commit.slice(0, 12),
				hashes: [{ alg: "SHA-256", content: pin.armuser.tarball_sha256 }],
				licenses: [{ license: { id: "MIT" } }],
			},
			systemDir ? {
				type: "operating-system",
				"bom-ref": "comp:freebsd-15.2-system",
				name: "freebsd-15.2-system",
				version: "15.2-RELEASE-arm64",
				hashes: [{ alg: "SHA-256", content: rootDisk.sha256 }],
				licenses: [{ expression: rootSpdxDerived.spdx_expression }],
				properties: [{ name: "system_inventory", value: "0 problems" }],
			} : {
				type: "operating-system",
				"bom-ref": "comp:freebsd-15.2-stock-root",
				name: "freebsd-15.2-stock-root",
				version: "15.2-RELEASE-static-arm64",
				hashes: [{ alg: "SHA-256", content: verified.initrdSha256 }],
				licenses: [{ expression: rootSpdxDerived.spdx_expression }],
				properties: [{ name: "root_closure_gate", value: "root_closure_and_final_elf_binding_passed" }],
			},
			...(pkgSpdxDerived ? [{
				type: "application",
				"bom-ref": "comp:freebsd-15.2-pkgset",
				name: "freebsd-15.2-pkgset",
				version: "15.2-RELEASE-static-arm64",
				hashes: [{ alg: "SHA-256", content: sha256Hex(readFileSync(path.join(pkgsetDir, "closure", "summary.json"))) }],
				licenses: [{ expression: pkgSpdxDerived.spdx_expression }],
				properties: [{ name: "pkgset_closure_gate", value: "pkgset_closure_and_program_binding_passed" }],
			}] : []),
			{
				type: "library",
				"bom-ref": "comp:unkernel-js-core-host",
				name: "unkernel-js-core-host",
				version: `${host.files.length}-file-mit-closure`,
				licenses: [{ license: { id: "MIT" } }],
			},
			{
				type: "application",
				"bom-ref": "comp:nsh-web-minimal",
				name: "nsh-web-minimal",
				version: `${pin.nsh_web.version}-${pin.nsh_web.commit}-${pin.nsh_web.profile}`,
				hashes: [{ alg: "SHA-256", content: pin.nsh_web.nsh_browser_wasm_sha256 }],
				...(nshSpdxDerived ? { licenses: [{ expression: nshSpdxDerived.spdx_expression }] } : {}),
				properties: [{
					name: "nsh_closure_gate",
					value: nshSpdxDerived ? "terminal_page_source_built_gate_passed" : "vetoed_unresolved_pending_independent_nsh_gate",
				}],
			},
			...allowlistFiles.map((f) => ({
				type: "file",
				"bom-ref": `file:${f.path}`,
				name: f.path,
				hashes: [{ alg: "SHA-256", content: f.sha256 }],
				properties: [
					{ name: "bytes", value: String(f.bytes) },
					{ name: "component", value: f.component },
					{ name: "license_declared", value: f.license_declared },
				],
			})),
		],
	};
	writeFileSync(path.join(stageDir, "sbom", "cyclonedx-1.5.json"), JSON.stringify(cdxDoc, null, 2) + "\n");

	// 6. Run fail-closed aggregate release gate against staged bundle & record report.
	const gateReport = evaluateReleaseGate({
		bundleDir: stageDir,
		kernelGateDir,
		kernelDerivationDir,
		rootClosureDir,
		systemInventoryDir,
		nshGateDir,
		pkgsetClosureDir: pkgsetDir ? path.join(pkgsetDir, "closure") : null,
	});
	// The shipped report does not say where it was made: bundle_dir is ".", and the
	// reports' paths are relative to the directory that holds them all.
	const reportDirs = [kernelGateDir, kernelDerivationDir, rootClosureDir ?? systemInventoryDir, nshGateDir].map((d) => path.resolve(d).split(path.sep));
	let common = 0;
	while (reportDirs.every((d) => common < d.length - 1 && d[common] === reportDirs[0][common])) common++;
	const base = reportDirs[0].slice(0, common).join(path.sep) || path.sep;
	const portable = (_, v) => {
		if (typeof v !== "string" || !path.isAbsolute(v)) return v;
		const rel = path.relative(base, v);
		return rel.startsWith("..") ? path.basename(v) : rel;
	};
	const shippedGateReport = { ...gateReport, bundle_dir: "." };
	writeFileSync(path.join(stageDir, "gates", "aggregate_gate_report.json"), JSON.stringify(shippedGateReport, portable, 2) + "\n");
	writeFileSync(path.join(stageDir, MARKER_NAME), "al-kernel-freebsd-release-candidate-v1\n");

	// 7. Atomic swap into outDir.
	const backupDir = existsSync(outDir) ? `${outDir}.old-${process.pid}` : null;
	if (backupDir) renameSync(outDir, backupDir);
	try {
		renameSync(stageDir, outDir);
	} catch (err) {
		if (backupDir && existsSync(backupDir) && !existsSync(outDir)) renameSync(backupDir, outDir);
		throw err;
	}
	if (backupDir) rmSync(backupDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

	console.log(JSON.stringify({
		built: outDir,
		distribution_file_count: allowlistFiles.length,
		host_closure_files: hostClosure.file_count,
		kernel32_sha256: verified.wasmSha256,
		...(rootDisk ? { system_disk_sha256: rootDisk.sha256 } : { initrd_sha256: verified.initrdSha256 }),
		nsh_tree_sha256: gateReport.nsh_tree_sha256,
		release_approved: gateReport.release_approved,
		release_compliance_gate: gateReport.release_compliance_gate,
		failed_gates: gateReport.failed_gates,
		gate_statuses: Object.fromEntries(Object.entries(gateReport.gates).map(([k, v]) => [k, v.status])),
	}, null, 2));
} catch (err) {
	try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
	throw err;
}
