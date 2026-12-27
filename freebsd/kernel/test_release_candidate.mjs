#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// End-to-end verification of the isolated FreeBSD/Wasm release-candidate bundle
// (`freebsd/kernel/out/release-candidate/`):
//   1. Aggregate release gate check on live bundle bound to ALL 3 actual reports:
//      - Bundle allowlist/hygiene, 44-file MIT host closure + Wasm policy,
//        bundled verbatim licenses/notices, SPDX 2.3 + CycloneDX 1.5 SBOMs
//        (dynamically derived exact grants incl. BSD-4-Clause, Beerware, 0BSD,
//        BSD-1-Clause, LicenseRef-BSD-4.3TAHOE; zero NOASSERTION on passed
//        components), independent kernel gate (74c2fc1f..., 0 vetoes), AND
//        independent root closure + final ELF binding gate (authoritative
//        summary["root-tar"] for 00deff6c..., full ustar tar audit, 0 vetoes,
//        0 unresolved inputs, 0 tar problems, report digests bound) all PASS.
//      - Independent NSH 0.9.0 gate REJECTS unresolved/vetoed status (generic
//        assertion decoupled from checkpoint-specific counts; observed counts
//        recorded as informational checkpoint metrics) -> CLI exit code 1.
//   2. Comprehensive fail-closed negative tests:
//      - Missing gates / missing root-tar binding / missing license / missing NOTICES
//      - Unknown licenses in kernel/root summaries, mismatched hashes, PLAN.md,
//        tampered SBOM SHA-256, unmarked caller dir refusal
//      - Abbreviated SBOM license (omitting BSD-4-Clause/Beerware) rejected;
//        NOASSERTION on passed component rejected
//      - Tar security negatives: duplicate entry name, symlink entry, dangling
//        hardlink target in initrd.tar all rejected
//      - GPL/LGPL/AGPL negatives across kernel, root, host JS, SPDX, CycloneDX,
//        AND a standalone NSH fixture carrying a disallowed/GPL license
//      - Unit check: exact-hash synthetic passing NSH gate dir passes ONLY when
//        runtime hash, every shipped nsh/ file hash, and non-NOASSERTION SBOM match.
//   3. Truly isolated standalone cold smokes (copied completely outside the repo):
//      - `node <isolated>/bin/run_node.mjs --smoke` (exit 0, PASS)
//      - `node <isolated>/bin/smoke_browser.mjs` (Headless Chromium NSH, exit 0, PASS)

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditUstarArchive, checkReportLicenseExpr, deriveCanonicalSpdxFromReportLicenses, evaluateReleaseGate as evaluateReleaseGateRaw, walkBundleFiles } from "./release_gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const posBundle = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : null;
const bundleDir = path.resolve(getArg("--bundle") ?? posBundle ?? path.join(OUT, "release-candidate"));
const trustedPin = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));
const pinK64 = trustedPin?.kernel_gate?.kernel64_sha256;
const pinK32 = trustedPin?.kernel_gate?.kernel32_sha256;
const pinKDerived = trustedPin?.kernel_gate?.derivation?.derived_sha256;
if (!pinK64 || !pinK32) {
	throw new Error("PIN.json kernel_gate missing kernel64_sha256 or kernel32_sha256");
}
const pinnedKernelAuditBase = path.join(ROOT, "vendor/freebsd-kernel-audit", `${pinK64.slice(0, 8)}-${pinK32.slice(0, 8)}`);
const kernelGateDir = process.env.FBSD_KERNEL_GATE_DIR || path.join(pinnedKernelAuditBase, "report-notices");
if (!existsSync(path.join(kernelGateDir, "summary.json"))) {
	throw new Error(`Kernel gate report missing at ${kernelGateDir} (set FBSD_KERNEL_GATE_DIR or generate pinned audit)`);
}
const legacyKernelNoNoticesGateDir = path.join(ROOT, "vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/report");
const defaultRootClosureDir = existsSync("/tmp/freebsd-root-p0/out/bootstrap/closure/summary.json")
	? "/tmp/freebsd-root-p0/out/bootstrap/closure"
	: path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap/closure-notices");
const rootClosureDir = process.env.FBSD_ROOT_CLOSURE_DIR || defaultRootClosureDir;
// Debug-stripped kernel (kernel-derivation/1): derived from PIN.json unless overridden.
// Injected into every gate evaluation unless a case sets kernelDerivationDir itself.
const kernelDerivationDir = process.env.FBSD_KERNEL_DERIVATION_DIR || (
	pinKDerived ? path.join(pinnedKernelAuditBase, `derivation-${pinKDerived.slice(0, 8)}`) : null
);
// The interactive bundle ships fbsd-pkg's package set at pkg/: gate 8 needs its closure.
const pkgsetClosureDir = process.env.FBSD_PKGSET_CLOSURE_DIR
	|| (existsSync(path.join(bundleDir, "pkg")) ? path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/closure") : null);
const evaluateReleaseGate = (opts) => {
	if (opts && Object.prototype.hasOwnProperty.call(opts, "trustedPinPath")) return evaluateReleaseGateRaw(opts);
	return evaluateReleaseGateRaw({ kernelDerivationDir, pkgsetClosureDir, ...opts });
};
const derivationArgs = kernelDerivationDir ? ["--kernel-derivation-dir", kernelDerivationDir] : [];
const nshGateDir = process.env.FBSD_NSH_GATE_DIR || path.join(ROOT, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-24");
const legacyVetoedNshGateDir = path.join(ROOT, "vendor/nsh-audit/0.9.0-24aaed6/gate");
const outJson = path.resolve(getArg("--report") ?? getArg("--out") ?? path.join(OUT, "release_candidate_test_result.json"));

const tStart = performance.now();
const phase = (msg) => {
	const sec = ((performance.now() - tStart) / 1000).toFixed(1);
	process.stderr.write(`[rc-test +${sec}s] ${msg}\n`);
};

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-rc-test-"));

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function makeUstarHeader({ name, size = 0, typeflag = "0", linkname = "" }) {
	const hdr = Buffer.alloc(512, 0);
	hdr.write(name, 0, Math.min(name.length, 100), "utf8");
	hdr.write("0000755\0", 100, 8, "ascii");
	hdr.write("0000000\0", 108, 8, "ascii");
	hdr.write("0000000\0", 116, 8, "ascii");
	hdr.write(size.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
	hdr.write("00000000000\0", 136, 12, "ascii");
	hdr.fill(0x20, 148, 156);
	hdr[156] = typeflag.charCodeAt(0);
	if (linkname) hdr.write(linkname, 157, Math.min(linkname.length, 100), "utf8");
	hdr.write("ustar\0", 257, 6, "ascii");
	hdr.write("00", 263, 2, "ascii");
	let sum = 0;
	for (let i = 0; i < 512; i++) sum += hdr[i];
	hdr.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
	return hdr;
}

function buildMiniTar(entries) {
	const chunks = [];
	for (const e of entries) {
		const data = e.data ? Buffer.from(e.data) : Buffer.alloc(0);
		chunks.push(makeUstarHeader({ name: e.name, size: data.length, typeflag: e.typeflag ?? "0", linkname: e.linkname ?? "" }));
		if (data.length > 0) {
			chunks.push(data);
			const pad = (512 - (data.length % 512)) % 512;
			if (pad) chunks.push(Buffer.alloc(pad, 0));
		}
	}
	chunks.push(Buffer.alloc(1024, 0));
	return Buffer.concat(chunks);
}

try {
	// ---- 1. Live aggregate gate check against ALL 3 real independent gate dirs ----
	phase("phase 1/7: live aggregate release gate + official SBOM schema check");
	const gateCli = spawnSync(process.execPath, [
		path.join(HERE, "release_gate.mjs"),
		"--bundle", bundleDir,
		"--kernel-gate-dir", kernelGateDir,
		"--root-closure-dir", rootClosureDir,
		"--nsh-gate-dir", nshGateDir,
		...derivationArgs,
		...(pkgsetClosureDir ? ["--pkgset-closure-dir", pkgsetClosureDir] : []),
	], { encoding: "utf8", timeout: 15000 });
	if (gateCli.error) throw gateCli.error;
	const liveGate = JSON.parse(gateCli.stdout);

	// Ensure shipped gates/aggregate_gate_report.json matches live 7/7 evaluation AND
	// verify the actual Lucent Technologies notice (contrib/gdtoa/dtoa.c) AND the
	// University of Delaware (sys/kern/kern_ntptime.c) + M.I.T. (sys/kern/subr_rman.c)
	// kernel notices are shipped verbatim!
	const shippedGateReport = JSON.parse(readFileSync(path.join(bundleDir, "gates", "aggregate_gate_report.json"), "utf8"));
	const lucentNoticePath = path.join(bundleDir, "LICENSES", "root-notices", "files", "contrib", "gdtoa", "dtoa.c");
	const lucentNoticeText = existsSync(lucentNoticePath) ? readFileSync(lucentNoticePath, "utf8") : "";
	const lucentNoticeShippedVerbatim = lucentNoticeText.includes("Lucent Technologies") &&
		lucentNoticeText.includes("LUCENT DISCLAIMS ALL WARRANTIES");
	const ntpNoticePath = path.join(bundleDir, "LICENSES", "kernel-notices", "files", "sys", "kern", "kern_ntptime.c");
	const ntpNoticeText = existsSync(ntpNoticePath) ? readFileSync(ntpNoticePath, "utf8") : "";
	const rmanNoticePath = path.join(bundleDir, "LICENSES", "kernel-notices", "files", "sys", "kern", "subr_rman.c");
	const rmanNoticeText = existsSync(rmanNoticePath) ? readFileSync(rmanNoticePath, "utf8") : "";
	const kernelSpecificNoticesShippedVerbatim =
		ntpNoticeText.includes("University of Delaware") &&
		/Permission to use, copy, modify/i.test(ntpNoticeText) &&
		rmanNoticeText.includes("Massachusetts Institute of Technology") &&
		/M\.I\.T\. DISCLAIMS/i.test(rmanNoticeText) &&
		/EXPRESS OR IMPLIED WARRANTIES/i.test(rmanNoticeText);
	const EXPECTED_KERNEL_NOTICE_COUNT = 996;
	const EXPECTED_ROOT_PROFILE_COUNTS = {
		minimal: { notices: 868, report_files: 878 },
		interactive: { notices: 3033, report_files: 3057 },
	};
	const verifiedRootProfile = liveGate.gates.independent_root_gate.pinned_profile;
	const expectedRootCounts = EXPECTED_ROOT_PROFILE_COUNTS[verifiedRootProfile] ?? null;

	const shippedMatchesLiveGate = shippedGateReport.release_approved === true &&
		shippedGateReport.release_compliance_gate === "approved" &&
		shippedGateReport.kernel32_sha256 === liveGate.kernel32_sha256 &&
		shippedGateReport.initrd_sha256 === liveGate.initrd_sha256 &&
		shippedGateReport.nsh_tree_sha256 === liveGate.nsh_tree_sha256 &&
		shippedGateReport.gates?.independent_kernel_gate?.status === "pass" &&
		shippedGateReport.gates?.independent_kernel_gate?.kernel_notices_verified === true &&
		shippedGateReport.gates?.independent_kernel_gate?.notices_schema === "kernel-notices/1" &&
		shippedGateReport.gates?.independent_kernel_gate?.notices_problems === 0 &&
		shippedGateReport.gates?.independent_kernel_gate?.notices_verified === EXPECTED_KERNEL_NOTICE_COUNT &&
		shippedGateReport.gates?.independent_kernel_gate?.notices_verified === liveGate.gates.independent_kernel_gate.notices_verified &&
		shippedGateReport.gates?.independent_nsh_gate?.notices_verified === 290 &&
		shippedGateReport.gates?.independent_root_gate?.status === "pass" &&
		shippedGateReport.gates?.independent_root_gate?.root_notices_verified === true &&
		expectedRootCounts !== null &&
		shippedGateReport.gates?.independent_root_gate?.pinned_profile === verifiedRootProfile &&
		shippedGateReport.gates?.independent_root_gate?.notices_verified === expectedRootCounts.notices &&
		shippedGateReport.gates?.independent_root_gate?.notices_verified === liveGate.gates.independent_root_gate.notices_verified &&
		shippedGateReport.gates?.independent_root_gate?.report_files_verified === expectedRootCounts.report_files &&
		shippedGateReport.gates?.independent_root_gate?.report_files_verified === liveGate.gates.independent_root_gate.report_files_verified &&
		lucentNoticeShippedVerbatim &&
		kernelSpecificNoticesShippedVerbatim;

	// Inspect live derived SBOM expressions, official schema compliance, real copyrights,
	// compressed assets, and ZERO NOASSERTION across ALL packages and ALL files.
	const liveSpdx = JSON.parse(readFileSync(path.join(bundleDir, "sbom", "spdx-2.3.json"), "utf8"));
	const liveKernelPkg = liveSpdx.packages.find((p) => p.name === "freebsd-wasm-kernel");
	const liveRootPkg = liveSpdx.packages.find((p) => p.name === "freebsd-15.2-stock-root");
	const liveNshPkg = liveSpdx.packages.find((p) => p.name === "nsh-web-minimal");
	const liveRootBundlePkg = liveSpdx.packages.find((p) => p.name === "freebsd-wasm-release-candidate");
	const liveKernelJsFile = liveSpdx.files.find((f) => f.fileName === "./js/core/kernel.ts");
	const liveKernelWasmFile = liveSpdx.files.find((f) => f.fileName === "./kernel32.wasm");
	const zeroNoAssertionAnywhere = liveSpdx.packages.every((p) => p.licenseConcluded !== "NOASSERTION" && p.licenseDeclared !== "NOASSERTION") &&
		liveSpdx.files.every((f) => f.licenseConcluded !== "NOASSERTION" && !(f.licenseInfoInFiles ?? []).includes("NOASSERTION"));
	const sbomDynamicGrantsExact = Boolean(liveKernelPkg && liveRootPkg && liveNshPkg && liveRootBundlePkg && liveKernelJsFile && liveKernelWasmFile) &&
		Boolean(liveRootBundlePkg.packageVerificationCode?.packageVerificationCodeValue) &&
		liveKernelPkg.licenseConcluded.includes("BSD-4-Clause") &&
		liveKernelPkg.licenseConcluded.includes("Beerware") &&
		liveKernelPkg.licenseConcluded.includes("RSA-MD") &&
		liveRootPkg.licenseConcluded.includes("0BSD") &&
		liveRootPkg.licenseConcluded.includes("BSD-1-Clause") &&
		liveRootPkg.licenseConcluded.includes("BSD-4-Clause") &&
		liveRootPkg.licenseConcluded.includes("LicenseRef-BSD-4.3TAHOE") &&
		liveNshPkg.licenseConcluded.includes("Unicode-3.0") &&
		liveNshPkg.licenseConcluded.includes("Zlib") &&
		liveNshPkg.licenseConcluded.includes("Apache-2.0 WITH LLVM-exception") &&
		liveRootBundlePkg.licenseConcluded.includes("Unicode-3.0") &&
		liveRootBundlePkg.licenseConcluded.includes("Beerware") &&
		zeroNoAssertionAnywhere &&
		/Copyright/i.test(liveKernelJsFile.copyrightText) &&
		/FreeBSD Project/.test(liveKernelWasmFile.copyrightText) &&
		liveGate.gates.sbom_spdx_and_cyclonedx.official_schema_valid === true &&
		liveGate.gates.sbom_spdx_and_cyclonedx.compressed_assets_covered > 0;

	// Stage ONE local APFS base copy of bundleDir so negative fixture copies stay fast.
	const baseBundle = path.join(tmpDir, "_base_bundle");
	cpSync(bundleDir, baseBundle, { recursive: true });
	const copyBundle = (name) => {
		const dst = path.join(tmpDir, name);
		cpSync(baseBundle, dst, { recursive: true });
		return dst;
	};

	// ---- 2. Missing-input negatives ----
	phase("phase 2/7: missing-gate / missing-binding / missing-license / coherent-omission negatives");
	const missKernel = evaluateReleaseGate({ bundleDir, kernelGateDir: null, rootClosureDir, nshGateDir });
	const missRoot = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: null, nshGateDir });
	const missNsh = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: null });

	const noRootTarDir = path.join(tmpDir, "root_no_tar_binding");
	cpSync(rootClosureDir, noRootTarDir, { recursive: true });
	const rsumNoTar = JSON.parse(readFileSync(path.join(noRootTarDir, "summary.json"), "utf8"));
	delete rsumNoTar["root-tar"];
	writeFileSync(path.join(noRootTarDir, "summary.json"), JSON.stringify(rsumNoTar, null, 2));
	const missRootTar = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: noRootTarDir, nshGateDir });

	// Negative: legacy untyped string root-tar.files record (missing typed {kind, ..., sha256}) -> REJECT!
	const untypedTarClosure = path.join(tmpDir, "root_untyped_tar_record");
	cpSync(rootClosureDir, untypedTarClosure, { recursive: true });
	const untypedSumPath = path.join(untypedTarClosure, "summary.json");
	const untypedSum = JSON.parse(readFileSync(untypedSumPath, "utf8"));
	untypedSum["root-tar"].files["sbin/init"] = "init";
	writeFileSync(untypedSumPath, JSON.stringify(untypedSum, null, 2));
	const untypedTarRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: untypedTarClosure, nshGateDir });

	// Negative: typed record with unknown kind / missing sha256 -> REJECT!
	const badKindClosure = path.join(tmpDir, "root_bad_kind_record");
	cpSync(rootClosureDir, badKindClosure, { recursive: true });
	const badKindSumPath = path.join(badKindClosure, "summary.json");
	const badKindSum = JSON.parse(readFileSync(badKindSumPath, "utf8"));
	badKindSum["root-tar"].files["sbin/init"] = { kind: "unknown", program: "init", sha256: badKindSum["root-tar"].files["sbin/init"].sha256 };
	writeFileSync(badKindSumPath, JSON.stringify(badKindSum, null, 2));
	const badKindRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: badKindClosure, nshGateDir });

	// Negative: summary.notices.problems missing OR non-empty -> REJECT!
	const nonEmptyProbClosure = path.join(tmpDir, "root_notices_problems_nonempty");
	cpSync(rootClosureDir, nonEmptyProbClosure, { recursive: true });
	const probSumPath = path.join(nonEmptyProbClosure, "summary.json");
	const probSum = JSON.parse(readFileSync(probSumPath, "utf8"));
	probSum.notices.problems = ["contrib/gdtoa/dtoa.c: simulated problem"];
	writeFileSync(probSumPath, JSON.stringify(probSum, null, 2));
	const nonEmptyProbRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: nonEmptyProbClosure, nshGateDir });

	const missingProbClosure = path.join(tmpDir, "root_notices_problems_missing");
	cpSync(rootClosureDir, missingProbClosure, { recursive: true });
	const missProbSumPath = path.join(missingProbClosure, "summary.json");
	const missProbSum = JSON.parse(readFileSync(missProbSumPath, "utf8"));
	delete missProbSum.notices.problems;
	writeFileSync(missProbSumPath, JSON.stringify(missProbSum, null, 2));
	const missingProbRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: missingProbClosure, nshGateDir });

	// Negative: typed `kind: "data"` record whose source lacks a `data` notice in notices.tsv -> REJECT!
	// Use a uniquely absent synthetic data-notice source path valid for BOTH minimal and interactive profiles.
	const missingDataNoticeClosure = path.join(tmpDir, "root_data_missing_notice");
	cpSync(rootClosureDir, missingDataNoticeClosure, { recursive: true });
	const dataSumPath = path.join(missingDataNoticeClosure, "summary.json");
	const dataSum = JSON.parse(readFileSync(dataSumPath, "utf8"));
	dataSum["root-tar"].files["sbin/init"] = { kind: "data", source: "share/misc/synthetic-unlisted-data-fixture", git_blob: "a".repeat(40), sha256: dataSum["root-tar"].files["sbin/init"].sha256 };
	writeFileSync(dataSumPath, JSON.stringify(dataSum, null, 2));
	const missingDataNoticeRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: missingDataNoticeClosure, nshGateDir });

	const typedRootRecordAndProblemsNegOk =
		untypedTarRes.gates.independent_root_gate.status === "rejected" &&
		untypedTarRes.gates.independent_root_gate.errors.some((e) => e.includes("invalid_root_tar_record")) &&
		badKindRes.gates.independent_root_gate.status === "rejected" &&
		badKindRes.gates.independent_root_gate.errors.some((e) => e.includes("invalid_root_tar_record")) &&
		nonEmptyProbRes.gates.independent_root_gate.status === "rejected" &&
		nonEmptyProbRes.gates.independent_root_gate.errors.some((e) => e.includes("root_notices_problems_nonzero")) &&
		missingProbRes.gates.independent_root_gate.status === "rejected" &&
		missingProbRes.gates.independent_root_gate.errors.some((e) => e.includes("invalid_root_notices_problems")) &&
		missingDataNoticeRes.gates.independent_root_gate.status === "rejected" &&
		missingDataNoticeRes.gates.independent_root_gate.errors.some((e) => e.includes("missing_root_data_notice"));

	// Negatives for `kind: "repo"` root-tar records: GPL license, source outside freebsd/root/, altered bytes/sha256.
	const mutateRepoRecord = (name, recOverride) => {
		const dst = path.join(tmpDir, name);
		cpSync(rootClosureDir, dst, { recursive: true });
		const sp = path.join(dst, "summary.json");
		const s = JSON.parse(readFileSync(sp, "utf8"));
		const origSha = s["root-tar"].files["sbin/init"].sha256;
		s["root-tar"].files["sbin/init"] = { kind: "repo", source: "freebsd/root/pkg/fbsd-pkg", license: "MIT", sha256: origSha, ...recOverride };
		writeFileSync(sp, JSON.stringify(s, null, 2));
		return evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: dst, nshGateDir });
	};
	const repoGplRes = mutateRepoRecord("root_repo_gpl", { license: "GPL-2.0-only" });
	const repoOutsideRes = mutateRepoRecord("root_repo_outside", { source: "freebsd/PLAN.md" });
	const repoAlteredRes = mutateRepoRecord("root_repo_altered", { sha256: "f".repeat(64) });
	const repoRecordNegOk =
		repoGplRes.gates.independent_root_gate.status === "rejected" &&
		repoGplRes.gates.independent_root_gate.errors.some((e) => e.includes("invalid_root_repo_license")) &&
		repoOutsideRes.gates.independent_root_gate.status === "rejected" &&
		repoOutsideRes.gates.independent_root_gate.errors.some((e) => e.includes("invalid_root_repo_source")) &&
		repoAlteredRes.gates.independent_root_gate.status === "rejected" &&
		repoAlteredRes.gates.independent_root_gate.errors.some((e) => e.includes("repo_file_sha256_mismatch"));

	// Root notice & inline hash fail-closed negatives directly against the real 868-notice bundle:
	//   1. Root closure stripped of notices/ + notices.tsv + notices/report_files -> MUST reject with missing_root_notices_evidence!
	const noRootNoticesDir = path.join(tmpDir, "root_no_notices");
	cpSync(rootClosureDir, noRootNoticesDir, { recursive: true });
	rmSync(path.join(noRootNoticesDir, "notices"), { recursive: true, force: true });
	rmSync(path.join(noRootNoticesDir, "notices.tsv"), { force: true });
	const noNotSumPath = path.join(noRootNoticesDir, "summary.json");
	const noNotSum = JSON.parse(readFileSync(noNotSumPath, "utf8"));
	delete noNotSum.notices;
	delete noNotSum.report_files;
	writeFileSync(noNotSumPath, JSON.stringify(noNotSum, null, 2));
	const missRootNoticesRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: noRootNoticesDir, nshGateDir });

	//   2. Omitted bundled root notice (contrib/gdtoa/dtoa.c Lucent notice deleted from bundle) -> REJECT!
	const rnOmitBundle = copyBundle("bundle_rn_omit");
	rmSync(path.join(rnOmitBundle, "LICENSES", "root-notices", "files", "contrib", "gdtoa", "dtoa.c"));
	const rnOmitRes = evaluateReleaseGate({ bundleDir: rnOmitBundle, kernelGateDir, rootClosureDir, nshGateDir });

	//   3. Altered bundled root notice byte (contrib/gdtoa/dtoa.c mutated) -> REJECT!
	const rnAlterBundle = copyBundle("bundle_rn_alter");
	const alterTarget = path.join(rnAlterBundle, "LICENSES", "root-notices", "files", "contrib", "gdtoa", "dtoa.c");
	writeFileSync(alterTarget, readFileSync(alterTarget, "utf8") + "X");
	const rnAlterRes = evaluateReleaseGate({ bundleDir: rnAlterBundle, kernelGateDir, rootClosureDir, nshGateDir });

	//   4. Extra unreferenced file in LICENSES/root-notices/ -> REJECT!
	const rnExtraBundle = copyBundle("bundle_rn_extra");
	writeFileSync(path.join(rnExtraBundle, "LICENSES", "root-notices", "unlisted.txt"), "extra\n");
	const rnExtraRes = evaluateReleaseGate({ bundleDir: rnExtraBundle, kernelGateDir, rootClosureDir, nshGateDir });

	//   5. Tampered report_files hash in root summary.json + wrong inline root-tar ELF sha256 -> REJECT!
	const rnBadInvClosure = path.join(tmpDir, "root_bad_inv_closure");
	cpSync(rootClosureDir, rnBadInvClosure, { recursive: true });
	const badInvSumPath = path.join(rnBadInvClosure, "summary.json");
	const badInvSum = JSON.parse(readFileSync(badInvSumPath, "utf8"));
	badInvSum.report_files["notices/files/contrib/gdtoa/dtoa.c"] = "0".repeat(64);
	writeFileSync(badInvSumPath, JSON.stringify(badInvSum, null, 2));
	const rnBadInvRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: rnBadInvClosure, nshGateDir });

	const rnBadElfClosure = path.join(tmpDir, "root_bad_elf_closure");
	cpSync(rootClosureDir, rnBadElfClosure, { recursive: true });
	const badElfSumPath = path.join(rnBadElfClosure, "summary.json");
	const badElfSum = JSON.parse(readFileSync(badElfSumPath, "utf8"));
	badElfSum["root-tar"].files["sbin/init"].sha256 = "a".repeat(64);
	writeFileSync(badElfSumPath, JSON.stringify(badElfSum, null, 2));
	const rnInlineWrongHash = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: rnBadElfClosure, nshGateDir });

	const rootNoticesAndHashContractOk =
		missRootNoticesRes.gates.independent_root_gate.status === "rejected" &&
		missRootNoticesRes.gates.independent_root_gate.errors.some((e) => e.includes("missing_root_notices_evidence")) &&
		rnOmitRes.gates.independent_root_gate.status === "rejected" &&
		rnAlterRes.gates.independent_root_gate.status === "rejected" &&
		rnExtraRes.gates.independent_root_gate.status === "rejected" &&
		rnBadInvRes.gates.independent_root_gate.status === "rejected" &&
		rnInlineWrongHash.gates.independent_root_gate.status === "rejected";

	// Kernel notice (`kernel-notices/1`) & `summary.report_files` fail-closed negatives:
	//   1. Legacy kernel gate report lacking notices/ + summary.notices + report_files -> REJECT!
	const legacyKernelNoNotRes = existsSync(path.join(legacyKernelNoNoticesGateDir, "summary.json"))
		? evaluateReleaseGate({ bundleDir, kernelGateDir: legacyKernelNoNoticesGateDir, rootClosureDir, nshGateDir })
		: null;
	//   2. Kernel gate with summary.notices.problems non-empty -> REJECT!
	const knProbGateDir = path.join(tmpDir, "kernel_notices_prob");
	cpSync(kernelGateDir, knProbGateDir, { recursive: true });
	const knProbSum = JSON.parse(readFileSync(path.join(knProbGateDir, "summary.json"), "utf8"));
	knProbSum.notices.problems = ["synthetic notice problem"];
	writeFileSync(path.join(knProbGateDir, "summary.json"), JSON.stringify(knProbSum, null, 2));
	const knProbRes = evaluateReleaseGate({ bundleDir, kernelGateDir: knProbGateDir, rootClosureDir, nshGateDir });
	//   3. Omitted bundled kernel notice (sys/kern/kern_ntptime.c deleted from bundle) -> REJECT!
	const knOmitBundle = copyBundle("bundle_kn_omit");
	rmSync(path.join(knOmitBundle, "LICENSES", "kernel-notices", "files", "sys", "kern", "kern_ntptime.c"));
	const knOmitRes = evaluateReleaseGate({ bundleDir: knOmitBundle, kernelGateDir, rootClosureDir, nshGateDir });
	//   4. Altered bundled kernel notice byte (sys/kern/subr_rman.c mutated) -> REJECT!
	const knAlterBundle = copyBundle("bundle_kn_alter");
	const knAlterTarget = path.join(knAlterBundle, "LICENSES", "kernel-notices", "files", "sys", "kern", "subr_rman.c");
	writeFileSync(knAlterTarget, readFileSync(knAlterTarget, "utf8") + "X");
	const knAlterRes = evaluateReleaseGate({ bundleDir: knAlterBundle, kernelGateDir, rootClosureDir, nshGateDir });
	//   5. Extra unreferenced file in LICENSES/kernel-notices/ -> REJECT!
	const knExtraBundle = copyBundle("bundle_kn_extra");
	writeFileSync(path.join(knExtraBundle, "LICENSES", "kernel-notices", "unlisted.txt"), "extra\n");
	const knExtraRes = evaluateReleaseGate({ bundleDir: knExtraBundle, kernelGateDir, rootClosureDir, nshGateDir });
	//   6. Tampered summary.report_files hash in kernel gate dir -> REJECT!
	const knBadRfDir = path.join(tmpDir, "kernel_bad_report_files");
	cpSync(kernelGateDir, knBadRfDir, { recursive: true });
	const knBadRfSum = JSON.parse(readFileSync(path.join(knBadRfDir, "summary.json"), "utf8"));
	knBadRfSum.report_files["notices/files/sys/kern/kern_ntptime.c"] = "0".repeat(64);
	writeFileSync(path.join(knBadRfDir, "summary.json"), JSON.stringify(knBadRfSum, null, 2));
	const knBadRfRes = evaluateReleaseGate({ bundleDir, kernelGateDir: knBadRfDir, rootClosureDir, nshGateDir });

	//   7. Coherent kernel notice omission attack (Claude/Codex blocker repro):
	//      omit sys/kern/kern_ntptime.c coherently from report notices/, notices.tsv,
	//      summary.notices.files, summary.report_files, AND bundle + allowlist;
	//      AND also test repinning bundleDir/PIN.json to the forged summary!
	const cohKnGateDir = path.join(tmpDir, "kernel_coherent_omit_gate");
	cpSync(kernelGateDir, cohKnGateDir, { recursive: true });
	const omitKnRel = "notices/files/sys/kern/kern_ntptime.c";
	rmSync(path.join(cohKnGateDir, omitKnRel));
	const cohKnTsv = readFileSync(path.join(cohKnGateDir, "notices.tsv"), "utf8")
		.split(/\r?\n/)
		.filter((line) => !line.startsWith(`${omitKnRel}\t`))
		.join("\n");
	writeFileSync(path.join(cohKnGateDir, "notices.tsv"), cohKnTsv);
	const cohKnSum = JSON.parse(readFileSync(path.join(cohKnGateDir, "summary.json"), "utf8"));
	delete cohKnSum.notices.files[omitKnRel];
	if (typeof cohKnSum.notices.by_kind?.header === "number") cohKnSum.notices.by_kind.header--;
	const cohKnWalk = walkBundleFiles(cohKnGateDir);
	const newKnRf = {};
	for (const rel of cohKnWalk.files) {
		if (rel === "summary.json") continue;
		newKnRf[rel] = sha256Hex(readFileSync(path.join(cohKnGateDir, rel)));
	}
	cohKnSum.report_files = newKnRf;
	writeFileSync(path.join(cohKnGateDir, "summary.json"), JSON.stringify(cohKnSum, null, 1) + "\n");
	const forgedKernelSumSha = sha256Hex(readFileSync(path.join(cohKnGateDir, "summary.json")));

	const cohKnBundle = copyBundle("bundle_coherent_kn_omit");
	const omitBundleKnRel = "LICENSES/kernel-notices/files/sys/kern/kern_ntptime.c";
	rmSync(path.join(cohKnBundle, omitBundleKnRel));
	const cohKnAllow = JSON.parse(readFileSync(path.join(cohKnBundle, "distribution_allowlist.json"), "utf8"));
	cohKnAllow.files = cohKnAllow.files.filter((e) => e.path !== omitBundleKnRel);
	cohKnAllow.file_count = cohKnAllow.files.length;
	writeFileSync(path.join(cohKnBundle, "distribution_allowlist.json"), JSON.stringify(cohKnAllow, null, 2) + "\n");
	const cohKnOmitRes = evaluateReleaseGate({ bundleDir: cohKnBundle, kernelGateDir: cohKnGateDir, rootClosureDir, nshGateDir });

	//   8. Coherent kernel omission + repinned bundleDir/PIN.json -> MUST reject against trusted source PIN!
	const cohKnRepinBundle = copyBundle("bundle_coherent_kn_repin");
	rmSync(path.join(cohKnRepinBundle, omitBundleKnRel));
	const repinKnPin = JSON.parse(readFileSync(path.join(cohKnRepinBundle, "PIN.json"), "utf8"));
	repinKnPin.kernel_gate.gate_summary_sha256 = forgedKernelSumSha;
	writeFileSync(path.join(cohKnRepinBundle, "PIN.json"), JSON.stringify(repinKnPin, null, 2) + "\n");
	const repinKnAllow = JSON.parse(readFileSync(path.join(cohKnRepinBundle, "distribution_allowlist.json"), "utf8"));
	repinKnAllow.files = repinKnAllow.files.filter((e) => e.path !== omitBundleKnRel);
	const pinEntryKn = repinKnAllow.files.find((e) => e.path === "PIN.json");
	const repinKnPinBuf = readFileSync(path.join(cohKnRepinBundle, "PIN.json"));
	pinEntryKn.sha256 = sha256Hex(repinKnPinBuf);
	pinEntryKn.bytes = repinKnPinBuf.length;
	repinKnAllow.file_count = repinKnAllow.files.length;
	writeFileSync(path.join(cohKnRepinBundle, "distribution_allowlist.json"), JSON.stringify(repinKnAllow, null, 2) + "\n");
	const cohKnRepinRes = evaluateReleaseGate({ bundleDir: cohKnRepinBundle, kernelGateDir: cohKnGateDir, rootClosureDir, nshGateDir });

	//   9. Coherent root omission + repinned bundleDir/PIN.json -> MUST reject against trusted source PIN!
	const cohRootGateDir = path.join(tmpDir, "root_coherent_omit_gate");
	cpSync(rootClosureDir, cohRootGateDir, { recursive: true });
	const omitRootRel = "notices/files/contrib/gdtoa/dtoa.c";
	rmSync(path.join(cohRootGateDir, omitRootRel));
	const cohRootTsv = readFileSync(path.join(cohRootGateDir, "notices.tsv"), "utf8")
		.split(/\r?\n/)
		.filter((line) => !line.startsWith(`${omitRootRel}\t`))
		.join("\n");
	writeFileSync(path.join(cohRootGateDir, "notices.tsv"), cohRootTsv);
	const cohRootSum = JSON.parse(readFileSync(path.join(cohRootGateDir, "summary.json"), "utf8"));
	delete cohRootSum.notices.files[omitRootRel];
	const cohRootWalk = walkBundleFiles(cohRootGateDir);
	const newRootRf = {};
	for (const rel of cohRootWalk.files) {
		if (rel === "summary.json") continue;
		newRootRf[rel] = sha256Hex(readFileSync(path.join(cohRootGateDir, rel)));
	}
	cohRootSum.report_files = newRootRf;
	writeFileSync(path.join(cohRootGateDir, "summary.json"), JSON.stringify(cohRootSum, null, 1) + "\n");
	const forgedRootSumSha = sha256Hex(readFileSync(path.join(cohRootGateDir, "summary.json")));

	const cohRootRepinBundle = copyBundle("bundle_coherent_root_repin");
	const omitBundleRootRel = "LICENSES/root-notices/files/contrib/gdtoa/dtoa.c";
	rmSync(path.join(cohRootRepinBundle, omitBundleRootRel));
	const repinRootPin = JSON.parse(readFileSync(path.join(cohRootRepinBundle, "PIN.json"), "utf8"));
	repinRootPin.root_gate.minimal.gate_summary_sha256 = forgedRootSumSha;
	writeFileSync(path.join(cohRootRepinBundle, "PIN.json"), JSON.stringify(repinRootPin, null, 2) + "\n");
	const cohRootRepinRes = evaluateReleaseGate({ bundleDir: cohRootRepinBundle, kernelGateDir, rootClosureDir: cohRootGateDir, nshGateDir });

	//  10. Repinned bundleDir/PIN.json for forged NSH summary -> MUST reject against trusted source PIN!
	const forgedNshPinDir = path.join(tmpDir, "nsh_forged_repin_gate");
	cpSync(nshGateDir, forgedNshPinDir, { recursive: true });
	const forgedNshSumBytes = Buffer.from(JSON.stringify(JSON.parse(readFileSync(path.join(forgedNshPinDir, "summary.json"), "utf8"))));
	writeFileSync(path.join(forgedNshPinDir, "summary.json"), forgedNshSumBytes);
	const forgedNshSumSha = sha256Hex(forgedNshSumBytes);
	const cohNshRepinBundle = copyBundle("bundle_coherent_nsh_repin");
	const repinNshPin = JSON.parse(readFileSync(path.join(cohNshRepinBundle, "PIN.json"), "utf8"));
	repinNshPin.nsh_web.gate_summary_sha256 = forgedNshSumSha;
	writeFileSync(path.join(cohNshRepinBundle, "PIN.json"), JSON.stringify(repinNshPin, null, 2) + "\n");
	const cohNshRepinRes = evaluateReleaseGate({ bundleDir: cohNshRepinBundle, kernelGateDir, rootClosureDir, nshGateDir: forgedNshPinDir });

	//  11. Caller-supplied forged PIN override (--trusted-pin CLI / trustedPinPath API)
	//      MUST be rejected and MUST NOT promote the forged notice report!
	const forgedTrustedPinPath = path.join(cohKnRepinBundle, "PIN.json");
	const cliTrustedPinOverrideRes = spawnSync(process.execPath, [
		path.join(HERE, "release_gate.mjs"),
		"--trusted-pin", forgedTrustedPinPath,
		"--bundle", cohKnRepinBundle,
		"--kernel-gate-dir", cohKnGateDir,
		"--root-closure-dir", rootClosureDir,
		"--nsh-gate-dir", nshGateDir,
		...derivationArgs,
		...(pkgsetClosureDir ? ["--pkgset-closure-dir", pkgsetClosureDir] : []),
	], { encoding: "utf8", timeout: 15000 });
	let apiTrustedPinOverrideRejected = false;
	try {
		evaluateReleaseGate({
			bundleDir: cohKnRepinBundle,
			kernelGateDir: cohKnGateDir,
			rootClosureDir,
			nshGateDir,
			trustedPinPath: forgedTrustedPinPath,
		});
	} catch (err) {
		apiTrustedPinOverrideRejected = /trustedPinPath override is forbidden/.test(String(err?.message ?? err));
	}
	const cliTrustedPinOverrideRejected =
		cliTrustedPinOverrideRes.status !== 0 &&
		/--trusted-pin override is forbidden/.test(cliTrustedPinOverrideRes.stderr);

	const coherentOmissionAndRepinRejected =
		cohKnOmitRes.release_approved === false &&
		cohKnOmitRes.gates.independent_kernel_gate.status === "rejected" &&
		cohKnOmitRes.gates.independent_kernel_gate.errors.some((e) => e.includes("kernel_summary_pin_mismatch")) &&
		cohKnRepinRes.release_approved === false &&
		cohKnRepinRes.gates.host_closure_and_wasm_policy.errors.some((e) => e.includes("bundle_pin_mismatch_with_trusted_source")) &&
		cohKnRepinRes.gates.independent_kernel_gate.errors.some((e) => e.includes("kernel_summary_pin_mismatch")) &&
		cohRootRepinRes.release_approved === false &&
		cohRootRepinRes.gates.host_closure_and_wasm_policy.errors.some((e) => e.includes("bundle_pin_mismatch_with_trusted_source")) &&
		cohRootRepinRes.gates.independent_root_gate.errors.some((e) => e.includes("root_summary_pin_mismatch")) &&
		cohNshRepinRes.release_approved === false &&
		cohNshRepinRes.gates.host_closure_and_wasm_policy.errors.some((e) => e.includes("bundle_pin_mismatch_with_trusted_source")) &&
		cohNshRepinRes.gates.independent_nsh_gate.errors.some((e) => e.includes("nsh_summary_pin_mismatch")) &&
		cliTrustedPinOverrideRejected &&
		apiTrustedPinOverrideRejected;

	const kernelNoticesAndReportFilesNegOk =
		(legacyKernelNoNotRes === null || (
			legacyKernelNoNotRes.gates.independent_kernel_gate.status === "rejected" &&
			legacyKernelNoNotRes.gates.independent_kernel_gate.errors.some((e) => e.includes("missing_kernel_notices_evidence"))
		)) &&
		knProbRes.gates.independent_kernel_gate.status === "rejected" &&
		knProbRes.gates.independent_kernel_gate.errors.some((e) => e.includes("kernel_notices_problems_nonzero")) &&
		knOmitRes.gates.independent_kernel_gate.status === "rejected" &&
		knAlterRes.gates.independent_kernel_gate.status === "rejected" &&
		knExtraRes.gates.independent_kernel_gate.status === "rejected" &&
		knBadRfRes.gates.independent_kernel_gate.status === "rejected";

	const noLicBundle = path.join(tmpDir, "bundle_nolic");
	cpSync(bundleDir, noLicBundle, { recursive: true });
	rmSync(path.join(noLicBundle, "LICENSES", "ARMUSER-LICENSE.txt"));
	const missLic = evaluateReleaseGate({ bundleDir: noLicBundle, kernelGateDir, rootClosureDir, nshGateDir });

	const noNoticesBundle = path.join(tmpDir, "bundle_nonotices");
	cpSync(bundleDir, noNoticesBundle, { recursive: true });
	rmSync(path.join(noNoticesBundle, "NOTICES.txt"));
	const missNotices = evaluateReleaseGate({ bundleDir: noNoticesBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// ---- 3. Unknown-license / unlisted-file / hash-mismatch / SBOM-schema & abbreviation negatives ----
	phase("phase 3/7: unknown-license / hash-mismatch / official SBOM schema negatives");
	const unkKernelDir = path.join(tmpDir, "kernel_unknown_lic");
	cpSync(kernelGateDir, unkKernelDir, { recursive: true });
	const ksumUnk = JSON.parse(readFileSync(path.join(unkKernelDir, "summary.json"), "utf8"));
	ksumUnk.licenses["LicenseRef-Unknown-Custom"] = 1;
	writeFileSync(path.join(unkKernelDir, "summary.json"), JSON.stringify(ksumUnk, null, 2));
	const unkKernel = evaluateReleaseGate({ bundleDir, kernelGateDir: unkKernelDir, rootClosureDir, nshGateDir });

	const unkRootDir = path.join(tmpDir, "root_unknown_lic");
	cpSync(rootClosureDir, unkRootDir, { recursive: true });
	const rsumUnk = JSON.parse(readFileSync(path.join(unkRootDir, "summary.json"), "utf8"));
	rsumUnk.sh.licenses["UNKNOWN"] = 1;
	writeFileSync(path.join(unkRootDir, "summary.json"), JSON.stringify(rsumUnk, null, 2));
	const unkRoot = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: unkRootDir, nshGateDir });

	// Path-scoped allowlist negatives (Beerware and LicenseRef-gsb-crc32 must NOT be
	// globally allowed; each must be rejected on any source path not listed in
	// freebsd/kernel/license/scoped-allow.tsv or freebsd/root/scoped-allow.tsv).
	const globalScopedTokensRejected =
		typeof checkReportLicenseExpr("Beerware") === "string" &&
		checkReportLicenseExpr("Beerware").includes("unallowlisted license 'Beerware'") &&
		typeof checkReportLicenseExpr("LicenseRef-gsb-crc32") === "string" &&
		checkReportLicenseExpr("LicenseRef-gsb-crc32").includes("unallowlisted license 'LicenseRef-gsb-crc32'");

	const KERNEL_SCOPED_PATHS = new Set([
		"sys/dev/led/led.c",
		"sys/dev/md/md.c",
		"sys/kern/kern_tc.c",
		"sys/kern/subr_disk.c",
		"sys/sys/disk.h",
		"sys/sys/smp.h",
		"sys/sys/timepps.h",
		"sys/sys/timetc.h",
	]);
	const mutateKernelNoticesUnlisted = (name, token) => {
		const dst = path.join(tmpDir, name);
		cpSync(kernelGateDir, dst, { recursive: true });
		const tsvPath = path.join(dst, "notices.tsv");
		const lines = readFileSync(tsvPath, "utf8").split(/\r?\n/);
		let mutated = false;
		const outLines = lines.map((line, i) => {
			if (i === 0 || !line || mutated) return line;
			const cols = line.split("\t");
			if (cols.length === 6 && cols[2] !== "ship" && cols[2] !== "license-text" && !KERNEL_SCOPED_PATHS.has(cols[3])) {
				cols[5] = token;
				mutated = true;
				return cols.join("\t");
			}
			return line;
		});
		if (!mutated) throw new Error(`Failed to find unlisted kernel notice row for ${name}`);
		writeFileSync(tsvPath, outLines.join("\n"));
		return evaluateReleaseGate({ bundleDir, kernelGateDir: dst, rootClosureDir, nshGateDir });
	};
	const kScopedBeerwareUnlisted = mutateKernelNoticesUnlisted("kernel_unlisted_beerware", "Beerware");
	const kScopedCrc32Unlisted = mutateKernelNoticesUnlisted("kernel_unlisted_gsb_crc32", "LicenseRef-gsb-crc32");

	const ROOT_SCOPED_PATHS = new Set([
		"sys/sys/disk.h",
		"sys/libkern/gsb_crc32.c",
	]);
	const mutateRootNoticesUnlisted = (name, token) => {
		const dst = path.join(tmpDir, name);
		cpSync(rootClosureDir, dst, { recursive: true });
		const tsvPath = path.join(dst, "notices.tsv");
		const lines = readFileSync(tsvPath, "utf8").split(/\r?\n/);
		let mutated = false;
		const outLines = lines.map((line, i) => {
			if (i === 0 || !line || mutated) return line;
			const cols = line.split("\t");
			if (cols.length === 7 && cols[2] !== "license-text" && !ROOT_SCOPED_PATHS.has(cols[3])) {
				cols[5] = token;
				mutated = true;
				return cols.join("\t");
			}
			return line;
		});
		if (!mutated) throw new Error(`Failed to find unlisted root notice row for ${name}`);
		writeFileSync(tsvPath, outLines.join("\n"));
		return evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: dst, nshGateDir });
	};
	const rScopedCrc32Unlisted = mutateRootNoticesUnlisted("root_unlisted_gsb_crc32", "LicenseRef-gsb-crc32");
	const rScopedBeerwareUnlisted = mutateRootNoticesUnlisted("root_unlisted_beerware", "Beerware");

	const scopedAllowUnlistedRejected =
		globalScopedTokensRejected &&
		kScopedBeerwareUnlisted.gates.independent_kernel_gate.status === "rejected" &&
		kScopedBeerwareUnlisted.gates.independent_kernel_gate.errors.some((e) => e.includes("kernel notices.tsv audit") && e.includes("unallowlisted license 'Beerware'")) &&
		kScopedCrc32Unlisted.gates.independent_kernel_gate.status === "rejected" &&
		kScopedCrc32Unlisted.gates.independent_kernel_gate.errors.some((e) => e.includes("kernel notices.tsv audit") && e.includes("unallowlisted license 'LicenseRef-gsb-crc32'")) &&
		rScopedCrc32Unlisted.gates.independent_root_gate.status === "rejected" &&
		rScopedCrc32Unlisted.gates.independent_root_gate.errors.some((e) => e.includes("root notices.tsv audit") && e.includes("unallowlisted license 'LicenseRef-gsb-crc32'")) &&
		rScopedBeerwareUnlisted.gates.independent_root_gate.status === "rejected" &&
		rScopedBeerwareUnlisted.gates.independent_root_gate.errors.some((e) => e.includes("root notices.tsv audit") && e.includes("unallowlisted license 'Beerware'"));

	const badKernelHashDir = path.join(tmpDir, "kernel_bad_hash");
	cpSync(kernelGateDir, badKernelHashDir, { recursive: true });
	const ksumBad = JSON.parse(readFileSync(path.join(badKernelHashDir, "summary.json"), "utf8"));
	ksumBad.kernel32_sha256 = "0".repeat(64);
	writeFileSync(path.join(badKernelHashDir, "summary.json"), JSON.stringify(ksumBad, null, 2));
	const badKernelHash = evaluateReleaseGate({ bundleDir, kernelGateDir: badKernelHashDir, rootClosureDir, nshGateDir });

	const badRootHashDir = path.join(tmpDir, "root_bad_hash");
	cpSync(rootClosureDir, badRootHashDir, { recursive: true });
	const rsumBad = JSON.parse(readFileSync(path.join(badRootHashDir, "summary.json"), "utf8"));
	rsumBad["root-tar"].sha256 = "1".repeat(64);
	writeFileSync(path.join(badRootHashDir, "summary.json"), JSON.stringify(rsumBad, null, 2));
	const badRootHash = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: badRootHashDir, nshGateDir });

	const planBundle = path.join(tmpDir, "bundle_plan");
	cpSync(bundleDir, planBundle, { recursive: true });
	writeFileSync(path.join(planBundle, "PLAN.md"), "# forbidden\n");
	const planRes = evaluateReleaseGate({ bundleDir: planBundle, kernelGateDir, rootClosureDir, nshGateDir });

	const badSbomBundle = path.join(tmpDir, "bundle_badsbom");
	cpSync(bundleDir, badSbomBundle, { recursive: true });
	const spdxTamper = JSON.parse(readFileSync(path.join(badSbomBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxTamper.files[0].checksums.find((c) => c.algorithm === "SHA256").checksumValue = "f".repeat(64);
	writeFileSync(path.join(badSbomBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxTamper, null, 2));
	const badSbomHash = evaluateReleaseGate({ bundleDir: badSbomBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// Abbreviated kernel license (omitting BSD-4-Clause / Beerware) -> MUST be rejected!
	const abbrevSbomBundle = path.join(tmpDir, "bundle_abbrev_sbom");
	cpSync(bundleDir, abbrevSbomBundle, { recursive: true });
	const spdxAbbrev = JSON.parse(readFileSync(path.join(abbrevSbomBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxAbbrev.packages.find((p) => p.name === "freebsd-wasm-kernel").licenseConcluded = "BSD-2-Clause AND BSD-3-Clause AND MIT";
	writeFileSync(path.join(abbrevSbomBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxAbbrev, null, 2));
	const abbrevSbomRes = evaluateReleaseGate({ bundleDir: abbrevSbomBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// NOASSERTION on passed root component -> MUST be rejected!
	const noAssertSbomBundle = path.join(tmpDir, "bundle_noassert_root");
	cpSync(bundleDir, noAssertSbomBundle, { recursive: true });
	const spdxNoAssert = JSON.parse(readFileSync(path.join(noAssertSbomBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxNoAssert.packages.find((p) => p.name === "freebsd-15.2-stock-root").licenseConcluded = "NOASSERTION";
	writeFileSync(path.join(noAssertSbomBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxNoAssert, null, 2));
	const noAssertRootRes = evaluateReleaseGate({ bundleDir: noAssertSbomBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// Official schema violation negatives:
	//   - SPDX 2.3.1 rejects fractional seconds in creationInfo.created
	//   - CycloneDX 1.5 rejects unknown additional property on root BOM object
	const badSchemaBundle = path.join(tmpDir, "bundle_bad_schema");
	cpSync(bundleDir, badSchemaBundle, { recursive: true });
	const spdxBadDate = JSON.parse(readFileSync(path.join(badSchemaBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxBadDate.creationInfo.created = "2026-12-04T04:08:00.000Z";
	writeFileSync(path.join(badSchemaBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxBadDate, null, 2));
	const cdxBadProp = JSON.parse(readFileSync(path.join(badSchemaBundle, "sbom", "cyclonedx-1.5.json"), "utf8"));
	cdxBadProp.nonExistentField = true;
	writeFileSync(path.join(badSchemaBundle, "sbom", "cyclonedx-1.5.json"), JSON.stringify(cdxBadProp, null, 2));
	const badSchemaRes = evaluateReleaseGate({ bundleDir: badSchemaBundle, kernelGateDir, rootClosureDir, nshGateDir });
	const officialSchemaNegRejected = badSchemaRes.gates.sbom_spdx_and_cyclonedx.status === "rejected" &&
		badSchemaRes.gates.sbom_spdx_and_cyclonedx.errors.some((e) => e.includes("SPDX 2.3.1 official schema error")) &&
		badSchemaRes.gates.sbom_spdx_and_cyclonedx.errors.some((e) => e.includes("CycloneDX 1.5 official schema error"));

	const unmarkedDir = path.join(tmpDir, "unmarked_caller");
	mkdirSync(unmarkedDir, { recursive: true });
	writeFileSync(path.join(unmarkedDir, "keep.txt"), "do-not-delete\n");
	const unmarkedRes = spawnSync(process.execPath, [
		path.join(HERE, "build_release_candidate.mjs"),
		"--out", unmarkedDir,
	], { encoding: "utf8", timeout: 15000 });
	if (unmarkedRes.error) throw unmarkedRes.error;
	const unmarkedRefused = unmarkedRes.status !== 0 &&
		existsSync(path.join(unmarkedDir, "keep.txt")) &&
		readFileSync(path.join(unmarkedDir, "keep.txt"), "utf8") === "do-not-delete\n";

	// ---- 4. Tar security audit negatives (duplicate names, symlinks, dangling hardlinks) ----
	phase("phase 4/7: ustar tar security & GPL-family negatives");
	const dupTarAudit = auditUstarArchive(buildMiniTar([
		{ name: "sbin/init", typeflag: "0", data: "ELF1" },
		{ name: "sbin/init", typeflag: "0", data: "ELF2" },
	]));
	const symTarAudit = auditUstarArchive(buildMiniTar([
		{ name: "sbin/init", typeflag: "0", data: "ELF1" },
		{ name: "sbin/halt", typeflag: "2", linkname: "/sbin/reboot" },
	]));
	const badHardlinkTarAudit = auditUstarArchive(buildMiniTar([
		{ name: "sbin/init", typeflag: "0", data: "ELF1" },
		{ name: "sbin/halt", typeflag: "1", linkname: "sbin/nonexistent" },
	]));
	const escapeHardlinkTarAudit = auditUstarArchive(buildMiniTar([
		{ name: "sbin/init", typeflag: "0", data: "ELF1" },
		{ name: "sbin/halt", typeflag: "1", linkname: "../../etc/passwd" },
	]));

	// Strict SPDX grammar negatives (balanced parens, valid WITH exception RHS, nested AND/OR preservation,
	// AND canonical LicenseRef-BSD-4.3TAHOE preserved without double-prefixing).
	const spdxGrammarStrictOk =
		checkReportLicenseExpr("(MIT") !== null &&
		checkReportLicenseExpr("MIT)") !== null &&
		checkReportLicenseExpr("MIT WITH MIT") !== null &&
		checkReportLicenseExpr("MIT AND") !== null &&
		checkReportLicenseExpr("MIT WITH Unallowlisted-Exception") !== null &&
		checkReportLicenseExpr("Apache-2.0 WITH LLVM-exception") === null &&
		checkReportLicenseExpr("BSD-4.3TAHOE") === null &&
		checkReportLicenseExpr("LicenseRef-BSD-4.3TAHOE") === null &&
		deriveCanonicalSpdxFromReportLicenses([{ "LicenseRef-BSD-4.3TAHOE": 1 }]).spdx_expression === "LicenseRef-BSD-4.3TAHOE" &&
		deriveCanonicalSpdxFromReportLicenses([{ "(MIT AND BSD-2-Clause) OR Apache-2.0": 1 }]).spdx_expression === "((BSD-2-Clause AND MIT) OR Apache-2.0)";

	// ---- 5. GPL-family negatives across kernel, root, host JS, SPDX, CycloneDX, NSH ----
	const gplKernelDir = path.join(tmpDir, "kernel_gpl_lic");
	cpSync(kernelGateDir, gplKernelDir, { recursive: true });
	const ksumGpl = JSON.parse(readFileSync(path.join(gplKernelDir, "summary.json"), "utf8"));
	ksumGpl.licenses["GPL-2.0-only"] = 1;
	writeFileSync(path.join(gplKernelDir, "summary.json"), JSON.stringify(ksumGpl, null, 2));
	const gplKernel = evaluateReleaseGate({ bundleDir, kernelGateDir: gplKernelDir, rootClosureDir, nshGateDir });

	const gplRootDir = path.join(tmpDir, "root_gpl_lic");
	cpSync(rootClosureDir, gplRootDir, { recursive: true });
	const rsumGpl = JSON.parse(readFileSync(path.join(gplRootDir, "summary.json"), "utf8"));
	rsumGpl.init.licenses["LGPL-2.1-or-later"] = 1;
	writeFileSync(path.join(gplRootDir, "summary.json"), JSON.stringify(rsumGpl, null, 2));
	const gplRoot = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir: gplRootDir, nshGateDir });

	const gplHostBundle = path.join(tmpDir, "bundle_gpl_host");
	cpSync(bundleDir, gplHostBundle, { recursive: true });
	const ktsPath = path.join(gplHostBundle, "js", "core", "kernel.ts");
	writeFileSync(ktsPath, readFileSync(ktsPath, "utf8").replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: MIT OR GPL-2.0-only"));
	const gplHost = evaluateReleaseGate({ bundleDir: gplHostBundle, kernelGateDir, rootClosureDir, nshGateDir });

	const gplSpdxBundle = path.join(tmpDir, "bundle_gpl_spdx");
	cpSync(bundleDir, gplSpdxBundle, { recursive: true });
	const spdxGpl = JSON.parse(readFileSync(path.join(gplSpdxBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxGpl.packages[1].licenseDeclared = "GPL-3.0-only";
	writeFileSync(path.join(gplSpdxBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxGpl, null, 2));
	const gplSpdx = evaluateReleaseGate({ bundleDir: gplSpdxBundle, kernelGateDir, rootClosureDir, nshGateDir });

	const gplCdxBundle = path.join(tmpDir, "bundle_gpl_cdx");
	cpSync(bundleDir, gplCdxBundle, { recursive: true });
	const cdxGpl = JSON.parse(readFileSync(path.join(gplCdxBundle, "sbom", "cyclonedx-1.5.json"), "utf8"));
	cdxGpl.components[0].licenses = [{ expression: "AGPL-3.0-only" }];
	writeFileSync(path.join(gplCdxBundle, "sbom", "cyclonedx-1.5.json"), JSON.stringify(cdxGpl, null, 2));
	const gplCdx = evaluateReleaseGate({ bundleDir: gplCdxBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// NSH-only allowlist (Unicode-3.0 / Zlib) MUST NOT leak into kernel/root gates!
	const nshOnlyInKernelDir = path.join(tmpDir, "kernel_nsh_only_lic");
	cpSync(kernelGateDir, nshOnlyInKernelDir, { recursive: true });
	const ksumNshOnly = JSON.parse(readFileSync(path.join(nshOnlyInKernelDir, "summary.json"), "utf8"));
	ksumNshOnly.licenses["Unicode-3.0"] = 1;
	writeFileSync(path.join(nshOnlyInKernelDir, "summary.json"), JSON.stringify(ksumNshOnly, null, 2));
	const nshOnlyInKernel = evaluateReleaseGate({ bundleDir, kernelGateDir: nshOnlyInKernelDir, rootClosureDir, nshGateDir });

	// Old vetoed published-page NSH gate MUST fail closed (exit 1 / rejected)!
	const legacyNshRejected = existsSync(path.join(legacyVetoedNshGateDir, "summary.json"))
		? evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: legacyVetoedNshGateDir })
		: null;

	// Missing bundled NSH transitive notice file -> MUST reject independent_nsh_gate!
	const missNshNoticeBundle = path.join(tmpDir, "bundle_miss_nsh_notice");
	cpSync(bundleDir, missNshNoticeBundle, { recursive: true });
	rmSync(path.join(missNshNoticeBundle, "LICENSES", "nsh-notices", "foldhash-0.2.0", "LICENSE"));
	const missNshNoticeRes = evaluateReleaseGate({ bundleDir: missNshNoticeBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// Tampered bundled NSH transitive notice byte -> MUST reject independent_nsh_gate!
	const tamperNshNoticeBundle = path.join(tmpDir, "bundle_tamper_nsh_notice");
	cpSync(bundleDir, tamperNshNoticeBundle, { recursive: true });
	writeFileSync(path.join(tamperNshNoticeBundle, "LICENSES", "nsh-notices", "foldhash-0.2.0", "LICENSE"), "TAMPERED\n");
	const tamperNshNoticeRes = evaluateReleaseGate({ bundleDir: tamperNshNoticeBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// summary.report_files negative: if summary.json provides report_files, tampering any file
	// listed in report_files MUST reject independent_nsh_gate!
	const rfNshGateDir = path.join(tmpDir, "nsh_report_files_tamper");
	cpSync(nshGateDir, rfNshGateDir, { recursive: true });
	const nsumRf = JSON.parse(readFileSync(path.join(rfNshGateDir, "summary.json"), "utf8"));
	const rfMap = {};
	for (const rel of walkBundleFiles(rfNshGateDir).files) {
		if (rel === "summary.json") continue;
		rfMap[rel] = sha256Hex(readFileSync(path.join(rfNshGateDir, rel)));
	}
	rfMap["notices/foldhash-0.2.0/LICENSE"] = "0".repeat(64);
	nsumRf.report_files = rfMap;
	writeFileSync(path.join(rfNshGateDir, "summary.json"), JSON.stringify(nsumRf, null, 2));
	const badReportFilesRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: rfNshGateDir });

	// Mandatory report_files and exact PIN binding of the NSH report: each MUST reject for its reason.
	const nshErr = (res, re) => res.gates.independent_nsh_gate.status === "rejected" && res.gates.independent_nsh_gate.errors.some((e) => re.test(e));
	//   a. report_files removed from summary.json
	const noRfNshGateDir = path.join(tmpDir, "nsh_no_report_files");
	cpSync(nshGateDir, noRfNshGateDir, { recursive: true });
	const nsumNoRf = JSON.parse(readFileSync(path.join(noRfNshGateDir, "summary.json"), "utf8"));
	delete nsumNoRf.report_files;
	writeFileSync(path.join(noRfNshGateDir, "summary.json"), JSON.stringify(nsumNoRf, null, 1) + "\n");
	const noRfNshRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: noRfNshGateDir });
	//   b. a forged election in choices.tsv with report_files rewritten to match
	const forgedNshGateDir = path.join(tmpDir, "nsh_forged_election");
	cpSync(nshGateDir, forgedNshGateDir, { recursive: true });
	const chLines = readFileSync(path.join(forgedNshGateDir, "choices.tsv"), "utf8").split("\n");
	const chCols = chLines[1].split("\t");
	chCols[3] = "FORGED";
	chLines[1] = chCols.join("\t");
	writeFileSync(path.join(forgedNshGateDir, "choices.tsv"), chLines.join("\n"));
	const nsumForged = JSON.parse(readFileSync(path.join(forgedNshGateDir, "summary.json"), "utf8"));
	nsumForged.report_files["choices.tsv"] = sha256Hex(readFileSync(path.join(forgedNshGateDir, "choices.tsv")));
	writeFileSync(path.join(forgedNshGateDir, "summary.json"), JSON.stringify(nsumForged, null, 1) + "\n");
	const forgedNshRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: forgedNshGateDir });
	//   c. summary.json re-serialized, same content
	const reserNshGateDir = path.join(tmpDir, "nsh_summary_reserialized");
	cpSync(nshGateDir, reserNshGateDir, { recursive: true });
	writeFileSync(path.join(reserNshGateDir, "summary.json"), JSON.stringify(JSON.parse(readFileSync(path.join(reserNshGateDir, "summary.json"), "utf8"))));
	const reserNshRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: reserNshGateDir });
	//   d. the previous report (no report_files, summary a16e66ee...)
	const oldNshRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: path.join(ROOT, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate") });
	const nshReportBindingNegatives = nshErr(noRfNshRes, /missing_nsh_report_files/) && nshErr(noRfNshRes, /nsh_summary_pin_mismatch/) &&
		nshErr(forgedNshRes, /nsh_summary_pin_mismatch/) && !forgedNshRes.release_approved &&
		nshErr(reserNshRes, /nsh_summary_pin_mismatch/) &&
		nshErr(oldNshRes, /missing_nsh_report_files/) && nshErr(oldNshRes, /nsh_summary_pin_mismatch/);

	// Mutated NSH gate packages.tsv (elected column 5 -> GPL-3.0-only) -> MUST reject!
	const gplNshPkgGateDir = path.join(tmpDir, "nsh_gpl_pkg_gate");
	cpSync(nshGateDir, gplNshPkgGateDir, { recursive: true });
	const pkgLines = readFileSync(path.join(gplNshPkgGateDir, "packages.tsv"), "utf8").split(/\r?\n/);
	const mutatedPkgLines = pkgLines.map((line, i) => {
		if (i === 0 || !line) return line;
		const cols = line.split("\t");
		if (cols[0] === "foldhash") cols[4] = "GPL-3.0-only";
		return cols.join("\t");
	});
	writeFileSync(path.join(gplNshPkgGateDir, "packages.tsv"), mutatedPkgLines.join("\n"));
	const gplNshPkgRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: gplNshPkgGateDir });

	// Mutated NSH gate files.tsv with GPL-2.0-only -> MUST reject!
	const gplNshFileGateDir = path.join(tmpDir, "nsh_gpl_file_gate");
	cpSync(nshGateDir, gplNshFileGateDir, { recursive: true });
	const filesTsvOrig = readFileSync(path.join(gplNshFileGateDir, "files.tsv"), "utf8");
	writeFileSync(path.join(gplNshFileGateDir, "files.tsv"), filesTsvOrig.replace("the app (its SPDX line)", "GPL-2.0-only"));
	const gplNshFileRes = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: gplNshFileGateDir });

	// Mutated SBOM nsh-web-minimal to NOASSERTION when NSH gate passes -> MUST reject!
	const noAssertNshBundle = path.join(tmpDir, "bundle_noassert_nsh");
	cpSync(bundleDir, noAssertNshBundle, { recursive: true });
	const spdxNoAssertNsh = JSON.parse(readFileSync(path.join(noAssertNshBundle, "sbom", "spdx-2.3.json"), "utf8"));
	spdxNoAssertNsh.packages.find((p) => p.name === "nsh-web-minimal").licenseConcluded = "NOASSERTION";
	writeFileSync(path.join(noAssertNshBundle, "sbom", "spdx-2.3.json"), JSON.stringify(spdxNoAssertNsh, null, 2));
	const noAssertNshRes = evaluateReleaseGate({ bundleDir: noAssertNshBundle, kernelGateDir, rootClosureDir, nshGateDir });

	// Wrong NSH runtime sha256 in summary.json -> MUST reject!
	const wrongNshRuntimeDir = path.join(tmpDir, "nsh_wrong_runtime");
	cpSync(nshGateDir, wrongNshRuntimeDir, { recursive: true });
	const nsumWrongRt = JSON.parse(readFileSync(path.join(wrongNshRuntimeDir, "summary.json"), "utf8"));
	nsumWrongRt.runtime.sha256 = "9".repeat(64);
	writeFileSync(path.join(wrongNshRuntimeDir, "summary.json"), JSON.stringify(nsumWrongRt, null, 2));
	const synWrongRuntime = evaluateReleaseGate({ bundleDir, kernelGateDir, rootClosureDir, nshGateDir: wrongNshRuntimeDir });

	// ---- 6. Truly isolated standalone cold smokes (bundle copied outside git repo) ----
	phase("phase 5/7: staging isolated copy outside repo");
	const isolatedBundle = path.join(tmpDir, "isolated_release_candidate");
	cpSync(bundleDir, isolatedBundle, { recursive: true });
	rmSync(path.join(isolatedBundle, ".fbsd-release-candidate-owned"), { force: true });

	phase("phase 6/7: standalone isolated Node cold smoke (timeout 35s)");
	const nodeSmoke = spawnSync(process.execPath, [path.join(isolatedBundle, "bin", "run_node.mjs"), "--smoke"], {
		cwd: isolatedBundle,
		encoding: "utf8",
		timeout: 35000,
	});
	const nodeSmokeJson = nodeSmoke.status === 0 ? JSON.parse(nodeSmoke.stdout) : { exit: nodeSmoke.status, stdout: nodeSmoke.stdout, stderr: nodeSmoke.stderr, error: nodeSmoke.error?.message };

	phase("phase 7/7: standalone isolated Headless Chromium NSH cold smoke (timeout 45s)");
	const browserSmoke = spawnSync(process.execPath, [path.join(isolatedBundle, "bin", "smoke_browser.mjs")], {
		cwd: isolatedBundle,
		encoding: "utf8",
		timeout: 45000,
	});
	const browserSmokeJson = browserSmoke.status === 0 ? JSON.parse(browserSmoke.stdout) : { exit: browserSmoke.status, stdout: browserSmoke.stdout, stderr: browserSmoke.stderr, error: browserSmoke.error?.message };
	phase("done: writing JSON report");

	// Kernel derivation negatives (only meaningful when PIN.json pins kernel_gate.derivation).
	const trustedPinForDeriv = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));
	let derivationNegativesOk = true;
	const derivationCases = {};
	if (trustedPinForDeriv.kernel_gate?.derivation) {
		const kErr = (r) => r.gates.independent_kernel_gate.errors ?? [];
		const missDeriv = evaluateReleaseGate({ bundleDir, kernelGateDir, kernelDerivationDir: null, rootClosureDir, nshGateDir });
		derivationCases.missing = !missDeriv.release_approved && kErr(missDeriv).some((e) => e.startsWith("missing_kernel_derivation"));
		const cohDerivDir = path.join(tmpDir, "coherent_forged_derivation");
		cpSync(kernelDerivationDir, cohDerivDir, { recursive: true });
		const dj = JSON.parse(readFileSync(path.join(cohDerivDir, "derivation.json"), "utf8"));
		dj.removed_bytes += 1;
		writeFileSync(path.join(cohDerivDir, "derivation.json"), JSON.stringify(dj, null, 1) + "\n");
		const ds = JSON.parse(readFileSync(path.join(cohDerivDir, "summary.json"), "utf8"));
		ds.report_files = { "derivation.json": sha256Hex(readFileSync(path.join(cohDerivDir, "derivation.json"))) };
		writeFileSync(path.join(cohDerivDir, "summary.json"), JSON.stringify(ds, null, 1) + "\n");
		const cohDeriv = evaluateReleaseGate({ bundleDir, kernelGateDir, kernelDerivationDir: cohDerivDir, rootClosureDir, nshGateDir });
		derivationCases.coherent_forgery = !cohDeriv.release_approved && kErr(cohDeriv).some((e) => e.startsWith("kernel_derivation_summary_pin_mismatch"));
		const extraDerivDir = path.join(tmpDir, "extra_file_derivation");
		cpSync(kernelDerivationDir, extraDerivDir, { recursive: true });
		writeFileSync(path.join(extraDerivDir, "extra.txt"), "x\n");
		const extraDeriv = evaluateReleaseGate({ bundleDir, kernelGateDir, kernelDerivationDir: extraDerivDir, rootClosureDir, nshGateDir });
		derivationCases.unbound_file = !extraDeriv.release_approved && kErr(extraDeriv).some((e) => e.includes("report_files does not bind exactly"));
		const unstrippedBundle = path.join(tmpDir, "unstripped_kernel_bundle");
		cpSync(bundleDir, unstrippedBundle, { recursive: true });
		const origKernel = process.env.FBSD_ORIGINAL_KERNEL32;
		if (origKernel && existsSync(origKernel)) {
			cpSync(origKernel, path.join(unstrippedBundle, "kernel32.wasm"));
			const unstripped = evaluateReleaseGate({ bundleDir: unstrippedBundle, kernelGateDir, rootClosureDir, nshGateDir });
			derivationCases.unstripped_kernel = !unstripped.release_approved && kErr(unstripped).some((e) => e.includes("!= trusted PIN kernel_gate.derivation.derived_sha256"));
		} else {
			derivationCases.unstripped_kernel = false;
		}
		derivationNegativesOk = Object.values(derivationCases).every(Boolean);
	}

	const checks = {
		kernel_derivation_negatives_reject: derivationNegativesOk,
		live_gate_cli_passes_7_of_7_exit_0: gateCli.status === 0 && liveGate.release_approved === true && liveGate.release_compliance_gate === "approved" && liveGate.failed_gates.length === 0,
		shipped_gate_report_matches_live_and_lucent_notice_shipped: shippedMatchesLiveGate,
		live_allowlist_and_hygiene_pass: liveGate.gates.bundle_allowlist_and_hygiene.status === "pass",
		live_host_closure_and_wasm_policy_pass: liveGate.gates.host_closure_and_wasm_policy.status === "pass" && liveGate.gates.host_closure_and_wasm_policy.host_contract_valid === true,
		live_bundled_licenses_and_notices_pass: liveGate.gates.bundled_licenses_and_notices.status === "pass",
		live_sbom_official_schema_and_dynamic_grants_pass: liveGate.gates.sbom_spdx_and_cyclonedx.status === "pass" && sbomDynamicGrantsExact,
		neg_official_sbom_schema_violations_rejected: officialSchemaNegRejected,
		neg_spdx_grammar_unbalanced_and_invalid_with_rejected: spdxGrammarStrictOk,
		live_independent_kernel_gate_and_digests_pass: liveGate.gates.independent_kernel_gate.status === "pass" && liveGate.gates.independent_kernel_gate.vetoes === 0 && liveGate.gates.independent_kernel_gate.kernel_notices_verified === true && liveGate.gates.independent_kernel_gate.notices_schema === "kernel-notices/1" && liveGate.gates.independent_kernel_gate.notices_problems === 0 && liveGate.gates.independent_kernel_gate.notices_verified === EXPECTED_KERNEL_NOTICE_COUNT && liveGate.gates.independent_kernel_gate.report_files_verified > 0 && Boolean(liveGate.gates.independent_kernel_gate.report_digests?.summary_json_sha256),
		neg_kernel_notices_missing_omitted_altered_extra_problems_and_report_files_rejected: kernelNoticesAndReportFilesNegOk,
		neg_coherent_omission_and_repinned_bundle_pin_rejected: coherentOmissionAndRepinRejected,
		live_independent_root_gate_tar_binding_and_notices_pass: liveGate.gates.independent_root_gate.status === "pass" && liveGate.gates.independent_root_gate.final_elf_binding_verified === true && liveGate.gates.independent_root_gate.root_notices_verified === true && liveGate.gates.independent_root_gate.notices_schema === "root-notices/1" && liveGate.gates.independent_root_gate.notices_problems === 0 && expectedRootCounts !== null && liveGate.gates.independent_root_gate.notices_verified === expectedRootCounts.notices && liveGate.gates.independent_root_gate.report_files_verified === expectedRootCounts.report_files && liveGate.gates.independent_root_gate.closure_vetoes === 0 && liveGate.gates.independent_root_gate.tar_problems === 0 && liveGate.gates.independent_root_gate.programs_verified.includes("reroot_seed"),
		neg_untyped_root_records_and_notices_problems_rejected: typedRootRecordAndProblemsNegOk,
		neg_root_repo_record_gpl_outside_and_altered_rejected: repoRecordNegOk,
		neg_root_notices_missing_omitted_altered_extra_and_tampered_rejected: rootNoticesAndHashContractOk,
		live_independent_nsh_terminal_page_gate_pass: liveGate.gates.independent_nsh_gate.status === "pass" && liveGate.gates.independent_nsh_gate.vetoes === 0 && liveGate.gates.independent_nsh_gate.features === "terminal-page" && liveGate.gates.independent_nsh_gate.nsh_file_count === 108 && liveGate.gates.independent_nsh_gate.packages_verified === 146 && liveGate.gates.independent_nsh_gate.notices_verified === 290 && liveGate.gates.independent_nsh_gate.unattributed_bundle_files === 0,
		neg_legacy_vetoed_published_page_nsh_gate_rejected: legacyNshRejected !== null && legacyNshRejected.release_approved === false && legacyNshRejected.gates.independent_nsh_gate.status === "rejected",
		neg_nsh_report_files_mandatory_and_summary_pin_exact: nshReportBindingNegatives,
		neg_missing_and_tampered_bundled_nsh_notice_rejected: missNshNoticeRes.gates.independent_nsh_gate.status === "rejected" && tamperNshNoticeRes.gates.independent_nsh_gate.status === "rejected" && badReportFilesRes.gates.independent_nsh_gate.status === "rejected",
		neg_nsh_only_license_in_kernel_rejected: nshOnlyInKernel.gates.independent_kernel_gate.status === "rejected",
		neg_missing_kernel_root_nsh_gates_rejected: missKernel.gates.independent_kernel_gate.status === "rejected" && missRoot.gates.independent_root_gate.status === "rejected" && missNsh.gates.independent_nsh_gate.status === "rejected",
		neg_missing_root_tar_binding_rejected: missRootTar.gates.independent_root_gate.status === "rejected",
		neg_missing_license_and_notices_rejected: missLic.gates.bundled_licenses_and_notices.status === "rejected" && missNotices.gates.bundled_licenses_and_notices.status === "rejected",
		neg_unknown_license_in_kernel_and_root_rejected: unkKernel.gates.independent_kernel_gate.status === "rejected" && unkRoot.gates.independent_root_gate.status === "rejected",
		neg_scoped_allow_unlisted_paths_rejected: scopedAllowUnlistedRejected,
		neg_mismatched_kernel_root_nsh_hashes_rejected: badKernelHash.gates.independent_kernel_gate.status === "rejected" && badRootHash.gates.independent_root_gate.status === "rejected" && synWrongRuntime.gates.independent_nsh_gate.status === "rejected",
		neg_injected_plan_md_and_tampered_sbom_rejected: planRes.gates.bundle_allowlist_and_hygiene.status === "rejected" && badSbomHash.gates.sbom_spdx_and_cyclonedx.status === "rejected",
		neg_abbreviated_sbom_and_noassertion_on_passed_rejected: abbrevSbomRes.gates.sbom_spdx_and_cyclonedx.status === "rejected" && noAssertRootRes.gates.sbom_spdx_and_cyclonedx.status === "rejected" && noAssertNshRes.gates.sbom_spdx_and_cyclonedx.status === "rejected",
		neg_tar_duplicate_symlink_and_bad_hardlink_rejected: dupTarAudit.errors.some((e) => e.includes("duplicate")) && symTarAudit.errors.some((e) => e.includes("symlink")) && badHardlinkTarAudit.errors.some((e) => e.includes("hardlink")) && escapeHardlinkTarAudit.errors.some((e) => e.includes("traversal")),
		neg_unmarked_out_dir_refused: unmarkedRefused,
		neg_gpl_in_kernel_root_host_spdx_cdx_nsh_all_rejected: gplKernel.gates.independent_kernel_gate.status === "rejected" && gplRoot.gates.independent_root_gate.status === "rejected" && gplHost.gates.host_closure_and_wasm_policy.status === "rejected" && gplSpdx.gates.sbom_spdx_and_cyclonedx.status === "rejected" && gplCdx.gates.sbom_spdx_and_cyclonedx.status === "rejected" && gplNshFileRes.gates.independent_nsh_gate.status === "rejected" && gplNshPkgRes.gates.independent_nsh_gate.status === "rejected",
		standalone_isolated_node_cold_smoke_pass: nodeSmoke.status === 0 && nodeSmokeJson.passed === true,
		standalone_isolated_nsh_browser_cold_smoke_pass: browserSmoke.status === 0 && browserSmokeJson.passed === true,
	};
	const passed = Object.values(checks).every(Boolean);

	const report = {
		runner: "release-candidate-package-verification",
		bundle_dir: bundleDir,
		kernel32_sha256: liveGate.kernel32_sha256,
		initrd_sha256: liveGate.initrd_sha256,
		nsh_tree_sha256: liveGate.nsh_tree_sha256,
		live_release_approved: liveGate.release_approved,
		kernel_derivation_cases: derivationCases,
		live_release_compliance_gate: liveGate.release_compliance_gate,
		live_failed_gates: liveGate.failed_gates,
		live_gate_statuses: Object.fromEntries(Object.entries(liveGate.gates).map(([k, v]) => [k, v.status])),
		derived_kernel_spdx: liveGate.gates.sbom_spdx_and_cyclonedx.derived_kernel_spdx,
		derived_root_spdx: liveGate.gates.sbom_spdx_and_cyclonedx.derived_root_spdx,
		derived_nsh_spdx: liveGate.gates.sbom_spdx_and_cyclonedx.derived_nsh_spdx,
		derived_bundle_spdx: liveGate.gates.sbom_spdx_and_cyclonedx.derived_bundle_spdx,
		nsh_gate_summary: {
			features: liveGate.gates.independent_nsh_gate.features,
			runtime_sha256: liveGate.gates.independent_nsh_gate.runtime_sha256,
			nsh_file_count: liveGate.gates.independent_nsh_gate.nsh_file_count,
			packages_verified: liveGate.gates.independent_nsh_gate.packages_verified,
			notices_verified: liveGate.gates.independent_nsh_gate.notices_verified,
			vetoes: liveGate.gates.independent_nsh_gate.vetoes,
		},
		standalone_node_smoke: nodeSmokeJson,
		standalone_browser_smoke: browserSmokeJson,
		checks,
		passed,
	};
	writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify(report, null, 2));
	if (!passed) process.exit(1);
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}
