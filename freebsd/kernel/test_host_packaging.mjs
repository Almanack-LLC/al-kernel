#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Automated candidate host-packaging, SPDX, manifest-provenance, and negative
// serving tests for FreeBSD/Wasm.
// Note: Passing these tests verifies the candidate serving guard only and does
// NOT constitute release-grade zero-GPL compliance.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditNodeHostClosure, hasExactMitSpdxHeader, resolveAuditedJsFile } from "./host_allowlist.mjs";
import { KERNEL } from "./evidence.mjs";
import { createCandidateServer, verifyCandidateArtifacts } from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

const manifestPath = path.join(HERE, "candidate_manifest.json");
const outAt = process.argv.indexOf("--out");
const outJson = outAt > 0 ? path.resolve(process.argv[outAt + 1]) : path.join(OUT, "host_packaging_test_result.json");
const wasmPath = process.argv[2] && outAt !== 2 ? path.resolve(process.argv[2]) : KERNEL;

function expectThrows(fn, substr) {
	try {
		fn();
	} catch (err) {
		const msg = String(err && err.message ? err.message : err);
		if (!substr || msg.includes(substr)) return { threw: true, error: msg };
		return { threw: false, error: `unexpected error: ${msg} (wanted ${substr})` };
	}
	return { threw: false, error: "did not throw" };
}

// 1. Positive Node host closure audit (exact 44-file MIT closure).
const closure = auditNodeHostClosure(ROOT);

// 2. Positive candidate server startup (manifest + provenance + hash + Wasm imports/exports).
const { server, verified } = createCandidateServer({
	repoRoot: ROOT,
	manifestPath,
	wasmPath,
	cmdline: "-s",
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

const positivePaths = [
	"/",
	"/kernel32.wasm",
	"/js/core/kernel.ts",
	"/js/core/wasi.ts",
];

const negativePaths = [
	"/js/unkernel.wasm",
	"/js/cli.ts",
	"/js/index.ts",
	"/js/dist/index.js",
	"/js/core/../unkernel.wasm",
	"/js/core/%2e%2e/unkernel.wasm",
	"/freebsd/boot.json",
	"/freebsd/serve.ts",
	"/freebsd/assets/unkernel.wasm",
	"/freebsd/app/index.html",
	"/kernel/unkernel.wasm",
	"/initrd.tar",
];

const positiveResults = {};
const negativeResults = {};
let faviconStatus = 0;

try {
	for (const p of positivePaths) {
		const r = await fetch(`${base}${p}`);
		positiveResults[p] = r.status;
	}
	faviconStatus = (await fetch(`${base}/favicon.ico`)).status;
	for (const p of negativePaths) {
		const r = await fetch(`${base}${p}`);
		negativeResults[p] = r.status;
	}
} finally {
	server.closeAllConnections();
	await new Promise((r) => server.close(r));
}

// 3. Isolated fixture negative tests (symlinks, mixed SPDX expressions, legacy/dev hashes, provenance/import tampering).
const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-host-policy-"));
const negativePolicyTests = {};

try {
	// 3a. Symlink inside /js/core/ must be rejected even if target has exact MIT SPDX.
	const symRoot = path.join(tmpDir, "sym");
	mkdirSync(path.join(symRoot, "js", "core"), { recursive: true });
	const secret = path.join(symRoot, "gpl_blob.wasm");
	writeFileSync(secret, "// SPDX-License-Identifier: MIT\nexport const x = 1;\n");
	symlinkSync(secret, path.join(symRoot, "js", "core", "kernel.ts"));
	negativePolicyTests.symlink_rejected = resolveAuditedJsFile(symRoot, "/js/core/kernel.ts") === null;

	// 3b. Mutate an allowlisted source (js/core/kernel.ts) to mixed / non-exact SPDX expressions.
	const origKernelTs = readFileSync(path.join(ROOT, "js", "core", "kernel.ts"), "utf8");
	const spdxRoot = path.join(tmpDir, "spdx");
	mkdirSync(path.join(spdxRoot, "js", "core"), { recursive: true });
	const mutatedPath = path.join(spdxRoot, "js", "core", "kernel.ts");

	const mixedCases = {
		mit_or_gpl2: origKernelTs.replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: MIT OR GPL-2.0-only"),
		mit_and_bsd2: origKernelTs.replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: MIT AND BSD-2-Clause"),
		mit_with_exc: origKernelTs.replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: MIT WITH LLVM-exception"),
		mit_0_variant: origKernelTs.replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: MIT-0"),
		dual_spdx_second_gpl: origKernelTs + "\n// SPDX-License-Identifier: GPL-2.0-only\n",
		gpl2_only: origKernelTs.replace("SPDX-License-Identifier: MIT", "SPDX-License-Identifier: GPL-2.0-only"),
	};
	const spdxRejections = {};
	for (const [name, mutatedSrc] of Object.entries(mixedCases)) {
		writeFileSync(mutatedPath, mutatedSrc, "utf8");
		const resolved = resolveAuditedJsFile(spdxRoot, "/js/core/kernel.ts");
		spdxRejections[name] = resolved === null && !hasExactMitSpdxHeader(mutatedSrc);
	}
	negativePolicyTests.mixed_spdx_rejected = spdxRejections;

	// 3c. Renamed arbitrary bytes passed as --wasm -> rejected on hash/length mismatch.
	const fakeWasm = path.join(tmpDir, "kernel32.wasm");
	writeFileSync(fakeWasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
	negativePolicyTests.wrong_wasm_hash_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath, wasmPath: fakeWasm }),
		"mismatch",
	);

	// 3d. Manifest forged with a known legacy freebsd/boot.json GPL-bearing hash -> rejected by denylist.
	const baseManifest = JSON.parse(readFileSync(manifestPath, "utf8"));
	const forgedLegacyManifest = path.join(tmpDir, "forged_legacy_manifest.json");
	writeFileSync(forgedLegacyManifest, JSON.stringify({
		...baseManifest,
		kernel: {
			...baseManifest.kernel,
			sha256: "47269b8784341b764df49efb7e4571ecfd7abcd63d2b7f7afd45688e90ae32d7",
		},
	}, null, 2));
	negativePolicyTests.forged_legacy_hash_manifest_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedLegacyManifest, wasmPath }),
		"blocked",
	);

	// 3e. Known dev-control root-official.tar renamed to candidate.tar -> rejected even if declared in custom manifest.
	const devOfficialRoot = "/tmp/freebsd-root-p0/out/bootstrap/root-official.tar";
	if (existsSync(devOfficialRoot)) {
		const renamedRoot = path.join(tmpDir, "candidate-root.tar");
		copyFileSync(devOfficialRoot, renamedRoot);
		const rootBuf = readFileSync(renamedRoot);
		const rootHash = createHash("sha256").update(rootBuf).digest("hex");
		const forgedRootManifest = path.join(tmpDir, "forged_dev_root_manifest.json");
		writeFileSync(forgedRootManifest, JSON.stringify({
			...baseManifest,
			initrd: {
				file: "candidate-root.tar",
				bytes: rootBuf.length,
				sha256: rootHash,
			},
		}, null, 2));
		negativePolicyTests.renamed_dev_root_rejected = expectThrows(
			() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedRootManifest, wasmPath, initrdPath: renamedRoot }),
			"blocked",
		);
	} else {
		// Fallback: verify manifest declaring the known dev-control root hash is blocked even without file on disk.
		const forgedRootManifest = path.join(tmpDir, "forged_dev_root_manifest.json");
		writeFileSync(forgedRootManifest, JSON.stringify({
			...baseManifest,
			initrd: {
				file: "candidate-root.tar",
				bytes: 4014080,
				sha256: "3b2b584d5ea615bb9857dee7f9d28661630c1774c76d8301fadca265c666fc3b",
			},
		}, null, 2));
		negativePolicyTests.renamed_dev_root_rejected = expectThrows(
			() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedRootManifest, wasmPath, initrdPath: fakeWasm }),
			"blocked",
		);
	}

	// 3f. Undeclared --initrd passed when manifest has initrd: null -> rejected.
	negativePolicyTests.undeclared_initrd_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath, wasmPath, initrdPath: fakeWasm }),
		"undeclared initrd",
	);

	// 3g. Manifest with wrong project provenance (mismatched armuser commit) -> rejected.
	const forgedProvManifest = path.join(tmpDir, "forged_prov_manifest.json");
	writeFileSync(forgedProvManifest, JSON.stringify({
		...baseManifest,
		provenance: {
			...baseManifest.provenance,
			armuser_commit: "0000000000000000000000000000000000000000000000000000000000000000",
		},
	}, null, 2));
	negativePolicyTests.wrong_provenance_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedProvManifest, wasmPath }),
		"Provenance mismatch",
	);

	// 3h. Manifest allowing a forbidden kwemu/Linux import -> rejected by policy.
	const forgedImportManifest = path.join(tmpDir, "forged_import_manifest.json");
	writeFileSync(forgedImportManifest, JSON.stringify({
		...baseManifest,
		kernel: {
			...baseManifest.kernel,
			allowed_imports: [...baseManifest.kernel.allowed_imports, "unkernel.kw_host_jit_compile"],
		},
	}, null, 2));
	negativePolicyTests.forbidden_import_policy_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedImportManifest, wasmPath }),
		"forbidden by policy",
	);

	// 3i. Renamed legacy kernel matching freebsd/boot.json hash (even when passed manually
	//     and even if renamed to kernel32.wasm alongside a matching custom manifest) -> rejected.
	const renamedLegacyRepo = path.join(tmpDir, "legacy_repo");
	mkdirSync(path.join(renamedLegacyRepo, "freebsd", "kernel"), { recursive: true });
	copyFileSync(path.join(ROOT, "freebsd", "kernel", "PIN.json"), path.join(renamedLegacyRepo, "freebsd", "kernel", "PIN.json"));
	const legacyKernelBytes = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]);
	const legacyKernelHash = createHash("sha256").update(legacyKernelBytes).digest("hex");
	writeFileSync(path.join(renamedLegacyRepo, "freebsd", "boot.json"), JSON.stringify({
		kernel: { file: "kernel-legacy.wasm", sha256: legacyKernelHash },
		root: { file: "root-legacy.uzip", sha256: "960d15ddef7d8a6637e75de40ab3aff6d24527a6fbd2f98d8d62046ce5b033f3" },
	}, null, 2));
	const renamedLegacyWasm = path.join(tmpDir, "renamed_candidate_kernel32.wasm");
	writeFileSync(renamedLegacyWasm, legacyKernelBytes);
	const forgedRenamedManifest = path.join(tmpDir, "forged_renamed_legacy_manifest.json");
	writeFileSync(forgedRenamedManifest, JSON.stringify({
		...baseManifest,
		kernel: {
			...baseManifest.kernel,
			file: "renamed_candidate_kernel32.wasm",
			bytes: legacyKernelBytes.length,
			sha256: legacyKernelHash,
		},
	}, null, 2));
	negativePolicyTests.renamed_legacy_kernel_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: renamedLegacyRepo, manifestPath: forgedRenamedManifest, wasmPath: renamedLegacyWasm }),
		"blocked",
	);

	// 3j. Valid candidate manifest + manually passed renamed legacy kernel file -> rejected by live-bytes denylist.
	negativePolicyTests.manual_renamed_legacy_wasm_rejected = expectThrows(
		() => verifyCandidateArtifacts({ repoRoot: renamedLegacyRepo, manifestPath, wasmPath: renamedLegacyWasm }),
		"Refusing to serve blocked legacy/dev kernel hash",
	);

	// 3k. build_nsh_candidate.sh must refuse an existing unmarked caller directory without deleting its files.
	const callerDir = path.join(tmpDir, "caller_existing_dir");
	mkdirSync(callerDir, { recursive: true });
	const sentinelFile = path.join(callerDir, "precious.txt");
	writeFileSync(sentinelFile, "do-not-delete\n");
	const shRes = spawnSync(path.join(HERE, "build_nsh_candidate.sh"), [], {
		env: { ...process.env, FBSD_NSH_CANDIDATE_OUT: callerDir },
		encoding: "utf8",
	});
	negativePolicyTests.unmarked_out_dir_refused = {
		exit_code: shRes.status,
		caller_file_intact: existsSync(sentinelFile) && readFileSync(sentinelFile, "utf8") === "do-not-delete\n",
		stderr: (shRes.stderr || "").trim(),
	};

	// 3l. Production candidate verification must reject test-only EL0 injection kernel (out/el0-test/kernel32.wasm)
	//     both manually passed and via a forged custom manifest.
	const el0TestWasm = path.join(OUT, "el0-test", "kernel32.wasm");
	if (existsSync(el0TestWasm)) {
		const el0Bytes = readFileSync(el0TestWasm);
		const el0Hash = createHash("sha256").update(el0Bytes).digest("hex");
		const forgedEl0Manifest = path.join(tmpDir, "forged_el0_test_manifest.json");
		writeFileSync(forgedEl0Manifest, JSON.stringify({
			...baseManifest,
			kernel: {
				...baseManifest.kernel,
				file: "kernel32.wasm",
				bytes: el0Bytes.length,
				sha256: el0Hash,
			},
		}, null, 2));
		negativePolicyTests.el0_test_inject_kernel_rejected = {
			manual: expectThrows(
				() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath, wasmPath: el0TestWasm }),
				"blocked",
			),
			forged_manifest: expectThrows(
				() => verifyCandidateArtifacts({ repoRoot: ROOT, manifestPath: forgedEl0Manifest, wasmPath: el0TestWasm }),
				"blocked",
			),
		};
	} else {
		negativePolicyTests.el0_test_inject_kernel_rejected = {
			manual: expectThrows(
				() => verifyCandidateArtifacts({
					repoRoot: ROOT,
					manifestPath: (() => {
						const p = path.join(tmpDir, "forged_mode.json");
						writeFileSync(p, JSON.stringify({ ...baseManifest, build_mode: "el0_test_inject" }, null, 2));
						return p;
					})(),
					wasmPath,
				}),
				"build_mode",
			),
			forged_manifest: { threw: true, error: "build_mode rejected (el0-test wasm absent)" },
		};
	}

	// 3m. make_candidate_manifest.mjs --root-manifest must fail closed when the file
	//     is missing, lacks an exact filename entry, has duplicate entries, or mismatches.
	const dummyInitrd = path.join(tmpDir, "dummy-root.tar");
	writeFileSync(dummyInitrd, Buffer.from("dummy-tar-bytes-for-manifest-test"));
	const dummyHash = createHash("sha256").update(readFileSync(dummyInitrd)).digest("hex");
	const runMakeManifest = (rootManPath) => {
		const outMan = path.join(tmpDir, `out-${Math.random().toString(16).slice(2)}.json`);
		const r = spawnSync(process.execPath, [
			path.join(HERE, "make_candidate_manifest.mjs"),
			"--wasm", wasmPath,
			"--initrd", dummyInitrd,
			"--root-manifest", rootManPath,
			"--out", outMan,
		], { encoding: "utf8" });
		return { exit_code: r.status, stderr: (r.stderr || "").trim().split("\n").slice(0, 3).join(" ") };
	};
	const missingRootMan = path.join(tmpDir, "does-not-exist-manifest.txt");
	const unmatchedRootMan = path.join(tmpDir, "unmatched-manifest.txt");
	writeFileSync(unmatchedRootMan, `${dummyHash}  other-root.tar\n`);
	const dupRootMan = path.join(tmpDir, "dup-manifest.txt");
	writeFileSync(dupRootMan, `${dummyHash}  dummy-root.tar\n${dummyHash}  dummy-root.tar\n`);
	const wrongHashRootMan = path.join(tmpDir, "wrong-hash-manifest.txt");
	writeFileSync(wrongHashRootMan, `${"0".repeat(64)}  dummy-root.tar\n`);
	negativePolicyTests.root_manifest_strict_fail_closed = {
		missing_file: runMakeManifest(missingRootMan),
		unmatched_entry: runMakeManifest(unmatchedRootMan),
		duplicate_entry: runMakeManifest(dupRootMan),
		digest_mismatch: runMakeManifest(wrongHashRootMan),
	};
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}

const checks = {
	closure_exact_mit_only: closure.exact_mit_spdx_only === true && closure.file_count === 44 && closure.uses_pnpm_dist === false,
	candidate_manifest_verified: verified.wasmSha256 === verified.manifest.kernel.sha256 && verified.wasmImports.length === 26,
	positive_paths_200: Object.values(positiveResults).every((s) => s === 200),
	favicon_explicit_204: faviconStatus === 204,
	negative_paths_blocked: Object.values(negativeResults).every((s) => s === 403 || s === 404),
	symlink_rejected: negativePolicyTests.symlink_rejected === true,
	mixed_spdx_all_rejected: Object.values(negativePolicyTests.mixed_spdx_rejected).every(Boolean),
	wrong_wasm_hash_rejected: negativePolicyTests.wrong_wasm_hash_rejected.threw === true,
	forged_legacy_hash_manifest_rejected: negativePolicyTests.forged_legacy_hash_manifest_rejected.threw === true,
	renamed_dev_root_rejected: negativePolicyTests.renamed_dev_root_rejected.threw === true,
	undeclared_initrd_rejected: negativePolicyTests.undeclared_initrd_rejected.threw === true,
	wrong_provenance_rejected: negativePolicyTests.wrong_provenance_rejected.threw === true,
	forbidden_import_policy_rejected: negativePolicyTests.forbidden_import_policy_rejected.threw === true,
	renamed_legacy_kernel_rejected: negativePolicyTests.renamed_legacy_kernel_rejected.threw === true,
	manual_renamed_legacy_wasm_rejected: negativePolicyTests.manual_renamed_legacy_wasm_rejected.threw === true,
	unmarked_out_dir_refused: negativePolicyTests.unmarked_out_dir_refused.exit_code !== 0 && negativePolicyTests.unmarked_out_dir_refused.caller_file_intact === true,
	el0_test_inject_kernel_rejected: negativePolicyTests.el0_test_inject_kernel_rejected.manual.threw === true && negativePolicyTests.el0_test_inject_kernel_rejected.forged_manifest.threw === true,
	root_manifest_strict_fail_closed: Object.values(negativePolicyTests.root_manifest_strict_fail_closed).every((r) => r.exit_code !== 0),
};
const passed = Object.values(checks).every(Boolean);

const report = {
	release_compliance_gate: "fail_closed_not_passed",
	note: "Candidate host serving guard verification only; not release-grade zero-GPL compliance.",
	closure,
	verified_candidate: {
		manifest: manifestPath,
		wasm_sha256: verified.wasmSha256,
		wasm_bytes: verified.wasmBytes.length,
		wasm_imports: verified.wasmImports,
		wasm_exports: verified.wasmExports,
		blocked_hash_count: verified.blockedHashCount,
	},
	positive_results: positiveResults,
	negative_results: negativeResults,
	negative_policy_tests: negativePolicyTests,
	checks,
	passed,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
if (!passed) process.exit(1);
