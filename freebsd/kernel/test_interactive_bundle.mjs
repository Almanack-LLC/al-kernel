#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Focused positive & negative verification for the interactive FreeBSD/Wasm
// release-candidate bundle (`out/release-candidate-interactive`) and the
// strict PIN-authenticated gate-report license fallback in
// `build_release_candidate.mjs`.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
	cpSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	symlinkSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
const BUNDLE = path.join(OUT, "release-candidate-interactive");
const KERNEL_GATE = path.join(ROOT, "vendor/freebsd-kernel-audit/952b151d-8b2a73dc/report-notices");
const KERNEL_DERIV = process.env.FBSD_KERNEL_DERIVATION_DIR || path.join(ROOT, "vendor/freebsd-kernel-audit/952b151d-8b2a73dc/derivation-ff14d95f");
const ROOT_GATE = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/interactive/closure");
const NSH_GATE = path.join(ROOT, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-24");
const INITRD = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/interactive/root-interactive.tar");
const PKGSET_GATE = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/closure");
const MANIFEST = path.join(HERE, "candidate_manifest_interactive.json");
const WASM = path.join(OUT, "kernel32.wasm");
const NSH_DIR = path.join(OUT, "nsh-candidate");
const OUT_JSON = path.join(OUT, "interactive_bundle_focused_test_result.json");

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function runNode(args, extraEnv = {}) {
	return spawnSync(process.execPath, args, {
		cwd: ROOT,
		encoding: "utf8",
		timeout: 60000,
		env: { ...process.env, ...extraEnv },
	});
}

const tmp = mkdtempSync(path.join(os.tmpdir(), "fbsd-interactive-focused-"));
const results = {};

try {
	// 1. Positive: standalone release_gate.mjs on out/release-candidate-interactive
	const posGate = runNode([
		"freebsd/kernel/release_gate.mjs",
		"--bundle", BUNDLE,
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	]);
	const posParsed = posGate.status === 0 ? JSON.parse(posGate.stdout) : null;
	results.positive_interactive_release_gate_7_of_7 = Boolean(
		posGate.status === 0
		&& posParsed?.release_approved === true
		&& posParsed?.gates?.independent_root_gate?.pinned_profile === "interactive"
		&& posParsed?.gates?.independent_root_gate?.notices_verified === 3033
		&& posParsed?.gates?.independent_kernel_gate?.notices_verified === 996
		&& posParsed?.gates?.independent_nsh_gate?.notices_verified === 290
		&& posParsed?.gates?.sbom_spdx_and_cyclonedx?.official_schema_valid === true,
	);

	// 2. Negative N1: Coherent altered kernel summary.json + altered notice MUST fail BEFORE staging/copying
	const n1Gate = path.join(tmp, "n1-kernel-gate");
	mkdirSync(path.join(n1Gate, "notices", "ship", "stage"), { recursive: true });
	const badCopy = Buffer.from("COHERENT_ALTERED_COPYRIGHT\n");
	const badCopySha = sha256Hex(badCopy);
	writeFileSync(path.join(n1Gate, "notices", "ship", "stage", "COPYRIGHT"), badCopy);
	const origKsum = JSON.parse(readFileSync(path.join(KERNEL_GATE, "summary.json"), "utf8"));
	origKsum.notices.files["notices/ship/stage/COPYRIGHT"] = badCopySha;
	if (origKsum.report_files?.["notices/ship/stage/COPYRIGHT"]) {
		origKsum.report_files["notices/ship/stage/COPYRIGHT"] = badCopySha;
	}
	writeFileSync(path.join(n1Gate, "summary.json"), JSON.stringify(origKsum, null, 2) + "\n");
	const n1Out = path.join(tmp, "n1-out");
	const n1Res = runNode([
		"freebsd/kernel/build_release_candidate.mjs",
		"--out", n1Out,
		"--manifest", MANIFEST,
		"--wasm", WASM,
		"--initrd", INITRD,
		"--nsh-dir", NSH_DIR,
		"--kernel-gate-dir", n1Gate,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	], { FBSD_KERNEL_WORK: path.join(tmp, "nonexistent-work") });
	results.negative_coherent_altered_summary_fails_before_staging = Boolean(
		n1Res.status !== 0
		&& !existsSync(n1Out)
		&& /does not match checked-in PIN\.json gate_summary_sha256/.test(n1Res.stderr + n1Res.stdout),
	);

	// 3. Negative N2: Present-but-corrupted primary license file MUST fail (no silent fallback to gate copy)
	const n2Work = path.join(tmp, "n2-work");
	mkdirSync(path.join(n2Work, "src-staged"), { recursive: true });
	writeFileSync(path.join(n2Work, "src-staged", "COPYRIGHT"), "CORRUPTED_PRIMARY_COPYRIGHT\n");
	const n2Out = path.join(tmp, "n2-out");
	const n2Res = runNode([
		"freebsd/kernel/build_release_candidate.mjs",
		"--out", n2Out,
		"--manifest", MANIFEST,
		"--wasm", WASM,
		"--initrd", INITRD,
		"--nsh-dir", NSH_DIR,
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	], { FBSD_KERNEL_WORK: n2Work });
	results.negative_present_corrupt_primary_refuses_fallback = Boolean(
		n2Res.status !== 0
		&& !existsSync(n2Out)
		&& /Primary LICENSES\/FREEBSD-16-COPYRIGHT\.txt.*does not match gate-pinned/.test(n2Res.stderr + n2Res.stdout),
	);

	// 4. Negative N3: Present symlink primary license file MUST fail (no symlink read, no fallback)
	const n3Work = path.join(tmp, "n3-work");
	mkdirSync(path.join(n3Work, "src-staged"), { recursive: true });
	symlinkSync(
		path.join(KERNEL_GATE, "notices", "ship", "stage", "COPYRIGHT"),
		path.join(n3Work, "src-staged", "COPYRIGHT"),
	);
	const n3Out = path.join(tmp, "n3-out");
	const n3Res = runNode([
		"freebsd/kernel/build_release_candidate.mjs",
		"--out", n3Out,
		"--manifest", MANIFEST,
		"--wasm", WASM,
		"--initrd", INITRD,
		"--nsh-dir", NSH_DIR,
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	], { FBSD_KERNEL_WORK: n3Work });
	results.negative_symlink_primary_rejected = Boolean(
		n3Res.status !== 0
		&& !existsSync(n3Out)
		&& /Refusing symlink or non-regular file/.test(n3Res.stderr + n3Res.stdout),
	);

	// 5. Negative N4: Tampered fallback license copy (summary.json valid, notice file bytes altered) MUST fail
	const n4Gate = path.join(tmp, "n4-kernel-gate");
	mkdirSync(path.join(n4Gate, "notices", "ship", "stage"), { recursive: true });
	writeFileSync(path.join(n4Gate, "summary.json"), readFileSync(path.join(KERNEL_GATE, "summary.json")));
	writeFileSync(path.join(n4Gate, "notices", "ship", "stage", "COPYRIGHT"), "TAMPERED_FALLBACK_BYTES\n");
	const n4Out = path.join(tmp, "n4-out");
	const n4Res = runNode([
		"freebsd/kernel/build_release_candidate.mjs",
		"--out", n4Out,
		"--manifest", MANIFEST,
		"--wasm", WASM,
		"--initrd", INITRD,
		"--nsh-dir", NSH_DIR,
		"--kernel-gate-dir", n4Gate,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	], { FBSD_KERNEL_WORK: path.join(tmp, "nonexistent-work") });
	results.negative_tampered_fallback_bytes_rejected = Boolean(
		n4Res.status !== 0
		&& !existsSync(n4Out)
		&& /Gate-report license fallback sha256 mismatch/.test(n4Res.stderr + n4Res.stdout),
	);

	// 6. Negative N5: Interactive bundle missing root notice rejected by release_gate.mjs
	const n5Bundle = path.join(tmp, "n5-bundle");
	cpSync(BUNDLE, n5Bundle, { recursive: true });
	unlinkSync(path.join(n5Bundle, "LICENSES", "root-notices", "files", "COPYRIGHT"));
	const n5Res = runNode([
		"freebsd/kernel/release_gate.mjs",
		"--bundle", n5Bundle,
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	]);
	results.negative_interactive_missing_root_notice_rejected = Boolean(n5Res.status !== 0);

	// 7. Negative N6: CLI --trusted-pin override still rejected
	const n6Res = runNode([
		"freebsd/kernel/release_gate.mjs",
		"--bundle", BUNDLE,
		"--trusted-pin", path.join(HERE, "PIN.json"),
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", KERNEL_DERIV,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	]);
	results.negative_cli_trusted_pin_override_rejected = Boolean(
		n6Res.status !== 0 && /--trusted-pin/.test(n6Res.stderr + n6Res.stdout),
	);

	// 8. Negative N7: test_nsh_dev_ui.mjs --bundle rejects conflicting --wasm override
	const n7Res = runNode([
		"freebsd/kernel/test_nsh_dev_ui.mjs",
		"--profile", "interactive",
		"--bundle", BUNDLE,
		"--wasm", WASM,
	]);
	results.negative_bundle_ui_rejects_conflicting_override = Boolean(
		n7Res.status !== 0 && /conflicting --wasm\/--initrd\/--nsh-dir/.test(n7Res.stderr + n7Res.stdout),
	);

	// 9. Negative N8: Symlink summary.json inside --kernel-derivation-dir fails BEFORE staging
	const n8Deriv = path.join(tmp, "n8-symlink-deriv");
	mkdirSync(n8Deriv, { recursive: true });
	symlinkSync(path.join(KERNEL_DERIV, "summary.json"), path.join(n8Deriv, "summary.json"));
	cpSync(path.join(KERNEL_DERIV, "derivation.json"), path.join(n8Deriv, "derivation.json"));
	const n8Out = path.join(tmp, "n8-out");
	const n8Res = runNode([
		"freebsd/kernel/build_release_candidate.mjs",
		"--out", n8Out,
		"--manifest", MANIFEST,
		"--wasm", WASM,
		"--initrd", INITRD,
		"--nsh-dir", NSH_DIR,
		"--kernel-gate-dir", KERNEL_GATE,
		"--kernel-derivation-dir", n8Deriv,
		"--root-closure-dir", ROOT_GATE,
		"--nsh-gate-dir", NSH_GATE,
		"--pkgset-closure-dir", PKGSET_GATE,
	], { FBSD_KERNEL_WORK: path.join(tmp, "nonexistent-work") });
	results.negative_symlink_derivation_fails_before_staging = Boolean(
		n8Res.status !== 0
		&& !existsSync(n8Out)
		&& /Refusing symlink or non-regular file/.test(n8Res.stderr + n8Res.stdout),
	);

	const passed = Object.values(results).every(Boolean);
	const report = {
		runner: "interactive-bundle-focused-tests",
		bundle_root: BUNDLE,
		checks: results,
		passed,
	};
	writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify(report, null, 2));
	if (!passed) process.exit(1);
} finally {
	try { rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
}
