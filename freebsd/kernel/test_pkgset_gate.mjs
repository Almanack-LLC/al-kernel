#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// release_gate.mjs gate 8 (the package set at pkg/). On copies of the
// interactive bundle and of the package set's closure, it checks that the
// shipped set passes and that each of these is rejected:
//   tampered_program   one byte of pkg/sed-15.2.0 changed
//   missing_notice     one file of LICENSES/pkg-notices/ removed
//   extra_file         a file in pkg/ that the manifest does not name
//   no_closure         pkg/ shipped and no --pkgset-closure-dir
//   gpl_notice         a notices.tsv row licensed GPL-2.0-only (summary re-bound,
//                      so only the license policy can reject it)
//   unpinned_summary   a closure whose summary.json is not PIN.json's
//   half_set           LICENSES/pkg-notices/ shipped without pkg/
// and that a bundle without a package set (the minimal one) passes as absent.
//
//   node test_pkgset_gate.mjs [--out FILE]

import { createHash } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateReleaseGate, walkBundleFiles } from "./release_gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
const getFlag = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : null; };
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/pkgset_gate_result.json"));
const AUDIT = path.join(REPO, "vendor/freebsd-kernel-audit/952b151d-8b2a73dc");
const DATA = path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca");
const common = {
	kernelGateDir: path.join(AUDIT, "report-notices"),
	kernelDerivationDir: path.join(AUDIT, "derivation-ff14d95f"),
	nshGateDir: path.join(REPO, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-24"),
};
const INT = { bundleDir: path.join(HERE, "out/release-candidate-interactive"), rootClosureDir: path.join(DATA, "interactive/closure"), pkgsetClosureDir: path.join(DATA, "pkgset/closure") };
const MIN = { bundleDir: path.join(HERE, "out/release-candidate"), rootClosureDir: null };
const tmp = mkdtempSync(path.join(os.tmpdir(), "fbsd-pkgset-gate-"));
// The minimal root's report as its gate wrote it: the archived copy's SHA256SUMS came later.
MIN.rootClosureDir = path.join(tmp, "minimal-closure");
cpSync(path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap/closure-notices"), MIN.rootClosureDir, { recursive: true, filter: (f) => path.basename(f) !== "SHA256SUMS" });
const sha = (b) => createHash("sha256").update(b).digest("hex");

const gate = (o) => {
	const r = evaluateReleaseGate({ ...common, ...o });
	const g = r.gates.independent_pkgset_gate;
	return { approved: r.release_approved, failed: r.failed_gates, status: g.status, shipped: g.shipped, errors: g.errors.slice(0, 4), sbom_errors: r.gates.sbom_spdx_and_cyclonedx.errors.slice(0, 2) };
};
// A copy of the interactive bundle, changed by `fn` (and its allowlist re-hashed, so
// that gate 1 does not catch the change first).
let n = 0;
function bundleWith(fn) {
	const dir = path.join(tmp, `bundle-${++n}`);
	cpSync(INT.bundleDir, dir, { recursive: true });
	for (const f of walkBundleFiles(dir).files) chmodSync(path.join(dir, f), 0o644);
	fn(dir);
	const al = JSON.parse(readFileSync(path.join(dir, "distribution_allowlist.json"), "utf8"));
	const on = new Set(walkBundleFiles(dir).files);
	al.files = al.files.filter((f) => on.has(f.path)).map((f) => { const b = readFileSync(path.join(dir, f.path)); return { ...f, bytes: b.length, sha256: sha(b) }; });
	for (const f of on) if (f.startsWith("pkg/") && !al.files.some((e) => e.path === f)) { const b = readFileSync(path.join(dir, f)); al.files.push({ path: f, bytes: b.length, sha256: sha(b), component: "freebsd-15.2-pkgset", license_declared: "MIT" }); }
	al.file_count = al.files.length;
	writeFileSync(path.join(dir, "distribution_allowlist.json"), JSON.stringify(al, null, 2) + "\n");
	return dir;
}
function closureWith(fn) {
	const dir = path.join(tmp, `closure-${++n}`);
	cpSync(INT.pkgsetClosureDir, dir, { recursive: true });
	fn(dir);
	return dir;
}

const got = {}, checks = {};
try {
	got.shipped = gate(INT);
	checks.shipped = got.shipped.approved && got.shipped.status === "pass" && got.shipped.shipped === true;

	got.minimal_absent = gate(MIN);
	checks.minimal_absent = got.minimal_absent.approved && got.minimal_absent.status === "pass" && got.minimal_absent.shipped === false;

	const rejected = (name, o, re) => {
		got[name] = gate({ ...INT, ...o });
		checks[name] = !got[name].approved && got[name].status === "rejected" && got[name].errors.some((e) => re.test(e));
	};
	rejected("tampered_program", { bundleDir: bundleWith((d) => { const p = path.join(d, "pkg/sed-15.2.0"); const b = readFileSync(p); b[4096] ^= 1; writeFileSync(p, b); }) }, /pkg\/sed-15\.2\.0 is not the manifest's/);
	rejected("missing_notice", { bundleDir: bundleWith((d) => unlinkSync(path.join(d, "LICENSES/pkg-notices/files/COPYRIGHT"))) }, /not shipped verbatim: LICENSES\/pkg-notices\/files\/COPYRIGHT/);
	rejected("extra_file", { bundleDir: bundleWith((d) => writeFileSync(path.join(d, "pkg/grep-15.2.0"), "not in the manifest\n")) }, /pkg\/ file not in the manifest: pkg\/grep-15\.2\.0/);
	rejected("no_closure", { pkgsetClosureDir: null }, /missing_pkgset_gate/);
	rejected("gpl_notice", { pkgsetClosureDir: closureWith((d) => {
		const p = path.join(d, "notices.tsv");
		const L = readFileSync(p, "utf8").split("\n");
		const i = L.findIndex((l) => l.startsWith("notices/files/COPYRIGHT\t"));
		const c = L[i].split("\t"); c[5] = "GPL-2.0-only"; L[i] = c.join("\t");
		writeFileSync(p, L.join("\n"));
		const s = JSON.parse(readFileSync(path.join(d, "summary.json"), "utf8"));
		s.report_files["notices.tsv"] = sha(readFileSync(p));
		writeFileSync(path.join(d, "summary.json"), JSON.stringify(s));
	}) }, /notices\.tsv audit/);
	rejected("unpinned_summary", { pkgsetClosureDir: closureWith((d) => {
		const s = JSON.parse(readFileSync(path.join(d, "summary.json"), "utf8"));
		writeFileSync(path.join(d, "summary.json"), JSON.stringify(s, null, 1));
	}) }, /pkgset_summary_pin_mismatch/);
	rejected("half_set", { bundleDir: bundleWith((d) => rmSync(path.join(d, "pkg"), { recursive: true })) }, /missing pkg\/MANIFEST\.tsv/);
} catch (e) {
	got.error = String(e?.stack ?? e);
}
rmSync(tmp, { recursive: true, force: true });
const names = ["shipped", "minimal_absent", "tampered_program", "missing_notice", "extra_file", "no_closure", "gpl_notice", "unpinned_summary", "half_set"];
for (const k of names) checks[k] = checks[k] === true;
const report = { test: "pkgset_gate", date: new Date().toISOString(), checks, got, passed: !got.error && names.every((k) => checks[k]) };
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ passed: report.passed, checks }, null, 1));
process.exit(report.passed ? 0 : 1);
