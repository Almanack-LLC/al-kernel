#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Generate a pinned candidate manifest binding the candidate FreeBSD/Wasm
// kernel32.wasm and an optional candidate root initrd tarball (verifying
// against PIN.json, Wasm import/export policy, optional root build
// manifest.txt, and the blocked legacy/dev-control hash denylist).
//
// Usage:
//   node freebsd/kernel/make_candidate_manifest.mjs \
//     --wasm freebsd/kernel/out/kernel32.wasm \
//     --initrd /tmp/freebsd-root-p0/out/bootstrap/root-src.tar \
//     [--root-manifest /tmp/freebsd-root-p0/out/bootstrap/manifest.txt] \
//     --out freebsd/kernel/candidate_manifest_stock.json
//
// Note: Emitted manifests are inputs and carry no release verdict
// (`release_compliance_gate: "not_evaluated_here_see_gates_aggregate_gate_report"`).
// The verdict is only in gates/aggregate_gate_report.json, which release_gate.mjs
// writes after evaluating the complete bundle (manifest.json included).

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
	CANDIDATE_MANIFEST_SCHEMA,
	CANDIDATE_POLICY_ID,
	POLICY_ALLOWED_WASM_IMPORTS,
	collectBlockedHashes,
	verifyCandidateArtifacts,
} from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const wasmPath = path.resolve(getArg("--wasm") ?? path.join(HERE, "out", "kernel32.wasm"));
const initrdArg = getArg("--initrd");
const initrdPath = initrdArg ? path.resolve(initrdArg) : null;
const rootManifestArg = getArg("--root-manifest");
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "candidate_manifest_stock.json"));
const rootGate = getArg("--root-gate") ?? "root_closure_and_final_elf_binding_passed_nsh_pending";

const pin = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));
const blocked = collectBlockedHashes(ROOT);

const wasmBytes = readFileSync(wasmPath);
const wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
if (blocked.has(wasmSha256)) {
	throw new Error(`Refusing blocked legacy/dev kernel hash ${wasmSha256} (${blocked.get(wasmSha256)})`);
}
for (const pat of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
	if (wasmBytes.includes(Buffer.from(pat))) {
		throw new Error(`Refusing test-inject kernel (${pat} present); candidate manifests require clean candidate Wasm`);
	}
}

const wasmMod = new WebAssembly.Module(wasmBytes);
const actualImports = WebAssembly.Module.imports(wasmMod).map((i) => `${i.module}.${i.name}`).sort();
const policySet = new Set(POLICY_ALLOWED_WASM_IMPORTS);
for (const imp of actualImports) {
	if (!policySet.has(imp)) {
		throw new Error(`Kernel Wasm import forbidden by policy: ${imp}`);
	}
}
const actualExports = WebAssembly.Module.exports(wasmMod).map((e) => e.name).sort();

let initrdSpec = null;
if (initrdPath) {
	const initrdBytes = readFileSync(initrdPath);
	const initrdSha256 = createHash("sha256").update(initrdBytes).digest("hex");
	if (blocked.has(initrdSha256)) {
		throw new Error(`Refusing blocked legacy/dev initrd hash ${initrdSha256} (${blocked.get(initrdSha256)})`);
	}
	// Verify initrd digest against root build manifest.txt:
	// - When --root-manifest is explicitly supplied, fail closed unless the file
	//   exists and contains exactly one exact filename/hash match for this initrd.
	// - When omitted, check an adjacent manifest.txt if present and fail closed
	//   on mismatch or duplicate entries for this initrd.
	const manifestTxt = rootManifestArg ? path.resolve(rootManifestArg) : path.join(path.dirname(initrdPath), "manifest.txt");
	if (rootManifestArg && !existsSync(manifestTxt)) {
		throw new Error(`Explicit --root-manifest file does not exist: ${manifestTxt}`);
	}
	if (existsSync(manifestTxt)) {
		const txt = readFileSync(manifestTxt, "utf8");
		const base = path.basename(initrdPath);
		const matches = [];
		for (const rawLine of txt.split(/\r?\n/)) {
			const m = rawLine.match(/^([0-9a-f]{64})\s+(.+?)\s*$/);
			if (m && (m[2] === base || path.posix.basename(m[2]) === base)) {
				matches.push({ sha256: m[1], name: m[2] });
			}
		}
		if (rootManifestArg && matches.length !== 1) {
			throw new Error(`Explicit --root-manifest ${manifestTxt} must contain exactly 1 exact entry for ${base}, found ${matches.length}`);
		}
		if (matches.length > 1) {
			throw new Error(`Root manifest ${manifestTxt} contains ${matches.length} ambiguous entries for ${base}`);
		}
		if (matches.length === 1 && matches[0].sha256 !== initrdSha256) {
			throw new Error(`Initrd ${base} sha256=${initrdSha256} does not match ${manifestTxt} (${matches[0].sha256})`);
		}
	}
	initrdSpec = {
		file: path.basename(initrdPath),
		bytes: initrdBytes.length,
		sha256: initrdSha256,
		root_closure_gate: rootGate,
	};
}

const manifest = {
	schema: CANDIDATE_MANIFEST_SCHEMA,
	policy: CANDIDATE_POLICY_ID,
	build_mode: "candidate",
	release_compliance_gate: "not_evaluated_here_see_gates_aggregate_gate_report",
	root_closure_gate: initrdSpec ? rootGate : "not_applicable_kernel_only",
	compliance_notice: "Input manifest: enforces expected artifact digests, Wasm import policy, and dev/legacy hash denylists. It carries no release verdict; the authoritative fail-closed verdict is release_compliance_gate in gates/aggregate_gate_report.json, written after the aggregate gate evaluates the complete bundle.",
	provenance: {
		pin_file: "freebsd/kernel/PIN.json",
		freebsd_upstream_commit: pin.freebsd_upstream.commit,
		freebsd_wasm_bsd_commit: pin.freebsd_wasm_bsd_base.commit,
		armuser_commit: pin.armuser.commit,
		source_date_epoch: pin.reproducible.source_date_epoch,
		inventory_gate_status: "dev_candidate_inventory_not_release_gate",
	},
	kernel: {
		file: path.relative(path.dirname(outPath), wasmPath).replaceAll("\\", "/"),
		bytes: wasmBytes.length,
		sha256: wasmSha256,
		memory_index: "i32",
		allowed_imports: actualImports,
		required_exports: actualExports,
	},
	initrd: initrdSpec,
};

writeFileSync(outPath, JSON.stringify(manifest, null, 2) + "\n");

// Self-verify the emitted manifest through verifyCandidateArtifacts().
verifyCandidateArtifacts({
	repoRoot: ROOT,
	manifestPath: outPath,
	wasmPath,
	initrdPath,
});

console.log(JSON.stringify({
	wrote: outPath,
	kernel_sha256: wasmSha256,
	kernel_bytes: wasmBytes.length,
	initrd_sha256: initrdSpec ? initrdSpec.sha256 : null,
	initrd_bytes: initrdSpec ? initrdSpec.bytes : null,
	release_compliance_gate: manifest.release_compliance_gate,
	root_closure_gate: manifest.root_closure_gate,
}, null, 2));
