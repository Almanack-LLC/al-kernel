#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Standard Node candidate entry point for FreeBSD/Wasm.
// Enforces the exact same candidate policy as serve_candidate.mjs BEFORE
// loading any host SDK module:
//   1. Audits the 44-file exact-MIT host closure (js/core/kernel.ts, js/core/net.ts, js/core/net-fetch.ts, js/core/net-wisp.ts, js/fbsd/tty-host.mjs, js/fbsd/idb-disk.mjs, js/fbsd/file-disk.mjs, js/fbsd/full-sync.mjs, js/node/net.ts)
//   2. Verifies candidate manifest, PIN.json provenance, expected SHA-256 + byte
//      size, Wasm import/export policy, and blocked legacy/dev hash denylist
//   3. Dynamically imports js/core/kernel.ts only after checks pass
//
// Modes:
//   --smoke (default): boots candidate kernel32.wasm + declared initrd (-s),
//                      verifies anchored output-only lines for sh trap+kill
//                      SIGUSR1, forked pipeline, uname -s/-m, 0 UDF faults,
//                      and clean /sbin/halt -p (exit code 0).
//   --interactive:     connects process.stdin / process.stdout to the guest,
//                      propagates TTY resize (SIGWINCH), and restores prior
//                      stdin raw mode in try/finally.
//
// Usage:
//   node freebsd/kernel/run_candidate_node.mjs --manifest PATH --initrd PATH [--smoke | --interactive]
//
// Note: Candidate entry point only; release compliance gate remains fail-closed.

import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditNodeHostClosure } from "./host_allowlist.mjs";
import { verifyCandidateArtifacts } from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const manifestPath = path.resolve(getArg("--manifest") ?? path.join(HERE, "candidate_manifest.json"));
const wasmArg = getArg("--wasm");
const wasmPath = wasmArg ? path.resolve(wasmArg) : null;
const initrdArg = getArg("--initrd");
const initrdPath = initrdArg ? path.resolve(initrdArg) : null;
const cmdline = getArg("--cmdline") ?? "-s vfs.root.mountfrom=tarfs:/dev/md0";
const interactive = process.argv.includes("--interactive");
const outJson = getArg("--out") ?? path.join(OUT, "node_candidate_smoke_result.json");
const timeoutMs = Number(process.env.FBSD_BOOT_TIMEOUT_MS ?? 30000);

// 1. Fail-closed candidate closure + manifest/provenance/denylist verification
//    BEFORE dynamically importing any host SDK module.
const closure = auditNodeHostClosure(ROOT);
const verified = verifyCandidateArtifacts({
	repoRoot: ROOT,
	manifestPath,
	wasmPath,
	initrdPath,
});

// 2. Dynamically import audited MIT host runtime only after verification passes.
const { Kernel } = await import("../../js/core/kernel.ts");

const mod = new WebAssembly.Module(verified.wasmBytes);
const decoder = new TextDecoder();
const encoder = new TextEncoder();

if (interactive) {
	const kernel = new Kernel({
		module: mod,
		memoryMiB: 256,
		cmdline,
		initrd: verified.initrdBytes ? new Uint8Array(verified.initrdBytes) : null,
		cpus: 1,
		jit: false,
		write: (chunk) => process.stdout.write(chunk),
		log: (msg) => process.stderr.write(`[host] ${msg}\n`),
	});

	const applySize = () => {
		if (process.stdout.isTTY && process.stdout.columns > 0 && process.stdout.rows > 0) {
			kernel.setConsoleSize(process.stdout.columns, process.stdout.rows);
		}
	};
	applySize();

	const prevRaw = Boolean(process.stdin.isTTY && process.stdin.isRaw);
	const onData = (buf) => kernel.sendInput(new Uint8Array(buf));
	const onResize = () => applySize();

	let res;
	try {
		if (process.stdin.isTTY) process.stdin.setRawMode(true);
		process.stdin.resume();
		process.stdin.on("data", onData);
		if (process.stdout.isTTY) process.stdout.on("resize", onResize);
		res = await kernel.boot();
	} finally {
		process.stdin.off("data", onData);
		if (process.stdout.isTTY) process.stdout.off("resize", onResize);
		if (process.stdin.isTTY) {
			try { process.stdin.setRawMode(prevRaw); } catch {}
		}
		process.stdin.pause();
	}
	process.stderr.write(`\n[candidate-node] exited: kind=${res.kind} code=${res.code} reason=${res.reason}\n`);
	process.exit(res.kind === "halt" && res.code === 0 ? 0 : 1);
}

if (!verified.initrdBytes) {
	throw new Error("Smoke mode requires a manifest-declared --initrd root image (or pass --interactive)");
}

let consoleText = "";
const hostLogs = [];
let sentNewline = false;
let sentCmds = false;

// Commands use printf format placeholders so echoed command lines never match
// the anchored output-only verification lines.
const smokeCmd = [
	"trap 'printf \"%s_%s\\n\" TRAP USR1_OK' USR1; kill -USR1 $$",
	"(echo PIPE_A; echo PIPE_B) | (read x; read y; printf \"PIPE_OK=%s+%s\\n\" \"$x\" \"$y\")",
	"printf \"UNAME_S=%s\\nUNAME_M=%s\\n\" \"$(/usr/bin/uname -s)\" \"$(/usr/bin/uname -m)\"",
	'trap "" TERM; kill -TERM -1; wait; kill -USR2 1',
].join("; ") + "\n";

const kernel = new Kernel({
	module: mod,
	memoryMiB: 256,
	cmdline,
	initrd: new Uint8Array(verified.initrdBytes),
	cpus: 1,
	jit: false,
	write: (chunk) => {
		const s = decoder.decode(chunk, { stream: true });
		consoleText += s;
		if (process.env.FBSD_VERBOSE === "1") process.stdout.write(s);
		if (!sentNewline && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText)) {
			sentNewline = true;
			setTimeout(() => kernel.sendInput(encoder.encode("\n")), 50);
		} else if (sentNewline && !sentCmds && /(?:^|\n)# (?=$|\r|\n|\[)/.test(consoleText)) {
			sentCmds = true;
			setTimeout(() => kernel.sendInput(encoder.encode(smokeCmd)), 50);
		}
	},
	log: (msg) => hostLogs.push(msg),
});

const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), timeoutMs);
const t0 = performance.now();
const exitResult = await kernel.boot();
clearTimeout(timer);
const elapsedMs = Math.round(performance.now() - t0);

const checks = {
	closure_exact_mit_only: closure.exact_mit_spdx_only === true && closure.file_count === 44,
	candidate_manifest_verified: verified.wasmSha256 === verified.manifest.kernel.sha256,
	banner_present: /FreeBSD\s+16\.0-CURRENT/.test(consoleText),
	tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
	init_shell_prompt_seen: /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText),
	sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\r?$/m.test(consoleText),
	forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B\r?$/m.test(consoleText),
	uname_s_freebsd: /^UNAME_S=FreeBSD\r?$/m.test(consoleText),
	uname_m_arm64: /^UNAME_M=arm64\r?$/m.test(consoleText),
	no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
	no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
	clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
};
const passed = Object.values(checks).every(Boolean);

const report = {
	runner: "node-candidate",
	release_compliance_gate: "fail_closed_not_passed",
	note: "Candidate Node entry verification only; not a release license pass (root closure still vetoes gdtoa).",
	node_version: process.version,
	manifest_path: manifestPath,
	wasm_sha256: verified.wasmSha256,
	initrd_sha256: verified.initrdSha256,
	cmdline,
	elapsed_ms: elapsedMs,
	exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
	stats: kernel.stats,
	checks,
	passed,
	host_logs: hostLogs,
	console_log: consoleText,
};

writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	runner: report.runner,
	release_compliance_gate: report.release_compliance_gate,
	node_version: report.node_version,
	wasm_sha256: report.wasm_sha256,
	initrd_sha256: report.initrd_sha256,
	elapsed_ms: report.elapsed_ms,
	exit: report.exit,
	stats: report.stats,
	checks: report.checks,
	passed: report.passed,
}, null, 2));

if (!passed) {
	console.error("\n--- CONSOLE OUTPUT ---\n" + consoleText);
	process.exit(1);
}
