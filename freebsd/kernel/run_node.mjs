#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Standalone Node boot verification runner for the GPL-free FreeBSD/Wasm
// kernel (out/kernel32.wasm) on the unchanged MIT SDK (js/core/kernel.ts).
//
// Modes:
//   mountroot (default, no --initrd): reaches interactive mountroot>, sends ?\n,
//             verifies GEOM output and clean stop({ reason: "mountroot_verified" }).
//   tarfs-mount (--initrd PATH --mode tarfs-mount): mounts tarfs:/dev/md0 from
//             WASI initrd, loads /sbin/init ELF, and records the intentional
//             wasm_user_mode stop before EL0 execution is wired.
//   probe-el0 (--initrd PATH --mode probe-el0): mounts tarfs:/dev/md0, executes
//             PID 1 AArch64 static probe (openat/write/getpid/reboot) on armuser,
//             and verifies clean poweroff halt (exit code 0).

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Kernel } from "../../js/core/kernel.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "out");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const wasmArg = getArg("--wasm") ?? (process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : undefined);
const wasmPath = wasmArg ? path.resolve(wasmArg) : path.join(OUT, "kernel32.wasm");
const initrdArg = getArg("--initrd");
const initrdPath = initrdArg ? path.resolve(initrdArg) : null;
const mode = getArg("--mode") ?? (initrdPath ? "tarfs-mount" : "mountroot");
const cmdline = getArg("--cmdline") ?? "";
const outJson = getArg("--out") ?? path.join(OUT, mode === "mountroot" ? "node_boot_result.json" : `node_${mode}_result.json`);
const timeoutMs = Number(process.env.FBSD_BOOT_TIMEOUT_MS ?? 30000);

const wasmBytes = readFileSync(wasmPath);
const wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
const initrdBytes = initrdPath ? new Uint8Array(readFileSync(initrdPath)) : null;
const initrdSha256 = initrdBytes ? createHash("sha256").update(initrdBytes).digest("hex") : null;

const mod = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(mod).map((i) => `${i.module}.${i.name}`);
const exports = WebAssembly.Module.exports(mod).map((e) => e.name);

const decoder = new TextDecoder();
let consoleText = "";
const hostLogs = [];
let sentMountrootQuery = false;
let mountrootPromptCount = 0;
let stopScheduled = false;
let sentShellNewline = false;
let sentShellCommands = false;

const kernel = new Kernel({
	module: mod,
	memoryMiB: 256,
	cmdline,
	initrd: initrdBytes,
	cpus: 1,
	jit: false,
	write: (chunk) => {
		const s = decoder.decode(chunk, { stream: true });
		consoleText += s;
		if (process.env.FBSD_VERBOSE === "1") process.stdout.write(s);
		if (mode === "mountroot") {
			const prompts = (consoleText.match(/mountroot>/g) || []).length;
			if (prompts > mountrootPromptCount) {
				mountrootPromptCount = prompts;
				if (!sentMountrootQuery) {
					sentMountrootQuery = true;
					setTimeout(() => kernel.sendInput(new TextEncoder().encode("?\n")), 50);
				} else if (!stopScheduled) {
					stopScheduled = true;
					setTimeout(() => kernel.stop({ reason: "mountroot_verified" }), 150);
				}
			}
		} else if (mode === "stock-shell") {
			if (!sentShellNewline && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText)) {
				sentShellNewline = true;
				setTimeout(() => kernel.sendInput(new TextEncoder().encode("\n")), 50);
			} else if (sentShellNewline && !sentShellCommands && /\n# $|^# $/m.test(consoleText)) {
				sentShellCommands = true;
				setTimeout(() => kernel.sendInput(new TextEncoder().encode("echo UNAME_S=$(/usr/bin/uname -s); echo UNAME_M=$(/usr/bin/uname -m); /sbin/halt -p\n")), 50);
			}
		}
	},
	log: (msg) => {
		hostLogs.push(msg);
		if (process.env.FBSD_VERBOSE === "1") process.stderr.write(`${msg}\n`);
	},
});

const timer = setTimeout(() => {
	kernel.stop({ reason: "timeout" });
}, timeoutMs);

const t0 = performance.now();
const exitResult = await kernel.boot();
clearTimeout(timer);
const elapsedMs = Math.round(performance.now() - t0);

const stamps = [...consoleText.matchAll(/\[\s*(\d+\.\d+)\]/g)].map((m) => Number(m[1]));
const firstStamp = stamps.length ? stamps[0] : null;
const lastStamp = stamps.length ? stamps[stamps.length - 1] : null;

const baseChecks = {
	banner_present: /FreeBSD\s+\d+\.\d+/.test(consoleText) && /The FreeBSD Project/.test(consoleText),
	timecounter_present: /Timecounter "wasm"/.test(consoleText) && /Event timer "wasm"/.test(consoleText),
	timestamps_advance: stamps.length >= 2 && lastStamp !== null && firstStamp !== null && lastStamp > firstStamp,
	armuser_version_present: /armuser: core version 0x10500\b/.test(consoleText),
	armuser_engine_malloc9_ready: /armuser: engine ready at 0x[0-9a-f]+ \(version=0x10500, malloc9_allocs=[1-9]\d*, free9_frees=[1-9]\d*\)/.test(consoleText),
	thread_switches_occurred: kernel.stats.switches > 0,
	no_host_unresolved_imports: !hostLogs.some((l) => l.includes("unresolved imports")),
};

let checks;
if (mode === "mountroot") {
	checks = {
		...baseChecks,
		root_mount_reached: /mountroot>/.test(consoleText),
		mountroot_interactive_query_ok: mountrootPromptCount >= 2 && /List of GEOM managed disk devices:/.test(consoleText),
		no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
		stop_reason_verified: exitResult.kind === "stopped" && exitResult.reason === "mountroot_verified",
	};
} else if (mode === "tarfs-mount") {
	checks = {
		...baseChecks,
		md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
		tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
		reached_user_mode_handoff: /wasm_user_mode: user mode not enabled/.test(consoleText) || /wasm_user_mode: user mode not enabled/.test(exitResult.reason),
		expected_panic_stop: exitResult.kind === "panic" && exitResult.code === 253,
	};
} else if (mode === "probe-el0") {
	checks = {
		...baseChecks,
		md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
		tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
		probe_output_seen: /probe: openat, write and getpid work on FreeBSD\/arm64/.test(consoleText),
		no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
		clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
	};
} else if (mode === "stock-shell") {
	checks = {
		...baseChecks,
		md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
		tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
		init_shell_prompt_seen: /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText),
		uname_s_freebsd: /UNAME_S=FreeBSD\b/.test(consoleText),
		uname_m_arm64: /UNAME_M=arm64\b/.test(consoleText),
		no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
		no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
		clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
	};
} else {
	throw new Error(`unknown --mode ${mode}`);
}

const allPassed = Object.values(checks).every(Boolean);

const report = {
	runner: "node",
	mode,
	node_version: process.version,
	wasm_path: wasmPath,
	wasm_bytes: wasmBytes.length,
	wasm_sha256: wasmSha256,
	initrd_path: initrdPath,
	initrd_bytes: initrdBytes ? initrdBytes.length : 0,
	initrd_sha256: initrdSha256,
	cmdline,
	imports,
	exports,
	elapsed_ms: elapsedMs,
	exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
	stats: {
		switches: kernel.stats.switches,
		idles: kernel.stats.idles,
		yields: kernel.stats.yields,
		console_bytes: consoleText.length,
		timestamp_lines: stamps.length,
		first_timestamp_s: firstStamp,
		last_timestamp_s: lastStamp,
		mountroot_prompts: mountrootPromptCount,
	},
	checks,
	passed: allPassed,
	host_logs: hostLogs,
	console_log: consoleText,
};

writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	runner: report.runner,
	mode: report.mode,
	node_version: report.node_version,
	wasm_sha256: report.wasm_sha256,
	initrd_sha256: report.initrd_sha256,
	elapsed_ms: report.elapsed_ms,
	exit: report.exit,
	stats: report.stats,
	checks: report.checks,
	passed: report.passed,
}, null, 2));

if (!allPassed) {
	console.error("\n--- CONSOLE OUTPUT ---\n" + consoleText);
	console.error("\n--- HOST LOGS ---\n" + hostLogs.join("\n"));
	process.exit(1);
}
