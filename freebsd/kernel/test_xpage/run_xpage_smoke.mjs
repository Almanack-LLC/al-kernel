#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// End-to-end cross-page fault smoke runner on the real FreeBSD/Wasm kernel
// (out/kernel32.wasm) in Node. Verifies both lazy-mapped second page and
// PROT_NONE denied second page (SIGSEGV via fork/wait4) without infinite fault
// loops.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Kernel } from "../../../js/core/kernel.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const KERNEL_DIR = path.resolve(HERE, "..");
const ROOT_DIR = path.resolve(KERNEL_DIR, "../root");
const OUT = path.join(KERNEL_DIR, "out");
const WORK = "/private/tmp/freebsd-kernel-p0/xpage-smoke";
const WASI_SDK = process.env.FBSD_WASI_SDK || `${process.env.HOME}/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34`;

mkdirSync(WORK, { recursive: true });
const objPath = path.join(WORK, "xpage_smoke.o");
const elfPath = path.join(WORK, "xpage_smoke");
const tarPath = path.join(WORK, "xpage-root.tar");

execFileSync("/usr/bin/clang", [
	"--target=aarch64-unknown-freebsd15.2",
	"-c",
	path.join(HERE, "xpage_smoke.S"),
	"-o",
	objPath,
], { stdio: "inherit" });

execFileSync(path.join(WASI_SDK, "bin/ld.lld"), [
	"-static",
	"-e",
	"_start",
	objPath,
	"-o",
	elfPath,
], { stdio: "inherit" });

execFileSync("python3", [
	"-I",
	path.join(ROOT_DIR, "mkroot.py"),
	"--mtime",
	"1796357280",
	"--dir",
	"/dev:755",
	"--dir",
	"/sbin:755",
	"--file",
	`/sbin/init:755:${elfPath}`,
	tarPath,
], { stdio: "inherit" });

const wasmPath = path.join(OUT, "kernel32.wasm");
const wasmBytes = readFileSync(wasmPath);
const wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
const initrdBytes = new Uint8Array(readFileSync(tarPath));
const initrdSha256 = createHash("sha256").update(initrdBytes).digest("hex");

const mod = new WebAssembly.Module(wasmBytes);
const decoder = new TextDecoder();
let consoleText = "";
const hostLogs = [];

const kernel = new Kernel({
	module: mod,
	memoryMiB: 256,
	cmdline: "",
	initrd: initrdBytes,
	cpus: 1,
	jit: false,
	write: (chunk) => {
		const s = decoder.decode(chunk, { stream: true });
		consoleText += s;
		if (process.env.FBSD_VERBOSE === "1") process.stdout.write(s);
	},
	log: (msg) => {
		hostLogs.push(msg);
		if (process.env.FBSD_VERBOSE === "1") process.stderr.write(`${msg}\n`);
	},
});

const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), 30000);
const t0 = performance.now();
const exitResult = await kernel.boot();
clearTimeout(timer);
const elapsedMs = Math.round(performance.now() - t0);

const checks = {
	tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText),
	xpage_lazy_and_denied_passed: /xpage-smoke: lazy-map=ok denied-second-page=SIGSEGV/.test(consoleText),
	thread_switches_occurred: kernel.stats.switches > 0,
	no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
	clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
};
const passed = Object.values(checks).every(Boolean);

const report = {
	runner: "node",
	mode: "xpage-smoke",
	wasm_sha256: wasmSha256,
	initrd_sha256: initrdSha256,
	elapsed_ms: elapsedMs,
	exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
	stats: { switches: kernel.stats.switches, idles: kernel.stats.idles },
	checks,
	passed,
	console_log: consoleText,
};
writeFileSync(path.join(OUT, "node_xpage_smoke_result.json"), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	runner: report.runner,
	mode: report.mode,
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
