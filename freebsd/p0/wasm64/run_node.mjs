#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Runs out/poc64.wasm (wasm64) and out/poc32.wasm (lowered to wasm32) in Node:
// both must have no imports, a memory of the expected index type, and pass
// every AArch64 case with every allocation returned and no call to the
// two-argument free. A Rust panic in each, run in a worker, must trap with a
// RuntimeError within WASM64_P0_PANIC_TIMEOUT_MS (10000). Exits 1 on any
// failure. Works from any directory.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { panicOk, runCases } from "./poc_checks.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const panicTimeoutMs = Number(process.env.WASM64_P0_PANIC_TIMEOUT_MS || 10000);
const modules = [["poc64.wasm", "i64"], ["poc32.wasm", "i32"]];

// panicProbe in a worker; a worker that does not answer in time is terminated.
function panicInWorker(bytes, file) {
	return new Promise((res) => {
		const w = new Worker(resolve(here, "panic_worker.mjs"), { workerData: { bytes, file } });
		const timer = setTimeout(() => { w.terminate(); res({ file, timeout: panicTimeoutMs }); }, panicTimeoutMs);
		const settle = (r) => { clearTimeout(timer); w.terminate(); res(r); };
		w.once("message", settle);
		w.once("error", (e) => settle({ file, error: String(e?.stack ?? e) }));
		w.once("exit", (code) => settle({ file, error: `worker exited (${code}) without a result` }));
	});
}

let results, ok;
try {
	results = [];
	for (const [file, mem] of modules) {
		const bytes = readFileSync(resolve(here, "out", file));
		const r = await runCases(bytes, file, mem);
		r.panic = await panicInWorker(bytes, file);
		r.panic.ok = panicOk(r.panic);
		r.ok = r.ok && r.panic.ok;
		results.push(r);
	}
	ok = results.every((r) => r.ok);
} catch (e) {
	results = [{ error: String(e?.stack ?? e) }];
	ok = false;
}
console.log(JSON.stringify({ runtime: "node", node: process.version, platform: `${process.platform}-${process.arch}`, ok, results }, null, 2));
process.exit(ok ? 0 : 1);
