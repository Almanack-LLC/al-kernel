#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Runs the checks of run_node.mjs (poc_checks.mjs, the same code) in headless
// Chrome: the cases on the page's main thread, the panic probe in a module
// Worker that the page terminates if it does not answer. No npm package and
// nothing from web/test/: it serves the page and the modules on 127.0.0.1,
// starts Chrome with a temporary profile, and takes the result from a POST.
// It fails, never hangs, if Chrome cannot start, exits early or times out.
// Exits 1 on any failure. Works from any directory.
//
// Environment: WASM64_P0_CHROME (Google Chrome in /Applications),
// WASM64_P0_CHROME_TIMEOUT_MS (60000), WASM64_P0_PANIC_TIMEOUT_MS (10000).

import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const chrome = process.env.WASM64_P0_CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.WASM64_P0_CHROME_TIMEOUT_MS || 60000);
const panicTimeoutMs = Number(process.env.WASM64_P0_PANIC_TIMEOUT_MS || 10000);

const report = (r) => { console.log(JSON.stringify({ runtime: "chromium", chrome, ...r }, null, 2)); process.exit(r.ok ? 0 : 1); };

let chromeVersion;
try {
	chromeVersion = execFileSync(chrome, ["--version"], { encoding: "utf8", timeout: 15000 }).trim();
} catch (e) {
	report({ ok: false, error: `cannot run ${chrome} --version: ${e?.message ?? e}` });
}

const page = `<!doctype html><meta charset="utf-8"><title>wasm64 allocator-namespace PoC</title><pre id="out">running</pre>
<script type="module">
import { panicOk, runCases } from "/poc_checks.mjs";
const modules = [["poc64.wasm", "i64"], ["poc32.wasm", "i32"]];
function panicInWorker(bytes, file) {
	return new Promise((res) => {
		const w = new Worker("/panic_worker.mjs", { type: "module" });
		const timer = setTimeout(() => { w.terminate(); res({ file, timeout: ${panicTimeoutMs} }); }, ${panicTimeoutMs});
		const settle = (r) => { clearTimeout(timer); w.terminate(); res(r); };
		w.onmessage = (e) => settle(e.data);
		w.onerror = (e) => { e.preventDefault(); settle({ file, error: "worker error: " + e.message }); };
		w.postMessage({ bytes, file });
	});
}
let payload;
try {
	const results = [];
	for (const [file, mem] of modules) {
		const resp = await fetch("/" + file);
		if (!resp.ok) throw new Error(file + ": HTTP " + resp.status);
		const bytes = new Uint8Array(await resp.arrayBuffer());
		const r = await runCases(bytes, file, mem);
		r.panic = await panicInWorker(bytes, file);
		r.panic.ok = panicOk(r.panic);
		r.ok = r.ok && r.panic.ok;
		results.push(r);
	}
	payload = { ok: results.every((r) => r.ok), userAgent: navigator.userAgent, results };
} catch (e) {
	payload = { ok: false, userAgent: navigator.userAgent, error: String(e?.stack ?? e) };
}
document.getElementById("out").textContent = JSON.stringify(payload, null, 2);
await fetch("/done", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
</script>`;

const files = {
	"/": ["text/html; charset=utf-8", page],
	"/poc_checks.mjs": ["text/javascript", readFileSync(resolve(here, "poc_checks.mjs"))],
	"/panic_worker.mjs": ["text/javascript", readFileSync(resolve(here, "panic_worker.mjs"))],
	"/poc64.wasm": ["application/wasm", readFileSync(resolve(here, "out/poc64.wasm"))],
	"/poc32.wasm": ["application/wasm", readFileSync(resolve(here, "out/poc32.wasm"))],
};

let settle;
const result = new Promise((res) => { settle = res; }); // the first settle wins
const server = createServer((req, res) => {
	if (req.method === "POST" && req.url === "/done") {
		let body = "";
		req.on("data", (c) => { body += c; });
		req.on("end", () => {
			res.end("ok");
			try { settle(JSON.parse(body)); } catch (e) { settle({ ok: false, error: `bad result from the page: ${e}` }); }
		});
		return;
	}
	const f = req.method === "GET" && files[req.url];
	if (!f) { res.writeHead(404).end(); return; }
	res.writeHead(200, { "content-type": f[0], "cache-control": "no-store" }).end(f[1]);
});
await new Promise((res) => server.listen(0, "127.0.0.1", res));
const url = `http://127.0.0.1:${server.address().port}/`;

const profile = mkdtempSync(resolve(tmpdir(), "wasm64-p0-chrome-"));
let stderr = "", exited = false;
const child = spawn(chrome, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
	"--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync",
	`--user-data-dir=${profile}`, url], { stdio: ["ignore", "ignore", "pipe"] });
child.stderr.on("data", (d) => { stderr += d; });
const exit = new Promise((res) => {
	child.once("exit", (code, signal) => { exited = true; settle({ ok: false, error: `Chrome exited before the result (code ${code}, signal ${signal})` }); res(); });
	child.once("error", (e) => { exited = true; settle({ ok: false, error: `cannot start Chrome: ${e.message}` }); res(); });
});
const timer = setTimeout(() => settle({ ok: false, error: `no result within ${timeoutMs} ms` }), timeoutMs);

const r = await result;
clearTimeout(timer);
if (!exited) {
	child.kill("SIGTERM");
	await Promise.race([exit, new Promise((res) => setTimeout(res, 5000))]);
	if (!exited) child.kill("SIGKILL");
}
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
report({ chromeVersion, ...r, ...(r.ok ? {} : { stderr: stderr.trim().split("\n").slice(-20) }) });
