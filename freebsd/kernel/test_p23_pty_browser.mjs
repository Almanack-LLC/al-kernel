#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.3 terminal sessions in headless Chromium: pty_scenario.mjs, the
// scenario test_p23_pty_node.mjs runs, in a page served here with the
// packaged interactive bundle's kernel32.wasm and initrd.tar, the SDK's
// js/core modules (types stripped) and fbsd_tty_host.mjs. The parallel
// install's package set (--pkg-files) is served same-origin at /pkg/ and
// reaches the guest as http://pkg.freebsd.local through fetchRoutes, the
// NetStack's outer backend, which has no other route: the sessions
// themselves use nothing but the page. The report records the browser's
// version and user agent.
//
//   node test_p23_pty_browser.mjs [--bundle DIR] [--pkg-files DIR] [--out FILE]

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const pkgFilesDir = path.resolve(getArg("--pkg-files") ?? path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files"));
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p23_pty_browser_result.json"));
const { createPkgRouteHandler } = await import(path.join(HERE, "pkg_server.mjs"));
const pkg = createPkgRouteHandler(pkgFilesDir);
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const TIMEOUT_MS = Number(process.env.FBSD_PTY_TIMEOUT_MS ?? 240000);

const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const initrdBytes = readFileSync(path.join(bundleDir, "initrd.tar"));

const PAGE = `<!doctype html><meta charset="utf-8"><title>p23 pty</title>
<script type="module">
const [{ Kernel }, { NetStack }, { fetchRoutes }, { FbsdTtyHost }, { runPtyScenario }] = await Promise.all([
	import("/js/core/kernel.ts"), import("/js/core/net.ts"), import("/js/core/net-fetch.ts"), import("/fbsd_tty_host.mjs"), import("/pty_scenario.mjs"),
]);
const inner = fetchRoutes(undefined, { "pkg.freebsd.local": new URL("/pkg", location.origin).href });
window.__ptyLog = [];
window.__ptyResult = null;
const [k, i] = await Promise.all([fetch("/kernel32.wasm"), fetch("/initrd.tar")]);
const module = await WebAssembly.compile(await k.arrayBuffer());
const initrd = new Uint8Array(await i.arrayBuffer());
runPtyScenario({ Kernel, NetStack, FbsdTtyHost, inner, module, initrd, pkgRepo: "http://pkg.freebsd.local", log: (m) => window.__ptyLog.push(m) })
	.then((r) => { window.__ptyResult = r; }, (e) => { window.__ptyResult = { passed: false, error: String(e && e.stack || e) }; });
</script>`;

const strippedCache = new Map();
const pageErrors = [], httpErrors = [];
const server = createServer((req, res) => {
	const p = new URL(req.url, "http://x").pathname;
	const send = (type, body) => { res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-store" }); res.end(body); };
	if (p === "/" || p === "/index.html") return send("text/html; charset=utf-8", PAGE);
	if (pkg.handle(req, res)) return;
	if (p === "/kernel32.wasm") return send("application/wasm", wasmBytes);
	if (p === "/initrd.tar") return send("application/octet-stream", initrdBytes);
	if (p === "/fbsd_tty_host.mjs" || p === "/pty_scenario.mjs") return send("application/javascript; charset=utf-8", readFileSync(path.join(HERE, p.slice(1))));
	if (p.startsWith("/js/core/") && p.endsWith(".ts")) {
		const abs = path.join(REPO, p);
		if (existsSync(abs)) {
			let js = strippedCache.get(abs);
			if (!js) { js = stripTypeScriptTypes(readFileSync(abs, "utf8"), { mode: "strip" }); strippedCache.set(abs, js); }
			return send("application/javascript; charset=utf-8", js);
		}
	}
	if (p !== "/favicon.ico") httpErrors.push(p);
	res.writeHead(404); res.end("not found\n");
});
const port = await new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));

class Cdp {
	constructor(ws) {
		this.ws = ws; this.id = 1; this.pending = new Map(); this.on = new Map();
		ws.addEventListener("message", (ev) => {
			const m = JSON.parse(String(ev.data));
			if (m.id && this.pending.has(m.id)) { const p = this.pending.get(m.id); this.pending.delete(m.id); m.error ? p.rej(new Error(m.error.message)) : p.res(m.result); }
			else if (m.method) for (const f of this.on.get(m.method) ?? []) f(m.params);
		});
	}
	listen(m, f) { if (!this.on.has(m)) this.on.set(m, []); this.on.get(m).push(f); }
	send(method, params = {}, ms = 20000) {
		const id = this.id++;
		return new Promise((res, rej) => {
			const t = setTimeout(() => { this.pending.delete(id); rej(new Error(`CDP timeout: ${method}`)); }, ms);
			this.pending.set(id, { res: (v) => { clearTimeout(t); res(v); }, rej: (e) => { clearTimeout(t); rej(e); } });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
}
const connect = async (url) => { const ws = new WebSocket(url); await new Promise((r, j) => { ws.addEventListener("open", r, { once: true }); ws.addEventListener("error", j, { once: true }); }); return new Cdp(ws); };

const profile = mkdtempSync(path.join(os.tmpdir(), "fbsd-p23-pty-"));
const chrome = spawn(CHROME_BIN, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
	"--remote-debugging-port=0", `--user-data-dir=${profile}`, "--enable-features=WebAssemblyJSPromiseIntegration", "about:blank"],
	{ stdio: ["ignore", "pipe", "pipe"], detached: true });
const kill = () => { try { process.kill(-chrome.pid, "SIGKILL"); } catch {} };
let report;
try {
	let err = "";
	const wsUrl = await new Promise((res, rej) => {
		const t = setTimeout(() => rej(new Error("DevTools timeout")), 15000);
		chrome.stderr.on("data", (c) => { err += c; const m = err.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } });
		chrome.once("exit", (c) => rej(new Error(`Chrome exited (${c})`)));
	});
	const browser = await connect(wsUrl);
	const version = await browser.send("Browser.getVersion");
	const { targetInfos } = await browser.send("Target.getTargets");
	const page = await connect(`ws://${wsUrl.match(/^ws:\/\/([^/]+)/)[1]}/devtools/page/${targetInfos.find((t) => t.type === "page").targetId}`);
	await page.send("Runtime.enable");
	page.listen("Runtime.exceptionThrown", (p) => pageErrors.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	await page.send("Page.navigate", { url: `http://127.0.0.1:${port}/` });
	const evalVal = async (e) => (await page.send("Runtime.evaluate", { expression: e, returnByValue: true })).result?.value;
	const t0 = Date.now();
	let r = null;
	while (!r && Date.now() - t0 < TIMEOUT_MS) { await new Promise((x) => setTimeout(x, 250)); r = await evalVal("window.__ptyResult"); }
	if (!r) r = { passed: false, error: "timeout", log: await evalVal("window.__ptyLog") };
	const passed = r.passed === true && pageErrors.length === 0 && httpErrors.length === 0;
	report = { test: "p23_pty_browser", browser: version.product, userAgent: version.userAgent, os: `${os.type()} ${os.release()} ${os.arch()}`,
		bundle: bundleDir, pkg_files: pkgFilesDir, pkg_stats: pkg.stats, ms: Date.now() - t0, ...r, passed, scenario_passed: r.passed === true, pageErrors, httpErrors };
} catch (e) {
	report = { test: "p23_pty_browser", passed: false, error: String(e?.stack ?? e), pageErrors, httpErrors };
} finally {
	kill();
	server.close();
	// Chrome may still be writing its profile as it exits: retry (ENOTEMPTY).
	rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
mkdirSync(path.dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ passed: report.passed, browser: report.browser, checks: report.checks, got: report.got, error: report.error, pageErrors, httpErrors }, null, 2));
process.exit(report.passed ? 0 : 1);
