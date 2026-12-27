#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P3 workload benchmark in headless Chromium: p3_workloads.mjs, the
// workloads bench_p3_workloads.mjs runs in Node, in a page served here with
// the packaged interactive bundle's kernel32.wasm and initrd.tar, its
// host_contract.json launch parameters and the SDK's js/core modules
// (types stripped). /data is UFS on a 64 MiB in-memory disk. The package
// set (--pkg-files) and the 8 MiB payload are served same-origin and reach
// the guest through fetchRoutes as http://pkg.freebsd.local and
// http://data.freebsd.local; there is no other route. Each boot is a fresh
// browser and profile. The page has no MD5, so the payload's md5 is
// computed here and given to the page. The report records the browser's
// version.
//
//   node bench_p3_browser.mjs [--bundle DIR] [--pkg-files DIR] [--boots 5]
//        [--reps 3] [--only NAME,...] [--out FILE]

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bigPayload, quantile, selectWorkloads, summarize } from "./p3_workloads.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
function getArg(flag, def) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}
const bundleDir = path.resolve(getArg("--bundle", path.join(HERE, "out/release-candidate-interactive")));
const pkgFilesDir = path.resolve(getArg("--pkg-files", path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files")));
const BOOTS = Number(getArg("--boots", 5));
const REPS = Number(getArg("--reps", 3));
const ONLY = getArg("--only", null)?.split(",") ?? null;
const outPath = path.resolve(getArg("--out", path.join(HERE, "out/p3/p3_workloads_browser.json")));
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const workloads = selectWorkloads(ONLY);

const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const initrdBytes = readFileSync(path.join(bundleDir, "initrd.tar"));
const contractJson = readFileSync(path.join(bundleDir, "host_contract.json"), "utf8");
const contract = JSON.parse(contractJson).launch_parameters;
const big = Buffer.from(bigPayload());
const md5 = createHash("md5").update(big).digest("hex");
const { createPkgRouteHandler } = await import(path.join(HERE, "pkg_server.mjs"));
const pkg = createPkgRouteHandler(pkgFilesDir);

const PAGE = `<!doctype html><meta charset="utf-8"><title>p3 bench</title>
<script type="module">
const [{ Kernel }, { NetStack }, { fetchRoutes }, { F_FLUSH, F_DISCARD }, { runBoot, selectWorkloads }] = await Promise.all([
	import("/js/core/kernel.ts"), import("/js/core/net.ts"), import("/js/core/net-fetch.ts"), import("/js/core/block.ts"), import("/p3_workloads.mjs"),
]);
window.__p3 = null;
try {
	const conf = await (await fetch("/conf.json")).json();
	const [k, i, c] = await Promise.all([fetch("/kernel32.wasm"), fetch("/initrd.tar"), fetch("/host_contract.json")]);
	const module = await WebAssembly.compile(await k.arrayBuffer());
	const initrd = new Uint8Array(await i.arrayBuffer());
	const contract = (await c.json()).launch_parameters;
	const mem = new Uint8Array(64 * 1024 * 1024);
	const disk = {
		size: mem.length, blockSize: 512, flags: F_FLUSH | F_DISCARD,
		read(off, views) { let p = off; for (const v of views) { v.set(mem.subarray(p, p + v.length)); p += v.length; } },
		write(off, views) { let p = off; for (const v of views) { mem.set(v, p); p += v.length; } },
		flush() {}, discard() {},
	};
	const inner = fetchRoutes(undefined, {
		"pkg.freebsd.local": new URL("/pkg", location.origin).href,
		"data.freebsd.local": new URL("/data", location.origin).href,
	});
	const r = await runBoot({ Kernel, NetStack, inner, disk, module, initrd, contract,
		pkgRepo: "http://pkg.freebsd.local", bigUrl: "http://data.freebsd.local/big.bin", md5: conf.md5, reps: conf.reps,
		workloads: selectWorkloads(conf.only), log: (m) => console.log("[p3] " + m) });
	const mem2 = performance.memory ? { usedJSHeapSize: performance.memory.usedJSHeapSize } : null;
	window.__p3 = { ok: true, ...r, js_heap: mem2 };
} catch (e) {
	window.__p3 = { ok: false, error: String(e && e.stack || e) };
}
</script>`;

const stripped = new Map();
const httpErrors = [];
const server = createServer((req, res) => {
	const p = new URL(req.url, "http://x").pathname;
	const send = (type, body) => { res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-store" }); res.end(body); };
	if (p === "/") return send("text/html; charset=utf-8", PAGE);
	if (p === "/conf.json") return send("application/json", JSON.stringify({ md5, reps: REPS, only: ONLY }));
	if (p === "/kernel32.wasm") return send("application/wasm", wasmBytes);
	if (p === "/initrd.tar") return send("application/octet-stream", initrdBytes);
	if (p === "/host_contract.json") return send("application/json", contractJson);
	if (p === "/data/big.bin") return send("application/octet-stream", big);
	if (p === "/p3_workloads.mjs") return send("application/javascript; charset=utf-8", readFileSync(path.join(HERE, "p3_workloads.mjs")));
	if (pkg.handle(req, res)) return;
	if (p.startsWith("/js/core/") && p.endsWith(".ts")) {
		const abs = path.join(REPO, p);
		if (existsSync(abs)) {
			if (!stripped.has(abs)) stripped.set(abs, stripTypeScriptTypes(readFileSync(abs, "utf8"), { mode: "strip" }));
			return send("application/javascript; charset=utf-8", stripped.get(abs));
		}
	}
	if (p !== "/favicon.ico") httpErrors.push(p);
	res.writeHead(404); res.end();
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

async function oneBoot() {
	const profile = mkdtempSync(path.join(os.tmpdir(), "fbsd-p3-br-"));
	const chrome = spawn(CHROME_BIN, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--remote-debugging-port=0", `--user-data-dir=${profile}`, "--enable-features=WebAssemblyJSPromiseIntegration", "about:blank"],
		{ stdio: ["ignore", "pipe", "pipe"], detached: true });
	const pageErrors = [];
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
		page.listen("Runtime.consoleAPICalled", (p) => { const t = p.args?.[0]?.value; if (typeof t === "string" && t.startsWith("[p3]")) console.error(t); });
		await page.send("Page.navigate", { url: `http://127.0.0.1:${port}/` });
		let r = null;
		const t0 = Date.now();
		while (!r && Date.now() - t0 < 900000) {
			await new Promise((x) => setTimeout(x, 500));
			r = (await page.send("Runtime.evaluate", { expression: "window.__p3", returnByValue: true })).result?.value;
		}
		if (!r) r = { ok: false, error: "timeout" };
		return { ...r, browser: version.product, pageErrors };
	} finally {
		try { process.kill(-chrome.pid, "SIGKILL"); } catch {}
		rmSync(profile, { recursive: true, force: true });
	}
}

const boots = [];
let browserVersion = null;
for (let b = 0; b < BOOTS; b++) {
	const r = await oneBoot();
	if (!r.ok || r.pageErrors.length) { server.close(); throw new Error(`boot ${b + 1}: ${r.error ?? r.pageErrors.join("; ")}`); }
	browserVersion = r.browser;
	boots.push(r);
	console.error(`[p3] boot ${b + 1}/${BOOTS} done`);
}
server.close();
const summary = summarize(boots, workloads);
const report = {
	test: "p3_workloads_browser", date: new Date().toISOString(), browser: browserVersion,
	host: { os: `${os.type()} ${os.release()} ${os.arch()}`, cpu: os.cpus()[0]?.model, cpus: os.cpus().length },
	bundle: bundleDir, kernel_sha256: createHash("sha256").update(wasmBytes).digest("hex"), initrd_sha256: createHash("sha256").update(initrdBytes).digest("hex"),
	launch_parameters: { cmdline: contract.cmdline, memory_mib: contract.memory_mib.tested_profile, cpus: contract.cpus, jit: contract.jit },
	boots: BOOTS, reps: REPS,
	passed: Object.values(summary).every((s) => s.ok) && httpErrors.length === 0,
	prompt_ms: { p50: quantile(boots.map((x) => x.prompt_ms), 0.5), p95: quantile(boots.map((x) => x.prompt_ms), 0.95) },
	summary, httpErrors, raw: boots.map(({ browser, pageErrors, ...x }) => x),
};
mkdirSync(path.dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ passed: report.passed, browser: report.browser, prompt_ms: report.prompt_ms, summary, httpErrors }, null, 2));
process.exit(report.passed ? 0 : 1);
