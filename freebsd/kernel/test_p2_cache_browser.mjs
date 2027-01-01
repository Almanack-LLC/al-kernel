#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The bundle server's HTTP caching, as unkernel's server has it: the
// bundle's files are "no-cache" with a strong ETag, so a second visit in the
// same browser revalidates them (304) instead of downloading them again.
// Runs the interactive bundle's or the complete system's bin/serve_browser.mjs in headless
// Chromium, one profile, two visits to /nsh/ (each to the shell prompt):
//   first       the visit gets kernel32.wasm and initrd.tar (200), each with
//               an ETag and cache-control no-cache; candidate-boot.json is
//               no-store
//   second      a new tab, same profile: kernel32.wasm and initrd.tar are
//               304, and the only 200 is the no-store candidate-boot.json
//   booted      both visits reach the shell prompt and halt cleanly
// The complete system has no initrd.tar but its disk, which is read by ranges:
//   first       the first request for it is answered with 206, and it is
//               immutable, its name being its hash
//   second      the first request for it is a 304 or none, and nearly all of
//               it comes from the browser's cache
//   clean       no page exception, no HTTP error, no request off the origin
//
//   node test_p2_cache_browser.mjs [--bundle DIR] [--out FILE]

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { get } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { guestOf } from "./guest_profile.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const getFlag = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : null; };
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const GUEST = guestOf(bundleRoot);
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/p2_cache_browser_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (GUEST.system ? 900000 : 300000));

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p2-cache-"));
const httpErrors = [];
let visit = 0;
const requests = [[], [], []];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const { server, relay } = createBundleServer({
	bundleRoot,
	onRequest: (r) => {
		if (r.status >= 400 && r.path !== "/favicon.ico") httpErrors.push(r);
		requests[visit].push(r);
	},
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const SPORT = server.address().port;
const origin = `http://127.0.0.1:${SPORT}`;

const child = spawn(chromeBin, [
	"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
	"--window-size=1280,800", "--remote-debugging-port=0", `--user-data-dir=${path.join(tmpDir, "profile")}`,
	"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
], { stdio: ["ignore", "pipe", "pipe"], detached: true });
const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} };
let stderrBuf = "";
const wsUrl = new Promise((res, rej) => {
	child.stderr.on("data", (c) => { stderrBuf += c; const m = stderrBuf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); });
	child.once("exit", (code) => rej(new Error(`Chrome exited early (${code})`)));
	setTimeout(() => rej(new Error("no DevTools URL")), 10000).unref();
});

async function cdp(url) {
	const ws = new WebSocket(url);
	await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("ws error")); });
	let id = 1; const pending = new Map(); const listeners = new Map();
	ws.onclose = () => { for (const p of pending.values()) p.rej(new Error("DevTools connection closed")); pending.clear(); };
	ws.onmessage = (ev) => {
		const m = JSON.parse(String(ev.data));
		if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(m.error.message)) : p.res(m.result); }
		else if (m.method) for (const fn of listeners.get(m.method) ?? []) fn(m.params);
	};
	return {
		send: (method, params = {}) => new Promise((res, rej) => { const i = id++; if (ws.readyState !== WebSocket.OPEN) return rej(new Error("DevTools connection closed")); pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); }),
		on: (method, fn) => { if (!listeners.has(method)) listeners.set(method, []); listeners.get(method).push(fn); },
		close: () => { try { ws.close(); } catch {} },
	};
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const checks = {}, got = {};
const pageExceptions = [], offOrigin = [];
const CON = "FreeBSD console";
let browser, devtools, error = null;
const pages = [];

async function openPage(query) {
	const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
	const page = await cdp(`ws://${devtools}/devtools/page/${targetId}`);
	await page.send("Page.enable");
	await page.send("Runtime.enable");
	await page.send("Network.enable");
	page.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	page.on("Network.requestWillBeSent", (p) => { const u = p.request?.url ?? ""; if (!u.startsWith(origin) && !u.startsWith("data:") && !u.startsWith("blob:") && u !== "about:blank") offOrigin.push(u); });
	page.on("Network.webSocketCreated", (p) => { if (!String(p.url).startsWith(`ws://127.0.0.1:${SPORT}/`)) offOrigin.push(p.url); });
	const ev = async (expression) => {
		const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};
	const text = (label) => ev(`(() => {
		const i = document.querySelector('input[aria-label=${JSON.stringify(label)}]');
		const rows = i && i.parentElement && i.parentElement.parentElement && i.parentElement.parentElement.children[0];
		return rows ? [...rows.children].map((c) => [c.getBoundingClientRect().top, c.textContent]).sort((x, y) => x[0] - y[0]).map((r) => r[1]).join("\\n").replace(/\\s+$/, "") : null;
	})()`);
	const waitFor = async (what, pred, ms = 30000) => {
		const end = Math.min(deadline, Date.now() + ms);
		while (Date.now() < end) { const v = await pred(); if (v) return v; await sleep(60); }
		throw new Error(`timed out: ${what}`);
	};
	const waitText = (label, re, ms) => waitFor(`${re} in ${label}`, async () => (await text(label))?.match(re), ms);
	const key = async (k, code, vk) => {
		await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
		await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
	};
	const line = async (s) => { if (s) await page.send("Input.insertText", { text: s }); await key("Enter", "Enter", 13); };
	let seq = 0;
	const run = async (cmd, ms = 60000) => {
		const tag = `M${++seq}_`;
		await line(`${cmd}; echo ${tag}$?_`);
		const m = await waitText(CON, new RegExp(`\\n([\\s\\S]*)\\n${tag}(\\d+)_(?:\\n|$)`), ms);
		return { out: m[1], rc: Number(m[2]) };
	};
	await page.send("Page.navigate", { url: `${origin}/nsh/${query}` });
	const p = { page, ev, text, run, targetId };
	p.boot = async () => {
		await waitText(CON, GUEST.ready, GUEST.bootMs);
		await line(GUEST.start);
		await waitText(CON, /\n#(?:\n\[\s*\d+\.\d+\] [^\n]*)*$/, 60000);
	};
	p.halt = async () => {
		await line(GUEST.halt);
		await waitFor("halt status", async () => /exited: halt \(code 0\)/.test(await ev("document.body.innerText")), GUEST.haltMs);
	};
	p.close = async () => { page.close(); await browser.send("Target.closeTarget", { targetId }); };
	pages.push(p);
	return p;
}

const ROOT_FILE = GUEST.rootFile(bundleRoot);
/** The headers the server sends for one path (a plain GET, no validators). */
function headersOf(p) {
	return new Promise((resolve) => {
		get({ host: "127.0.0.1", port: SPORT, path: p }, (res) => { res.resume(); res.on("end", () => resolve({ status: res.statusCode, cache: res.headers["cache-control"], etag: res.headers.etag ?? null })); })
			.on("error", (e) => resolve({ error: String(e) }));
	});
}

const summarize = (rs) => {
	const of = (p) => rs.filter((r) => r.path === p).map((r) => r.status);
	return { requests: rs.length, wire_bytes: rs.reduce((n, r) => n + r.wireBytes, 0), kernel: of("/kernel32.wasm"), root: of(ROOT_FILE), root_bytes: rs.filter((r) => r.path === ROOT_FILE).reduce((n, r) => n + r.wireBytes, 0),
		statuses: rs.reduce((m, r) => ((m[r.status] = (m[r.status] ?? 0) + 1), m), {}),
		fresh: rs.filter((r) => r.status === 200).map((r) => `${r.path} ${r.wireBytes}`) };
};

try {
	devtools = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	browser = await cdp(await wsUrl);

	visit = 1;
	const a = await openPage("");
	await a.boot();
	await a.halt();
	await a.close();
	visit = 2;
	const b = await openPage("");
	await b.boot();
	await b.halt();
	await b.close();
	visit = 0;
	got.first = summarize(requests[1]);
	delete (got.first.fresh);
	got.second = summarize(requests[2]);
	got.headers = { kernel: await headersOf("/kernel32.wasm"), root: await headersOf(ROOT_FILE), boot: await headersOf("/candidate-boot.json") };
	checks.first = got.first.kernel.join() === "200" && (GUEST.system ? got.first.root.length > 0 && got.first.root.every((s) => s === 206) : got.first.root.join() === "200") &&
		got.headers.kernel.cache === "no-cache" && /^"[0-9a-f]{64}-[0-9a-f]+"$/.test(got.headers.kernel.etag ?? "") &&
		got.headers.root.cache === (GUEST.system ? "public, max-age=31536000, immutable" : "no-cache") && (GUEST.system ? /^"[0-9a-f]{16}-[0-9a-f]+"$/ : /^"[0-9a-f]{64}-[0-9a-f]+"$/).test(got.headers.root.etag ?? "") &&
		got.headers.boot.cache === "no-store" && got.headers.boot.etag === null;
	got.second.ratio = got.second.wire_bytes / got.first.wire_bytes;
	// Only what the server sends no-store may come again in full.
	const NO_STORE = new Set(["/candidate-boot.json"]);
	checks.second = got.second.kernel.join() === "304" && (GUEST.system ? got.second.root.every((s) => s === 304 || s === 206) && got.second.root_bytes < got.first.root_bytes / 10 : got.second.root.join() === "304") &&
		got.second.fresh.every((f) => NO_STORE.has(f.split(" ")[0]));
	checks.booted = true;
} catch (e) {
	error = String(e?.stack ?? e);
	got.terminals = [];
	for (const p of pages) got.terminals.push(await p.text(CON).then((t) => t?.slice(-900), () => null));
}
got.page_exceptions = pageExceptions;
got.http_errors = httpErrors;
got.off_origin_requests = offOrigin;
checks.clean = pageExceptions.length === 0 && httpErrors.length === 0 && offOrigin.length === 0;
const names = ["first", "second", "booted", "clean"];
for (const n of names) checks[n] = checks[n] === true;
const report = { test: "p2_cache_browser", date: new Date().toISOString(), bundle: bundleRoot, checks, got, error, passed: !error && names.every((n) => checks[n]) };
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
browser?.close();
killGroup("SIGKILL");
await new Promise((r) => { if (child.exitCode !== null || child.signalCode !== null) r(); else { child.once("exit", r); setTimeout(r, 5000).unref(); } });
relay?.close();
server.closeAllConnections?.();
server.close();
rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
process.exit(report.passed ? 0 : 1);
