#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Host files into the guest, as unkernel's page has it (drop.ts, upload.ts):
// the NSH page's Send files… and drops go to the guest's ~/Downloads.
// Runs the bin/serve_browser.mjs of the interactive bundle (the data disk on, so
// ~ is /data/home) or of the complete system's in headless Chromium, and checks:
//   picker      Send files… with the browser's file chooser (CDP intercepts
//               it): a 3 MiB file lands as ~/Downloads/big.bin, its md5 as
//               sent
//   drop        a file dropped on the page lands under its own name, a
//               quote and spaces in it ("it's a b.txt"), its bytes as sent
//   no_replace  the same name dropped again lands as "it's a b (2).txt";
//               the first is unchanged
//   taken       a name held by a directory or an empty file is skipped:
//               "taken.txt" lands as "taken (3).txt", both left as they were
//   no_partial  nothing hidden (.upload.*) is left in ~/Downloads
//   disabled    Send files… is disabled before fbsd-ttyd connects
//   clean       no page exception, no HTTP error, no request off the origin
//
//   node test_p2_upload_browser.mjs [--bundle DIR] [--out FILE]

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { guestOf } from "./guest_profile.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const getFlag = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : null; };
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const GUEST = guestOf(bundleRoot);
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/p2_upload_browser_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (GUEST.system ? 900000 : 300000));

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p2-upload-"));
const BIG = randomBytes(3 * 1024 * 1024);
const BIG_MD5 = createHash("md5").update(BIG).digest("hex");
const bigPath = path.join(tmpDir, "big.bin");
writeFileSync(bigPath, BIG);
const SMALL = "dropped through the page\n";
const SMALL_MD5 = createHash("md5").update(SMALL).digest("hex");

const httpErrors = [];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const { server, relay } = createBundleServer({
	bundleRoot,
	onRequest: (r) => { if (r.status >= 400 && r.path !== "/favicon.ico") httpErrors.push(r); },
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

const SEND = '[aria-label="Send files"]';
const statusLine = (p) => p.ev(`(() => { const t = [...document.querySelectorAll("*")].filter((e) => e.children.length === 0 && /^(uploaded|upload of|uploading) /.test(e.textContent)); return t.length ? t[t.length - 1].textContent : null; })()`);
const waitUploaded = async (p, name) => {
	const end = Math.min(deadline, Date.now() + 60000);
	while (Date.now() < end) {
		const s = await statusLine(p);
		got.last_status = s ?? await p.ev(`document.body.innerText.slice(-300)`);
		if (s && s.startsWith("upload of ")) throw new Error(s);
		if (s && s.startsWith("uploaded ") && s.endsWith(`/${name}`)) return s.slice("uploaded ".length);
		await sleep(60);
	}
	throw new Error(`timed out: upload of ${name}`);
};
const dropFile = (p, name, text) => p.ev(`(() => {
	const dt = new DataTransfer();
	dt.items.add(new File([${JSON.stringify(text)}], ${JSON.stringify(name)}, { type: "text/plain" }));
	document.body.dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
	return true;
})()`);

try {
	devtools = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	browser = await cdp(await wsUrl);

	const a = await openPage("");
	// Before the daemon: the button is there and disabled.
	for (const end = Date.now() + 30000; !(await a.ev(`!!document.querySelector(${JSON.stringify(SEND)})`)); await sleep(30)) {
		if (Date.now() > end) throw new Error("timed out: the app");
	}
	got.disabled_early = await a.ev(`document.querySelector(${JSON.stringify(SEND)})?.getAttribute("aria-disabled")`);
	await a.boot();
	const end = Date.now() + 60000;
	while ((await a.ev(`document.querySelector(${JSON.stringify(SEND)}).getAttribute("aria-disabled")`)) === "true") {
		if (Date.now() > end) throw new Error("timed out: fbsd-ttyd");
		await sleep(100);
	}
	checks.disabled = got.disabled_early === "true";

	// Send files…: the browser's chooser, answered through CDP.
	await a.page.send("DOM.enable");
	await a.page.send("Page.setInterceptFileChooserDialog", { enabled: true });
	const chooser = new Promise((res) => a.page.on("Page.fileChooserOpened", res));
	const r = await a.ev(`(() => { const b = document.querySelector(${JSON.stringify(SEND)}).getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()`);
	for (const type of ["mousePressed", "mouseReleased"]) await a.page.send("Input.dispatchMouseEvent", { type, x: r[0], y: r[1], button: "left", clickCount: 1 });
	const opened = await Promise.race([chooser, sleep(10000).then(() => null)]);
	if (!opened) throw new Error("no file chooser");
	got.chooser_mode = opened.mode;
	await a.page.send("DOM.setFileInputFiles", { files: [bigPath], backendNodeId: opened.backendNodeId });
	const bigAt = await waitUploaded(a, "big.bin");
	const bigSum = await a.run(`md5 -q ${JSON.stringify(bigAt)}`);
	got.picker = { path: bigAt, md5: bigSum.out.trim().split("\n").pop(), want: BIG_MD5 };
	checks.picker = bigAt.endsWith("/Downloads/big.bin") && bigSum.rc === 0 && got.picker.md5 === BIG_MD5;

	const NAME = "it's a b.txt";
	await dropFile(a, NAME, SMALL);
	const first = await waitUploaded(a, NAME);
	const s1 = await a.run(`md5 -q "$HOME/Downloads/it's a b.txt"`);
	got.drop = { path: first, md5: s1.out.trim().split("\n").pop() };
	checks.drop = first.endsWith("/Downloads/it's a b.txt") && s1.rc === 0 && got.drop.md5 === SMALL_MD5;

	await dropFile(a, NAME, "second\n");
	const second = await waitUploaded(a, "it's a b (2).txt");
	const s2 = await a.run(`md5 -q "$HOME/Downloads/it's a b (2).txt" "$HOME/Downloads/it's a b.txt"`);
	const sums = s2.out.trim().split("\n").slice(-2);
	got.no_replace = { path: second, md5: sums };
	checks.no_replace = second.endsWith("/Downloads/it's a b (2).txt") && s2.rc === 0 &&
		sums[0] === createHash("md5").update("second\n").digest("hex") && sums[1] === SMALL_MD5;

	// Names that are taken by anything are skipped: a directory, an empty file.
	await a.run(`mkdir "$HOME/Downloads/taken.txt"; : > "$HOME/Downloads/taken (2).txt"`);
	await dropFile(a, "taken.txt", "third\n");
	const third = await waitUploaded(a, "taken (3).txt");
	const s3 = await a.run(`[ -d "$HOME/Downloads/taken.txt" ] && [ ! -s "$HOME/Downloads/taken (2).txt" ] && md5 -q "$HOME/Downloads/taken (3).txt"`);
	got.taken = { path: third, md5: s3.out.trim().split("\n").pop(), rc: s3.rc };
	checks.taken = third.endsWith("/Downloads/taken (3).txt") && s3.rc === 0 && got.taken.md5 === createHash("md5").update("third\n").digest("hex");

	const left = await a.run(`echo LEFT: ~/Downloads/.upload.*`);
	got.no_partial = left.out.trim().split("\n").pop();
	checks.no_partial = /^LEFT: \S*\/Downloads\/\.upload\.\*$/.test(got.no_partial);

	await a.halt();
} catch (e) {
	error = String(e?.stack ?? e);
	got.terminals = [];
	for (const p of pages) got.terminals.push(await p.text(CON).then((t) => t?.slice(-900), () => null));
}
got.page_exceptions = pageExceptions;
got.http_errors = httpErrors;
got.off_origin_requests = offOrigin;
checks.clean = pageExceptions.length === 0 && httpErrors.length === 0 && offOrigin.length === 0;
const names = ["picker", "drop", "no_replace", "taken", "no_partial", "disabled", "clean"];
for (const n of names) checks[n] = checks[n] === true;
const report = { test: "p2_upload_browser", date: new Date().toISOString(), bundle: bundleRoot, checks, got, error, passed: !error && names.every((n) => checks[n]) };
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
for (const p of pages) p.page.close();
browser?.close();
killGroup("SIGKILL");
await new Promise((r) => { if (child.exitCode !== null || child.signalCode !== null) r(); else { child.once("exit", r); setTimeout(r, 5000).unref(); } });
relay?.close();
server.closeAllConnections?.();
server.close();
rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
process.exit(report.passed ? 0 : 1);
