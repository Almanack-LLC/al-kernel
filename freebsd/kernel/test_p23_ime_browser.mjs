#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.3 IME check for the browser NSH terminal. It boots the packaged bundle,
// served by its own bin/serve_browser.mjs, in headless Chromium and types
// through the engine's composition path (CDP Input.imeSetComposition, then
// Input.insertText to commit; Chromium fires compositionstart, update and
// end on the focused element):
//   1. Canonical mode (sh builtin `read`, the kernel tty echoes): compose
//      "zhong" -> "中" -> "中文" and commit. Nothing reaches the guest before
//      the commit, and the guest reads "中文": 2 characters in the root's
//      C.UTF-8 locale, the 6 bytes of its UTF-8 in the C locale.
//   2. Raw mode (sh's libedit prompt): compose and commit "你好" inside a
//      command line, then run it. The guest prints it intact.
//   3. A composition cancelled with an empty commit sends nothing.
//   4. Focus stays in the terminal; ASCII typed after IME still works.
//   5. Clean poweroff, NSH status `exited: halt (code 0)`, no page errors.
// This is CDP-synthesized IME on desktop Chromium, not a real OS input
// method or a mobile keyboard; the report says so.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
function getFlag(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/p23_ime_browser_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? 60000);

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p23-ime-"));
const httpErrors = [];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const { server } = createBundleServer({ bundleRoot, onRequest: (r) => { if (r.status >= 400) httpErrors.push(r); } });
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const targetUrl = `http://127.0.0.1:${server.address().port}/nsh/`;
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");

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

let browser, page;
const consoleProblems = [], pageExceptions = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let report;
try {
	browser = await cdp(await wsUrl);
	const { targetInfos } = await browser.send("Target.getTargets");
	const host = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	page = await cdp(`ws://${host}/devtools/page/${targetInfos.find((t) => t.type === "page").targetId}`);
	await page.send("Page.enable");
	await page.send("Runtime.enable");
	page.on("Runtime.consoleAPICalled", (p) => { if (p.type === "error" || p.type === "warning") consoleProblems.push((p.args ?? []).map((a) => a.value ?? a.description).join(" ")); });
	page.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	// Read-only observers: guest console output (fd_write) and composition events.
	await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
		window.__out = ""; window.__comp = [];
		for (const t of ["compositionstart", "compositionupdate", "compositionend"])
			document.addEventListener(t, (e) => window.__comp.push(t + ":" + (e.data ?? "")), true);
		const dec = new TextDecoder(); const inst = WebAssembly.instantiate;
		WebAssembly.instantiate = async function (mod, imports) {
			const w = imports && imports.wasi_snapshot_preview1, mem = imports && imports.env && imports.env.memory;
			if (w && typeof w.fd_write === "function" && mem) {
				const fw = w.fd_write;
				w.fd_write = function (fd, iovs, n) {
					if (fd === 1 || fd === 2) try {
						const dv = new DataView(mem.buffer), u8 = new Uint8Array(mem.buffer);
						for (let i = 0; i < n; i++) { const p = dv.getUint32(iovs + i * 8, true), l = dv.getUint32(iovs + i * 8 + 4, true); window.__out += dec.decode(u8.slice(p, p + l), { stream: true }); }
					} catch {}
					return fw.apply(this, arguments);
				};
			}
			return inst.apply(this, arguments);
		};
	})();` });
	await page.send("Page.navigate", { url: targetUrl });

	const ev = async (expression) => {
		const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};
	const out = () => ev("window.__out");
	const waitFor = async (label, pred) => {
		while (Date.now() < deadline) { const v = await pred(); if (v) return v; await sleep(60); }
		throw new Error(`timed out: ${label}; OUT=${JSON.stringify((await out()).slice(-300))}`);
	};
	const key = async (k, code, vk) => {
		await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
		await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
	};
	const enter = () => key("Enter", "Enter", 13);
	const type = (text) => page.send("Input.insertText", { text });
	const compose = async (steps) => { for (const s of steps) { await page.send("Input.imeSetComposition", { text: s, selectionStart: s.length, selectionEnd: s.length }); await sleep(40); } };
	const promptCount = async () => ((await out()).match(/(?:^|\n)# /g) ?? []).length;

	await waitFor("init prompt", async () => /Enter full pathname of shell or RETURN/.test(await out()));
	await enter();
	await waitFor("sh prompt", async () => (await promptCount()) >= 1);
	const ua = await ev("navigator.userAgent");

	// 1. Canonical mode.
	await type('read -r ime_x; printf "%s=[%s] n=%s b=%s\\n" IME_A "$ime_x" "${#ime_x}" "$(LC_ALL=C /bin/sh -c \'printf %s "${#1}"\' sh "$ime_x")"'); await enter();
	await sleep(300);
	const before1 = await out();
	await compose(["z", "zh", "zhong", "中", "中w", "中文"]);
	await sleep(300);
	const leakedBeforeCommit1 = (await out()).length !== before1.length;
	await type("中文");
	await sleep(150);
	await enter();
	const a = await waitFor("IME_A", async () => (await out()).match(/^IME_A=\[(.*)\] n=(\d+) b=(\d+)\r?$/m));

	// 2. Raw mode (libedit prompt).
	await waitFor("prompt after A", async () => /\n# $/.test(await out()));
	await type('printf "%s=[%s]\\n" IME_B ');
	await compose(["n", "ni", "你", "你h", "你hao", "你好"]);
	await sleep(300);
	const domDuringComposition = await ev("document.body.innerText");
	await type("你好");
	await sleep(150);
	await enter();
	const b = await waitFor("IME_B", async () => (await out()).match(/^IME_B=\[(.*)\]\r?$/m));

	// 3. Cancelled composition: an empty commit must send nothing.
	await waitFor("prompt after B", async () => /\n# $/.test(await out()));
	await type('printf "%s=[%s]\\n" IME_C x');
	await compose(["d", "de", "的"]);
	await page.send("Input.imeSetComposition", { text: "", selectionStart: 0, selectionEnd: 0 });
	await type("");
	await sleep(200);
	await type("y");
	await enter();
	const c = await waitFor("IME_C", async () => (await out()).match(/^IME_C=\[(.*)\]\r?$/m));

	// 4. Focus and plain ASCII after IME.
	const focusInTerminal = await ev("(() => { const a = document.activeElement; return !!a && a !== document.body; })()");
	await waitFor("prompt after C", async () => /\n# $/.test(await out()));
	await type('printf "%s_%s\\n" ASCII OK'); await enter();
	await waitFor("ASCII_OK", async () => /^ASCII_OK\r?$/m.test(await out()));

	// 5. Clean poweroff.
	await type('trap "" TERM; kill -TERM -1; wait; kill -USR2 1'); await enter();
	const finalDom = await waitFor("exited: halt (code 0)", async () => { const t = await ev("document.body.innerText"); return t.includes("exited: halt (code 0)") ? t : null; });
	const comp = await ev("window.__comp");
	const guestOut = await out();

	const checks = {
		canonical_nothing_sent_before_commit: !leakedBeforeCommit1,
		canonical_guest_read_utf8_intact: a[1] === "中文",
		canonical_guest_read_2_chars_in_c_utf8: a[2] === "2",
		canonical_guest_read_6_bytes: a[3] === "6",
		raw_libedit_utf8_intact: b[1] === "你好",
		raw_no_preedit_leak: !/IME_B ni|IME_B 你h|zhong/.test(guestOut),
		cancelled_composition_sends_nothing: c[1] === "xy",
		composition_events_seen: comp.includes("compositionstart:") && comp.some((e) => e.startsWith("compositionend:")),
		focus_stays_in_terminal: focusInTerminal,
		no_replacement_char: !guestOut.includes("\uFFFD") && !finalDom.includes("\uFFFD"),
		clean_halt_exit_0: finalDom.includes("exited: halt (code 0)"),
		zero_http_errors: httpErrors.length === 0,
		zero_page_exceptions: pageExceptions.length === 0,
		zero_console_errors_or_warnings: consoleProblems.length === 0,
	};
	report = {
		test: "p23_ime_browser",
		scope: "CDP-synthesized IME composition on desktop headless Chromium; not a real OS IME or a mobile keyboard",
		user_agent: ua,
		bundle_root: bundleRoot,
		kernel32_sha256: sha(path.join(bundleRoot, "kernel32.wasm")),
		initrd_sha256: sha(path.join(bundleRoot, "initrd.tar")),
		got: { canonical: a[1], canonical_chars: Number(a[2]), canonical_bytes: Number(a[3]), raw: b[1], cancelled: c[1] },
		composition_events: comp,
		dom_during_composition_tail: domDuringComposition.slice(-200),
		http_errors: httpErrors, page_exceptions: pageExceptions, console_problems: consoleProblems,
		checks,
		passed: Object.values(checks).every(Boolean),
	};
} catch (e) {
	report = { test: "p23_ime_browser", passed: false, error: String(e?.stack ?? e), page_exceptions: pageExceptions, console_problems: consoleProblems };
} finally {
	page?.close(); browser?.close();
	killGroup("SIGTERM"); await sleep(300); killGroup("SIGKILL");
	server.closeAllConnections?.(); server.close();
	try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
}
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ passed: report.passed, checks: report.checks, got: report.got, error: report.error }, null, 1));
process.exit(report.passed ? 0 : 1);
