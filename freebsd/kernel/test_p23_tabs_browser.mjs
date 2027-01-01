#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.3 terminal tabs in the NSH page. It boots a packaged bundle, served by
// its own bin/serve_browser.mjs, in headless Chromium and drives the page
// as a user does (CDP mouse and keyboard; terminal text read from the DOM):
//   plus_disabled_early  "New terminal" is disabled before fbsd-ttyd connects
//   ready                it becomes enabled once the guest's /.profile has
//                        started fbsd-ttyd (the page's NetStack serves it)
//   open                 a click opens tab "sh 1", selected and focused, with
//                        a login shell's prompt (TERM=xterm, LANG=C.UTF-8)
//   size                 the tab's pty has the console's size (stty size)
//   second               "sh 2" is another login shell (another $$)
//   switch               the console tab takes the focus back, and what is
//                        typed there runs on the console, not in a tab
//   interrupt            Ctrl-C ends a tab's foreground loop (exit 130)
//   resize               a smaller page resizes the active tab's pty
//   isolated             with ?net=0 the guest reaches nothing beyond the page: an HTTP
//                        fetch to an address and one to a name both fail, and
//                        the page makes no request off its own origin
//   exit                 `exit` in "sh 2" removes the tab
//   close                closing "sh 1" removes it and ends its shell
//                        (SIGHUP; gone, seen from the console)
//   quick_close          tabs closed as soon as they are there leave nothing, and the
//                        next one works
//   exits_at_once        with a program that ends at once in place of the shell, the
//                        tab goes by itself, 10 times
//   halt_opening         a tab whose session the guest has not connected is gone as
//                        soon as the system has halted
//   halt                 clean poweroff, status "exited: halt (code 0)"
//   clean                no page exception, no HTTP error
// With --no-tabs (a root without fbsd-ttyd, the minimal one) it checks that
// "New terminal" stays disabled while the console works, and halts.
//
//   node test_p23_tabs_browser.mjs [--bundle DIR] [--no-tabs] [--out FILE]

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { guestOf, testedOf } from "./guest_profile.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
function getFlag(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const noTabs = process.argv.includes("--no-tabs");
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, noTabs ? "out/release-candidate" : "out/release-candidate-interactive"));
const GUEST = guestOf(bundleRoot);
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, `out/p2/p23_tabs_browser${noTabs ? "_minimal" : ""}_result.json`));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (GUEST.system ? 600000 : 120000));

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p23-tabs-"));
const httpErrors = [];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const { server } = createBundleServer({ bundleRoot, onRequest: (r) => { if (r.status >= 400 && r.path !== "/favicon.ico") httpErrors.push(r); } });
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${server.address().port}`;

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
let browser, page, error = null;
try {
	browser = await cdp(await wsUrl);
	const { targetInfos } = await browser.send("Target.getTargets");
	const host = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	page = await cdp(`ws://${host}/devtools/page/${targetInfos.find((t) => t.type === "page").targetId}`);
	await page.send("Page.enable");
	await page.send("Runtime.enable");
	await page.send("Network.enable");
	page.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	page.on("Network.requestWillBeSent", (p) => { const u = p.request?.url ?? ""; if (!u.startsWith(origin) && !u.startsWith("data:") && !u.startsWith("blob:")) offOrigin.push(u); });
	await page.send("Page.navigate", { url: `${origin}/nsh/?net=0` });

	const ev = async (expression) => {
		const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};
	// A terminal's lines (its rows' text, scrollback included), by its accessibility label;
	// the grid's blank rows and the prompt's trailing space are trimmed.
	const text = (label) => ev(`(() => {
		const i = document.querySelector('input[aria-label=${JSON.stringify(label)}]');
		const rows = i && i.parentElement && i.parentElement.parentElement && i.parentElement.parentElement.children[0];
		// Rows in screen order: the terminal reuses row elements, so after a
		// reflow their DOM order is not the order shown.
		return rows ? [...rows.children].map((c) => [c.getBoundingClientRect().top, c.textContent]).sort((x, y) => x[0] - y[0]).map((r) => r[1]).join("\\n").replace(/\\s+$/, "") : null;
	})()`);
	const waitFor = async (label, pred, ms = 30000) => {
		const end = Math.min(deadline, Date.now() + ms);
		while (Date.now() < end) { const v = await pred(); if (v) return v; await sleep(60); }
		throw new Error(`timed out: ${label}`);
	};
	const waitText = (label, re, ms) => waitFor(`${re} in ${label}`, async () => (await text(label))?.match(re), ms);
	const attr = (sel, a) => ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); return e ? e.getAttribute(${JSON.stringify(a)}) : undefined; })()`);
	const tabs = () => ev(`JSON.stringify([...document.querySelectorAll('[role=tab]')].map((e) => [e.getAttribute('aria-label'), e.getAttribute('aria-selected') === 'true']))`).then(JSON.parse);
	const focused = () => ev("document.activeElement && document.activeElement.getAttribute('aria-label')");
	const click = async (sel) => {
		const r = await ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const b = e.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()`);
		if (!r) throw new Error(`nothing to click: ${sel}`);
		for (const type of ["mousePressed", "mouseReleased"]) await page.send("Input.dispatchMouseEvent", { type, x: r[0], y: r[1], button: "left", clickCount: 1 });
	};
	const key = async (k, code, vk, modifiers = 0) => {
		await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers });
		await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers });
	};
	const line = async (s) => { if (s) await page.send("Input.insertText", { text: s }); await key("Enter", "Enter", 13); };
	const ctrlC = async () => {
		await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Control", code: "ControlLeft", modifiers: 2, windowsVirtualKeyCode: 17 });
		await key("c", "KeyC", 67, 2);
		await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Control", code: "ControlLeft", modifiers: 0, windowsVirtualKeyCode: 17 });
	};
	const PLUS = '[aria-label="New terminal"]';
	const CON = "FreeBSD console";
	const PROMPT = GUEST.tabPrompt.replace(/\$/g, "\\$&"), AT_PROMPT = new RegExp(`${PROMPT}$`);

	await waitFor("the tab bar", async () => (await attr(PLUS, "aria-disabled")) !== undefined);
	checks.plus_disabled_early = (await attr(PLUS, "aria-disabled")) === "true";
	await waitText(CON, GUEST.ready, GUEST.bootMs);
	await line(GUEST.start);
	// The prompt, possibly followed by kernel messages printed after it.
	await waitText(CON, /\n#(?:\n\[\s*\d+\.\d+\] [^\n]*)*$/, 30000);
	const tPrompt = Date.now();
	got.browser = await ev("navigator.userAgent");

	if (noTabs) {
		await sleep(8000);
		checks.plus_stays_disabled = (await attr(PLUS, "aria-disabled")) === "true";
		await line("echo CON_$((6*7))");
		checks.console = !!(await waitText(CON, /\nCON_42\n/));
	} else {
		await waitFor("fbsd-ttyd (New terminal enabled)", async () => (await attr(PLUS, "aria-disabled")) !== "true", 60000);
		got.ready_after_prompt_ms = Date.now() - tPrompt;
		checks.ready = true;

		let t0 = Date.now();
		await click(PLUS);
		await waitText("FreeBSD sh 1", AT_PROMPT, 15000);
		got.open_ms = Date.now() - t0;
		const tl = await tabs();
		checks.open = JSON.stringify(tl) === JSON.stringify([["console", false], ["sh 1", true]]) && (await focused()) === "FreeBSD sh 1";
		await line("echo ID1_$$_${TERM}_${LANG}_; stty size");
		const id1 = await waitText("FreeBSD sh 1", /\nID1_(\d+)_xterm_C\.UTF-8_\n(\d+) (\d+)\n/);
		got.sh1 = { pid: Number(id1[1]), rows: Number(id1[2]), cols: Number(id1[3]) };
		checks.open &&= true;

		await click('[role=tab][aria-label="console"]');
		await waitFor("console focus", async () => (await focused()) === CON, 5000);
		await line("stty size; echo CON_$$_");
		const con = await waitText(CON, /\n(\d+) (\d+)\nCON_(\d+)_\n/);
		got.console = { rows: Number(con[1]), cols: Number(con[2]), pid: Number(con[3]) };
		checks.size = got.sh1.rows === got.console.rows && got.sh1.cols === got.console.cols && got.sh1.rows > 10 && got.sh1.cols > 40;
		checks.switch = !/CON_/.test((await text("FreeBSD sh 1")) ?? "");

		t0 = Date.now();
		await click(PLUS);
		await waitText("FreeBSD sh 2", AT_PROMPT, 15000);
		got.open2_ms = Date.now() - t0;
		await line("echo ID2_$$_");
		const id2 = await waitText("FreeBSD sh 2", /\nID2_(\d+)_\n/);
		got.sh2 = { pid: Number(id2[1]) };
		checks.second = got.sh2.pid !== got.sh1.pid && got.sh2.pid !== got.console.pid && (await focused()) === "FreeBSD sh 2";

		await line('/bin/sh -c "while :; do :; done"');
		await sleep(700);
		await ctrlC();
		await waitText("FreeBSD sh 2", new RegExp(`\\^C\\n${PROMPT}$`), 10000);
		await line("echo AFTER_$?_");
		got.interrupt = (await waitText("FreeBSD sh 2", /\nAFTER_(\d+)_\n/))[1];
		checks.interrupt = got.interrupt === "130";

		await page.send("Emulation.setDeviceMetricsOverride", { width: 900, height: 560, deviceScaleFactor: 1, mobile: false });
		await sleep(600);
		await line("stty size; echo RS_");
		const rs = await waitText("FreeBSD sh 2", /\n(\d+) (\d+)\nRS_\n/);
		got.resize = { rows: Number(rs[1]), cols: Number(rs[2]) };
		checks.resize = got.resize.rows < got.sh1.rows && got.resize.cols < got.sh1.cols;
		await page.send("Emulation.clearDeviceMetricsOverride");

		await line("fetch -T 5 -o /dev/null http://93.184.215.14/ >/dev/null 2>&1; echo NETA_$?_; fetch -T 5 -o /dev/null http://example.com/ >/dev/null 2>&1; echo NETN_$?_");
		const net = await waitText("FreeBSD sh 2", /\nNETA_(\d+)_\nNETN_(\d+)_\n/, 30000);
		got.isolated = { address: Number(net[1]), name: Number(net[2]), off_origin_requests: offOrigin.length };
		checks.isolated = got.isolated.address !== 0 && got.isolated.name !== 0;

		await line("exit");
		await waitFor("sh 2 removed", async () => !(await tabs()).some(([l]) => l === "sh 2"), 10000);
		checks.exit = (await tabs()).every(([l]) => l !== "sh 2");

		await click('[aria-label="Close sh 1"]');
		await waitFor("sh 1 removed", async () => (await tabs()).length === 1, 10000);
		const tl2 = await tabs();
		await waitFor("console focus after close", async () => (await focused()) === CON, 5000);
		await line(`n=0; while kill -0 ${got.sh1.pid} 2>/dev/null && [ $n -lt 100000 ]; do n=$((n+1)); done; kill -0 ${got.sh1.pid} 2>/dev/null && echo HUP_ALIVE_ || echo HUP_GONE_`);
		got.close = (await waitText(CON, /\n(HUP_ALIVE_|HUP_GONE_)(?:\n|$)/, 60000))[1];
		checks.close = JSON.stringify(tl2) === JSON.stringify([["console", true]]) && got.close === "HUP_GONE_";

		const only = async (ms) => waitFor("the console alone", async () => (await tabs()).length === 1, ms);
		for (let i = 0; i < 5; i++) {
			await click(PLUS);
			await waitFor("the new tab", async () => (await tabs()).length === 2, 5000);
			await click('[aria-label^="Close sh "]');
		}
		await sleep(1500);	// the answers to those
		got.quick_close = (await tabs()).map(([l]) => l);
		await click(PLUS);
		const last = (await waitFor("the next tab", async () => (await tabs())[1], 5000))[0];
		await waitText(`FreeBSD ${last}`, AT_PROMPT, 15000);
		await line("echo Q_$((6*7))");
		await waitText(`FreeBSD ${last}`, /\nQ_42\n/);
		checks.quick_close = got.quick_close.length === 1;
		await line("exit");
		await only(10000);

		// Another daemon, whose "shell" is uname. The session's output and end come together.
		await click('[role=tab][aria-label="console"]');
		await waitFor("console focus", async () => (await focused()) === CON, 5000);
		await line(GUEST.system ? GUEST.root("service fbsd_ttyd stop") : 'trap "" TERM; kill -TERM -1');
		await waitFor("no fbsd-ttyd", async () => (await attr(PLUS, "aria-disabled")) === "true", 10000);
		await line(GUEST.system ? GUEST.root("daemon -f /usr/local/sbin/fbsd-ttyd -s /usr/bin/uname") : "/usr/sbin/fbsd-ttyd -s /usr/bin/uname </dev/null >/dev/null 2>&1 &");
		await waitFor("the other fbsd-ttyd", async () => (await attr(PLUS, "aria-disabled")) !== "true", 10000);
		got.exits_at_once = 0;
		for (let i = 0; i < 10; i++) {
			await click(PLUS);
			await sleep(100);	// it can be there and gone before the test looks
			await only(5000);
			got.exits_at_once++;
		}
		checks.exits_at_once = got.exits_at_once === 10;

		// A stopped daemon keeps its connection and answers no open.
		await click('[role=tab][aria-label="console"]');
		await line(`${GUEST.system ? GUEST.root("pkill -STOP fbsd-ttyd") : "kill -STOP -1"}; echo STOPPED_$?_`);
		await waitText(CON, /\nSTOPPED_0_\n/);
		await click(PLUS);
		await waitFor("the tab that waits", async () => (await tabs()).length === 2, 5000);
		await sleep(300);
		got.opening = (await tabs()).length;
		await click('[role=tab][aria-label="console"]');
		await waitFor("console focus", async () => (await focused()) === CON, 5000);
	}

	await line(GUEST.halt);
	await waitFor("halt status", async () => /exited: halt \(code 0\)/.test(await ev("document.body.innerText")), GUEST.haltMs);
	checks.halt = true;
	if (!noTabs) {
		const t0 = Date.now();
		await waitFor("no tab but the console", async () => (await tabs()).length === 1, 15000);
		got.halt_opening_ms = Date.now() - t0;
		checks.halt_opening = got.opening === 2 && got.halt_opening_ms < 2000;
	}
} catch (e) {
	error = String(e?.stack ?? e);
	// Each terminal's last lines, for the report.
	got.terminals = await page?.send("Runtime.evaluate", { returnByValue: true, expression: `Object.fromEntries([...document.querySelectorAll('input[aria-label^="FreeBSD"]')].map((i) => [i.getAttribute('aria-label'), [...i.parentElement.parentElement.children[0].children].map((c) => [c.getBoundingClientRect().top, c.textContent]).sort((x, y) => x[0] - y[0]).map((r) => r[1]).join("\\n").replace(/\\s+$/, "").slice(-600)]))` }).then((r) => r.result?.value, () => null);
}
got.page_exceptions = pageExceptions;
got.http_errors = httpErrors;
got.off_origin_requests = offOrigin;
checks.clean = pageExceptions.length === 0 && httpErrors.length === 0 && offOrigin.length === 0;
const names = noTabs ? ["plus_disabled_early", "plus_stays_disabled", "console", "halt", "clean"]
	: ["plus_disabled_early", "ready", "open", "size", "switch", "second", "interrupt", "resize", "isolated", "exit", "close", "quick_close", "exits_at_once", "halt_opening", "halt", "clean"];
for (const n of names) checks[n] = checks[n] === true;
const report = {
	test: noTabs ? "p23_tabs_browser_minimal" : "p23_tabs_browser",
	bundle: bundleRoot,
	...testedOf(bundleRoot),
	note: "CDP-synthesized mouse and keyboard in headless desktop Chromium; terminal text read from the NSH DOM.",
	passed: !error && names.every((n) => checks[n]),
	checks, got, error,
};
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
browser?.close(); page?.close();
killGroup("SIGKILL");
await new Promise((r) => { if (child.exitCode !== null || child.signalCode !== null) r(); else { child.once("exit", r); setTimeout(r, 5000).unref(); } });
server.close();
rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
process.exit(report.passed ? 0 : 1);
