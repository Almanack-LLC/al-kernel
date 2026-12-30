// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// For tests: a bundle's NSH page in headless Chrome, driven over the DevTools
// protocol. One browser profile, so /data outlives pages and killed browsers.
//
//   const c = await openChrome({ bundle, profile, init });
//   const p = await c.open("?disk=0");		// booted, at the shell's prompt
//   const { out, rc } = await p.run("ls");		// a command on the console
//   await p.sync(); await p.halt(); await p.close();	// or p.crash()
//   await c.kill(); await c.launch();			// SIGKILL to the whole browser
//   await c.end();

import { spawn } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function cdp(url) {
	const ws = new WebSocket(url);
	await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("DevTools connection failed")); });
	let id = 0;
	const pending = new Map(), listeners = new Map();
	ws.onclose = () => { for (const p of pending.values()) p[1](new Error("DevTools connection closed")); pending.clear(); };
	ws.onmessage = (ev) => {
		const m = JSON.parse(String(ev.data)), p = pending.get(m.id);
		if (m.method) for (const fn of listeners.get(m.method) ?? []) fn(m.params);
		if (!p) return;
		pending.delete(m.id);
		m.error ? p[1](new Error(m.error.message)) : p[0](m.result);
	};
	return {
		send: (method, params = {}) => new Promise((res, rej) => { if (ws.readyState !== WebSocket.OPEN) return rej(new Error("DevTools connection closed")); pending.set(++id, [res, rej]); ws.send(JSON.stringify({ id, method, params })); }),
		on: (method, fn) => { listeners.set(method, [...(listeners.get(method) ?? []), fn]); },
		close: () => ws.close(),
	};
}

/** `init` is a script each page runs before its own; `serve(server)` may add routes. With `origin` that server's page is used, not a bundle's. */
export async function openChrome({ bundle, origin, profile, init = null, serve = null }) {
	const chrome = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
	let server = null;
	if (!origin) {
		const { createBundleServer } = await import(pathToFileURL(path.join(bundle, "bin/serve_browser.mjs")).href);
		({ server } = createBundleServer({ bundleRoot: bundle }));
		serve?.(server);
		await new Promise((r) => (server.listening ? r() : server.listen(0, "127.0.0.1", r)));
		origin = `http://127.0.0.1:${server.address().port}`;
	}
	const c = { child: null, origin };
	let top = null, host = null;

	c.launch = async () => {
		c.child = spawn(chrome, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--window-size=1280,800",
			"--remote-debugging-port=0", `--user-data-dir=${profile}`, "--enable-features=WebAssemblyJSPromiseIntegration", "about:blank"],
		{ stdio: ["ignore", "ignore", "pipe"], detached: true });
		const url = await new Promise((res, rej) => {
			let err = "";
			c.child.stderr.on("data", (b) => { err += b; const m = err.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); });
			c.child.once("exit", () => rej(new Error("Chrome exited early")));
			setTimeout(() => rej(new Error("no DevTools URL")), 20000).unref();
		});
		host = url.match(/^ws:\/\/([^/]+)/)[1];
		top = await cdp(url);
	};
	/** The signal the browser ended by. */
	c.kill = async () => {
		if (!c.child) return null;
		const gone = new Promise((r) => c.child.once("exit", (code, signal) => r(signal)));
		try { process.kill(-c.child.pid, "SIGKILL"); } catch {}
		const signal = await gone;
		c.child = null;
		return signal;
	};
	c.end = async () => {
		await c.kill().catch(() => {});
		server?.closeAllConnections?.();
		server?.close();
	};

	/** The DevTools of the whole browser. */
	c.browser = (method, params) => top.send(method, params);
	/** `ready(page)` waits for the page instead of the single-user shell's prompt. */
	c.open = async (query = "", ready = null) => {
		const { targetId } = await top.send("Target.createTarget", { url: "about:blank" });
		const page = await cdp(`ws://${host}/devtools/page/${targetId}`);
		await page.send("Page.enable");
		await page.send("Inspector.enable");
		if (init) await page.send("Page.addScriptToEvaluateOnNewDocument", { source: init });
		const p = { page };
		p.ev = async (expression) => {
			const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
			if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
			return r.result?.value;
		};
		/** A terminal's lines on the screen, top to bottom. */
		p.text = (label = "FreeBSD console") => p.ev(`(() => { const i = document.querySelector('input[aria-label="${label}"]'), rows = i?.parentElement?.parentElement?.children[0];
			return rows ? [...rows.children].map((c) => [c.getBoundingClientRect().top, c.textContent]).sort((x, y) => x[0] - y[0]).map((r) => r[1]).join("\\n").replace(/\\s+$/, "") : ""; })()`);
		p.until = async (re, ms = 60000) => {
			for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) { const m = (await p.text()).match(re); if (m) return m; }
			throw new Error(`no ${re}: ${(await p.text()).slice(-800)}`);
		};
		p.enter = async (s) => {
			if (s) await page.send("Input.insertText", { text: s });
			for (const type of ["keyDown", "keyUp"]) await page.send("Input.dispatchKeyEvent", { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
		};
		let seq = 0;
		p.run = async (cmd, ms) => {
			await p.enter(`${cmd}; echo M${++seq}_$?_`);
			const m = await p.until(new RegExp(`M${seq}_(\\d+)_`), ms);
			// Between the end of the command's echo, which may wrap, and the marker's line.
			const before = m.input.slice(0, m.index), echo = [...before.matchAll(new RegExp([...`M${seq}_$?_`].map((ch) => ch.replace(/[$?]/, "\\$&")).join("\\n?"), "g"))].at(-1);
			const from = echo ? echo.index + echo[0].length : 0;
			return { out: before.slice(before.indexOf("\n", from) + 1, before.lastIndexOf("\n") + 1), rc: Number(m[1]) };
		};
		/** The page's own save, as when it is hidden: { ok, reason }. */
		p.sync = async () => {
			await p.ev(`window.__syncs ? null : import("/js/fbsd/full-sync.mjs").then(({ FullSync }) => { window.__syncs = []; const real = FullSync.prototype.run;
				FullSync.prototype.run = function (o) { const r = real.call(this, o); r.then((x) => window.__syncs.push(x)); return r; }; })`);
			const n = await p.ev(`{ const n = window.__syncs.length; Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
				document.dispatchEvent(new Event("visibilitychange")); delete document.visibilityState; n; }`);
			for (const end = Date.now() + 20000; Date.now() < end; await sleep(20)) { const r = await p.ev(`window.__syncs[${n}]`); if (r) return r; }
			return { ok: false, reason: "no answer" };
		};
		p.halt = async () => {
			await p.enter("cd /; kill -USR2 1");
			for (const end = Date.now() + 60000; Date.now() < end; await sleep(100)) if (/exited: halt \(code 0\)/.test(await p.ev("document.body.innerText"))) return true;
			return false;
		};
		p.close = async () => { page.close(); await top.send("Target.closeTarget", { targetId }); };
		/** Kill the page's renderer; throws unless the browser says that it crashed. */
		p.crash = async () => {
			const crashed = new Promise((r) => page.on("Inspector.targetCrashed", () => r(true)));
			page.send("Page.crash").catch(() => {});
			if (!(await Promise.race([crashed, sleep(10000)]))) throw new Error("the page did not crash");
			await p.close();
		};
		await page.send("Page.navigate", { url: `${origin}/nsh/${query}` });
		if (ready) { await ready(p); return p; }
		await p.until(/Enter full pathname of shell or RETURN/);
		await p.enter("");
		await p.until(/\n# ?(?:\n\[\s*\d+\.\d+\] [^\n]*)*$/);
		return p;
	};
	await c.launch();
	return c;
}
