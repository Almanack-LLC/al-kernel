#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2 exit criteria in the NSH page: packages and the data disk, as a user
// gets them. It boots the interactive bundle, served by its own
// bin/serve_browser.mjs, in headless Chromium and types into the page
// (CDP keyboard; terminal text read from the DOM), with its default data disk:
//   first      a new browser: the page writes the bundle's template into
//              the new disk, dataup mounts it (noatime, never formatting), HOME is /data/home, and the bar says /data is kept
//   storage    the browser holds this disk's database and nothing of unkernel's
//              disk (kwdisk, kwdata), in IndexedDB or OPFS
//   install    fbsd-pkg installs sed and awk from the page's /pkg/, and
//              they run; a file is written in HOME
//   tab        a terminal tab's login shell has the same HOME and PATH
//   reload     after a clean halt and a reload: no new file system, the
//              packages still run, the file is there
//   root       the page booted the pinned root (candidate-boot.json and
//              PIN.json agree), unchanged by the installs
//   locked     a second page with the disk open elsewhere boots without it:
//              the bar says it is not saved, no wd0, HOME is /
//   killed     the page closed without a halt, /data just written: the next
//              boot checks the file system and mounts it, nothing earlier lost
//   halt_now   a write and a halt on one line: the page saves the rest
//              before it shows the exit; the next boot reads it
//   killed_busy  the page closed while the guest creates, renames and removes
//              files: the next boot repairs (fsck_ffs -p) and mounts it
//   hidden     a write, the page hidden, and half a second later its renderer
//              killed: the next boot has the file (the page's full sync)
//   reload_now a write and a reload at once, 5 times: each page gets the disk
//              and mounts it. The files that were kept are counted, not checked:
//              a page that unloads may have no time left for the guest's sync
//   back       to another page and back: the disk is this page's, and the file
//              written before is there. If the browser kept the page, its
//              guest goes on: what it writes then is on the disk at the next boot
//   back_taken the same with a second page opened meanwhile: either it gets no
//              disk, or it does and the page left behind is gone (never two owners)
//   synced_reload  a write, then the page's full sync says ok (FullSync.run(),
//              started by hiding the page), then a reload at once, 5 times: every
//              file is there
//   frozen     the page frozen and resumed: its guest goes on and still saves
//   save_fails every IndexedDB save aborts: the bar says so, and once saves work
//              again it says saved and the file survives a killed page
//   unsaved    every save aborts, also the last one after a halt: the bar says so and
//              offers Export and Save again. The exported image has the last write
//              (the bundle's Node CLI boots it and reads the file); once saves work,
//              Save again saves it, and the next boot has it
//   slow_store  saves that take 8 s: the hidden page's full sync times out, a second
//              page gets no disk meanwhile, and a later sync says ok and is true
//   quota      the browser's quota is cut below what is used, then a 4 MiB write:
//              the bar says so, and
//              with quota again it recovers and the whole file is there (md5)
//   no_template  a browser whose template download fails boots without a disk and
//              the bar says why; the next page makes the disk
//   export     after a halt, "Export /data" downloads the whole disk (64 MiB, a
//              UFS2 file system holding the file written in HOME); while the
//              system runs there is no Export
//   import     after another boot that removes the file and a halt, "Import
//              /data" with that download restores it: the page restarts and
//              the file is back
//   off        with ?disk=0 there is no disk and no disk label
//   clean      no page exception, no HTTP error, nothing off the origin
// The package set comes from the bundle's pkg/ or, for a bundle without
// one, from --pkg-files DIR (served at /pkg/ next to the bundle).
//
//   node test_p2_data_browser.mjs [--bundle DIR] [--pkg-files DIR] [--out FILE] [--no-autosave]
//
// --no-autosave serves the page's disk without its own timed saves: only the
// guest's flushes then save (and retries of a failed save), so the checks show what the kernel does.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createPkgRouteHandler } from "./pkg_server.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
const getFlag = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : null; };
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const pkgFiles = getFlag("--pkg-files") ? path.resolve(getFlag("--pkg-files"))
	: existsSync(path.join(bundleRoot, "pkg")) ? null
	: path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files");
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/p2_data_browser_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? 900000);

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p2-data-"));
const httpErrors = [];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const templateFetches = [];
const { server } = createBundleServer({ bundleRoot, onRequest: (r) => {
	if (r.status >= 400 && r.path !== "/favicon.ico") httpErrors.push(r);
	if (r.path === "/disk/kwdata-ufs.img.gz") templateFetches.push(r.status);
} });
const noAutosave = process.argv.includes("--no-autosave");
if (noAutosave) {
	const src = readFileSync(path.join(bundleRoot, "js/fbsd/idb-disk.mjs"), "utf8");
	const at = "_scheduleAutoCommit(delay = AUTO_COMMIT_MS) {";
	if (src.split(at).length !== 2) throw new Error("--no-autosave: idb-disk.mjs changed");
	const body = src.replace(at, `${at}\n\t\tif (arguments.length === 0) return;`);
	const [inner] = server.listeners("request");
	server.removeAllListeners("request");
	server.on("request", (req, res) => {
		if (req.url.split("?")[0] !== "/js/fbsd/idb-disk.mjs") return inner(req, res);
		res.writeHead(200, { "content-type": "text/javascript", "cache-control": "no-store" });
		res.end(body);
	});
}
if (pkgFiles) {
	const { handle: pkg } = createPkgRouteHandler(pkgFiles, { mountPrefix: "/pkg/" });
	const [bundleHandler] = server.listeners("request");
	server.removeAllListeners("request");
	server.on("request", (req, res) => (req.url.startsWith("/pkg/") ? pkg(req, res) : bundleHandler(req, res)));
}
await new Promise((r) => server.listening ? r() : server.listen(0, "127.0.0.1", r));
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
const CON = "FreeBSD console";
const DISK = '[aria-label="Data disk"]';
let browser, devtools, error = null;
const pages = [];

// One NSH page in a new tab, with the helpers the checks use.
async function openPage(query, { browserContextId, before } = {}) {
	const { targetId } = await browser.send("Target.createTarget", { url: "about:blank", browserContextId });
	const page = await cdp(`ws://${devtools}/devtools/page/${targetId}`);
	await page.send("Page.enable");
	await page.send("Inspector.enable");
	await page.send("Runtime.enable");
	await page.send("Network.enable");
	page.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	page.on("Network.requestWillBeSent", (p) => { const u = p.request?.url ?? ""; if (!u.startsWith(origin) && !u.startsWith("data:") && !u.startsWith("blob:") && u !== "about:blank") offOrigin.push(u); });
	const ev = async (expression) => {
		const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};
	// A terminal's lines in screen order (rows are reused after a reflow), trailing blanks trimmed.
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
	const line = async (s) => { await page.send("Input.insertText", { text: s }); await key("Enter", "Enter", 13); };
	const click = async (sel) => {
		const r = await ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const b = e.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()`);
		if (!r) throw new Error(`nothing to click: ${sel}`);
		for (const type of ["mousePressed", "mouseReleased"]) await page.send("Input.dispatchMouseEvent", { type, x: r[0], y: r[1], button: "left", clickCount: 1 });
	};
	const diskLabel = () => ev(`(() => { const e = document.querySelector(${JSON.stringify(DISK)}); return e ? e.textContent : null; })()`);
	// Run a command on a terminal; its marker line and what came before it.
	let seq = 0;
	const run = async (label, cmd, ms = 60000) => {
		const tag = `M${++seq}_`;
		await line(`${cmd}; echo ${tag}$?_`);
		const m = await waitText(label, new RegExp(`\\n([\\s\\S]*)\\n${tag}(\\d+)_(?:\\n|$)`), ms);
		return { out: m[1], rc: Number(m[2]) };
	};
	await before?.(page);
	await page.send("Page.navigate", { url: `${origin}/nsh/${query}` });
	const p = { page, ev, text, waitFor, waitText, line, run, click, diskLabel, targetId };
	// To the first prompt: RETURN at init's shell question.
	p.boot = async () => {
		await waitText(CON, /Enter full pathname of shell or RETURN/, 60000);
		await key("Enter", "Enter", 13);
		// The prompt, possibly followed by kernel messages printed after it.
		await waitText(CON, /\n#(?:\n\[\s*\d+\.\d+\] [^\n]*)*$/, 60000);
	};
	p.halt = async () => {
		await line("kill -USR2 1");
		await waitFor("halt status", async () => /exited: halt \(code 0\)/.test(await ev("document.body.innerText")), 60000);
	};
	p.close = async () => { page.close(); await browser.send("Target.closeTarget", { targetId }); };
	// Kill the renderer: the page gets no event.
	p.crash = async () => {
		const crashed = new Promise((r) => page.on("Inspector.targetCrashed", () => r(true)));
		page.send("Page.crash").catch(() => {});
		if (!(await Promise.race([crashed, sleep(10000)]))) throw new Error("the page did not crash");
	};
	pages.push(p);
	return p;
}

try {
	devtools = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	browser = await cdp(await wsUrl);
	const pin = JSON.parse(readFileSync(path.join(bundleRoot, "PIN.json"), "utf8"));
	const conf = await (await fetch(`${origin}/candidate-boot.json`)).json();

	// A new browser: a new disk.
	let a = await openPage("");
	await a.boot();
	const first = await a.text(CON);
	await a.waitFor("disk label", async () => (await a.diskLabel()) !== null, 10000);
	got.first = { label: await a.diskLabel(), made_fs: /dataup: made a file system/.test(first),
		mounted: /dataup: \/dev\/wd0 on \/data/.test(first), template: conf.dataDisk ?? null, template_fetches: [...templateFetches] };
	let r = await a.run(CON, 'printf "%s=%s:%s\\n" HOME "$HOME" "$(pwd)"');
	const seeded = !got.first.made_fs && got.first.template_fetches.join() === "200";
	const mnt = await a.run(CON, "/sbin/mount");
	got.first.mount = (mnt.out.match(/^.* on \/data .*$/m) ?? [])[0];
	checks.first = seeded && /noatime/.test(got.first.mount ?? "") && got.first.mounted && got.first.label === "/data is kept in this browser" && /HOME=\/data\/home:\/data\/home/.test(r.out);

	got.storage = await a.ev(`(async () => {
		const names = (await indexedDB.databases()).map((d) => d.name);
		for await (const k of (await navigator.storage.getDirectory()).keys()) names.push("opfs/" + k);
		return names;
	})()`);
	checks.storage = got.storage.includes("fbsd-disk:data-v1") && !got.storage.some((n) => /kwdisk|kwdata/.test(n));

	const t0 = Date.now();
	r = await a.run(CON, "fbsd-pkg install sed awk", 180000);
	got.install = { ms: Date.now() - t0, rc: r.rc };
	const s1 = await a.run(CON, "echo abc | sed s/b/X/");
	const w1 = await a.run(CON, "awk 'BEGIN { print 6*7 }'");
	await a.run(CON, "echo kept-across-reboots > note");
	checks.install = r.rc === 0 && /\naXc$/.test(s1.out) && /\n42$/.test(w1.out);

	await a.waitFor("fbsd-ttyd", async () => (await a.ev(`document.querySelector('[aria-label="New terminal"]').getAttribute("aria-disabled")`)) !== "true", 60000);
	await a.click('[aria-label="New terminal"]');
	await a.waitText("FreeBSD sh 1", /#$/, 15000);
	const tb = await a.run("FreeBSD sh 1", 'printf "%s=%s:%s\\n" TAB "$HOME" "$(pwd)"; echo abc | sed s/a/Y/');
	checks.tab = /TAB=\/data\/home:\/data\/home\nYbc$/.test(tb.out);
	await a.click('[role=tab][aria-label="console"]');
	await a.halt();
	await a.close();

	// The same browser again: the same disk.
	a = await openPage("");
	await a.boot();
	const second = await a.text(CON);
	const s2 = await a.run(CON, "echo abc | sed s/b/X/");
	const n2 = await a.run(CON, 'read -r v < note; printf "%s=%s:%s\\n" NOTE "$v" "$(pwd)"');
	got.reload = { made_fs: /dataup: made a file system/.test(second), fsck: /dataup: \/dev\/wd0 on \/data/.test(second) };
	checks.reload = !got.reload.made_fs && got.reload.fsck && /\naXc$/.test(s2.out) && /NOTE=kept-across-reboots:\/data\/home/.test(n2.out);
	got.root = { boot_initrd: conf.initrd?.sha256 ?? null, pinned: pin.root_gate?.interactive?.initrd_sha256 ?? null };
	checks.root = !!got.root.boot_initrd && got.root.boot_initrd === got.root.pinned;

	// The disk is open in this page: a second page boots without it.
	const b = await openPage("");
	await b.boot();
	await b.waitFor("disk label (b)", async () => (await b.diskLabel()) !== null, 10000);
	const lb = await b.run(CON, '[ -c /dev/wd0 ] && echo HAS_WD0 || echo NO_WD0; printf "%s=%s\\n" HOME "$HOME"');
	got.locked = { label: await b.diskLabel() };
	checks.locked = got.locked.label === "/data is open in another tab: not saved here" && /NO_WD0\nHOME=\/$/.test(lb.out);
	await b.halt();
	await b.close();

	// The page goes away without a halt, /data mounted and just written:
	// the next boot's dataup checks the file system (fsck_ffs -p) and mounts it.
	await a.run(CON, "echo dirty > dirty");
	await a.close();
	const k = await openPage("");
	await k.boot();
	const kt = await k.text(CON);
	const kn = await k.run(CON, 'read -r v < note; printf "%s=%s:%s\\n" NOTE "$v" "$(pwd)"; echo abc | sed s/b/X/');
	got.killed = { made_fs: /dataup: made a file system/.test(kt), untouched: /dataup: .* not mounted/.test(kt), mounted: /dataup: \/dev\/wd0 on \/data/.test(kt) };
	checks.killed = !got.killed.made_fs && !got.killed.untouched && got.killed.mounted && /NOTE=kept-across-reboots:\/data\/home\naXc$/.test(kn.out);
	// The page goes away while the guest creates, renames and removes files
	// in a loop: the next boot's fsck_ffs -p repairs what it left (the
	// template's inode blocks are all initialized: freebsd/root/datadisk-inodes.py).
	await k.run(CON, "mkdir -p w; (i=0; while :; do echo $i > w/f.$((i % 97)); mkdir -p w/d.$((i % 13)); echo $i > w/d.$((i % 13))/g; mv w/f.$((i % 97)) w/m.$((i % 31)); rm -f w/m.$(((i+7) % 31)); [ $((i % 17)) = 0 ] && rm -rf w/d.$((i % 13)); i=$((i+1)); done) >/dev/null 2>&1 & true");
	// Long enough for the guest's syncer to write some of it (the page's disk commits at BIO_FLUSH).
	await sleep(40000);
	await k.close();
	const kb = await openPage("");
	await kb.boot();
	const kbt = await kb.text(CON);
	const kbn = await kb.run(CON, 'read -r v < note; printf "%s=%s\\n" NOTE "$v"; echo W=$(echo w/m.*)');
	got.killed_busy = { untouched: /dataup: .* not mounted/.test(kbt), mounted: /dataup: \/dev\/wd0 on \/data/.test(kbt), files: (kbn.out.match(/^W=(.*)$/m) ?? [])[1]?.split(" ").filter((x) => /^w\/m\.\d+$/.test(x)).length ?? 0 };
	checks.killed_busy = !got.killed_busy.untouched && got.killed_busy.mounted && got.killed_busy.files > 0 && /NOTE=kept-across-reboots/.test(kbn.out);
	await kb.close();

	// Hidden, then gone without another event: what the page saved when it was hidden.
	const v = await openPage("");
	await v.boot();
	await v.run(CON, "rm -rf w; echo while-hidden > hidden.txt");
	await v.ev(`Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" }); document.dispatchEvent(new Event("visibilitychange"))`);
	await sleep(500);
	await v.crash();
	await v.close();
	const v2 = await openPage("");
	await v2.boot();
	const hv = await v2.run(CON, 'read -r v < hidden.txt; printf "%s=%s\\n" HIDDEN "$v"');
	got.hidden = { label: await v2.diskLabel(), kept: /HIDDEN=while-hidden/.test(hv.out) };
	checks.hidden = got.hidden.kept && got.hidden.label === "/data is kept in this browser";

	got.reload_now = { labels: [], mounted: 0, kept: 0 };
	for (let i = 0; i < 5; i++) {
		await v2.line(`echo now${i} > r${i}; echo WROTE""${i}`);
		await v2.waitText(CON, new RegExp(`\\nWROTE${i}`), 10000);
		await v2.ev("window.__old = true");
		await v2.page.send("Page.reload");
		await v2.waitFor("the new page", () => v2.ev("!window.__old").catch(() => false), 15000);
		await v2.boot();
		if (/dataup: \/dev\/wd0 on \/data/.test(await v2.text(CON))) got.reload_now.mounted++;
		await v2.waitFor("disk label", async () => (await v2.diskLabel()) !== null, 10000);
		got.reload_now.labels.push(await v2.diskLabel());
		const kept = await v2.run(CON, `read -r v < r${i}; printf "%s=%s\\n" KEPT "$v"`);
		if (new RegExp(`KEPT=now${i}`).test(kept.out)) got.reload_now.kept++;
	}
	checks.reload_now = got.reload_now.mounted === 5 && got.reload_now.labels.every((l) => l === "/data is kept in this browser");

	await v2.run(CON, "echo before-leaving > back.txt");
	await sleep(8000);
	await v2.ev("window.__old = true");
	await v2.page.send("Page.navigate", { url: `${origin}/candidate-boot.json` });
	await v2.waitFor("the other page", () => v2.ev(`location.pathname === "/candidate-boot.json"`).catch(() => false), 10000);
	await sleep(3000);
	const { entries, currentIndex } = await v2.page.send("Page.getNavigationHistory");
	await v2.page.send("Page.navigateToHistoryEntry", { entryId: entries[currentIndex - 1].id });
	await v2.waitFor("back", () => v2.ev(`location.pathname.startsWith("/nsh")`).catch(() => false), 10000);
	const restored = await v2.ev("window.__old === true");
	if (!restored) await v2.boot();
	const bk = await v2.run(CON, 'read -r v < /data/home/back.txt; printf "%s=%s\\n" BACK "$v"');
	got.back = { restored_from_cache: restored, label: await v2.diskLabel(), kept: /BACK=before-leaving/.test(bk.out) };
	const hide = `Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" }); document.dispatchEvent(new Event("visibilitychange"))`;
	// A page killed after a full sync, and the next one's first lines.
	const crashAndRead = async (p, file) => {
		await p.ev(hide);
		await sleep(1000);
		await p.crash();
		await p.close();
		const q = await openPage("");
		await q.boot();
		const o = await q.run(CON, `read -r v < /data/home/${file}; printf "%s=%s\\n" READ "$v"`);
		return [q, (o.out.match(/^READ=(.*)$/m) ?? [])[1]];
	};
	await v2.run(CON, "echo after-return > /data/home/after.txt");
	let [w, value] = await crashAndRead(v2, "after.txt");
	got.back.after_return = value;
	checks.back = got.back.kept && got.back.label === "/data is kept in this browser" && value === "after-return";

	await w.ev("window.__old = true");
	await w.page.send("Page.navigate", { url: `${origin}/candidate-boot.json` });
	await w.waitFor("the other page", () => w.ev(`location.pathname === "/candidate-boot.json"`).catch(() => false), 10000);
	const other = await openPage("");
	await other.boot();
	await other.waitFor("disk label (other)", async () => (await other.diskLabel()) !== null, 10000);
	const taken = { other: await other.diskLabel() };
	const h2 = await w.page.send("Page.getNavigationHistory");
	await w.page.send("Page.navigateToHistoryEntry", { entryId: h2.entries[h2.currentIndex - 1].id });
	await w.waitFor("back", () => w.ev(`location.pathname.startsWith("/nsh")`).catch(() => false), 10000);
	taken.restored_from_cache = await w.ev("window.__old === true");
	if (!taken.restored_from_cache) await w.boot();
	await w.waitFor("disk label (back)", async () => (await w.diskLabel()) !== null, 10000);
	taken.back = await w.diskLabel();
	const SAVED = "/data is kept in this browser", OPEN = "/data is open in another tab: not saved here";
	got.back_taken = taken;
	checks.back_taken = taken.other === OPEN ? taken.restored_from_cache && taken.back === SAVED
		: taken.other === SAVED && !taken.restored_from_cache && taken.back === OPEN;
	await w.close();
	await other.close();
	w = await openPage("");
	await w.boot();

	// Hide the page and return what its full sync says (FullSync.run() is wrapped to tell).
	const hiddenSync = async (p) => {
		const n = await p.ev(`import("/js/fbsd/full-sync.mjs").then(({ FullSync }) => {
			if (!window.__syncs) {
				window.__syncs = [];
				const real = FullSync.prototype.run;
				FullSync.prototype.run = function (o) { const r = real.call(this, o); r.then((x) => window.__syncs.push(x)); return r; };
			}
			return window.__syncs.length;
		})`);
		await p.ev(hide);
		return p.waitFor("the page's full sync", () => p.ev(`window.__syncs[${n}]`), 20000);
	};
	got.synced_reload = { kept: 0, syncs: [] };
	for (let i = 0; i < 5; i++) {
		await w.ev("window.__old = true");
		await w.run(CON, `echo synced${i} > s${i}`);
		const said = await hiddenSync(w);
		got.synced_reload.syncs.push(said.ok ? "ok" : said.reason);
		await w.page.send("Page.reload");
		await w.waitFor("the new page", () => w.ev("!window.__old").catch(() => false), 15000);
		await w.boot();
		const kept = await w.run(CON, `read -r v < s${i}; printf "%s=%s\\n" KEPT "$v"`);
		if (new RegExp(`KEPT=synced${i}`).test(kept.out)) got.synced_reload.kept++;
	}
	checks.synced_reload = got.synced_reload.kept === 5 && got.synced_reload.syncs.every((x) => x === "ok");

	await w.ev(`{ const real = IDBDatabase.prototype.transaction; window.__fastIdb = () => { IDBDatabase.prototype.transaction = real; };
		IDBDatabase.prototype.transaction = function (s, m, o) {
			const tx = real.call(this, s, m, o);
			if (m === "readwrite") {
				const end = performance.now() + 8000, st = tx.objectStore(s);
				const hold = () => { if (performance.now() < end) st.get(0).onsuccess = hold; };
				hold();
			}
			return tx;
		}; }`);
	await w.run(CON, "echo while-slow > slow.txt");
	const slow = await hiddenSync(w);
	const o2 = await openPage("");
	await o2.boot();
	await o2.waitFor("disk label (o2)", async () => (await o2.diskLabel()) !== null, 10000);
	got.slow_store = { first: slow.ok ? "ok" : slow.reason, other: await o2.diskLabel() };
	await o2.close();
	await w.ev("window.__fastIdb()");
	await sleep(9000);	// the slow save that is under way
	const later = await hiddenSync(w);
	got.slow_store.later = later.ok ? "ok" : later.reason;
	await w.crash();
	await w.close();
	w = await openPage("");
	await w.boot();
	const sl = await w.run(CON, 'read -r v < slow.txt; printf "%s=%s\\n" SLOW "$v"');
	got.slow_store.kept = /SLOW=while-slow/.test(sl.out);
	checks.slow_store = got.slow_store.first === "timeout" && got.slow_store.later === "ok" && got.slow_store.kept
		&& got.slow_store.other === OPEN;

	const { usage } = await w.page.send("Storage.getUsageAndQuota", { origin });
	await w.page.send("Storage.overrideQuotaForOrigin", { origin, quotaSize: Math.floor(usage / 2) });
	await sleep(32000);	// Chrome goes by a cached estimate of the space left for up to 30 s
	const big = await w.run(CON, "s=0123456789abcdef; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do s=$s$s; done; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64; do echo $i$s; done > big.txt; /sbin/md5 -q big.txt");
	const md5 = (big.out.match(/^[0-9a-f]{32}$/m) ?? [])[0];
	got.quota = { md5, usage };
	got.quota.while = await w.waitFor("the bar to say so (quota)", async () => { const l = await w.diskLabel(); return /not being saved/.test(l ?? "") ? l : null; }, 20000).catch(() => w.diskLabel());
	await w.page.send("Storage.overrideQuotaForOrigin", { origin });
	got.quota.after = await w.waitFor("the bar to recover (quota)", async () => { const l = await w.diskLabel(); return l === SAVED ? l : null; }, 45000).catch(() => w.diskLabel());
	const qs = await hiddenSync(w);
	got.quota.sync = qs.ok ? "ok" : qs.reason;
	await w.crash();
	await w.close();
	w = await openPage("");
	await w.boot();
	const back5 = await w.run(CON, "/sbin/md5 -q big.txt; rm big.txt");
	got.quota.md5_after = (back5.out.match(/^[0-9a-f]{32}$/m) ?? [])[0];
	checks.quota = !!md5 && md5 === got.quota.md5_after && /not being saved .*Quota/i.test(got.quota.while ?? "") && got.quota.after === SAVED && got.quota.sync === "ok";

	await w.run(CON, "echo before-freeze > f1.txt");
	await w.page.send("Page.setWebLifecycleState", { state: "frozen" });
	await sleep(3000);
	await w.page.send("Page.setWebLifecycleState", { state: "active" });
	await w.run(CON, "echo after-freeze > f2.txt");
	[w, value] = await crashAndRead(w, "f2.txt");
	const f1 = await w.run(CON, 'read -r v < f1.txt; printf "%s=%s\\n" F1 "$v"');
	got.frozen = { after: value, before: /F1=before-freeze/.test(f1.out) };
	checks.frozen = value === "after-freeze" && got.frozen.before;

	await w.ev(`{ const real = IDBDatabase.prototype.transaction; window.__restoreIdb = () => { IDBDatabase.prototype.transaction = real; };
		IDBDatabase.prototype.transaction = function (s, m, o) { const tx = real.call(this, s, m, o); if (m === "readwrite") queueMicrotask(() => { try { tx.abort(); } catch {} }); return tx; }; }`);
	await w.run(CON, "echo while-failing > fail.txt");
	await w.ev(hide);
	got.save_fails = {};
	got.save_fails.while = await w.waitFor("the bar to say so", async () => { const l = await w.diskLabel(); return /not being saved/.test(l ?? "") ? l : null; }, 20000).catch(async () => w.diskLabel());
	await w.ev("window.__restoreIdb()");
	got.save_fails.after = await w.waitFor("the bar to recover", async () => { const l = await w.diskLabel(); return l === "/data is kept in this browser" ? l : null; }, 40000).catch(async () => w.diskLabel());
	await sleep(2000);
	[w, value] = await crashAndRead(w, "fail.txt");
	got.save_fails.kept = value;
	checks.save_fails = /not being saved/.test(got.save_fails.while ?? "") && got.save_fails.after === "/data is kept in this browser" && value === "while-failing";
	await w.close();

	{
		const u = await openPage("");
		await u.boot();
		await u.run(CON, "echo stored-before > u1.txt");
		const s1 = await hiddenSync(u);
		await u.ev(`{ const real = IDBDatabase.prototype.transaction; window.__restoreIdb = () => { IDBDatabase.prototype.transaction = real; };
			IDBDatabase.prototype.transaction = function (s, m, o) { const tx = real.call(this, s, m, o); if (m === "readwrite") queueMicrotask(() => { try { tx.abort(); } catch {} }); return tx; }; }`);
		await u.run(CON, "echo only-in-memory > u2.txt");
		await u.halt();
		const has = (l) => u.ev(`!!document.querySelector('[aria-label="${l}"]')`);
		const g = got.unsaved = { before: s1.ok, label: await u.diskLabel(), export: await has("Export /data"), import: await has("Import /data") };
		const dir = path.join(tmpDir, "unsaved");
		mkdirSync(dir, { recursive: true });
		await browser.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir, eventsEnabled: true });
		await u.click('[aria-label="Export /data"]');
		const file = path.join(dir, "freebsd-data.img");
		await u.waitFor("the unsaved disk's image", async () => existsSync(file) && statSync(file).size === 64 * 1024 * 1024, 60000);
		await sleep(500);
		const cli = await new Promise((r) => {
			const p = spawn(process.execPath, [path.join(bundleRoot, "bin/run_node.mjs"), "--interactive", "--data", file, "--no-net", "--timeout", "60",
				"--input", "\\n{1}read -r a < u1.txt; read -r b < u2.txt; echo GOT=$a,$b{1}\\nkill -USR2 1\\n"], { stdio: ["ignore", "pipe", "pipe"] });
			let out = "";
			for (const st of [p.stdout, p.stderr]) st.on("data", (b) => (out += b));
			p.on("close", (code) => r({ code, out }));
		});
		g.cli = { code: cli.code, files: (cli.out.match(/^GOT=(.*?)\r?$/m) ?? [])[1] ?? cli.out.slice(-600) };
		await u.click('[aria-label="Save /data again"]');
		await sleep(3000);
		g.still = await u.diskLabel();
		await u.ev("window.__restoreIdb()");
		await u.click('[aria-label="Save /data again"]');
		g.after = await u.waitFor("the bar to say it is kept", async () => { const l = await u.diskLabel(); return l === "/data is kept in this browser" ? l : null; }, 20000).catch(() => u.diskLabel());
		g.import_after = await u.waitFor("Import", () => has("Import /data"), 5000).catch(() => false);
		await u.close();
		const v = await openPage("");
		await v.boot();
		const rd = await v.run(CON, 'read -r a < u1.txt; read -r b < u2.txt; printf "%s=%s\\n" KEPT "$a,$b"; rm u1.txt u2.txt');
		g.kept = (rd.out.match(/^KEPT=(.*)$/m) ?? [])[1];
		await v.halt();
		await v.close();
		const want = "stored-before,only-in-memory", bad = /^\/data: the last writes are not saved/;
		checks.unsaved = g.before && bad.test(g.label ?? "") && g.export && !g.import && g.cli.code === 0 && g.cli.files === want
			&& bad.test(g.still ?? "") && g.after === "/data is kept in this browser" && g.import_after && g.kept === want;
	}

	// Another browser profile, whose first template download fails.
	const { browserContextId } = await browser.send("Target.createBrowserContext");
	const t1 = await openPage("", { browserContextId, before: async (page) => {
		page.on("Fetch.requestPaused", (r) => page.send("Fetch.failRequest", { requestId: r.requestId, errorReason: "ConnectionReset" }));
		await page.send("Fetch.enable", { patterns: [{ urlPattern: "*/disk/kwdata-ufs.img.gz" }] });
	} });
	await t1.boot();
	const nt = await t1.run(CON, '[ -c /dev/wd0 ] && echo HAS_WD0 || echo NO_WD0');
	got.no_template = { label: await t1.diskLabel(), no_disk: /\nNO_WD0$/.test(nt.out) };
	await t1.close();
	const t2 = await openPage("", { browserContextId });
	await t2.boot();
	got.no_template.next = { label: await t2.diskLabel(), mounted: /dataup: \/dev\/wd0 on \/data/.test(await t2.text(CON)) };
	checks.no_template = /^no \/data, nothing is saved: ./.test(got.no_template.label ?? "") && got.no_template.no_disk
		&& got.no_template.next.mounted && got.no_template.next.label === "/data is kept in this browser";
	await t2.close();
	await browser.send("Target.disposeBrowserContext", { browserContextId });
	// A write and a halt on one line, well within the disk's 1 s automatic save:
	// the page saves the rest when the kernel exits, before it shows the exit.
	const h = await openPage("");
	await h.boot();
	await h.line("rm -rf w; echo halted-at-once > now.txt; kill -USR2 1");
	await h.waitFor("halt status", async () => /exited: halt \(code 0\)/.test(await h.ev("document.body.innerText")), 60000);
	got.halt_now_label = await h.diskLabel();
	await h.close();
	const k2 = await openPage("");
	await k2.boot();
	const hn = await k2.run(CON, 'read -r v < now.txt; printf "%s=%s\\n" NOW "$v"; rm -f now.txt');
	checks.halt_now = /NOW=halted-at-once/.test(hn.out) && /kept in this browser/.test(got.halt_now_label ?? "");
	// Export: no button while the system runs; after a halt, the whole disk.
	got.export_while_running = await k2.ev(`!!document.querySelector('[aria-label="Export /data"]')`);
	await k2.halt();
	const dl = path.join(tmpDir, "downloads");
	mkdirSync(dl, { recursive: true });
	await browser.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl, eventsEnabled: true });
	const img = path.join(dl, "freebsd-data.img");
	await k2.waitFor("Export button", async () => (await k2.ev(`!!document.querySelector('[aria-label="Export /data"]')`)), 10000);
	await k2.click('[aria-label="Export /data"]');
	await k2.waitFor("the downloaded image", async () => existsSync(img) && statSync(img).size === 64 * 1024 * 1024, 60000);
	await sleep(500);
	const image = readFileSync(img);
	got.export = { bytes: image.length, ufs2_magic: image.readUInt32LE(65536 + 1372) === 0x19540119, has_note: image.includes(Buffer.from("kept-across-reboots")), while_running: got.export_while_running };
	checks.export = got.export.bytes === 64 * 1024 * 1024 && got.export.ufs2_magic && got.export.has_note && got.export_while_running === false;
	await k2.close();

	// Import: another boot removes the file and halts; the download restores it.
	const m = await openPage("");
	await m.boot();
	await m.run(CON, "rm note; [ -e note ] && echo STILL || echo GONE");
	await m.halt();
	await m.page.send("Page.setInterceptFileChooserDialog", { enabled: true });
	const chooser = new Promise((r) => m.page.on("Page.fileChooserOpened", r));
	await m.waitFor("Import button", async () => (await m.ev(`!!document.querySelector('[aria-label="Import /data"]')`)), 10000);
	await m.click('[aria-label="Import /data"]');
	const { backendNodeId } = await chooser;
	const reloaded = new Promise((r) => m.page.on("Page.loadEventFired", r));
	await m.page.send("DOM.enable");
	await m.page.send("DOM.setFileInputFiles", { files: [img], backendNodeId });
	await Promise.race([reloaded, sleep(60000).then(async () => { throw new Error(`no restart after the import: ${await m.ev("document.body.innerText.slice(-300)")}`); })]);
	await m.boot();
	const mi = await m.run(CON, 'read -r v < note; printf "%s=%s\\n" RESTORED "$v"');
	got.import = { restored: /RESTORED=kept-across-reboots/.test(mi.out) };
	if (!got.import.restored) got.import.console = ((await m.text(CON)) ?? "").slice(-1500);
	checks.import = got.import.restored;
	await m.halt();
	await m.close();

	// With ?disk=0: no disk.
	const c = await openPage("?disk=0");
	await c.boot();
	const lc = await c.run(CON, '[ -c /dev/wd0 ] && echo HAS_WD0 || echo NO_WD0');
	got.off = { label: await c.diskLabel() };
	checks.off = got.off.label === null && /\nNO_WD0$/.test(lc.out);
	await c.halt();
	await c.close();
} catch (e) {
	error = String(e?.stack ?? e);
	got.terminals = [];
	for (const p of pages) got.terminals.push(await p.text(CON).then((t) => t?.slice(-900), () => null));
}
got.page_exceptions = pageExceptions;
got.http_errors = httpErrors;
got.off_origin_requests = offOrigin;
checks.clean = pageExceptions.length === 0 && httpErrors.length === 0 && offOrigin.length === 0;
const names = ["first", "storage", "install", "tab", "reload", "root", "locked", "killed", "killed_busy", "hidden", "reload_now", "back", "back_taken", "synced_reload", "slow_store", "quota", "frozen", "save_fails", "unsaved", "no_template", "halt_now", "export", "import", "off", "clean"];
for (const n of names) checks[n] = checks[n] === true;
const report = {
	test: "p2_data_browser",
	date: new Date().toISOString(),
	bundle: bundleRoot,
	autosave: !noAutosave,
	pkg_files: pkgFiles,
	checks,
	got,
	error,
	passed: !error && names.every((n) => checks[n]),
};
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
for (const p of pages) p.page.close();
browser?.close();
killGroup("SIGTERM");
await new Promise((r) => { if (child.exitCode !== null) r(); else { child.once("exit", r); setTimeout(() => { killGroup("SIGKILL"); r(); }, 5000).unref(); } });
server.close();
rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
console.log(JSON.stringify({ passed: report.passed, checks, error: error?.slice(0, 400) ?? null }, null, 1));
process.exit(report.passed ? 0 : 1);
