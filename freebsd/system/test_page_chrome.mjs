#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The NSH page with the complete system, used as a person would in headless
// Chrome: terminals, a file sent in, a second page, a killed browser, a full
// quota, Shut down, Export, Reset and Import. Development only.
//
//   test_page_chrome.mjs --kernel kernel32.wasm --image IMAGE --sha256 HEX --app DIR --out report.json

import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { gunzipSync, gzipSync } from "node:zlib";

import { openChrome, sleep } from "../kernel/nsh_page_driver.mjs";
import { checkImage, imageUrl, serve } from "./chrome.mjs";
import { bootConf } from "./serve.mjs";

const { values: o } = parseArgs({ options: { kernel: { type: "string" }, image: { type: "string" }, sha256: { type: "string" }, app: { type: "string" }, out: { type: "string" } } });
const wasm = readFileSync(o.kernel), sha = (b) => createHash("sha256").update(b).digest("hex");
await checkImage(o.image, o.sha256);
const server = await serve({ wasm, images: { [imageUrl(o.sha256)]: o.image }, app: { dir: o.app, conf: bootConf(wasm, o.sha256) } });
const dir = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-page-"));
const c = await openChrome({ origin: server.origin, profile: path.join(dir, "profile") });

const checks = [];
let last = null;	// the page in use, for the report of a failure
const check = (name, ok, got) => { checks.push({ name, ok: !!ok, got }); console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : ` ${JSON.stringify(got)}`}`); };
const sel = (label) => `[aria-label="${label}"]`;
const has = (p, label) => p.ev(`!!document.querySelector('${sel(label)}')`);
const body = (p) => p.ev("document.body?.innerText ?? ''");
async function wait(what, fn, ms = 60000) {
	for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) { const r = await fn(); if (r) return r; }
	throw new Error(`no ${what}`);
}
async function press(p, label) {
	await wait(label, () => p.ev(`(() => { const e = document.querySelector('${sel(label)}'); return !!e && e.getAttribute("aria-disabled") !== "true"; })()`));
	const [x, y] = await p.ev(`(() => { const r = document.querySelector('${sel(label)}').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
	for (const type of ["mousePressed", "mouseReleased"]) await p.page.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
}
const PROMPT = /user@freebsd:~ \$ ?$/;
const prompt = (p) => p.until(PROMPT, 120000);
const open = async (ready = prompt) => (last = await c.open("", async (p) => { last = p; await ready(p); }));
const said = (p, re, ms) => wait(String(re), async () => re.exec(await body(p)), ms);
const shutdown = async (p) => { await press(p, "Shut down"); return said(p, /exited: [^\n]*/, 90000); };
const quota = async (p, quotaSize) => {
	await p.page.send("Storage.overrideQuotaForOrigin", { origin: server.origin, quotaSize });
	await sleep(32000);	// Chrome goes by a cached estimate of the space left for up to 30 s
};
async function exported(p, name) {
	const to = path.join(dir, name);
	await c.browser("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: to });
	await press(p, "Export system");
	const n = Number((await said(p, /exported the system \((\d+) bytes\)/))[1]);
	const file = path.join(to, "freebsd-system.fbsdchg.gz");
	return wait("the download", () => { try { const b = readFileSync(file); return b.length === n && b; } catch { return null; } });
}
async function pick(p, label, file) {
	await p.page.send("Page.setInterceptFileChooserDialog", { enabled: true });
	const chosen = new Promise((r) => p.page.on("Page.fileChooserOpened", r));
	await press(p, label);
	await p.page.send("DOM.enable");
	await p.page.send("DOM.setFileInputFiles", { files: [file], backendNodeId: (await chosen).backendNodeId });
}
/** After a button that reloads the page: the new system's prompt. */
const reloaded = async (p, act) => {
	await p.ev("window.__old = true");
	await act();
	await wait("a reload", () => p.ev("!window.__old").catch(() => false));
	await prompt(p);
};

const t0 = Date.now();
let failure = null;
try {
	const ask = (to, headers) => new Promise((resolve, reject) => http.get({ host: "127.0.0.1", port: new URL(server.origin).port, path: to, headers }, (res) => { res.resume(); resolve(res.statusCode); }).on("error", reject));
	const answers = [];
	for (const to of ["/js/core/no-such-module.ts", "//[", "/nsh/facades", "/nsh/", "/kernel32.wasm"]) answers.push(await ask(to));
	answers.push(await ask(imageUrl(o.sha256), { range: "bytes=0-4095" }));
	check("the server outlives bad requests", answers.join() === "404,400,404,200,200,206", answers);

	let a = await open();
	let r = await a.run("id -un; pwd; stty size; tty");
	check("console", /^user\n\/home\/user\n\d+ \d+\n\/dev\/console\n$/.test(r.out), r);
	check("said to be kept", /this system is kept in this browser/.test(await body(a)), await body(a));

	for (const n of [1, 2]) {
		const label = `FreeBSD sh ${n}`;
		await press(a, "New terminal");
		await wait(`${label}'s prompt`, async () => PROMPT.test(await a.text(label)));
		await a.enter(`tty; echo tab-${n} > tab${n}`);
		check(`terminal ${n}`, await wait(`${label}'s answer`, async () => /\n\/dev\/pts\/\d+\n/.exec(await a.text(label))), null);
	}
	await a.ev(`document.querySelector('[role=tab][aria-label="console"]').click()`);
	await press(a, "console");

	const sentFile = path.join(dir, "sent file.bin"), sentBytes = randomBytes(3 << 20);
	writeFileSync(sentFile, sentBytes);
	await pick(a, "Send files", sentFile);
	await said(a, /uploaded [^\n]*/);
	await press(a, "console");
	r = await a.run("sha256 -q 'Downloads/sent file.bin'; cat tab1 tab2");
	check("a file sent in", r.out === `${sha(sentBytes)}\ntab-1\ntab-2\n`, r);

	const second = await c.open("", (p) => said(p, /this system is open in another tab/));
	check("a second page starts nothing", (await second.text()) === "" && await has(second, "Try again"), await body(second));
	await press(second, "Try again");
	await sleep(1000);
	check("nor when asked again meanwhile", /this system is open in another tab/.test(await body(second)) && (await second.text()) === "", await body(second));
	await second.close();

	await a.run("echo before > saved; su root -c 'rm -r /usr/share/calendar'");
	check("saved when hidden", (await a.sync()).ok, null);
	await a.enter("while :; do cp -R /usr/share/man/man3 busy; rm -r busy; done");
	await sleep(3000);
	await c.kill();
	await c.launch();
	a = await open();
	r = await a.run("cat saved tab1; ls /usr/share/calendar 2>&1 | wc -l; rm -rf busy; sha256 -q Downloads/sent*");
	check("after a killed browser", r.out === `before\ntab-1\n       1\n${sha(sentBytes)}\n`, r);

	const b = await c.open("", (p) => said(p, /this system is open in another tab/));
	let m = await shutdown(a);
	check("Shut down", /halt \(code 0\)/.test(m[0]), m[0]);
	check("the buttons after it", await has(a, "Start again") && await has(a, "Export system") && await has(a, "Import system") && await has(a, "Reset system") && !(await has(a, "Shut down")), await body(a));
	await press(b, "Try again");
	last = b;
	await prompt(b);
	r = await b.run("cat saved");
	check("Try again, once the other has halted", r.out === "before\n", r);
	await a.close();

	const { usage } = await b.ev("navigator.storage.estimate()");
	await quota(b, Math.floor(usage / 2));
	await b.run("dd if=/dev/random of=big bs=1m count=8 2>/dev/null; sha256 -q big > big.sum");
	check("a full quota is said", await said(b, /this system is not being saved \(retrying\)[^\n]*/).then((x) => x[0]), null);
	r = await b.run("sha256 -q big | cmp - big.sum && echo same");
	check("the system goes on", r.out === "same\n", r);
	await quota(b);
	check("and saved again by itself", await said(b, /this system is kept in this browser/, 30000).then(() => true), null);

	await quota(b, Math.floor(usage / 2));
	await b.run("echo late > late; dd if=/dev/random of=big2 bs=1m count=4 2>/dev/null; sha256 -q big2 > big2.sum");
	m = await shutdown(b);
	await said(b, /the last writes are not saved and only this page has them/);
	check("halted, the last writes not saved", /halt \(code 0\)/.test(m[0]) && !(await has(b, "Start again")), m[0]);
	const unsaved = await exported(b, "unsaved");
	await quota(b);
	await press(b, "Save system again");
	await said(b, /this system is kept in this browser/);
	const saved = await exported(b, "saved");
	check("Export has the unsaved writes too", sha(gunzipSync(unsaved)) === sha(gunzipSync(saved)), { unsaved: unsaved.length, saved: saved.length });

	await press(b, "Reset system");
	check("Reset asks first", /Press again to delete all changes/.test(await body(b)), null);
	await reloaded(b, () => press(b, "Reset system"));
	r = await b.run("ls; ls /usr/share/calendar | wc -l");
	check("Reset", /^ +[1-9]\d*\n$/.test(r.out), r);

	await b.run("echo other > other");
	await shutdown(b);
	const plain = gunzipSync(saved), foreign = Buffer.from(plain);
	foreign[12] ^= 1;	// the identity
	for (const [name, bytes, why] of [["cut", gzipSync(plain.subarray(0, plain.length - 100)), /import failed: [^\n]*is cut off/], ["foreign", gzipSync(foreign), /import failed: [^\n]*belongs to another system image/], ["junk", randomBytes(5000), /import failed: [^\n]*is not an export of this page/]]) {
		const file = path.join(dir, `${name}.gz`);
		writeFileSync(file, bytes);
		await pick(b, "Import system", file);
		check(`Import refuses: ${name}`, await said(b, why).then((x) => x[0]), null);
	}
	await reloaded(b, () => press(b, "Start again"));
	r = await b.run("cat other");
	check("Start again, nothing changed by those", r.out === "other\n", r);
	await shutdown(b);
	await reloaded(b, () => pick(b, "Import system", path.join(dir, "saved/freebsd-system.fbsdchg.gz")));
	r = await b.run("cat saved late; ls other 2>&1; for f in big big2; do sha256 -q $f | cmp - $f.sum && echo same; done; ls /usr/share/calendar 2>&1 | wc -l; mount | grep -c '^/dev/wd0 on / '");
	check("Import", r.out === "before\nlate\nls: other: No such file or directory\nsame\nsame\n       1\n1\n", r);

	await b.run("echo end > end; su root -c 'service fbsd_ttyd stop' >/dev/null 2>&1");
	await wait("the terminal daemon to go", () => b.ev(`document.querySelector('${sel("New terminal")}').getAttribute("aria-disabled") === "true"`));
	m = await shutdown(b);
	check("Shut down without the terminal daemon", /stopped without a shutdown; what was written before the stop began is saved/.test(m[0]), m[0]);
	await reloaded(b, () => press(b, "Start again"));
	r = await b.run("cat end");
	check("and the system after it", r.out === "end\n", r);
	await b.run("su root -c 'chmod 0 /sbin/shutdown'");
	m = await shutdown(b);
	check("Shut down that does not halt", /stopped without a shutdown; what was written before the stop began is saved/.test(m[0]), m[0]);
} catch (e) {
	failure = String(e.stack ?? e);
	console.log(failure);
	console.log(await body(last).catch(() => ""), "\n", await last?.text().catch(() => ""));
}
await c.end();
server.close();
rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
const ok = !failure && checks.every((x) => x.ok);
writeFileSync(o.out, JSON.stringify({ kernel_sha256: sha(wasm), image_sha256: o.sha256, seconds: Math.round((Date.now() - t0) / 1000), ok, failure, checks }, null, 2) + "\n");
console.log(ok ? `PASS ${checks.length}` : "FAIL");
process.exit(ok ? 0 : 1);
