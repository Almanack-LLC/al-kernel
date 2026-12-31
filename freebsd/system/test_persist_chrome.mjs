#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// What the guest changes anywhere on the system disk survives in the browser
// (root_disk.mjs): over a halt, over a killed browser, and while another image
// is used. Every step is a new Chrome on the same profile. Development only.
//
//   test_persist_chrome.mjs --kernel kernel32.wasm --image IMAGE --sha256 HEX --out report.json

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

import { checkImage, imageUrl, serve } from "./chrome.mjs";
import { FSCK, summary } from "./probe.mjs";

const { values: o } = parseArgs({ options: { kernel: { type: "string" }, image: { type: "string" }, sha256: { type: "string" }, out: { type: "string" } } });
const wasm = readFileSync(o.kernel);
const url = imageUrl(o.sha256);
// The same bytes under another name: to the page, another image.
const other = imageUrl(createHash("sha256").update(o.sha256).digest("hex"));
const normal = imageUrl(createHash("sha256").update("normal").digest("hex"));
const third = imageUrl(createHash("sha256").update(other).digest("hex"));

const CLEAN = ["clean", FSCK[0], FSCK[1].source];
// The image after its files moved on the server.
const moved = url.replace("/system/", "/moved/");

const RW = ["mount-rw", "mount -uw / && mount", "^/dev/wd0 on / \\(ufs, (?!.*read-only)"];
const SAVED = ["halted-kept", "grep -c '^# kept' /etc/rc.conf; cat /root/kept /usr/local/etc/kept; stat -f %Sp /usr/local/etc/kept; readlink /root/link; ls /usr/share/calendar 2>&1 | wc -l",
	"^1\\none\\ntwo\\n-rw-------\\n\\.\\./etc/rc\\.conf\\n +0\\n$"];
const steps = [
	{ name: "write, halt", image: url, tests: [RW,
		["write", "echo '# kept' >> /etc/rc.conf && echo one > /root/kept && mkdir -p /usr/local/etc && echo two > /usr/local/etc/kept && chmod 600 /usr/local/etc/kept && ln -s ../etc/rc.conf /root/link && rm -r /usr/share/calendar && mkdir /usr/share/calendar", "^$"]] },
	{ name: "again; second tab; kill after a sync", image: url, kill: true, second: true, tests: [
		CLEAN, RW, SAVED,
		["big", "cp -Rp /usr/share/man/man1 /root/man1 && echo three > /root/killed", "^$"]] },
	{ name: "after the kill", image: url, tests: [
		["repair", "fsck_ffs -p /dev/wd0 && mount -u -o reload / && mount -uw / && mount", "^/dev/wd0 on / \\(ufs, (?!.*read-only)"], SAVED,
		["killed-kept", "cat /root/killed && diff -r /usr/share/man/man1 /root/man1", "^three\\n$"]] },
	{ name: "kill while writing", image: url, kill: "writing", tests: [RW,
		["start", "{ (while :; do cp -R /usr/share/man/man3 /root/busy; rm -r /root/busy; done) >/dev/null 2>&1 & }", null]] },
	{ name: "after that kill", image: url, tests: [
		["repair", "fsck_ffs -p /dev/wd0 && mount -u -o reload / && mount -uw / && mount", "^/dev/wd0 on / \\(ufs, (?!.*read-only)"], SAVED,
		["whole", "rm -rf /root/busy && diff -r /usr/share/man/man1 /root/man1 && cat /root/killed", "^three\\n$"]] },
	{ name: "another image", image: other, tests: [RW,
		["starts-clean", "ls /root/kept /root/killed /usr/local/etc/kept 2>&1 | grep -c 'No such file'; ls /usr/share/calendar | wc -l; echo other > /root/other", "^3\\n +[1-9]\\d*\\n$"]] },
	{ name: "the first image again, at another address", image: moved, tests: [
		CLEAN, RW, SAVED,
		["not-the-other", "cat /root/killed; ls /root/other 2>&1; true", "^three\\nls: /root/other: No such file or directory\\n$"]] },
	// The normal start, on its own disk: /etc/rc repairs it and nobody has to type anything.
	{ name: "normal start, kill while writing", image: normal, normal: true, kill: "writing", sync: true, tests: [
		["write", "echo mine > kept && cp -Rp /usr/share/man/man1 man1", "^$"],
		["start", "{ (while :; do cp -R /usr/share/man/man3 busy; rm -r busy; done) >/dev/null 2>&1 & }", null]] },
	{ name: "after that kill; halt with two tabs open", image: normal, normal: true, tabs: true, tests: [
		["mounted", "mount", "^/dev/wd0 on / \\(ufs, (?!.*read-only)"],
		["whole", "cat kept && diff -r /usr/share/man/man1 man1 && rm -rf busy && echo more >> kept", "^mine\\n$"]] },
	{ name: "after that halt", image: normal, normal: true, again: true, tests: [
		["whole", "cat kept && diff -r /usr/share/man/man1 man1", "^mine\\nmore\\n$"]] },
];

await checkImage(o.image, o.sha256);
const server = await serve({ wasm, images: { [url]: o.image, [moved]: o.image, [other]: o.image, [normal]: o.image, [third]: o.image } });
const profile = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-persist-"));
const reports = [];

// A save that fails when the disk is closed: nobody else may have the disk until
// it has been saved after all, or the retry would overwrite what they wrote.
{
	const r = await server.run(`
	const url = "${third}", block = (n) => new Uint8Array(4096).fill(n), at = 1 << 20;
	const first = async (disk) => { const b = new Uint8Array(4096); await disk.read(at, [b]); return b[0]; };
	const a = await openRootDisk(url), save = a.disk.store.save;
	await a.disk.write(at, [block(17)]);
	a.disk.store.save = async () => { throw new DOMException("no room", "QuotaExceededError"); };
	const failed = await Promise.allSettled([a.close(), a.close()]);
	const refused = !!(await openRootDisk(url)).locked;
	a.disk.store.save = save;
	await Promise.all([a.close(), a.close()]);
	await a.close();
	const b = await openRootDisk(url);
	const saved = b.locked ? null : await first(b.disk);
	await b.disk?.write(at, [block(34)]);
	await b.close?.();
	const c = await openRootDisk(url);
	const last = await first(c.disk);
	await c.close();
	return { failed: failed.map((f) => f.reason?.name), refused, saved, last };`, { profile });
	r.ok = !r.error && r.failed.every((n) => n === "QuotaExceededError") && r.refused && r.saved === 17 && r.last === 34;
	reports.push({ name: "a close that cannot save", ...r });
	console.log(`== a close that cannot save: ${r.ok ? "ok" : "FAIL"}\n   ${r.error ?? JSON.stringify(r)}`);
}

for (const s of steps) {
	const r = await server.run(`
	const step = ${JSON.stringify(s)};
	const module = await WebAssembly.compileStreaming(fetch("/kernel32.wasm"));
	const errors = [];
	const opened = await openRootDisk(step.image, { onPersistState: (e) => errors.push(String(e)) });
	if (opened.locked) throw new Error("the disk is locked");
	const { disk } = opened;
	const before = disk.overlayBlocks;
	const second = step.second ? !!(await openRootDisk(step.image)).locked : undefined;
	const tests = step.tests.map(([n, c, re]) => [n, c, re && new RegExp(re, "m"), 300]);
	const live = async ({ tty }) => {
		await tty.ready();
		const shown = new Set();
		for (const cols of [100, 120]) await tty.open({ cols, rows: 30, onData: () => { shown.add(cols); } });
		for (let i = 0; i < 100 && shown.size < 2; i++) await new Promise((r) => setTimeout(r, 100));
		return { ok: shown.size === 2, out: "" };
	};
	if (step.tabs) tests.push(["two tabs open", live]);
	const leave = step.kill === "writing" ? async (kernel, exited) => {
		if (step.sync && !(await new FullSync(kernel, exited).run({ timeout: 10000 })).ok) return { ok: false, reason: "sync" };
		const { saves } = disk.stats;
		const until = Date.now() + 60000;	// killed amid the writing, once some of it is saved
		do await new Promise((r) => setTimeout(r, 4000)); while (disk.stats.saves < saves + 2 && Date.now() < until);
		return { ok: disk.stats.saves > saves + 1 && disk.overlayBlocks > before + 100, saves: disk.stats.saves - saves };
	} :
		step.kill ? (kernel, exited) => new FullSync(kernel, exited).run({ timeout: 10000 }) : undefined;
	const r = await probe(host, { module, disk, tests, leave, o: { single: !step.normal, again: step.again, memory: "256", skip: "", run: [] } });
	if (!step.kill) await opened.close();
	const dbs = (await indexedDB.databases()).map((d) => d.name).sort();
	return { step: step.name, blocks_before: before, blocks_after: disk.overlayBlocks, second_refused: second, disk: disk.stats, http: disk.base.stats, databases: dbs, errors, ...r };`,
	{ profile, kill: !!s.kill });
	r.ok = !!r.ok && r.errors.length === 0 && (!s.second || r.second_refused) && (!s.kill || r.left?.ok === true) &&
		r.databases.every((d) => /^fbsd-disk:root-[0-9a-f]{16}$/.test(d));
	reports.push({ name: s.name, ...r });
	console.log(`== ${s.name}: ${r.ok ? "ok" : "FAIL"}\n${r.error ?? summary(r)}\n   changed blocks ${r.blocks_before} -> ${r.blocks_after}, databases ${r.databases}${s.second ? `, second tab refused: ${r.second_refused}` : ""}${s.kill ? `, before the kill ${JSON.stringify(r.left)}` : ""}`);
	if (r.error) break;
}
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
const ok = reports.length === steps.length + 1 && reports.every((r) => r.ok);
writeFileSync(o.out, JSON.stringify({ kernel_sha256: createHash("sha256").update(wasm).digest("hex"), image: url, image_sha256: o.sha256, ok, reports }, null, 2) + "\n");
console.log(ok ? "PASS" : "FAIL");
process.exit(ok ? 0 : 1);
