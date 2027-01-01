#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Crash and recovery of the disk (/data), again and again on one image. Each cycle
// boots the interactive bundle, checks the disk, changes files in every way below,
// has the guest sync (js/fbsd/full-sync.mjs says ok) and then stops it badly.
// The next boot must find every file as it was when the sync said ok, by
// content hash, and no file that was not there.
//
//   changes   create, overwrite in place (longer and shorter than before),
//             append, truncate, replace by rename, remove, make and remove a
//             directory
//   stops, in Node (a child process with the image file):
//     kill_ack    SIGKILL right after the sync said ok
//     kill_busy   SIGKILL while the guest goes on writing other files
//     power_ack   a power cut: of every sector written since the last
//                 fdatasync, one of its versions is kept, at random
//     power_busy  the same while the guest goes on writing
//     power_sync  the same up to 60 ms into another sync, the guest writing
//     halt        a clean halt
//   stops, in Chromium (--browser; one profile):
//     tab_crash   the page's renderer killed right after the sync said ok
//     kill_ack    the whole browser killed (SIGKILL) then
//     kill_busy   the same while the guest goes on writing
//     halt        a clean halt
//   each boot  dataup's fsck_ffs -p and mount succeed (after a power cut with
//              writes under way, FFS without soft updates may need the fsck_ffs -y
//              that dataup then names: counted, and nothing acknowledged may
//              be lost), a full fsck_ffs -n of the mounted disk finds nothing,
//              the tree has the expected hash, and new writes work
//   each stop  is the one the cycle names: the child says so just before it
//              (a power cut, what it did to the image), the browser reports the
//              crash or the signal. A child that has to be stopped after
//              --watchdog seconds (180) fails its cycle.
//
// With the bundle of the complete system the disk is its root, which has soft
// updates: /etc/rc checks and repairs it (fsck -p) before anything uses it, and
// where that is not enough stops at the single-user shell, which stands for
// dataup's message above. When fsck has put a directory into lost+found, it can
// leave the old parent's link count one too high, which its next run corrects:
// counted too ("leftover"), only after a power cut with writes under way, and
// only until the disk is checked again. Anything else fsck finds fails the cycle;
// a second snapshot is then checked for the report only ("recheck").
//
// A power cut is simulated above the operating system: it says what this
// kernel and host need of fdatasync, not whether a real drive honours it.
//
// node test_p2_recovery.mjs [--bundle DIR] [--cycles N] [--seed N] [--browser] [--watchdog S] [--out FILE]
//
// --hang C (Node) checks the test itself: cycle C hangs after its sync, and the run must fail there.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

import { guestOf, launchOf } from "./guest_profile.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : undefined; };
const BUNDLE = path.resolve(arg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const GUEST = guestOf(BUNDLE);
const BROWSER = process.argv.includes("--browser");
const CYCLES = Number(arg("--cycles") ?? (BROWSER ? 8 : 18));
const SEED = Number(arg("--seed") ?? 1);
const WATCHDOG = Number(arg("--watchdog") ?? 180);
const HANG = arg("--hang") === undefined ? -1 : Number(arg("--hang"));
const SIZE = 64 * 1024 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => createHash("sha256").update(b).digest("hex");
function random(seed) {
	let a = seed >>> 0;	// mulberry32
	return (n) => {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = Math.imul(a ^ (a >>> 15), a | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return Math.floor((((t ^ (t >>> 14)) >>> 0) / 2 ** 32) * n);
	};
}

// --- what the guest does, and what must come of it ---

const PAD = "0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
const SETUP = [
	`P=${PAD}`,
	'gen() { i=0; while [ $i -lt $2 ]; do echo "$1-$i-$P"; i=$((i+1)); done; }',
	'tree() { for f in * d.*/*; do [ -f "$f" ] && echo "$f $(/sbin/sha256 -q "$f")"; done; }',
	'busy() { mkdir -p ../busy; k=0; while :; do gen b$k 40 > ../busy/f.$((k%31)); mv ../busy/f.$((k%31)) ../busy/g.$((k%7)); rm -f ../busy/f.$((k%5)); k=$((k+1)); done; }',
	`mkdir -p ${GUEST.home}/r; cd ${GUEST.home}/r`,
];
const gen = (tag, n) => Array.from({ length: n }, (_, i) => `${tag}-${i}-${PAD}\n`).join("");

/** One cycle's commands; `files` (name -> content) becomes what they leave. */
function change(c, files, rnd) {
	const cmds = [];
	const put = (n, text) => files.set(n, text);
	const size = () => 20 + rnd(500);
	let n = size();
	cmds.push(`gen c${c}n ${n} > new.${c}`); put(`new.${c}`, gen(`c${c}n`, n));
	n = size();
	cmds.push(`gen c${c}o ${n} 1<> over`);
	const text = gen(`c${c}o`, n); put("over", text + (files.get("over") ?? "").slice(text.length));
	n = 10 + rnd(60);
	cmds.push(`gen c${c}a ${n} >> app`); put("app", (files.get("app") ?? "") + gen(`c${c}a`, n));
	n = c % 4 === 3 ? 0 : size();
	cmds.push(n ? `gen c${c}t ${n} > trunc` : ": > trunc"); put("trunc", gen(`c${c}t`, n));
	n = size();
	cmds.push(`gen c${c}m ${n} > m.tmp; mv m.tmp moved`); put("moved", gen(`c${c}m`, n));
	cmds.push(`mkdir d.${c}; echo c${c} > d.${c}/x`); put(`d.${c}/x`, `c${c}\n`);
	if (files.has(`new.${c - 3}`)) { cmds.push(`rm new.${c - 3}; rm -r d.${c - 3}`); files.delete(`new.${c - 3}`); files.delete(`d.${c - 3}/x`); }
	return cmds;
}

/** What tree() prints: the plain names first, then those in directories, each sorted. */
function treeOf(files) {
	const names = [...files.keys()].sort();
	return [...names.filter((n) => !n.includes("/")), ...names.filter((n) => n.includes("/"))].map((n) => `${n} ${sha(files.get(n))}\n`).join("");
}

/** A full fsck_ffs -n: all it says in r.fsck, what is wrong in r.bad. */
async function check(run, r) {
	// The complete system's root is in use (su itself writes to a log): its snapshot is checked.
	const f = await run(`o=$(${GUEST.system ? GUEST.root("rm -f /.check; mksnap_ffs /.check && fsck_ffs -n /.check; r=$?; rm -f /.check; exit $r") : "/sbin/fsck_ffs -n /dev/wd0"} 2>&1); echo FSCK=$?; echo "$o"`);
	r.fsck = f.out.split("\n").map((l) => l.trim()).filter((l) => l && !/^\*\* |^FSCK=0$|^\w+ +\d+ [\d:]+ freebsd su\[\d+\]: /.test(l));	// syslogd tells the console of su
	// All a file system with nothing wrong gets: its totals (wrapped in a narrow
	// terminal), and the offer of a format newer than makefs writes.
	const fine = [/^\d+ files, \d+ used, \d+ free/, /^[\d.]+% fragmentation\)$/, /^UPDATE FILESYSTEM TO TRACK DIRECTORY DEPTH\? no$/,
		...(GUEST.system ? [/^\/\.check IS NOT A DISK DEVICE$/, /^CONTINUE\? yes$/] : [])];
	r.bad = r.fsck.filter((l) => !fine.some((re) => re.test(l)));
	r.rc = Number(f.out.match(/FSCK=(\d+)/)?.[1] ?? -1);
	r.fsck_clean = r.rc === 0 && r.bad.length === 0;
}

/** The checks of one boot, on a guest with run(cmd) -> { out, rc }. */
async function inspect(run, files, boot) {
	if (boot.mayRepair && /To repair: fsck_ffs -y \/dev\/wd0 && dataup$/.test(boot.report.dataup)) {
		boot.report.repaired = (await run("fsck_ffs -y /dev/wd0 > /dev/null && dataup")).rc === 0;
	}
	const r = boot.report;
	r.setup = [];
	for (const s of SETUP) { const x = await run(s); if (x.rc) r.setup.push(x.out.slice(-200)); }
	r.mounted = (await run(`case "$(/sbin/mount)" in *"/dev/wd0 on ${GUEST.system ? "/" : "/data"} (ufs"*) echo MOUNTED;; esac`)).out.includes("MOUNTED");
	const got = (await run("tree | /sbin/sha256 -q")).out.match(/^[0-9a-f]{64}$/m)?.[0];
	r.tree = got === sha(treeOf(files));
	if (!r.tree) r.found = (await run("tree")).out.slice(-3000);
	await run("rm -rf ../busy");
	r.synced = (await boot.sync()).ok === true;
	await check(run, r);
	if (GUEST.system && boot.mayLeave && r.rc === 0 && r.bad.length > 0) {
		const count = r.bad.join(" ").match(/^(?:LINK COUNT DIR I=\d+ +OWNER=\w+ MODE=40\d+ SIZE=\d+ MTIME=[\w: ]+ COUNT (\d+) SHOULD BE (\d+) ADJUST\? no ?)$/);
		r.leftover = r.fsck_clean = !!count && Number(count[1]) === Number(count[2]) + 1;
	}
	// Is it on the disk, or in this snapshot only? The cycle has failed either way.
	if (GUEST.system && !r.fsck_clean) await check(run, r.recheck = {});
	return r;
}

// --- a guest in this process (the Node child) ---

async function guest() {
	const { image, c, stop, seed, mayRepair, mayLeave } = JSON.parse(arg("--guest"));
	const { verifySelfContainedBundle } = await import(pathToFileURL(path.join(BUNDLE, "bin/verify_bundle.mjs")).href);
	const js = (f) => import(pathToFileURL(path.join(BUNDLE, "js", f)).href);
	verifySelfContainedBundle(BUNDLE);
	const [{ Kernel }, { openFbsdFileDisk }, { FullSync }] = [await js("core/kernel.ts"), await js("fbsd/file-disk.mjs"), await js("fbsd/full-sync.mjs")];
	if (GUEST.system && !fs.existsSync(image)) await (await js("node/disk.ts")).createImageFromKwsparse(image, fs.readFileSync(path.join(BUNDLE, GUEST.rootFile(BUNDLE))));
	const template = fs.existsSync(image) ? null : zlib.gunzipSync(fs.readFileSync(path.join(BUNDLE, "disk/kwdata-ufs.img.gz")));
	const opened = openFbsdFileDisk(image, { template, sizeBytes: SIZE });
	const disk = opened.disk;
	const rnd = random(seed);
	const say = (o) => fs.writeSync(1, JSON.stringify(o) + "\n");

	// Every sector's versions since the last fdatasync, the oldest first.
	const since = new Map();
	const { write, flush } = disk;
	disk.write = function (off, views) {
		let at = off;
		for (const v of views) for (let i = 0; i < v.length; i += 512, at += 512) {
			if (!since.has(at)) { const old = Buffer.alloc(512); fs.readSync(this.fd, old, 0, 512, at); since.set(at, [old]); }
			since.get(at).push(Buffer.from(v.subarray(i, i + 512)));
		}
		return write.call(this, off, views);
	};
	disk.flush = function () { const r = flush.call(this); since.clear(); return r; };
	const powerCut = () => {
		let lost = 0;
		for (const [at, versions] of since) {
			const k = rnd(versions.length);
			if (k === versions.length - 1) continue;
			fs.writeSync(disk.fd, versions[k], 0, 512, at);
			lost++;
		}
		say({ power: { unflushed: since.size, lost } });
	};

	let text = "";
	const dec = new TextDecoder(), enc = new TextEncoder();
	const kernel = new Kernel({
		...await launchOf(BUNDLE, disk),
		write: (b) => { text += dec.decode(b, { stream: true }).replace(/\r/g, ""); }, log: () => {},
	});
	kernel.setConsoleSize(200, 50);
	const until = async (re, ms = 60000) => {
		for (const end = Date.now() + ms; Date.now() < end; await sleep(5)) { const m = text.match(re); if (m) return m; }
		throw new Error(`no ${re}: ${text.slice(-800)}`);
	};
	const exited = kernel.boot();
	const sync = new FullSync(kernel, exited);
	let seq = 0;
	const report = {};
	const run = async (cmd) => {
		text = "";
		kernel.sendInput(enc.encode(`${cmd}; echo M${++seq}_$?_\n`));
		const m = await until(new RegExp(`\\nM${seq}_(\\d+)_\\n`));
		// After the last echo of the command: what comes before sh is ready to
		// read is echoed by the terminal, and again by sh after its prompt.
		const echo = text.lastIndexOf(`M${seq}_$?_`);
		return { out: text.slice(text.indexOf("\n", Math.max(echo, 0)) + 1, m.index + 1), rc: Number(m[1]) };
	};
	try {
		const r = report, single = /Enter full pathname of shell or RETURN/;
		if (GUEST.system) {
			const at = async () => (await until(new RegExp(`${single.source}|${GUEST.ready.source}`), GUEST.bootMs))[0];
			const stopped = single.test(await at());
			r.dataup = fscks(text);
			if (stopped) {
				if (!mayRepair) throw new Error(`the start stopped: ${text.slice(-1500)}`);
				kernel.sendInput(enc.encode("\n"));
				await until(/# $/);
				r.repaired = (await run("fsck_ffs -y /dev/wd0 > /dev/null")).rc === 0;
				text = "";
				kernel.sendInput(enc.encode("exit\n"));
				if (single.test(await at())) throw new Error(`the start stopped again: ${text.slice(-1500)}`);
			}
			kernel.sendInput(enc.encode(`${GUEST.start}\n`));
			await until(/\n# $/);
		} else {
			await until(single);
			kernel.sendInput(enc.encode("\n"));
			await until(/dataup: .*\n/);
			r.dataup = text.match(/dataup: .*/)[0];
			await sleep(200);
		}
		const { files, cmds } = history(c);
		await inspect(run, files.before, { report, mayRepair, mayLeave, sync: () => sync.run({ timeout: 20000 }) });
		if (stop === "check") {
			say({ boot: r });
			kernel.sendInput(enc.encode(`cd /; ${GUEST.halt}\n`));
			const res = await exited;
			opened.release();
			say({ exit: res.kind, failure: disk.failure?.message ?? null });
			process.exit(0);
		}
		let rc = 0;
		for (const s of cmds) rc |= (await run(s)).rc;
		say({ boot: { ...r, writes: rc === 0 } });
		const ack = await sync.run({ timeout: 20000 });
		say({ ack: ack.ok === true, reason: ack.reason });
		if (c === HANG) await new Promise(() => setInterval(() => {}, 1000));
		const acked = performance.now();
		if (stop === "halt") {
			kernel.sendInput(enc.encode(`cd /; ${GUEST.halt}\n`));
			const res = await exited;
			opened.release();
			say({ exit: res.kind, failure: disk.failure?.message ?? null });
			process.exit(0);
		}
		if (stop.endsWith("_busy") || stop === "power_sync") {
			kernel.sendInput(enc.encode("busy\n"));
			await sleep(100 + rnd(3000));
		}
		if (stop === "power_sync") {
			void sync.run({ timeout: 20000 });
			await sleep(rnd(60));
		}
		if (stop.startsWith("power")) powerCut();
		say({ stopping: stop, ms_after_ack: Math.round(performance.now() - acked) });
		process.kill(process.pid, "SIGKILL");
	} catch (e) {
		say({ boot: report, error: String(e?.stack ?? e) });
		process.exit(1);
	}
}

/** What /etc/rc said of the complete system's disk. */
const fscks = (text) => (text.match(/\/dev\/wd0: .*/g) ?? []).join("; ");

/** Cycle c's commands and the files before and after it. */
function history(c) {
	const files = new Map(), rnd = random(SEED);
	let cmds = [], before = new Map();
	for (let k = 0; k <= c; k++) { before = new Map(files); cmds = change(k, files, rnd); }
	return { cmds, files: { before, after: files } };
}

if (arg("--guest")) await guest();

// --- the cycles ---

/** The image as the last failed boot found it. */
const KEEP = path.join(os.tmpdir(), "fbsd-recovery-failed.img");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "fbsd-recovery-"));
const cycles = [];
const good = (b) => !!b && b.mounted && b.setup.length === 0 && b.tree && b.synced && b.fsck_clean && b.writes !== false;

async function node() {
	const image = path.join(work, "data.img");
	const stops = ["kill_ack", "power_busy", "power_ack", "kill_busy", "power_sync", "halt"];
	for (let c = 0; c <= CYCLES; c++) {
		const stop = c === CYCLES ? "check" : stops[c % stops.length];
		let clean = null;
		if (fs.existsSync(image)) {
			fs.copyFileSync(image, `${image}.before`, fs.constants.COPYFILE_FICLONE);
			const fd = fs.openSync(image, "r"), b = Buffer.alloc(1);
			fs.readSync(fd, b, 0, 1, 65536 + 209);	// struct fs, fs_clean
			fs.closeSync(fd);
			clean = b[0];
		}
		// The disk is checked at every start but the one after a halt.
		const last = cycles.at(-1), mayRepair = /^power_(busy|sync)$/.test(last?.stop ?? ""), mayLeave = mayRepair || (last?.stop === "halt" && !!last.boot.leftover);
		const args = ["--bundle", BUNDLE, "--seed", String(SEED), "--hang", String(HANG), "--guest", JSON.stringify({ image, c, stop, seed: SEED * 1000 + c, mayRepair, mayLeave })];
		const r = await new Promise((resolve) => {
			const p = spawn(process.execPath, [fileURLToPath(import.meta.url), ...args], { stdio: ["ignore", "pipe", "inherit"] });
			let out = "";
			p.stdout.on("data", (b) => (out += b));
			let late = false;
			const t = setTimeout(() => { late = true; p.kill("SIGKILL"); }, WATCHDOG * 1000);
			p.on("close", (code, signal) => { clearTimeout(t); resolve({ code, signal, late, says: Object.assign({}, ...out.split("\n").filter(Boolean).map((l) => JSON.parse(l))) }); });
		});
		const k = { c, clean_flag_before: clean, stop, ...r.says, signal: r.signal };
		if (r.late) k.error = `still running after ${WATCHDOG} s`;
		const stopped = stop === "halt" || stop === "check" ? k.exit === "halt" && k.failure === null && r.signal === null
			: r.signal === "SIGKILL" && k.stopping === stop && stop.startsWith("power") === (k.power !== undefined);
		k.passed = !k.error && good(k.boot) && (stop === "check" || k.ack === true) && stopped;
		cycles.push(k);
		if (!k.passed) { if (fs.existsSync(`${image}.before`)) fs.copyFileSync(`${image}.before`, KEEP); break; }
	}
}

async function browser() {
	const { openChrome } = await import("./nsh_page_driver.mjs");
	const chrome = await openChrome({ bundle: BUNDLE, profile: path.join(work, "profile") });
	const stops = ["kill_ack", "tab_crash", "kill_busy", "halt"];
	try {
		for (let c = 0; c <= CYCLES; c++) {
			const stop = c === CYCLES ? "check" : stops[c % stops.length];
			const k = { c, stop, boot: {} };
			cycles.push(k);
			try {
				const p = await chrome.open();
				k.boot.dataup = GUEST.system ? fscks(await p.text()) : (await p.until(/dataup: .*/))[0];
				const { files, cmds } = history(c);
				await inspect(p.run, files.before, { report: k.boot, sync: p.sync });
				if (stop !== "check") {
					let rc = 0;
					for (const s of cmds) rc |= (await p.run(s)).rc;
					k.boot.writes = rc === 0;
					k.ack = (await p.sync()).ok === true;
				}
				if (stop === "halt" || stop === "check") {
					if (await p.halt()) k.exit = "halt";
					await p.close();
				} else if (stop === "tab_crash") {
					await p.crash();	// throws unless it did
					k.stopping = stop;
				} else {
					if (stop === "kill_busy") { await p.enter("busy"); await sleep(500 + random(SEED * 1000 + c)(3000)); }
					k.signal = await chrome.kill();
					if (k.signal === "SIGKILL") k.stopping = stop;
					await chrome.launch();
				}
				k.passed = good(k.boot) && (stop === "check" || k.ack === true) && (["halt", "check"].includes(stop) ? k.exit === "halt" : k.stopping === stop);
			} catch (e) {
				k.error = String(e?.stack ?? e);
				k.passed = false;
			}
			if (!k.passed) break;
		}
	} finally {
		await chrome.end();
	}
}

const TESTED = Object.fromEntries(["kernel32.wasm", GUEST.rootFile(BUNDLE).slice(1), ...(GUEST.system ? [] : ["disk/kwdata-ufs.img.gz"])].map((f) => [f, sha(fs.readFileSync(path.join(BUNDLE, f)))]));
await (BROWSER ? browser() : node());
const report = { test: "p2-recovery", where: BROWSER ? "chromium" : "node", bundle: BUNDLE, tested: TESTED, seed: SEED, repairs: cycles.filter((k) => k.boot?.repaired).length, leftovers: cycles.filter((k) => k.boot?.leftover).length, cycles, passed: cycles.length === CYCLES + 1 && cycles.every((k) => k.passed) };
if (arg("--out")) fs.writeFileSync(path.resolve(arg("--out")), JSON.stringify(report, null, 2) + "\n");
fs.rmSync(work, { recursive: true, force: true });
for (const k of cycles) console.log(`${k.c} ${k.stop} ${k.passed ? "ok" : "FAILED"} ${JSON.stringify({ clean: k.clean_flag_before, ...k.power, repaired: k.boot?.repaired, leftover: k.boot?.leftover, boot: k.passed ? undefined : k.boot, ack: k.ack, error: k.error })}`);
console.log(`passed: ${report.passed}`);
process.exit(report.passed ? 0 : 1);
