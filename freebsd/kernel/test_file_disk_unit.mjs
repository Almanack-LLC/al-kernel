#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// fbsd_file_disk.mjs's single-owner rule, in throwaway directories:
//
//   create         a missing image is made from the template, nothing else
//                  is left beside it
//   no_template    without a template a missing image is an error, nothing is
//                  made, and an existing one opens
//   raced_create   an image another program makes meanwhile is kept, not replaced
//   write_fails    a failed write stays on record (disk.failure) after a flush
//                  that succeeds
//   same_process   a second open in the same process is refused; after the
//                  first is released the image opens again
//   killed_owner   another process holds it (refused), is killed with
//                  SIGKILL: the system's lock is gone with it, a lock file stays
//                  and is not taken over until the user removes it
//   leftovers      several openers after a kill, each in its own module instance,
//                  the first cut at every file system call: never two owners
//   aliases        a symbolic link, a linked directory, another spelling and a
//                  hard link never give a second owner; a hard-linked image is refused
//   cut_create     a temporary name left by a killed maker does not lock the image out
//   own_release    release() leaves a lock file that is no longer its own
//   probe_fails    with one owner, a second open whose trial of the system's lock
//                  fails at any call, for any reason, never gets the disk, and
//                  neither does the reverse
//   no_descriptors the same with a process that really has none left
//   concurrent     8 processes opening (and making) it at once: exactly one gets the disk
//   init_failure   a failed open leaves no lock and no half-made image
// Those about owners run with the system's lock and with the lock file, and in
// --dir too, if given (a shared folder, say).
//
// node test_file_disk_unit.mjs [--dir DIR] [--out FILE]

import { spawn } from "node:child_process";
import { existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MOD = path.join(HERE, "fbsd_file_disk.mjs");
const { openFbsdFileDisk } = await import(MOD);
const OUT = (() => { const i = process.argv.indexOf("--out"); return i > 0 ? process.argv[i + 1] : null; })();
const SIZE = 1024 * 1024;
const tpl = new Uint8Array(SIZE).fill(0x5a);
const EXTRA = (() => { const i = process.argv.indexOf("--dir"); return i > 0 ? path.resolve(process.argv[i + 1]) : null; })();
let root = mkdtempSync(path.join(os.tmpdir(), "fbsd-file-disk-"));
const roots = [root];
let n = 0;
const fresh = () => { const d = path.join(root, `t${++n}`); mkdirSync(d); return path.join(d, "data.img"); };

/** A child that opens `img`, prints GOT or LOCKED, and holds it for `holdMs`. */
function child(img, holdMs, { startAt = 0, opts = {} } = {}) {
	const code = `
		const { openFbsdFileDisk } = await import(${JSON.stringify(MOD)});
		const wait = ${startAt} - Date.now(); if (wait > 0) await new Promise((r) => setTimeout(r, wait));
		const o = openFbsdFileDisk(${JSON.stringify(img)}, { template: new Uint8Array(${SIZE}).fill(0x5a), sizeBytes: ${SIZE}, ...${JSON.stringify(opts)} });
		console.log(o.disk ? "GOT" : "LOCKED");
		await new Promise((r) => setTimeout(r, ${holdMs}));
		o.release();`;
	const p = spawn(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "inherit"] });
	let out = "";
	p.stdout.on("data", (b) => (out += b));
	const first = new Promise((r) => p.stdout.once("data", () => r()));
	const done = new Promise((r) => p.on("close", (c, sig) => r({ out: out.trim(), code: c, sig })));
	return { p, first, done };
}

const checks = {};
const got = {};

{
	const img = fresh();
	const real = fs.fdatasyncSync;
	fs.fdatasyncSync = (fd) => { writeFileSync(img, new Uint8Array(SIZE).fill(7)); fs.fdatasyncSync = real; return real(fd); };
	let o;
	try { o = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE }); } finally { fs.fdatasyncSync = real; }
	const left = readdirSync(path.dirname(img)).length;
	got.raced_create = { created: o.created, byte: readFileSync(img)[0], left };
	checks.raced_create = o.created === false && got.raced_create.byte === 7 && left === 1;
	const w = fs.writeSync;
	let threw = false;
	fs.writeSync = () => { throw Object.assign(new Error("EIO"), { code: "EIO" }); };
	try { o.disk.write(0, [new Uint8Array(512)]); } catch { threw = true; } finally { fs.writeSync = w; }
	o.disk.flush();
	got.write_fails = { threw, failure: o.disk.failure?.message ?? null };
	checks.write_fails = threw && o.disk.failure?.message === "EIO";
	o.release();
}

{
	const img = fresh();
	let error = "";
	try { openFbsdFileDisk(img, { sizeBytes: SIZE }); } catch (e) { error = e.message; }
	const left = readdirSync(path.dirname(img));
	openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE }).release();
	const again = openFbsdFileDisk(img, { sizeBytes: SIZE });
	got.no_template = { error, left };
	checks.no_template = /no template/.test(error) && left.length === 0 && again.disk !== null && again.created === false;
	again.release();
}

{
	const img = fresh();
	mkdirSync(img);	// a directory where the image should be: the open fails
	let threw = false;
	try { openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE }); } catch { threw = true; }
	const left = readdirSync(path.dirname(img));
	got.init_failure = { threw, left };
	checks.init_failure = threw && left.join(",") === "data.img";
}

// --- one owner: with the system's lock, then with the lock file ---

async function owners(tag, extra) {
	const first = openFbsdFileDisk(fresh(), { template: tpl, sizeBytes: SIZE, ...extra });
	const byFile = !!first.lockFile;
	got[`lock${tag}`] = byFile ? "lock file" : "system lock";
	first.release();
	const open = (img, mod = openFbsdFileDisk) => mod(img, { template: tpl, sizeBytes: SIZE, ...extra });
	const check = (name, ok, what) => { checks[`${name}${tag}`] = ok; got[`${name}${tag}`] = what; };
	{
		const img = fresh();
		const o = open(img);
		const left = readdirSync(path.dirname(img)).sort().join();
		o.release();
		const after = readdirSync(path.dirname(img)).join();
		check("create", o.created && statSync(img).size === SIZE && readFileSync(img)[100] === 0x5a
			&& left === (byFile ? "data.img,data.img.lock" : "data.img") && after === "data.img", { created: o.created, left, after });
	}
	{
		const img = fresh();
		const a = open(img), b = open(img);
		b.release();
		const still = open(img);
		a.release();
		const c = open(img);
		check("same_process", !!a.disk && !b.disk && b.locked && !still.disk && !!c.disk, { a: !!a.disk, b: !!b.disk, still: !!still.disk, c: !!c.disk });
		c.release();
	}
	{
		const img = fresh();
		writeFileSync(img, new Uint8Array(SIZE));
		const holder = child(img, 60000, { opts: extra });
		await holder.first;
		const refused = open(img);
		holder.p.kill("SIGKILL");
		const h = await holder.done;
		const after = open(img);
		if (byFile) rmSync(`${img}.lock`);
		const last = byFile ? open(img) : after;
		check("killed_owner", h.out === "GOT" && h.sig === "SIGKILL" && !refused.disk && !!after.disk === !byFile && !!last.disk,
			{ holder: h.out, sig: h.sig, refused: !refused.disk, after: !!after.disk, last: !!last.disk });
		last.release();
	}
	{
		// The first opener is stopped before each of its file system calls in turn,
		// while a second and a third, separate module instances, open the image.
		const calls = ["openSync", "linkSync", "unlinkSync", "renameSync", "rmSync", "statSync", "fstatSync", "readFileSync", "readdirSync", "closeSync"];
		const mods = await Promise.all([1, 2].map(async (k) => (await import(`${pathToFileURL(MOD).href}?i=${k}${tag}`)).openFbsdFileDisk));
		let most = 0, runs = 0, none = 0;
		for (const left of [false, true]) for (const exists of [true, false]) for (let at = 1; at < 200; at++) {
			const img = fresh();
			if (exists) writeFileSync(img, new Uint8Array(SIZE));
			if (left) writeFileSync(`${img}.lock`, `999999 ${"cd".repeat(16)}\n`);
			const real = {};
			const all = [];
			let count = 0, fired = false;
			for (const c of calls) {
				real[c] = fs[c];
				fs[c] = (...args) => {
					if (!fired && ++count === at) {
						fired = true;
						for (const m of mods) all.push(open(img, m));
					}
					return real[c](...args);
				};
			}
			try { all.push(open(img)); } finally { Object.assign(fs, real); }
			const have = all.filter((o) => o.disk).length;
			most = Math.max(most, have);
			if (!have) none++;
			runs++;
			for (const o of all) o.release();
			rmSync(path.dirname(img), { recursive: true });
			if (!fired) break;
		}
		check("leftovers", most === 1 && runs > 20 && (byFile || none === 0), { runs, most_owners: most, no_owner: none });
	}
	{
		const img = fresh(), dir = path.dirname(img);
		const a = open(img);
		symlinkSync("data.img", path.join(dir, "link.img"));
		symlinkSync(dir, `${dir}-link`);
		const names = { symlink: path.join(dir, "link.img"), dir_symlink: path.join(`${dir}-link`, "data.img") };
		if (existsSync(path.join(dir, "DATA.IMG"))) names.spelling = path.join(dir, "DATA.IMG");
		const r = {};
		for (const [k, f] of Object.entries(names)) {
			const here = open(f);
			r[k] = here.disk ? "GOT" : "LOCKED";
			here.release();
			const kid = child(f, 0, { opts: extra });
			r[`${k}_process`] = (await kid.done).out;
		}
		linkSync(img, path.join(dir, "hard.img"));
		const tryOpen = (f) => { try { const o = open(f); o.release(); return o.disk ? "GOT" : "LOCKED"; } catch (e) { return /another hard link/.test(e.message) ? "REFUSED" : e.message; } };
		const hard = [tryOpen(path.join(dir, "hard.img"))];
		a.release();
		hard.push(tryOpen(img), tryOpen(path.join(dir, "hard.img")));
		rmSync(path.join(dir, "hard.img"));
		const again = open(path.join(dir, "link.img"));
		check("aliases", Object.values(r).every((x) => x === "LOCKED") && ["LOCKED", "REFUSED"].includes(hard[0]) && hard[1] === "REFUSED" && hard[2] === "REFUSED" && !!again.disk, { ...r, hard, again: !!again.disk });
		again.release();
	}
	{
		const img = fresh();
		writeFileSync(img, new Uint8Array(SIZE));
		linkSync(img, `${img}.new-4242-${"ef".repeat(16)}`);
		const o = open(img);
		check("cut_create", !!o.disk, readdirSync(path.dirname(img)));
		o.release();
	}
	{
		// Fail the k-th call the trial makes, for the opener that comes second and
		// then for the one that comes first.
		const calls = ["openSync", "linkSync", "writeFileSync", "closeSync"];
		const failing = (img, code, at) => {
			const real = {};
			let count = 0, fired = false;
			for (const c of calls) {
				real[c] = fs[c];
				fs[c] = (...args) => {
					const mine = c === "closeSync" ? count > 0 : /\.try-/.test(String(args[0]));
					if (!mine || fired || ++count !== at) return real[c](...args);
					fired = true;
					if (c === "closeSync") real[c](...args);
					throw Object.assign(new Error(code), { code });
				};
			}
			try { return { o: open(img), fired }; } catch (e) { return { o: null, fired, error: e.code ?? e.message }; } finally { Object.assign(fs, real); }
		};
		let most = 0, runs = 0;
		const outcomes = new Set();
		for (const code of ["EMFILE", "ENFILE", "EIO", "ENOSPC", "EACCES", "EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"]) for (let at = 1; at < 20; at++) {
			let img = fresh();
			writeFileSync(img, new Uint8Array(SIZE));
			const a = open(img), b = failing(img, code, at);
			most = Math.max(most, [a, b.o].filter((o) => o?.disk).length);
			outcomes.add(`${code}: ${b.error ? "error" : b.o.disk ? "GOT" : "LOCKED"}`);
			b.o?.release(); a.release();
			img = fresh();
			writeFileSync(img, new Uint8Array(SIZE));
			const c = failing(img, code, at), d = open(img);
			most = Math.max(most, [c.o, d].filter((o) => o?.disk).length);
			d.release(); c.o?.release();
			runs++;
			if (!b.fired) break;
		}
		check("probe_fails", most === 1 && ("exlock" in extra || runs > 20), { runs, most_owners: most, outcomes: [...outcomes] });
	}
	{
		// The same without a stand-in: a process with few descriptors, all but `free` of them in use.
		const img = fresh();
		writeFileSync(img, new Uint8Array(SIZE));
		const code = `
			import fs from "node:fs";
			const { openFbsdFileDisk } = await import(${JSON.stringify(MOD)});
			const open = () => { try { const o = openFbsdFileDisk(${JSON.stringify(img)}, { sizeBytes: ${SIZE}, ...${JSON.stringify(extra)} }); const r = o.disk ? "GOT" : "LOCKED"; o.release(); return r; } catch (e) { return e.code ?? e.message; } };
			const first = openFbsdFileDisk(${JSON.stringify(img)}, { sizeBytes: ${SIZE}, ...${JSON.stringify(extra)} });
			const all = [], got = [];
			for (;;) try { all.push(fs.openSync("/dev/null", "r")); } catch (e) { got.push(e.code); break; }
			for (let free = 0; free < 8; free++) { got.push(open()); fs.closeSync(all.pop()); }
			for (const fd of all) fs.closeSync(fd);
			got.push(open()); first.release(); got.push(open());
			console.log((first.disk ? "GOT " : "LOCKED ") + got.join());`;
		const p = spawn("/bin/sh", ["-c", 'ulimit -n 64; exec "$0" --input-type=module -e "$1"', process.execPath, code], { stdio: ["ignore", "pipe", "inherit"] });
		let out = "";
		p.stdout.on("data", (b) => (out += b));
		await new Promise((r) => p.on("close", r));
		const [mine, list = ""] = out.trim().split(" "), said = list.split(",");
		check("no_descriptors", mine === "GOT" && said[0] === "EMFILE" && said.length === 11 && !said.slice(1, 10).includes("GOT") && said[9] === "LOCKED" && said[10] === "GOT", { first: mine, said });
	}
	if (byFile) {
		const img = fresh();
		const a = open(img);
		const other = `${process.pid} ${"ab".repeat(16)}\n`;
		writeFileSync(`${img}.lock`, other);	// the user removed ours, another process made its own
		a.release();
		check("own_release", readFileSync(`${img}.lock`, "utf8") === other);
	}
	for (const exists of [true, false]) {
		const img = fresh();
		if (exists) writeFileSync(img, new Uint8Array(SIZE));
		const startAt = Date.now() + 1500;
		const res = await Promise.all(Array.from({ length: 8 }, () => child(img, 2500, { startAt, opts: extra })).map((k) => k.done));
		const r = { got: res.filter((x) => x.out === "GOT").length, locked: res.filter((x) => x.out === "LOCKED").length, left: readdirSync(path.dirname(img)) };
		check(exists ? "concurrent" : "concurrent_make", r.got === 1 && r.locked === 7 && r.left.join() === "data.img", r);
	}
}

await owners("", {});
await owners("+file", { exlock: 0 });
if (process.platform === "darwin" || process.platform === "freebsd") checks.system_lock = got.lock === "system lock";
if (EXTRA) {
	roots.push(root = mkdtempSync(path.join(EXTRA, "fbsd-file-disk-")));
	await owners("@dir", {});
	await owners("@dir+file", { exlock: 0 });
}

for (const r of roots) rmSync(r, { recursive: true, force: true });
const passed = Object.values(checks).every(Boolean);
const report = { test: "file-disk-unit", checks, got, passed };
if (OUT) writeFileSync(path.resolve(OUT), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
process.exit(passed ? 0 : 1);
