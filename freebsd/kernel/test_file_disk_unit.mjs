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
//   own_release    release() leaves a lock that is no longer its own
//   stale          a lock whose pid does not run is taken over
//   killed_owner   another process holds it (refused), is killed with
//                  SIGKILL, and then the lock is taken over
//   concurrent     8 processes opening at once: exactly one gets the disk
//   init_failure   a failed open leaves no lock and no half-made image
//   damaged_lock   a lock in no known format is not taken over
//
// node test_file_disk_unit.mjs [--out FILE]

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MOD = path.join(HERE, "fbsd_file_disk.mjs");
const { openFbsdFileDisk } = await import(MOD);
const OUT = (() => { const i = process.argv.indexOf("--out"); return i > 0 ? process.argv[i + 1] : null; })();
const SIZE = 1024 * 1024;
const tpl = new Uint8Array(SIZE).fill(0x5a);
const root = mkdtempSync(path.join(os.tmpdir(), "fbsd-file-disk-"));
let n = 0;
const fresh = () => { const d = path.join(root, `t${++n}`); mkdirSync(d); return path.join(d, "data.img"); };

/** A child that opens `img`, prints GOT or LOCKED, and holds it for `holdMs`. */
function child(img, holdMs, { startAt = 0 } = {}) {
	const code = `
		const { openFbsdFileDisk } = await import(${JSON.stringify(MOD)});
		const wait = ${startAt} - Date.now(); if (wait > 0) await new Promise((r) => setTimeout(r, wait));
		const o = openFbsdFileDisk(${JSON.stringify(img)}, { template: new Uint8Array(${SIZE}).fill(0x5a), sizeBytes: ${SIZE} });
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
	checks.raced_create = o.created === false && got.raced_create.byte === 7 && left === 2;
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
	const o = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	const left = readdirSync(path.dirname(img)).sort();
	o.release();
	got.create = { created: o.created, left };
	checks.create = o.created && statSync(img).size === SIZE && readFileSync(img)[100] === 0x5a
		&& left.join(",") === "data.img,data.img.lock" && !existsSync(`${img}.lock`);
}

{
	const img = fresh();
	const a = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	const b = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	const lockWhileA = existsSync(`${img}.lock`);
	b.release();
	const lockAfterB = existsSync(`${img}.lock`);
	a.release();
	const c = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	got.same_process = { a: !!a.disk, b: !!b.disk, lockWhileA, lockAfterB, c: !!c.disk };
	checks.same_process = !!a.disk && !b.disk && b.locked && lockWhileA && lockAfterB && !!c.disk;
	c.release();
}

{
	const img = fresh();
	const a = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	const other = `${process.pid} ${"ab".repeat(16)}\n`;
	writeFileSync(`${img}.lock`, other);	// someone else's now (as after a takeover)
	a.release();
	checks.own_release = existsSync(`${img}.lock`) && readFileSync(`${img}.lock`, "utf8") === other;
}

{
	const img = fresh();
	writeFileSync(img, new Uint8Array(SIZE));
	writeFileSync(`${img}.lock`, `999999 ${"cd".repeat(16)}\n`);
	const o = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	const now = readFileSync(`${img}.lock`, "utf8");
	checks.stale = !!o.disk && now.startsWith(`${process.pid} `);
	o.release();
}

{
	const img = fresh();
	writeFileSync(img, new Uint8Array(SIZE));
	const holder = child(img, 60000);
	await holder.first;
	const refused = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	holder.p.kill("SIGKILL");
	const h = await holder.done;
	const after = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	got.killed_owner = { holder: h.out, sig: h.sig, refused: !refused.disk, after: !!after.disk };
	checks.killed_owner = h.out === "GOT" && h.sig === "SIGKILL" && !refused.disk && !!after.disk;
	after.release();
}

{
	const img = fresh();
	writeFileSync(img, new Uint8Array(SIZE));
	const startAt = Date.now() + 1500;
	const kids = Array.from({ length: 8 }, () => child(img, 2500, { startAt }));
	const res = await Promise.all(kids.map((k) => k.done));
	const gotDisk = res.filter((r) => r.out === "GOT").length;
	got.concurrent = { got: gotDisk, locked: res.filter((r) => r.out === "LOCKED").length, left: readdirSync(path.dirname(img)) };
	checks.concurrent = gotDisk === 1 && got.concurrent.locked === 7 && !existsSync(`${img}.lock`);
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

{
	const img = fresh();
	writeFileSync(img, new Uint8Array(SIZE));
	writeFileSync(`${img}.lock`, "12345\n");	// an old or damaged lock
	const o = openFbsdFileDisk(img, { template: tpl, sizeBytes: SIZE });
	checks.damaged_lock = !o.disk && o.locked && readFileSync(`${img}.lock`, "utf8") === "12345\n";
}

rmSync(root, { recursive: true, force: true });
const passed = Object.values(checks).every(Boolean);
const report = { test: "file-disk-unit", checks, got, passed };
if (OUT) writeFileSync(path.resolve(OUT), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
process.exit(passed ? 0 : 1);
