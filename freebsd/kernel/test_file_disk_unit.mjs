#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// fbsd_file_disk.mjs in throwaway directories:
//
//   create       a missing image is made from the template, nothing else is left
//   reopen       what was written and flushed is read back by the next open
//   no_template  without a template a missing image is an error, and nothing is made
//   half_made    a failed write while the image is made leaves nothing
//   write_fails  a failed write stays on record (disk.failure) after a flush that succeeds
//
// node test_file_disk_unit.mjs [--out FILE]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { openFbsdFileDisk } from "./fbsd_file_disk.mjs";

const OUT = (() => { const i = process.argv.indexOf("--out"); return i > 0 ? process.argv[i + 1] : null; })();
const SIZE = 1024 * 1024;
const template = new Uint8Array(SIZE).fill(0x5a);
const root = fs.mkdtempSync(path.join(os.tmpdir(), "fbsd-file-disk-"));
let n = 0;
const fresh = () => { const d = path.join(root, `t${++n}`); fs.mkdirSync(d); return path.join(d, "data.img"); };
const beside = (img) => fs.readdirSync(path.dirname(img)).join();
const EIO = () => { throw Object.assign(new Error("EIO"), { code: "EIO" }); };
const fails = (f) => { try { f(); return null; } catch (e) { return e.message; } };
const checks = {};

{
	const img = fresh();
	const o = openFbsdFileDisk(img, { template, sizeBytes: SIZE });
	checks.create = o.created && o.disk.size === SIZE && fs.readFileSync(img).equals(template) && beside(img) === "data.img";
	o.disk.write(512, [new Uint8Array(512).fill(7)]);
	o.disk.flush();
	o.release();
	const again = openFbsdFileDisk(img, { sizeBytes: SIZE }), got = new Uint8Array(1024);
	again.disk.read(0, [got]);
	checks.reopen = !again.created && got[511] === 0x5a && got[512] === 7 && got[1023] === 7;
	const real = fs.writeSync;
	fs.writeSync = EIO;
	const threw = fails(() => again.disk.write(0, [new Uint8Array(512)]));
	fs.writeSync = real;
	again.disk.flush();
	checks.write_fails = threw === "EIO" && again.disk.failure?.message === "EIO";
	again.release();
}
{
	const img = fresh();
	checks.no_template = /no template/.test(fails(() => openFbsdFileDisk(img, { sizeBytes: SIZE }))) && beside(img) === "";
	const real = fs.writeSync;
	fs.writeSync = EIO;
	const threw = fails(() => openFbsdFileDisk(img, { template, sizeBytes: SIZE }));
	fs.writeSync = real;
	checks.half_made = threw === "EIO" && beside(img) === "";
}

fs.rmSync(root, { recursive: true, force: true });
const passed = Object.values(checks).every(Boolean);
const report = { test: "file-disk-unit", checks, passed };
if (OUT) fs.writeFileSync(path.resolve(OUT), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
process.exit(passed ? 0 : 1);
