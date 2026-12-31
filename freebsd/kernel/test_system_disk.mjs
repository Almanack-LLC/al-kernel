#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The complete system on a disk file (bin/run_node.mjs --interactive --disk FILE)
// when the file cannot be written: one fdatasync, or one write, fails with EIO
// once the guest's shell has said so, and every later one would work. The run
// must say that not everything may be saved and must not exit 0, also when the
// guest halts well. Without a failure it exits 0, and the file keeps what was written.
//
//   test_system_disk.mjs --bundle DIR [--out FILE]

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const { values: o } = parseArgs({ options: { bundle: { type: "string" }, out: { type: "string" } } });
const T = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-disk-")), IMG = path.join(T, "d.img");

// Loaded into the runner before its own modules; the disk calls through the default export of node:fs.
const inject = path.join(T, "inject.mjs"), record = path.join(T, "record.json");
writeFileSync(inject, `import fs from "node:fs";
const what = process.env.FAIL, seen = { armed: false, failed: 0, later: 0 }, disk = new Set();
const { openSync, writeSync, writevSync, fdatasyncSync } = fs, say = process.stdout.write;
fs.openSync = (p, ...a) => { const fd = openSync(p, ...a); if (p === process.env.DISK && a[0] === "r+") disk.add(fd); return fd; };
let text = "";
process.stdout.write = function (b, ...a) { text = (text + Buffer.from(b).toString("latin1")).slice(-4096); if (text.includes("FAIL_NOW")) seen.armed = true; return say.call(this, b, ...a); };
const once = (kind, real) => (fd, ...a) => {
	if (seen.armed && disk.has(fd) && kind === what) {
		if (seen.failed) seen.later++;
		else { seen.failed++; throw Object.assign(new Error("EIO: injected"), { code: "EIO" }); }
	}
	return real(fd, ...a);
};
fs.writeSync = once("write", writeSync); fs.writevSync = once("write", writevSync); fs.fdatasyncSync = once("fdatasync", fdatasyncSync);
process.on("exit", () => fs.writeFileSync(process.env.RECORD, JSON.stringify(seen)));
`);

function run(fail, input) {
	return new Promise((resolve) => {
		const child = spawn(process.execPath, ["--import", inject, path.join(path.resolve(o.bundle), "bin/run_node.mjs"), "--interactive", "--no-net", "--disk", IMG, "--timeout", "120", "--input", input],
			{ env: { ...process.env, FAIL: fail, DISK: IMG, RECORD: record }, stdio: ["ignore", "pipe", "pipe"] });
		let out = "";
		child.stdout.on("data", (b) => { out += b; });
		child.stderr.on("data", (b) => { out += b; });
		child.on("close", (code) => resolve({ code, out: out.replace(/\r/g, ""), ...JSON.parse(readFileSync(record, "utf8")) }));
	});
}

const arm = "printf '%s_%s\\n' FAIL NOW; ", halt = "su root -c 'shutdown -p now'\\n", LOST = /d\.img: not everything may be saved \(EIO: injected\)/;
const checks = {}, runs = {};
const well = runs.well = await run("", `echo kept > note; ${halt}`);
checks.well = well.code === 0 && !/not everything/.test(well.out) && /reason=halt/.test(well.out);
const sync = runs.fdatasync = await run("fdatasync", `cat note; ${arm}echo more > note2; sync; sleep 2; sync; ${halt}`);
checks.kept = /^kept$/m.test(sync.out);
checks.fdatasync_failed_once = sync.armed && sync.failed === 1;
checks.fdatasync_guest_halted = /reason=halt/.test(sync.out);
checks.fdatasync_told = sync.code === 1 && LOST.test(sync.out);
const write = runs.write = await run("write", `${arm}echo more > note3; sync; sleep 2; sync; ${halt}`);
checks.write_failed_once = write.armed && write.failed === 1;
checks.write_told = write.code === 1 && LOST.test(write.out);
rmSync(T, { recursive: true, force: true });
const passed = Object.values(checks).every(Boolean);
const report = { test: "system-disk", checks, passed, runs: Object.fromEntries(Object.entries(runs).map(([k, r]) => [k, { ...r, out: r.out.slice(-1500) }])) };
if (o.out) writeFileSync(o.out, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ checks, passed }, null, 2));
process.exit(passed ? 0 : 1);
