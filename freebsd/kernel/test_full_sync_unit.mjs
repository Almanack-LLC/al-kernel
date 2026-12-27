#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Unit tests of fbsd_full_sync.mjs, with the SDK's own Kernel.requestSync()
// and FlushTracker on a stub kernel whose syncs the test begins and ends, and
// of fbsd_file_disk.mjs after a failed fdatasync.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

import { FlushTracker } from "../../js/core/block.ts";
import { Kernel } from "../../js/core/kernel.ts";
import { FbsdFileDisk } from "./fbsd_file_disk.mjs";
import { FullSync } from "./fbsd_full_sync.mjs";

function stub({ disks = 1, reports = true } = {}) {
	let exit;
	const exited = new Promise((r) => { exit = r; });
	const k = {
		block: { disks: Array.from({ length: disks }, () => Object.assign(new FlushTracker(), { persistent: true })) },
		irqAddr: 0, result: null, syncReports: reports, syncs: new FlushTracker(), syncRunning: 0,
		raised: 0, bit: false,
		setIrqBits() { this.raised++; this.bit = true; },
		clearIrqBits() { this.bit = false; },
		wake() {},
		requestSync: Kernel.prototype.requestSync,
		begin() { this.bit = false; Kernel.prototype.syncBegan.call(this); },
		end() { Kernel.prototype.syncEnded.call(this); },
		stop() { this.result = { kind: "stopped" }; exit(this.result); },
	};
	return { k, s: new FullSync(k, exited) };
}

test("a sync that begins and ends", async () => {
	const { k, s } = stub();
	const r = s.run();
	k.begin(); k.end();
	assert.deepEqual(await r, { ok: true });
	assert.equal(k.raised, 1);
});
test("a flush of the disk alone is not a sync", async () => {
	const { k, s } = stub();
	const r = s.run({ timeout: 60 });
	const d = k.block.disks[0];
	d.done(d.begin());
	assert.deepEqual(await r, { ok: false, reason: "timeout" });
});
test("a sync waits for the newest flush of the disk", async () => {
	const { k, s } = stub();
	const d = k.block.disks[0];
	const r = s.run({ timeout: 60 });
	k.begin(); d.begin(); k.end();	// that flush never succeeds
	assert.deepEqual(await r, { ok: false, reason: "timeout" });
});
test("calls during a request share one more", async () => {
	const { k, s } = stub();
	const first = s.run();
	k.begin();
	const more = [s.run(), s.run(), s.run()];
	k.end();
	assert.deepEqual(await first, { ok: true });
	await sleep(5);
	assert.equal(k.raised, 2);
	k.begin(); k.end();
	assert.deepEqual(await Promise.all(more), [{ ok: true }, { ok: true }, { ok: true }]);
	assert.equal(k.raised, 2);
	assert.equal(s.active, null);
	assert.equal(s.queued, null);
});
test("a caller's timeout includes its wait, and leaves the request alone", async () => {
	const { k, s } = stub();
	const long = s.run({ timeout: 1000 });
	k.begin();
	assert.deepEqual(await s.run({ timeout: 30 }), { ok: false, reason: "timeout" });
	k.end();
	assert.deepEqual(await long, { ok: true });
	await sleep(5);
	assert.equal(k.bit, true);	// the queued request, still wanted
});
test("a call between a request's end and the queued one's start joins the queue", async () => {
	const { k, s } = stub();
	let now = 0, most = 0;
	const real = k.requestSync;
	k.requestSync = function (o) { most = Math.max(most, ++now); return real.call(this, o).finally(() => { now--; }); };
	s.run();
	k.begin();
	const more = [s.run()];
	k.end();
	// One call per microtask, over the whole hand-over.
	for (let i = 0; i < 40; i++) { await null; more.push(s.run()); }
	for (let i = 0; i < 3; i++) { await sleep(2); if (k.bit) { k.begin(); k.end(); } }
	assert.ok((await Promise.all(more)).every((r) => r.ok));
	assert.equal(most, 1);
	assert.ok(k.raised <= 3);
});
test("the kernel stops during a request, and before a queued one", async () => {
	const { k, s } = stub();
	const r = [s.run(), s.run()];
	k.begin();
	k.stop();
	assert.deepEqual(await Promise.all(r), [{ ok: false, reason: "not-running" }, { ok: false, reason: "not-running" }]);
	assert.equal(k.raised, 1);
	assert.deepEqual(await s.run(), { ok: false, reason: "not-running" });
});
test("a request that throws or rejects is an error, and the queue goes on", async () => {
	const { k, s } = stub();
	const real = k.requestSync;
	const bad = [() => { throw new Error("thrown"); }, () => Promise.reject(new Error("rejected"))];
	k.requestSync = function (o) { return bad.length ? bad.shift()() : real.call(this, o); };
	const r = await Promise.all([s.run(), s.run()]);
	assert.deepEqual(r.map((x) => [x.ok, x.reason, x.error.message]), [[false, "error", "thrown"], [false, "error", "rejected"]]);
	await sleep(1);
	assert.equal(s.active, null);
	assert.equal(s.queued, null);
	const ok = s.run();
	k.begin(); k.end();
	assert.deepEqual(await ok, { ok: true });
});
test("a request that times out hands over to the queued one, with its bit set", async (t) => {
	t.mock.timers.enable({ apis: ["setTimeout"] });
	const { k, s } = stub();
	const first = s.run({ timeout: 60_000 }), second = s.run({ timeout: 60_000 });
	k.begin();	// and it never ends
	t.mock.timers.tick(10_000);
	assert.deepEqual(await first, { ok: false, reason: "timeout" });
	for (let i = 0; i < 20; i++) await null;
	assert.equal(k.raised, 2);
	assert.equal(k.bit, true);
	k.syncRunning = 0;
	k.begin(); k.end();
	assert.deepEqual(await second, { ok: true });
});
test("what cannot sync says so", async () => {
	assert.deepEqual(await stub({ disks: 0 }).s.run(), { ok: false, reason: "no-disk" });
	assert.deepEqual(await stub({ reports: false }).s.run(), { ok: false, reason: "unsupported" });
	const { k, s } = stub();
	k.irqAddr = undefined;
	assert.deepEqual(await s.run(), { ok: false, reason: "not-running" });
});
test("a file disk never flushes well again after a failed fdatasync", async (t) => {
	const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "fbsd-full-sync-")), "d.img");
	t.after(() => fs.rmSync(path.dirname(file), { recursive: true, force: true }));
	fs.writeFileSync(file, new Uint8Array(4096));
	const d = new FbsdFileDisk(file);
	d.flush();
	let waited = false;
	d.whenFlushed(d.flushSeq).then(() => { waited = true; });
	const real = fs.fdatasyncSync;
	fs.fdatasyncSync = () => { throw Object.assign(new Error("EIO"), { code: "EIO" }); };
	try { assert.throws(() => d.flush(), /EIO/); } finally { fs.fdatasyncSync = real; }
	assert.throws(() => d.flush(), /EIO/);
	await sleep(1);
	assert.equal(waited, false);
	d.close();
});
