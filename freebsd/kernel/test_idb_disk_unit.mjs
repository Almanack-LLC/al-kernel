#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// fbsd_idb_disk.mjs's save rules, in Node, against a mock IndexedDB database
// whose transactions complete or abort on demand:
//
//   close_drains     a write followed at once by close() is saved (one
//                    transaction) and close() says so
//   strict           every save asks for durability "strict"
//   auto_retry       a failed automatic save is retried with no further guest
//                    write, the host is told it failed and then that it recovered
//   guest_flush_state  a failed guest flush is reported and retried too, and one
//                    that succeeds after a failed automatic save clears the report
//   error_then_abort  a transaction's "error" comes before its "abort": a block
//                    rewritten in between, with a flush queued, is saved and
//                    stays saved, also over an old deletion
//   put_throws       a put that throws aborts the transaction: nothing of it is
//                    stored, and the retry stores all of it
//   load_fails       a write that fails to load the block it changes is never
//                    reported as saved, whatever is saved after it
//   seeding          an import that aborts leaves neither blocks nor the mark that
//                    the disk was made; one that commits leaves both, and so the
//                    disk is not made again even with no blocks left; a store
//                    with blocks and no mark (an older disk) counts as made
//   close_fails      close() whose final saves all fail says { saved: false }
//   when_flushed     whenFlushed(n) waits for a save issued after the n-th flush
//   request_sync     Kernel.requestSync() no longer reports a dirty disk as
//                    synced: with no guest flush it times out (false)
//
// node test_idb_disk_unit.mjs [--out FILE]

import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
const { FbsdIdbBlockDevice } = await import(path.join(HERE, "fbsd_idb_disk.mjs"));
const { Kernel } = await import(path.join(REPO, "js/core/kernel.ts"));
const OUT = (() => { const i = process.argv.indexOf("--out"); return i > 0 ? process.argv[i + 1] : null; })();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A database whose next transactions follow `plan` ("ok" or "abort"), then "ok". */
function mockDb(plan = []) {
	const db = { txs: [], store: new Map(), closed: false };
	db.transaction = (name, mode, options) => {
		let outcome = plan.shift() ?? "ok";
		const puts = [];
		const tx = {
			options,
			objectStore: () => ({ clear: () => puts.push([null, null]), put: (v, k) => puts.push([k, v]), delete: (k) => puts.push([k, null]) }),
		};
		db.txs.push(tx);
		setTimeout(() => {
			if (outcome === "ok") {
				for (const [k, v] of puts) k === null ? db.store.clear() : v === null ? db.store.delete(k) : db.store.set(k, v);
				tx.oncomplete?.();
			} else {
				tx.error = new Error("mock abort (quota)");
				if (outcome === "error") {
					tx.onerror?.();
					return void setTimeout(() => { db.between?.(); setTimeout(() => tx.onabort?.(), 5); }, 5);
				}
				tx.onabort?.();
			}
		}, 5);
		tx.abort = () => { outcome = "abort"; };
		return tx;
	};
	db.close = () => { db.closed = true; };
	return db;
}
const SIZE = 1024 * 1024;
const block = (fill) => new Uint8Array(4096).fill(fill);
const disk = (db) => new FbsdIdbBlockDevice(db, "fbsd-disk:unit", SIZE, [], () => {});

const checks = {};
const got = {};

{
	const db = mockDb();
	const d = disk(db);
	d.write(0, [block(7)]);
	const res = await d.close();
	got.close_drains = { txs: db.txs.length, saved: res.saved, dirty: d.dirty.size, stored: db.store.get(0)?.[0] };
	checks.close_drains = db.txs.length === 1 && res.saved === true && d.dirty.size === 0 && db.store.get(0)?.[0] === 7 && db.closed;
	checks.strict = db.txs.every((t) => t.options?.durability === "strict");
}

{
	const db = mockDb(["abort"]);
	const d = disk(db);
	const states = [];
	d.onPersistState = (err) => states.push(err ? "failing" : "ok");
	d.write(4096, [block(9)]);
	await sleep(3000);	// 1 s to the first save (aborts), then a 1 s retry (succeeds)
	got.auto_retry = { txs: db.txs.length, states, dirty: d.dirty.size, stored: db.store.get(1)?.[0] };
	checks.auto_retry = db.txs.length === 2 && states.join(",") === "failing,ok" && d.dirty.size === 0 && db.store.get(1)?.[0] === 9;
	checks.strict &&= db.txs.every((t) => t.options?.durability === "strict");
	await d.close();
}

{
	const db = mockDb(["abort", "abort", "abort", "abort"]);
	const d = disk(db);
	d.write(0, [block(1)]);
	const res = await d.close();
	got.close_fails = { saved: res.saved, error: String(res.error?.message), txs: db.txs.length };
	checks.close_fails = res.saved === false && /mock abort/.test(String(res.error?.message)) && db.closed;
}

{
	const db = mockDb();
	const d = disk(db);
	let done = false;
	const p = d.whenFlushed(d.flushSeq).then(() => (done = true));
	await sleep(20);
	const before = done;
	d.write(0, [block(3)]);
	await d.flush();
	await p;
	checks.when_flushed = before === false && done === true;
	await d.close();
}

{
	const db = mockDb();
	const d = disk(db);
	d.write(0, [block(5)]);
	clearTimeout(d.autoTimer);	// no automatic save: only a guest flush could answer
	d.autoTimer = null;
	const fake = {
		block: { disks: [d] }, irqAddr: 1, result: null, snapshotHeld: false,
		syncs: { flushSeq: 0 }, syncReports: false,
		setIrqBits() {}, clearIrqBits() {}, wake() {},
	};
	const ok = await Kernel.prototype.requestSync.call(fake, { timeout: 300 });
	got.request_sync = { result: ok, dirty: d.dirty.size };
	checks.request_sync = ok === false;
	await d.close();
}

{
	const watch = (d) => { const s = []; d.onPersistState = (err) => s.push(err ? "failing" : "ok"); return s; };
	// The automatic save fails; the guest's flush saves before the retry does.
	const db = mockDb(["abort"]);
	const d = disk(db), states = watch(d);
	d.write(0, [block(1)]);
	for (let i = 0; i < 300 && !states.length; i++) await sleep(10);
	await d.flush();
	const a = states.join();
	await d.close();
	// The guest's flush fails, with no automatic save due: the retry saves.
	const db2 = mockDb(["abort"]);
	const d2 = disk(db2), states2 = watch(d2);
	d2.write(0, [block(2)]);
	clearTimeout(d2.autoTimer);
	d2.autoTimer = null;
	const refused = await d2.flush().then(() => false, () => true);
	const now = states2.join();
	for (let i = 0; i < 600 && states2.length < 2; i++) await sleep(10);
	got.guest_flush_state = { a, refused, now, then: states2.join(), stored: db2.store.get(0)?.[0] };
	checks.guest_flush_state = a === "failing,ok" && refused && now === "failing" && states2.join() === "failing,ok" && db2.store.get(0)?.[0] === 2;
	await d2.close();
}

{
	const db = mockDb(["error"]);
	db.store.set(0, block(1));
	const d = new FbsdIdbBlockDevice(db, "fbsd-disk:unit", SIZE, [0], () => {});
	d.discard(0, 4096);
	const a = d.flush().catch(() => "failed");
	d.write(0, [block(9)]);
	const b = d.flush();
	const r = await a;
	await b;
	const after = db.store.get(0)?.[0];
	await sleep(30);
	await d.flush();
	got.error_then_abort = { r, after, later: db.store.get(0)?.[0], cache: d.cache.get(0)?.[0], deleted: d.deleted.size };
	checks.error_then_abort = r === "failed" && after === 9 && db.store.get(0)?.[0] === 9 && d.deleted.size === 0;
	await d.close();
}

{
	const db = mockDb();
	const real = db.transaction;
	let bad = true;
	db.transaction = (...x) => {
		const tx = real(...x), store = tx.objectStore();
		tx.objectStore = () => ({ ...store, put: (v, k) => { if (bad && k === 1) { bad = false; throw new Error("put threw"); } store.put(v, k); } });
		return tx;
	};
	const d = disk(db);
	d.write(0, [block(1), block(2)]);
	const r = await d.flush().then(() => "ok", (e) => e.message);
	await sleep(20);
	const stored = db.store.size;
	await d.flush();
	got.put_throws = { r, stored, then: [db.store.get(0)?.[0], db.store.get(1)?.[0]] };
	checks.put_throws = r === "put threw" && stored === 0 && got.put_throws.then.join() === "1,2";
	await d.close();
}

{
	const db = mockDb();
	const d = new FbsdIdbBlockDevice(db, "fbsd-disk:unit", SIZE, [0], () => {});
	const states = [];
	d.onPersistState = (err) => states.push(err ? "failing" : "ok");
	const refused = await Promise.resolve(d.write(512, [new Uint8Array(512)])).then(() => false, () => true);	// the mock has no get()
	d.write(4096, [block(4)]);
	await d.flush();
	const res = await d.close();
	got.load_fails = { refused, states: states.join(), saved: res.saved };
	checks.load_fails = refused && states.join() === "failing" && res.saved === false;
}

{
	const image = new Uint8Array(SIZE);
	image[5000] = 1;
	const db = mockDb(["abort"]);
	const reopen = () => new FbsdIdbBlockDevice(db, "fbsd-disk:unit", SIZE, [...db.store.keys()], () => {});
	const d = reopen();
	let failed = false;
	await d.importImage(image).catch(() => { failed = true; });
	const after = [failed, d.initialized, db.store.size, reopen().initialized];
	await d.importImage(image);
	const made = [d.initialized, reopen().initialized, [...reopen().presentKeys].join()];
	db.store.delete(1);
	const emptied = [reopen().presentKeys.size, reopen().initialized];
	const old = new FbsdIdbBlockDevice(db, "fbsd-disk:unit", SIZE, [7], () => {});
	got.seeding = { after, made, emptied, old: old.initialized };
	checks.seeding = JSON.stringify(got.seeding) === JSON.stringify({ after: [true, false, 0, false], made: [true, true, "1"], emptied: [0, true], old: true });
}

const passed = Object.values(checks).every(Boolean);
const report = { test: "idb-disk-unit", checks, got, passed };
if (OUT) writeFileSync(path.resolve(OUT), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
process.exit(passed ? 0 : 1);
