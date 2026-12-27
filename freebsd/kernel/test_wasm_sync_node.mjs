#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The kernel's early write-back and full sync (clean_src/wasm_sync.c and the
// flushes of wasm_blk.c), in Node on disks that lose power:
//
//   node test_wasm_sync_node.mjs --wasm KERNEL --initrd ROOT --disk TEMPLATE.gz [case ...]
//
// The disk keeps what a flush made durable apart from the rest: only writes
// that had completed when the host was given the flush are in it. "Power
// loss" stops the kernel at once and boots again on the durable content.
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { gunzipSync } from "node:zlib";

import { F_FLUSH, FlushTracker } from "../../js/core/block.ts";
import { Kernel } from "../../js/core/kernel.ts";

const arg = (f) => {
	const i = process.argv.indexOf(f);
	return i > 0 ? process.argv[i + 1] : undefined;
};
const mod = await WebAssembly.compile(readFileSync(arg("--wasm")));
const initrd = new Uint8Array(readFileSync(arg("--initrd")));
const template = new Uint8Array(gunzipSync(readFileSync(arg("--disk"))));
const only = process.argv.slice(2).filter((a, i, v) => !a.startsWith("--") && !v[i - 1]?.startsWith("--"));

class PowerDisk {
	flags = F_FLUSH;
	persistent = true;
	tracker = new FlushTracker();
	log = []; // completed writes that no flush covers yet
	writeDelay = 0;
	flushDelay = 0;
	failWrites = false;
	failFlushes = false;
	flushes = 0;
	writes = 0;
	constructor(image) {
		this.size = image.length;
		this.now = image.slice();
		this.durable = image.slice();
	}
	get flushSeq() { return this.tracker.flushSeq; }
	whenFlushed(after) { return this.tracker.whenFlushed(after); }
	read(off, views) {
		for (const v of views) {
			v.set(this.now.subarray(off, off + v.length));
			off += v.length;
		}
	}
	async write(off, views) {
		this.writes++;
		if (this.writeDelay) await sleep(this.writeDelay * (0.5 + Math.random()));
		if (this.failWrites) throw new Error("test: write");
		for (const v of views) {
			const data = v.slice();
			this.now.set(data, off);
			this.log.push([off, data]);
			off += v.length;
		}
	}
	async flush() {
		const seq = this.tracker.begin();
		const covered = this.log.length;
		this.flushes++;
		if (this.flushDelay) await sleep(this.flushDelay);
		if (this.failFlushes) throw new Error("test: flush");
		for (const [off, data] of this.log.splice(0, covered)) this.durable.set(data, off);
		this.tracker.done(seq);
	}
}

const enc = new TextEncoder();
/** A running guest at its shell, with the disk on /data. */
class Guest {
	out = "";
	host = "";
	constructor(disk, env = "") {
		const dec = new TextDecoder();
		this.disk = disk;
		this.k = new Kernel({
			module: mod, memoryMiB: 256, initrd, disks: [disk], cpus: 1, jit: false,
			cmdline: `-s vfs.root.mountfrom=tarfs:/dev/md0 ${env}`,
			write: (b) => { this.out += dec.decode(b, { stream: true }); },
			log: (m) => { this.host += `${m}\n`; },
		});
		this.exit = this.k.boot();
	}
	async see(re, ms = 20000, from = 0) {
		for (const t0 = performance.now(); performance.now() - t0 < ms; await sleep(5)) {
			const m = this.out.slice(from).match(re);
			if (m) return m;
		}
		throw new Error(`no ${re} in: ${this.out.slice(-1500)}`);
	}
	type(s) { this.k.sendInput(enc.encode(s)); }
	async shell() {
		await this.see(/Enter full pathname of shell/);
		this.type("\n");
		await this.see(/dataup: .* on \/data[\s\S]*# $/);
		return this;
	}
	/** Run a command line; its output. The marker is split so its echo does not match. */
	n = 0;
	async run(cmd, ms) {
		const from = this.out.length;
		const id = ++this.n;
		this.type(`${cmd}; echo "EN""D${id}:$?"\n`);
		const m = await this.see(new RegExp(`([\\s\\S]*?)END${id}:(\\d+)`), ms, from);
		return m[1];
	}
	/** Stop at once, as when the process or the page goes away: what is durable. */
	async powerLoss() {
		const image = this.disk.durable.slice();
		await this.k.stop({ reason: "power" });
		await this.exit;
		return image;
	}
	async halt() {
		this.type("/sbin/halt -p\n");
		const r = await Promise.race([this.exit, sleep(20000).then(() => null)]);
		if (!r) throw new Error(`no halt: ${this.out.slice(-1500)}`);
		return r;
	}
}
const start = (image, env) => new Guest(new PowerDisk(image), env).shell();
const write = (f, text) => `echo ${text} > ${f}`;
async function readBack(image, f) {
	const g = await start(image);
	const out = await g.run(`read l < ${f}; echo "GOT""[$l]"`);
	await g.powerLoss();
	return out.match(/GOT\[(.*?)\]/)?.[1];
}
const check = (ok, what) => { if (!ok) throw new Error(what); };
const ms = (t0) => Math.round(performance.now() - t0);

const cases = {
	async "delays"() {
		const seen = [];
		for (const [v, want] of [["", "2, file 2, dir 1, meta 1"], ["0", "30, file 30, dir 29, meta 28"], ["2", "2, file 2, dir 1, meta 1"],
			["5", "5, file 5, dir 2, meta 2"], ["16", "16, file 16, dir 8, meta 8"], ["1", null], ["17", null], ["-3", null], ["abc", null],
			["5x", null], ["99999999999999999999", null]]) {
			const g = new Guest(new PowerDisk(template), v && `machdep.wasm_sync_delay_s=${v}`);
			await g.see(/wasm: syncer delays:[^\n]*\n/);
			const got = g.out.match(/syncer delays: lazy (.*) s\r?\n/)[1];
			const complained = /wasm_sync_delay_s=".*" is not/.test(g.out);
			await g.powerLoss();
			check(got === (want ?? "2, file 2, dir 1, meta 1") && complained === (want === null), `${v}: ${got}, message ${complained}`);
			seen.push(v || "unset");
		}
		return seen.join(" ");
	},
	async "idle guest does not flush"() {
		const g = await start(template);
		await sleep(8000);
		const [f, w] = [g.disk.flushes, g.disk.writes];
		await sleep(10000);
		check(g.disk.flushes === f && g.disk.writes === w, `${g.disk.writes - w} writes, ${g.disk.flushes - f} flushes in 10 s`);
		await g.powerLoss();
		return `0 in 10 s (${f} flushes before)`;
	},
	async "written file becomes durable without a sync"() {
		const g = await start(template);
		await g.run(write("/data/home/a", "early"));
		const t0 = performance.now();
		const mark = enc.encode("early\n");
		while (Buffer.from(g.disk.durable.buffer).indexOf(mark) < 0) {
			check(ms(t0) < 20000, "not durable after 20 s");
			await sleep(20);
		}
		const data = ms(t0);
		// The bytes are not the file: its inode and directory entry come separately.
		await sleep(8000);
		const stop = ms(t0);
		check(await readBack(await g.powerLoss(), "/data/home/a") === "early", "lost");
		return `its bytes seen after ${data} ms; the file read back after a stop ${stop} ms from the write`;
	},
	async "sync then power loss"() {
		const g = await start(template);
		g.disk.writeDelay = 20;
		g.disk.flushDelay = 150;
		await g.run(write("/data/home/a", "one"));
		const t0 = performance.now();
		check(await g.k.requestSync({ timeout: 15000 }), "sync failed");
		const t = ms(t0);
		check(await readBack(await g.powerLoss(), "/data/home/a") === "one", "lost");
		return `${t} ms`;
	},
	async "sync requested during a sync gets its own run"() {
		const g = await start(template);
		g.disk.flushDelay = 700;
		let begins = 0;
		const began = g.k.syncBegan.bind(g.k);
		g.k.syncBegan = () => { begins++; began(); };
		await g.run(write("/data/home/a", "one"));
		const first = g.k.requestSync({ timeout: 15000 });
		for (const t0 = performance.now(); !begins; await sleep(1)) check(ms(t0) < 5000, "no sync began");
		await g.run(write("/data/home/b", "two"));
		const more = [1, 2, 3].map(() => g.k.requestSync({ timeout: 15000 }));
		check(await first, "first failed");
		check((await Promise.all(more)).every(Boolean), "second failed");
		const n = begins;
		check(await readBack(await g.powerLoss(), "/data/home/b") === "two", "lost");
		check(n === 2, `${n} runs for 1 + 3 requests`);
		return "2 runs for 1 + 3 requests";
	},
	async "sync with a writer running"() {
		const g = await start(template);
		g.disk.flushDelay = 20;
		await g.run("(i=0; while :; do i=$((i+1)); echo $i > /data/home/w$((i%7)); done) & sleep() { :; }");
		await sleep(1500);
		const times = [];
		for (let i = 0; i < 5; i++) {
			const t0 = performance.now();
			check(await g.k.requestSync({ timeout: 15000 }), `sync ${i} failed`);
			times.push(ms(t0));
		}
		await g.powerLoss();
		return `${times.join(", ")} ms`;
	},
	async "more writes in flight than the driver has slots"() {
		// A driver that spins here never lets the host's timers run: this test then hangs.
		const g = await start(template);
		let most = 0, now = 0;
		const write = g.disk.write.bind(g.disk);
		g.disk.write = async (off, views) => {
			most = Math.max(most, ++now);
			try { await write(off, views); } finally { now--; }
		};
		g.disk.writeDelay = 2;
		await g.run("i=0; while [ $i -lt 300 ]; do echo $i > /data/home/f$i; i=$((i+1)); done", 60000);
		check(await g.k.requestSync({ timeout: 30000 }), "sync failed");
		check(most === 32, `at most ${most} in flight`);
		check(await readBack(await g.powerLoss(), "/data/home/f299") === "299", "lost");
	},
	async "failed flush fails the sync, a later one succeeds"() {
		const g = await start(template);
		await g.run(write("/data/home/a", "one"));
		g.disk.failFlushes = true;
		check(!await g.k.requestSync({ timeout: 3000 }), "sync succeeded");
		await g.see(/host sync: disk error 5/);
		await g.see(/wd0: flush error 5/);
		g.disk.failFlushes = false;
		check(await g.k.requestSync({ timeout: 5000 }), "sync still fails");
		await g.see(/wd0: flushes work again/);
		check(await readBack(await g.powerLoss(), "/data/home/a") === "one", "lost");
	},
	async "failed flush is retried without a sync"() {
		const g = await start(template);
		g.disk.failFlushes = true;
		await g.run(write("/data/home/a", "one"));
		await g.see(/wd0: flush error 5/, 10000);
		await sleep(1500);
		g.disk.failFlushes = false;
		await g.see(/wd0: flushes work again/, 10000);
		await g.powerLoss();
	},
	async "failed write fails every later sync"() {
		const g = await start(template);
		await sleep(3000);
		g.disk.failWrites = true;
		await g.run(write("/data/home/a", "one"));
		await g.see(/wd0: write error 5 at/);
		g.disk.failWrites = false;
		const f = g.disk.flushes;
		for (let i = 0; i < 3; i++) check(!await g.k.requestSync({ timeout: 2500 }), `sync ${i} succeeded`);
		check(g.disk.flushes > f, "no flush reached the disk");
		await g.powerLoss();
		return "3 of 3";
	},
	async "halt during a sync"() {
		const times = [];
		const syncs = [];
		for (const wait of [0, 5, 50, 300]) {
			const g = await start(template);
			g.disk.flushDelay = 200;
			g.disk.writeDelay = 10;
			await g.run(write("/data/home/a", "bye"));
			// Shutdown prints this after it has told the sync thread to stop.
			let late = 0;
			const ended = g.k.syncEnded.bind(g.k);
			g.k.syncEnded = () => { late += /Syncing disks|Waiting \(max/.test(g.out); ended(); };
			const req = g.k.requestSync({ timeout: 6000 });
			await sleep(wait);
			const t0 = performance.now();
			const r = await g.halt();
			times.push(ms(t0));
			check(r.kind === "halt" && r.code === 0, JSON.stringify(r));
			check(!/panic|giving up/i.test(g.out), g.out.slice(-800));
			check(!late, "a sync ended after shutdown had begun");
			syncs.push(await req);
			check(await readBack(g.disk.durable, "/data/home/a") === "bye", `lost (${wait} ms)`);
		}
		return `halts took ${times.join(", ")} ms; the syncs succeeded: ${syncs.join(", ")}`;
	},
	async "halt without a sync leaves everything durable"() {
		const g = await start(template);
		g.disk.flushDelay = 200;
		await g.run(write("/data/home/a", "bye"));
		const t0 = performance.now();
		const r = await g.halt();
		const t = ms(t0);
		check(r.kind === "halt" && r.code === 0, JSON.stringify(r));
		check(g.disk.log.length === 0, `${g.disk.log.length} writes not flushed`);
		check(await readBack(g.disk.durable, "/data/home/a") === "bye", "lost");
		return `${t} ms`;
	},
};

let failed = 0;
for (const [name, fn] of Object.entries(cases)) {
	if (only.length && !only.some((o) => name.includes(o))) continue;
	try {
		const note = await fn();
		console.log(`ok   ${name}${note ? `: ${note}` : ""}`);
	} catch (e) {
		failed++;
		console.log(`FAIL ${name}: ${e.message}`);
	}
}
process.exit(failed ? 1 : 0);
