#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// What /data costs, in Node (an image file) and Chromium (IndexedDB), with a
// bundle's own host files. Each workload runs from a synced disk:
//
//   idle        30 s with nothing running
//   idle_off    the same with no data disk
//   read_cold   a 16 MiB file hashed, the first read after a boot
//   read_again  the same once more: from the guest's memory
//   churn       1000 small files made, 500 renamed, all removed
//   sequential  a 24 MiB file fetched from this host into /data
//   overwrite   a 4 KiB file rewritten 300 times
//   halt        a clean halt, from the command to the kernel's exit
//
// For each: seconds, the guest's reads, writes, bytes written and flushes, in
// Chromium also the IndexedDB write transactions, the host's CPU seconds and
// memory (Node: this process's peak; Chromium: the whole browser's, sampled),
// and the time from a key to its echo while it runs (p50, p95, max).
//
// node bench_p2_data_cost.mjs [--bundle DIR] [--memory MIB] [--rounds N] [--node-only] [--out FILE]
//
// --memory gives the Node guest another amount of memory (the contract's
// default otherwise) and Chromium is left out.

import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : undefined; };
const BUNDLE = path.resolve(arg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const MEMORY = arg("--memory") ? Number(arg("--memory")) : null;
const ROUNDS = Number(arg("--rounds") ?? 3);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quantiles = (v) => {
	const s = [...v].sort((a, b) => a - b), q = (p) => (s.length ? Math.round(s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)] * 10) / 10 : null);
	return { n: s.length, p50: q(0.5), p95: q(0.95), max: q(1) };
};

const WORK = {
	read_cold: "/sbin/sha256 -q big16",
	read_again: "/sbin/sha256 -q big16",
	churn: "mkdir c; i=0; while [ $i -lt 1000 ]; do echo $i > c/f$i; i=$((i+1)); done; i=0; while [ $i -lt 500 ]; do mv c/f$i c/g$i; i=$((i+1)); done; rm -r c",
	sequential: "/usr/bin/fetch -q -o big24 URL24",
	overwrite: "i=0; while [ $i -lt 300 ]; do echo $i$S > small; i=$((i+1)); done",
};
const PREP = ["mkdir -p /data/home/b; cd /data/home/b", "/usr/bin/fetch -q -o big16 URL16"];	// in a boot of its own
const SETUP = ["cd /data/home/b", "S=0123456789abcdef; for i in 1 2 3 4 5 6 7 8; do S=$S$S; done"];

/** `g`: run(cmd), key() -> ms to its echo, sync(), stats() -> counters. */
async function measure(g, name, body) {
	const before = await g.stats(), t0 = performance.now(), echo = [];
	let done = false;
	const work = body().then((r) => { done = true; return r; });
	// The terminal echoes a key while a command runs; it is erased again.
	const every = name.startsWith("idle") ? 1000 : 100;
	await sleep(50);
	while (!done) { const ms = await Promise.race([g.key(), work.then(() => null)]); if (ms !== null) echo.push(ms); await sleep(every); }
	const r = await work;
	const seconds = (performance.now() - t0) / 1000;
	const after = await g.stats();
	const d = {};
	for (const k of Object.keys(after)) d[k] = k.endsWith("_now") ? undefined : Math.round((after[k] - before[k]) * 100) / 100;
	return { seconds: Math.round(seconds * 1000) / 1000, rc: r?.rc, ...d, memory_mib: after.memory_now, echo_ms: echo.length ? quantiles(echo) : undefined };
}

async function prepare(g, url, commands = PREP) {
	for (const c of commands) { const r = await g.run(c.replace("URL", url), 120000); if (r.rc) throw new Error(`${c}: ${r.out}`); }
	await g.sync();
}

async function suite(g, url) {
	const out = {};
	await prepare(g, url, SETUP);
	out.idle = await measure(g, "idle", () => sleep(30000));
	for (const [name, cmd] of Object.entries(WORK)) {
		out[name] = await measure(g, name, () => g.run(cmd.replace("URL", url), 300000));
		if (out[name].rc !== 0) throw new Error(`${name}: exit ${out[name].rc}`);
		// To disk too: what the guest still held when the command ended.
		const t = performance.now(), b = await g.stats();
		const said = await g.sync();
		out[name].sync_ok = said.ok === true;
		if (!out[name].sync_ok) throw new Error(`${name}: the sync after it: ${said.reason}`);
		out[name].sync_ms = Math.round(performance.now() - t);
		out[name].sync_bytes = (await g.stats()).bytes_written - b.bytes_written;
	}
	return out;
}

const PAYLOAD = Buffer.alloc(1 << 20, "al-kernel data cost ");
const files = createServer((req, res) => {
	const mib = Number(req.url.slice(1));
	res.writeHead(200, { "content-length": mib << 20 });
	let n = 0;
	const more = () => { while (n < mib) { n++; if (!res.write(PAYLOAD)) return void res.once("drain", more); } res.end(); };
	more();
});

// --- Node: one round in a process of its own ---

if (arg("--round")) {
	const js = (f) => import(pathToFileURL(path.join(BUNDLE, "js", f)).href);
	const [{ Kernel }, { NetStack }, { directBackend }, { openFbsdFileDisk }, { FullSync }] = [await js("core/kernel.ts"), await js("core/net.ts"), await js("node/net.ts"), await js("fbsd/file-disk.mjs"), await js("fbsd/full-sync.mjs")];
	const { verifySelfContainedBundle } = await import(pathToFileURL(path.join(BUNDLE, "bin/verify_bundle.mjs")).href);
	const v = verifySelfContainedBundle(BUNDLE), lp = v.hostContract.launch_parameters;
	await new Promise((r) => files.listen(0, "127.0.0.1", r));
	const image = arg("--round");
	const opened = image === "none" ? null : openFbsdFileDisk(image, { template: fs.existsSync(image) ? null : zlib.gunzipSync(fs.readFileSync(path.join(BUNDLE, "disk/kwdata-ufs.img.gz"))), sizeBytes: 64 << 20 });
	const n = { reads: 0, writes: 0, bytes_written: 0, flushes: 0 };
	if (opened) {
		const d = opened.disk, { read, write, flush } = d;
		d.read = function (o, views) { n.reads++; return read.call(this, o, views); };
		d.write = function (o, views) { n.writes++; for (const x of views) n.bytes_written += x.length; return write.call(this, o, views); };
		d.flush = function () { n.flushes++; return flush.call(this); };
	}
	let text = "", heard = null;
	const dec = new TextDecoder(), enc = new TextEncoder();
	const kernel = new Kernel({
		module: new WebAssembly.Module(v.wasmBytes), memoryMiB: MEMORY ?? lp.memory_mib.tested_profile, cmdline: lp.cmdline, initrd: new Uint8Array(v.initrdBytes),
		cpus: lp.cpus, jit: lp.jit, disks: opened ? [opened.disk] : undefined, net: new NetStack({ backend: directBackend(), hostLoopback: true }), log: () => {},
		write: (b) => { const s = dec.decode(b, { stream: true }).replace(/\r/g, ""); text += s; heard?.(s); },
	});
	kernel.setConsoleSize(200, 50);
	const until = async (re, ms = 60000) => {
		for (const end = Date.now() + ms; Date.now() < end; await sleep(2)) { const m = text.match(re); if (m) return m; }
		throw new Error(`no ${re}: ${text.slice(-800)}`);
	};
	const exited = kernel.boot(), sync = new FullSync(kernel, exited);
	let seq = 0;
	const g = {
		run: async (cmd, ms) => {
			text = "";
			kernel.sendInput(enc.encode(`${cmd}; echo M${++seq}_$?_\n`));
			const m = await until(new RegExp(`M${seq}_(\\d+)_`), ms);
			return { out: text, rc: Number(m[1]) };
		},
		key: () => new Promise((resolve) => {
			const t = performance.now();
			heard = (s) => { if (!s.includes("x")) return; heard = null; const ms = performance.now() - t; kernel.sendInput(enc.encode("\x7f")); resolve(ms); };
			kernel.sendInput(enc.encode("x"));
		}),
		sync: () => sync.run({ timeout: 20000 }),
		stats: async () => { const c = process.cpuUsage(); return { ...n, cpu_s: (c.user + c.system) / 1e6, memory_now: Math.round(process.resourceUsage().maxRSS / 1024) }; },
	};
	await until(/Enter full pathname of shell or RETURN/);
	kernel.sendInput(enc.encode("\n"));
	await until(/\n# $/);
	const url = `http://10.0.2.2:${files.address().port}/`;
	const out = process.argv.includes("--prepare") ? (await prepare(g, url), {}) : opened ? await suite(g, url) : { idle_off: await measure(g, "idle", () => sleep(30000)) };
	const t = performance.now();
	kernel.sendInput(enc.encode("cd /; kill -USR2 1\n"));
	const res = await exited;
	out.halt = { seconds: Math.round(performance.now() - t) / 1000, exit: res.kind, disk_failure: opened?.disk.failure?.message ?? null };
	opened?.release();
	fs.writeFileSync(arg("--round-out"), JSON.stringify(out));
	process.exit(0);
}

// --- Chromium ---

const COUNT = `{ window.__idb = { transactions: 0 }; const real = IDBDatabase.prototype.transaction;
	IDBDatabase.prototype.transaction = function (s, m, o) { if (m === "readwrite") window.__idb.transactions++; return real.call(this, s, m, o); }; }`;

async function chromium(profile) {
	const { openChrome } = await import("./nsh_page_driver.mjs");
	const c = await openChrome({ bundle: BUNDLE, profile, init: COUNT, serve: (server) => {
		// Same origin as the page, which the guest reaches at its gateway.
		const [inner] = server.listeners("request");
		server.removeAllListeners("request");
		server.on("request", (req, res) => (/^\/pkg\/cost-\d+$/.test(req.url) ? files.emit("request", { url: `/${req.url.split("-")[1]}` }, res) : inner(req, res)));
	} });
	const group = () => execFileSync("ps", ["-axo", "pgid=,rss=,time="], { encoding: "utf8" }).split("\n").map((l) => l.trim().split(/\s+/)).filter((x) => Number(x[0]) === c.child.pid);
	const seconds = (t) => t.split(":").reduce((a, x) => a * 60 + Number(x), 0);
	try {
		const url = "http://10.0.2.2/pkg/cost-";
		const first = await c.open();
		await prepare(first, url);
		if (!(await first.halt())) throw new Error("no clean halt after the preparation");
		await first.close();
		const p = await c.open();
		await p.ev(`import("/js/fbsd/idb-disk.mjs").then(({ FbsdIdbBlockDevice: D }) => { const n = window.__n = { reads: 0, writes: 0, bytes_written: 0, flushes: 0 };
			const { read, write, flush } = D.prototype;
			D.prototype.read = function (o, v) { n.reads++; window.__disk = this; return read.call(this, o, v); };
			D.prototype.write = function (o, v) { n.writes++; window.__disk = this; for (const x of v) n.bytes_written += x.length; return write.call(this, o, v); };
			D.prototype.flush = function () { n.flushes++; return flush.call(this); }; })`);
		const g = {
			run: p.run,
			sync: p.sync,
			// From the key event to the frame that shows it.
			key: async () => {
				const ms = await p.ev(`new Promise((resolve) => { const i = document.querySelector('input[aria-label="FreeBSD console"]'), rows = i.parentElement.parentElement.children[0];
					const xs = () => rows.textContent.split("x").length, before = xs();
					const t = performance.now(), o = new MutationObserver(() => { if (xs() <= before) return; o.disconnect(); requestAnimationFrame(() => resolve(performance.now() - t)); });
					o.observe(rows, { childList: true, subtree: true, characterData: true }); i.focus(); document.execCommand("insertText", false, "x"); })`);
				await p.page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8, nativeVirtualKeyCode: 8 });
				await p.page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8, nativeVirtualKeyCode: 8 });
				return ms;
			},
			stats: async () => {
				const ps = group();
				return { ...(await p.ev("({ ...window.__n, transactions: window.__idb.transactions })")),
					cpu_s: ps.reduce((a, x) => a + seconds(x[2]), 0), memory_now: Math.round(ps.reduce((a, x) => a + Number(x[1]), 0) / 1024) };
			},
		};
		const out = await suite(g, url);
		out.cached_mib_at_end = Math.round((await p.ev("window.__disk.cache.size")) * 4 / 1024 * 10) / 10;
		const t = performance.now();
		const ok = await p.halt();
		out.halt = { seconds: Math.round(performance.now() - t) / 1000, exit: ok ? "halt" : null };
		await p.close();
		return out;
	} finally {
		await c.end();
	}
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), "fbsd-data-cost-"));
const report = { test: "p2-data-cost", bundle: BUNDLE, memory_mib: MEMORY, host: { cpu: os.cpus()[0].model, cpus: os.cpus().length, node: process.version }, node: [], chromium: [] };
for (let r = 0; r < ROUNDS; r++) {
	const one = {};
	const img = path.join(work, `${r}.img`);
	for (const [image, ...more] of [[img, "--prepare"], [img], ["none"]]) {
		const f = path.join(work, "round.json");
		const p = spawnSync(process.execPath, [fileURLToPath(import.meta.url), "--bundle", BUNDLE, ...(MEMORY ? ["--memory", String(MEMORY)] : []), "--round", image, ...more, "--round-out", f], { encoding: "utf8", timeout: 900000 });
		if (p.status !== 0) { console.error(p.stderr.slice(-3000)); report.error = p.stderr.slice(-3000); break; }
		const got = JSON.parse(fs.readFileSync(f, "utf8"));
		if (image === "none") one.idle_off = got.idle_off; else if (!more.length) Object.assign(one, got);
	}
	report.node.push(one);
	if (report.error) break;
	if (!MEMORY && !process.argv.includes("--node-only")) report.chromium.push(await chromium(path.join(work, `profile-${r}`)));
}
fs.rmSync(work, { recursive: true, force: true });
// A halt waits for the kernel's own one-second threads; the 2 s delay of the syncer
// (machdep.wasm_sync_delay_s) adds about 0.3 s to it. This is the accepted budget.
const HALT_S = 2;
const slow = [...report.node, ...report.chromium].filter((o) => !(o.halt?.exit === "halt" && o.halt.seconds <= HALT_S && !o.halt.disk_failure));
if (slow.length) report.error ??= `${slow.length} halts failed or took more than ${HALT_S} s`;
if (arg("--out")) fs.writeFileSync(path.resolve(arg("--out")), JSON.stringify(report, null, 1) + "\n");
console.log(JSON.stringify(report, null, 1));
process.exit(report.error ? 1 : 0);
