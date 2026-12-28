#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Headless Chromium verification of P2.2 browser persistence (IndexedDB + Web Locks):
//   B1: Default-off zero-disk regression (?persist=0): WD0=0, no IDB created, halt/0.
//   B2: Persistence across full page reload + BIO_FLUSH IDB commit durability + export summary.
//   B3: Sustained 10 MiB write to /data while measuring real CDP keydown -> DOM+rAF p50/p95 (< 100 ms).
//   B4: Abrupt tab-kill during dirty writes -> next boot fsck_ffs -p recovers with 0 loss of flushed data.
//   B5: Second-tab exclusive Web Lock contention -> Tab 2 falls back to safe mode without touching Tab 1.
//   B6: Storage isolation -> fbsd-disk:data-v1 present, zero kwdisk:kwdata-v1 or kwdisk/kwdata-v1.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { KERNEL } from "./evidence.mjs";
const HERE = path.dirname(fileURLToPath(import.meta.url));

import { resolveAuditedJsFile } from "./host_allowlist.mjs";
import { FbsdIdbBlockDevice } from "./fbsd_idb_disk.mjs";

const ROOT = path.resolve(HERE, "../..");

const KERNEL_PATH = KERNEL;
const argOf = (flag) => { const i = process.argv.indexOf(flag); return i > 0 ? process.argv[i + 1] : null; };
const P22_ROOT_PATH = argOf("--root") ? path.resolve(argOf("--root")) : path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-p22/root-interactive.tar");
const IDB_DISK_PATH = path.join(HERE, "fbsd_idb_disk.mjs");
const REPORT_OUT = argOf("--report") ? path.resolve(argOf("--report")) : path.join(HERE, "out/p2/p22_browser_idb_adopted_result.json");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

function sha256(b) { return createHash("sha256").update(b).digest("hex"); }
function percentile(arr, p) {
	if (!arr.length) return null;
	const s = [...arr].sort((a, b) => a - b);
	return Number(s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))].toFixed(2));
}

const TEST_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>FreeBSD P2.2 IDB Test</title></head>
<body>
<div id="status">init</div>
<pre id="term" tabindex="0" style="outline:none;white-space:pre-wrap;"></pre>
<script type="module">
import { Kernel } from "/js/core/kernel.ts";
import { openFbsdDataDisk } from "/fbsd_idb_disk.mjs";

const params = new URLSearchParams(location.search);
const persist = params.get("persist") === "1";
const termEl = document.getElementById("term");
const statusEl = document.getElementById("status");
const dec = new TextDecoder();
const enc = new TextEncoder();

window.__p22 = {
	output: "",
	status: "init",
	locked: false,
	safeModeNotice: null,
	exit: null,
	disk: null,
	kernel: null,
	probeLatencies: [],
	pendingProbe: null,
	send(str) {
		if (window.__p22.kernel) window.__p22.kernel.sendInput(enc.encode(str));
	},
	async exportSummary() {
		return window.__p22.disk ? await window.__p22.disk.exportBlockSummary() : null;
	},
	async listStorage() {
		const dbs = (await indexedDB.databases()).map((d) => d.name);
		let opfsEntries = [];
		try {
			const root = await navigator.storage.getDirectory();
			for await (const [k] of root.entries()) opfsEntries.push(k);
		} catch {}
		return { dbs, opfsEntries };
	},
};

termEl.addEventListener("keydown", (ev) => {
	if (ev.key.length === 1 && !ev.ctrlKey && !ev.metaKey) {
		if (window.__p22.pendingProbe === null && ev.key === "z") {
			window.__p22.pendingProbe = { t0: performance.now(), ch: ev.key };
		}
		window.__p22.send(ev.key);
	}
});

async function main() {
	let disks = [];
	let release = null;
	if (persist) {
		const opened = await openFbsdDataDisk({ name: "fbsd-disk:data-v1", sizeBytes: 64 * 1024 * 1024 });
		if (opened.locked) {
			window.__p22.locked = true;
			window.__p22.safeModeNotice = "fbsd-data: SAFE MODE: disk_locked";
			statusEl.textContent = "safe-mode-locked";
		} else {
			window.__p22.disk = opened.disk;
			release = opened.release;
			disks = [opened.disk];
			statusEl.textContent = "disk-attached";
		}
	} else {
		statusEl.textContent = "default-off";
	}

	const [kRes, rRes] = await Promise.all([fetch("/kernel32.wasm"), fetch("/initrd.tar")]);
	const [kBuf, rBuf] = await Promise.all([kRes.arrayBuffer(), rRes.arrayBuffer()]);
	const mod = await WebAssembly.compile(kBuf);

	const k = new Kernel({
		module: mod,
		memoryMiB: 256,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: new Uint8Array(rBuf),
		disks,
		cpus: 1,
		jit: false,
		write: (bytes) => {
			const s = dec.decode(bytes, { stream: true });
			window.__p22.output += s;
			termEl.textContent = window.__p22.output.slice(-16384);
			const probe = window.__p22.pendingProbe;
			if (probe && s.includes(probe.ch)) {
				window.__p22.pendingProbe = null;
				requestAnimationFrame(() => {
					window.__p22.probeLatencies.push(performance.now() - probe.t0);
				});
			}
		},
		log: () => {},
	});
	window.__p22.kernel = k;
	addEventListener("pagehide", () => { if (release) void release(); });

	const res = await k.boot();
	if (release) await release();
	window.__p22.exit = { kind: res.kind, code: res.code, reason: res.reason };
	statusEl.textContent = "halted";
}

main().catch((e) => {
	statusEl.textContent = "error: " + e.message;
	window.__p22.error = String(e.stack || e);
});
</script>
</body>
</html>`;

class CdpClient {
	constructor(ws) {
		this.ws = ws;
		this.nextId = 1;
		this.pending = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id) {
				const p = this.pending.get(msg.id);
				if (p) {
					this.pending.delete(msg.id);
					if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
					else p.resolve(msg.result);
				}
			}
		});
	}
	send(method, params = {}, timeoutMs = 20000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, timeoutMs);
			this.pending.set(id, {
				resolve: (v) => { clearTimeout(t); resolve(v); },
				reject: (e) => { clearTimeout(t); reject(e); },
			});
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	async evalVal(expression) {
		const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.text || JSON.stringify(r.exceptionDetails));
		return r.result?.value;
	}
	close() { try { this.ws.close(); } catch {} }
}

async function launchChrome(userDataDir) {
	const proc = spawn(CHROME_BIN, [
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-extensions",
		"--remote-debugging-port=0",
		`--user-data-dir=${userDataDir}`,
		"about:blank",
	], { stdio: ["ignore", "pipe", "pipe"] });

	let stderr = "";
	const wsUrl = await new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`Chrome timeout: ${stderr.slice(-400)}`)), 15000);
		proc.stderr.on("data", (d) => {
			stderr += d.toString("utf8");
			const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
			if (m) { clearTimeout(timer); resolve(m[1]); }
		});
		proc.once("exit", (code) => { clearTimeout(timer); reject(new Error(`Chrome exited (${code})`)); });
	});
	const debugPort = Number(new URL(wsUrl).port);

	async function connectTab(url) {
		const res = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
		const target = await res.json();
		const ws = new WebSocket(target.webSocketDebuggerUrl);
		await new Promise((r, j) => { ws.addEventListener("open", r, { once: true }); ws.addEventListener("error", j, { once: true }); });
		const cdp = new CdpClient(ws);
		await cdp.send("Page.enable");
		await cdp.send("Runtime.enable");
		return {
			id: target.id,
			cdp,
			async close() {
				cdp.close();
				await fetch(`http://127.0.0.1:${debugPort}/json/close/${target.id}`).catch(() => {});
			},
		};
	}

	return {
		connectTab,
		async close() {
			proc.kill("SIGTERM");
			await new Promise((r) => proc.once("exit", r));
		},
	};
}

async function waitForOutput(cdp, pattern, timeoutMs = 25000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		const state = await cdp.evalVal(`({ out: window.__p22?.output || "", exit: window.__p22?.exit, err: window.__p22?.error || null })`);
		if (state.err) throw new Error(`Page error: ${state.err}`);
		if (typeof pattern === "string" ? state.out.includes(pattern) : pattern.test(state.out)) return state;
		await new Promise((r) => setTimeout(r, 80));
	}
	const tail = await cdp.evalVal(`(window.__p22?.output || "").slice(-500)`);
	throw new Error(`Timeout waiting for ${pattern}; tail=${tail}`);
}

async function bootToShell(cdp) {
	await waitForOutput(cdp, "Enter full pathname of shell");
	await cdp.evalVal(`window.__p22.send("\\n")`);
	await waitForOutput(cdp, /(?:^|\n)# /);
}

async function runCmdAndHalt(cdp, cmd, timeoutMs = 30000) {
	await cdp.evalVal(`window.__p22.send(${JSON.stringify(cmd + '\ntrap "" TERM; kill -TERM -1; wait; kill -USR2 1\n')})`);
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		const st = await cdp.evalVal(`({ out: window.__p22.output, exit: window.__p22.exit, locked: window.__p22.locked, safeModeNotice: window.__p22.safeModeNotice })`);
		if (st.exit) return st;
		await new Promise((r) => setTimeout(r, 100));
	}
	throw new Error("Timeout waiting for halt");
}

async function runFlushUnitChecks() {
	let unhandled = 0;
	const onUnhandled = () => { unhandled++; };
	process.on("unhandledRejection", onUnhandled);
	try {
		const store = new Map();
		let fail = false;
		const txs = [];
		const db = {
			transaction() {
				const tx = {
					puts: [],
					dels: [],
					objectStore: () => ({
						put: (d, k) => tx.puts.push([k, d]),
						delete: (k) => tx.dels.push(k),
					}),
				};
				txs.push(tx);
				return tx;
			},
		};
		const finish = (tx) => {
			if (fail) { tx.onabort?.(); return; }
			for (const [k, d] of tx.puts) store.set(k, d);
			for (const k of tx.dels) store.delete(k);
			tx.oncomplete();
		};
		const dev = new FbsdIdbBlockDevice(db, "fbsd-disk:data-v1", 1 << 20, [], () => {});

		// U1: Empty flush B must NOT resolve while flush A is still in flight
		dev.write(0, [new Uint8Array(4096).fill(7)]);
		const a = dev.flush();
		let bDoneBeforeCommit = false;
		const b = dev.flush().then(() => { bDoneBeforeCommit = true; });
		await new Promise((r) => setTimeout(r, 15));
		const u1Order = !bDoneBeforeCommit && store.size === 0;
		finish(txs[0]);
		await a;
		await b;
		const u1Pass = u1Order && bDoneBeforeCommit && store.has(0);

		// U2: Aborted flush merges dirty AND deleted blocks back so retry commits both
		dev.write(4096, [new Uint8Array(4096).fill(9)]);
		dev.discard(0, 4096);
		fail = true;
		let rejected = false;
		const c = dev.flush().catch(() => { rejected = true; });
		finish(txs[1]);
		await c;
		fail = false;
		const d = dev.flush();
		if (txs[2]) finish(txs[2]);
		await d;
		const u2Pass = rejected && store.has(1) && !store.has(0);

		// Allow microtasks/timers to settle before checking unhandledRejection count
		await new Promise((r) => setTimeout(r, 15));
		const u3Pass = unhandled === 0;
		return {
			u1_flush_serialization_order_pass: u1Pass,
			u2_aborted_flush_merges_dirty_and_deleted_back_pass: u2Pass,
			u3_rejected_flush_zero_unhandled_rejections_pass: u3Pass,
			unhandled_rejections: unhandled,
		};
	} finally {
		process.off("unhandledRejection", onUnhandled);
	}
}

async function main() {
	const flushUnits = await runFlushUnitChecks();
	const kernelBytes = readFileSync(KERNEL_PATH);
	const rootBytes = readFileSync(P22_ROOT_PATH);
	const idbDiskJs = readFileSync(IDB_DISK_PATH);

	const server = http.createServer((req, res) => {
		const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
		if (p === "/favicon.ico") { res.writeHead(204); res.end(); return; }
		if (p === "/" || p === "/index.html") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }); res.end(TEST_HTML); return; }
		if (p === "/fbsd_idb_disk.mjs") { res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" }); res.end(idbDiskJs); return; }
		if (p === "/kernel32.wasm") { res.writeHead(200, { "content-type": "application/wasm" }); res.end(kernelBytes); return; }
		if (p === "/initrd.tar") { res.writeHead(200, { "content-type": "application/octet-stream" }); res.end(rootBytes); return; }
		if (p.startsWith("/js/")) {
			const resolved = resolveAuditedJsFile(ROOT, p);
			if (!resolved) { res.writeHead(403); res.end("Forbidden"); return; }
			const stripped = stripTypeScriptTypes(resolved.source, { mode: "strip" });
			res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
			res.end(stripped);
			return;
		}
		res.writeHead(404); res.end("Not found");
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const port = server.address().port;
	const baseUrl = `http://127.0.0.1:${port}/`;

	const userDataDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p22-chrome."));
	const chrome = await launchChrome(userDataDir);

	try {
		// B1: Default-off (?persist=0)
		const tab1 = await chrome.connectTab(`${baseUrl}?persist=0`);
		await bootToShell(tab1.cdp);
		const b1Res = await runCmdAndHalt(tab1.cdp, "uname -sm; test -e /dev/wd0 && echo WD0=1 || echo WD0=0");
		const b1Storage = await tab1.cdp.evalVal(`window.__p22.listStorage()`);
		await tab1.close();
		const checkB1 =
			b1Res.exit?.kind === "halt" && b1Res.exit?.code === 0 &&
			/^WD0=0$/m.test(b1Res.out) &&
			!b1Storage.dbs.includes("fbsd-disk:data-v1") &&
			!b1Storage.dbs.some((d) => d.includes("kwdisk"));

		// B2: Persistence across full page reload + BIO_FLUSH commit + export summary
		const tab2a = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab2a.cdp);
		const b2aRes = await runCmdAndHalt(
			tab2a.cdp,
			[
				"/sbin/newfs -O 2 -u -b 4096 -f 512 -L fbsddata /dev/wd0 >/dev/null 2>&1 && echo NEWFS_OK=1 || echo NEWFS_OK=0",
				"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo MNT1_OK=1 || echo MNT1_OK=0",
				"echo 'FreeBSD-Wasm-IDB-Sentinel-2026' > /data/sentinel.txt",
				"i=0; while [ $i -lt 200 ]; do echo \"idb-line-$i\"; i=$((i+1)); done > /data/lines.txt && echo LINES_OK=1",
			].join("; "),
		);
		const b2aCommitted = await tab2a.cdp.evalVal(`window.__p22.disk?.committedTxCount ?? 0`);
		await tab2a.close();

		const tab2b = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab2b.cdp);
		const exportSum = await tab2b.cdp.evalVal(`window.__p22.exportSummary()`);
		const b2bRes = await runCmdAndHalt(
			tab2b.cdp,
			[
				"/sbin/fsck_ffs -p /dev/wd0 && echo FSCK2_OK=1 || echo FSCK2_OK=0",
				"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo MNT2_OK=1 || echo MNT2_OK=0",
				"read s < /data/sentinel.txt; echo READBACK=$s",
				"n=0; while read l; do n=$((n+1)); done < /data/lines.txt; echo LINE_COUNT=$n",
			].join("; "),
		);
		await tab2b.close();
		const checkB2 =
			b2aRes.exit?.kind === "halt" && b2aRes.exit?.code === 0 &&
			/^NEWFS_OK=1$/m.test(b2aRes.out) && /^MNT1_OK=1$/m.test(b2aRes.out) && /^LINES_OK=1$/m.test(b2aRes.out) &&
			b2aCommitted >= 1 &&
			(exportSum?.allocatedBlocks ?? 0) > 0 &&
			b2bRes.exit?.kind === "halt" && b2bRes.exit?.code === 0 &&
			/^FSCK2_OK=1$/m.test(b2bRes.out) && b2bRes.out.includes("FILE SYSTEM CLEAN") &&
			/^READBACK=FreeBSD-Wasm-IDB-Sentinel-2026$/m.test(b2bRes.out) &&
			/^LINE_COUNT=200$/m.test(b2bRes.out);

		// B3: Sustained 10 MiB write to /data + real CDP keydown -> DOM+rAF latency (p95 < 100 ms)
		const tab3 = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab3.cdp);
		await tab3.cdp.evalVal(`document.getElementById("term").focus()`);
		// Build a 10 MiB file in background (~2560 x 4 KiB blocks using sh doubling to 4 KiB then 2560 iterations)
		const write10mCmd = [
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data",
			"s='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'", // 64 B
			"s=\"$s$s$s$s$s$s$s$s\"", // 512 B
			"s=\"$s$s$s$s$s$s$s$s\"", // 4096 B
			"(i=0; while [ $i -lt 2560 ]; do printf '%s' \"$s\"; i=$((i+1)); done > /data/big10m.bin; echo WRITE10M_DONE=1) &",
			"echo WRITE10M_STARTED=1",
		].join("; ");
		await tab3.cdp.evalVal(`window.__p22.send(${JSON.stringify(write10mCmd + "\n")})`);
		await waitForOutput(tab3.cdp, "WRITE10M_STARTED=1");

		// Send 20 real CDP keydown probes ('z') spaced 80 ms apart while 10 MiB write runs
		for (let i = 0; i < 20; i++) {
			await tab3.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "z", text: "z", code: "KeyZ" });
			await tab3.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "z", code: "KeyZ" });
			await new Promise((r) => setTimeout(r, 80));
		}
		await waitForOutput(tab3.cdp, "WRITE10M_DONE=1", 45000);
		// Clear the typed 'zzzz...' line with Ctrl-C before halting
		await tab3.cdp.evalVal(`window.__p22.send("\\x03")`);
		await new Promise((r) => setTimeout(r, 100));
		const b3Latencies = await tab3.cdp.evalVal(`window.__p22.probeLatencies`);
		const b3Res = await runCmdAndHalt(tab3.cdp, "echo B3_OK=1", 45000);
		await tab3.close();
		const b3P50 = percentile(b3Latencies, 0.5);
		const b3P95 = percentile(b3Latencies, 0.95);
		const checkB3 =
			b3Res.exit?.kind === "halt" && b3Res.exit?.code === 0 &&
			b3Latencies.length >= 10 &&
			b3P95 !== null && b3P95 < 100;

		// B4: Abrupt tab-kill during dirty writes -> next boot fsck_ffs -p recovers with 0 loss of flushed data
		const tab4a = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab4a.cdp);
		await tab4a.cdp.evalVal(`window.__p22.send("/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo 'dirty-tab-kill' > /data/dirty_kill.txt && echo DIRTY_READY=1\\n")`);
		await waitForOutput(tab4a.cdp, "DIRTY_READY=1");
		// Abruptly close tab WITHOUT halt or unmount
		await tab4a.close();

		const tab4b = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab4b.cdp);
		const b4Res = await runCmdAndHalt(
			tab4b.cdp,
			[
				"/sbin/fsck_ffs -p /dev/wd0 && echo KILL_FSCK_OK=1 || echo KILL_FSCK_OK=0",
				"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo KILL_MNT_OK=1 || echo KILL_MNT_OK=0",
				"read s < /data/sentinel.txt; echo KILL_SENTINEL=$s",
				"n=0; while read l; do n=$((n+1)); done < /data/lines.txt; echo KILL_LINES=$n",
			].join("; "),
		);
		await tab4b.close();
		const checkB4 =
			b4Res.exit?.kind === "halt" && b4Res.exit?.code === 0 &&
			/^KILL_FSCK_OK=1$/m.test(b4Res.out) &&
			/^KILL_MNT_OK=1$/m.test(b4Res.out) &&
			/^KILL_SENTINEL=FreeBSD-Wasm-IDB-Sentinel-2026$/m.test(b4Res.out) &&
			/^KILL_LINES=200$/m.test(b4Res.out);

		// B5: Second-tab Web Lock contention -> Tab 2 falls back to safe mode without touching Tab 1
		const tab5a = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab5a.cdp);
		const tab5b = await chrome.connectTab(`${baseUrl}?persist=1`);
		await bootToShell(tab5b.cdp);
		const b5bRes = await runCmdAndHalt(tab5b.cdp, "test -e /dev/wd0 && echo TAB2_WD0=1 || echo TAB2_WD0=0");
		await tab5b.close();
		// Tab 1 still holds disk cleanly and writes a new file
		const b5aRes = await runCmdAndHalt(
			tab5a.cdp,
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo 'tab1-intact' > /data/tab1.txt && echo TAB1_OK=1",
		);
		await tab5a.close();
		const checkB5 =
			b5bRes.locked === true &&
			b5bRes.safeModeNotice === "fbsd-data: SAFE MODE: disk_locked" &&
			/^TAB2_WD0=0$/m.test(b5bRes.out) &&
			b5bRes.exit?.kind === "halt" && b5bRes.exit?.code === 0 &&
			/^TAB1_OK=1$/m.test(b5aRes.out) &&
			b5aRes.exit?.kind === "halt" && b5aRes.exit?.code === 0;

		// B6: Storage isolation (fbsd-disk:data-v1 present; NO kwdisk:kwdata-v1 or kwdisk/kwdata-v1)
		const tab6 = await chrome.connectTab(`${baseUrl}?persist=0`);
		await bootToShell(tab6.cdp);
		const storage = await tab6.cdp.evalVal(`window.__p22.listStorage()`);
		await tab6.close();
		const checkB6 =
			storage.dbs.includes("fbsd-disk:data-v1") &&
			!storage.dbs.some((d) => d.includes("kwdisk") || d.includes("kwdata")) &&
			!storage.opfsEntries.some((e) => e.includes("kwdisk") || e.includes("kwdata"));

		const report = {
			schema: "al-kernel.freebsd-wasm.p22-browser-idb.v1",
			artifacts: {
				scratch_kernel32_sha256: sha256(kernelBytes),
				p22_interactive_root_sha256: sha256(rootBytes),
				fbsd_idb_disk_sha256: sha256(idbDiskJs),
			},
			checks: {
				u1_flush_serialization_order_pass: flushUnits.u1_flush_serialization_order_pass,
				u2_aborted_flush_merges_dirty_and_deleted_back_pass: flushUnits.u2_aborted_flush_merges_dirty_and_deleted_back_pass,
				u3_rejected_flush_zero_unhandled_rejections_pass: flushUnits.u3_rejected_flush_zero_unhandled_rejections_pass,
				b1_default_off_zero_disk_pass: checkB1,
				b2_idb_persist_reload_fsck_and_export_pass: checkB2,
				b3_sustained_10mb_write_dom_raf_p95_under_100ms: checkB3,
				b4_abrupt_tab_kill_fsck_preen_zero_loss_pass: checkB4,
				b5_second_tab_web_lock_safe_mode_pass: checkB5,
				b6_storage_isolation_no_kwdisk_pass: checkB6,
			},
			details: {
				flush_unit_unhandled_rejections: flushUnits.unhandled_rejections,
				b2_committed_tx_count: b2aCommitted,
				b2_export_summary: exportSum,
				b4_out: b4Res?.out?.slice(-1500) ?? null,
				b3_probe_count: b3Latencies.length,
				b3_dom_raf_p50_ms: b3P50,
				b3_dom_raf_p95_ms: b3P95,
				b6_indexeddb_databases: storage.dbs,
				b6_opfs_entries: storage.opfsEntries,
			},
			passed:
				flushUnits.u1_flush_serialization_order_pass &&
				flushUnits.u2_aborted_flush_merges_dirty_and_deleted_back_pass &&
				flushUnits.u3_rejected_flush_zero_unhandled_rejections_pass &&
				checkB1 && checkB2 && checkB3 && checkB4 && checkB5 && checkB6,
		};

		mkdirSync(path.dirname(REPORT_OUT), { recursive: true });
		writeFileSync(REPORT_OUT, JSON.stringify(report, null, 2) + "\n", "utf8");
		console.log(JSON.stringify(report, null, 2));
		process.exitCode = report.passed ? 0 : 1;	// exit() here would leave Chrome running
	} finally {
		await chrome.close();
		await new Promise((r) => server.close(r));
		rmSync(userDataDir, { recursive: true, force: true });
	}
}

main().then(() => process.exit(), (err) => {
	console.error(err);
	process.exit(1);
});
