#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1.4 Experimental Harness: Worker-vs-Inline NSH Responsiveness Comparison.
//
// - Runs against a temporary copy of `out/release-candidate-interactive/`
//   (shipped bundles, PIN.json, and NSH assets are NEVER modified).
// - Experimental module Worker (`kernel-worker.mjs`) and worker `host.js` are
//   served ONLY via test-only HTTP routes when mode === "worker".
// - Focus, keyboard events, and IME remain 100% on the main thread in both modes.
//
// Workloads:
//   0. Gate 0: verify real JSPI (WebAssembly.Suspending + WebAssembly.promising)
//      round-trip inside a Chrome ES module Worker; abort immediately if unsupported.
//   A. 10 interleaved ABAB fresh profiles per mode: nav-to-prompt, 20 idle echo
//      probes, and 20 guest-CPU-busy echo probes (input_to_dom_raf_ms, keydown_queue_ms).
//   B. 10 interleaved ABAB fresh profiles per mode: continuous multibyte UTF-8
//      output flood + mid-flood CDP viewport resize + Ctrl-C interrupt (measuring
//      main-thread long tasks, rAF gaps, ctrl_c_to_prompt_ms, and post-flood `stty size`).
//   C. 1 uninterrupted ~5 MB multibyte UTF-8 flood run per mode: verifies exact
//      byte count, SHA-256 agreement across modes, 0 U+FFFD, throughput (MB/s),
//      and main-thread long tasks / rAF gaps.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const OUT = path.join(HERE, "out");
const SRC_BUNDLE = path.join(OUT, "release-candidate-interactive");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const OUT_JSON = path.join(OUT, "p1", "p1_worker_vs_inline_result.json");
const ABAB_PAIRS = Number(process.env.FBSD_P14_PAIRS ?? 10);
const POWEROFF_CMD = 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1';

function sha256(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function stats(arr) {
	const vals = arr.filter((v) => typeof v === "number" && Number.isFinite(v));
	if (!vals.length) return { count: 0, min: null, p50: null, p95: null, max: null, mean: null };
	const s = [...vals].sort((a, b) => a - b);
	const pick = (p) => Number(s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))].toFixed(2));
	const mean = Number((s.reduce((a, b) => a + b, 0) / s.length).toFixed(2));
	return { count: s.length, min: Number(s[0].toFixed(2)), p50: pick(0.5), p95: pick(0.95), max: Number(s[s.length - 1].toFixed(2)), mean };
}

// ---- Test-only ES Module Worker (runs the exact 44-file MIT host closure) ----
const KERNEL_WORKER_JS = `// SPDX-License-Identifier: MIT
// Experimental P1.4 module worker (test-only; never shipped in release bundles).
const OUTPUT_BATCH_MS = 4;
const OUTPUT_MAX_BATCH_BYTES = 65536;

async function sha256Hex(bytes) {
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchVerified(urlPath, expectedSha256, expectedBytes) {
	const res = await fetch(new URL(urlPath, self.location.href));
	if (!res.ok) throw new Error(\`\${urlPath}: HTTP \${res.status}\`);
	const buf = await res.arrayBuffer();
	if (typeof expectedBytes === "number" && buf.byteLength !== expectedBytes) {
		throw new Error(\`\${urlPath}: size \${buf.byteLength}, expected \${expectedBytes}\`);
	}
	const got = await sha256Hex(buf);
	if (got !== expectedSha256) {
		throw new Error(\`\${urlPath}: sha256 \${got}, expected \${expectedSha256}\`);
	}
	return new Uint8Array(buf);
}

let kernel = null;
let size = null;
const encoder = new TextEncoder();
let pendingChunks = [];
let pendingBytes = 0;
let timer = 0;

function flush() {
	timer = 0;
	if (!pendingBytes) return;
	const merged = new Uint8Array(pendingBytes);
	let off = 0;
	for (const c of pendingChunks) { merged.set(c, off); off += c.length; }
	pendingChunks = [];
	pendingBytes = 0;
	self.postMessage({ type: "output", bytes: merged }, [merged.buffer]);
}

function onWrite(bytes) {
	const copy = new Uint8Array(bytes);
	pendingChunks.push(copy);
	pendingBytes += copy.length;
	if (pendingBytes >= OUTPUT_MAX_BATCH_BYTES) {
		if (timer) { clearTimeout(timer); timer = 0; }
		flush();
	} else if (!timer) {
		timer = setTimeout(flush, OUTPUT_BATCH_MS);
	}
}

self.onmessage = async (ev) => {
	const msg = ev.data;
	try {
		if (msg.type === "boot") {
			size = { cols: msg.cols, rows: msg.rows };
			if (typeof WebAssembly.Suspending !== "function" || typeof WebAssembly.promising !== "function") {
				throw new Error("WebAssembly JSPI (WebAssembly.Suspending/promising) is required in worker");
			}
			const { Kernel } = await import(new URL("/js/core/kernel.ts", self.location.href).href);
			const confRes = await fetch(new URL("/candidate-boot.json", self.location.href));
			if (!confRes.ok) throw new Error(\`/candidate-boot.json: HTTP \${confRes.status}\`);
			const conf = await confRes.json();

			self.postMessage({ type: "status", text: "loading candidate kernel32.wasm" + (conf.initrd ? " and initrd.tar" : "") });
			const fetches = [fetchVerified("/kernel32.wasm", conf.kernel.sha256, conf.kernel.bytes)];
			if (conf.initrd) fetches.push(fetchVerified("/initrd.tar", conf.initrd.sha256, conf.initrd.bytes));
			const [kernelBytes, initrdBytes = null] = await Promise.all(fetches);

			self.postMessage({ type: "status", text: "compiling candidate kernel32.wasm" });
			const mod = await WebAssembly.compile(kernelBytes);

			self.postMessage({ type: "status", text: "booting candidate kernel" });
			const initial = size;
			kernel = new Kernel({
				module: mod,
				memoryMiB: conf.memoryMiB ?? 256,
				cmdline: conf.cmdline ?? "-s",
				initrd: initrdBytes,
				cpus: 1,
				jit: false,
				write: onWrite,
				log: () => {},
			});
			if (initial && initial.cols > 0 && initial.rows > 0) kernel.setConsoleSize(initial.cols, initial.rows);
			if (size && size !== initial && size.cols > 0 && size.rows > 0) kernel.setConsoleSize(size.cols, size.rows);
			self.postMessage({ type: "status", text: \`running candidate (worker): \${conf.memoryMiB ?? 256} MiB, wasm32\` });
			self.postMessage({ type: "booted" });

			kernel.boot().then((r) => {
				if (timer) { clearTimeout(timer); timer = 0; }
				flush();
				self.postMessage({ type: "exit", code: r.code, reason: r.reason });
				kernel = null;
			});
		} else if (msg.type === "input" && kernel && typeof msg.data === "string") {
			kernel.sendInput(encoder.encode(msg.data));
		} else if (msg.type === "resize" && msg.cols > 0 && msg.rows > 0) {
			size = { cols: msg.cols, rows: msg.rows };
			kernel?.setConsoleSize(size.cols, size.rows);
		} else if (msg.type === "stop") {
			kernel?.stop({ reason: msg.reason || "stopped" });
		}
	} catch (err) {
		self.postMessage({ type: "error", message: String(err?.stack || err) });
	}
};
`;

// ---- Test-only main-thread host.js bridging NSH player <-> kernel-worker.mjs ----
const WORKER_HOST_JS = `// SPDX-License-Identifier: MIT
// Experimental P1.4 worker-backed host.js (focus & IME stay on main thread).
export async function createHost(player) {
	const worker = new Worker(new URL("/p1-worker/kernel-worker.mjs", location.href), { type: "module" });
	const decoder = new TextDecoder();
	let bootResolve, bootReject;
	let booting = null;

	worker.onmessage = (ev) => {
		const msg = ev.data;
		if (msg.type === "output") {
			const text = decoder.decode(msg.bytes, { stream: true });
			if (window.__p1OnOutputBytes) window.__p1OnOutputBytes(msg.bytes, text);
			if (text) player.hostEvent("freebsd.output", { data: text });
		} else if (msg.type === "status") {
			player.hostEvent("freebsd.status", { text: msg.text });
		} else if (msg.type === "booted") {
			bootResolve?.();
		} else if (msg.type === "exit") {
			const tail = decoder.decode();
			if (tail) player.hostEvent("freebsd.output", { data: tail });
			player.hostEvent("freebsd.exit", { code: msg.code, reason: msg.reason });
		} else if (msg.type === "error") {
			bootReject?.(new Error(msg.message));
			console.error("[freebsd-worker]", msg.message);
		}
	};
	worker.onerror = (e) => {
		bootReject?.(new Error(e.message || "worker error"));
		console.error("[freebsd-worker-error]", e.message);
	};
	addEventListener("pagehide", () => worker.postMessage({ type: "stop", reason: "page closed" }));

	return {
		call(name, args) {
			if (name === "freebsd.boot") {
				if (!booting) {
					booting = new Promise((res, rej) => { bootResolve = res; bootReject = rej; });
					worker.postMessage({ type: "boot", cols: args.cols, rows: args.rows });
				}
				return booting;
			}
			throw new Error(\`no host function \${name}\`);
		},
		post(name, args) {
			if (name === "freebsd.input" && typeof args?.data === "string") {
				worker.postMessage({ type: "input", data: args.data });
			} else if (name === "freebsd.resize" && args?.cols > 0 && args?.rows > 0) {
				worker.postMessage({ type: "resize", cols: args.cols, rows: args.rows });
			}
		},
	};
}
`;

// ---- Gate 0: Minimal JSPI round-trip module worker probe ----
// Tiny Wasm module: imports env.suspend() -> i32, exports run() -> i32 calling import 0.
const JSPI_PROBE_WORKER_JS = `// SPDX-License-Identifier: MIT
self.onmessage = async () => {
	try {
		if (typeof WebAssembly.Suspending !== "function" || typeof WebAssembly.promising !== "function") {
			self.postMessage({ ok: false, error: "WebAssembly.Suspending/promising missing in module worker" });
			return;
		}
		// (module (import "env" "suspend" (func (result i32))) (func (export "run") (result i32) call 0))
		const wasm = new Uint8Array([
			0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
			0x01,0x05,0x01,0x60,0x00,0x01,0x7f,
			0x02,0x0f,0x01,0x03,0x65,0x6e,0x76,0x07,0x73,0x75,0x73,0x70,0x65,0x6e,0x64,0x00,0x00,
			0x03,0x02,0x01,0x00,
			0x07,0x07,0x01,0x03,0x72,0x75,0x6e,0x00,0x01,
			0x0a,0x06,0x01,0x04,0x00,0x10,0x00,0x0b,
		]);
		const mod = await WebAssembly.compile(wasm);
		const suspending = new WebAssembly.Suspending(() => new Promise((r) => setTimeout(() => r(42), 5)));
		const inst = await WebAssembly.instantiate(mod, { env: { suspend: suspending } });
		const run = WebAssembly.promising(inst.exports.run);
		const val = await run();
		self.postMessage({ ok: val === 42, val });
	} catch (err) {
		self.postMessage({ ok: false, error: String(err?.stack || err) });
	}
};
`;

class CdpClient {
	constructor(ws) {
		this.ws = ws; this.nextId = 1; this.pending = new Map(); this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id && this.pending.has(msg.id)) {
				const p = this.pending.get(msg.id); this.pending.delete(msg.id);
				if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else p.resolve(msg.result);
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
	send(method, params = {}, timeoutMs = 20000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, timeoutMs);
			t.unref();
			this.pending.set(id, { resolve: (v) => { clearTimeout(t); resolve(v); }, reject: (e) => { clearTimeout(t); reject(e); } });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() { try { this.ws.close(); } catch {} }
}

async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((resolve, reject) => {
		const t = setTimeout(() => reject(new Error("WS open timeout")), 10000);
		t.unref();
		ws.addEventListener("open", () => { clearTimeout(t); resolve(); }, { once: true });
		ws.addEventListener("error", (e) => { clearTimeout(t); reject(new Error(`WS error: ${e.message ?? e}`)); }, { once: true });
	});
	return new CdpClient(ws);
}

// Create a test HTTP server wrapping a scratch copy of the bundle.
// In "worker" mode, intercepts /nsh/host.b3a98620a6.js with WORKER_HOST_JS and
// serves /p1-worker/kernel-worker.mjs; in "inline" mode, wraps output only for
// optional flood byte counting without changing execution thread.
async function startTestServer(bundleCopyDir, mode) {
	const { createBundleServer } = await import(pathToFileURL(path.join(bundleCopyDir, "bin/serve_browser.mjs")).href);
	const { server: baseServer, verified } = createBundleServer({ bundleRoot: bundleCopyDir, compression: true });
	const [baseHandler] = baseServer.listeners("request");

	const server = createServer((req, res) => {
		const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
		if (p === "/p1-worker/jspi-probe.mjs") {
			res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store" });
			res.end(JSPI_PROBE_WORKER_JS);
			return;
		}
		if (p === "/p1-worker/jspi-probe.html") {
			res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
			res.end("<!doctype html><meta charset=utf-8><script>window.__runJspiProbe = () => new Promise((res) => { const w = new Worker('/p1-worker/jspi-probe.mjs', { type: 'module' }); w.onmessage = (e) => { w.terminate(); res(e.data); }; w.onerror = (e) => { w.terminate(); res({ ok: false, error: e.message }); }; w.postMessage(0); });</script>");
			return;
		}
		if (mode === "worker" && p === "/p1-worker/kernel-worker.mjs") {
			res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store" });
			res.end(KERNEL_WORKER_JS);
			return;
		}
		if (mode === "worker" && p === "/nsh/host.b3a98620a6.js") {
			res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store", "vary": "Accept-Encoding" });
			res.end(WORKER_HOST_JS);
			return;
		}
		return baseHandler(req, res);
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	return { server, port: server.address().port, verified };
}

async function withChromePage(fn) {
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p14-chrome-"));
	const child = spawn(CHROME_BIN, [
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--window-size=1280,800", "--remote-debugging-port=0",
		`--user-data-dir=${path.join(tmpDir, "profile")}`,
		"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
	], { stdio: ["ignore", "pipe", "pipe"], detached: true });
	const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };
	let wsRes, wsRej, stderrBuf = "";
	const wsProm = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
	child.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/); if (m) wsRes(m[1]); });
	child.once("error", wsRej);
	child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (${c}/${s})`)));

	let browserCdp, pageCdp;
	try {
		const wsUrl = await wsProm;
		browserCdp = await connectWs(wsUrl);
		const { targetId } = await browserCdp.send("Target.createTarget", { url: "about:blank" });
		pageCdp = await connectWs(`ws://${new URL(wsUrl).host}/devtools/page/${targetId}`);
		await pageCdp.send("Page.enable");
		await pageCdp.send("Runtime.enable");
		const consoleErrors = [];
		const pageExceptions = [];
		pageCdp.on("Runtime.consoleAPICalled", (p) => {
			if (p.type === "error") consoleErrors.push((p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" "));
		});
		pageCdp.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.text ?? "exception"));
		return await fn(pageCdp, { consoleErrors, pageExceptions });
	} finally {
		pageCdp?.close(); browserCdp?.close(); killGroup("SIGTERM");
		await new Promise((r) => { const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 800); k.unref(); child.once("exit", () => { clearTimeout(k); r(); }); });
		try { child.stdout?.destroy(); child.stderr?.destroy(); child.unref(); } catch {}
		try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
	}
}

const INSTRUMENT_SCRIPT = `
	window.__p14 = {
		longtasks: [],
		rafGaps: [],
		rafRunning: false,
		lastRaf: null,
		keydownQueues: [],
		probeActive: false,
		probeChar: null,
		probeKeyDownAt: null,
		probeDomBase: 0,
		probeDomPaintAt: null,
		floodActive: false,
		floodFirstByteAt: null,
		floodTotalBytes: 0,
		floodLineCount: 0,
		floodHasReplacement: false,
		floodChunks: [],
		outTail: "",
	};
	try {
		new PerformanceObserver((list) => {
			for (const e of list.getEntries()) {
				window.__p14.longtasks.push(Number(e.duration.toFixed(2)));
			}
		}).observe({ type: "longtask", buffered: true });
	} catch {}
	window.__p14StartRaf = () => {
		window.__p14.rafGaps = [];
		window.__p14.lastRaf = null;
		window.__p14.rafRunning = true;
		const tick = (ts) => {
			if (!window.__p14.rafRunning) return;
			if (window.__p14.lastRaf !== null) window.__p14.rafGaps.push(Number((ts - window.__p14.lastRaf).toFixed(2)));
			window.__p14.lastRaf = ts;
			requestAnimationFrame(tick);
		};
		requestAnimationFrame(tick);
	};
	window.__p14StopRaf = () => { window.__p14.rafRunning = false; };
	window.__p14ResetLongtasks = () => { window.__p14.longtasks = []; window.__p14.keydownQueues = []; };

	const countCh = (s, ch) => { let n = 0; for (let i = 0; i < s.length; i++) if (s[i] === ch) n++; return n; };
	window.addEventListener("keydown", (e) => {
		const now = performance.now();
		if (typeof e.timeStamp === "number" && e.timeStamp > 0) {
			window.__p14.keydownQueues.push(Number(Math.max(0, now - e.timeStamp).toFixed(2)));
		}
		if (window.__p14.probeActive && window.__p14.probeKeyDownAt === null && e.key === window.__p14.probeChar) {
			window.__p14.probeKeyDownAt = now;
		}
	}, true);

	let moSet = false;
	const ensureMo = () => {
		if (moSet || !document.body) return;
		moSet = true;
		const check = () => {
			const p = window.__p14;
			if (!p.probeActive || p.probeKeyDownAt === null || p.probeDomPaintAt !== null) return;
			const txt = document.body.innerText || "";
			if (countCh(txt, p.probeChar) > p.probeDomBase) {
				requestAnimationFrame(() => {
					if (p.probeActive && p.probeDomPaintAt === null) p.probeDomPaintAt = performance.now();
				});
			}
		};
		new MutationObserver(check).observe(document.body, { childList: true, subtree: true, characterData: true });
	};
	document.addEventListener("DOMContentLoaded", ensureMo);
	setInterval(ensureMo, 50);

	// Track bytes reaching the terminal (works in both inline via TextDecoder hook and worker via __p1OnOutputBytes)
	const recordOutput = (bytesLen, text) => {
		const p = window.__p14;
		if (text) {
			p.outTail = (p.outTail + text).slice(-1024);
		}
		if (!p.floodActive) return;
		if (p.floodFirstByteAt === null && text.includes("FLOOD_START")) {
			p.floodFirstByteAt = performance.now();
		}
		if (p.floodFirstByteAt !== null) {
			p.floodTotalBytes += bytesLen;
			if (text.includes("\\uFFFD")) p.floodHasReplacement = true;
			p.floodChunks.push(text);
		}
	};
	window.__p1OnOutputBytes = (u8, text) => recordOutput(u8.length, text);
	const origDecode = TextDecoder.prototype.decode;
	TextDecoder.prototype.decode = function(input, opts) {
		const out = origDecode.call(this, input, opts);
		if (opts && opts.stream && input && input.byteLength > 0 && !window.__p14IsWorkerMode) {
			recordOutput(input.byteLength, out);
		}
		return out;
	};
`;

async function bootToShell(pageCdp, port, mode) {
	await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
		source: `window.__p14IsWorkerMode = ${mode === "worker"};\n${INSTRUMENT_SCRIPT}`,
	});
	const evalVal = async (expr) => (await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;
	const waitUntil = async (label, fn, ms = 30000) => {
		const dl = Date.now() + ms;
		while (Date.now() < dl) { const v = await fn(); if (v) return v; await new Promise((r) => setTimeout(r, 25)); }
		const tail = await evalVal("(document.body?.innerText || '').slice(-300)").catch(() => "");
		throw new Error(`Timeout waiting for ${label}; DOM_TAIL=${JSON.stringify(tail)}`);
	};
	const sendEnter = async () => {
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
	};
	const sendLine = async (text) => {
		await pageCdp.send("Input.insertText", { text });
		await sendEnter();
	};
	await pageCdp.send("Page.navigate", { url: `http://127.0.0.1:${port}/nsh/` });
	await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("document.body?.innerText || ''")));
	await sendEnter();
	await waitUntil("shell prompt", async () => /^#\s*$/m.test(await evalVal("document.body?.innerText || ''")));
	const navToPromptMs = Number((await evalVal("performance.now()")).toFixed(1));
	return { evalVal, waitUntil, sendEnter, sendLine, navToPromptMs };
}

async function runEchoProbes(pageCdp, evalVal, count, ch = "x") {
	const latencies = [];
	for (let i = 0; i < count; i++) {
		await evalVal(`(() => {
			const txt = document.body?.innerText || "";
			let n = 0; for (let j = 0; j < txt.length; j++) if (txt[j] === ${JSON.stringify(ch)}) n++;
			window.__p14.probeChar = ${JSON.stringify(ch)};
			window.__p14.probeDomBase = n;
			window.__p14.probeKeyDownAt = null;
			window.__p14.probeDomPaintAt = null;
			window.__p14.probeActive = true;
		})()`);
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: ch, code: `Key${ch.toUpperCase()}`, text: ch, unmodifiedText: ch });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, code: `Key${ch.toUpperCase()}` });
		const dl = Date.now() + 2000;
		let dt = null;
		while (Date.now() < dl) {
			const v = await evalVal("window.__p14.probeDomPaintAt !== null ? window.__p14.probeDomPaintAt - window.__p14.probeKeyDownAt : null");
			if (v !== null) { dt = Number(v.toFixed(2)); break; }
			await new Promise((r) => setTimeout(r, 8));
		}
		await evalVal("window.__p14.probeActive = false");
		if (dt !== null) latencies.push(dt);
		await new Promise((r) => setTimeout(r, 25));
	}
	// Clear line with Ctrl-U
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "u", code: "KeyU", modifiers: 2, text: "\x15", unmodifiedText: "u" });
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "u", code: "KeyU", modifiers: 2 });
	return latencies;
}

// ---- Workload A: Idle + Guest CPU busy loop (1 fresh profile) ----
async function runWorkloadA(port, mode) {
	return withChromePage(async (pageCdp, { consoleErrors, pageExceptions }) => {
		const { evalVal, waitUntil, sendLine, navToPromptMs } = await bootToShell(pageCdp, port, mode);
		await evalVal("window.__p14ResetLongtasks()");
		const idleLat = await runEchoProbes(pageCdp, evalVal, 20, "x");
		const idleQueues = await evalVal("window.__p14.keydownQueues.slice()");

		await sendLine("while :; do :; done & BP=$!; echo BUSY_ON=$BP");
		await waitUntil("BUSY_ON", async () => /BUSY_ON=\d+/.test(await evalVal("document.body?.innerText || ''")));
		await evalVal("window.__p14ResetLongtasks()");
		const busyLat = await runEchoProbes(pageCdp, evalVal, 20, "z");
		const busyQueues = await evalVal("window.__p14.keydownQueues.slice()");

		await sendLine(`kill $BP; wait $BP 2>/dev/null; ${POWEROFF_CMD}`);
		await waitUntil("clean halt", async () => (await evalVal("document.body?.innerText || ''")).includes("exited: halt (code 0)"));
		return {
			passed: idleLat.length === 20 && busyLat.length === 20 && consoleErrors.length === 0 && pageExceptions.length === 0,
			nav_to_prompt_ms: navToPromptMs,
			idle_latencies_ms: idleLat,
			busy_latencies_ms: busyLat,
			idle_keydown_queues_ms: idleQueues,
			busy_keydown_queues_ms: busyQueues,
			console_errors: consoleErrors.length,
			page_exceptions: pageExceptions.length,
		};
	});
}

// ---- Workload B: Continuous UTF-8 flood + mid-flood resize + Ctrl-C interrupt ----
async function runWorkloadB(port, mode) {
	return withChromePage(async (pageCdp, { consoleErrors, pageExceptions }) => {
		const { evalVal, waitUntil, sendLine } = await bootToShell(pageCdp, port, mode);
		await sendLine('printf "INIT_STTY=%s\\n" "$(/bin/stty size)"');
		const initDom = await waitUntil("INIT_STTY", async () => {
			const t = await evalVal("document.body?.innerText || ''");
			return /^INIT_STTY=\d+ \d+$/m.test(t) ? t : null;
		});
		const initStty = initDom.match(/^INIT_STTY=(\d+) (\d+)$/m).slice(1).map(Number);

		await evalVal("window.__p14ResetLongtasks(); window.__p14StartRaf()");
		const pad = "0123456789abcdef".repeat(6);
		await sendLine(`L="FLOOD_UTF8_$(printf '\\344\\270\\255\\346\\226\\207_\\360\\237\\230\\200')_${pad}"; while :; do printf "%s\\n" "$L"; done`);
		await waitUntil("flood streaming", async () => /FLOOD_UTF8_\s*中文/.test(await evalVal("document.body?.innerText || ''")));
		await new Promise((r) => setTimeout(r, 600));

		// Mid-flood viewport resize (1280x800 -> 800x480)
		await pageCdp.send("Emulation.setDeviceMetricsOverride", { width: 800, height: 480, deviceScaleFactor: 1, mobile: false });
		await new Promise((r) => setTimeout(r, 600));

		// Send real Ctrl-C (Control down -> Control+c -> Control up, matching test_nsh_ui_batch.mjs)
		const activeBefore = await evalVal("document.activeElement?.tagName + ':' + (document.activeElement?.className || '')");
		const tCtrlC = performance.now();
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Control", code: "ControlLeft", modifiers: 2, windowsVirtualKeyCode: 17, nativeVirtualKeyCode: 17 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "c", code: "KeyC", modifiers: 2, windowsVirtualKeyCode: 67, nativeVirtualKeyCode: 67 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "c", code: "KeyC", modifiers: 2, windowsVirtualKeyCode: 67, nativeVirtualKeyCode: 67 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Control", code: "ControlLeft", modifiers: 0, windowsVirtualKeyCode: 17, nativeVirtualKeyCode: 17 });
		try {
			await waitUntil("post-Ctrl-C shell prompt", async () => {
				const tail = await evalVal("window.__p14.outTail || ''");
				return /\^C[\s\S]*# $/.test(tail);
			}, 8000);
		} catch (err) {
			await evalVal("window.__p14StopRaf()").catch(() => {});
			const longtasks = await evalVal("window.__p14.longtasks").catch(() => []);
			const rafGaps = await evalVal("window.__p14.rafGaps").catch(() => []);
			const kdCount = await evalVal("window.__p14.keydownQueues.length").catch(() => -1);
			const outTail = await evalVal("window.__p14.outTail.slice(-200)").catch(() => "");
			console.error(`[p1.4-diag] ${mode} B failed active=${activeBefore} kdCount=${kdCount} outTail=${JSON.stringify(outTail)}`);
			return {
				passed: false,
				error: String(err?.message || err),
				ctrl_c_to_prompt_ms: null,
				init_stty: initStty,
				after_stty: null,
				resized_during_flood_ok: false,
				no_utf8_replacement: false,
				longtask_count: longtasks.length,
				longtask_max_ms: longtasks.length ? Math.max(...longtasks) : 0,
				longtask_total_ms: Number(longtasks.reduce((a, b) => a + b, 0).toFixed(2)),
				raf_gap_stats: stats(rafGaps),
				console_errors: consoleErrors.length,
				page_exceptions: pageExceptions.length,
			};
		}
		const ctrlCToPromptMs = Number((performance.now() - tCtrlC).toFixed(1));
		await evalVal("window.__p14StopRaf()");
		const longtasks = await evalVal("window.__p14.longtasks");
		const rafGaps = await evalVal("window.__p14.rafGaps");

		await sendLine('printf "AFTER_STTY=%s\\n" "$(/bin/stty size)"');
		const afterDom = await waitUntil("AFTER_STTY", async () => {
			const t = await evalVal("document.body?.innerText || ''");
			return /^AFTER_STTY=\d+ \d+$/m.test(t) ? t : null;
		});
		const afterStty = afterDom.match(/^AFTER_STTY=(\d+) (\d+)$/m).slice(1).map(Number);
		const resizedOk = afterStty[0] !== initStty[0] || afterStty[1] !== initStty[1];
		const noReplacement = !afterDom.includes("\uFFFD");

		await sendLine(POWEROFF_CMD);
		await waitUntil("clean halt", async () => (await evalVal("document.body?.innerText || ''")).includes("exited: halt (code 0)"));
		return {
			passed: resizedOk && noReplacement && consoleErrors.length === 0 && pageExceptions.length === 0,
			ctrl_c_to_prompt_ms: ctrlCToPromptMs,
			init_stty: initStty,
			after_stty: afterStty,
			resized_during_flood_ok: resizedOk,
			no_utf8_replacement: noReplacement,
			longtask_count: longtasks.length,
			longtask_max_ms: longtasks.length ? Math.max(...longtasks) : 0,
			longtask_total_ms: Number(longtasks.reduce((a, b) => a + b, 0).toFixed(2)),
			raf_gap_stats: stats(rafGaps),
			console_errors: consoleErrors.length,
			page_exceptions: pageExceptions.length,
		};
	});
}

// ---- Workload C: Uninterrupted ~5 MB multibyte UTF-8 flood (correctness + MB/s) ----
async function runWorkloadC(port, mode) {
	return withChromePage(async (pageCdp, { consoleErrors, pageExceptions }) => {
		const { evalVal, waitUntil, sendLine } = await bootToShell(pageCdp, port, mode);
		await evalVal("window.__p14ResetLongtasks(); window.__p14StartRaf(); window.__p14.floodActive = true;");
		// 5000 lines * ~1024 bytes (including multibyte UTF-8 中文 😀 emitted via octal escapes) = ~5.12 MB
		// Use printf %s placeholders so the echoed command never matches FLOOD_START or FLOOD_DONE_OK=5000.
		const pad = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28);
		const cmd = `B="U8_$(printf '\\344\\270\\255\\346\\226\\207_\\360\\237\\230\\200')_${pad}"; printf "%s_%s\\n" FLOOD START; i=0; while [ $i -lt 5000 ]; do printf "%s\\n" "$B"; i=$((i+1)); done; printf "%s=%d\\n" FLOOD_DONE_OK 5000`;
		await sendLine(cmd);
		await waitUntil("FLOOD_DONE_OK=5000", async () => /^FLOOD_DONE_OK=5000$/m.test(await evalVal("document.body?.innerText || ''")), 120000);
		const tSentinel = await evalVal("performance.now()");
		await evalVal("window.__p14StopRaf(); window.__p14.floodActive = false;");
		const floodMeta = await evalVal(`(() => {
			const p = window.__p14;
			const joined = p.floodChunks.join("");
			const startIdx = joined.indexOf("FLOOD_START");
			const endIdx = joined.indexOf("FLOOD_DONE_OK=5000");
			const slice = startIdx >= 0 && endIdx > startIdx ? joined.slice(startIdx, endIdx + "FLOOD_DONE_OK=5000".length) : "";
			const lineCount = (slice.match(/U8_中文_😀_/g) || []).length;
			return {
				first_byte_at: p.floodFirstByteAt,
				total_bytes: p.floodTotalBytes,
				has_replacement: p.floodHasReplacement,
				line_count: lineCount,
				slice_len_chars: slice.length,
				longtasks: p.longtasks,
				raf_gaps: p.rafGaps,
			};
		})()`);
		const streamSha = await evalVal(`(async () => {
			const joined = window.__p14.floodChunks.join("");
			const s = joined.indexOf("FLOOD_START");
			const e = joined.indexOf("FLOOD_DONE_OK=5000");
			const slice = s >= 0 && e > s ? joined.slice(s, e + "FLOOD_DONE_OK=5000".length) : "";
			const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(slice));
			return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
		})()`);

		await sendLine(POWEROFF_CMD);
		await waitUntil("clean halt", async () => (await evalVal("document.body?.innerText || ''")).includes("exited: halt (code 0)"));

		const durationMs = floodMeta.first_byte_at !== null ? Number((tSentinel - floodMeta.first_byte_at).toFixed(1)) : null;
		const throughputMBs = durationMs && durationMs > 0 ? Number(((floodMeta.total_bytes / (1024 * 1024)) / (durationMs / 1000)).toFixed(2)) : null;
		return {
			passed: floodMeta.line_count === 5000 && !floodMeta.has_replacement && floodMeta.total_bytes >= 5_000_000 && consoleErrors.length === 0 && pageExceptions.length === 0,
			flood_lines_received: floodMeta.line_count,
			flood_bytes_received: floodMeta.total_bytes,
			flood_stream_sha256: streamSha,
			no_utf8_replacement: !floodMeta.has_replacement,
			duration_ms: durationMs,
			throughput_mib_per_s: throughputMBs,
			longtask_count: floodMeta.longtasks.length,
			longtask_max_ms: floodMeta.longtasks.length ? Math.max(...floodMeta.longtasks) : 0,
			longtask_total_ms: Number(floodMeta.longtasks.reduce((a, b) => a + b, 0).toFixed(2)),
			raf_gap_stats: stats(floodMeta.raf_gaps),
			console_errors: consoleErrors.length,
			page_exceptions: pageExceptions.length,
		};
	});
}

// ---- Main ----
const scratchCopy = mkdtempSync(path.join(os.tmpdir(), "fbsd-p14-bundle-copy-"));
cpSync(SRC_BUNDLE, scratchCopy, { recursive: true });
const inlineSrv = await startTestServer(scratchCopy, "inline");
const workerSrv = await startTestServer(scratchCopy, "worker");

try {
	// Gate 0: Confirm JSPI works inside a Chrome ES module Worker.
	const jspiGate = await withChromePage(async (pageCdp) => {
		await pageCdp.send("Page.navigate", { url: `http://127.0.0.1:${workerSrv.port}/p1-worker/jspi-probe.html` });
		await new Promise((r) => setTimeout(r, 200));
		const r = await pageCdp.send("Runtime.evaluate", { expression: "window.__runJspiProbe()", returnByValue: true, awaitPromise: true });
		return r.result?.value;
	});
	console.error(`[p1.4] Gate 0 worker JSPI round-trip: ${JSON.stringify(jspiGate)}`);
	if (!jspiGate?.ok) {
		throw new Error(`JSPI does NOT work inside a Chrome module Worker: ${JSON.stringify(jspiGate)}`);
	}

	// Workload A: 10 interleaved ABAB pairs (inline, worker)
	const aInline = [], aWorker = [];
	for (let i = 1; i <= ABAB_PAIRS; i++) {
		aInline.push(await runWorkloadA(inlineSrv.port, "inline"));
		aWorker.push(await runWorkloadA(workerSrv.port, "worker"));
		console.error(`[p1.4] Workload A pair ${i}/${ABAB_PAIRS}: inline_ok=${aInline.at(-1).passed} worker_ok=${aWorker.at(-1).passed}`);
	}

	// Workload B: 10 interleaved ABAB pairs (inline, worker)
	const bInline = [], bWorker = [];
	for (let i = 1; i <= ABAB_PAIRS; i++) {
		bInline.push(await runWorkloadB(inlineSrv.port, "inline"));
		bWorker.push(await runWorkloadB(workerSrv.port, "worker"));
		console.error(`[p1.4] Workload B pair ${i}/${ABAB_PAIRS}: inline ctrlC=${bInline.at(-1).ctrl_c_to_prompt_ms}ms lt=${bInline.at(-1).longtask_count} | worker ctrlC=${bWorker.at(-1).ctrl_c_to_prompt_ms}ms lt=${bWorker.at(-1).longtask_count}`);
	}

	// Workload C: 1 uninterrupted ~5 MB multibyte UTF-8 flood per mode
	const cInline = await runWorkloadC(inlineSrv.port, "inline");
	const cWorker = await runWorkloadC(workerSrv.port, "worker");
	const cShaMatch = cInline.flood_stream_sha256 === cWorker.flood_stream_sha256;
	console.error(`[p1.4] Workload C 5MB flood: inline=${cInline.throughput_mib_per_s}MiB/s lt_total=${cInline.longtask_total_ms}ms | worker=${cWorker.throughput_mib_per_s}MiB/s lt_total=${cWorker.longtask_total_ms}ms sha_match=${cShaMatch}`);

	const summarizeA = (arr) => ({
		runs: arr.length,
		passed: arr.filter((r) => r.passed).length,
		nav_to_prompt_ms: stats(arr.map((r) => r.nav_to_prompt_ms)),
		idle_input_to_dom_raf_ms: stats(arr.flatMap((r) => r.idle_latencies_ms)),
		busy_input_to_dom_raf_ms: stats(arr.flatMap((r) => r.busy_latencies_ms)),
		idle_keydown_queue_ms: stats(arr.flatMap((r) => r.idle_keydown_queues_ms)),
		busy_keydown_queue_ms: stats(arr.flatMap((r) => r.busy_keydown_queues_ms)),
	});
	const summarizeB = (arr) => ({
		runs: arr.length,
		passed: arr.filter((r) => r.passed).length,
		resized_during_flood_passed: arr.filter((r) => r.resized_during_flood_ok).length,
		ctrl_c_to_prompt_ms: stats(arr.map((r) => r.ctrl_c_to_prompt_ms)),
		longtask_count: stats(arr.map((r) => r.longtask_count)),
		longtask_max_ms: stats(arr.map((r) => r.longtask_max_ms)),
		longtask_total_ms: stats(arr.map((r) => r.longtask_total_ms)),
		raf_gap_max_ms: stats(arr.map((r) => r.raf_gap_stats.max ?? 0)),
	});

	const report = {
		experiment: "p1_4_worker_vs_inline_nsh_responsiveness",
		experimental: true,
		harness_path: path.relative(path.resolve(HERE, "../.."), SELF),
		harness_sha256: sha256(readFileSync(SELF)),
		node_version: process.version,
		recorded_at: new Date().toISOString(),
		source_bundle: SRC_BUNDLE,
		wasm_sha256: inlineSrv.verified.wasmSha256,
		initrd_sha256: inlineSrv.verified.initrdSha256,
		gate0_worker_jspi_roundtrip: jspiGate,
		focus_and_ime_note: "NSH UI, focus, keyboard events, and IME remain 100% on the main thread in both inline and worker modes; only Kernel Wasm execution moves to the ES module Worker.",
		workload_a_idle_and_busy: { inline: summarizeA(aInline), worker: summarizeA(aWorker), raw: { inline: aInline, worker: aWorker } },
		workload_b_flood_resize_ctrlc: { inline: summarizeB(bInline), worker: summarizeB(bWorker), raw: { inline: bInline, worker: bWorker } },
		workload_c_5mb_utf8_flood: { inline: cInline, worker: cWorker, stream_sha256_match: cShaMatch },
		passed: jspiGate.ok &&
			aInline.every((r) => r.passed) && aWorker.every((r) => r.passed) &&
			bInline.every((r) => r.passed) && bWorker.every((r) => r.passed) &&
			cInline.passed && cWorker.passed && cShaMatch,
	};

	mkdirSync(path.dirname(OUT_JSON), { recursive: true });
	writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify({
		out_json: OUT_JSON,
		harness_sha256: report.harness_sha256,
		passed: report.passed,
		gate0_worker_jspi_roundtrip: jspiGate,
		workload_a: { inline: report.workload_a_idle_and_busy.inline, worker: report.workload_a_idle_and_busy.worker },
		workload_b: { inline: report.workload_b_flood_resize_ctrlc.inline, worker: report.workload_b_flood_resize_ctrlc.worker },
		workload_c: {
			inline: { bytes: cInline.flood_bytes_received, lines: cInline.flood_lines_received, mib_s: cInline.throughput_mib_per_s, lt_count: cInline.longtask_count, lt_max_ms: cInline.longtask_max_ms, lt_total_ms: cInline.longtask_total_ms, raf_max_ms: cInline.raf_gap_stats.max },
			worker: { bytes: cWorker.flood_bytes_received, lines: cWorker.flood_lines_received, mib_s: cWorker.throughput_mib_per_s, lt_count: cWorker.longtask_count, lt_max_ms: cWorker.longtask_max_ms, lt_total_ms: cWorker.longtask_total_ms, raf_max_ms: cWorker.raf_gap_stats.max },
			stream_sha256_match: cShaMatch,
		},
	}, null, 2));
	if (!report.passed) process.exit(1);
} finally {
	inlineSrv.server.closeAllConnections();
	workerSrv.server.closeAllConnections();
	await new Promise((r) => inlineSrv.server.close(r));
	await new Promise((r) => workerSrv.server.close(r));
	try { rmSync(scratchCopy, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
}
