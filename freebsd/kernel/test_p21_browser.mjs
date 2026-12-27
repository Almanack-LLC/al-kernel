#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Tracked P2.1a Headless Chromium acceptance suite against an adopted
// FreeBSD/Wasm interactive release-candidate bundle:
//   B1: Zero-net default-off (wn0 absent, fetch fails, clean halt/0)
//   B2: Browser fetchRoutes() (5 MiB HTTP download under unmodified nsh/index.html CSP)
//   B3: Browser wispBackend() + clean-room MIT Wisp v1 test server (5 MiB HTTP, disconnect/reconnect)
//   B4: Input-to-DOM+rAF latency during 10 MiB Wisp download (gate: p95 < 100 ms)

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { attachWispUpgrade } from "./wisp_test_server.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p21_net_browser_result.json"));
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const initrdBytes = readFileSync(path.join(bundleDir, "initrd.tar"));
const bundleNshDir = path.join(bundleDir, "nsh");
const wasmSha = sha256(wasmBytes);
const initrdSha = sha256(initrdBytes);

function makePayload(sizeBytes) {
	const buf = Buffer.allocUnsafe(sizeBytes);
	for (let i = 0; i < sizeBytes; i++) buf[i] = (i * 31 + (i >> 8) * 17 + 0x5a) & 0xff;
	return buf;
}
const HELLO_BODY = Buffer.from("P2.1a-BROWSER-NET-OK\n");
const PAYLOAD_5M = makePayload(5 * 1024 * 1024);
const PAYLOAD_10M = makePayload(10 * 1024 * 1024);

function streamPayload(res, buf, chunkSize = 128 * 1024, delayMs = 25) {
	res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": buf.length });
	let off = 0;
	const pump = () => {
		if (res.destroyed) return;
		if (off >= buf.length) { res.end(); return; }
		const end = Math.min(off + chunkSize, buf.length);
		const ok = res.write(buf.subarray(off, end));
		off = end;
		if (off >= buf.length) { res.end(); return; }
		if (ok) setTimeout(pump, delayMs);
		else res.once("drain", () => setTimeout(pump, delayMs));
	};
	pump();
}

function startPayloadServer() {
	const dlStats = { active10m: false };
	return new Promise((resolve) => {
		const srv = createServer((req, res) => {
			if (req.url === "/hello.txt") {
				res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": HELLO_BODY.length });
				res.end(HELLO_BODY);
			} else if (req.url === "/payload-5m.bin") {
				res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": PAYLOAD_5M.length });
				res.end(PAYLOAD_5M);
			} else if (req.url === "/payload-10m.bin") {
				dlStats.active10m = true;
				res.on("close", () => { dlStats.active10m = false; });
				res.on("finish", () => { dlStats.active10m = false; });
				streamPayload(res, PAYLOAD_10M, 128 * 1024, 25);
			} else if (req.url === "/drop-mid.bin") {
				res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": 2 * 1024 * 1024 });
				res.write(PAYLOAD_5M.subarray(0, 128 * 1024), () => {
					setTimeout(() => req.socket.destroy(), 30);
				});
			} else {
				res.writeHead(404);
				res.end("not found\n");
			}
		});
		srv.listen(0, "127.0.0.1", () => resolve({ server: srv, port: srv.address().port, dlStats }));
	});
}

const TEST_NSH_HOST_JS = `// SPDX-License-Identifier: MIT
// Test-only browser host adapter for P2.1a opt-in ?net=fetch|wisp acceptance.
const OUTPUT_BATCH_MS = 4;
async function sha256Hex(bytes) {
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function fetchVerified(urlPath, expectedSha256, expectedBytes) {
	const res = await fetch(new URL(urlPath, location.href));
	if (!res.ok) throw new Error(urlPath + ": HTTP " + res.status);
	const buf = await res.arrayBuffer();
	if (typeof expectedBytes === "number" && buf.byteLength !== expectedBytes) {
		throw new Error(urlPath + ": size " + buf.byteLength + ", expected " + expectedBytes);
	}
	const got = await sha256Hex(buf);
	if (got !== expectedSha256) throw new Error(urlPath + ": sha256 mismatch");
	return new Uint8Array(buf);
}

const kernelModP = import("/js/core/kernel.ts");
async function preload() {
	const conf = await (await fetch("/candidate-boot.json")).json();
	const [kBytes, iBytes] = await Promise.all([
		fetchVerified("/kernel32.wasm", conf.kernel.sha256, conf.kernel.bytes),
		fetchVerified("/initrd.tar", conf.initrd.sha256, conf.initrd.bytes),
	]);
	const mod = await WebAssembly.compile(kBytes);
	return { conf, mod, initrdBytes: iBytes };
}
const preloadP = preload();

export async function createHost(player) {
	const { Kernel } = await kernelModP;
	const params = new URLSearchParams(location.search);
	const netMode = params.get("net") || "none";
	let netStack = null;
	if (netMode === "fetch") {
		const fetchBase = params.get("fetchBase");
		const [{ NetStack }, { fetchRoutes }] = await Promise.all([
			import("/js/core/net.ts"),
			import("/js/core/net-fetch.ts"),
		]);
		netStack = new NetStack({ backend: fetchRoutes(undefined, { "pkg.p21.local": fetchBase }) });
	} else if (netMode === "wisp") {
		const wispUrl = params.get("wispUrl");
		const [{ NetStack }, { wispBackend }] = await Promise.all([
			import("/js/core/net.ts"),
			import("/js/core/net-wisp.ts"),
		]);
		netStack = new NetStack({ backend: wispBackend(wispUrl) });
	}

	let kernel = null, booting = null, size = null, rawOutput = "", exitInfo = null;
	const decoder = new TextDecoder(), encoder = new TextEncoder();
	let pending = "", timer = 0;
	const flush = () => { timer = 0; if (pending) player.hostEvent("freebsd.output", { data: pending }); pending = ""; };
	const output = (bytes) => {
		const s = decoder.decode(bytes, { stream: true });
		rawOutput += s; pending += s;
		timer ||= setTimeout(flush, OUTPUT_BATCH_MS);
	};

	window.__p21 = {
		getRawOutput: () => rawOutput,
		getExit: () => exitInfo,
		getNetStats: () => netStack ? { ...netStack.stats } : null,
		sendRawInput: (str) => { if (kernel) kernel.sendInput(encoder.encode(str)); },
		measureInputToDomRaf: (ch) => new Promise((resolve, reject) => {
			if (!kernel) return reject(new Error("no kernel"));
			const t0 = performance.now();
			let done = false;
			const to = setTimeout(() => { if (!done) { done = true; obs.disconnect(); reject(new Error("echo timeout for " + ch)); } }, 5000);
			const check = () => {
				if (done) return;
				const txt = document.body ? document.body.innerText : "";
				if (txt.includes(ch)) {
					done = true; clearTimeout(to); obs.disconnect();
					requestAnimationFrame(() => resolve(performance.now() - t0));
				}
			};
			const obs = new MutationObserver(check);
			obs.observe(document.body, { childList: true, subtree: true, characterData: true });
			kernel.sendInput(encoder.encode(ch));
			check();
		}),
	};

	async function boot({ cols, rows }) {
		size = { cols, rows };
		const { conf, mod, initrdBytes } = await preloadP;
		kernel = new Kernel({
			module: mod,
			memoryMiB: conf.memoryMiB ?? 256,
			cmdline: conf.cmdline ?? "-s vfs.root.mountfrom=tarfs:/dev/md0",
			initrd: initrdBytes,
			cpus: 1,
			jit: false,
			net: netStack ?? undefined,
			write: output,
			log: () => {},
		});
		if (size && size.cols > 0 && size.rows > 0) kernel.setConsoleSize(size.cols, size.rows);
		kernel.boot().then((r) => {
			clearTimeout(timer); pending += decoder.decode(); flush();
			exitInfo = r;
			player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason });
			kernel = null;
		});
	}

	return {
		call(name, args) { if (name === "freebsd.boot") return (booting ??= boot(args)); throw new Error("no host function " + name); },
		post(name, args) {
			if (name === "freebsd.input" && kernel && typeof args?.data === "string") kernel.sendInput(encoder.encode(args.data));
			else if (name === "freebsd.resize" && args?.cols > 0 && args?.rows > 0) { size = { cols: args.cols, rows: args.rows }; kernel?.setConsoleSize(size.cols, size.rows); }
		},
	};
}
`;

const MIME = {
	".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
	".mjs": "application/javascript; charset=utf-8", ".ts": "application/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".wasm": "application/wasm",
	".json": "application/json; charset=utf-8", ".tar": "application/octet-stream",
};

function startAppServer(payloadPort) {
	const nshIndexHtml = readFileSync(path.join(bundleNshDir, "index.html"), "utf8");
	const hostJsName = (/host\.[0-9a-f]+\.js/.exec(nshIndexHtml) ?? ["host.js"])[0];
	const strippedJsCache = new Map();

	return new Promise((resolve) => {
		const srv = createServer((req, res) => {
			const p = new URL(req.url, "http://127.0.0.1").pathname;
			if (p === "/pkg/hello.txt") { res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": HELLO_BODY.length }); res.end(HELLO_BODY); return; }
			if (p === "/pkg/payload-5m.bin") { res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": PAYLOAD_5M.length }); res.end(PAYLOAD_5M); return; }
			if (p === "/candidate-boot.json") {
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(JSON.stringify({
					memoryMiB: 256,
					cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
					kernel: { sha256: wasmSha, bytes: wasmBytes.length },
					initrd: { sha256: initrdSha, bytes: initrdBytes.length },
				}));
				return;
			}
			if (p === "/kernel32.wasm") { res.writeHead(200, { "Content-Type": "application/wasm", "Content-Length": wasmBytes.length }); res.end(wasmBytes); return; }
			if (p === "/initrd.tar") { res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": initrdBytes.length }); res.end(initrdBytes); return; }
			if (p === `/nsh/${hostJsName}`) { res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" }); res.end(TEST_NSH_HOST_JS); return; }
			if (p.startsWith("/js/core/") && p.endsWith(".ts")) {
				const rel = p.slice(4);
				const abs = path.join(REPO, "js", rel);
				if (!existsSync(abs)) { res.writeHead(404); res.end("not found"); return; }
				let js = strippedJsCache.get(rel);
				if (!js) { js = stripTypeScriptTypes(readFileSync(abs, "utf8"), { mode: "strip" }); strippedJsCache.set(rel, js); }
				res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
				res.end(js);
				return;
			}
			if (p === "/nsh" || p === "/nsh/") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }); res.end(nshIndexHtml); return; }
			if (p.startsWith("/nsh/")) {
				const abs = path.join(bundleNshDir, p.slice(5));
				if (existsSync(abs)) { res.writeHead(200, { "Content-Type": MIME[path.extname(abs)] ?? "application/octet-stream" }); res.end(readFileSync(abs)); return; }
			}
			res.writeHead(404); res.end("not found\n");
		});
		srv.listen(0, "127.0.0.1", () => {
			const wisp = attachWispUpgrade(srv, { hostMap: { "wisp.p21.local": "127.0.0.1" }, allowPorts: new Set([payloadPort]) });
			const port = srv.address().port;
			resolve({ server: srv, port, wisp, wispUrl: `ws://127.0.0.1:${port}/wisp/` });
		});
	});
}

class CdpClient {
	constructor(ws) {
		this.ws = ws; this.nextId = 1; this.pending = new Map(); this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id) {
				const p = this.pending.get(msg.id);
				if (p) { this.pending.delete(msg.id); msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result); }
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
	send(method, params = {}, timeoutMs = 15000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, timeoutMs);
			this.pending.set(id, { resolve: (v) => { clearTimeout(t); resolve(v); }, reject: (e) => { clearTimeout(t); reject(e); } });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() { try { this.ws.close(); } catch {} }
}

async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((res, rej) => { ws.addEventListener("open", res, { once: true }); ws.addEventListener("error", rej, { once: true }); });
	return new CdpClient(ws);
}

function parseWasmNetShutdownStats(output) {
	const m = /wasm_net:\s*tx=(\d+)\s+rx=(\d+)\s+drops=(\d+)\s+errors=(\d+)\s+mbuf_cur=(\d+)\s+pack_cur=(\d+)\s+clust_cur=(\d+)/.exec(output);
	if (!m) return null;
	return { tx: Number(m[1]), rx: Number(m[2]), drops: Number(m[3]), errors: Number(m[4]), mbuf_cur: Number(m[5]), pack_cur: Number(m[6]), clust_cur: Number(m[7]) };
}

function quantile(arr, q) {
	const s = [...arr].sort((a, b) => a - b);
	if (!s.length) return null;
	return Number(s[Math.max(0, Math.min(s.length - 1, Math.ceil(q * s.length) - 1))].toFixed(2));
}

async function runChromeSession(url, fn, timeoutMs = 90000) {
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p21-chrome-"));
	const child = spawn(CHROME_BIN, [
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--window-size=1280,800", "--remote-debugging-port=0",
		`--user-data-dir=${path.join(tmpDir, "profile")}`,
		"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
	], { stdio: ["ignore", "pipe", "pipe"], detached: true });
	const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };
	let stderrBuf = "", wsRes, wsRej;
	const wsUrlPromise = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
	child.stderr.on("data", (chunk) => { stderrBuf += chunk.toString("utf8"); const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/); if (m) wsRes(m[1]); });
	child.once("error", wsRej);
	child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (${c}/${s})`)));

	let browserCdp = null, pageCdp = null;
	const pageExceptions = [];
	const deadline = Date.now() + timeoutMs;
	try {
		const browserWsUrl = await Promise.race([wsUrlPromise, new Promise((_, rej) => setTimeout(() => rej(new Error("DevTools timeout")), 15000))]);
		browserCdp = await connectWs(browserWsUrl);
		const { targetInfos } = await browserCdp.send("Target.getTargets");
		const pageTarget = targetInfos.find((t) => t.type === "page");
		const hostPort = browserWsUrl.match(/^ws:\/\/([^/]+)/)[1];
		pageCdp = await connectWs(`ws://${hostPort}/devtools/page/${pageTarget.targetId}`);
		await pageCdp.send("Page.enable");
		await pageCdp.send("Runtime.enable");
		pageCdp.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.text ?? "exception"));
		await pageCdp.send("Page.navigate", { url });

		const evalVal = async (expr) => (await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true }, 20000)).result?.value;
		const waitUntil = async (label, pred, pollMs = 80) => {
			while (Date.now() < deadline) { const v = await pred(); if (v) return v; await new Promise((r) => setTimeout(r, pollMs)); }
			const tail = String(await evalVal("window.__p21 ? window.__p21.getRawOutput().slice(-1000) : ''")).trim();
			throw new Error(`Timeout waiting for ${label}. Output tail:\n${tail}`);
		};
		await waitUntil("init prompt", async () => /Enter full pathname of shell/.test(String(await evalVal("window.__p21 ? window.__p21.getRawOutput() : ''"))));
		await new Promise((r) => setTimeout(r, 120));
		await evalVal("window.__p21.sendRawInput('\\n')");
		await waitUntil("sh prompt", async () => /(?:^|\n)# (?=$|\r|\n|\[)/.test(String(await evalVal("window.__p21.getRawOutput()"))));

		const runCmd = async (cmd, tag) => {
			await evalVal(`window.__p21.sendRawInput(${JSON.stringify(`${cmd}; printf "__B_${tag}_RC=%d__\\n" $?\n`)})`);
			const re = new RegExp(`(?:^|\\r|\\n)__B_${tag}_RC=(\\d+)__(?:\\r|\\n|$)`);
			let rc = -1;
			await waitUntil(`cmd ${tag}`, async () => { const m = re.exec(String(await evalVal("window.__p21.getRawOutput()"))); if (m) { rc = Number(m[1]); return true; } return false; });
			return rc;
		};

		const data = await fn({ evalVal, waitUntil, runCmd });
		await evalVal(`window.__p21.sendRawInput('trap "" TERM; kill -TERM -1; wait; kill -USR2 1\\n')`);
		await waitUntil("clean exit", async () => Boolean(await evalVal("window.__p21.getExit()")));
		return {
			data,
			rawOutput: String(await evalVal("window.__p21.getRawOutput()")),
			exitInfo: await evalVal("window.__p21.getExit()"),
			netStats: await evalVal("window.__p21.getNetStats()"),
			pageExceptions,
		};
	} finally {
		pageCdp?.close();
		browserCdp?.close();
		killGroup("SIGTERM");
		await new Promise((r) => setTimeout(r, 200));
		killGroup("SIGKILL");
		rmSync(tmpDir, { recursive: true, force: true });
	}
}

const payloadSrv = await startPayloadServer();
const appSrv = await startAppServer(payloadSrv.port);
const results = {
	runner: "p21a-browser-net-acceptance",
	bundle_dir: bundleDir,
	kernel32_sha256: wasmSha,
	initrd_sha256: initrdSha,
	checks: {},
};

try {
	const b1 = await runChromeSession(`http://127.0.0.1:${appSrv.port}/nsh/`, async ({ runCmd }) => {
		const rcIf = await runCmd("/sbin/ifconfig -l", "IF");
		const rcFetch = await runCmd("/usr/bin/fetch -o /dev/null http://10.0.2.2:80/", "F0");
		return { rcIf, rcFetch };
	});
	const b1HasWn0 = /\bwn0\b/.test(b1.rawOutput);
	results.checks.B1_browser_zero_net_default_off = {
		passed: b1.exitInfo?.code === 0 && b1.pageExceptions.length === 0 && !b1HasWn0 && b1.data.rcFetch !== 0,
		exit: b1.exitInfo, has_wn0: b1HasWn0, fetch_rc: b1.data.rcFetch, page_exceptions: b1.pageExceptions,
	};

	const fetchUrl = `http://127.0.0.1:${appSrv.port}/nsh/?net=fetch&fetchBase=${encodeURIComponent(`http://127.0.0.1:${appSrv.port}/pkg`)}`;
	const b2 = await runChromeSession(fetchUrl, async ({ runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp", "MNT");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "UP");
		const rcHello = await runCmd("/usr/bin/fetch -o /tmp/h.txt http://pkg.p21.local/hello.txt && read h < /tmp/h.txt && echo \"$h\"", "HELLO");
		const rc5m = await runCmd("/usr/bin/fetch -q -o /dev/null http://pkg.p21.local/payload-5m.bin", "5M");
		return { rcHello, rc5m };
	});
	const b2Stats = parseWasmNetShutdownStats(b2.rawOutput);
	results.checks.B2_browser_fetch_routes_5m = {
		passed: b2.exitInfo?.code === 0 && b2.pageExceptions.length === 0 && b2.data.rcHello === 0 && b2.data.rc5m === 0 &&
			b2.rawOutput.includes("P2.1a-BROWSER-NET-OK") && b2Stats !== null && b2Stats.drops === 0 && b2Stats.errors === 0,
		wasm_net_stats: b2Stats, netstack_stats: b2.netStats, page_exceptions: b2.pageExceptions,
	};

	const wispPageUrl = `http://127.0.0.1:${appSrv.port}/nsh/?net=wisp&wispUrl=${encodeURIComponent(appSrv.wispUrl)}`;
	const b3 = await runChromeSession(wispPageUrl, async ({ runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp", "MNT");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "UP");
		const rcHello = await runCmd(`/usr/bin/fetch -o /tmp/h.txt http://wisp.p21.local:${payloadSrv.port}/hello.txt && read h < /tmp/h.txt && echo "$h"`, "HELLO");
		const rc5m = await runCmd(`/usr/bin/fetch -q -o /dev/null http://wisp.p21.local:${payloadSrv.port}/payload-5m.bin`, "5M");
		const rcDrop = await runCmd(`/usr/bin/fetch -o /tmp/drop.bin http://wisp.p21.local:${payloadSrv.port}/drop-mid.bin`, "DROP");
		const rcReconn = await runCmd(`/usr/bin/fetch -o /tmp/h2.txt http://wisp.p21.local:${payloadSrv.port}/hello.txt && read h < /tmp/h2.txt && echo "$h"`, "RECONN");
		return { rcHello, rc5m, rcDrop, rcReconn };
	});
	const b3Stats = parseWasmNetShutdownStats(b3.rawOutput);
	const b3Hello = (b3.rawOutput.match(/P2\.1a-BROWSER-NET-OK/g) ?? []).length;
	results.checks.B3_browser_wisp_v1_5m_disconnect = {
		passed: b3.exitInfo?.code === 0 && b3.pageExceptions.length === 0 &&
			b3.data.rcHello === 0 && b3.data.rc5m === 0 && b3.data.rcDrop !== 0 && b3.data.rcReconn === 0 &&
			b3Hello >= 2 && b3Stats !== null && b3Stats.drops === 0 && b3Stats.errors === 0,
		wasm_net_stats: b3Stats, netstack_stats: b3.netStats, wisp_server_stats: { ...appSrv.wisp.stats }, page_exceptions: b3.pageExceptions,
	};

	const b4 = await runChromeSession(wispPageUrl, async ({ evalVal, waitUntil, runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf", "MNT");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "UP");
		await evalVal(`window.__p21.sendRawInput(${JSON.stringify(`(/usr/bin/fetch -q -o /dev/null http://wisp.p21.local:${payloadSrv.port}/payload-10m.bin && printf "\\nDL10M_%s\\n" OK) &\n`)})`);
		await waitUntil("10m download active", async () => payloadSrv.dlStats.active10m, 30);

		const samples = [], activeSamples = [];
		const probes = ["Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "A", "S", "D", "F", "G", "H", "J", "K", "L", "Z"];
		for (const ch of probes) {
			const token = `_${ch}${samples.length}_`;
			const wasActive = payloadSrv.dlStats.active10m;
			const ms = Number((await evalVal(`window.__p21.measureInputToDomRaf(${JSON.stringify(token)})`)).toFixed(2));
			samples.push(ms);
			if (wasActive) activeSamples.push(ms);
			await new Promise((r) => setTimeout(r, 90));
		}
		await evalVal("window.__p21.sendRawInput('\\x15\\n')");
		await waitUntil("DL10M_OK", async () => String(await evalVal("window.__p21.getRawOutput()")).includes("DL10M_OK"));
		return { samples, activeSamples };
	}, 120000);
	const b4Stats = parseWasmNetShutdownStats(b4.rawOutput);
	const p50 = quantile(b4.data.activeSamples, 0.5);
	const p95 = quantile(b4.data.activeSamples, 0.95);
	const maxMs = b4.data.activeSamples.length ? Math.max(...b4.data.activeSamples) : null;
	results.checks.B4_input_latency_during_10m_download = {
		passed: b4.exitInfo?.code === 0 && b4.pageExceptions.length === 0 &&
			b4.data.activeSamples.length >= 8 && p95 !== null && p95 < 100 &&
			b4Stats !== null && b4Stats.drops === 0 && b4Stats.errors === 0,
		active_sample_count: b4.data.activeSamples.length,
		active_p50_ms: p50,
		active_p95_ms: p95,
		active_max_ms: maxMs,
		active_samples_ms: b4.data.activeSamples,
		wasm_net_stats: b4Stats,
		page_exceptions: b4.pageExceptions,
	};
} finally {
	appSrv.wisp.close();
	appSrv.server.close();
	payloadSrv.server.close();
}

results.passed = Object.values(results.checks).every((c) => c.passed);
writeFileSync(outPath, JSON.stringify(results, null, 2) + "\n");
console.log(JSON.stringify(results, null, 2));
if (!results.passed) process.exit(1);
