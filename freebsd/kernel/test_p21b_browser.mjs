#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Full P2.1b Headless Chromium acceptance suite on the adopted interactive
// bundle (`3d859f82...` + `4cf80996...`) and audited package set (`sed`, `awk`, `flua`):
//   PB1: Zero-net + zero-disk default-off invariance
//   PB2: Same-origin `fetchRoutes` `/pkg/` (under unmodified `nsh/index.html` CSP)
//        + MIT IndexedDB `/data` (`fbsd-disk:data-v1`): install `sed awk flua`,
//        run all 3, clean poweroff, zero-net reload still runs all 3 + reads home file
//   PB3: Input-to-DOM+rAF latency during `fbsd-pkg install sed awk flua`, only samples taken
//        while an install runs, >= 30 from >= 3 installs (gate: p95 < 100 ms)
//   PB4: SHA-256 mismatch negative leaves nothing installed

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createPkgRouteHandler, sha256Hex } from "./pkg_server.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const pkgFilesDir = path.resolve(getArg("--pkg-files") ?? path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files"));
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p21b_browser_result.json"));
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const initrdBytes = readFileSync(path.join(bundleDir, "initrd.tar"));
const bundleNshDir = path.join(bundleDir, "nsh");
const wasmSha = sha256Hex(wasmBytes);
const initrdSha = sha256Hex(initrdBytes);

const TEST_HOST_JS = `// SPDX-License-Identifier: MIT
// P2.1b browser host adapter (same-origin fetchRoutes /pkg/ + MIT IndexedDB disk).
const OUTPUT_BATCH_MS = 4;
async function sha256Hex(bytes) {
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function fetchVerified(urlPath, expectedSha256, expectedBytes) {
	const res = await fetch(new URL(urlPath, location.href));
	if (!res.ok) throw new Error(urlPath + ": HTTP " + res.status);
	const buf = await res.arrayBuffer();
	if (typeof expectedBytes === "number" && buf.byteLength !== expectedBytes) throw new Error(urlPath + ": size mismatch");
	if ((await sha256Hex(buf)) !== expectedSha256) throw new Error(urlPath + ": sha256 mismatch");
	return new Uint8Array(buf);
}

const kernelModP = import("/js/core/kernel.ts");
async function preload() {
	const conf = await (await fetch("/candidate-boot.json")).json();
	const [kBytes, iBytes] = await Promise.all([
		fetchVerified("/kernel32.wasm", conf.kernel.sha256, conf.kernel.bytes),
		fetchVerified("/initrd.tar", conf.initrd.sha256, conf.initrd.bytes),
	]);
	return { conf, mod: await WebAssembly.compile(kBytes), initrdBytes: iBytes };
}
const preloadP = preload();

export async function createHost(player) {
	const { Kernel } = await kernelModP;
	const params = new URLSearchParams(location.search);
	let netStack = null;
	if (params.get("net") === "fetch") {
		const [{ NetStack }, { fetchRoutes }] = await Promise.all([
			import("/js/core/net.ts"),
			import("/js/core/net-fetch.ts"),
		]);
		const pkgBase = new URL("/pkg", location.origin).href;
		netStack = new NetStack({ backend: fetchRoutes(undefined, { "pkg.freebsd.local": pkgBase }) });
	}
	let disks = undefined;
	let releaseDisk = null;
	if (params.get("disk") === "1") {
		const { openFbsdDataDisk } = await import("/fbsd_idb_disk.mjs");
		const opened = await openFbsdDataDisk({ sizeBytes: 32 * 1024 * 1024 });
		if (opened.locked || !opened.disk) throw new Error("fbsd data disk locked");
		disks = [opened.disk];
		releaseDisk = opened.release;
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

	window.__p21b = {
		getRawOutput: () => rawOutput,
		getExit: () => exitInfo,
		sendRawInput: (str) => { if (kernel) kernel.sendInput(encoder.encode(str)); },
		measureInputToDomRaf: (ch) => new Promise((resolve, reject) => {
			if (!kernel) return reject(new Error("no kernel"));
			const t0 = performance.now();
			let done = false;
			const to = setTimeout(() => { if (!done) { done = true; obs.disconnect(); reject(new Error("echo timeout")); } }, 5000);
			const check = () => {
				if (done) return;
				if ((document.body ? document.body.innerText : "").includes(ch)) {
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
			disks,
			write: output,
			log: () => {},
		});
		if (size && size.cols > 0 && size.rows > 0) kernel.setConsoleSize(size.cols, size.rows);
		kernel.boot().then(async (r) => {
			clearTimeout(timer); pending += decoder.decode(); flush();
			if (releaseDisk) await releaseDisk();
			exitInfo = r;
			player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason });
			kernel = null;
		});
	}

	return {
		call(name, args) { if (name === "freebsd.boot") return (booting ??= boot(args)); throw new Error("no host fn " + name); },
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

function startAppServer() {
	const nshIndexHtml = readFileSync(path.join(bundleNshDir, "index.html"), "utf8");
	const hostJsName = (/host\.[0-9a-f]+\.js/.exec(nshIndexHtml) ?? ["host.js"])[0];
	const idbDiskJs = readFileSync(path.join(HERE, "fbsd_idb_disk.mjs"), "utf8");
	const pkgRoute = createPkgRouteHandler(pkgFilesDir, { mountPrefix: "/pkg/" });
	const strippedJsCache = new Map();

	return new Promise((resolve) => {
		const srv = createServer((req, res) => {
			if (pkgRoute.handle(req, res)) return;
			const p = new URL(req.url, "http://127.0.0.1").pathname;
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
			if (p === "/fbsd_idb_disk.mjs") { res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" }); res.end(idbDiskJs); return; }
			if (p === `/nsh/${hostJsName}`) { res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" }); res.end(TEST_HOST_JS); return; }
			if (p.startsWith("/js/core/") && p.endsWith(".ts")) {
				const rel = p.slice(4);
				const abs = path.join(REPO, "js", rel);
				if (!existsSync(abs)) { res.writeHead(404); res.end("not found"); return; }
				let js = strippedJsCache.get(rel);
				if (!js) { js = stripTypeScriptTypes(readFileSync(abs, "utf8"), { mode: "strip" }); strippedJsCache.set(rel, js); }
				res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" }); res.end(js); return;
			}
			if (p === "/nsh" || p === "/nsh/") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }); res.end(nshIndexHtml); return; }
			if (p.startsWith("/nsh/")) {
				const abs = path.join(bundleNshDir, p.slice(5));
				if (existsSync(abs)) { res.writeHead(200, { "Content-Type": MIME[path.extname(abs)] ?? "application/octet-stream" }); res.end(readFileSync(abs)); return; }
			}
			res.writeHead(404); res.end("not found\n");
		});
		srv.listen(0, "127.0.0.1", () => resolve({ server: srv, port: srv.address().port, pkgRoute }));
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

function quantile(arr, q) {
	const s = [...arr].sort((a, b) => a - b);
	if (!s.length) return null;
	return Number(s[Math.max(0, Math.min(s.length - 1, Math.ceil(q * s.length) - 1))].toFixed(2));
}

async function runChromePage(profileDir, url, fn, timeoutMs = 120000) {
	const child = spawn(CHROME_BIN, [
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--window-size=1280,800", "--remote-debugging-port=0",
		`--user-data-dir=${profileDir}`,
		"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
	], { stdio: ["ignore", "pipe", "pipe"], detached: true });
	const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };
	let stderrBuf = "", wsRes, wsRej;
	const wsUrlPromise = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
	child.stderr.on("data", (c) => { stderrBuf += c.toString("utf8"); const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/); if (m) wsRes(m[1]); });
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
			throw new Error(`Timeout waiting for ${label}. Tail:\n${String(await evalVal("window.__p21b ? window.__p21b.getRawOutput().slice(-800) : ''"))}`);
		};
		await waitUntil("init prompt", async () => /Enter full pathname of shell/.test(String(await evalVal("window.__p21b ? window.__p21b.getRawOutput() : ''"))));
		await new Promise((r) => setTimeout(r, 120));
		await evalVal("window.__p21b.sendRawInput('\\n')");
		await waitUntil("sh prompt", async () => /(?:^|\n)# (?=$|\r|\n|\[)/.test(String(await evalVal("window.__p21b.getRawOutput()"))));

		const runCmd = async (cmd, tag) => {
			await evalVal(`window.__p21b.sendRawInput(${JSON.stringify(`${cmd}; printf "__PB_${tag}_RC=%d__\\n" $?\n`)})`);
			const re = new RegExp(`(?:^|\\r|\\n)__PB_${tag}_RC=(\\d+)__(?:\\r|\\n|$)`);
			let rc = -1;
			await waitUntil(`cmd ${tag}`, async () => { const m = re.exec(String(await evalVal("window.__p21b.getRawOutput()"))); if (m) { rc = Number(m[1]); return true; } return false; });
			return rc;
		};

		const data = await fn({ evalVal, waitUntil, runCmd });
		await evalVal(`window.__p21b.sendRawInput('trap "" TERM; kill -TERM -1; wait; kill -USR2 1\\n')`);
		await waitUntil("clean exit", async () => Boolean(await evalVal("window.__p21b.getExit()")));
		return {
			data,
			rawOutput: String(await evalVal("window.__p21b.getRawOutput()")),
			exitInfo: await evalVal("window.__p21b.getExit()"),
			pageExceptions,
		};
	} finally {
		pageCdp?.close();
		browserCdp?.close();
		killGroup("SIGTERM");
		await new Promise((r) => setTimeout(r, 200));
		killGroup("SIGKILL");
	}
}

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p21b-browser-"));
const appSrv = await startAppServer();
const results = {
	runner: "p21b-browser-acceptance",
	bundle_dir: bundleDir,
	kernel32_sha256: wasmSha,
	initrd_sha256: initrdSha,
	checks: {},
};

try {
	// PB1: Zero-net + zero-disk default-off
	const pb1 = await runChromePage(path.join(tmpDir, "prof1"), `http://127.0.0.1:${appSrv.port}/nsh/`, async ({ runCmd }) => {
		await runCmd("/sbin/ifconfig -l", "IF");
		await runCmd("[ -e /dev/wd0 ] && echo HAS_WD0 || printf 'NO_%s\\n' WD0", "WD");
	});
	results.checks.PB1_browser_zero_net_zero_disk = {
		passed: pb1.exitInfo?.code === 0 && pb1.pageExceptions.length === 0 &&
			!/\bwn0\b/.test(pb1.rawOutput) && pb1.rawOutput.includes("NO_WD0"),
		exit: pb1.exitInfo,
		page_exceptions: pb1.pageExceptions,
	};

	// PB2: Same-origin fetchRoutes /pkg/ + IndexedDB /data install sed/awk/flua -> zero-net reload persists
	const prof2 = path.join(tmpDir, "prof2");
	const s1 = await runChromePage(prof2, `http://127.0.0.1:${appSrv.port}/nsh/?net=fetch&disk=1`, async ({ runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp", "ETC");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "NET");
		await runCmd("/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data", "FS");
		const rcInst = await runCmd("FBSD_PKG_REPO=http://pkg.freebsd.local /usr/bin/fbsd-pkg install sed awk flua", "INST");
		await runCmd("printf 'SED1=%s\\n' \"$(echo hello | /data/usr/local/bin/sed 's/hello/world/')\"", "S1");
		await runCmd("printf 'AWK1=%s\\n' \"$(/data/usr/local/bin/awk 'BEGIN{print 6*7}')\"", "A1");
		await runCmd("printf 'LUA1=%s\\n' \"$(/data/usr/local/bin/flua -e 'print(math.floor(2^10))')\"", "L1");
		await runCmd("/bin/mkdir -p /data/home && echo 'PB_HOME_OK' > /data/home/test.txt", "HM");
		return { rcInst };
	});
	const s2 = await runChromePage(prof2, `http://127.0.0.1:${appSrv.port}/nsh/?disk=1`, async ({ runCmd }) => {
		await runCmd("/sbin/fsck_ffs -p /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data", "MNT");
		await runCmd("printf 'SED2=%s\\n' \"$(echo hello | /data/usr/local/bin/sed 's/hello/world/')\"", "S2");
		await runCmd("printf 'AWK2=%s\\n' \"$(/data/usr/local/bin/awk 'BEGIN{print 6*7}')\"", "A2");
		await runCmd("printf 'LUA2=%s\\n' \"$(/data/usr/local/bin/flua -e 'print(math.floor(2^10))')\"", "L2");
		await runCmd("read l < /data/home/test.txt && echo \"$l\"", "RD");
	});
	results.checks.PB2_browser_fetchroutes_install_and_zero_net_reload_persist = {
		passed: s1.exitInfo?.code === 0 && s1.pageExceptions.length === 0 && s1.data.rcInst === 0 &&
			s1.rawOutput.includes("SED1=world") && s1.rawOutput.includes("AWK1=42") && s1.rawOutput.includes("LUA1=1024") &&
			s2.exitInfo?.code === 0 && s2.pageExceptions.length === 0 &&
			s2.rawOutput.includes("SED2=world") && s2.rawOutput.includes("AWK2=42") && s2.rawOutput.includes("LUA2=1024") &&
			s2.rawOutput.includes("PB_HOME_OK"),
		session1_exit: s1.exitInfo,
		session2_exit: s2.exitInfo,
	};

	// PB3: Input-to-DOM+rAF latency during `fbsd-pkg install sed awk flua` (gate: p95 < 100 ms).
	// Only samples taken while an install runs count: a probe counts if the
	// round's PB3_INST_<n> marker is not yet in the output when its echo has
	// rendered. At least PB3_MIN_INSTALLS installs and PB3_MIN_SAMPLES such
	// samples in all; idle typing would hide a stall in the p95.
	const PB3_MIN_INSTALLS = 3, PB3_MAX_INSTALLS = 8, PB3_MIN_SAMPLES = 30, PB3_PROBE_GAP_MS = 20, PB3_CLEAR_EVERY = 6;
	const prof3 = path.join(tmpDir, "prof3");
	const s3 = await runChromePage(prof3, `http://127.0.0.1:${appSrv.port}/nsh/?net=fetch&disk=1`, async ({ evalVal, waitUntil, runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp", "ETC");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "NET");
		await runCmd("/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data", "FS");
		const samples = [], installs = [];
		let probe = 0;
		for (let round = 1; round <= PB3_MAX_INSTALLS; round++) {
			if (round > PB3_MIN_INSTALLS && samples.length >= PB3_MIN_SAMPLES) break;
			if (round > 1) await runCmd("/bin/rm -rf /data/usr/local", `CLR${round}`);
			const marker = `PB3_INST_${round}`;
			const hasMarker = async () => String(await evalVal("window.__p21b.getRawOutput()")).includes(`${marker}_OK`);
			await evalVal(`window.__p21b.sendRawInput(${JSON.stringify(`(FBSD_PKG_REPO=http://pkg.freebsd.local /usr/bin/fbsd-pkg install sed awk flua && printf "\\n${marker}_%s\\n" OK) &\n`)})`);
			const t0 = Date.now();
			let inInstall = 0, onLine = 0;
			while (!(await hasMarker())) {
				const ms = Number((await evalVal(`window.__p21b.measureInputToDomRaf(${JSON.stringify(`_p${probe++}_`)})`)).toFixed(2));
				if (await hasMarker()) break;
				samples.push(ms);
				inInstall++;
				if (++onLine >= PB3_CLEAR_EVERY) { await evalVal("window.__p21b.sendRawInput('\\x15')"); onLine = 0; }
				await new Promise((r) => setTimeout(r, PB3_PROBE_GAP_MS));
				if (Date.now() - t0 > 60000) throw new Error(`${marker}: install did not finish in 60 s`);
			}
			await evalVal("window.__p21b.sendRawInput('\\x15\\n')");
			await waitUntil(`${marker}_OK`, hasMarker);
			installs.push({ round, samples: inInstall, ms: Date.now() - t0 });
		}
		return { samples, installs };
	});
	const p50 = quantile(s3.data.samples, 0.5);
	const p95 = quantile(s3.data.samples, 0.95);
	const p99 = quantile(s3.data.samples, 0.99);
	const max = s3.data.samples.length ? Math.max(...s3.data.samples) : null;
	results.checks.PB3_browser_input_latency_during_install = {
		passed: s3.exitInfo?.code === 0 && s3.pageExceptions.length === 0 &&
			s3.data.installs.length >= PB3_MIN_INSTALLS && s3.data.samples.length >= PB3_MIN_SAMPLES &&
			p95 !== null && p95 < 100,
		sampling: `only during an install, >= ${PB3_MIN_SAMPLES} samples from >= ${PB3_MIN_INSTALLS} installs`,
		installs: s3.data.installs,
		samples: s3.data.samples.length,
		p50_ms: p50,
		p95_ms: p95,
		p99_ms: p99,
		max_ms: max,
		samples_ms: s3.data.samples,
	};

	// PB4: Browser SHA-256 mismatch negative leaves nothing installed
	const prof4 = path.join(tmpDir, "prof4");
	appSrv.pkgRoute.corruptBytesFor.add("awk-15.2.0");
	const s4 = await runChromePage(prof4, `http://127.0.0.1:${appSrv.port}/nsh/?net=fetch&disk=1`, async ({ runCmd }) => {
		await runCmd("mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp", "ETC");
		await runCmd("/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2", "NET");
		await runCmd("/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data", "FS");
		const rcBad = await runCmd("FBSD_PKG_REPO=http://pkg.freebsd.local /usr/bin/fbsd-pkg install awk", "BAD");
		const rcClean = await runCmd("[ ! -e /data/usr/local/bin/awk ]", "CLN");
		return { rcBad, rcClean };
	});
	appSrv.pkgRoute.corruptBytesFor.delete("awk-15.2.0");
	results.checks.PB4_browser_sha256_mismatch_negative = {
		passed: s4.exitInfo?.code === 0 && s4.pageExceptions.length === 0 && s4.data.rcBad !== 0 && s4.data.rcClean === 0,
		rc_bad: s4.data.rcBad,
		rc_clean: s4.data.rcClean,
	};
} finally {
	appSrv.server.close();
	rmSync(tmpDir, { recursive: true, force: true });
}

results.passed = Object.values(results.checks).every((c) => c.passed);
writeFileSync(outPath, JSON.stringify(results, null, 2) + "\n");
console.log(JSON.stringify(results, null, 2));
if (!results.passed) process.exit(1);
