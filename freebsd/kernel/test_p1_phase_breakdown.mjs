#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1.1 Startup Phase Breakdown & Shutdown Measurement (Measurement Only).
//
// Strictly consumes host_contract.json launch_parameters (cmdline, memory_mib,
// cpus, jit, initrd) from frozen release bundles without modifying any bundle,
// PIN, runtime, or kernel file.
//
// Measures per-phase p50 / p95 on both minimal and interactive profiles:
//   - Node (10 fresh processes/profile):
//       launch_overhead, read_files, verify_sha256, compile, instantiate,
//       sysinit_to_init, init_to_prompt, first_cmd_echo, shutdown
//   - Headless Chromium + NSH (10 fresh profiles/profile for br, 10 for identity,
//     plus 5 warm-cache br runs reusing one profile):
//       nav_to_fetch (HTML/JS/NSH init), fetch_br / fetch_identity, verify_sha256,
//       compile, instantiate, sysinit_to_init, init_to_prompt, first_cmd_echo,
//       shutdown, plus exact phase-sum reconciliation against nav_to_prompt.
//
// Usage:
//   node freebsd/kernel/test_p1_phase_breakdown.mjs [--runs 10] [--out PATH]

import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const OUT = path.join(HERE, "out");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function quantile(sorted, q) {
	if (!sorted.length) return null;
	const idx = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * q));
	return Number(sorted[idx].toFixed(2));
}

function summarize(arr) {
	const v = arr.filter((x) => typeof x === "number" && Number.isFinite(x)).sort((a, b) => a - b);
	if (!v.length) return { count: 0, min: null, p50: null, p95: null, max: null, mean: null };
	const mean = v.reduce((a, b) => a + b, 0) / v.length;
	return {
		count: v.length,
		min: Number(v[0].toFixed(2)),
		p50: quantile(v, 0.5),
		p95: quantile(v, 0.95),
		max: Number(v[v.length - 1].toFixed(2)),
		mean: Number(mean.toFixed(2)),
	};
}

// ============================================================================
// Worker mode: single fresh Node process (`--worker-node`)
// ============================================================================
if (process.argv.includes("--worker-node")) {
	const bundleDir = path.resolve(getArg("--bundle"));
	const tEntry = performance.now();
	const hc = JSON.parse(readFileSync(path.join(bundleDir, "host_contract.json"), "utf8"));
	const lp = hc.launch_parameters;

	const tRead0 = performance.now();
	const wasmBytes = readFileSync(path.join(bundleDir, hc.artifacts.kernel.file));
	const initrdBytes = readFileSync(path.join(bundleDir, lp.initrd_preopen.host_artifact_file));
	const readMs = performance.now() - tRead0;

	const tVer0 = performance.now();
	const wasmSha = sha256Hex(wasmBytes);
	const initrdSha = sha256Hex(initrdBytes);
	if (wasmSha !== hc.artifacts.kernel.sha256 || initrdSha !== hc.artifacts.initrd.sha256) {
		throw new Error("artifact sha mismatch");
	}
	const verifyMs = performance.now() - tVer0;

	const tComp0 = performance.now();
	const mod = await WebAssembly.compile(wasmBytes);
	const compileMs = performance.now() - tComp0;

	const { Kernel } = await import(pathToFileURL(path.join(bundleDir, "js/core/kernel.ts")).href);
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let out = "";
	let stage = "boot";
	let tBootStart = null;
	let tInitPrompt = null;
	let tInitEnter = null;
	let tShellPrompt = null;
	let tCmdSend = null;
	let tCmdEcho = null;
	let tShutSend = null;

	const tInst0 = performance.now();
	const k = new Kernel({
		module: mod,
		memoryMiB: typeof lp.memory_mib === "number" ? lp.memory_mib : lp.memory_mib.tested_profile,
		cmdline: lp.cmdline,
		initrd: new Uint8Array(initrdBytes),
		cpus: lp.cpus,
		jit: lp.jit,
		write: (chunk) => {
			const now = performance.now();
			out += dec.decode(chunk, { stream: true });
			if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out)) {
				tInitPrompt = now;
				stage = "init";
				tInitEnter = performance.now();
				k.sendInput(enc.encode("\n"));
			} else if (stage === "init" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(out)) {
				tShellPrompt = now;
				stage = "cmd";
				tCmdSend = performance.now();
				k.sendInput(enc.encode('printf "E=%s\\n" "$(/usr/bin/uname -s)"\n'));
			} else if (stage === "cmd" && /^E=FreeBSD\r?$/m.test(out)) {
				tCmdEcho = now;
				stage = "shutdown";
				tShutSend = performance.now();
				k.sendInput(enc.encode('trap "" TERM; kill -TERM -1; wait; kill -USR2 1\n'));
			}
		},
		log: () => {},
	});
	const instantiateSetupMs = performance.now() - tInst0;
	k.setConsoleSize(160, 34);

	tBootStart = performance.now();
	const timer = setTimeout(() => k.stop({ reason: "timeout" }), 25000);
	const ex = await k.boot();
	clearTimeout(timer);
	const tExit = performance.now();

	const ok = ex.kind === "halt" && ex.code === 0 && /All buffers synced\./.test(out) && tCmdEcho !== null;
	process.stdout.write(
		JSON.stringify({
			ok,
			t_entry_ms: tEntry,
			read_ms: readMs,
			verify_ms: verifyMs,
			compile_ms: compileMs,
			instantiate_ms: instantiateSetupMs,
			sysinit_to_init_ms: tInitPrompt !== null ? tInitPrompt - tBootStart : null,
			init_to_prompt_ms: tShellPrompt !== null && tInitEnter !== null ? tShellPrompt - tInitEnter : null,
			first_cmd_echo_ms: tCmdEcho !== null && tCmdSend !== null ? tCmdEcho - tCmdSend : null,
			shutdown_ms: tShutSend !== null ? tExit - tShutSend : null,
			worker_total_to_prompt_ms: tShellPrompt !== null ? tShellPrompt - tEntry : null,
			exit: { kind: ex.kind, code: ex.code, reason: ex.reason },
		}) + "\n",
	);
	process.exit(ok ? 0 : 1);
}

// ============================================================================
// Controller mode
// ============================================================================
const RUNS = Number(getArg("--runs") ?? 10);
const WARM_RUNS = Number(getArg("--warm-runs") ?? 5);
const OUT_JSON = path.resolve(getArg("--out") ?? path.join(OUT, "p1", "p1_phase_breakdown_647cf699.json"));

function runFreshNode(bundleDir) {
	const t0 = performance.now();
	const out = execFileSync(process.execPath, [SELF, "--worker-node", "--bundle", bundleDir], {
		encoding: "utf8",
		timeout: 35000,
	});
	const data = JSON.parse(out.trim().split("\n").pop());
	const launchToPromptMs = data.worker_total_to_prompt_ms !== null
		? Number((data.t_entry_ms + data.worker_total_to_prompt_ms).toFixed(2))
		: null;
	const wallTotalMs = Number((performance.now() - t0).toFixed(2));
	const phaseSum =
		data.t_entry_ms +
		data.read_ms +
		data.verify_ms +
		data.compile_ms +
		data.instantiate_ms +
		(data.sysinit_to_init_ms ?? 0) +
		(data.init_to_prompt_ms ?? 0);
	const gapMs = launchToPromptMs !== null ? Number((launchToPromptMs - phaseSum).toFixed(2)) : null;
	return {
		...data,
		launch_overhead_ms: Number(data.t_entry_ms.toFixed(2)),
		launch_to_prompt_ms: launchToPromptMs,
		phase_sum_ms: Number(phaseSum.toFixed(2)),
		phase_gap_ms: gapMs,
		wall_total_ms: wallTotalMs,
	};
}

class CdpClient {
	constructor(ws) {
		this.ws = ws;
		this.nextId = 1;
		this.pending = new Map();
		this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
			if (msg.id && this.pending.has(msg.id)) {
				const { resolve, reject, timer } = this.pending.get(msg.id);
				clearTimeout(timer);
				this.pending.delete(msg.id);
				if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else resolve(msg.result);
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(method, fn) {
		if (!this.listeners.has(method)) this.listeners.set(method, []);
		this.listeners.get(method).push(fn);
	}
	send(method, params = {}, timeoutMs = 15000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CDP timeout: ${method}`));
			}, timeoutMs);
			this.pending.set(id, { resolve, reject, timer });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() {
		try { this.ws.close(); } catch {}
	}
}

async function connectWs(url, timeoutMs = 10000) {
	return new Promise((resolve, reject) => {
		const ws = new WebSocket(url);
		const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("WS connect timeout")); }, timeoutMs);
		ws.addEventListener("open", () => { clearTimeout(timer); resolve(new CdpClient(ws)); });
		ws.addEventListener("error", (e) => { clearTimeout(timer); reject(new Error(e.message || "WS error")); });
	});
}

async function runBrowserBatch({ bundleDir, encodingMode, runs, warmReuse = false }) {
	const { createBundleServer } = await import(pathToFileURL(path.join(bundleDir, "bin/serve_browser.mjs")).href);
	const hc = JSON.parse(readFileSync(path.join(bundleDir, "host_contract.json"), "utf8"));
	const lp = hc.launch_parameters;

	const httpLog = [];
	const { server } = createBundleServer({
		bundleRoot: bundleDir,
		cmdline: lp.cmdline,
		onRequest: (rec) => httpLog.push(rec),
	});
	// Wrap request listener to strip Accept-Encoding when testing identity mode
	if (encodingMode === "identity") {
		const origListeners = server.listeners("request").slice();
		server.removeAllListeners("request");
		server.on("request", (req, res) => {
			delete req.headers["accept-encoding"];
			for (const fn of origListeners) fn.call(server, req, res);
		});
	}
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address();
	const url = `http://127.0.0.1:${port}/nsh/`;

	const sharedProfile = warmReuse ? mkdtempSync(path.join(os.tmpdir(), "fbsd-p11-warm-")) : null;
	const samples = [];
	try {
		const totalRuns = warmReuse ? runs + 1 : runs; // warmReuse: run 0 primes cache, runs 1..runs measured
		for (let i = 0; i < totalRuns; i++) {
			const profileDir = warmReuse ? sharedProfile : mkdtempSync(path.join(os.tmpdir(), "fbsd-p11-cold-"));
			const httpStart = httpLog.length;
			const child = spawn(
				CHROME_BIN,
				[
					"--headless=new",
					"--no-sandbox",
					"--disable-gpu",
					"--disable-dev-shm-usage",
					"--remote-debugging-port=0",
					`--user-data-dir=${profileDir}`,
					"about:blank",
				],
				{ stdio: ["ignore", "ignore", "pipe"], detached: true },
			);
			const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} };
			let browserCdp = null;
			let pageCdp = null;
			try {
				const wsUrl = await new Promise((resolve, reject) => {
					let buf = "";
					const timer = setTimeout(() => reject(new Error("Chrome DevTools URL timeout")), 15000);
					child.stderr.on("data", (d) => {
						buf += d.toString("utf8");
						const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
						if (m) { clearTimeout(timer); resolve(m[1]); }
					});
					child.once("exit", (code) => { clearTimeout(timer); reject(new Error(`Chrome exited ${code}`)); });
				});
				browserCdp = await connectWs(wsUrl);
				const { targetId } = await browserCdp.send("Target.createTarget", { url: "about:blank" });
				const { targetInfos } = await browserCdp.send("Target.getTargets");
				const ti = targetInfos.find((t) => t.targetId === targetId);
				const pageWsUrl = wsUrl.replace(/\/devtools\/browser\/.*$/, `/devtools/page/${ti.targetId}`);
				pageCdp = await connectWs(pageWsUrl);
				await pageCdp.send("Page.enable");
				await pageCdp.send("Runtime.enable");
				await pageCdp.send("Network.enable");

				let wireBytesBeforePrompt = 0;
				let promptDone = false;
				pageCdp.on("Network.loadingFinished", (p) => {
					if (!promptDone && typeof p.encodedDataLength === "number") {
						wireBytesBeforePrompt += p.encodedDataLength;
					}
				});

				// Inject page-clock instrumentation before any script runs
				await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
					source: `(() => {
						const P = window.__p11 = {
							fetchStart: null, fetchEnd: null,
							hashMs: 0, compileMs: null, instantiateMs: null,
							bootStart: null, initPromptAt: null, initEnterAt: null,
							shellPromptAt: null, cmdEnterAt: null, cmdDoneAt: null,
							shutSendAt: null, shutDoneAt: null,
							out: "",
						};
						const origFetch = window.fetch.bind(window);
						let inflight = 0;
						window.fetch = async (...args) => {
							const inp = args[0];
							const u = inp instanceof URL ? inp.href : String(typeof inp === "string" ? inp : inp?.url ?? inp ?? "");
							const isArt = u.includes("kernel32.wasm") || u.includes("initrd.tar");
							if (isArt) {
								if (P.fetchStart === null) P.fetchStart = performance.now();
								inflight++;
							}
							const res = await origFetch(...args);
							if (isArt) {
								const origAB = res.arrayBuffer.bind(res);
								res.arrayBuffer = async () => {
									const buf = await origAB();
									inflight--;
									if (inflight === 0) P.fetchEnd = performance.now();
									return buf;
								};
							}
							return res;
						};
						const origDigest = crypto.subtle.digest.bind(crypto.subtle);
						crypto.subtle.digest = async (...args) => {
							const t0 = performance.now();
							const r = await origDigest(...args);
							P.hashMs += performance.now() - t0;
							return r;
						};
						const origCompile = WebAssembly.compile.bind(WebAssembly);
						WebAssembly.compile = async (bytes) => {
							const isK = bytes && bytes.byteLength > 2000000;
							const t0 = performance.now();
							const m = await origCompile(bytes);
							if (isK) P.compileMs = performance.now() - t0;
							return m;
						};
						const origInst = WebAssembly.instantiate.bind(WebAssembly);
						WebAssembly.instantiate = async (mod, imp) => {
							const isK = Boolean(imp && imp.unkernel && imp.wasi_snapshot_preview1 && imp.env && imp.env.memory);
							if (isK) {
								const origFdWrite = imp.wasi_snapshot_preview1.fd_write;
								const mem = imp.env.memory;
								const dec = new TextDecoder();
								imp.wasi_snapshot_preview1.fd_write = (fd, iovs, iovsLen, nwritten) => {
									if (fd === 1 || fd === 2) {
										const dv = new DataView(mem.buffer);
										let s = "";
										for (let j = 0; j < iovsLen; j++) {
											const ptr = dv.getUint32(iovs + j * 8, true);
											const len = dv.getUint32(iovs + j * 8 + 4, true);
											s += dec.decode(new Uint8Array(mem.buffer, ptr, len), { stream: true });
										}
										if (s) {
											const now = performance.now();
											P.out += s;
											if (P.out.length > 65536) P.out = P.out.slice(-32768);
											if (P.initPromptAt === null && /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(P.out)) {
												P.initPromptAt = now;
											}
											if (P.initEnterAt !== null && P.shellPromptAt === null && /(?:^|\\n)# (?=$|\\r|\\n|\\[)/.test(P.out)) {
												P.shellPromptAt = now;
											}
											if (P.cmdEnterAt !== null && P.cmdDoneAt === null && /^E=FreeBSD\\r?$/m.test(P.out)) {
												P.cmdDoneAt = now;
											}
										}
									}
									return origFdWrite(fd, iovs, iovsLen, nwritten);
								};
								const origProcExit = imp.wasi_snapshot_preview1.proc_exit;
								imp.wasi_snapshot_preview1.proc_exit = (code) => {
									P.shutDoneAt = performance.now();
									P.exitCode = code;
									return origProcExit(code);
								};
							}
							const t0 = performance.now();
							const inst = await origInst(mod, imp);
							if (isK) {
								P.instantiateMs = performance.now() - t0;
								P.bootStart = performance.now();
							}
							return inst;
						};
					})()`,
				});

				const evalVal = async (expr) => {
					const r = await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true });
					return r.result?.value;
				};
				const waitUntil = async (label, pred, timeoutMs = 25000) => {
					const deadline = Date.now() + timeoutMs;
					while (Date.now() < deadline) {
						if (await pred()) return;
						await new Promise((r) => setTimeout(r, 15));
					}
					throw new Error(`timeout waiting for ${label}`);
				};
				const sendEnter = async () => {
					await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
					await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
				};

				await pageCdp.send("Page.navigate", { url });
				await waitUntil("init prompt", async () => Boolean(await evalVal("window.__p11 && window.__p11.initPromptAt !== null")));
				await evalVal("window.__p11.initEnterAt = performance.now()");
				await sendEnter();
				await waitUntil("shell prompt", async () => Boolean(await evalVal("window.__p11 && window.__p11.shellPromptAt !== null")));
				promptDone = true;

				await evalVal("window.__p11.cmdEnterAt = performance.now()");
				await pageCdp.send("Input.insertText", { text: 'printf "E=%s\\n" "$(/usr/bin/uname -s)"' });
				await sendEnter();
				await waitUntil("cmd echo", async () => Boolean(await evalVal("window.__p11 && window.__p11.cmdDoneAt !== null")));

				await evalVal("window.__p11.shutSendAt = performance.now()");
				await pageCdp.send("Input.insertText", { text: 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1' });
				await sendEnter();
				await waitUntil("clean halt", async () => Boolean(await evalVal("window.__p11 && window.__p11.shutDoneAt !== null")));

				const p = await evalVal(`(() => {
					const x = window.__p11;
					return {
						fetchStart: x.fetchStart, fetchEnd: x.fetchEnd,
						hashMs: x.hashMs, compileMs: x.compileMs, instantiateMs: x.instantiateMs,
						bootStart: x.bootStart, initPromptAt: x.initPromptAt, initEnterAt: x.initEnterAt,
						shellPromptAt: x.shellPromptAt, cmdEnterAt: x.cmdEnterAt, cmdDoneAt: x.cmdDoneAt,
						shutSendAt: x.shutSendAt, shutDoneAt: x.shutDoneAt,
						exitCode: x.exitCode,
						synced: /All buffers synced\\./.test(x.out),
					};
				})()`);

				const navToFetch = p.fetchStart;
				const fetchMs = p.fetchEnd - p.fetchStart;
				const sysinitToInit = p.initPromptAt - p.bootStart;
				const initWaitMs = p.initEnterAt - p.initPromptAt; // CDP round-trip between init prompt and RETURN
				const initToPrompt = p.shellPromptAt - p.initEnterAt;
				const firstCmdEcho = p.cmdDoneAt - p.cmdEnterAt;
				const shutdownMs = p.shutDoneAt - p.shutSendAt;
				const navToPrompt = p.shellPromptAt;
				const phaseSum = navToFetch + fetchMs + p.hashMs + p.compileMs + p.instantiateMs + sysinitToInit + initWaitMs + initToPrompt;
				const gapMs = navToPrompt - phaseSum;
				const gapPct = (Math.abs(gapMs) / navToPrompt) * 100;

				const rec = {
					run: warmReuse ? i : i + 1,
					priming_run: warmReuse && i === 0,
					ok: p.exitCode === 0 && p.synced,
					wire_bytes_before_prompt: wireBytesBeforePrompt,
					http_requests: httpLog.length - httpStart,
					nav_to_fetch_ms: Number(navToFetch.toFixed(2)),
					fetch_ms: Number(fetchMs.toFixed(2)),
					verify_ms: Number(p.hashMs.toFixed(2)),
					compile_ms: Number(p.compileMs.toFixed(2)),
					instantiate_ms: Number(p.instantiateMs.toFixed(2)),
					sysinit_to_init_ms: Number(sysinitToInit.toFixed(2)),
					init_prompt_to_enter_ms: Number(initWaitMs.toFixed(2)),
					init_to_prompt_ms: Number(initToPrompt.toFixed(2)),
					nav_to_prompt_ms: Number(navToPrompt.toFixed(2)),
					phase_sum_ms: Number(phaseSum.toFixed(2)),
					phase_gap_ms: Number(gapMs.toFixed(2)),
					phase_gap_pct: Number(gapPct.toFixed(2)),
					first_cmd_echo_ms: Number(firstCmdEcho.toFixed(2)),
					shutdown_ms: Number(shutdownMs.toFixed(2)),
				};
				if (!(warmReuse && i === 0)) samples.push(rec);
			} finally {
				pageCdp?.close();
				browserCdp?.close();
				killGroup("SIGTERM");
				await new Promise((r) => {
					const t = setTimeout(() => { killGroup("SIGKILL"); r(); }, 800);
					t.unref();
					child.once("exit", () => { clearTimeout(t); r(); });
				});
				if (!warmReuse) {
					try { rmSync(profileDir, { recursive: true, force: true }); } catch {}
				}
			}
		}
	} finally {
		server.closeAllConnections();
		await new Promise((r) => server.close(r));
		if (sharedProfile) {
			try { rmSync(sharedProfile, { recursive: true, force: true }); } catch {}
		}
	}
	return samples;
}

function summarizeBatch(samples, fields) {
	const okSamples = samples.filter((s) => s.ok);
	const out = { total: samples.length, passed: okSamples.length, failed: samples.length - okSamples.length };
	for (const f of fields) out[f] = summarize(okSamples.map((s) => s[f]));
	return out;
}

const PROFILES = [
	{ name: "minimal", bundleDir: path.join(OUT, "release-candidate") },
	{ name: "interactive", bundleDir: path.join(OUT, "release-candidate-interactive") },
];

const report = {
	runner: "p1-1-phase-breakdown",
	date: new Date().toISOString(),
	node_version: process.version,
	runs_per_mode: RUNS,
	warm_runs: WARM_RUNS,
	boundary_definitions: {
		node: {
			launch_overhead_ms: "child spawn -> worker script entry (performance.now() inside child)",
			read_ms: "readFileSync(kernel32.wasm) + readFileSync(initrd.tar)",
			verify_ms: "SHA-256 of kernel32.wasm + initrd.tar against host_contract.json",
			compile_ms: "WebAssembly.compile(kernel32.wasm)",
			instantiate_ms: "new Kernel(...) setup before k.boot()",
			sysinit_to_init_ms: "k.boot() start -> guest console prints 'Enter full pathname of shell or RETURN for /bin/sh:'",
			init_to_prompt_ms: "sendInput('\\n') -> guest console prints '# '",
			first_cmd_echo_ms: "sendInput('printf \"E=%s\\n\" \"$(/usr/bin/uname -s)\"') -> guest console prints 'E=FreeBSD'",
			shutdown_ms: "sendInput('trap \"\" TERM; kill -TERM -1; wait; kill -USR2 1') -> k.boot() resolves halt/0",
		},
		browser: {
			nav_to_fetch_ms: "page navigation origin (0) -> first artifact fetch() start (HTML/JS/NSH bootstrap)",
			fetch_ms: "first artifact fetch() start -> last artifact res.arrayBuffer() resolve (kernel32.wasm + initrd.tar; includes Content-Encoding decode)",
			verify_ms: "sum of crypto.subtle.digest('SHA-256', ...) durations",
			compile_ms: "WebAssembly.compile(kernel32.wasm) duration",
			instantiate_ms: "WebAssembly.instantiate(kernel32.wasm) duration",
			sysinit_to_init_ms: "post-instantiate boot start -> WASI fd_write prints 'Enter full pathname of shell or RETURN for /bin/sh:'",
			init_prompt_to_enter_ms: "init prompt detected -> CDP Input.dispatchKeyEvent(Enter) (harness polling/IPC wait)",
			init_to_prompt_ms: "CDP Enter dispatched -> WASI fd_write prints '# '",
			first_cmd_echo_ms: "CDP Input.insertText+Enter('printf E=$(uname -s)') -> WASI fd_write prints 'E=FreeBSD'",
			shutdown_ms: "CDP Input.insertText+Enter('trap \"\" TERM; kill -TERM -1; wait; kill -USR2 1') -> WASI proc_exit(0)",
		},
	},
	profiles: {},
};

const NODE_FIELDS = [
	"launch_overhead_ms", "read_ms", "verify_ms", "compile_ms", "instantiate_ms",
	"sysinit_to_init_ms", "init_to_prompt_ms", "launch_to_prompt_ms",
	"phase_sum_ms", "phase_gap_ms", "first_cmd_echo_ms", "shutdown_ms",
];
const BROWSER_FIELDS = [
	"wire_bytes_before_prompt", "nav_to_fetch_ms", "fetch_ms", "verify_ms",
	"compile_ms", "instantiate_ms", "sysinit_to_init_ms", "init_prompt_to_enter_ms",
	"init_to_prompt_ms", "nav_to_prompt_ms", "phase_sum_ms", "phase_gap_ms",
	"phase_gap_pct", "first_cmd_echo_ms", "shutdown_ms",
];

for (const prof of PROFILES) {
	const hc = JSON.parse(readFileSync(path.join(prof.bundleDir, "host_contract.json"), "utf8"));
	process.stderr.write(`[p1.1] ${prof.name}: running ${RUNS} Node runs...\n`);
	const nodeSamples = [];
	for (let i = 0; i < RUNS; i++) nodeSamples.push(runFreshNode(prof.bundleDir));

	process.stderr.write(`[p1.1] ${prof.name}: running ${RUNS} Chromium cold (br) runs...\n`);
	const brSamples = await runBrowserBatch({ bundleDir: prof.bundleDir, encodingMode: "br", runs: RUNS });

	process.stderr.write(`[p1.1] ${prof.name}: running ${RUNS} Chromium cold (identity) runs...\n`);
	const idSamples = await runBrowserBatch({ bundleDir: prof.bundleDir, encodingMode: "identity", runs: RUNS });

	process.stderr.write(`[p1.1] ${prof.name}: running ${WARM_RUNS} Chromium warm-cache (br) runs...\n`);
	const warmSamples = await runBrowserBatch({ bundleDir: prof.bundleDir, encodingMode: "br", runs: WARM_RUNS, warmReuse: true });

	report.profiles[prof.name] = {
		bundle_dir: prof.bundleDir,
		kernel_sha256: hc.artifacts.kernel.sha256,
		initrd_sha256: hc.artifacts.initrd.sha256,
		launch_parameters: hc.launch_parameters,
		node_cold: { summary: summarizeBatch(nodeSamples, NODE_FIELDS), raw_samples: nodeSamples },
		browser_cold_br: { summary: summarizeBatch(brSamples, BROWSER_FIELDS), raw_samples: brSamples },
		browser_cold_identity: { summary: summarizeBatch(idSamples, BROWSER_FIELDS), raw_samples: idSamples },
		browser_warm_br: { summary: summarizeBatch(warmSamples, BROWSER_FIELDS), raw_samples: warmSamples },
	};
}

writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	out_json: OUT_JSON,
	out_json_sha256: sha256Hex(readFileSync(OUT_JSON)),
	profiles: Object.fromEntries(Object.entries(report.profiles).map(([k, v]) => [k, {
		node_launch_to_prompt_p50_p95: [v.node_cold.summary.launch_to_prompt_ms.p50, v.node_cold.summary.launch_to_prompt_ms.p95],
		node_shutdown_p50_p95: [v.node_cold.summary.shutdown_ms.p50, v.node_cold.summary.shutdown_ms.p95],
		br_nav_to_prompt_p50_p95: [v.browser_cold_br.summary.nav_to_prompt_ms.p50, v.browser_cold_br.summary.nav_to_prompt_ms.p95],
		br_phase_gap_pct_p50_p95: [v.browser_cold_br.summary.phase_gap_pct.p50, v.browser_cold_br.summary.phase_gap_pct.p95],
		br_wire_bytes_p50: v.browser_cold_br.summary.wire_bytes_before_prompt.p50,
		id_fetch_p50_p95: [v.browser_cold_identity.summary.fetch_ms.p50, v.browser_cold_identity.summary.fetch_ms.p95],
		br_fetch_p50_p95: [v.browser_cold_br.summary.fetch_ms.p50, v.browser_cold_br.summary.fetch_ms.p95],
		br_shutdown_p50_p95: [v.browser_cold_br.summary.shutdown_ms.p50, v.browser_cold_br.summary.shutdown_ms.p95],
		warm_nav_to_prompt_p50_p95: [v.browser_warm_br.summary.nav_to_prompt_ms.p50, v.browser_warm_br.summary.nav_to_prompt_ms.p95],
	}])),
}, null, 2));
