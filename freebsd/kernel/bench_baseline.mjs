#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Measured cold performance baseline for the validated FreeBSD/Wasm release-candidate
// bundle (`freebsd/kernel/out/release-candidate/`), strictly consuming and verifying
// `host_contract.json` launch_parameters (`cmdline`, `memory_mib`, `cpus`, `jit`) and
// artifact digests across both Node and browser modes.
// Measurement ONLY — no runtime or kernel performance modifications.
//
// Measurement methodology (honest, non-polled, explicitly labeled):
//   - Node (N fresh child processes):
//       * `process_launch_to_first_usable_prompt_ms`: monotonic controller timer
//         from `spawn(node, ...)` to worker's immediate `shell_prompt` event.
//       * `node_process_startup_overhead_ms`: delta between process launch and
//         worker internal load start (module import + V8 startup).
//       * Separate worker phases: `load_ms`, `hash_ms`, `compile_ms`,
//         `instantiate_ms`, `boot_to_init_prompt_ms`, `init_to_shell_prompt_ms`,
//         `first_command_ms`, `input_to_guest_echo_ms` (10 single-char probes/run).
//       * `os_peak_rss_bytes`: true OS high-water mark (`resourceUsage().maxRSS * 1024`).
//       * `post_boot_js_heap_used_snapshot_bytes`: single post-boot snapshot (NOT peak).
//   - Headless Chromium + NSH (N fresh browser profiles, fresh `--user-data-dir`):
//       * Exact page-clock (`performance.now()`, origin = navigation start) for
//         `navigation_to_first_usable_prompt_ms`, `load_ms`, `hash_ms`, `compile_ms`,
//         `instantiate_ms`, `boot_to_init_prompt_ms`, `init_to_shell_prompt_ms`,
//         and `first_command_ms` (no 25 ms controller polling inflation).
//       * Terminal input-to-echo measured on the SAME page clock from capture-phase
//         `keydown` event separately to:
//           1. `input_to_guest_fd_write_ms` (kernel `wasi.fd_write` echo byte)
//           2. `input_to_rendered_dom_raf_ms` (visible NSH DOM mutation + `requestAnimationFrame`)
//       * `sampled_peak_process_group_rss_bytes`: periodic 100 ms OS RSS sampling
//         of Chrome's full process group across the entire run.
//       * `post_boot_js_heap_used_snapshot_bytes`: single CDP snapshot (NOT peak).
//       * Bounded per-request deadlines on every CDP `connectWs()` and `send()`.
//       * Every failed raw sample is preserved in `raw_samples`.
//
// Usage:
//   node freebsd/kernel/bench_baseline.mjs [--node-runs 20] [--browser-runs 20] [--out PATH]
//   [--page-query '?disk=0&net=0']: the page's options for the browser runs (none: its defaults)

import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { computeSubtreeDigest, walkBundleFiles } from "./release_gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "out");
const SELF = fileURLToPath(import.meta.url);

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

const bundleDir = path.resolve(getArg("--bundle") ?? path.join(OUT, "release-candidate"));

// ============================================================================
// Worker mode: single fresh Node process (`--worker-node`)
// ============================================================================
if (process.argv.includes("--worker-node")) {
	const tWorkerEntry = performance.now();
	const { auditNodeHostClosure, AUDITED_JS_CORE_FILES } = await import(path.join(bundleDir, "bin", "host_allowlist.mjs"));
	const { verifyHostContractAgainstArtifacts } = await import(path.join(bundleDir, "bin", "host_contract.mjs"));
	const manifest = JSON.parse(readFileSync(path.join(bundleDir, "manifest.json"), "utf8"));
	const pin = JSON.parse(readFileSync(path.join(bundleDir, "PIN.json"), "utf8"));
	const hostContract = JSON.parse(readFileSync(path.join(bundleDir, "host_contract.json"), "utf8"));
	const lp = hostContract.launch_parameters;
	const wasmPath = path.join(bundleDir, hostContract.artifacts.kernel.file);
	const initrdPath = path.join(bundleDir, lp.initrd_preopen.host_artifact_file);

	const tLoad0 = performance.now();
	const wasmBytes = readFileSync(wasmPath);
	const initrdBytes = readFileSync(initrdPath);
	let jsCoreBytes = 0;
	for (const rel of AUDITED_JS_CORE_FILES) {
		jsCoreBytes += readFileSync(path.join(bundleDir, "js", rel)).length;
	}
	const loadMs = performance.now() - tLoad0;

	const tHash0 = performance.now();
	const closure = auditNodeHostClosure(bundleDir);
	const wasmSha = createHash("sha256").update(wasmBytes).digest("hex");
	const initrdSha = createHash("sha256").update(initrdBytes).digest("hex");
	if (wasmSha !== manifest.kernel.sha256 || initrdSha !== manifest.initrd.sha256) {
		throw new Error("Artifact digest mismatch in Node worker");
	}
	const hcCheck = verifyHostContractAgainstArtifacts({ contract: hostContract, wasmBytes, initrdBytes, pin });
	if (!hcCheck.valid) {
		throw new Error(`Host contract verification failed in Node worker: ${hcCheck.errors.join("; ")}`);
	}
	const hashMs = performance.now() - tHash0;

	const tComp0 = performance.now();
	const mod = await WebAssembly.compile(wasmBytes);
	const compileMs = performance.now() - tComp0;

	let instantiateMs = null;
	const origInstantiate = WebAssembly.instantiate;
	WebAssembly.instantiate = async function (...args) {
		const ti0 = performance.now();
		const res = await origInstantiate.apply(this, args);
		if (instantiateMs === null) instantiateMs = performance.now() - ti0;
		return res;
	};

	const { Kernel } = await import(path.join(bundleDir, "js", "core", "kernel.ts"));
	const decoder = new TextDecoder();
	const encoder = new TextEncoder();

	let consoleText = "";
	let tBoot0 = 0;
	let tInitPrompt = null;
	let tShellPrompt = null;
	let tCmdSent = null;
	let tCmdDone = null;
	let stage = "boot";
	const echoProbes = [];
	const echoChars = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
	let probeIdx = 0;
	let probeSentAt = 0;
	let probeWaitChar = null;
	let probeStartOffset = 0;

	const kernel = new Kernel({
		module: mod,
		memoryMiB: lp.memory_mib.tested_profile,
		cmdline: lp.cmdline,
		initrd: new Uint8Array(initrdBytes),
		cpus: lp.cpus,
		jit: lp.jit,
		write: (chunk) => {
			const now = performance.now();
			const s = decoder.decode(chunk, { stream: true });
			consoleText += s;
			if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText)) {
				tInitPrompt = now;
				stage = "init_sent";
				kernel.sendInput(encoder.encode("\n"));
			} else if (stage === "init_sent" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(consoleText)) {
				tShellPrompt = now;
				// Immediately notify parent controller so it timestamps true process-launch-to-shell!
				process.stdout.write(JSON.stringify({ event: "shell_prompt" }) + "\n");
				stage = "cmd_sent";
				tCmdSent = performance.now();
				kernel.sendInput(encoder.encode('printf "U=%s\\n" "$(/usr/bin/uname -s)"\n'));
			} else if (stage === "cmd_sent") {
				const afterCmd = consoleText.slice(consoleText.lastIndexOf('uname -s)"'));
				if (/^U=FreeBSD\r?$/m.test(afterCmd) && /\n# $/.test(afterCmd)) {
					tCmdDone = now;
					stage = "echo_probe";
					const sendNextProbe = () => {
						if (probeIdx >= echoChars.length) {
							stage = "done";
							kernel.stop({ reason: "bench_done" });
							return;
						}
						probeWaitChar = echoChars[probeIdx];
						probeStartOffset = consoleText.length;
						probeSentAt = performance.now();
						kernel.sendInput(encoder.encode(probeWaitChar));
					};
					setTimeout(sendNextProbe, 20);
				}
			} else if (stage === "echo_probe" && probeWaitChar !== null) {
				if (consoleText.slice(probeStartOffset).includes(probeWaitChar)) {
					echoProbes.push(now - probeSentAt);
					probeWaitChar = null;
					probeIdx++;
					setTimeout(() => {
						if (probeIdx >= echoChars.length) {
							stage = "done";
							kernel.stop({ reason: "bench_done" });
							return;
						}
						probeWaitChar = echoChars[probeIdx];
						probeStartOffset = consoleText.length;
						probeSentAt = performance.now();
						kernel.sendInput(encoder.encode(probeWaitChar));
					}, 20);
				}
			}
		},
		log: () => {},
	});

	const timeout = setTimeout(() => kernel.stop({ reason: "timeout" }), 25000);
	tBoot0 = performance.now();
	const exitRes = await kernel.boot();
	clearTimeout(timeout);

	const ru = process.resourceUsage();
	const mem = process.memoryUsage();
	const ok = stage === "done" &&
		tInitPrompt !== null &&
		tShellPrompt !== null &&
		tCmdDone !== null &&
		echoProbes.length === echoChars.length &&
		!/armuser: guest fault/.test(consoleText);

	const sample = {
		event: "result",
		ok,
		closure_files: closure.file_count,
		wasm_sha256: wasmSha,
		initrd_sha256: initrdSha,
		worker_internal_to_first_usable_prompt_ms: tShellPrompt !== null ? Number((tShellPrompt - tWorkerEntry).toFixed(2)) : null,
		load_ms: Number(loadMs.toFixed(2)),
		hash_ms: Number(hashMs.toFixed(2)),
		compile_ms: Number(compileMs.toFixed(2)),
		instantiate_ms: instantiateMs !== null ? Number(instantiateMs.toFixed(2)) : null,
		boot_to_init_prompt_ms: tInitPrompt !== null ? Number((tInitPrompt - tBoot0).toFixed(2)) : null,
		init_to_shell_prompt_ms: (tShellPrompt !== null && tInitPrompt !== null) ? Number((tShellPrompt - tInitPrompt).toFixed(2)) : null,
		first_command_ms: (tCmdDone !== null && tCmdSent !== null) ? Number((tCmdDone - tCmdSent).toFixed(2)) : null,
		transferred_bytes_before_first_prompt: wasmBytes.length + initrdBytes.length + jsCoreBytes,
		os_peak_rss_bytes: ru.maxRSS * 1024,
		post_boot_js_heap_used_snapshot_bytes: mem.heapUsed,
		input_to_guest_echo_ms: echoProbes.map((x) => Number(x.toFixed(2))),
		exit_reason: exitRes.reason,
	};
	process.stdout.write(JSON.stringify(sample) + "\n");
	process.exit(ok ? 0 : 1);
}

// ============================================================================
// Orchestrator mode: fresh Node processes + fresh Headless Chromium profiles
// ============================================================================
const nodeRuns = Number(getArg("--node-runs") ?? 20);
const browserRuns = Number(getArg("--browser-runs") ?? 20);
const outJson = path.resolve(getArg("--out") ?? path.join(OUT, "perf_baseline_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const tBench0 = performance.now();
const log = (msg) => {
	const s = ((performance.now() - tBench0) / 1000).toFixed(1);
	process.stderr.write(`[perf +${s}s] ${msg}\n`);
};

function stats(values) {
	const arr = values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
	if (arr.length === 0) return null;
	const pct = (p) => {
		const idx = Math.min(arr.length - 1, Math.max(0, Math.ceil((p / 100) * arr.length) - 1));
		return Number(arr[idx].toFixed(2));
	};
	const mean = arr.reduce((a, b) => a + b, 0) / arr.length;
	return {
		count: arr.length,
		min: Number(arr[0].toFixed(2)),
		p50: pct(50),
		p95: pct(95),
		max: Number(arr[arr.length - 1].toFixed(2)),
		mean: Number(mean.toFixed(2)),
	};
}

function sysctlVal(key) {
	try { return execFileSync("sysctl", ["-n", key], { encoding: "utf8" }).trim(); } catch { return null; }
}

const hardware = {
	os: `${os.type()} ${os.release()} (${os.arch()})`,
	macos_version: (() => { try { return execFileSync("sw_vers", ["-productVersion"], { encoding: "utf8" }).trim(); } catch { return null; } })(),
	macos_build: (() => { try { return execFileSync("sw_vers", ["-buildVersion"], { encoding: "utf8" }).trim(); } catch { return null; } })(),
	model: sysctlVal("hw.model"),
	cpu_brand: sysctlVal("machdep.cpu.brand_string"),
	logical_cpus: Number(sysctlVal("hw.ncpu") ?? os.cpus().length),
	memory_bytes: Number(sysctlVal("hw.memsize") ?? os.totalmem()),
};

const manifestBytes = readFileSync(path.join(bundleDir, "manifest.json"));
const manifestSha256 = createHash("sha256").update(manifestBytes).digest("hex");
const bundleManifest = JSON.parse(manifestBytes.toString("utf8"));
const bundlePinBytes = readFileSync(path.join(bundleDir, "PIN.json"));
const bundlePinSha256 = createHash("sha256").update(bundlePinBytes).digest("hex");
const bundlePin = JSON.parse(bundlePinBytes.toString("utf8"));

// Compute actual NSH subtree digest & shipped NSH .wasm SHA-256 directly from bundleDir
// and verify against PIN.json accepted terminal-page runtime/tree digests.
const bundleWalk = walkBundleFiles(bundleDir);
const nshFileHashes = {};
const nshWasmFiles = [];
for (const rel of bundleWalk.files) {
	if (!rel.startsWith("nsh/")) continue;
	const b = readFileSync(path.join(bundleDir, rel));
	const h = createHash("sha256").update(b).digest("hex");
	nshFileHashes[rel] = { bytes: b.length, sha256: h };
	if (rel.endsWith(".wasm")) nshWasmFiles.push({ file: rel, bytes: b.length, sha256: h });
}
const nshSubtree = computeSubtreeDigest(bundleDir, "nsh/", nshFileHashes);
if (nshWasmFiles.length !== 1) {
	throw new Error(`Expected exactly 1 shipped NSH .wasm in ${bundleDir}/nsh/, found ${nshWasmFiles.length}`);
}
const shippedNshWasm = nshWasmFiles[0];
if (bundlePin?.nsh_web?.shipped_nsh_wasm_sha256 && shippedNshWasm.sha256 !== bundlePin.nsh_web.shipped_nsh_wasm_sha256) {
	throw new Error(`Shipped NSH wasm sha256 (${shippedNshWasm.sha256}) != PIN.json (${bundlePin.nsh_web.shipped_nsh_wasm_sha256})`);
}
if (bundlePin?.nsh_web?.package_file_count && nshSubtree.file_count !== bundlePin.nsh_web.package_file_count) {
	throw new Error(`Shipped NSH file count (${nshSubtree.file_count}) != PIN.json (${bundlePin.nsh_web.package_file_count})`);
}
const shippedGatePath = path.join(bundleDir, "gates", "aggregate_gate_report.json");
const shippedGateReport = JSON.parse(readFileSync(shippedGatePath, "utf8"));
if (shippedGateReport.nsh_tree_sha256 && nshSubtree.tree_sha256 !== shippedGateReport.nsh_tree_sha256) {
	throw new Error(`Actual NSH tree sha256 (${nshSubtree.tree_sha256}) != bundle gate nsh_tree_sha256 (${shippedGateReport.nsh_tree_sha256})`);
}

async function runSingleFreshNode(runIndex) {
	return new Promise((resolve) => {
		const tSpawn0 = performance.now();
		const child = spawn(process.execPath, [SELF, "--worker-node", "--bundle", bundleDir], {
			stdio: ["ignore", "pipe", "pipe"],
		});
		let outBuf = "";
		let errBuf = "";
		let tShellPromptWall = null;
		let resultObj = null;
		let timedOut = false;

		const killTimer = setTimeout(() => {
			timedOut = true;
			try { child.kill("SIGKILL"); } catch {}
		}, 30000);

		child.stdout.on("data", (chunk) => {
			const now = performance.now();
			outBuf += chunk.toString("utf8");
			let nl;
			while ((nl = outBuf.indexOf("\n")) !== -1) {
				const line = outBuf.slice(0, nl).trim();
				outBuf = outBuf.slice(nl + 1);
				if (!line) continue;
				try {
					const msg = JSON.parse(line);
					if (msg.event === "shell_prompt" && tShellPromptWall === null) {
						tShellPromptWall = now;
					} else if (msg.event === "result") {
						resultObj = msg;
					}
				} catch {}
			}
		});
		child.stderr.on("data", (c) => { errBuf += c.toString("utf8"); });
		child.once("error", (err) => {
			clearTimeout(killTimer);
			resolve({ run: runIndex, ok: false, error: err.message });
		});
		child.once("exit", (code, sig) => {
			clearTimeout(killTimer);
			if (resultObj && code === 0 && !timedOut && tShellPromptWall !== null) {
				const launchToPromptMs = Number((tShellPromptWall - tSpawn0).toFixed(2));
				const startupOverheadMs = resultObj.worker_internal_to_first_usable_prompt_ms !== null
					? Number(Math.max(0, launchToPromptMs - resultObj.worker_internal_to_first_usable_prompt_ms).toFixed(2))
					: null;
				const { event: _ev, ...rest } = resultObj;
				resolve({
					run: runIndex,
					...rest,
					process_launch_to_first_usable_prompt_ms: launchToPromptMs,
					node_process_startup_overhead_ms: startupOverheadMs,
				});
			} else {
				resolve({
					run: runIndex,
					ok: false,
					exit_code: code,
					signal: sig,
					timed_out: timedOut,
					error: errBuf.trim().slice(0, 300) || (timedOut ? "worker timeout" : `exit ${code}`),
				});
			}
		});
	});
}

// ---- Phase 1: N fresh Node processes ----
log(`starting ${nodeRuns} fresh Node processes against ${bundleDir}`);
const nodeSamples = [];
let nodeFailures = 0;
for (let i = 0; i < nodeRuns; i++) {
	const s = await runSingleFreshNode(i + 1);
	nodeSamples.push(s);
	if (!s.ok) nodeFailures++;
	if ((i + 1) % 5 === 0 || i === 0 || !s.ok) {
		log(s.ok
			? `node ${i + 1}/${nodeRuns}: launch->prompt=${s.process_launch_to_first_usable_prompt_ms}ms (startup_overhead=${s.node_process_startup_overhead_ms}ms compile=${s.compile_ms}ms) cmd=${s.first_command_ms}ms rss=${Math.round(s.os_peak_rss_bytes / 1048576)}MiB`
			: `node ${i + 1}/${nodeRuns}: FAILED (${s.error})`);
	}
}

// ---- Phase 2: N fresh Headless Chromium profiles ----
const { createBundleServer } = await import(path.join(bundleDir, "bin", "serve_browser.mjs"));

class CdpClient {
	constructor(ws, runDeadline) {
		this.ws = ws;
		this.runDeadline = runDeadline;
		this.nextId = 1;
		this.pending = new Map();
		this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id) {
				const p = this.pending.get(msg.id);
				if (p) {
					clearTimeout(p.timer);
					this.pending.delete(msg.id);
					msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
				}
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
		ws.addEventListener("close", () => this.rejectAll(new Error("CDP WebSocket closed")));
		ws.addEventListener("error", () => this.rejectAll(new Error("CDP WebSocket error")));
	}
	rejectAll(err) {
		for (const p of this.pending.values()) {
			clearTimeout(p.timer);
			p.reject(err);
		}
		this.pending.clear();
	}
	on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
	send(method, params = {}, timeoutMs = 8000) {
		const remaining = this.runDeadline - Date.now();
		if (remaining <= 0) return Promise.reject(new Error(`CDP ${method}: run deadline exceeded`));
		const boundMs = Math.min(timeoutMs, remaining);
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CDP ${method} timed out after ${boundMs}ms`));
			}, boundMs);
			timer.unref();
			this.pending.set(id, { resolve, reject, timer });
			try {
				this.ws.send(JSON.stringify({ id, method, params }));
			} catch (e) {
				clearTimeout(timer);
				this.pending.delete(id);
				reject(e);
			}
		});
	}
	close() {
		this.rejectAll(new Error("CDP client closed"));
		try { this.ws.close(); } catch {}
	}
}

async function connectWs(url, runDeadline, timeoutMs = 8000) {
	const boundMs = Math.min(timeoutMs, Math.max(100, runDeadline - Date.now()));
	const ws = new WebSocket(url);
	await new Promise((res, rej) => {
		const timer = setTimeout(() => {
			try { ws.close(); } catch {}
			rej(new Error(`CDP WebSocket connect timed out after ${boundMs}ms`));
		}, boundMs);
		timer.unref();
		ws.addEventListener("open", () => { clearTimeout(timer); res(); }, { once: true });
		ws.addEventListener("error", () => { clearTimeout(timer); rej(new Error("CDP WebSocket connect error")); }, { once: true });
	});
	return new CdpClient(ws, runDeadline);
}

function getProcessGroupRssBytes(pgid) {
	try {
		const out = execFileSync("ps", ["-ax", "-o", "pgid=,rss="], { encoding: "utf8", timeout: 1000 });
		let kb = 0;
		for (const line of out.split(/\r?\n/)) {
			const parts = line.trim().split(/\s+/);
			if (parts.length >= 2 && Number(parts[0]) === pgid) {
				const n = parseInt(parts[1], 10);
				if (Number.isFinite(n)) kb += n;
			}
		}
		return kb > 0 ? kb * 1024 : null;
	} catch {
		return null;
	}
}

async function runSingleFreshBrowser(runIndex, targetUrl, httpLog) {
	const tmpProfile = mkdtempSync(path.join(os.tmpdir(), `fbsd-perf-chrome-${runIndex}-`));
	const runDeadline = Date.now() + 30000;
	const child = spawn(chromeBin, [
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--window-size=1280,800",
		"--remote-debugging-port=0",
		`--user-data-dir=${tmpProfile}`,
		"--enable-features=WebAssemblyJSPromiseIntegration",
		"about:blank",
	], { stdio: ["ignore", "pipe", "pipe"], detached: true });

	const killGroup = (sig) => {
		try { process.kill(-child.pid, sig); } catch {}
		try { child.kill(sig); } catch {}
	};

	let stderrBuf = "";
	let wsRes, wsRej;
	const wsUrlPromise = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
	child.stderr.on("data", (chunk) => {
		stderrBuf += chunk.toString("utf8");
		const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
		if (m) wsRes(m[1]);
	});
	child.once("error", (e) => wsRej(e));
	child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (code=${c}, sig=${s})`)));

	// Periodic OS process-group RSS sampler across the entire navigation/boot/command/echo run.
	let sampledPeakRssBytes = 0;
	let rssSampleCount = 0;
	const sampleRssNow = () => {
		const b = getProcessGroupRssBytes(child.pid);
		if (b !== null) {
			rssSampleCount++;
			if (b > sampledPeakRssBytes) sampledPeakRssBytes = b;
		}
	};
	const rssInterval = setInterval(sampleRssNow, 100);
	rssInterval.unref();

	let browserCdp = null, pageCdp = null;
	const pageExceptions = [];
	const consoleErrors = [];
	let transferredBeforePrompt = 0;
	let reqCountBeforePrompt = 0;
	let promptReached = false;

	try {
		const browserWsUrl = await Promise.race([
			wsUrlPromise,
			new Promise((_, rej) => {
				const t = setTimeout(() => rej(new Error("DevTools URL timeout")), 10000);
				t.unref();
			}),
		]);
		browserCdp = await connectWs(browserWsUrl, runDeadline);
		const { targetInfos } = await browserCdp.send("Target.getTargets");
		const pageTarget = targetInfos.find((t) => t.type === "page");
		if (!pageTarget) throw new Error("No page target");
		const hostPort = browserWsUrl.match(/^ws:\/\/([^/]+)/)[1];
		pageCdp = await connectWs(`ws://${hostPort}/devtools/page/${pageTarget.targetId}`, runDeadline);

		await pageCdp.send("Page.enable");
		await pageCdp.send("Runtime.enable");
		await pageCdp.send("Network.enable");
		await pageCdp.send("Performance.enable");

		pageCdp.on("Network.loadingFinished", (p) => {
			if (!promptReached) {
				transferredBeforePrompt += p.encodedDataLength ?? 0;
				reqCountBeforePrompt++;
			}
		});
		pageCdp.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.text ?? "exception"));
		pageCdp.on("Runtime.consoleAPICalled", (p) => {
			if (p.type === "error" || p.type === "warning") {
				consoleErrors.push((p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" "));
			}
		});

		// Read-only page-clock instrumentation (same performance.now() clock for navigation,
		// keydown, guest fd_write echo, and rendered DOM MutationObserver + rAF paint).
		await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
			source: `(() => {
				window.__perf = {
					fetchStart: null,
					fetchEnd: null,
					hashMs: 0,
					compileMs: null,
					instantiateMs: null,
					bootCallAt: null,
					initPromptAt: null,
					initEnterAt: null,
					shellPromptAt: null,
					cmdEnterAt: null,
					cmdDoneAt: null,
					watchingCmd: false,
					out: "",
					// Active single-char echo probe state (same page clock):
					probeActive: false,
					probeChar: null,
					probeKeyDownAt: null,
					probeOutStartOff: 0,
					probeGuestEchoAt: null,
					probeDomBaselineCount: 0,
					probeDomPaintAt: null,
				};

				const countChar = (str, ch) => {
					let n = 0;
					for (let i = 0; i < str.length; i++) if (str[i] === ch) n++;
					return n;
				};

				// Capture-phase keydown listener on the page clock for init Enter, command Enter, and echo probes.
				window.addEventListener("keydown", (e) => {
					const now = performance.now();
					if (window.__perf.initPromptAt !== null && window.__perf.initEnterAt === null && e.key === "Enter") {
						window.__perf.initEnterAt = now;
					}
					if (window.__perf.watchingCmd && window.__perf.cmdEnterAt === null && e.key === "Enter") {
						window.__perf.cmdEnterAt = now;
					}
					if (window.__perf.probeActive && window.__perf.probeKeyDownAt === null && e.key === window.__perf.probeChar) {
						window.__perf.probeKeyDownAt = now;
					}
				}, true);

				// Observe NSH DOM updates and record rAF paint time when the echoed char renders.
				let moInstalled = false;
				const installObserver = () => {
					if (moInstalled || !document.body) return;
					moInstalled = true;
					const checkDom = () => {
						const p = window.__perf;
						if (!p.probeActive || p.probeKeyDownAt === null || p.probeDomPaintAt !== null) return;
						const txt = document.body ? document.body.innerText : "";
						if (countChar(txt, p.probeChar) > p.probeDomBaselineCount) {
							requestAnimationFrame(() => {
								if (p.probeActive && p.probeDomPaintAt === null) {
									p.probeDomPaintAt = performance.now();
								}
							});
						}
					};
					new MutationObserver(checkDom).observe(document.body, { childList: true, subtree: true, characterData: true });
				};
				window.addEventListener("DOMContentLoaded", installObserver, { once: true });

				const origFetch = window.fetch.bind(window);
				window.fetch = async function(input, init) {
					const u = input instanceof URL ? input.href : String(typeof input === "string" ? input : input?.url ?? input ?? "");
					const isAsset = u.includes("/kernel32.wasm") || u.includes("/initrd.tar");
					if (isAsset && window.__perf.fetchStart === null) window.__perf.fetchStart = performance.now();
					const res = await origFetch(input, init);
					if (isAsset) {
						const origAb = res.arrayBuffer.bind(res);
						res.arrayBuffer = async function() {
							const buf = await origAb();
							window.__perf.fetchEnd = performance.now();
							return buf;
						};
					}
					return res;
				};
				const origDigest = crypto.subtle.digest.bind(crypto.subtle);
				crypto.subtle.digest = async function(alg, data) {
					const t0 = performance.now();
					const out = await origDigest(alg, data);
					window.__perf.hashMs += performance.now() - t0;
					return out;
				};
				const origCompile = WebAssembly.compile.bind(WebAssembly);
				WebAssembly.compile = async function(bytes) {
					const t0 = performance.now();
					const mod = await origCompile(bytes);
					if (bytes && bytes.byteLength > 10 * 1024 * 1024) {
						window.__perf.compileMs = performance.now() - t0;
					}
					return mod;
				};
				const dec = new TextDecoder();
				const origInst = WebAssembly.instantiate.bind(WebAssembly);
				WebAssembly.instantiate = async function(mod, imports) {
					const wasi = imports && imports.wasi_snapshot_preview1;
					const mem = imports && imports.env && imports.env.memory;
					const isKernel = Boolean(wasi && typeof wasi.fd_write === "function" && mem && imports.unkernel);
					if (isKernel) {
						window.__perf.bootCallAt = performance.now();
						const origWrite = wasi.fd_write;
						wasi.fd_write = function(fd, iovs, iovsLen, nwritten) {
							if (fd === 1 || fd === 2) {
								try {
									const dv = new DataView(mem.buffer);
									const u8 = new Uint8Array(mem.buffer);
									for (let i = 0; i < iovsLen; i++) {
										const ptr = dv.getUint32(iovs + i * 8, true);
										const len = dv.getUint32(iovs + i * 8 + 4, true);
										if (len > 0) window.__perf.out += dec.decode(u8.slice(ptr, ptr + len), { stream: true });
									}
									const now = performance.now();
									const p = window.__perf;
									if (p.initPromptAt === null && /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(p.out)) {
										p.initPromptAt = now;
									}
									if (p.initPromptAt !== null && p.shellPromptAt === null && /\\n# $|^# $/m.test(p.out)) {
										p.shellPromptAt = now;
									}
									if (p.watchingCmd && p.cmdEnterAt !== null && p.cmdDoneAt === null) {
										const idx = p.out.lastIndexOf('uname -s)"');
										if (idx >= 0) {
											const tail = p.out.slice(idx);
											if (/^U=FreeBSD\\r?$/m.test(tail) && /\\n# $/.test(tail)) {
												p.cmdDoneAt = now;
											}
										}
									}
									if (p.probeActive && p.probeKeyDownAt !== null && p.probeGuestEchoAt === null) {
										if (p.out.slice(p.probeOutStartOff).includes(p.probeChar)) {
											p.probeGuestEchoAt = now;
										}
									}
								} catch {}
							}
							return origWrite.apply(this, arguments);
						};
					}
					const ti0 = performance.now();
					const inst = await origInst(mod, imports);
					if (isKernel) window.__perf.instantiateMs = performance.now() - ti0;
					return inst;
				};
			})();`,
		});

		const evalVal = async (expression) => {
			const r = await pageCdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
			if (r.exceptionDetails) throw new Error(r.exceptionDetails.text ?? "eval error");
			return r.result?.value;
		};
		const waitUntil = async (label, pred) => {
			while (Date.now() < runDeadline) {
				const v = await pred();
				if (v) return v;
				await new Promise((r) => setTimeout(r, 25));
			}
			throw new Error(`Timeout waiting for ${label}`);
		};
		const sendKey = async (key, code, vk, text = undefined) => {
			const down = { type: "keyDown", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk };
			if (text !== undefined) down.text = text;
			await pageCdp.send("Input.dispatchKeyEvent", down);
			await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
		};
		const sendEnter = async () => sendKey("Enter", "Enter", 13);

		const httpBeforeRun = httpLog.length;
		await pageCdp.send("Page.navigate", { url: targetUrl });

		await waitUntil("init prompt", async () => (await evalVal("Boolean(window.__perf && window.__perf.initPromptAt !== null)")));
		await sendEnter();

		await waitUntil("first usable sh prompt #", async () => (await evalVal("Boolean(window.__perf && window.__perf.shellPromptAt !== null)")));
		promptReached = true;
		sampleRssNow();

		// Measure first guest command on exact page clock (cmdEnterAt -> cmdDoneAt).
		await evalVal("window.__perf.watchingCmd = true; window.__perf.cmdEnterAt = null; window.__perf.cmdDoneAt = null;");
		await pageCdp.send("Input.insertText", { text: 'printf "U=%s\\n" "$(/usr/bin/uname -s)"' });
		await sendEnter();
		await waitUntil("U=FreeBSD + #", async () => (await evalVal("window.__perf.cmdDoneAt !== null")));
		sampleRssNow();

		// Measure 5 real CDP keyboard probes on exact same page clock:
		//   1) input_to_guest_fd_write_ms = probeGuestEchoAt - probeKeyDownAt
		//   2) input_to_rendered_dom_raf_ms = probeDomPaintAt - probeKeyDownAt
		// Use uncommon probe characters ('q', 'x', 'z', 'j', 'k') so DOM count strictly increments cleanly.
		const probeDefs = [
			["q", "KeyQ", 81],
			["x", "KeyX", 88],
			["z", "KeyZ", 90],
			["j", "KeyJ", 74],
			["k", "KeyK", 75],
		];
		const guestEchoMs = [];
		const domPaintMs = [];
		for (const [ch, code, vk] of probeDefs) {
			await evalVal(`(() => {
				const p = window.__perf;
				const txt = document.body ? document.body.innerText : "";
				let n = 0; for (let i = 0; i < txt.length; i++) if (txt[i] === ${JSON.stringify(ch)}) n++;
				p.probeActive = true;
				p.probeChar = ${JSON.stringify(ch)};
				p.probeKeyDownAt = null;
				p.probeOutStartOff = p.out.length;
				p.probeGuestEchoAt = null;
				p.probeDomBaselineCount = n;
				p.probeDomPaintAt = null;
			})()`);
			await sendKey(ch, code, vk, ch);
			await waitUntil(`echo+paint ${ch}`, async () => (await evalVal("window.__perf.probeGuestEchoAt !== null && window.__perf.probeDomPaintAt !== null")));
			const res = await evalVal("({ g: window.__perf.probeGuestEchoAt - window.__perf.probeKeyDownAt, d: window.__perf.probeDomPaintAt - window.__perf.probeKeyDownAt })");
			guestEchoMs.push(Number(res.g.toFixed(2)));
			domPaintMs.push(Number(res.d.toFixed(2)));
			await evalVal("window.__perf.probeActive = false;");
			await new Promise((r) => setTimeout(r, 25));
		}

		sampleRssNow();
		const perfData = await evalVal("({ fetchStart: window.__perf.fetchStart, fetchEnd: window.__perf.fetchEnd, hashMs: window.__perf.hashMs, compileMs: window.__perf.compileMs, instantiateMs: window.__perf.instantiateMs, bootCallAt: window.__perf.bootCallAt, initPromptAt: window.__perf.initPromptAt, initEnterAt: window.__perf.initEnterAt, shellPromptAt: window.__perf.shellPromptAt, cmdEnterAt: window.__perf.cmdEnterAt, cmdDoneAt: window.__perf.cmdDoneAt, ua: navigator.userAgent, hasUdf: /armuser: guest fault/.test(window.__perf.out) })");
		const cdpMetrics = await pageCdp.send("Performance.getMetrics");
		const metricMap = Object.fromEntries((cdpMetrics.metrics ?? []).map((m) => [m.name, m.value]));
		const runHttpReqs = httpLog.slice(httpBeforeRun);
		const httpErrors = runHttpReqs.filter((r) => r.status >= 400);

		const loadMs = (perfData.fetchStart !== null && perfData.fetchEnd !== null) ? perfData.fetchEnd - perfData.fetchStart : null;
		const bootToInitMs = (perfData.bootCallAt !== null && perfData.initPromptAt !== null) ? perfData.initPromptAt - perfData.bootCallAt : null;
		const initToShellMs = (perfData.initEnterAt !== null && perfData.shellPromptAt !== null) ? perfData.shellPromptAt - perfData.initEnterAt : null;
		const firstCmdMs = (perfData.cmdEnterAt !== null && perfData.cmdDoneAt !== null) ? perfData.cmdDoneAt - perfData.cmdEnterAt : null;

		const ok = !perfData.hasUdf &&
			httpErrors.length === 0 &&
			pageExceptions.length === 0 &&
			consoleErrors.length === 0 &&
			guestEchoMs.length === probeDefs.length &&
			domPaintMs.length === probeDefs.length;

		return {
			run: runIndex,
			ok,
			user_agent: perfData.ua,
			// Pre-kernel browser page + NSH UI startup time (navigation origin -> kernel32.wasm fetch start;
			// includes HTML/JS/NSH initialization, NOT pure NSH Wasm compile alone).
			navigation_to_kernel_fetch_ms: perfData.fetchStart !== null ? Number(perfData.fetchStart.toFixed(2)) : null,
			load_ms: loadMs !== null ? Number(loadMs.toFixed(2)) : null,
			hash_ms: Number(perfData.hashMs.toFixed(2)),
			compile_ms: perfData.compileMs !== null ? Number(perfData.compileMs.toFixed(2)) : null,
			instantiate_ms: perfData.instantiateMs !== null ? Number(perfData.instantiateMs.toFixed(2)) : null,
			boot_to_init_prompt_ms: bootToInitMs !== null ? Number(bootToInitMs.toFixed(2)) : null,
			init_to_shell_prompt_ms: initToShellMs !== null ? Number(initToShellMs.toFixed(2)) : null,
			navigation_to_first_usable_prompt_ms: perfData.shellPromptAt !== null ? Number(perfData.shellPromptAt.toFixed(2)) : null,
			first_command_ms: firstCmdMs !== null ? Number(firstCmdMs.toFixed(2)) : null,
			transferred_bytes_before_first_prompt: transferredBeforePrompt,
			http_requests_before_first_prompt: reqCountBeforePrompt,
			sampled_peak_process_group_rss_bytes: sampledPeakRssBytes || null,
			rss_sample_count: rssSampleCount,
			post_boot_js_heap_used_snapshot_bytes: Math.round(metricMap.JSHeapUsedSize ?? 0),
			post_boot_js_heap_total_snapshot_bytes: Math.round(metricMap.JSHeapTotalSize ?? 0),
			input_to_guest_fd_write_ms: guestEchoMs,
			input_to_rendered_dom_raf_ms: domPaintMs,
			http_error_count: httpErrors.length,
			page_exception_count: pageExceptions.length,
			console_error_count: consoleErrors.length,
		};
	} finally {
		clearInterval(rssInterval);
		pageCdp?.close();
		browserCdp?.close();
		if (child.exitCode === null && child.signalCode === null) {
			killGroup("SIGTERM");
			await new Promise((r) => {
				const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 1000);
				k.unref();
				child.once("exit", () => { clearTimeout(k); r(); });
			});
		} else {
			killGroup("SIGKILL");
		}
		try { child.stdout?.destroy(); child.stderr?.destroy(); child.unref(); } catch {}
		try { rmSync(tmpProfile, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
	}
}

const hostContractBytes = readFileSync(path.join(bundleDir, "host_contract.json"));
const hostContractSha256 = createHash("sha256").update(hostContractBytes).digest("hex");
const bundleHostContract = JSON.parse(hostContractBytes.toString("utf8"));
const contractLp = bundleHostContract.launch_parameters;

log(`starting ${browserRuns} fresh Headless Chromium profiles against ${bundleDir} (cmdline=${JSON.stringify(contractLp.cmdline)})`);
const httpLog = [];
const { server, verified } = createBundleServer({
	bundleRoot: bundleDir,
	cmdline: contractLp.cmdline,
	onRequest: (rec) => httpLog.push(rec),
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { port } = server.address();
// --page-query: the page's own options (?disk=0, ?net=0), to split their costs; none by default.
const pageQuery = getArg("--page-query") ?? "";
if (pageQuery && !/^\?[A-Za-z0-9=&]+$/.test(pageQuery)) throw new Error(`--page-query ${pageQuery}: not ?key=value&...`);
const targetUrl = `http://127.0.0.1:${port}/nsh/${pageQuery}`;

const browserSamples = [];
let browserFailures = 0;
let chromeUa = null;
try {
	for (let i = 0; i < browserRuns; i++) {
		try {
			const s = await runSingleFreshBrowser(i + 1, targetUrl, httpLog);
			if (s.user_agent && !chromeUa) chromeUa = s.user_agent;
			browserSamples.push(s);
			if (!s.ok) browserFailures++;
			if ((i + 1) % 5 === 0 || i === 0 || !s.ok) {
				log(s.ok
					? `browser ${i + 1}/${browserRuns}: nav->prompt=${s.navigation_to_first_usable_prompt_ms}ms compile=${s.compile_ms}ms cmd=${s.first_command_ms}ms fd_echo=${s.input_to_guest_fd_write_ms[0]}ms dom_raf=${s.input_to_rendered_dom_raf_ms[0]}ms peak_rss=${Math.round((s.sampled_peak_process_group_rss_bytes ?? 0) / 1048576)}MiB`
					: `browser ${i + 1}/${browserRuns}: FAILED`);
			}
		} catch (e) {
			browserFailures++;
			browserSamples.push({ run: i + 1, ok: false, error: e.message });
			log(`browser ${i + 1}/${browserRuns}: FAILED (${e.message})`);
		}
	}
} finally {
	server.closeAllConnections();
	await new Promise((r) => { const k = setTimeout(r, 500); k.unref(); server.close(() => { clearTimeout(k); r(); }); });
	try { server.unref(); } catch {}
}

function summarizeNode(samples) {
	const ok = samples.filter((s) => s.ok);
	return {
		runs_attempted: samples.length,
		runs_passed: ok.length,
		failure_count: samples.length - ok.length,
		process_launch_to_first_usable_prompt_ms: stats(ok.map((s) => s.process_launch_to_first_usable_prompt_ms)),
		node_process_startup_overhead_ms: stats(ok.map((s) => s.node_process_startup_overhead_ms)),
		worker_internal_to_first_usable_prompt_ms: stats(ok.map((s) => s.worker_internal_to_first_usable_prompt_ms)),
		load_ms: stats(ok.map((s) => s.load_ms)),
		hash_ms: stats(ok.map((s) => s.hash_ms)),
		compile_ms: stats(ok.map((s) => s.compile_ms)),
		instantiate_ms: stats(ok.map((s) => s.instantiate_ms)),
		boot_to_init_prompt_ms: stats(ok.map((s) => s.boot_to_init_prompt_ms)),
		init_to_shell_prompt_ms: stats(ok.map((s) => s.init_to_shell_prompt_ms)),
		first_command_ms: stats(ok.map((s) => s.first_command_ms)),
		transferred_bytes_before_first_prompt: stats(ok.map((s) => s.transferred_bytes_before_first_prompt)),
		os_peak_rss_bytes: stats(ok.map((s) => s.os_peak_rss_bytes)),
		post_boot_js_heap_used_snapshot_bytes: stats(ok.map((s) => s.post_boot_js_heap_used_snapshot_bytes)),
		input_to_guest_echo_ms: stats(ok.flatMap((s) => s.input_to_guest_echo_ms ?? [])),
	};
}

function summarizeBrowser(samples) {
	const ok = samples.filter((s) => s.ok);
	return {
		runs_attempted: samples.length,
		runs_passed: ok.length,
		failure_count: samples.length - ok.length,
		navigation_to_kernel_fetch_ms: stats(ok.map((s) => s.navigation_to_kernel_fetch_ms)),
		navigation_to_first_usable_prompt_ms: stats(ok.map((s) => s.navigation_to_first_usable_prompt_ms)),
		load_ms: stats(ok.map((s) => s.load_ms)),
		hash_ms: stats(ok.map((s) => s.hash_ms)),
		compile_ms: stats(ok.map((s) => s.compile_ms)),
		instantiate_ms: stats(ok.map((s) => s.instantiate_ms)),
		boot_to_init_prompt_ms: stats(ok.map((s) => s.boot_to_init_prompt_ms)),
		init_to_shell_prompt_ms: stats(ok.map((s) => s.init_to_shell_prompt_ms)),
		first_command_ms: stats(ok.map((s) => s.first_command_ms)),
		transferred_bytes_before_first_prompt: stats(ok.map((s) => s.transferred_bytes_before_first_prompt)),
		sampled_peak_process_group_rss_bytes: stats(ok.map((s) => s.sampled_peak_process_group_rss_bytes)),
		post_boot_js_heap_used_snapshot_bytes: stats(ok.map((s) => s.post_boot_js_heap_used_snapshot_bytes)),
		input_to_guest_fd_write_ms: stats(ok.flatMap((s) => s.input_to_guest_fd_write_ms ?? [])),
		input_to_rendered_dom_raf_ms: stats(ok.flatMap((s) => s.input_to_rendered_dom_raf_ms ?? [])),
	};
}

const isAcceptedRuntime = process.argv.includes("--accepted-runtime");
if (isAcceptedRuntime && shippedGateReport.release_approved !== true) {
	throw new Error("--accepted-runtime requires a bundle whose gates/aggregate_gate_report.json has release_approved=true");
}

const report = {
	schema: "al-kernel.freebsd-wasm.perf-baseline.v1",
	recorded_at: new Date().toISOString(),
	baseline_status: isAcceptedRuntime ? "accepted-runtime" : "provisional-pre-review",
	profile: "cold-fresh-process-and-fresh-browser-profile",
	note: isAcceptedRuntime
		? "Measured baseline on the reviewed source-built terminal-page NSH + strict-WASI FreeBSD/Wasm bundle (no performance changes); startup stops at first usable shell prompt and excludes shutdown. navigation_to_kernel_fetch_ms covers page navigation through NSH/page startup up to kernel32.wasm fetch start (not pure NSH Wasm compile alone). Input-to-guest-fd_write and input-to-rendered-DOM-rAF are measured separately on the same page clock."
		: "Measured baseline only (no performance changes); startup stops at first usable shell prompt and excludes shutdown. navigation_to_kernel_fetch_ms covers page navigation through NSH/page startup up to kernel32.wasm fetch start (not pure NSH Wasm compile alone). Input-to-guest-fd_write and input-to-rendered-DOM-rAF are measured separately on the same page clock. Pass --accepted-runtime only when measuring a reviewed release-approved bundle.",
	hardware,
	versions: {
		node: process.version,
		chrome_user_agent: chromeUa,
	},
	artifacts: {
		bundle_dir: bundleDir,
		manifest_schema: bundleManifest.schema,
		manifest_sha256: manifestSha256,
		pin_sha256: bundlePinSha256,
		kernel32_sha256: verified.wasmSha256,
		kernel32_bytes: verified.wasmBytes.length,
		initrd_sha256: verified.initrdSha256,
		initrd_bytes: verified.initrdBytes.length,
		nsh_profile: bundlePin?.nsh_web?.profile ?? null,
		nsh_file_count: nshSubtree.file_count,
		nsh_tree_sha256: nshSubtree.tree_sha256,
		nsh_shipped_wasm_file: shippedNshWasm.file,
		nsh_shipped_wasm_bytes: shippedNshWasm.bytes,
		nsh_shipped_wasm_sha256: shippedNshWasm.sha256,
		nsh_browser_wasm_source_sha256: bundlePin?.nsh_web?.nsh_browser_wasm_sha256 ?? null,
		host_contract_sha256: hostContractSha256,
		host_contract_schema: bundleHostContract.schema,
		host_contract_version: bundleHostContract.contract_version,
		launch_parameters: {
			cmdline: contractLp.cmdline,
			memory_mib: contractLp.memory_mib.tested_profile,
			cpus: contractLp.cpus,
			jit: contractLp.jit,
		},
		release_compliance_gate: bundleManifest.release_compliance_gate,
	},
	summary: {
		node: summarizeNode(nodeSamples),
		chromium_nsh: summarizeBrowser(browserSamples),
	},
	raw_samples: {
		node: nodeSamples,
		chromium_nsh: browserSamples,
	},
};

writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	recorded_at: report.recorded_at,
	hardware: report.hardware,
	versions: report.versions,
	artifacts: report.artifacts,
	summary: report.summary,
	report_path: outJson,
}, null, 2));

if (nodeFailures > 0 || browserFailures > 0) {
	process.exit(1);
}
