#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1.3 Experimental Memory-Floor Bisection Harness (Measurement Only).
//
// - NEVER modifies PIN.json, host_contract.json, or shipped release bundles.
// - Serves Chromium from mktemp scratch copies with a test-only memory_mib override.
// - Pads accept-root-d8fed4582e45.tar in scratch to each profile's exact initrd.tar
//   size (5,580,800 B minimal / 11,059,200 B interactive) with a deterministic dummy
//   file so md0 memory pressure matches without modifying guest_accept.c or shipped tars.
// - Full workload per step (Node v24.24.0 + HeadlessChrome 159):
//     1. Profile workload: boot, uname, fork/exec+pipeline+signal, vi save/readback
//        (interactive profile), 5.12 MB multibyte UTF-8 flood, clean poweroff.
//     2. Diagnostic workload: padded accept-root (sigaltstack, mmap/COW, pthread,
//        el0_inject_compiled_out, clean poweroff).
// - Preserves all failed samples and per-boot console tails.
// - 4 MiB bisection granularity; full 5+5 boots at 256 MiB, margin candidate
//   ceil16(max(floor * 1.5, floor + 32)), floor M_min, and boundary failure M_min - 4.
//
// Usage:
//   node freebsd/kernel/test_p1_memory_floor.mjs \
//     [--profiles minimal,interactive] [--boots 5] [--only-mibs 64,68] \
//     [--accept-root PATH] [--out PATH]

import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
	cpSync,
	existsSync,
	lstatSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	realpathSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const REPO = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const EXPECTED_KERNEL_SHA = "647cf699d3f660456edad5463ee96167155c00f2a73f8f183dbbaa16530eee5d";
const EXPECTED_ACCEPT_ROOT_SHA = "d8fed4582e45aa24d9a916c69431de673f685bc8a01d731e41abcde193d59db8";
const DEFAULT_ACCEPT_ROOT =
	"/var/folders/43/p31kd069491_b11vsq9x67300000gn/T/fbsd-guest-accept-candidate-VbOaBK/accept-root-d8fed4582e45.tar";

const POWEROFF_CMD = 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1';
const FLOOD_PAD = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28);
const FLOOD_CMD =
	`B="U8_$(printf '\\344\\270\\255\\346\\226\\207_\\360\\237\\230\\200')_${FLOOD_PAD}"; ` +
	`printf "%s_%s\\n" FLOOD START; i=0; while [ $i -lt 5000 ]; do printf "%s\\n" "$B"; i=$((i+1)); done; ` +
	`printf "%s=%d\\n" FLOOD_DONE_OK 5000`;
const VI_MARKER = "AlKernel vi line";

const MIME = {
	".html": "text/html; charset=utf-8",
	".js": "application/javascript; charset=utf-8",
	".mjs": "application/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".svg": "image/svg+xml",
	".png": "image/png",
	".woff2": "font/woff2",
	".ttf": "font/ttf",
	".bin": "application/octet-stream",
};

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function stats(arr) {
	const vals = arr.filter((v) => typeof v === "number" && Number.isFinite(v));
	if (!vals.length) return { count: 0, min: null, p50: null, p95: null, max: null, mean: null };
	const s = [...vals].sort((a, b) => a - b);
	const pick = (p) => Math.round(s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))]);
	const mean = Math.round(s.reduce((a, b) => a + b, 0) / s.length);
	return { count: s.length, min: Math.round(s[0]), p50: pick(0.5), p95: pick(0.95), max: Math.round(s[s.length - 1]), mean };
}

function parseGuestRamMarkers(text) {
	const realM = text.match(/real memory\s*=\s*(\d+)\s*\(([^)]+)\)/);
	const availM = text.match(/avail memory\s*=\s*(\d+)\s*\(([^)]+)\)/);
	const md0M = text.match(/md0:\s*Embedded image\s*(\d+)\s*bytes/);
	return {
		real_memory_bytes: realM ? Number(realM[1]) : null,
		real_memory_label: realM ? realM[2].trim() : null,
		avail_memory_bytes: availM ? Number(availM[1]) : null,
		avail_memory_label: availM ? availM[2].trim() : null,
		md0_bytes: md0M ? Number(md0M[1]) : null,
	};
}

function categorizeFailure(consoleText, errorStr, exitObj) {
	const t = consoleText || "";
	const e = errorStr || "";
	if (/WebAssembly\.Memory|out of memory|RangeError.*memory|instantiate/i.test(e)) return "wasm_memory_or_instantiate_error";
	if (/armuser:.*oom|machdep\.armuser_oom_kills/i.test(t)) return "guest_armuser_oom_kill";
	if (/out of swap space|was killed:.*allocate a page|was killed:.*out of swap/i.test(t)) return "guest_vm_oom_kill";
	if (/panic:|PANIC|KDB: enter|fatal kernel/i.test(t) || exitObj?.kind === "panic") return "guest_kernel_panic";
	if (/armuser: guest fault/i.test(t)) return "guest_udf_or_fault";
	if (/ENOSPC|No space left on device|Cannot allocate memory|ENOMEM/i.test(t)) return "guest_tmpfs_or_enomem";
	if (/mountroot>/i.test(t)) return "mountroot_failed";
	if (/Timeout|Timed out/i.test(e) || exitObj?.reason === "timeout") return "timeout_or_hang";
	if (exitObj && (exitObj.kind !== "halt" || exitObj.code !== 0)) return `unclean_exit_${exitObj.kind}_${exitObj.code}`;
	return "workload_check_failed";
}

function tailOf(s, maxChars = 2000) {
	if (!s) return "";
	return s.length <= maxChars ? s : s.slice(-maxChars);
}

// ---- Deterministic USTAR padding for accept-root ----
function buildPaddedAcceptTar(baseTarBytes, targetBytes) {
	if (baseTarBytes.length % 512 !== 0) throw new Error(`Base tar size ${baseTarBytes.length} not a multiple of 512`);
	if (targetBytes % 512 !== 0) throw new Error(`Target tar size ${targetBytes} not a multiple of 512`);
	// Strip trailing all-zero 512-byte EOF blocks.
	let bodyLen = baseTarBytes.length;
	while (bodyLen >= 512) {
		let allZero = true;
		for (let i = bodyLen - 512; i < bodyLen; i++) {
			if (baseTarBytes[i] !== 0) {
				allZero = false;
				break;
			}
		}
		if (!allZero) break;
		bodyLen -= 512;
	}
	const padDataBytes = targetBytes - bodyLen - 512 - 1024;
	if (padDataBytes <= 0 || padDataBytes % 512 !== 0) {
		throw new Error(`Invalid padDataBytes=${padDataBytes} for target=${targetBytes}, bodyLen=${bodyLen}`);
	}
	const hdr = Buffer.alloc(512, 0);
	hdr.write("p1_md0_pad.bin", 0, "ascii");
	hdr.write("0000444\0", 100, "ascii");
	hdr.write("0000000\0", 108, "ascii");
	hdr.write("0000000\0", 116, "ascii");
	hdr.write(padDataBytes.toString(8).padStart(11, "0") + "\0", 124, "ascii");
	hdr.write("00000000000\0", 136, "ascii");
	hdr.fill(0x20, 148, 156); // checksum placeholder spaces
	hdr.write("0", 156, "ascii"); // regular file
	hdr.write("ustar\0", 257, "ascii");
	hdr.write("00", 263, "ascii");
	let sum = 0;
	for (let i = 0; i < 512; i++) sum += hdr[i];
	hdr.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
	const out = Buffer.concat([
		baseTarBytes.subarray(0, bodyLen),
		hdr,
		Buffer.alloc(padDataBytes, 0),
		Buffer.alloc(1024, 0),
	]);
	if (out.length !== targetBytes) throw new Error(`Padded tar length ${out.length} !== ${targetBytes}`);
	return out;
}

// ============================================================================
// NODE CHILD WORKER (`--node-worker`)
// ============================================================================
if (process.argv.includes("--node-worker")) {
	const bundleDir = getArg("--bundle");
	const memMiB = Number(getArg("--mem"));
	const workload = getArg("--workload"); // "profile" | "diag"
	const profile = getArg("--profile"); // "minimal" | "interactive"
	const initrdPath = getArg("--initrd");
	const expectedMd0Bytes = Number(getArg("--expected-md0-bytes"));

	const { verifySelfContainedBundle } = await import(pathToFileURL(path.join(bundleDir, "bin/verify_bundle.mjs")).href);
	const { Kernel } = await import(pathToFileURL(path.join(bundleDir, "js/core/kernel.ts")).href);
	const verified = verifySelfContainedBundle(bundleDir);
	const initrdBytes = initrdPath ? readFileSync(initrdPath) : verified.initrdBytes;
	const cmdline = workload === "diag" ? "" : verified.hostContract.launch_parameters.cmdline;

	const dec = new TextDecoder();
	const enc = new TextEncoder();
	const t0 = performance.now();
	let consoleText = "";
	let floodActive = false;
	let floodFirstSeen = false;
	let floodBytes = 0;
	let floodLines = 0;
	let floodHasReplacement = false;
	let floodLineBuf = "";
	let stage = workload === "diag" ? "diag" : "boot";
	let viStartLen = 0;
	let viAcked = false;
	let viSentEdit = false;
	let viDone = false;
	let floodDone = false;

	try {
		const mod = new WebAssembly.Module(verified.wasmBytes);
		const kernel = new Kernel({
			module: mod,
			memoryMiB: memMiB,
			cmdline,
			initrd: new Uint8Array(initrdBytes),
			cpus: 1,
			jit: false,
			write: (chunk) => {
				const s = dec.decode(chunk, { stream: true });
				if (floodActive) {
					if (!floodFirstSeen) {
						const idx = s.indexOf("FLOOD_START");
						if (idx >= 0) {
							floodFirstSeen = true;
							const tail = s.slice(idx);
							floodBytes += Buffer.byteLength(tail, "utf8");
							if (tail.includes("\uFFFD")) floodHasReplacement = true;
							floodLineBuf += tail;
						}
					} else {
						floodBytes += chunk.byteLength;
						if (s.includes("\uFFFD")) floodHasReplacement = true;
						floodLineBuf += s;
					}
					const parts = floodLineBuf.split("\n");
					floodLineBuf = parts.pop() ?? "";
					for (const line of parts) {
						if (line.includes("U8_中文_😀_")) floodLines++;
						if (/^FLOOD_DONE_OK=5000\r?$/.test(line)) {
							floodDone = true;
							floodActive = false;
							consoleText += "\nFLOOD_DONE_OK=5000\n";
							stage = "poweroff";
							setTimeout(() => kernel.sendInput(enc.encode(`${POWEROFF_CMD}\n`)), 30);
						}
					}
					return;
				}
				consoleText += s;
				// Cap non-flood consoleText growth while preserving boot header + tail.
				if (consoleText.length > 65536) {
					consoleText = consoleText.slice(0, 8192) + "\n...[truncated]...\n" + consoleText.slice(-32768);
				}

				if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText)) {
					stage = "init_sent";
					setTimeout(() => kernel.sendInput(enc.encode("\n")), 40);
				} else if (stage === "init_sent" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(consoleText)) {
					stage = "basic_cmd";
					const cmd = [
						'trap \'printf "%s_%s\\n" TRAP USR1_OK\' USR1; kill -USR1 $$',
						'(echo PIPE_A; echo PIPE_B) | (read x; read y; printf "%s=%s+%s\\n" PIPE_OK "$x" "$y")',
						'printf "%s=%s\\n%s=%s\\n" UNAME_S "$(/usr/bin/uname -s)" UNAME_M "$(/usr/bin/uname -m)"',
						'printf "%s=1\\n" BASIC_DONE',
					].join("; ") + "\n";
					setTimeout(() => kernel.sendInput(enc.encode(cmd)), 40);
				} else if (stage === "basic_cmd" && /^BASIC_DONE=1\r?$/m.test(consoleText)) {
					if (profile === "interactive") {
						stage = "mount_tmpfs";
						setTimeout(
							() =>
								kernel.sendInput(
									enc.encode('mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp && printf "%s=%s\\n" TMPFS_MOUNT "$?"\n'),
								),
							40,
						);
					} else {
						stage = "flood";
						floodActive = true;
						setTimeout(() => kernel.sendInput(enc.encode(`${FLOOD_CMD}\n`)), 40);
					}
				} else if (stage === "mount_tmpfs" && /^TMPFS_MOUNT=0\r?$/m.test(consoleText)) {
					stage = "vi_start";
					viStartLen = consoleText.length;
					setTimeout(
						() => kernel.sendInput(enc.encode('TERM=xterm /usr/bin/vi /tmp/vi_test.txt; printf "\\n%s=%s\\n" VI_EXIT "$?"\n')),
						40,
					);
				} else if (stage === "vi_start") {
					const delta = consoleText.slice(viStartLen);
					if (!viSentEdit && delta.includes("\x1b[") && (delta.includes("Press any key to continue:") || delta.includes("/tmp/vi_test.txt"))) {
						viSentEdit = true;
						const needsAck = delta.includes("Press any key to continue:");
						setTimeout(() => {
							if (needsAck && !viAcked) {
								viAcked = true;
								kernel.sendInput(enc.encode("\r"));
							}
							setTimeout(() => {
								kernel.sendInput(enc.encode("i"));
								setTimeout(() => {
									kernel.sendInput(enc.encode(VI_MARKER));
									setTimeout(() => {
										kernel.sendInput(enc.encode("\x1b"));
										setTimeout(() => {
											kernel.sendInput(enc.encode(":wq\r"));
										}, 120);
									}, 120);
								}, 120);
							}, needsAck ? 250 : 120);
						}, 200);
					}
					if (/^VI_EXIT=0\r?$/m.test(consoleText)) {
						stage = "vi_readback";
						setTimeout(
							() => kernel.sendInput(enc.encode('IFS= read -r vline < /tmp/vi_test.txt; printf "%s=%s\\n" VI_READBACK "$vline"\n')),
							40,
						);
					}
				} else if (stage === "vi_readback" && new RegExp(`^VI_READBACK=${VI_MARKER}\\r?$`, "m").test(consoleText)) {
					viDone = true;
					stage = "flood";
					floodActive = true;
					setTimeout(() => kernel.sendInput(enc.encode(`${FLOOD_CMD}\n`)), 40);
				}
			},
			log: () => {},
		});
		kernel.setConsoleSize(160, 34);
		const timeoutMs = workload === "diag" ? 30000 : 90000;
		const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), timeoutMs);
		const exitRes = await kernel.boot();
		clearTimeout(timer);
		const elapsedMs = Math.round(performance.now() - t0);
		const actualMemBytes = kernel.memory?.buffer?.byteLength ?? null;
		const guestRam = parseGuestRamMarkers(consoleText);

		let checks;
		if (workload === "diag") {
			checks = {
				actual_wasm_memory_matches_requested: actualMemBytes === memMiB * 1024 * 1024,
				md0_size_matches_profile: guestRam.md0_bytes === expectedMd0Bytes,
				accept_start_pid1: /ACCEPT_START pid=1/.test(consoleText),
				t1_sigaltstack_pass: /^ACCEPT_SIGALTSTACK=PASS\r?$/m.test(consoleText),
				t2_mmap_cow_pass: /^ACCEPT_MMAP_COW=PASS\r?$/m.test(consoleText),
				t3_pthread_pass: /^ACCEPT_PTHREAD=PASS\r?$/m.test(consoleText),
				accept_all_pass_pid1_intact: /^ACCEPT_ALL=PASS\r?$/m.test(consoleText),
				el0_inject_compiled_out: /^ACCEPT_EL0_INJECT_COMPILED_OUT=PASS\r?$/m.test(consoleText),
				no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
				no_guest_oom_or_panic: !/out of swap space|armuser:.*oom|panic:/i.test(consoleText),
				clean_poweroff_halt: exitRes.kind === "halt" && exitRes.code === 0 && /All buffers synced\./.test(consoleText),
			};
		} else {
			checks = {
				actual_wasm_memory_matches_requested: actualMemBytes === memMiB * 1024 * 1024,
				md0_size_matches_profile: guestRam.md0_bytes === expectedMd0Bytes,
				banner_present: /FreeBSD 16\.0-CURRENT UNKERNEL_SLICE arm64/.test(consoleText),
				tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText),
				sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\r?$/m.test(consoleText),
				forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B\r?$/m.test(consoleText),
				uname_s_freebsd: /^UNAME_S=FreeBSD\r?$/m.test(consoleText),
				uname_m_arm64: /^UNAME_M=arm64\r?$/m.test(consoleText),
				...(profile === "interactive" ? { vi_save_and_readback_ok: viDone } : {}),
				flood_5mb_complete: floodDone && floodLines === 5000 && floodBytes >= 5_000_000 && !floodHasReplacement,
				no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
				no_guest_oom_or_panic: !/out of swap space|armuser:.*oom|panic:/i.test(consoleText),
				clean_poweroff_halt: exitRes.kind === "halt" && exitRes.code === 0 && /All buffers synced\./.test(consoleText),
			};
		}
		const passed = Object.values(checks).every(Boolean);
		console.log(
			JSON.stringify({
				passed,
				elapsed_ms: elapsedMs,
				requested_memory_mib: memMiB,
				actual_wasm_memory_bytes: actualMemBytes,
				guest_ram: guestRam,
				os_peak_rss_bytes: process.resourceUsage().maxRSS * 1024,
				...(workload === "profile"
					? { flood: { lines: floodLines, bytes: floodBytes, has_replacement: floodHasReplacement, done: floodDone } }
					: {}),
				exit: { kind: exitRes.kind, code: exitRes.code, reason: exitRes.reason },
				checks,
				failure_mode: passed ? null : categorizeFailure(consoleText, null, exitRes),
				console_tail: tailOf(consoleText, 2000),
			}),
		);
	} catch (err) {
		const errStr = String(err?.stack || err);
		console.log(
			JSON.stringify({
				passed: false,
				elapsed_ms: Math.round(performance.now() - t0),
				requested_memory_mib: memMiB,
				guest_ram: parseGuestRamMarkers(consoleText),
				os_peak_rss_bytes: process.resourceUsage().maxRSS * 1024,
				error: errStr,
				failure_mode: categorizeFailure(consoleText, errStr, null),
				console_tail: tailOf(consoleText, 2000),
			}),
		);
	}
	process.exit(0);
}

// ============================================================================
// CONTROLLER HELPERS
// ============================================================================
async function runNodeBoot({ bundleDir, memMiB, workload, profile, initrdPath, expectedMd0Bytes }) {
	return new Promise((resolve) => {
		const args = [
			SELF,
			"--node-worker",
			"--bundle",
			bundleDir,
			"--mem",
			String(memMiB),
			"--workload",
			workload,
			"--profile",
			profile,
			"--expected-md0-bytes",
			String(expectedMd0Bytes),
		];
		if (initrdPath) args.push("--initrd", initrdPath);
		const child = spawn(process.execPath, args, { cwd: REPO, stdio: ["ignore", "pipe", "pipe"] });
		let out = "";
		let err = "";
		child.stdout.on("data", (d) => {
			out += d.toString("utf8");
		});
		child.stderr.on("data", (d) => {
			err += d.toString("utf8");
		});
		const killTimer = setTimeout(() => {
			try {
				child.kill("SIGKILL");
			} catch {}
		}, 110000);
		killTimer.unref();
		child.once("exit", (code, sig) => {
			clearTimeout(killTimer);
			try {
				const lines = out.trim().split("\n");
				resolve(JSON.parse(lines[lines.length - 1]));
			} catch {
				const errStr = `exit=${code}/${sig} stdout=${out.slice(-400)} stderr=${err.slice(-400)}`;
				resolve({
					passed: false,
					requested_memory_mib: memMiB,
					error: errStr,
					failure_mode: categorizeFailure(out, errStr, null),
					console_tail: tailOf(out + "\n" + err, 2000),
				});
			}
		});
	});
}

function sampleProcessGroupRssBytes(pgid) {
	try {
		const out = execFileSync("ps", ["-ax", "-o", "pgid=,rss="], { encoding: "utf8", timeout: 1000 });
		let totalKb = 0;
		for (const line of out.split("\n")) {
			const parts = line.trim().split(/\s+/);
			if (parts.length === 2 && Number(parts[0]) === pgid) {
				const kb = Number(parts[1]);
				if (Number.isFinite(kb)) totalKb += kb;
			}
		}
		return totalKb > 0 ? totalKb * 1024 : null;
	} catch {
		return null;
	}
}

class CdpClient {
	constructor(ws) {
		this.ws = ws;
		this.nextId = 1;
		this.pending = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id && this.pending.has(msg.id)) {
				const p = this.pending.get(msg.id);
				this.pending.delete(msg.id);
				if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else p.resolve(msg.result);
			}
		});
	}
	send(method, params = {}, timeoutMs = 20000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CDP timeout: ${method}`));
			}, timeoutMs);
			t.unref();
			this.pending.set(id, {
				resolve: (v) => {
					clearTimeout(t);
					resolve(v);
				},
				reject: (e) => {
					clearTimeout(t);
					reject(e);
				},
			});
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() {
		try {
			this.ws.close();
		} catch {}
	}
}

async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((resolve, reject) => {
		const t = setTimeout(() => reject(new Error("WS open timeout")), 10000);
		t.unref();
		ws.addEventListener(
			"open",
			() => {
				clearTimeout(t);
				resolve();
			},
			{ once: true },
		);
		ws.addEventListener(
			"error",
			(e) => {
				clearTimeout(t);
				reject(new Error(`WS error: ${e.message ?? e}`));
			},
			{ once: true },
		);
	});
	return new CdpClient(ws);
}

// Instrumented inline host.js (identical to shipped bundle nsh/host.js, with
// test-only hooks for capturing guest output, flood byte/line counters, and exit status).
function makeInstrumentedHostJs(origHostJs) {
	// Wrap Kernel's write callback and exit event in page globals without changing runtime behavior.
	let patched = origHostJs;
	if (!patched.includes('player.hostEvent("freebsd.output", { data: pending })')) {
		throw new Error("Unexpected nsh/host.*.js structure (missing freebsd.output)");
	}
	patched = patched.replace(
		'if (pending) player.hostEvent("freebsd.output", { data: pending });',
		`if (pending) { if (window.__p13OnOutput) window.__p13OnOutput(pending); player.hostEvent("freebsd.output", { data: pending }); }`,
	);
	patched = patched.replace(
		'player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason });',
		`window.__p13Exit = { kind: r.kind, code: r.code, reason: r.reason }; player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason });`,
	);
	return patched;
}

async function createScratchBundleServer({ scratchBundleDir, wasmBytes, wasmSha, initrdBytes, initrdSha, cmdline, memMiB }) {
	const { resolveAuditedJsFile } = await import(pathToFileURL(path.join(scratchBundleDir, "bin/host_allowlist.mjs")).href);
	const nshRoot = realpathSync(path.join(scratchBundleDir, "nsh"));
	const hostJsName = readdirSync(nshRoot).find((f) => /^host\.[0-9a-f]+\.js$/.test(f));
	if (!hostJsName) throw new Error(`Could not locate hashed host.*.js in ${nshRoot}`);
	const origHostJs = readFileSync(path.join(nshRoot, hostJsName), "utf8");
	const instrumentedHostJs = makeInstrumentedHostJs(origHostJs);
	const hostJsUrlPath = `/nsh/${hostJsName}`;
	const manifest = JSON.parse(readFileSync(path.join(scratchBundleDir, "manifest.json"), "utf8"));
	const bootJson = JSON.stringify({
		schema: manifest.schema,
		policy: manifest.policy,
		experimental: true,
		release_approved: false,
		release_compliance_gate: "experimental_p1_3_memory_floor",
		cmdline,
		memoryMiB: memMiB,
		kernel: { file: "/kernel32.wasm", bytes: wasmBytes.length, sha256: wasmSha },
		initrd: { file: "/initrd.tar", bytes: initrdBytes.length, sha256: initrdSha },
	});
	const httpErrors = [];
	const server = createServer((req, res) => {
		const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
		const finish = (status, body, ct = "text/plain; charset=utf-8") => {
			if (status >= 400) httpErrors.push({ path: p, status });
			res.writeHead(status, { "content-type": ct, "cache-control": "no-store" });
			res.end(body);
		};
		if (p === "/favicon.ico") {
			res.writeHead(204);
			res.end();
			return;
		}
		if (p === "/candidate-boot.json") return finish(200, bootJson, "application/json; charset=utf-8");
		if (p === "/kernel32.wasm") return finish(200, wasmBytes, "application/wasm");
		if (p === "/initrd.tar") return finish(200, initrdBytes, "application/octet-stream");
		if (p === hostJsUrlPath) return finish(200, instrumentedHostJs, "application/javascript; charset=utf-8");
		if (p.startsWith("/js/")) {
			const r = resolveAuditedJsFile(scratchBundleDir, p);
			return r ? finish(200, stripTypeScriptTypes(r.source, { mode: "strip" }), "application/javascript; charset=utf-8") : finish(403, "Forbidden");
		}
		if (p === "/" || p === "/nsh" || p === "/nsh/" || p.startsWith("/nsh/")) {
			if (p === "/" || p === "/nsh") {
				res.writeHead(302, { location: "/nsh/" });
				res.end();
				return;
			}
			const rel = p === "/nsh/" ? "index.html" : p.slice("/nsh/".length);
			const full = path.join(nshRoot, rel);
			if (!existsSync(full)) return finish(404, "Not found");
			const st = lstatSync(full);
			if (st.isSymbolicLink() || !st.isFile()) return finish(403, "Forbidden");
			const realFull = realpathSync(full);
			if (!realFull.startsWith(nshRoot + path.sep)) return finish(403, "Forbidden");
			return finish(200, readFileSync(realFull), MIME[path.extname(realFull).toLowerCase()] ?? "application/octet-stream");
		}
		return finish(404, "Not found");
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	return {
		port: server.address().port,
		httpErrors,
		close: async () => {
			server.closeAllConnections();
			await new Promise((r) => {
				const k = setTimeout(r, 400);
				k.unref();
				server.close(() => {
					clearTimeout(k);
					r();
				});
			});
		},
	};
}

async function runBrowserBoot({ scratchBundleDir, wasmBytes, wasmSha, initrdBytes, initrdSha, memMiB, workload, profile, expectedMd0Bytes }) {
	const hostContract = JSON.parse(readFileSync(path.join(scratchBundleDir, "host_contract.json"), "utf8"));
	const cmdline = workload === "diag" ? "" : hostContract.launch_parameters.cmdline;
	const srv = await createScratchBundleServer({
		scratchBundleDir,
		wasmBytes,
		wasmSha,
		initrdBytes,
		initrdSha,
		cmdline,
		memMiB,
	});
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), `fbsd-p13-${profile}-${workload}-${memMiB}-`));
	const child = spawn(
		CHROME_BIN,
		[
			"--headless=new",
			"--disable-gpu",
			"--no-first-run",
			"--no-default-browser-check",
			"--window-size=1280,800",
			"--remote-debugging-port=0",
			`--user-data-dir=${path.join(tmpDir, "profile")}`,
			"--enable-features=WebAssemblyJSPromiseIntegration",
			"about:blank",
		],
		{ stdio: ["ignore", "pipe", "pipe"], detached: true },
	);
	const killGroup = (sig) => {
		try {
			process.kill(-child.pid, sig);
		} catch {}
		try {
			child.kill(sig);
		} catch {}
	};
	let peakRssBytes = 0;
	const rssTimer = setInterval(() => {
		const rss = sampleProcessGroupRssBytes(child.pid);
		if (rss && rss > peakRssBytes) peakRssBytes = rss;
	}, 100);
	rssTimer.unref();

	let wsRes;
	let wsRej;
	let stderrBuf = "";
	const wsProm = new Promise((res, rej) => {
		wsRes = res;
		wsRej = rej;
	});
	child.stderr.on("data", (d) => {
		stderrBuf += d.toString("utf8");
		const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
		if (m) wsRes(m[1]);
	});
	child.once("error", wsRej);
	child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (${c}/${s})`)));

	let browserCdp;
	let pageCdp;
	const t0 = performance.now();
	let guestOut = "";
	let pageErrors = [];
	try {
		const wsUrl = await wsProm;
		browserCdp = await connectWs(wsUrl);
		const { targetId } = await browserCdp.send("Target.createTarget", { url: "about:blank" });
		pageCdp = await connectWs(`ws://${new URL(wsUrl).host}/devtools/page/${targetId}`);
		await pageCdp.send("Page.enable");
		await pageCdp.send("Runtime.enable");
		await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
			source: `
				window.__p13WasmMemBytes = [];
				const OrigMem = WebAssembly.Memory;
				WebAssembly.Memory = function(d){ const m = new OrigMem(d); window.__p13WasmMemBytes.push(m.buffer.byteLength); return m; };
				WebAssembly.Memory.prototype = OrigMem.prototype;
				window.__p13Out = "";
				window.__p13Exit = null;
				window.__p13Errors = [];
				window.addEventListener("error", (e) => window.__p13Errors.push(String(e.message || e)));
				window.addEventListener("unhandledrejection", (e) => window.__p13Errors.push(String(e.reason || e)));
				window.__p13Flood = { active: false, firstSeen: false, bytes: 0, lines: 0, hasReplacement: false, done: false, buf: "" };
				const enc = new TextEncoder();
				window.__p13OnOutput = (text) => {
					const f = window.__p13Flood;
					if (f.active) {
						if (!f.firstSeen) {
							const idx = text.indexOf("FLOOD_START");
							if (idx >= 0) {
								f.firstSeen = true;
								const tail = text.slice(idx);
								f.bytes += enc.encode(tail).byteLength;
								if (tail.includes("\\uFFFD")) f.hasReplacement = true;
								f.buf += tail;
							}
						} else {
							f.bytes += enc.encode(text).byteLength;
							if (text.includes("\\uFFFD")) f.hasReplacement = true;
							f.buf += text;
						}
						const parts = f.buf.split("\\n");
						f.buf = parts.pop() ?? "";
						for (const line of parts) {
							if (line.includes("U8_中文_😀_")) f.lines++;
							if (/^FLOOD_DONE_OK=5000\\r?$/.test(line)) {
								f.done = true;
								f.active = false;
								window.__p13Out += "\\nFLOOD_DONE_OK=5000\\n";
							}
						}
						return;
					}
					window.__p13Out += text;
					if (window.__p13Out.length > 65536) {
						window.__p13Out = window.__p13Out.slice(0, 8192) + "\\n...[truncated]...\\n" + window.__p13Out.slice(-32768);
					}
				};
			`,
		});
		const evalVal = async (expr) => {
			const r = await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true });
			if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
			return r.result?.value;
		};
		const totalBudgetMs = workload === "diag" ? 35000 : 100000;
		const deadline = Date.now() + totalBudgetMs;
		const waitUntil = async (label, pred) => {
			while (Date.now() < deadline) {
				const v = await pred();
				if (v) return v;
				// Fail fast on guest panic or unhandled page error.
				const earlyExit = await evalVal("window.__p13Exit").catch(() => null);
				if (earlyExit && earlyExit.kind === "panic") {
					throw new Error(`Guest kernel panic while waiting for ${label} (code=${earlyExit.code})`);
				}
				const errs = await evalVal("window.__p13Errors").catch(() => []);
				if (errs && errs.length > 0) {
					throw new Error(`Page error while waiting for ${label}: ${errs[0]}`);
				}
				await new Promise((r) => setTimeout(r, 50));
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
		const sendLine = async (line) => {
			await pageCdp.send("Input.insertText", { text: line });
			await sendEnter();
		};

		await pageCdp.send("Page.navigate", { url: `http://127.0.0.1:${srv.port}/nsh/` });

		let viDone = false;
		let floodState = null;

		if (workload === "diag") {
			await waitUntil("diag halt", async () => {
				const ex = await evalVal("window.__p13Exit");
				return ex ? ex : null;
			});
		} else {
			await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("window.__p13Out")));
			await new Promise((r) => setTimeout(r, 100));
			await sendEnter();
			await waitUntil("shell prompt", async () => /(?:^|\n)# (?=$|\r|\n|\[)/.test(await evalVal("window.__p13Out")));

			const basicCmd = [
				'trap \'printf "%s_%s\\n" TRAP USR1_OK\' USR1; kill -USR1 $$',
				'(echo PIPE_A; echo PIPE_B) | (read x; read y; printf "%s=%s+%s\\n" PIPE_OK "$x" "$y")',
				'printf "%s=%s\\n%s=%s\\n" UNAME_S "$(/usr/bin/uname -s)" UNAME_M "$(/usr/bin/uname -m)"',
				'printf "%s=1\\n" BASIC_DONE',
			].join("; ");
			await sendLine(basicCmd);
			await waitUntil("BASIC_DONE=1", async () => /^BASIC_DONE=1\r?$/m.test(await evalVal("window.__p13Out")));

			if (profile === "interactive") {
				await sendLine('mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp && printf "%s=%s\\n" TMPFS_MOUNT "$?"');
				await waitUntil("TMPFS_MOUNT=0", async () => /^TMPFS_MOUNT=0\r?$/m.test(await evalVal("window.__p13Out")));
				const outBeforeViLen = (await evalVal("window.__p13Out")).length;
				await sendLine('TERM=xterm /usr/bin/vi /tmp/vi_test.txt; printf "\\n%s=%s\\n" VI_EXIT "$?"');
				await waitUntil("vi startup", async () => {
					const out = await evalVal("window.__p13Out");
					const delta = out.slice(outBeforeViLen);
					return delta.includes("\x1b[") && (delta.includes("Press any key to continue:") || delta.includes("/tmp/vi_test.txt"));
				});
				await new Promise((r) => setTimeout(r, 250));
				const viStartDelta = (await evalVal("window.__p13Out")).slice(outBeforeViLen);
				if (viStartDelta.includes("Press any key to continue:")) {
					await sendEnter();
					await new Promise((r) => setTimeout(r, 200));
				}
				await sendKey("i", "KeyI", 73, "i");
				await new Promise((r) => setTimeout(r, 120));
				await pageCdp.send("Input.insertText", { text: VI_MARKER });
				await new Promise((r) => setTimeout(r, 120));
				await sendKey("Escape", "Escape", 27);
				await new Promise((r) => setTimeout(r, 120));
				await pageCdp.send("Input.insertText", { text: ":wq" });
				await new Promise((r) => setTimeout(r, 120));
				await sendEnter();
				await waitUntil("VI_EXIT=0", async () => /^VI_EXIT=0\r?$/m.test(await evalVal("window.__p13Out")));
				await sendLine('IFS= read -r vline < /tmp/vi_test.txt; printf "%s=%s\\n" VI_READBACK "$vline"');
				await waitUntil("VI_READBACK", async () => new RegExp(`^VI_READBACK=${VI_MARKER}\\r?$`, "m").test(await evalVal("window.__p13Out")));
				viDone = true;
			}

			await evalVal("window.__p13Flood.active = true");
			await sendLine(FLOOD_CMD);
			await waitUntil("FLOOD_DONE_OK=5000", async () => await evalVal("window.__p13Flood.done"));
			floodState = await evalVal("({ lines: window.__p13Flood.lines, bytes: window.__p13Flood.bytes, has_replacement: window.__p13Flood.hasReplacement, done: window.__p13Flood.done })");

			await sendLine(POWEROFF_CMD);
			await waitUntil("clean halt", async () => await evalVal("window.__p13Exit"));
		}

		guestOut = (await evalVal("window.__p13Out")) || "";
		const exitRes = await evalVal("window.__p13Exit");
		const memList = (await evalVal("window.__p13WasmMemBytes")) || [];
		pageErrors = (await evalVal("window.__p13Errors")) || [];
		const kernelMemBytes = memList.find((b) => b === memMiB * 1024 * 1024) ?? Math.max(0, ...memList);
		const guestRam = parseGuestRamMarkers(guestOut);

		let checks;
		if (workload === "diag") {
			checks = {
				actual_wasm_memory_matches_requested: kernelMemBytes === memMiB * 1024 * 1024,
				md0_size_matches_profile: guestRam.md0_bytes === expectedMd0Bytes,
				accept_start_pid1: /ACCEPT_START pid=1/.test(guestOut),
				t1_sigaltstack_pass: /^ACCEPT_SIGALTSTACK=PASS\r?$/m.test(guestOut),
				t2_mmap_cow_pass: /^ACCEPT_MMAP_COW=PASS\r?$/m.test(guestOut),
				t3_pthread_pass: /^ACCEPT_PTHREAD=PASS\r?$/m.test(guestOut),
				accept_all_pass_pid1_intact: /^ACCEPT_ALL=PASS\r?$/m.test(guestOut),
				el0_inject_compiled_out: /^ACCEPT_EL0_INJECT_COMPILED_OUT=PASS\r?$/m.test(guestOut),
				no_guest_udf_fault: !/armuser: guest fault/.test(guestOut),
				no_guest_oom_or_panic: !/out of swap space|armuser:.*oom|panic:/i.test(guestOut),
				clean_poweroff_halt: exitRes?.kind === "halt" && exitRes?.code === 0 && /All buffers synced\./.test(guestOut),
				zero_http_errors: srv.httpErrors.length === 0,
				zero_page_errors: pageErrors.length === 0,
			};
		} else {
			checks = {
				actual_wasm_memory_matches_requested: kernelMemBytes === memMiB * 1024 * 1024,
				md0_size_matches_profile: guestRam.md0_bytes === expectedMd0Bytes,
				banner_present: /FreeBSD 16\.0-CURRENT UNKERNEL_SLICE arm64/.test(guestOut),
				tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(guestOut),
				sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\r?$/m.test(guestOut),
				forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B\r?$/m.test(guestOut),
				uname_s_freebsd: /^UNAME_S=FreeBSD\r?$/m.test(guestOut),
				uname_m_arm64: /^UNAME_M=arm64\r?$/m.test(guestOut),
				...(profile === "interactive" ? { vi_save_and_readback_ok: viDone } : {}),
				flood_5mb_complete: Boolean(floodState && floodState.done && floodState.lines === 5000 && floodState.bytes >= 5_000_000 && !floodState.has_replacement),
				no_guest_udf_fault: !/armuser: guest fault/.test(guestOut),
				no_guest_oom_or_panic: !/out of swap space|armuser:.*oom|panic:/i.test(guestOut),
				clean_poweroff_halt: exitRes?.kind === "halt" && exitRes?.code === 0 && /All buffers synced\./.test(guestOut),
				zero_http_errors: srv.httpErrors.length === 0,
				zero_page_errors: pageErrors.length === 0,
			};
		}
		const passed = Object.values(checks).every(Boolean);
		return {
			passed,
			elapsed_ms: Math.round(performance.now() - t0),
			requested_memory_mib: memMiB,
			actual_wasm_memory_bytes: kernelMemBytes,
			guest_ram: guestRam,
			sampled_peak_process_group_rss_bytes: peakRssBytes || null,
			...(workload === "profile" ? { flood: floodState } : {}),
			exit: exitRes,
			checks,
			failure_mode: passed ? null : categorizeFailure(guestOut, null, exitRes),
			console_tail: tailOf(guestOut, 2000),
		};
	} catch (err) {
		try {
			if (pageCdp) guestOut = (await pageCdp.send("Runtime.evaluate", { expression: "window.__p13Out || ''", returnByValue: true }, 2000)).result?.value || guestOut;
		} catch {}
		const errStr = String(err?.message || err);
		return {
			passed: false,
			elapsed_ms: Math.round(performance.now() - t0),
			requested_memory_mib: memMiB,
			guest_ram: parseGuestRamMarkers(guestOut),
			sampled_peak_process_group_rss_bytes: peakRssBytes || null,
			error: errStr,
			failure_mode: categorizeFailure(guestOut, errStr, null),
			console_tail: tailOf(guestOut, 2000),
		};
	} finally {
		clearInterval(rssTimer);
		pageCdp?.close();
		browserCdp?.close();
		killGroup("SIGTERM");
		await new Promise((r) => {
			const k = setTimeout(() => {
				killGroup("SIGKILL");
				r();
			}, 800);
			k.unref();
			child.once("exit", () => {
				clearTimeout(k);
				r();
			});
		});
		try {
			child.stdout?.destroy();
			child.stderr?.destroy();
			child.unref();
		} catch {}
		await srv.close();
		try {
			rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
		} catch {}
	}
}

// ============================================================================
// MAIN ORCHESTRATOR
// ============================================================================
const OUT_JSON = path.resolve(getArg("--out") ?? path.join(OUT, "p1", "p1_memory_floor_result.json"));
const BOOTS_FULL = Number(getArg("--boots") ?? 5);
const ACCEPT_ROOT_PATH = path.resolve(getArg("--accept-root") ?? DEFAULT_ACCEPT_ROOT);
const SELECTED_PROFILES = (getArg("--profiles") ?? "minimal,interactive")
	.split(",")
	.map((s) => s.trim())
	.filter(Boolean);
const ONLY_MIBS = getArg("--only-mibs")
	? getArg("--only-mibs")
			.split(",")
			.map((s) => Number(s.trim()))
			.filter((n) => Number.isFinite(n) && n > 0)
	: null;

const PROFILE_DEFS = {
	minimal: {
		name: "minimal",
		bundleDir: path.join(OUT, "release-candidate"),
		expectedInitrdSha: "00deff6cdbd0e6622aa3261f8cdef31daaea62b808eb7f5381c46909c405a6f1",
		expectedInitrdBytes: 5580800,
	},
	interactive: {
		name: "interactive",
		bundleDir: path.join(OUT, "release-candidate-interactive"),
		expectedInitrdSha: "d6f9bc3e88545a40309f4560ad6ec414a55460a846ff2cc73f47ce8c1bfdaf75",
		expectedInitrdBytes: 11059200,
	},
};

if (!existsSync(ACCEPT_ROOT_PATH)) {
	throw new Error(`accept-root not found: ${ACCEPT_ROOT_PATH}`);
}
const baseAcceptTar = readFileSync(ACCEPT_ROOT_PATH);
const baseAcceptSha = sha256Hex(baseAcceptTar);
if (baseAcceptSha !== EXPECTED_ACCEPT_ROOT_SHA) {
	throw new Error(`accept-root sha256 mismatch: got ${baseAcceptSha}, expected ${EXPECTED_ACCEPT_ROOT_SHA}`);
}

const workRoot = mkdtempSync(path.join(os.tmpdir(), "fbsd-p13-work-"));
const report = {
	experiment: "p1_3_memory_floor_bisection",
	experimental: true,
	release_approved: false,
	shipped_default_unchanged_mib: 256,
	generator: path.relative(REPO, SELF),
	generator_sha256: sha256Hex(readFileSync(SELF)),
	node_version: process.version,
	chrome_bin: CHROME_BIN,
	accept_root_source_sha256: baseAcceptSha,
	accept_root_source_bytes: baseAcceptTar.length,
	boots_per_full_step: BOOTS_FULL,
	granularity_mib: 4,
	recorded_at: new Date().toISOString(),
	profiles: {},
};

function logProgress(msg) {
	process.stderr.write(`[p1.3 ${new Date().toISOString().slice(11, 19)}] ${msg}\n`);
}

function summarizeStep(samples) {
	const byKey = (host, workload) => samples.filter((s) => s.host === host && s.workload === workload);
	const nodeProf = byKey("node24", "profile");
	const chromeProf = byKey("chromium_nsh", "profile");
	const nodeDiag = byKey("node24", "diag");
	const chromeDiag = byKey("chromium_nsh", "diag");
	const allPassed = samples.length > 0 && samples.every((s) => s.passed);
	const failureModes = [...new Set(samples.filter((s) => !s.passed).map((s) => s.failure_mode).filter(Boolean))];
	const firstRam = samples.find((s) => s.guest_ram?.real_memory_bytes)?.guest_ram ?? null;
	return {
		boots_total: samples.length,
		boots_passed: samples.filter((s) => s.passed).length,
		boots_failed: samples.filter((s) => !s.passed).length,
		all_passed: allPassed,
		failure_modes: failureModes,
		guest_ram_sample: firstRam,
		node_profile_peak_rss_bytes: stats(nodeProf.map((s) => s.os_peak_rss_bytes)),
		chrome_profile_peak_rss_bytes: stats(chromeProf.map((s) => s.sampled_peak_process_group_rss_bytes)),
		node_diag_peak_rss_bytes: stats(nodeDiag.map((s) => s.os_peak_rss_bytes)),
		chrome_diag_peak_rss_bytes: stats(chromeDiag.map((s) => s.sampled_peak_process_group_rss_bytes)),
		node_profile_elapsed_ms: stats(nodeProf.map((s) => s.elapsed_ms)),
		chrome_profile_elapsed_ms: stats(chromeProf.map((s) => s.elapsed_ms)),
	};
}

try {
	for (const profName of SELECTED_PROFILES) {
		const def = PROFILE_DEFS[profName];
		if (!def) throw new Error(`Unknown profile: ${profName}`);

		// Copy frozen bundle to scratch so we never touch out/release-candidate*.
		const scratchBundleDir = path.join(workRoot, `bundle-${profName}`);
		cpSync(def.bundleDir, scratchBundleDir, { recursive: true });
		const wasmBytes = readFileSync(path.join(scratchBundleDir, "kernel32.wasm"));
		const wasmSha = sha256Hex(wasmBytes);
		const initrdBytes = readFileSync(path.join(scratchBundleDir, "initrd.tar"));
		const initrdSha = sha256Hex(initrdBytes);
		if (wasmSha !== EXPECTED_KERNEL_SHA) throw new Error(`Kernel sha mismatch: ${wasmSha}`);
		if (initrdSha !== def.expectedInitrdSha || initrdBytes.length !== def.expectedInitrdBytes) {
			throw new Error(`Initrd mismatch for ${profName}: ${initrdSha} (${initrdBytes.length} B)`);
		}

		// Build deterministic padded accept-root matching exact profile initrd size.
		const paddedAcceptBytes = buildPaddedAcceptTar(baseAcceptTar, def.expectedInitrdBytes);
		const paddedAcceptSha = sha256Hex(paddedAcceptBytes);
		const paddedAcceptPath = path.join(workRoot, `accept-root-padded-${profName}.tar`);
		writeFileSync(paddedAcceptPath, paddedAcceptBytes);
		logProgress(`${profName}: padded accept-root ${paddedAcceptBytes.length} B sha256=${paddedAcceptSha.slice(0, 12)}...`);

		// Map memMiB -> array of raw samples (accumulates without re-running completed boots).
		const samplesByMem = new Map();
		const bisectionTrace = [];

		async function ensureStep(memMiB, targetBoots, { failFast = false } = {}) {
			if (!samplesByMem.has(memMiB)) samplesByMem.set(memMiB, []);
			const arr = samplesByMem.get(memMiB);
			const combos = [
				{ host: "node24", workload: "profile" },
				{ host: "chromium_nsh", workload: "profile" },
				{ host: "node24", workload: "diag" },
				{ host: "chromium_nsh", workload: "diag" },
			];
			for (const { host, workload } of combos) {
				const existing = arr.filter((s) => s.host === host && s.workload === workload).length;
				for (let b = existing + 1; b <= targetBoots; b++) {
					let res;
					if (host === "node24") {
						res = await runNodeBoot({
							bundleDir: scratchBundleDir,
							memMiB,
							workload,
							profile: profName,
							initrdPath: workload === "diag" ? paddedAcceptPath : null,
							expectedMd0Bytes: def.expectedInitrdBytes,
						});
					} else {
						res = await runBrowserBoot({
							scratchBundleDir,
							wasmBytes,
							wasmSha,
							initrdBytes: workload === "diag" ? paddedAcceptBytes : initrdBytes,
							initrdSha: workload === "diag" ? paddedAcceptSha : initrdSha,
							memMiB,
							workload,
							profile: profName,
							expectedMd0Bytes: def.expectedInitrdBytes,
						});
					}
					const rec = { profile: profName, memory_mib: memMiB, host, workload, boot_index: b, ...res };
					arr.push(rec);
					logProgress(
						`${profName} ${memMiB}MiB ${host}/${workload} #${b}/${targetBoots}: ${res.passed ? "PASS" : `FAIL(${res.failure_mode})`} ${res.elapsed_ms ?? "-"}ms`,
					);
					if (failFast && !res.passed) {
						return summarizeStep(arr);
					}
				}
			}
			return summarizeStep(arr);
		}

		let floorMib = null;
		let failBelowMib = null;
		let marginMib = null;

		if (ONLY_MIBS) {
			for (const m of ONLY_MIBS) {
				const sum = await ensureStep(m, BOOTS_FULL, { failFast: false });
				bisectionTrace.push({ phase: "only_mibs", memory_mib: m, ...sum });
			}
		} else {
			// 1. Run 256 MiB shipped baseline (full 5+5).
			logProgress(`${profName}: running 256 MiB shipped baseline (${BOOTS_FULL}+${BOOTS_FULL})`);
			const sum256 = await ensureStep(256, BOOTS_FULL);
			bisectionTrace.push({ phase: "baseline_256", memory_mib: 256, ...sum256 });
			if (!sum256.all_passed) {
				throw new Error(`${profName} failed at 256 MiB baseline!`);
			}

			// 2. Bracket downward (preflight 1 boot each, fail-fast) to find failing lower bound.
			let hi = 256;
			let lo = 0;
			for (const cand of [128, 64, 32, 16]) {
				const pre = await ensureStep(cand, 1, { failFast: true });
				bisectionTrace.push({ phase: "bracket_preflight", memory_mib: cand, ...pre });
				if (pre.all_passed) {
					hi = cand;
				} else {
					lo = cand;
					break;
				}
			}
			if (lo === 0) lo = 12; // fallback lower bound if even 16 MiB passed

			// 3. Binary search [lo, hi] at 4 MiB granularity.
			while (hi - lo > 4) {
				let mid = Math.floor((lo + hi) / 2 / 4) * 4;
				if (mid <= lo) mid = lo + 4;
				if (mid >= hi) mid = hi - 4;
				const pre = await ensureStep(mid, 1, { failFast: true });
				bisectionTrace.push({ phase: "bisect_preflight", memory_mib: mid, ...pre });
				if (!pre.all_passed) {
					lo = mid;
				} else {
					const full = await ensureStep(mid, BOOTS_FULL, { failFast: true });
					bisectionTrace.push({ phase: "bisect_full", memory_mib: mid, ...full });
					if (full.all_passed) hi = mid;
					else lo = mid;
				}
			}

			// 4. Confirm floor M_min = hi with full 5+5 (bump by +4 MiB if a rare flake fails).
			while (hi <= 256) {
				const fullHi = await ensureStep(hi, BOOTS_FULL, { failFast: false });
				bisectionTrace.push({ phase: "confirm_floor", memory_mib: hi, ...fullHi });
				if (fullHi.all_passed) break;
				lo = hi;
				hi += 4;
			}
			floorMib = hi;
			failBelowMib = floorMib - 4;

			// 5. Record full 5+5 at boundary failure point M_fail = floor - 4 MiB.
			logProgress(`${profName}: recording full ${BOOTS_FULL}+${BOOTS_FULL} at boundary failure ${failBelowMib} MiB`);
			const fullFail = await ensureStep(failBelowMib, BOOTS_FULL, { failFast: false });
			bisectionTrace.push({ phase: "boundary_failure", memory_mib: failBelowMib, ...fullFail });

			// 6. Margin candidate: ceil_to_16(max(floor * 1.5, floor + 32)).
			marginMib = Math.ceil(Math.max(floorMib * 1.5, floorMib + 32) / 16) * 16;
			logProgress(`${profName}: recording full ${BOOTS_FULL}+${BOOTS_FULL} at margin candidate ${marginMib} MiB`);
			const fullMargin = await ensureStep(marginMib, BOOTS_FULL, { failFast: false });
			bisectionTrace.push({ phase: "margin_candidate", memory_mib: marginMib, ...fullMargin });
		}

		// Assemble per-MiB summaries and raw samples.
		const sortedMibs = [...samplesByMem.keys()].sort((a, b) => a - b);
		const byMemoryMib = {};
		for (const m of sortedMibs) {
			const samples = samplesByMem.get(m);
			byMemoryMib[String(m)] = {
				summary: summarizeStep(samples),
				raw_samples: samples,
			};
		}

		// Host RSS tracking analysis (256 MiB vs margin vs floor).
		const rssPoints = sortedMibs
			.filter((m) => samplesByMem.get(m).length >= BOOTS_FULL * 4)
			.map((m) => {
				const s = byMemoryMib[String(m)].summary;
				return {
					memory_mib: m,
					all_passed: s.all_passed,
					node_profile_rss_p50_mib: s.node_profile_peak_rss_bytes.p50 ? Number((s.node_profile_peak_rss_bytes.p50 / 1048576).toFixed(1)) : null,
					chrome_profile_rss_p50_mib: s.chrome_profile_peak_rss_bytes.p50 ? Number((s.chrome_profile_peak_rss_bytes.p50 / 1048576).toFixed(1)) : null,
					guest_avail_mib: s.guest_ram_sample?.avail_memory_bytes ? Number((s.guest_ram_sample.avail_memory_bytes / 1048576).toFixed(1)) : null,
				};
			});

		report.profiles[profName] = {
			kernel_sha256: wasmSha,
			initrd_sha256: initrdSha,
			initrd_bytes: initrdBytes.length,
			padded_accept_root_sha256: paddedAcceptSha,
			padded_accept_root_bytes: paddedAcceptBytes.length,
			floor_mib: floorMib,
			fail_below_mib: failBelowMib,
			fail_below_modes: failBelowMib !== null && byMemoryMib[String(failBelowMib)] ? byMemoryMib[String(failBelowMib)].summary.failure_modes : null,
			margin_candidate_mib: marginMib,
			margin_candidate_passed: marginMib !== null && byMemoryMib[String(marginMib)] ? byMemoryMib[String(marginMib)].summary.all_passed : null,
			host_rss_vs_guest_mib: rssPoints,
			bisection_trace: bisectionTrace,
			by_memory_mib: byMemoryMib,
		};

		// Write intermediate report after each profile completes so partial progress is durable.
		mkdirSync(path.dirname(OUT_JSON), { recursive: true });
		writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
		logProgress(
			`${profName} DONE: floor=${floorMib} MiB, fail_below=${failBelowMib} MiB (${JSON.stringify(report.profiles[profName].fail_below_modes)}), margin=${marginMib} MiB`,
		);
	}
} finally {
	try {
		rmSync(workRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
	} catch {}
}

mkdirSync(path.dirname(OUT_JSON), { recursive: true });
writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
console.log(
	JSON.stringify(
		{
			out_json: OUT_JSON,
			out_json_sha256: sha256Hex(readFileSync(OUT_JSON)),
			generator_sha256: report.generator_sha256,
			summary: Object.fromEntries(
				Object.entries(report.profiles).map(([k, v]) => [
					k,
					{
						padded_accept_root_sha256: v.padded_accept_root_sha256,
						floor_mib: v.floor_mib,
						fail_below_mib: v.fail_below_mib,
						fail_below_modes: v.fail_below_modes,
						margin_candidate_mib: v.margin_candidate_mib,
						margin_candidate_passed: v.margin_candidate_passed,
						host_rss_vs_guest_mib: v.host_rss_vs_guest_mib,
					},
				]),
			),
		},
		null,
		2,
	),
);
