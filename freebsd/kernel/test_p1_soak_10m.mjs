#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1.3 10-Minute Mixed Shell/Process Soak Test at 256 MiB (shipped default) and
// 80 MiB (margin candidate) on the frozen interactive release bundle (647cf699...).
//
// Workload loop (runs continuously for --duration-s seconds, default 600s):
//   - exec /bin/sh -c '/usr/bin/uname -s -m' (verifies 'FreeBSD arm64')
//   - vi -e save & readback content check on /tmp/soak_vi.txt
//   - forked pipeline with exact output verification
//   - tmpfs write + readback content check on /tmp/soak_io.txt (unlinked each iter)
//   - 1 MiB multibyte UTF-8 flood every ~60 s with sentinel verification
//
// Samples every 30 s: host RSS (ps -o rss=), Node heapUsed, maxRSS, completed
// iterations, floods, and error/signal/panic counts. Captures boot avail-memory
// and clean-shutdown kernel `armuser: slabs ...` counters (interactive root has
// no sysctl/vmstat binary, disclosed explicitly in the receipt).
//
// Pass criteria:
//   - 0 guest signals, 0 panics, 0 OOMs
//   - 100% content checks pass
//   - clean poweroff halt/0 with 'All buffers synced.'
//   - post-warmup (t=60s..end) host RSS drift <= 32 MiB
//
// Usage:
//   node freebsd/kernel/test_p1_soak_10m.mjs [--duration-s 600] [--mibs 256,80] [--out PATH]

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const OUT = path.join(HERE, "out");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function sampleHostRssBytes() {
	try {
		const kb = Number(execFileSync("ps", ["-o", "rss=", "-p", String(process.pid)], { encoding: "utf8" }).trim());
		return Number.isFinite(kb) ? kb * 1024 : null;
	} catch {
		return null;
	}
}

const DURATION_S = Number(getArg("--duration-s") ?? 600);
const MIBS = (getArg("--mibs") ?? "256,80").split(",").map((s) => Number(s.trim())).filter(Number.isFinite);
const OUT_JSON = path.resolve(getArg("--out") ?? path.join(OUT, "p1", "p1_soak_10m_result_647cf699.json"));
const PLATEAU_WINDOW_S = getArg("--plateau-window-s") !== undefined ? Number(getArg("--plateau-window-s")) : null;
const PLATEAU_BOUND_MIB = getArg("--plateau-bound-mib") !== undefined ? Number(getArg("--plateau-bound-mib")) : null;
const RSS_DRIFT_BOUND_BYTES = 32 * 1024 * 1024; // 32 MiB default post-warmup drift when plateau mode not selected

const BUNDLE_DIR = path.join(OUT, "release-candidate-interactive");
const hc = JSON.parse(readFileSync(path.join(BUNDLE_DIR, "host_contract.json"), "utf8"));
const lp = hc.launch_parameters;
const CONTRACT_MEMORY_MIB = typeof lp.memory_mib === "number" ? lp.memory_mib : lp.memory_mib.tested_profile;
const wasmBytes = readFileSync(path.join(BUNDLE_DIR, hc.artifacts.kernel.file));
const initrdBytes = readFileSync(path.join(BUNDLE_DIR, lp.initrd_preopen.host_artifact_file));
const wasmSha = sha256Hex(wasmBytes);
const initrdSha = sha256Hex(initrdBytes);
if (wasmSha !== hc.artifacts.kernel.sha256 || initrdSha !== hc.artifacts.initrd.sha256) {
	throw new Error("Bundle artifact hash mismatch vs host_contract.json");
}

const mod = await WebAssembly.compile(wasmBytes);
const { Kernel } = await import(pathToFileURL(path.join(BUNDLE_DIR, "js/core/kernel.ts")).href);

const FLOOD_PAD = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28); // ~1 KiB/line; 1024 lines ~= 1.05 MiB

async function runSoak(memoryMiB) {
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let buf = "";
	let stage = "boot";
	let availMemLabel = null;
	let itersDone = 0;
	let floodsDone = 0;
	let contentErrors = 0;
	let pendingExpect = null;
	let signals = [];
	let panics = [];
	let ooms = [];
	let slabStats = null;
	let synced = false;
	const samples30s = [];
	const t0 = Date.now();
	let lastFloodAt = t0;
	let waitingPrompt = false;
	let shuttingDown = false;

	const sendNextCmd = (k) => {
		if (shuttingDown) return;
		const elapsedS = (Date.now() - t0) / 1000;
		if (elapsedS >= DURATION_S) {
			shuttingDown = true;
			stage = "shutdown";
			k.sendInput(enc.encode('trap "" TERM; kill -TERM -1; wait; kill -USR2 1\n'));
			return;
		}
		if (Date.now() - lastFloodAt >= 60000) {
			lastFloodAt = Date.now();
			const fid = floodsDone + 1;
			pendingExpect = { type: "flood", marker: `SOAK_FLOOD_OK=${fid}` };
			waitingPrompt = true;
			k.sendInput(
				enc.encode(
					`B="U8_$(printf '\\344\\270\\255\\346\\226\\207')_${FLOOD_PAD}"; i=0; while [ $i -lt 1024 ]; do printf "%s\\n" "$B"; i=$((i+1)); done; printf "%s=%d\\n" SOAK_FLOOD_OK ${fid}\n`,
				),
			);
			return;
		}
		const n = itersDone + 1;
		pendingExpect = { type: "iter", marker: `SOAK_ITER_OK=${n}` };
		waitingPrompt = true;
		const cmd = [
			`U=$(/bin/sh -c "/usr/bin/uname -s -m")`,
			`P=$(printf "soak_%d\\n" ${n} | /bin/sh -c 'read L; printf "%s_PIPE" "$L"')`,
			`: > /tmp/soak_vi.txt`,
			`printf "a\\nAlKernel_soak_%d\\n.\\nwq\\n" ${n} | /usr/bin/vi -e /tmp/soak_vi.txt >/dev/null 2>&1`,
			`V=$(while IFS= read -r L; do printf "%s" "$L"; done < /tmp/soak_vi.txt)`,
			`: > /tmp/soak_vi.txt`,
			`printf "io_payload_%d_0123456789abcdef\\n" ${n} > /tmp/soak_io.txt`,
			`R=$(while IFS= read -r L; do printf "%s" "$L"; done < /tmp/soak_io.txt)`,
			`: > /tmp/soak_io.txt`,
			`if [ "$U" = "FreeBSD arm64" ] && [ "$P" = "soak_${n}_PIPE" ] && [ "$V" = "AlKernel_soak_${n}" ] && [ "$R" = "io_payload_${n}_0123456789abcdef" ]; then printf "%s=%d\\n" SOAK_ITER_OK ${n}; else printf "%s=%d U=%s P=%s V=%s R=%s\\n" SOAK_ITER_BAD ${n} "$U" "$P" "$V" "$R"; fi`,
		].join("; ");
		k.sendInput(enc.encode(cmd + "\n"));
	};

	const k = new Kernel({
		module: mod,
		memoryMiB,
		cmdline: lp.cmdline,
		initrd: new Uint8Array(initrdBytes),
		cpus: lp.cpus,
		jit: lp.jit,
		write: (chunk) => {
			const s = dec.decode(chunk, { stream: true });
			buf += s;
			if (buf.length > 65536) buf = buf.slice(-32768);

			const sigM = s.match(/pid \d+ \([^)]+\)[^\r\n]*exited on signal \d+/g);
			if (sigM) signals.push(...sigM);
			const panM = s.match(/panic:[^\r\n]+/gi);
			if (panM) panics.push(...panM);
			const oomM = s.match(/was killed:[^\r\n]+|armuser: cpu_run OOM[^\r\n]+/gi);
			if (oomM) ooms.push(...oomM);
			if (!availMemLabel) {
				const am = buf.match(/avail memory\s*=\s*(\d+\s*\([^)]+\))/);
				if (am) availMemLabel = am[1];
			}
			const sm = buf.match(/armuser: slabs live_hw=(\d+) live_full=(\d+) cache_hits=(\d+) cache_evicts=(\d+) reclaim_ok=(\d+) lowmem_drains=(\d+)/);
			if (sm) {
				slabStats = {
					live_highwater: Number(sm[1]),
					live_full: Number(sm[2]),
					cache_hits: Number(sm[3]),
					cache_evicts: Number(sm[4]),
					reclaim_ok: Number(sm[5]),
					lowmem_drains: Number(sm[6]),
				};
			}
			if (/All buffers synced\./.test(buf)) synced = true;

			if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(buf)) {
				stage = "init";
				setTimeout(() => k.sendInput(enc.encode("\n")), 20);
			} else if (stage === "init" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(buf)) {
				stage = "setup";
				buf = "";
				setTimeout(() => k.sendInput(enc.encode('mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp && printf "%s=1\\n" SOAK_READY\n')), 20);
			} else if (stage === "setup" && /^SOAK_READY=1\r?$/m.test(buf) && /(?:^|\n)# (?=$|\r|\n|\[)/.test(buf)) {
				stage = "loop";
				buf = "";
				sendNextCmd(k);
			} else if (stage === "loop" && waitingPrompt && /(?:^|\n)# (?=$|\r|\n|\[)/.test(buf)) {
				waitingPrompt = false;
				if (pendingExpect) {
					const re = new RegExp(`^${pendingExpect.marker}\\r?$`, "m");
					if (re.test(buf)) {
						if (pendingExpect.type === "iter") itersDone++;
						else floodsDone++;
					} else {
						contentErrors++;
					}
					pendingExpect = null;
				}
				buf = "";
				setTimeout(() => sendNextCmd(k), 5);
			}
		},
		log: () => {},
	});
	k.setConsoleSize(160, 34);

	const recordSample = () => {
		const rss = sampleHostRssBytes();
		const mu = process.memoryUsage();
		const ru = process.resourceUsage();
		const rec = {
			elapsed_s: Math.round((Date.now() - t0) / 1000),
			host_rss_bytes: rss,
			node_heap_used_bytes: mu.heapUsed,
			node_max_rss_bytes: ru.maxRSS * 1024,
			iters_done: itersDone,
			floods_done: floodsDone,
			content_errors: contentErrors,
			signals: signals.length,
			panics: panics.length,
			ooms: ooms.length,
		};
		samples30s.push(rec);
		process.stderr.write(
			`[soak ${memoryMiB}MiB t=${rec.elapsed_s}s] iters=${itersDone} floods=${floodsDone} err=${contentErrors} sig=${signals.length} rss=${rss ? (rss / 1048576).toFixed(1) : "?"}MiB\n`,
		);
	};

	const sampler = setInterval(recordSample, 30000);
	const hardCap = setTimeout(() => k.stop({ reason: "soak_hard_timeout" }), (DURATION_S + 45) * 1000);
	const ex = await k.boot();
	clearInterval(sampler);
	clearTimeout(hardCap);
	recordSample();

	const postWarmup = samples30s.filter((s) => s.elapsed_s >= 60 && s.host_rss_bytes !== null);
	const baseRss = postWarmup.length ? postWarmup[0].host_rss_bytes : null;
	const endRss = postWarmup.length ? postWarmup[postWarmup.length - 1].host_rss_bytes : null;
	const maxRss = postWarmup.length ? Math.max(...postWarmup.map((s) => s.host_rss_bytes)) : null;
	const rssDriftEnd = baseRss !== null && endRss !== null ? endRss - baseRss : null;
	const rssDriftMax = baseRss !== null && maxRss !== null ? maxRss - baseRss : null;

	let rssCriterion = "post_warmup_t60_max_drift_le_32mib";
	let plateauWindowStartS = null;
	let plateauBaseRss = null;
	let plateauMaxRss = null;
	let plateauEndRss = null;
	let plateauGrowthMaxBytes = null;
	let plateauGrowthEndBytes = null;
	let plateauBoundBytes = null;
	let rssBounded = rssDriftMax === null ? true : rssDriftMax <= RSS_DRIFT_BOUND_BYTES;

	if (PLATEAU_WINDOW_S !== null && PLATEAU_BOUND_MIB !== null) {
		rssCriterion = `final_${PLATEAU_WINDOW_S}s_plateau_growth_lt_${PLATEAU_BOUND_MIB}mib`;
		plateauWindowStartS = Math.max(0, DURATION_S - PLATEAU_WINDOW_S);
		plateauBoundBytes = Math.round(PLATEAU_BOUND_MIB * 1024 * 1024);
		const pw = samples30s.filter((s) => s.elapsed_s >= plateauWindowStartS && s.host_rss_bytes !== null);
		if (pw.length >= 2) {
			plateauBaseRss = pw[0].host_rss_bytes;
			plateauEndRss = pw[pw.length - 1].host_rss_bytes;
			plateauMaxRss = Math.max(...pw.map((s) => s.host_rss_bytes));
			plateauGrowthMaxBytes = plateauMaxRss - plateauBaseRss;
			plateauGrowthEndBytes = plateauEndRss - plateauBaseRss;
			rssBounded = plateauGrowthMaxBytes < plateauBoundBytes && plateauGrowthEndBytes < plateauBoundBytes;
		} else {
			rssBounded = false;
		}
	}

	const passed =
		ex.kind === "halt" &&
		ex.code === 0 &&
		synced &&
		signals.length === 0 &&
		panics.length === 0 &&
		ooms.length === 0 &&
		contentErrors === 0 &&
		itersDone > 0 &&
		(DURATION_S < 60 || floodsDone >= Math.floor(DURATION_S / 60) - 1) &&
		rssBounded;

	return {
		memory_mib: memoryMiB,
		is_contract_default: memoryMiB === CONTRACT_MEMORY_MIB,
		passed,
		elapsed_s: Number(((Date.now() - t0) / 1000).toFixed(1)),
		boot_avail_memory: availMemLabel,
		guest_midrun_sysctl_note: "Frozen interactive tarfs root ships no sysctl/vmstat binary; guest slab counters are captured from the kernel clean-shutdown summary line.",
		iters_done: itersDone,
		floods_done: floodsDone,
		content_errors: contentErrors,
		signals,
		panics,
		ooms,
		synced,
		exit: { kind: ex.kind, code: ex.code, reason: ex.reason },
		shutdown_slab_stats: slabStats,
		rss_criterion: rssCriterion,
		host_rss_drift_bound_bytes: RSS_DRIFT_BOUND_BYTES,
		post_warmup_rss_base_bytes: baseRss,
		post_warmup_rss_end_bytes: endRss,
		post_warmup_rss_max_bytes: maxRss,
		post_warmup_rss_drift_end_bytes: rssDriftEnd,
		post_warmup_rss_drift_max_bytes: rssDriftMax,
		plateau_window_s: PLATEAU_WINDOW_S,
		plateau_window_start_s: plateauWindowStartS,
		plateau_bound_bytes: plateauBoundBytes,
		plateau_base_rss_bytes: plateauBaseRss,
		plateau_end_rss_bytes: plateauEndRss,
		plateau_max_rss_bytes: plateauMaxRss,
		plateau_growth_max_bytes: plateauGrowthMaxBytes,
		plateau_growth_end_bytes: plateauGrowthEndBytes,
		rss_bounded: rssBounded,
		samples_30s: samples30s,
	};
}

const results = {};
let allPassed = true;
for (const mib of MIBS) {
	process.stderr.write(`[soak] starting ${DURATION_S}s mixed load at ${mib} MiB...\n`);
	const r = await runSoak(mib);
	results[String(mib)] = r;
	if (!r.passed) allPassed = false;
}

const report = {
	runner: "p1-3-soak-10m",
	date: new Date().toISOString(),
	node_version: process.version,
	bundle_dir: BUNDLE_DIR,
	kernel_sha256: wasmSha,
	initrd_sha256: initrdSha,
	contract_launch_parameters: lp,
	duration_s: DURATION_S,
	rss_drift_bound_bytes: RSS_DRIFT_BOUND_BYTES,
	passed: allPassed,
	runs: results,
};

mkdirSync(path.dirname(OUT_JSON), { recursive: true });
writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	out_json: OUT_JSON,
	out_json_sha256: sha256Hex(readFileSync(OUT_JSON)),
	passed: allPassed,
	summary: Object.fromEntries(Object.entries(results).map(([k, v]) => [k, {
		passed: v.passed,
		elapsed_s: v.elapsed_s,
		iters_done: v.iters_done,
		floods_done: v.floods_done,
		content_errors: v.content_errors,
		signals: v.signals.length,
		panics: v.panics.length,
		rss_drift_max_mib: v.post_warmup_rss_drift_max_bytes !== null ? Number((v.post_warmup_rss_drift_max_bytes / 1048576).toFixed(2)) : null,
		shutdown_slab_stats: v.shutdown_slab_stats,
	}])),
}, null, 2));

if (!allPassed) process.exit(1);
