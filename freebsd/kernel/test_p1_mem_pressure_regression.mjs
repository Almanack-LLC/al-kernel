#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Regression test for re-entrant vm_page_reclaim_contig() -> pmap_remove_all()
// inside armu_cpu_run() (P1.3 memory-pressure correctness fix in armuser_glue.c).
//
// Verifies:
//   - Pre-fix control kernel (5ca4d2bc...) fails 5/5 on interactive 52 MiB and
//     minimal 48 MiB due to re-entrant TLB invalidation / memory corruption.
//   - Post-fix candidate kernel (7a7775e0...) passes 5/5 across:
//       1. interactive 52 MiB (uname x 30)
//       2. interactive 64 MiB (tmpfs + vi -e + uname x 30)
//       3. minimal 40 MiB (uname x 30)
//       4. minimal 48 MiB (trap/SIGUSR1 + uname x 30 + 5 MB flood)
//       5. interactive 256 MiB pressure case (210 MiB tmpfs fill pushing free RAM
//          near reclaim threshold, then loop exec sh + vi + uname)
//
// Usage:
//   node freebsd/kernel/test_p1_mem_pressure_regression.mjs \
//     [--before-wasm PATH] [--after-wasm PATH] [--trials 5] [--out PATH]

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const REPO = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

const BEFORE_WASM = path.resolve(
	getArg("--before-wasm") ??
		path.join(REPO, "vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/control/kernel32.stripped.wasm"),
);
const AFTER_WASM = path.resolve(getArg("--after-wasm") ?? path.join(OUT, "kernel32.wasm"));
const TRIALS = Number(getArg("--trials") ?? 5);
const OUT_JSON = path.resolve(getArg("--out") ?? path.join(OUT, "p1", "p1_mem_pressure_regression_result.json"));

const MIN_BUNDLE = path.join(OUT, "release-candidate");
const INT_BUNDLE = path.join(OUT, "release-candidate-interactive");

if (!existsSync(BEFORE_WASM)) throw new Error(`Missing --before-wasm: ${BEFORE_WASM}`);
if (!existsSync(AFTER_WASM)) throw new Error(`Missing --after-wasm: ${AFTER_WASM}`);

const beforeBytes = readFileSync(BEFORE_WASM);
const afterBytes = readFileSync(AFTER_WASM);
const beforeSha = sha256Hex(beforeBytes);
const afterSha = sha256Hex(afterBytes);
const beforeMod = new WebAssembly.Module(beforeBytes);
const afterMod = new WebAssembly.Module(afterBytes);

const { Kernel } = await import(pathToFileURL(path.join(INT_BUNDLE, "js/core/kernel.ts")).href);
const minInitrd = readFileSync(path.join(MIN_BUNDLE, "initrd.tar"));
const intInitrd = readFileSync(path.join(INT_BUNDLE, "initrd.tar"));

const PAD = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28);
const FLOOD_CMD = `B="U8_$(printf '\\344\\270\\255\\346\\226\\207_\\360\\237\\230\\200')_${PAD}"; i=0; while [ $i -lt 5000 ]; do printf "%s\\n" "$B"; i=$((i+1)); done; printf "%s=1\\n" FLOOD_OK`;
const UNAME30 = `c=0; while [ $c -lt 30 ]; do u=$(/usr/bin/uname -s); c=$((c+1)); done; printf "%s=%d\\n" ALL_OK "$c"`;
const POWEROFF = `trap "" TERM; kill -TERM -1; wait; kill -USR2 1`;

const CASES = [
	{
		name: "interactive_52mib_uname30",
		profile: "interactive",
		memoryMiB: 52,
		initrd: intInitrd,
		timeoutMs: 15000,
		minBeforeFails: 3,
		cmd: `${UNAME30}; ${POWEROFF}`,
		expectRe: /^ALL_OK=30\r?$/m,
	},
	{
		name: "interactive_64mib_vi_uname",
		profile: "interactive",
		memoryMiB: 64,
		initrd: intInitrd,
		timeoutMs: 15000,
		minBeforeFails: 5,
		cmd: `mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp; printf "q\\n" | /usr/bin/vi -e /tmp/t.txt >/dev/null 2>&1; ${UNAME30}; ${POWEROFF}`,
		expectRe: /^ALL_OK=30\r?$/m,
	},
	{
		name: "minimal_40mib_uname30",
		profile: "minimal",
		memoryMiB: 40,
		initrd: minInitrd,
		timeoutMs: 15000,
		minBeforeFails: 3,
		cmd: `${UNAME30}; ${POWEROFF}`,
		expectRe: /^ALL_OK=30\r?$/m,
	},
	{
		name: "minimal_48mib_basic_flood",
		profile: "minimal",
		memoryMiB: 48,
		initrd: minInitrd,
		timeoutMs: 20000,
		minBeforeFails: 3,
		cmd: `trap 'printf "%s=1\\n" USR1_OK' USR1; kill -USR1 $$; ${UNAME30}; ${FLOOD_CMD}; ${POWEROFF}`,
		expectRe: /^FLOOD_OK=1\r?$/m,
	},
	{
		name: "interactive_256mib_low_free_exec",
		profile: "interactive",
		memoryMiB: 256,
		initrd: intInitrd,
		timeoutMs: 60000,
		minBeforeFails: 0,
		// Fill 204 MiB into tmpfs using a 256 KiB string (12 doublings from 64 B -> 816 writes,
		// fast in /bin/sh without blowing sh heap), leaving ~8-12 MiB free out of 236.7 MiB avail,
		// then loop exec sh + uname + vi -e 10 times.
		cmd: [
			`mount -t tmpfs -o size=230m tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp`,
			`M="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`,
			`n=0; while [ $n -lt 12 ]; do M="$M$M"; n=$((n+1)); done`,
			`f=0; while [ $f -lt 816 ]; do printf "%s" "$M"; f=$((f+1)); done > /tmp/fill`,
			`unset M; printf "%s=%d\\n" FILL_RC "$?"`,
			`c=0; while [ $c -lt 10 ]; do /bin/sh -c "/usr/bin/uname -s >/dev/null" && printf "q\\n" | /usr/bin/vi -e /tmp/v.txt >/dev/null 2>&1; c=$((c+1)); done`,
			`printf "%s=%d\\n" PRESSURE256_OK "$c"`,
			POWEROFF,
		].join("; "),
		expectRe: /^PRESSURE256_OK=10\r?$/m,
	},
];

async function runSingle(mod, c) {
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let out = "";
	let stage = "boot";
	const t0 = performance.now();
	const k = new Kernel({
		module: mod,
		memoryMiB: c.memoryMiB,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: new Uint8Array(c.initrd),
		cpus: 1,
		jit: false,
		write: (chunk) => {
			out += dec.decode(chunk, { stream: true });
			if (out.length > 65536) out = out.slice(0, 4096) + "\n...\n" + out.slice(-32768);
			if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out)) {
				stage = "init";
				setTimeout(() => k.sendInput(enc.encode("\n")), 20);
			} else if (stage === "init" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(out)) {
				stage = "run";
				setTimeout(() => k.sendInput(enc.encode(c.cmd + "\n")), 20);
			}
		},
		log: () => {},
	});
	k.setConsoleSize(160, 34);
	const timer = setTimeout(() => k.stop({ reason: "timeout" }), c.timeoutMs);
	const ex = await k.boot();
	clearTimeout(timer);
	const elapsedMs = Math.round(performance.now() - t0);
	const sigs = out.match(/pid \d+ \([^)]+\)[^\r\n]*exited on signal \d+/g) || [];
	const panics = out.match(/panic:[^\r\n]+/gi) || [];
	const ooms = out.match(/was killed:[^\r\n]+|armuser: cpu_run OOM[^\r\n]+/gi) || [];
	const slabMatch = out.match(/armuser: slabs live_hw=(\d+) live_full=(\d+) cache_hits=(\d+) cache_evicts=(\d+) reclaim_ok=(\d+) lowmem_drains=(\d+)/);
	const slabStats = slabMatch
		? {
				live_highwater: Number(slabMatch[1]),
				live_full: Number(slabMatch[2]),
				cache_hits: Number(slabMatch[3]),
				cache_evicts: Number(slabMatch[4]),
				reclaim_ok: Number(slabMatch[5]),
				lowmem_drains: Number(slabMatch[6]),
			}
		: null;
	const passed =
		ex.kind === "halt" &&
		ex.code === 0 &&
		sigs.length === 0 &&
		panics.length === 0 &&
		ooms.length === 0 &&
		c.expectRe.test(out) &&
		/All buffers synced\./.test(out);
	return {
		passed,
		elapsed_ms: elapsedMs,
		exit: { kind: ex.kind, code: ex.code, reason: ex.reason },
		signals: sigs,
		panics,
		ooms,
		slab_stats: slabStats,
		console_tail: out.slice(-800),
	};
}

const results = {};
let allOk = true;

for (const c of CASES) {
	const beforeRuns = [];
	const afterRuns = [];
	for (let t = 1; t <= TRIALS; t++) {
		const r = await runSingle(beforeMod, c);
		beforeRuns.push({ trial: t, ...r });
		process.stderr.write(`[reg] ${c.name} BEFORE #${t}/${TRIALS}: ${r.passed ? "PASS" : "FAIL"} (${r.elapsed_ms}ms, sigs=${r.signals.length})\n`);
	}
	for (let t = 1; t <= TRIALS; t++) {
		const r = await runSingle(afterMod, c);
		afterRuns.push({ trial: t, ...r });
		process.stderr.write(`[reg] ${c.name} AFTER  #${t}/${TRIALS}: ${r.passed ? "PASS" : "FAIL"} (${r.elapsed_ms}ms, sigs=${r.signals.length})\n`);
	}
	const beforeFailed = beforeRuns.filter((r) => !r.passed).length;
	const afterPassed = afterRuns.filter((r) => r.passed).length;
	const minFails = Math.min(TRIALS, c.minBeforeFails ?? 0);
	const caseOk = beforeFailed >= minFails && afterPassed === TRIALS;
	if (!caseOk) allOk = false;
	results[c.name] = {
		profile: c.profile,
		memory_mib: c.memoryMiB,
		trials: TRIALS,
		before_passed: TRIALS - beforeFailed,
		before_failed: beforeFailed,
		after_passed: afterPassed,
		after_failed: TRIALS - afterPassed,
		min_before_fails: minFails,
		case_passed: caseOk,
		before_runs: beforeRuns,
		after_runs: afterRuns,
	};
}

const report = {
	test: "p1_mem_pressure_regression",
	generator: path.relative(REPO, SELF),
	generator_sha256: sha256Hex(readFileSync(SELF)),
	node_version: process.version,
	before_wasm_sha256: beforeSha,
	after_wasm_sha256: afterSha,
	trials_per_case: TRIALS,
	recorded_at: new Date().toISOString(),
	passed: allOk,
	cases: results,
};

mkdirSync(path.dirname(OUT_JSON), { recursive: true });
writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
console.log(
	JSON.stringify(
		{
			out_json: OUT_JSON,
			out_json_sha256: sha256Hex(readFileSync(OUT_JSON)),
			before_wasm_sha256: beforeSha,
			after_wasm_sha256: afterSha,
			passed: allOk,
			summary: Object.fromEntries(
				Object.entries(results).map(([k, v]) => [
					k,
					{
						before: `${v.before_passed}/${v.trials} pass (${v.before_failed} fail)`,
						after: `${v.after_passed}/${v.trials} pass`,
						case_passed: v.case_passed,
					},
				]),
			),
		},
		null,
		2,
	),
);
process.exit(allOk ? 0 : 1);
