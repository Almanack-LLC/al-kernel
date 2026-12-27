#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Test-only injection verification for the three memory-pressure recovery paths
// in clean_src/armuser_glue.c that were not triggered organically at 0 evicts /
// 0 lowmem drains / 0 outside reclaims during the normal regression run:
//   (a) In-run >PAGE_SIZE NORECLAIM failure -> outside-armu_cpu_run reclaim ->
//       TLB drain -> resume (proves reclaim_ok > 0, no guard panic, exact output)
//   (b) Forced vm_lowmem eventhandler dispatch (proves lowmem_drains > 0 and
//       subsequent uname x 30 + vi -e run without corruption)
//   (c) Cache-full eviction via small test cap (proves cache_evicts > 0 with
//       no corruption)
//   (d) Combined (a) + (b) + (c) in one boot
//   (e) Negative check: release candidate kernel32.wasm (7a7775e0...) must NOT
//       contain any of the WASM_ARMUSER_TEST_INJECT sysctl strings.
//
// Uses ONLY the isolated FBSD_EL0_TEST_INJECT=1 build (out/el0-test/kernel32.wasm).
//
// Usage:
//   node freebsd/kernel/test_p1_mem_pressure_inject.mjs \
//     [--test-wasm PATH] [--release-wasm PATH] [--out PATH]

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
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

const TEST_WASM = path.resolve(getArg("--test-wasm") ?? path.join(OUT, "el0-test", "kernel32.wasm"));
const RELEASE_WASM = path.resolve(getArg("--release-wasm") ?? path.join(OUT, "kernel32.wasm"));
const OUT_JSON = path.resolve(getArg("--out") ?? path.join(OUT, "p1", "p1_mem_pressure_inject_result.json"));
const INT_BUNDLE = path.join(OUT, "release-candidate-interactive");

if (!existsSync(TEST_WASM)) throw new Error(`Missing --test-wasm: ${TEST_WASM}`);
if (!existsSync(RELEASE_WASM)) throw new Error(`Missing --release-wasm: ${RELEASE_WASM}`);

const testBytes = readFileSync(TEST_WASM);
const releaseBytes = readFileSync(RELEASE_WASM);
const testSha = sha256Hex(testBytes);
const releaseSha = sha256Hex(releaseBytes);

// (e) Verify none of the test-only inject sysctl strings appear in the release kernel.
const FORBIDDEN_IN_RELEASE = [
	"armuser_reclaim_inject_pid",
	"armuser_reclaim_inject_count",
	"armuser_lowmem_inject_every",
	"armuser_lowmem_inject_count",
	"armuser_cache_cap",
	"armuser_oom_inject_pid",
	"armuser_stuck_fault_inject_pid",
];
const releaseLeak = FORBIDDEN_IN_RELEASE.filter((s) => releaseBytes.includes(Buffer.from(s, "ascii")));
const testPresent = FORBIDDEN_IN_RELEASE.filter((s) => testBytes.includes(Buffer.from(s, "ascii")));

const testMod = new WebAssembly.Module(testBytes);
const { Kernel } = await import(pathToFileURL(path.join(INT_BUNDLE, "js/core/kernel.ts")).href);
const intInitrd = readFileSync(path.join(INT_BUNDLE, "initrd.tar"));

const UNAME30 = `c=0; ok=0; while [ $c -lt 30 ]; do u=$(/usr/bin/uname -s); [ "$u" = "FreeBSD" ] && ok=$((ok+1)); c=$((c+1)); done; printf "%s=%d\\n" UNAME30_OK "$ok"`;
const VI_CHECK = `mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp; printf "q\\n" | /usr/bin/vi -e /tmp/v.txt >/dev/null 2>&1; printf "%s=%d\\n" VI_RC "$?"`;
const POWEROFF = `trap "" TERM; kill -TERM -1; wait; kill -USR2 1`;
const WORKLOAD = `${VI_CHECK}; ${UNAME30}; ${POWEROFF}`;

const CASES = [
	{
		name: "a_inrun_noreclaim_fail_outside_reclaim_resume",
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0 machdep.armuser_reclaim_inject_pid=-1 machdep.armuser_reclaim_inject_count=4",
		checkStats: (st) => st !== null && st.reclaim_ok >= 4 && st.live_full === 0,
	},
	{
		name: "b_forced_vm_lowmem_drain_then_uname30",
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0 machdep.armuser_lowmem_inject_every=50 machdep.armuser_lowmem_inject_count=4",
		checkStats: (st) => st !== null && st.lowmem_drains >= 4 && st.live_full === 0,
	},
	{
		name: "c_small_cache_cap_eviction",
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0 machdep.armuser_cache_cap=4",
		checkStats: (st) => st !== null && st.cache_evicts > 0 && st.live_full === 0,
	},
	{
		name: "d_combined_reclaim_lowmem_evict",
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0 machdep.armuser_reclaim_inject_pid=-1 machdep.armuser_reclaim_inject_count=4 machdep.armuser_lowmem_inject_every=60 machdep.armuser_lowmem_inject_count=3 machdep.armuser_cache_cap=4",
		checkStats: (st) =>
			st !== null && st.reclaim_ok >= 4 && st.lowmem_drains >= 3 && st.cache_evicts > 0 && st.live_full === 0,
	},
];

async function runCase(c) {
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let out = "";
	let stage = "boot";
	const t0 = performance.now();
	const k = new Kernel({
		module: testMod,
		memoryMiB: 256,
		cmdline: c.cmdline,
		initrd: new Uint8Array(intInitrd),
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
				setTimeout(() => k.sendInput(enc.encode(WORKLOAD + "\n")), 20);
			}
		},
		log: () => {},
	});
	k.setConsoleSize(160, 34);
	const timer = setTimeout(() => k.stop({ reason: "timeout" }), 25000);
	const ex = await k.boot();
	clearTimeout(timer);
	const elapsedMs = Math.round(performance.now() - t0);
	const sigs = out.match(/pid \d+ \([^)]+\)[^\r\n]*exited on signal \d+/g) || [];
	const panics = out.match(/panic:[^\r\n]+/gi) || [];
	const ooms = out.match(/was killed:[^\r\n]+|armuser: cpu_run OOM[^\r\n]+/gi) || [];
	const slabMatch = out.match(
		/armuser: slabs live_hw=(\d+) live_full=(\d+) cache_hits=(\d+) cache_evicts=(\d+) reclaim_ok=(\d+) lowmem_drains=(\d+)/,
	);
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
	const hasUname30 = /^UNAME30_OK=30\r?$/m.test(out);
	const hasViOk = /^VI_RC=0\r?$/m.test(out);
	const hasSynced = /All buffers synced\./.test(out);
	const statsOk = c.checkStats(slabStats);
	const passed =
		ex.kind === "halt" &&
		ex.code === 0 &&
		sigs.length === 0 &&
		panics.length === 0 &&
		ooms.length === 0 &&
		hasUname30 &&
		hasViOk &&
		hasSynced &&
		statsOk;
	return {
		passed,
		elapsed_ms: elapsedMs,
		cmdline: c.cmdline,
		exit: { kind: ex.kind, code: ex.code, reason: ex.reason },
		has_uname30: hasUname30,
		has_vi_ok: hasViOk,
		has_synced: hasSynced,
		stats_ok: statsOk,
		slab_stats: slabStats,
		signals: sigs,
		panics,
		ooms,
		console_tail: out.slice(-800),
	};
}

const results = {};
let allOk = releaseLeak.length === 0 && testPresent.length === FORBIDDEN_IN_RELEASE.length;

for (const c of CASES) {
	const r = await runCase(c);
	results[c.name] = r;
	if (!r.passed) allOk = false;
	process.stderr.write(
		`[inject] ${c.name}: ${r.passed ? "PASS" : "FAIL"} (${r.elapsed_ms}ms, stats=${JSON.stringify(r.slab_stats)})\n`,
	);
}

const report = {
	runner: "p1-mem-pressure-inject-coverage",
	date: new Date().toISOString(),
	node_version: process.version,
	test_wasm_path: TEST_WASM,
	test_wasm_sha256: testSha,
	release_wasm_path: RELEASE_WASM,
	release_wasm_sha256: releaseSha,
	release_compiled_out_check: {
		passed: releaseLeak.length === 0,
		leaked_in_release: releaseLeak,
		present_in_test_build: testPresent,
	},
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
			test_wasm_sha256: testSha,
			release_wasm_sha256: releaseSha,
			release_compiled_out_ok: releaseLeak.length === 0,
			passed: allOk,
			summary: Object.fromEntries(
				Object.entries(results).map(([k, v]) => [k, { passed: v.passed, elapsed_ms: v.elapsed_ms, slab_stats: v.slab_stats }]),
			),
		},
		null,
		2,
	),
);

if (!allOk) process.exit(1);
