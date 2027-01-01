#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The kernel short of memory: 40 to 64 MiB, and 256 MiB nearly filled with tmpfs,
// while programs start one after another. Nothing may die of a signal, no panic, and
// the guest halts. Before armuser_glue.c kept the software CPU's own allocations
// from reclaiming pages inside armu_cpu_run(), programs crashed in the small ones.
// Then runs with a fault put in, each of which has to fail for that fault.
//
//   node freebsd/kernel/test_p1_mem_pressure_regression.mjs [--trials 5] [--out FILE]

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { BUNDLES } from "./evidence.mjs";

const getArg = (flag) => { const i = process.argv.indexOf(flag); return i > 0 ? process.argv[i + 1] : undefined; };
const TRIALS = Number(getArg("--trials") ?? 5);
const MIN_BUNDLE = path.join(BUNDLES, "release-candidate"), INT_BUNDLE = path.join(BUNDLES, "release-candidate-interactive");

const kernel = new WebAssembly.Module(readFileSync(path.join(INT_BUNDLE, "kernel32.wasm")));
const { Kernel } = await import(pathToFileURL(path.join(INT_BUNDLE, "js/core/kernel.ts")).href);
const minInitrd = readFileSync(path.join(MIN_BUNDLE, "initrd.tar"));
const intInitrd = readFileSync(path.join(INT_BUNDLE, "initrd.tar"));

const PAD = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(28);
const FLOOD_LINE = `U8_中文_😀_${PAD}`, FLOOD_LINES = 5000;
const FLOOD = `B="U8_$(printf '\\344\\270\\255\\346\\226\\207_\\360\\237\\230\\200')_${PAD}"; i=0; while [ $i -lt ${FLOOD_LINES} ]; do printf "%s\\n" "$B"; i=$((i+1)); done`;
// Each marker counts what succeeded, not how often it was tried.
const mark = (name, value) => `printf "%s=%d\\n" ${name} "${value}"`;
const UNAME30 = `i=0; c=0; while [ $i -lt 30 ]; do u=$(/usr/bin/uname -s) && [ "$u" = FreeBSD ] && c=$((c+1)); i=$((i+1)); done; ${mark("UNAME", "$c")}`;
const POWEROFF = `trap "" TERM; kill -TERM -1; wait; kill -USR2 1`;
const MOUNT = `mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp; ${mark("MOUNT_RC", "$?")}`;
// Writes of 256 KiB to tmpfs until about 32 MiB of what the kernel had at its start
// are left: 8 to 12 MiB free, as the rest of the guest needs some.
const fills = (avail) => Math.floor((avail - (32 << 20)) / 262144);

const CASES = [
	{
		name: "interactive_64mib_vi_uname",
		memoryMiB: 64,
		initrd: intInitrd,
		timeoutMs: 15000,
		cmd: () => `${MOUNT}; printf "q\\n" | /usr/bin/vi -e /tmp/t.txt >/dev/null 2>&1; ${mark("VI_RC", "$?")}; ${UNAME30}; ${POWEROFF}`,
		expect: () => ({ MOUNT_RC: 0, VI_RC: 0, UNAME: 30 }),
	},
	{
		name: "minimal_40mib_uname30",
		memoryMiB: 40,
		initrd: minInitrd,
		timeoutMs: 15000,
		cmd: () => `${UNAME30}; ${POWEROFF}`,
		expect: () => ({ UNAME: 30 }),
	},
	{
		name: "minimal_48mib_basic_flood",
		memoryMiB: 48,
		initrd: minInitrd,
		timeoutMs: 20000,
		cmd: () => `trap '${mark("USR1", 1)}' USR1; kill -USR1 $$; ${UNAME30}; ${FLOOD}; ${POWEROFF}`,
		expect: () => ({ USR1: 1, UNAME: 30 }),
		flood: true,
	},
	{
		name: "interactive_256mib_low_free_exec",
		memoryMiB: 256,
		initrd: intInitrd,
		timeoutMs: 180000,	// about 30 s on an idle machine, twice that beside a build
		cmd: (avail) => [
			MOUNT,
			`M="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`,
			`n=0; while [ $n -lt 12 ]; do M="$M$M"; n=$((n+1)); done; ${mark("CHUNK", "${#M}")}`,
			`f=0; while [ $f -lt ${fills(avail)} ] && printf "%s" "$M"; do f=$((f+1)); done > /tmp/fill; ${mark("FILLS", "$f")}`,
			`unset M; i=0; c=0; while [ $i -lt 10 ]; do /bin/sh -c '[ "$(/usr/bin/uname -s)" = FreeBSD ]' && printf "q\\n" | /usr/bin/vi -e /tmp/v.txt >/dev/null 2>&1 && c=$((c+1)); i=$((i+1)); done`,
			mark("EXEC", "$c"),
			POWEROFF,
		].join("; "),
		expect: (avail) => ({ MOUNT_RC: 0, CHUNK: 262144, FILLS: fills(avail), EXEC: 10 }),
		pressure: true,	// the kernel has to have run its low-memory handlers
	},
];

// [name, case, change to its command, what the run has to report]
const FAULTS = [
	["mount fails", 0, (s) => s.replace("mount -t tmpfs", "mount -t nofs"), /^MOUNT_RC is /],
	["vi is missing", 0, (s) => s.replace("/usr/bin/vi", "/usr/bin/novi"), /^VI_RC is /],
	["uname is missing", 1, (s) => s.replace("/usr/bin/uname", "/usr/bin/nouname"), /^UNAME is 0,/],
	["tmpfs is too small", 3, (s) => s.replace("-t tmpfs", "-t tmpfs -o size=64m"), /^FILLS is /],
	["nothing is filled", 3, (s) => s.replace(/\$f -lt \d+/, "$f -lt 0"), /^no low-memory/],
	["exec fails", 3, (s) => s.replace("/usr/bin/vi", "/usr/bin/novi"), /^EXEC is 0,/],
	// Long before the end of 5 MB of output, which arrives byte by byte.
	["a signal before the flood", 2, (s) => `/bin/sh -c 'kill -SEGV $$'; ${s}`, /exited on signal 11/, true],
];

async function runSingle(c, change = (s) => s, bytewise = false) {
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let out = "";
	let stage = "boot", avail = 0;
	const onOutput = (chunk) => {
		out += dec.decode(chunk, { stream: true });	// all of it is kept: a signal counts wherever it stands
		if (stage === "boot" && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out)) {
			stage = "init";
			setTimeout(() => k.sendInput(enc.encode("\n")), 20);
		} else if (stage === "init" && /(?:^|\n)# (?=$|\r|\n|\[)/.test(out)) {
			stage = "run";
			avail = Number(out.match(/avail memory = (\d+)/)[1]);
			setTimeout(() => k.sendInput(enc.encode(change(c.cmd(avail)) + "\n")), 20);
		}
	};
	const t0 = performance.now();
	const k = new Kernel({
		module: kernel,
		memoryMiB: c.memoryMiB,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: new Uint8Array(c.initrd),
		cpus: 1,
		jit: false,
		write: (chunk) => { if (bytewise) for (const b of chunk) onOutput(Uint8Array.of(b)); else onOutput(chunk); },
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
	const problems = [...sigs, ...panics, ...ooms];
	if (ex.kind !== "halt" || ex.code !== 0) problems.push(`exit: ${ex.kind} ${ex.code}`);
	if (!/All buffers synced\./.test(out)) problems.push("no clean shutdown");
	for (const [name, want] of Object.entries(c.expect(avail))) {
		const got = out.match(new RegExp(`^${name}=(\\d+)\\r?$`, "m"))?.[1];
		if (got !== String(want)) problems.push(`${name} is ${got}, not ${want}`);
	}
	if (c.flood) {
		const lines = out.split("\n").filter((l) => l.replace(/\r$/, "") === FLOOD_LINE).length;
		if (lines !== FLOOD_LINES) problems.push(`${lines} whole lines of ${FLOOD_LINES}`);
	}
	if (c.pressure && !(slabStats?.lowmem_drains > 0)) problems.push("no low-memory handler ran");
	return {
		passed: problems.length === 0,
		problems,
		elapsed_ms: elapsedMs,
		exit: { kind: ex.kind, code: ex.code, reason: ex.reason },
		avail_bytes: avail,
		slab_stats: slabStats,
		console_tail: out.slice(-800),
	};
}

const cases = {};
for (const c of CASES) {
	const runs = [];
	for (let n = 1; n <= TRIALS; n++) {
		const r = await runSingle(c);
		runs.push(r);
		console.log(`${c.name} ${n}/${TRIALS} ${r.passed ? "ok" : "FAILED"} ${r.elapsed_ms} ms ${JSON.stringify(r.passed ? r.slab_stats : r)}`);
	}
	cases[c.name] = { memory_mib: c.memoryMiB, passed: runs.every((r) => r.passed), runs };
}
const faults = {};
for (const [name, i, change, want, bytewise] of FAULTS) {
	const r = await runSingle(CASES[i], change, bytewise);
	faults[name] = { case: CASES[i].name, passed: !r.passed && r.problems.some((p) => want.test(p)), problems: r.problems, elapsed_ms: r.elapsed_ms };
	console.log(`fault: ${name}: ${faults[name].passed ? "ok, it fails" : "FAILED"} ${r.elapsed_ms} ms ${JSON.stringify(r.problems)}`);
}
const passed = TRIALS > 0 && [...Object.values(cases), ...Object.values(faults)].every((c) => c.passed), out = getArg("--out");
if (out) {
	mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
	writeFileSync(out, JSON.stringify({ test: "mem-pressure", bundles: BUNDLES, trials: TRIALS, passed, cases, faults }, null, 2) + "\n");
}
console.log(`passed: ${passed}`);
process.exit(passed ? 0 : 1);
