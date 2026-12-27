// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P3 workloads, shared by bench_p3_workloads.mjs (Node) and
// bench_p3_browser.mjs (Chromium): their definitions, the values their
// output must have, and one boot that sets up and runs them.
//
// A boot first sets up, untimed: netup, a tmpfs /tmp, a UFS /data on the
// disk given, sed, awk and flua from `pkgRepo`, and a 2000-line file. Then
// every workload runs `reps` times; the first run is "cold" (no decoded
// code yet for its programs), the others "warm". Each run's output is
// checked against a value computed on the host, so a fast wrong answer
// fails.
//
//   fork_exec_wait   100 x $(/usr/bin/uname -s): fork, exec, pipe, wait
//   fork_wait        200 x ( exit 3 ): fork and wait, no exec
//   small_reads      sh `read` over a 2000-line tmpfs file (1-byte reads)
//   fetch_tmpfs      fetch(1) 8 MiB from `bigUrl` into tmpfs (net + writes)
//   md5_tmpfs        md5 of that file (sequential reads + CPU)
//   fetch_ufs        the same 8 MiB into UFS on the disk
//   md5_ufs          md5 of the UFS copy
//   pipeline_sed     50 x $(echo hello | sed s/h/j/): fork, exec, pipe
//   cpu_awk          awk: 300000 iterations of an integer recurrence
//   cpu_lua          flua: 3000000 iterations of the same recurrence
//
// Host time is from sending the command line to the guest's end marker,
// so it includes the echo of one line.

export const BIG_BYTES = 8 * 1024 * 1024;

/** The 8 MiB payload: a deterministic xorshift stream. */
export function bigPayload() {
	const b = new Uint8Array(BIG_BYTES);
	const v = new DataView(b.buffer);
	let x = 0x9e3779b9;
	for (let i = 0; i < BIG_BYTES; i += 4) {
		x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0;
		v.setUint32(i, x, true);
	}
	return b;
}

function recurrence(n, mod) {
	let s = 0;
	for (let i = 1; i <= n; i++) s = (s * 31 + i) % mod;
	return String(s);
}

// Each command prints R""= so that only its output, not the echo of the
// command line, has R= at the start of a line.
export const WORKLOADS = [
	{ name: "fork_exec_wait", cmd: `c=0; i=0; while [ $i -lt 100 ]; do [ "$(/usr/bin/uname -s)" = FreeBSD ] && c=$((c+1)); i=$((i+1)); done; echo "R""=$c"`, expect: () => "100" },
	{ name: "fork_wait", cmd: `s=0; i=0; while [ $i -lt 200 ]; do ( exit 3 ); s=$((s+$?)); i=$((i+1)); done; echo "R""=$s"`, expect: () => "600" },
	{ name: "small_reads", cmd: `n=0; while read -r l; do n=$((n+1)); done < /tmp/lines; echo "R""=$n"`, expect: () => "2000" },
	{ name: "fetch_tmpfs", cmd: `rm -f /tmp/big; fetch -q -o /tmp/big "$BIG" && echo "R""=ok"`, expect: () => "ok" },
	{ name: "md5_tmpfs", needs: "fetch_tmpfs", cmd: `echo "R""=$(md5 -q /tmp/big)"`, expect: (h) => h.md5 },
	{ name: "fetch_ufs", cmd: `rm -f /data/big; fetch -q -o /data/big "$BIG" && echo "R""=ok"`, expect: () => "ok" },
	{ name: "md5_ufs", needs: "fetch_ufs", cmd: `echo "R""=$(md5 -q /data/big)"`, expect: (h) => h.md5 },
	{ name: "pipeline_sed", cmd: `c=0; i=0; while [ $i -lt 50 ]; do [ "$(echo hello | sed s/h/j/)" = jello ] && c=$((c+1)); i=$((i+1)); done; echo "R""=$c"`, expect: () => "50" },
	{ name: "cpu_awk", cmd: `echo "R""=$(awk 'BEGIN{s=0;for(i=1;i<=300000;i++)s=(s*31+i)%1000003;printf "%d", s}')"`, expect: () => recurrence(300000, 1000003) },
	{ name: "cpu_lua", cmd: `echo "R""=$(flua -e 'local s=0 for i=1,3000000 do s=(s*31+i)%1000000007 end io.write(s)')"`, expect: () => recurrence(3000000, 1000000007) },
];

/** The named workloads and those they need (e.g. md5_ufs needs fetch_ufs), in order. */
export function selectWorkloads(names) {
	if (!names) return WORKLOADS;
	const want = new Set(names);
	for (const w of WORKLOADS) if (want.has(w.name) && w.needs) want.add(w.needs);
	return WORKLOADS.filter((w) => want.has(w.name));
}

export function quantile(a, q) {
	const s = [...a].sort((x, y) => x - y);
	return s.length ? Number(s[Math.max(0, Math.ceil(q * s.length) - 1)].toFixed(1)) : null;
}

/** Cold and warm p50/p95 per workload over boots' results. */
export function summarize(boots, workloads) {
	const summary = {};
	for (const w of workloads) {
		const cold = boots.map((x) => x.runs[w.name][0].ms), warm = boots.flatMap((x) => x.runs[w.name].slice(1).map((r) => r.ms));
		summary[w.name] = {
			ok: boots.every((x) => x.runs[w.name].every((r) => r.ok)),
			cold_p50_ms: quantile(cold, 0.5), cold_p95_ms: quantile(cold, 0.95),
			warm_p50_ms: quantile(warm, 0.5), warm_p95_ms: quantile(warm, 0.95),
		};
	}
	return summary;
}

/**
 * One boot: { prompt_ms, setup_ms, runs }. `contract` is host_contract.json's
 * launch_parameters; `disk` the block device for /data (at least 64 MiB).
 */
export async function runBoot({ Kernel, NetStack, inner, netOptions = {}, disk, module, initrd, contract, pkgRepo, bigUrl, md5, reps = 3, workloads = WORKLOADS, log = () => {} }) {
	const net = new NetStack({ ...netOptions, backend: inner });
	const dec = new TextDecoder(), enc = new TextEncoder();
	let out = "", stage = 0, askedAt = 0, readyOk, promptMs = null;
	const ready = new Promise((r) => { readyOk = r; });
	const t0 = performance.now();
	const k = new Kernel({
		module, initrd, disks: [disk], net, log: () => {},
		memoryMiB: contract.memory_mib.tested_profile, cmdline: contract.cmdline, cpus: contract.cpus, jit: contract.jit,
		write: (c) => {
			out += dec.decode(c, { stream: true });
			if (stage === 0 && /Enter full pathname of shell or RETURN for \/bin\/sh: /.test(out)) { stage = 1; askedAt = out.length; setTimeout(() => k.sendInput(enc.encode("\n")), 20); }
			else if (stage === 1 && /# (?=$|\r|\n|\[)/.test(out.slice(askedAt))) { stage = 2; promptMs = performance.now() - t0; readyOk(); }
		},
	});
	k.setConsoleSize(200, 50);
	const bootP = k.boot();
	await Promise.race([ready, new Promise((_, rej) => setTimeout(() => rej(new Error(`no shell prompt in 60 s:\n${out.slice(-800)}`)), 60000))]);
	let seq = 0;
	const run = async (cmd, ms = 600000) => {
		const tag = `__P3_${++seq}_`;
		const from = out.length, t = performance.now();
		k.sendInput(enc.encode(`${cmd}; printf '%s%d__\\n' ${tag} $?\n`));
		const re = new RegExp(`\\n${tag}(\\d+)__`);
		for (;;) {
			const m = re.exec(out.slice(from));
			if (m) {
				const body = out.slice(from, from + m.index);
				const r = /(?:^|\n)R=([^\r\n]*)/.exec(body);
				return { ms: performance.now() - t, rc: Number(m[1]), result: r ? r[1] : null, body };
			}
			if (performance.now() - t > ms) throw new Error(`timeout: ${cmd}\n${out.slice(-600)}`);
			await new Promise((r) => setTimeout(r, 2));
		}
	};
	const setup = [
		"/sbin/mount -t tmpfs tmpfs /tmp && /sbin/netup >/dev/null",
		"/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 >/dev/null && /sbin/mount -t ufs /dev/wd0 /data",
		`FBSD_PKG_REPO=${pkgRepo} /usr/bin/fbsd-pkg install sed awk flua >/dev/null`,
		"PATH=/data/usr/local/bin:$PATH; export PATH",
		`BIG=${bigUrl}; export BIG`,
		"i=0; while [ $i -lt 2000 ]; do echo \"line $i of the small-read file\"; i=$((i+1)); done > /tmp/lines",
	];
	const setupMs = [];
	for (const c of setup) {
		const r = await run(c);
		if (r.rc !== 0) throw new Error(`setup failed (${r.rc}): ${c}\n${out.slice(-600)}`);
		setupMs.push(Number(r.ms.toFixed(1)));
		log(`setup ${setupMs.length}/${setup.length}: ${r.ms.toFixed(0)} ms`);
	}
	const runs = {};
	for (const w of workloads) {
		runs[w.name] = [];
		for (let rep = 0; rep < reps; rep++) {
			const r = await run(w.cmd);
			const ok = r.rc === 0 && r.result === w.expect({ md5 });
			runs[w.name].push({ ms: Number(r.ms.toFixed(1)), rc: r.rc, ok, result: r.result });
			log(`${w.name} #${rep + 1}: ${r.ms.toFixed(0)} ms rc=${r.rc} ${ok ? "ok" : "WRONG " + r.result + " " + JSON.stringify(r.body.slice(-300))}`);
		}
	}
	k.sendInput(enc.encode("kill -USR2 1\n"));
	await bootP;
	return { prompt_ms: Number(promptMs.toFixed(1)), setup_ms: setupMs, runs };
}
