#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P3 workload benchmark in Node: p3_workloads.mjs (the workloads, their
// checks and one boot) on the packaged interactive bundle, with the launch
// parameters of its host_contract.json (cmdline, memory, cpus, jit). Each
// boot runs in a fresh child process (its own V8 and peak RSS). /data is
// UFS on a 64 MiB file disk; the package set and the 8 MiB payload come
// from a local HTTP server, which the guest reaches as the gateway
// (hostLoopback). bench_p3_browser.mjs runs the same in Chromium.
//
//   node bench_p3_workloads.mjs [--bundle DIR] [--pkg-files DIR] [--boots 5]
//        [--reps 3] [--only NAME,...] [--out FILE]
// --only runs just the named workloads and those they need (e.g. under
// node --cpu-prof).

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bigPayload, quantile, runBoot, selectWorkloads, summarize } from "./p3_workloads.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
function getArg(flag, def) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}
const bundleDir = path.resolve(getArg("--bundle", path.join(HERE, "out/release-candidate-interactive")));
const pkgFilesDir = path.resolve(getArg("--pkg-files", path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files")));
const BOOTS = Number(getArg("--boots", 5));
const REPS = Number(getArg("--reps", 3));
const outPath = path.resolve(getArg("--out", path.join(HERE, "out/p3/p3_workloads_node.json")));
const ONLY = getArg("--only", null)?.split(",");
const workloads = selectWorkloads(ONLY);
const contract = JSON.parse(readFileSync(path.join(bundleDir, "host_contract.json"), "utf8")).launch_parameters;

async function child() {
	const { Kernel } = await import(path.join(REPO, "js/core/kernel.ts"));
	const { NetStack } = await import(path.join(REPO, "js/core/net.ts"));
	const { directBackend } = await import(path.join(REPO, "js/node/net.ts"));
	const { F_FLUSH, F_DISCARD } = await import(path.join(REPO, "js/core/block.ts"));
	const { createPkgRouteHandler } = await import(path.join(HERE, "pkg_server.mjs"));

	const big = bigPayload();
	const pkg = createPkgRouteHandler(pkgFilesDir);
	const srv = createServer((req, res) => {
		if (pkg.handle(req, res)) return;
		if (req.url === "/big.bin") { res.writeHead(200, { "Content-Length": big.length }); res.end(big); return; }
		res.writeHead(404); res.end();
	});
	const port = await new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));
	const dir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p3-"));
	const fd = openSync(path.join(dir, "disk.img"), "w+");
	ftruncateSync(fd, 64 * 1024 * 1024);
	const disk = {
		size: 64 * 1024 * 1024, blockSize: 512, flags: F_FLUSH | F_DISCARD,
		read(off, views) { let p = off; for (const v of views) { readSync(fd, v, 0, v.length, p); p += v.length; } },
		write(off, views) { let p = off; for (const v of views) { writeSync(fd, v, 0, v.length, p); p += v.length; } },
		flush() {}, discard() {},
	};
	const direct = directBackend();
	const r = await runBoot({
		Kernel, NetStack, inner: direct, netOptions: { hostLoopback: true }, disk, contract,
		module: new WebAssembly.Module(readFileSync(path.join(bundleDir, "kernel32.wasm"))),
		initrd: new Uint8Array(readFileSync(path.join(bundleDir, "initrd.tar"))),
		pkgRepo: `http://10.0.2.2:${port}/pkg`, bigUrl: `http://10.0.2.2:${port}/big.bin`,
		md5: createHash("md5").update(big).digest("hex"), reps: REPS, workloads,
		log: (m) => console.error(`[p3] ${m}`),
	});
	srv.close(); direct.close?.(); closeSync(fd); rmSync(dir, { recursive: true, force: true });
	process.stdout.write(JSON.stringify({ ...r, peak_rss_bytes: process.resourceUsage().maxRSS * 1024 }) + "\n");
}

async function controller() {
	const sha = (f) => createHash("sha256").update(readFileSync(path.join(bundleDir, f))).digest("hex");
	const boots = [];
	for (let b = 0; b < BOOTS; b++) {
		const p = spawn(process.execPath, [fileURLToPath(import.meta.url), "--child", ...process.argv.slice(2)], { stdio: ["ignore", "pipe", "inherit"] });
		let s = "";
		p.stdout.on("data", (c) => { s += c; });
		const code = await new Promise((r) => p.on("exit", r));
		if (code !== 0) throw new Error(`boot ${b + 1} failed (${code})`);
		boots.push(JSON.parse(s.trim().split("\n").pop()));
		console.error(`[p3] boot ${b + 1}/${BOOTS} done`);
	}
	const summary = summarize(boots, workloads);
	const report = {
		test: "p3_workloads_node", date: new Date().toISOString(),
		host: { node: process.version, os: `${os.type()} ${os.release()} ${os.arch()}`, cpu: os.cpus()[0]?.model, cpus: os.cpus().length },
		bundle: bundleDir, kernel_sha256: sha("kernel32.wasm"), initrd_sha256: sha("initrd.tar"),
		launch_parameters: { cmdline: contract.cmdline, memory_mib: contract.memory_mib.tested_profile, cpus: contract.cpus, jit: contract.jit },
		boots: BOOTS, reps: REPS,
		passed: Object.values(summary).every((s) => s.ok),
		prompt_ms: { p50: quantile(boots.map((x) => x.prompt_ms), 0.5), p95: quantile(boots.map((x) => x.prompt_ms), 0.95) },
		peak_rss_mib: { p50: quantile(boots.map((x) => x.peak_rss_bytes / 1048576), 0.5), max: quantile(boots.map((x) => x.peak_rss_bytes / 1048576), 1) },
		summary, raw: boots,
	};
	mkdirSync(path.dirname(outPath), { recursive: true });
	writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify({ passed: report.passed, prompt_ms: report.prompt_ms, peak_rss_mib: report.peak_rss_mib, summary }, null, 2));
	process.exit(report.passed ? 0 : 1);
}

if (process.argv.includes("--child")) await child();
else await controller();
