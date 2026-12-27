#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Builds an isolated EL0 guest acceptance test root (strictly separate from
// release candidate roots) in a fresh mkdtemp-owned or caller-specified new
// workspace (never deleting shared scratch) and preserves hash-identified
// artifacts and reports for independent revalidation.
//
// Modes:
//   --mode candidate (default): verifies T1 (sigaltstack), T2 (mmap/COW),
//       T3 (pthread), AND that test-only EL0 injection sysctls are compiled
//       out (ACCEPT_EL0_INJECT_COMPILED_OUT=PASS).
//   --mode el0-test: runs against the opt-in WASM_ARMUSER_TEST_INJECT test
//       kernel (e.g. out/el0-test/kernel32.wasm) and verifies T1–T6 including
//       recoverable ARMU_ERR_NOMEM, persistent ARMU_ERR_NOMEM -> SIGKILL, and
//       32x repeated unresolved EL0 memory fault -> SIGKILL without disrupting PID 1.
//
// Usage:
//   node freebsd/kernel/test_guest_accept/run_guest_accept.mjs \
//     [--wasm PATH] [--mode candidate|el0-test] [--work-dir FRESH_DIR] [--out-dir DIR]

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Kernel } from "../../../js/core/kernel.ts";
import { resolveAuditedJsFile } from "../host_allowlist.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const KERNEL_DIR = path.resolve(HERE, "..");
const ROOT = path.resolve(KERNEL_DIR, "../..");
const DEFAULT_OUT = path.join(KERNEL_DIR, "out");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const mode = getArg("--mode") ?? "candidate";
if (mode !== "candidate" && mode !== "el0-test") {
	throw new Error(`Invalid --mode ${mode} (expected candidate or el0-test)`);
}
const defaultWasm = mode === "el0-test"
	? path.join(DEFAULT_OUT, "el0-test", "kernel32.wasm")
	: path.join(DEFAULT_OUT, "kernel32.wasm");
const wasmPath = path.resolve(getArg("--wasm") ?? defaultWasm);
const outDir = path.resolve(getArg("--out-dir") ?? DEFAULT_OUT);
mkdirSync(outDir, { recursive: true });

// Create a fresh mkdtemp-owned workspace or strictly require a non-existent --work-dir.
const explicitWork = getArg("--work-dir");
let workDir;
if (explicitWork) {
	workDir = path.resolve(explicitWork);
	if (existsSync(workDir)) {
		throw new Error(`Refusing existing --work-dir (must be a fresh path to avoid races/data loss): ${workDir}`);
	}
	mkdirSync(workDir, { recursive: true });
} else {
	workDir = mkdtempSync(path.join(os.tmpdir(), `fbsd-guest-accept-${mode}-`));
}

const sysroot = process.env.FBSD_TEST_SYSROOT || "/tmp/freebsd-root-p0/obj-bt/private/tmp/freebsd-root-p0/src-15.2.0/arm64.aarch64/tmp";
const testInclude = process.env.FBSD_TEST_INCLUDE || path.join(sysroot, "usr", "include");
const wasiSdk = process.env.FBSD_WASI_SDK || path.join(os.homedir(), ".local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34");
const clang = process.env.FBSD_TEST_CC || "/usr/bin/clang";
const lld = path.join(wasiSdk, "bin", "ld.lld");
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const stageRoot = path.join(workDir, "root");
const initElf = path.join(stageRoot, "sbin", "init");
const rawTarPath = path.join(workDir, "accept-root.tar");
mkdirSync(path.join(stageRoot, "dev"), { recursive: true });
mkdirSync(path.join(stageRoot, "sbin"), { recursive: true });

// 1. Compile and statically link guest_accept.c against FreeBSD 15.2 arm64 WORLDTMP.
const objPath = path.join(workDir, "guest_accept.o");
const cc = spawnSync(clang, [
	"--target=aarch64-unknown-freebsd15.2",
	"-nostdinc",
	"-isystem", testInclude,
	"-O2", "-Wall", "-Wextra", "-Werror",
	"-c", path.join(HERE, "guest_accept.c"),
	"-o", objPath,
], { encoding: "utf8" });
if (cc.status !== 0) {
	console.error("clang compile failed:\n" + cc.stderr);
	process.exit(1);
}

const libDir = path.join(sysroot, "usr", "lib");
const ld = spawnSync(lld, [
	"-m", "aarch64elf",
	"-static",
	"--strip-debug",
	"--eh-frame-hdr",
	"-o", initElf,
	path.join(libDir, "crt1.o"),
	path.join(libDir, "crti.o"),
	path.join(libDir, "crtbeginT.o"),
	objPath,
	"--start-group",
	path.join(libDir, "libthr.a"),
	path.join(libDir, "libc.a"),
	path.join(libDir, "libsys.a"),
	path.join(libDir, "libcompiler_rt.a"),
	path.join(libDir, "libgcc_eh.a"),
	"--end-group",
	path.join(libDir, "crtend.o"),
	path.join(libDir, "crtn.o"),
], { encoding: "utf8" });
if (ld.status !== 0) {
	console.error("ld.lld link failed:\n" + ld.stderr);
	process.exit(1);
}
chmodSync(initElf, 0o755);

// 2. Pack USTAR test root and preserve hash-identified artifacts inside the owned workDir.
const tar = spawnSync("tar", [
	"--format", "ustar",
	"--uid", "0", "--gid", "0",
	"--uname", "root", "--gname", "wheel",
	"-cf", rawTarPath,
	"-C", stageRoot,
	"dev", "sbin",
], { encoding: "utf8" });
if (tar.status !== 0) {
	console.error("tar failed:\n" + tar.stderr);
	process.exit(1);
}

const wasmBytes = readFileSync(wasmPath);
const wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
const initElfBytes = readFileSync(initElf);
const initElfSha256 = createHash("sha256").update(initElfBytes).digest("hex");
const tarBytes = readFileSync(rawTarPath);
const tarSha256 = createHash("sha256").update(tarBytes).digest("hex");

const preservedElfPath = path.join(workDir, `init-${initElfSha256.slice(0, 12)}.elf`);
const preservedTarPath = path.join(workDir, `accept-root-${tarSha256.slice(0, 12)}.tar`);
copyFileSync(initElf, preservedElfPath);
copyFileSync(rawTarPath, preservedTarPath);

function evaluateChecks(consoleText, exitResult, hostLogs) {
	const base = {
		accept_start_pid1: /^ACCEPT_START pid=1\r?$/m.test(consoleText),
		t1_sigaltstack_pass: /^ACCEPT_SIGALTSTACK=PASS\r?$/m.test(consoleText),
		t2_mmap_cow_pass: /^ACCEPT_MMAP_COW=PASS\r?$/m.test(consoleText),
		t3_pthread_pass: /^ACCEPT_PTHREAD=PASS\r?$/m.test(consoleText),
		accept_all_pass_pid1_intact: /^ACCEPT_ALL=PASS\r?$/m.test(consoleText),
		no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
		no_host_unresolved_imports: !hostLogs.some((l) => l.includes("unresolved imports")),
		no_wasm_trap_or_panic: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
		clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
	};
	if (mode === "candidate") {
		return {
			...base,
			el0_inject_compiled_out: /^ACCEPT_EL0_INJECT_COMPILED_OUT=PASS\r?$/m.test(consoleText),
		};
	}
	return {
		...base,
		t4_el0_oom_recover_pass: /^ACCEPT_EL0_OOM_RECOVER=PASS\r?$/m.test(consoleText),
		t5_el0_oom_sigkill_pass: /^ACCEPT_EL0_OOM_SIGKILL=PASS\r?$/m.test(consoleText) && /armuser: cpu_run OOM .*-> SIGKILL/.test(consoleText),
		t6_el0_stuck_fault_sigkill_pass: /^ACCEPT_EL0_STUCK_FAULT_SIGKILL=PASS\r?$/m.test(consoleText) && /armuser: repeated unresolved mem fault .*-> SIGKILL/.test(consoleText),
	};
}

// 3. Run on Node host.
async function runNodeHost() {
	const mod = new WebAssembly.Module(wasmBytes);
	const decoder = new TextDecoder();
	let consoleText = "";
	const hostLogs = [];
	const kernel = new Kernel({
		module: mod,
		memoryMiB: 256,
		cmdline: "vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: new Uint8Array(tarBytes),
		cpus: 1,
		jit: false,
		write: (chunk) => {
			const s = decoder.decode(chunk, { stream: true });
			consoleText += s;
			if (process.env.FBSD_VERBOSE === "1") process.stdout.write(s);
		},
		log: (msg) => hostLogs.push(msg),
	});
	const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), 40000);
	const t0 = performance.now();
	const exitResult = await kernel.boot();
	clearTimeout(timer);
	const elapsedMs = Math.round(performance.now() - t0);
	const checks = evaluateChecks(consoleText, exitResult, hostLogs);
	const passed = Object.values(checks).every(Boolean);
	return {
		runner: "node",
		mode,
		node_version: process.version,
		work_dir: workDir,
		wasm_path: wasmPath,
		wasm_sha256: wasmSha256,
		test_root_path: preservedTarPath,
		test_root_sha256: tarSha256,
		test_init_elf_path: preservedElfPath,
		test_init_elf_sha256: initElfSha256,
		elapsed_ms: elapsedMs,
		exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
		stats: kernel.stats,
		checks,
		passed,
		host_logs: hostLogs,
		console_log: consoleText,
	};
}

// 4. Run on Headless Chromium host (exact 43-file MIT host_allowlist.mjs).
async function runChromiumHost() {
	const html = `<!doctype html><html><head><meta charset="utf-8"><title>Guest Accept</title></head><body>
<script type="module">
import { Kernel } from "/js/core/kernel.ts";
async function run() {
  const [wb, ib] = await Promise.all([
    fetch("/kernel32.wasm").then((r) => r.arrayBuffer()),
    fetch("/initrd.tar").then((r) => r.arrayBuffer()),
  ]);
  const mod = await WebAssembly.compile(new Uint8Array(wb));
  const dec = new TextDecoder();
  let consoleText = "";
  const hostLogs = [];
  const kernel = new Kernel({
    module: mod,
    memoryMiB: 256,
    cmdline: "vfs.root.mountfrom=tarfs:/dev/md0",
    initrd: new Uint8Array(ib),
    cpus: 1,
    jit: false,
    write: (chunk) => { consoleText += dec.decode(chunk, { stream: true }); },
    log: (msg) => hostLogs.push(msg),
  });
  const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), 40000);
  const t0 = performance.now();
  const exitResult = await kernel.boot();
  clearTimeout(timer);
  const elapsedMs = Math.round(performance.now() - t0);
  await fetch("/report", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      user_agent: navigator.userAgent,
      elapsed_ms: elapsedMs,
      exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
      stats: kernel.stats,
      host_logs: hostLogs,
      console_log: consoleText,
    }),
  });
}
run().catch(async (err) => {
  await fetch("/report", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ user_agent: navigator.userAgent, fatal_error: String(err?.stack ?? err) }),
  });
});
</script></body></html>`;

	let resolveReport;
	let rejectReport;
	const reportPromise = new Promise((res, rej) => { resolveReport = res; rejectReport = rej; });
	const server = createServer(async (req, res) => {
		try {
			const urlPath = decodeURIComponent(new URL(req.url ?? "/", "http://127.0.0.1").pathname);
			if (req.method === "POST" && urlPath === "/report") {
				const chunks = [];
				for await (const c of req) chunks.push(c);
				res.writeHead(200).end("ok");
				resolveReport(JSON.parse(Buffer.concat(chunks).toString("utf8")));
				return;
			}
			if (urlPath === "/favicon.ico") { res.writeHead(204).end(); return; }
			if (urlPath === "/") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html); return; }
			if (urlPath === "/kernel32.wasm") { res.writeHead(200, { "content-type": "application/wasm" }).end(wasmBytes); return; }
			if (urlPath === "/initrd.tar") { res.writeHead(200, { "content-type": "application/x-tar" }).end(tarBytes); return; }
			if (urlPath.startsWith("/js/")) {
				const resolved = resolveAuditedJsFile(ROOT, urlPath);
				if (!resolved) { res.writeHead(403).end(); return; }
				const body = Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }));
				res.writeHead(200, { "content-type": "text/javascript; charset=utf-8" }).end(body);
				return;
			}
			res.writeHead(404).end();
		} catch (e) {
			res.writeHead(500).end(String(e));
		}
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address();
	const userDataDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-accept-chrome-"));
	const child = spawn(chromeBin, [
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		`--user-data-dir=${userDataDir}`,
		"--enable-features=WebAssemblyJSPromiseIntegration",
		`http://127.0.0.1:${port}/`,
	], { stdio: ["ignore", "pipe", "pipe"], detached: true });

	let settled = false;
	child.once("error", (err) => { if (!settled) { settled = true; rejectReport(err); } });
	child.once("exit", (c, s) => { if (!settled) { settled = true; rejectReport(new Error(`Chrome early exit code=${c} sig=${s}`)); } });
	const timer = setTimeout(() => { if (!settled) { settled = true; rejectReport(new Error("Chrome accept timed out")); } }, 45000);
	const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };

	let payload;
	try {
		payload = await reportPromise;
		settled = true;
	} finally {
		clearTimeout(timer);
		if (child.exitCode === null && child.signalCode === null) {
			killGroup("SIGTERM");
			await new Promise((r) => { const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 1000); k.unref(); child.once("exit", () => { clearTimeout(k); r(); }); });
		} else {
			killGroup("SIGKILL");
		}
		try { child.stdout?.destroy(); } catch {}
		try { child.stderr?.destroy(); } catch {}
		try { child.unref(); } catch {}
		server.closeAllConnections();
		await new Promise((r) => { const k = setTimeout(r, 500); k.unref(); server.close(() => { clearTimeout(k); r(); }); });
		try { server.unref(); } catch {}
		try { rmSync(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
	}
	if (payload.fatal_error) throw new Error(payload.fatal_error);
	const checks = evaluateChecks(payload.console_log, payload.exit, payload.host_logs);
	const passed = Object.values(checks).every(Boolean);
	return {
		runner: "chromium",
		mode,
		user_agent: payload.user_agent,
		work_dir: workDir,
		wasm_path: wasmPath,
		wasm_sha256: wasmSha256,
		test_root_path: preservedTarPath,
		test_root_sha256: tarSha256,
		test_init_elf_path: preservedElfPath,
		test_init_elf_sha256: initElfSha256,
		elapsed_ms: payload.elapsed_ms,
		exit: payload.exit,
		stats: payload.stats,
		checks,
		passed,
		host_logs: payload.host_logs,
		console_log: payload.console_log,
	};
}

const tag = `${mode}_${wasmSha256.slice(0, 12)}_${tarSha256.slice(0, 12)}`;
const nodeOut = path.join(outDir, `node_guest_accept_${tag}.json`);
const chromeOut = path.join(outDir, `chromium_guest_accept_${tag}.json`);

const nodeRes = await runNodeHost();
writeFileSync(nodeOut, JSON.stringify(nodeRes, null, 2) + "\n");
console.log(`=== NODE GUEST ACCEPT (${mode}) -> ${nodeOut} ===`);
console.log(JSON.stringify({ ...nodeRes, console_log: undefined, host_logs: undefined }, null, 2));
if (!nodeRes.passed) console.error("\n--- NODE CONSOLE ---\n" + nodeRes.console_log);

const chromeRes = await runChromiumHost();
writeFileSync(chromeOut, JSON.stringify(chromeRes, null, 2) + "\n");
console.log(`=== CHROMIUM GUEST ACCEPT (${mode}) -> ${chromeOut} ===`);
console.log(JSON.stringify({ ...chromeRes, console_log: undefined, host_logs: undefined }, null, 2));
if (!chromeRes.passed) console.error("\n--- CHROMIUM CONSOLE ---\n" + chromeRes.console_log);

if (!nodeRes.passed || !chromeRes.passed) process.exit(1);
