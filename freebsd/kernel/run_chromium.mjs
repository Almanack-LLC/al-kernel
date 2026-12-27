#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Standalone Headless Chromium boot verification runner for the GPL-free
// FreeBSD/Wasm kernel (out/kernel32.wasm) on the unchanged MIT SDK
// (js/core/kernel.ts). Independent of web/test/. Supports mountroot,
// tarfs-mount, and probe-el0 modes matching run_node.mjs.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { resolveAuditedJsFile } from "./host_allowlist.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const wasmArg = getArg("--wasm") ?? (process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : undefined);
const wasmPath = wasmArg ? path.resolve(wasmArg) : path.join(OUT, "kernel32.wasm");
const initrdArg = getArg("--initrd");
const initrdPath = initrdArg ? path.resolve(initrdArg) : null;
const mode = getArg("--mode") ?? (initrdPath ? "tarfs-mount" : "mountroot");
const cmdline = getArg("--cmdline") ?? "";
const outJson = getArg("--out") ?? path.join(OUT, mode === "mountroot" ? "chromium_boot_result.json" : `chromium_${mode}_result.json`);
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.FBSD_CHROME_TIMEOUT_MS ?? 45000);

const wasmBytes = readFileSync(wasmPath);
const wasmSha256 = createHash("sha256").update(wasmBytes).digest("hex");
const initrdBytes = initrdPath ? readFileSync(initrdPath) : null;
const initrdSha256 = initrdBytes ? createHash("sha256").update(initrdBytes).digest("hex") : null;

const CFG = JSON.stringify({ mode, cmdline, hasInitrd: !!initrdBytes });

const HARNESS_HTML = `<!doctype html>
<html><head><meta charset="utf-8"><title>FreeBSD/Wasm Kernel Verify</title></head>
<body><pre id="out">booting...</pre>
<script type="module">
import { Kernel } from "/js/core/kernel.ts";
const CFG = ${CFG};

async function run() {
  const resp = await fetch("/kernel32.wasm");
  const bytes = new Uint8Array(await resp.arrayBuffer());
  let initrd = null;
  if (CFG.hasInitrd) {
    const ir = await fetch("/initrd.tar");
    initrd = new Uint8Array(await ir.arrayBuffer());
  }
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod).map((i) => i.module + "." + i.name);
  const exports = WebAssembly.Module.exports(mod).map((e) => e.name);

  const decoder = new TextDecoder();
  let consoleText = "";
  const hostLogs = [];
  let sentQuery = false;
  let promptCount = 0;
  let stopScheduled = false;
  let sentShellNewline = false;
  let sentShellCommands = false;

  const kernel = new Kernel({
    module: mod,
    memoryMiB: 256,
    cmdline: CFG.cmdline,
    initrd,
    cpus: 1,
    jit: false,
    write: (chunk) => {
      consoleText += decoder.decode(chunk, { stream: true });
      if (CFG.mode === "mountroot") {
        const prompts = (consoleText.match(/mountroot>/g) || []).length;
        if (prompts > promptCount) {
          promptCount = prompts;
          if (!sentQuery) {
            sentQuery = true;
            setTimeout(() => kernel.sendInput(new TextEncoder().encode("?\\n")), 50);
          } else if (!stopScheduled) {
            stopScheduled = true;
            setTimeout(() => kernel.stop({ reason: "mountroot_verified" }), 150);
          }
        }
      } else if (CFG.mode === "stock-shell") {
        if (!sentShellNewline && /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(consoleText)) {
          sentShellNewline = true;
          setTimeout(() => kernel.sendInput(new TextEncoder().encode("\\n")), 50);
        } else if (sentShellNewline && !sentShellCommands && /\\n# $|^# $/m.test(consoleText)) {
          sentShellCommands = true;
          setTimeout(() => kernel.sendInput(new TextEncoder().encode("echo UNAME_S=$(/usr/bin/uname -s); echo UNAME_M=$(/usr/bin/uname -m); /sbin/halt -p\\n")), 50);
        }
      }
    },
    log: (msg) => hostLogs.push(msg),
  });

  const bootTimer = setTimeout(() => kernel.stop({ reason: "timeout" }), 40000);
  const t0 = performance.now();
  const exitResult = await kernel.boot();
  clearTimeout(bootTimer);
  const elapsedMs = Math.round(performance.now() - t0);

  const stamps = [...consoleText.matchAll(/\\[\\s*(\\d+\\.\\d+)\\]/g)].map((m) => Number(m[1]));
  const firstStamp = stamps.length ? stamps[0] : null;
  const lastStamp = stamps.length ? stamps[stamps.length - 1] : null;

  const baseChecks = {
    banner_present: /FreeBSD\\s+\\d+\\.\\d+/.test(consoleText) && /The FreeBSD Project/.test(consoleText),
    timecounter_present: /Timecounter "wasm"/.test(consoleText) && /Event timer "wasm"/.test(consoleText),
    timestamps_advance: stamps.length >= 2 && lastStamp !== null && firstStamp !== null && lastStamp > firstStamp,
    armuser_version_present: /armuser: core version 0x10500\\b/.test(consoleText),
    armuser_engine_malloc9_ready: /armuser: engine ready at 0x[0-9a-f]+ \\(version=0x10500, malloc9_allocs=[1-9]\\d*, free9_frees=[1-9]\\d*\\)/.test(consoleText),
    thread_switches_occurred: kernel.stats.switches > 0,
    no_host_unresolved_imports: !hostLogs.some((l) => l.includes("unresolved imports")),
  };

  let checks;
  if (CFG.mode === "mountroot") {
    checks = {
      ...baseChecks,
      root_mount_reached: /mountroot>/.test(consoleText),
      mountroot_interactive_query_ok: promptCount >= 2 && /List of GEOM managed disk devices:/.test(consoleText),
      no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
      stop_reason_verified: exitResult.kind === "stopped" && exitResult.reason === "mountroot_verified",
    };
  } else if (CFG.mode === "tarfs-mount") {
    checks = {
      ...baseChecks,
      md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
      tarfs_root_mounted: /Trying to mount root from tarfs:\\/dev\\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
      reached_user_mode_handoff: /wasm_user_mode: user mode not enabled/.test(consoleText) || /wasm_user_mode: user mode not enabled/.test(exitResult.reason),
      expected_panic_stop: exitResult.kind === "panic" && exitResult.code === 253,
    };
  } else if (CFG.mode === "probe-el0") {
    checks = {
      ...baseChecks,
      md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
      tarfs_root_mounted: /Trying to mount root from tarfs:\\/dev\\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
      probe_output_seen: /probe: openat, write and getpid work on FreeBSD\\/arm64/.test(consoleText),
      no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
      clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
    };
  } else if (CFG.mode === "stock-shell") {
    checks = {
      ...baseChecks,
      md0_preloaded: /md0: (Embedded|Preloaded) image/.test(consoleText),
      tarfs_root_mounted: /Trying to mount root from tarfs:\\/dev\\/md0/.test(consoleText) && !/mountroot>/.test(consoleText),
      init_shell_prompt_seen: /Enter full pathname of shell or RETURN for \\/bin\\/sh:/.test(consoleText),
      uname_s_freebsd: /UNAME_S=FreeBSD\\b/.test(consoleText),
      uname_m_arm64: /UNAME_M=arm64\\b/.test(consoleText),
      no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
      no_wasm_trap: exitResult.kind !== "trap" && exitResult.kind !== "panic" && exitResult.kind !== "fatal",
      clean_poweroff_halt: exitResult.kind === "halt" && exitResult.code === 0,
    };
  }
  const passed = Object.values(checks).every(Boolean);

  await fetch("/report", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      user_agent: navigator.userAgent,
      wasm_bytes: bytes.length,
      imports,
      exports,
      elapsed_ms: elapsedMs,
      exit: { code: exitResult.code, kind: exitResult.kind, reason: exitResult.reason },
      stats: {
        switches: kernel.stats.switches,
        idles: kernel.stats.idles,
        yields: kernel.stats.yields,
        console_bytes: consoleText.length,
        timestamp_lines: stamps.length,
        first_timestamp_s: firstStamp,
        last_timestamp_s: lastStamp,
        mountroot_prompts: promptCount,
      },
      checks,
      passed,
      host_logs: hostLogs,
      console_log: consoleText,
    }),
  });
}

run().catch(async (err) => {
  await fetch("/report", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      user_agent: navigator.userAgent,
      passed: false,
      fatal_error: String(err && err.stack ? err.stack : err),
    }),
  });
});
</script></body></html>
`;

let resolveReport;
let rejectReport;
const reportPromise = new Promise((res, rej) => {
	resolveReport = res;
	rejectReport = rej;
});

const server = createServer(async (req, res) => {
	try {
		const urlPath = decodeURIComponent(new URL(req.url ?? "/", "http://127.0.0.1").pathname);
		if (req.method === "POST" && urlPath === "/report") {
			const chunks = [];
			for await (const c of req) chunks.push(c);
			const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
			res.writeHead(200, { "content-type": "text/plain" }).end("ok");
			resolveReport(payload);
			return;
		}
		if (urlPath === "/" || urlPath === "/index.html") {
			res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" }).end(HARNESS_HTML);
			return;
		}
		if (urlPath === "/kernel32.wasm") {
			res.writeHead(200, { "content-type": "application/wasm", "cache-control": "no-cache" }).end(wasmBytes);
			return;
		}
		if (urlPath === "/initrd.tar" && initrdBytes) {
			res.writeHead(200, { "content-type": "application/x-tar", "cache-control": "no-cache" }).end(initrdBytes);
			return;
		}
		if (urlPath.startsWith("/js/")) {
			const resolved = resolveAuditedJsFile(ROOT, urlPath);
			if (!resolved) {
				res.writeHead(403).end("blocked by MIT host allowlist");
				return;
			}
			const body = Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }));
			res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" }).end(body);
			return;
		}
		res.writeHead(404).end();
	} catch (e) {
		res.writeHead(500).end(String(e));
	}
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const url = `http://127.0.0.1:${port}/`;
const userDataDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-wasm-chrome-"));

const child = spawn(
	chromeBin,
	[
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		`--user-data-dir=${userDataDir}`,
		"--enable-features=WebAssemblyJSPromiseIntegration",
		url,
	],
	{ stdio: ["ignore", "pipe", "pipe"], detached: true },
);

let stderrBuf = "";
child.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); });

let settled = false;
child.once("error", (err) => {
	if (!settled) {
		settled = true;
		rejectReport(new Error(`failed to spawn Chromium (${chromeBin}): ${err.message}`));
	}
});
child.once("exit", (code, signal) => {
	if (!settled) {
		settled = true;
		rejectReport(new Error(`Chromium exited before reporting (code=${code}, signal=${signal}): ${stderrBuf.trim().slice(-500)}`));
	}
});

const timeout = setTimeout(() => {
	if (!settled) {
		settled = true;
		rejectReport(new Error(`Chromium timed out after ${timeoutMs} ms`));
	}
}, timeoutMs);

function killGroup(sig) {
	try { process.kill(-child.pid, sig); } catch {}
	try { child.kill(sig); } catch {}
}

let payload;
try {
	payload = await reportPromise;
	settled = true;
} finally {
	clearTimeout(timeout);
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
	try { child.stdout?.destroy(); } catch {}
	try { child.stderr?.destroy(); } catch {}
	try { child.unref(); } catch {}
	server.closeAllConnections();
	await new Promise((r) => {
		const k = setTimeout(r, 500);
		k.unref();
		server.close(() => { clearTimeout(k); r(); });
	});
	try { server.unref(); } catch {}
	try { rmSync(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
}

const report = {
	runner: "chromium",
	mode,
	chrome_bin: chromeBin,
	wasm_path: wasmPath,
	wasm_sha256: wasmSha256,
	initrd_path: initrdPath,
	initrd_bytes: initrdBytes ? initrdBytes.length : 0,
	initrd_sha256: initrdSha256,
	cmdline,
	...payload,
};

writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({
	runner: report.runner,
	mode: report.mode,
	user_agent: report.user_agent,
	wasm_sha256: report.wasm_sha256,
	initrd_sha256: report.initrd_sha256,
	elapsed_ms: report.elapsed_ms,
	exit: report.exit,
	stats: report.stats,
	checks: report.checks,
	passed: report.passed,
	fatal_error: report.fatal_error,
}, null, 2));

if (!report.passed) {
	if (report.console_log) console.error("\n--- CONSOLE OUTPUT ---\n" + report.console_log);
	if (report.host_logs) console.error("\n--- HOST LOGS ---\n" + report.host_logs.join("\n"));
	process.exit(1);
}
