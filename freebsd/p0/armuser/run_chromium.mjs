#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Standalone headless Chromium runner for the armuser-core P0 freestanding
// wasm32 spike. Completely independent of web/test/ and requires no npm
// packages: serves a minimal HTML harness on 127.0.0.1:0, launches headless
// Chrome against a temporary user-data-dir, registers exit/error listeners
// immediately to fail fast on early browser exit, waits for the page to
// complete all WebAssembly checks via HTTP callback, and verifies exact
// imports/exports and test pass status.

import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(here, "out");
const chromeBin =
  process.env.ARMUSER_P0_CHROME ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.ARMUSER_P0_CHROME_TIMEOUT_MS || "20000");

const primaryBytes = readFileSync(resolve(outDir, "armuser_p0_spike.wasm"));
const zeroBytes = readFileSync(resolve(outDir, "armuser_p0_zero_import.wasm"));

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

let chromeVersion = "unknown";
try {
  chromeVersion = execFileSync(chromeBin, ["--version"], { encoding: "utf8" }).trim();
} catch (err) {
  console.log(
    JSON.stringify(
      {
        runtime: "headless-chromium",
        chromeBin,
        ok: false,
        error: "failed to query browser --version: " + String(err && err.message || err),
      },
      null,
      2
    )
  );
  process.exit(1);
}

const html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>armuser-core P0 Chromium Spike</title></head>
<body>
<pre id="out">running...</pre>
<script>
(async () => {
  function assertImportsExact(label, imports, allowed) {
    const actualKeys = imports.map((i) => i.module + "." + i.name + ":" + i.kind).sort();
    const expectedKeys = [...allowed].sort();
    if (actualKeys.length !== expectedKeys.length || actualKeys.some((k, idx) => k !== expectedKeys[idx])) {
      throw new Error(label + ": unexpected imports: " + JSON.stringify(actualKeys) + " expected " + JSON.stringify(expectedKeys));
    }
  }

  async function runOne(label, url, allowedImports, useAllocatorImports) {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error("fetch failed: " + url + " status=" + resp.status);
    const bytes = await resp.arrayBuffer();
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod);
    const exportsList = WebAssembly.Module.exports(mod);
    assertImportsExact(label, imports, allowedImports);

    let inst = null;
    let importCallocCalls = 0;
    let importFreeCalls = 0;
    const importObj = useAllocatorImports
      ? {
          env: {
            calloc(n, size) {
              importCallocCalls++;
              return inst.exports.harness_calloc(n, size);
            },
            free(ptr) {
              importFreeCalls++;
              inst.exports.harness_free(ptr);
            },
          },
        }
      : {};

    inst = await WebAssembly.instantiate(mod, importObj);
    const version = inst.exports.spike_armu_version();
    const failMask = inst.exports.spike_run_all();
    const logPtr = inst.exports.spike_log_ptr();
    const logLen = inst.exports.spike_log_len();
    const logText = new TextDecoder().decode(new Uint8Array(inst.exports.memory.buffer, logPtr, logLen));
    return {
      label,
      bytes: bytes.byteLength,
      imports,
      exports: exportsList,
      versionHex: "0x" + version.toString(16),
      failMask,
      alloc: {
        liveBlocks: inst.exports.spike_alloc_live_blocks(),
        liveBytes: inst.exports.spike_alloc_live_bytes(),
        totalAllocs: inst.exports.spike_alloc_total_allocs(),
        totalFrees: inst.exports.spike_alloc_total_frees(),
        importCallocCalls,
        importFreeCalls,
      },
      log: logText.trimEnd(),
    };
  }

  let payload;
  try {
    const results = [
      await runOne("primary_shim_zero_import", "/armuser_p0_zero_import.wasm", [], false),
      await runOne("unmodified_two_import_control", "/armuser_p0_spike.wasm", ["env.calloc:function", "env.free:function"], true),
    ];
    payload = { ok: results.every((r) => r.failMask === 0), userAgent: navigator.userAgent, results };
  } catch (err) {
    payload = { ok: false, userAgent: navigator.userAgent, error: String(err && err.stack || err) };
  }
  document.getElementById("out").textContent = JSON.stringify(payload, null, 2);
  await fetch("/done", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
})();
</script>
</body>
</html>`;

let settled = false;
let resolveReport;
const reportPromise = new Promise((res) => {
  resolveReport = (val) => {
    if (!settled) {
      settled = true;
      res(val);
    }
  };
});

const server = createServer((req, res) => {
  if (req.url === "/") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
    return;
  }
  if (req.url === "/armuser_p0_spike.wasm") {
    res.writeHead(200, { "content-type": "application/wasm" });
    res.end(primaryBytes);
    return;
  }
  if (req.url === "/armuser_p0_zero_import.wasm") {
    res.writeHead(200, { "content-type": "application/wasm" });
    res.end(zeroBytes);
    return;
  }
  if (req.url === "/done" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
      try {
        resolveReport(JSON.parse(body));
      } catch (e) {
        resolveReport({ ok: false, error: "invalid JSON from browser: " + String(e) });
      }
    });
    return;
  }
  res.writeHead(404);
  res.end("not found");
});

await new Promise((res) => server.listen(0, "127.0.0.1", res));
const { port } = server.address();
const url = `http://127.0.0.1:${port}/`;
const userDataDir = mkdtempSync(resolve(tmpdir(), "armuser-p0-chrome-"));

let stderrText = "";
let childExited = false;
const child = spawn(
  chromeBin,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    `--user-data-dir=${userDataDir}`,
    url,
  ],
  { stdio: ["ignore", "pipe", "pipe"] }
);
child.stderr.on("data", (d) => {
  stderrText += d.toString();
});

// Register exit and error listeners BEFORE awaiting reportPromise so an early
// browser exit or spawn failure settles immediately instead of hanging.
const exitPromise = new Promise((res) => {
  child.once("exit", (code, signal) => {
    childExited = true;
    resolveReport({
      ok: false,
      error: `browser exited before reporting result (code=${code}, signal=${signal})`,
      stderr: stderrText.trim(),
    });
    res({ code, signal });
  });
  child.once("error", (err) => {
    childExited = true;
    resolveReport({
      ok: false,
      error: `browser spawn error: ${String(err && err.message || err)}`,
      stderr: stderrText.trim(),
    });
    res({ code: null, signal: null, err });
  });
});

const timeout = setTimeout(() => {
  resolveReport({ ok: false, error: `timeout (${timeoutMs}ms) waiting for headless Chromium`, stderr: stderrText.trim() });
}, timeoutMs);

const browserReport = await reportPromise;
clearTimeout(timeout);

if (!childExited) {
  child.kill("SIGTERM");
  await Promise.race([
    exitPromise,
    new Promise((res) => setTimeout(res, 3000)),
  ]);
  if (!childExited) {
    child.kill("SIGKILL");
  }
}
server.close();
try {
  rmSync(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
} catch {
  // Best-effort cleanup if a Chrome helper process is still tearing down.
}

const fullReport = {
  runtime: "headless-chromium",
  chromeBin,
  chromeVersion,
  wasmSha256: {
    primary_shim_zero_import: sha256(zeroBytes),
    unmodified_two_import_control: sha256(primaryBytes),
  },
  ...browserReport,
};

console.log(JSON.stringify(fullReport, null, 2));
process.exit(fullReport.ok ? 0 : 1);
