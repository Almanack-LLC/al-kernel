#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Standalone Node runner for the armuser-core P0 freestanding wasm32 spike.
// Audits WebAssembly imports/exports and executes all real AArch64 tests (T1-T8)
// on both the primary unmodified-upstream module (env.calloc + env.free only)
// and the zero-import kernel-style link proof (0 imports).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(here, "out");

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function assertImportsExact(label, imports, allowed) {
  const actualKeys = imports.map((i) => `${i.module}.${i.name}:${i.kind}`).sort();
  const expectedKeys = [...allowed].sort();
  if (
    actualKeys.length !== expectedKeys.length ||
    actualKeys.some((k, idx) => k !== expectedKeys[idx])
  ) {
    throw new Error(
      `${label}: unexpected WebAssembly imports!\n  expected: ${JSON.stringify(expectedKeys)}\n  actual:   ${JSON.stringify(actualKeys)}`
    );
  }
}

function runModule(label, wasmPath, allowedImports, useAllocatorImports) {
  const bytes = readFileSync(wasmPath);
  const digest = sha256(bytes);
  const mod = new WebAssembly.Module(bytes);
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

  inst = new WebAssembly.Instance(mod, importObj);
  const version = inst.exports.spike_armu_version();
  const failMask = inst.exports.spike_run_all();
  const logPtr = inst.exports.spike_log_ptr();
  const logLen = inst.exports.spike_log_len();
  const logText = new TextDecoder().decode(
    new Uint8Array(inst.exports.memory.buffer, logPtr, logLen)
  );
  const liveBlocks = inst.exports.spike_alloc_live_blocks();
  const liveBytes = inst.exports.spike_alloc_live_bytes();
  const totalAllocs = inst.exports.spike_alloc_total_allocs();
  const totalFrees = inst.exports.spike_alloc_total_frees();

  return {
    label,
    wasmPath,
    bytes: bytes.length,
    sha256: digest,
    imports,
    exports: exportsList,
    versionHex: "0x" + version.toString(16),
    failMask,
    alloc: { liveBlocks, liveBytes, totalAllocs, totalFrees, importCallocCalls, importFreeCalls },
    log: logText.trimEnd(),
  };
}

const results = [
  runModule(
    "primary_shim_zero_import",
    resolve(outDir, "armuser_p0_zero_import.wasm"),
    [],
    false
  ),
  runModule(
    "unmodified_two_import_control",
    resolve(outDir, "armuser_p0_spike.wasm"),
    ["env.calloc:function", "env.free:function"],
    true
  ),
];

console.log(
  JSON.stringify(
    {
      runtime: "node",
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      results,
    },
    null,
    2
  )
);

const failed = results.some((r) => r.failMask !== 0);
process.exit(failed ? 1 : 0);
