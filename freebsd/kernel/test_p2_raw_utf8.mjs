#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// UTF-8 typed as raw bytes at sh's prompt comes back whole (Node).
//
// node test_p2_raw_utf8.mjs --bundle DIR
import { readFileSync } from "node:fs";
import path from "node:path";
if (process.argv[2] !== "--bundle" || !process.argv[3]) throw new Error("--bundle DIR is required");
const bundle = path.resolve(process.argv[3]);
const wasm = path.join(bundle, "kernel32.wasm"), tar = path.join(bundle, "initrd.tar");
const { Kernel } = await import(path.join(bundle, "js/core/kernel.ts"));
let out = ""; const dec = new TextDecoder(), enc = new TextEncoder(); let st = 0;
const k = new Kernel({ module: new WebAssembly.Module(readFileSync(wasm)), memoryMiB: 256, cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
  initrd: new Uint8Array(readFileSync(tar)), cpus: 1, jit: false, log: () => {},
  write: (c) => { out += dec.decode(c, { stream: true });
    if (st === 0 && /Enter full pathname of shell or RETURN/.test(out)) { st = 1; setTimeout(() => k.sendInput(enc.encode("\n")), 20); }
    else if (st === 1 && /(?:^|\n)# $/.test(out)) { st = 2; setTimeout(run, 200); } } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function run() {
  k.sendInput(enc.encode('printf "%s=[%s]\\n" RAW1 ')); await sleep(200);
  k.sendInput(enc.encode("你好")); await sleep(200); k.sendInput(enc.encode("\r")); await sleep(800);
  k.sendInput(enc.encode('printf "%s=[%s]\\n" RAW2 "$(printf "\\344\\275\\240")"\r')); await sleep(800);
  k.sendInput(enc.encode("kill -USR2 1\r"));
}
const res = await k.boot();
const checks = { typed: /^RAW1=\[你好\]\r?$/m.test(out), printed: /^RAW2=\[你\]\r?$/m.test(out), halt: res.kind === "halt" && res.code === 0 };
console.log(JSON.stringify({ test: "p2-raw-utf8", checks, passed: Object.values(checks).every(Boolean) }));
process.exit(Object.values(checks).every(Boolean) ? 0 : 1);
