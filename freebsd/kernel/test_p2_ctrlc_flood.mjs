#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Ctrl-C flood on the console input path (Node): a CPU-bound foreground loop
// interrupted ROUNDS times, then a burst of BURST ^C at the prompt, then a
// clean poweroff. Each interrupt must give back a working shell.
//
// In the complete system the loop is one process, not a loop of short commands in
// the shell. FreeBSD's sh has a race there, on either root: the child makes itself
// the terminal's foreground group (bin/sh/jobs.c, forkshell), and a ^C before that
// is either forgotten, or stops the shell, which reads from a terminal that is no
// longer its own. The loop below starts few enough processes on the small root;
// the complete system's sha256 starts four each time (casper).
//
// node test_p2_ctrlc_flood.mjs --bundle DIR [ROUNDS] [BURST]
import path from "node:path";

import { guestOf, launchOf } from "./guest_profile.mjs";

if (process.argv[2] !== "--bundle" || !process.argv[3]) throw new Error("--bundle DIR is required");
const [ROUNDS = "100", BURST = "500"] = process.argv.slice(4);
const bundle = path.resolve(process.argv[3]);
const GUEST = guestOf(bundle);
const { Kernel } = await import(path.join(bundle, "js/core/kernel.ts"));
const dec = new TextDecoder(), enc = new TextEncoder();
let out = "", st = 0;
const waiters = [];
const k = new Kernel({ ...await launchOf(bundle), log: () => {},
  write: (c) => { out += dec.decode(c, { stream: true });
    for (const w of [...waiters]) if (out.includes(w.tok, w.from)) { waiters.splice(waiters.indexOf(w), 1); w.done(performance.now() - w.t0); }
    if (st === 0 && GUEST.ready.test(out)) { st = 1; setTimeout(() => k.sendInput(enc.encode(`${GUEST.start}\n`)), 20); }
    else if (st === 1 && /(?:^|\n)# (?=$|\r|\n|\[)/.test(out)) { st = 2; setTimeout(main, 200); } } });
k.setConsoleSize(200, 40);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = (tok, ms = 5000) => new Promise((resolve) => { const w = { tok, from: out.length, t0: performance.now(), done: resolve };
  waiters.push(w); setTimeout(() => { const i = waiters.indexOf(w); if (i >= 0) { waiters.splice(i, 1); resolve(-1); } }, ms); });
const res = { rounds: [], lost: 0, burst_ok: false, after_burst_ok: false };
async function main() {
  for (let i = 0; i < +ROUNDS; i++) {
    const started = waitFor(`BUSY_${i}_GO`);
    k.sendInput(enc.encode(GUEST.system ? `/bin/sh -c 'echo BUSY_${i}_G""O; while :; do :; done'\n`
      : `printf 'BUSY_%s_GO\\n' ${i}; while :; do /sbin/sha256 -q /sbin/newfs >/dev/null; done\n`));
    if (await started < 0) { res.lost++; continue; }
    await sleep(30 + (i * 13) % 120);
    const back = waitFor(`BACK_${i}_OK`);
    const t0 = performance.now();
    k.sendInput(enc.encode("\x03"));
    await sleep(5);
    k.sendInput(enc.encode(`printf 'BACK_%s_OK\\n' ${i}\n`));
    const ms = await back;
    if (ms < 0) res.lost++; else res.rounds.push(Math.round((performance.now() - t0) * 10) / 10);
  }
  // A burst at the prompt: the line discipline must swallow every ^C.
  k.sendInput(enc.encode("\x03".repeat(+BURST)));
  const b = waitFor("BURST_DONE_OK");
  await sleep(50);
  k.sendInput(enc.encode("printf 'BURST_%s_OK\\n' DONE\n"));
  res.burst_ok = (await b) >= 0;
  const a = waitFor("AFTER_42_OK");
  k.sendInput(enc.encode("printf 'AFTER_%s_OK\\n' $((6*7))\n"));
  res.after_burst_ok = (await a) >= 0;
  k.sendInput(enc.encode(`${GUEST.system ? GUEST.halt : 'trap "" TERM; kill -TERM -1; wait; kill -USR2 1'}\n`));
}
const t = setTimeout(() => k.stop({ reason: "timeout" }), 300000);
const ex = await k.boot(); clearTimeout(t);
const s = [...res.rounds].sort((x, y) => x - y);
const q = (p) => s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null;
const result = { rounds: +ROUNDS, interrupted: s.length, lost: res.lost, ctrl_c_to_prompt_ms: { p50: q(0.5), p95: q(0.95), max: s.at(-1) ?? null },
  burst: +BURST, burst_ok: res.burst_ok, after_burst_ok: res.after_burst_ok, exit: { kind: ex.kind, code: ex.code } };
result.passed = result.lost === 0 && result.interrupted === +ROUNDS && res.burst_ok && res.after_burst_ok && ex.kind === "halt" && ex.code === 0;
console.log(JSON.stringify(result, null, 1));
process.exit(result.passed ? 0 : 1);
