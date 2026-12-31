#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Run probe.mjs in Node. The disk is a file that the guest writes in place:
// make it from the sparse image with kernel/tools/kwsparse.mjs decode.
// Development only.
//
//   probe_node.mjs --kernel kernel32.wasm --disk COPY --out report.json
//                  [--memory MiB] [--only NAME,...] [--skip NAME,...]
//                  [--single] [--again] [--run COMMAND]... [--verbose]
//                  [--pkg]
//
// --pkg downloads a package from pkg.FreeBSD.org; nothing else needs a network.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { Kernel } from "../../js/core/kernel.ts";
import { fetchRoutes } from "../../js/core/net-fetch.ts";
import { NetStack } from "../../js/core/net.ts";
import { FileDisk } from "../../js/node/disk.ts";
import { directBackend } from "../../js/node/net.ts";
import { FbsdTtyHost } from "../kernel/fbsd_tty_host.mjs";
import { OPTIONS, probe, summary } from "./probe.mjs";

const { values: o } = parseArgs({ options: { ...OPTIONS, kernel: { type: "string" }, disk: { type: "string" }, out: { type: "string" } } });
const wasm = readFileSync(o.kernel);
const disk = new FileDisk(o.disk);
const r = await probe({ Kernel, NetStack, fetchRoutes, FbsdTtyHost }, {
	module: new WebAssembly.Module(wasm), disk, o, backend: o.pkg ? directBackend() : undefined,
	onText: (s) => { if (o.verbose) process.stdout.write(s); },
	onLog: (m) => { if (o.verbose) process.stderr.write(`${m}\n`); },
});
disk.close();
writeFileSync(o.out, JSON.stringify({ node: process.version, kernel_sha256: createHash("sha256").update(wasm).digest("hex"), disk: o.disk, ...r }, null, 2) + "\n");
console.log(summary(r));
process.exit(r.ok ? 0 : 1);
