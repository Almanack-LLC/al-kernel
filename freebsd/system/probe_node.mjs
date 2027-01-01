#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Run probe.mjs in Node, with the kernel, the disk and the scripts of a bundle
// of the complete system. The disk is a file that the guest writes in place, as
// with run_node.mjs --disk: it is made if it is not there, and kept.
//
//   probe_node.mjs --bundle DIR --disk FILE --out report.json
//                  [--memory MiB] [--only NAME,...] [--skip NAME,...]
//                  [--single] [--again] [--run COMMAND]... [--verbose]
//                  [--pkg]
//
// --pkg downloads a package from pkg.FreeBSD.org; nothing else needs a network.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { openBundle } from "./chrome.mjs";
import { OPTIONS, probe, summary } from "./probe.mjs";

const { values: o } = parseArgs({ options: { ...OPTIONS, bundle: { type: "string" }, disk: { type: "string" }, out: { type: "string" } } });
const { bundle, wasm, image } = await openBundle(o.bundle);
const js = (file) => import(pathToFileURL(path.join(bundle, "js", file)).href);
const [{ Kernel }, { fetchRoutes }, { NetStack }, { directBackend }, { FbsdTtyHost }, { FbsdFileDisk }, { createImageFromKwsparse }] =
	await Promise.all(["core/kernel.ts", "core/net-fetch.ts", "core/net.ts", "node/net.ts", "fbsd/tty-host.mjs", "fbsd/file-disk.mjs", "node/disk.ts"].map(js));
if (!existsSync(o.disk)) await createImageFromKwsparse(path.resolve(o.disk), readFileSync(image));
const disk = new FbsdFileDisk(path.resolve(o.disk));
const r = await probe({ Kernel, NetStack, fetchRoutes, FbsdTtyHost }, {
	module: new WebAssembly.Module(wasm), disk, o, backend: o.pkg ? directBackend() : undefined,
	onText: (s) => { if (o.verbose) process.stdout.write(s); },
	onLog: (m) => { if (o.verbose) process.stderr.write(`${m}\n`); },
});
disk.close();
writeFileSync(o.out, JSON.stringify({ node: process.version, kernel_sha256: createHash("sha256").update(wasm).digest("hex"), disk: o.disk, ...r }, null, 2) + "\n");
console.log(summary(r));
process.exit(r.ok ? 0 : 1);
