#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Run probe.mjs in headless Chrome. The page reads the image by ranges and
// keeps what the guest writes in memory. Development only.
//
//   probe_chrome.mjs --kernel kernel32.wasm --image IMAGE --sha256 HEX
//                    --out report.json [probe_node.mjs's other options]
//
// SHA256 is the image's (mkimage.py prints it); it names the URL.

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

import { checkImage, imageUrl, serve } from "./chrome.mjs";
import { OPTIONS, summary } from "./probe.mjs";

const { values: o } = parseArgs({ options: { ...OPTIONS, kernel: { type: "string" }, image: { type: "string" }, sha256: { type: "string" }, out: { type: "string" } } });
const wasm = readFileSync(o.kernel), url = imageUrl(o.sha256);
await checkImage(o.image, o.sha256);
const server = await serve({ wasm, images: { [url]: o.image } });
const profile = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-chrome-"));
const r = await server.run(`
	const t0 = performance.now();
	const module = await WebAssembly.compileStreaming(fetch("/kernel32.wasm"));
	const { disk } = await openRootDisk("${url}", { persist: false });
	const r = await probe(Kernel, { module, disk, o: ${JSON.stringify(o)}, onPrompt: () => post("/prompt", {}) });
	return { isolated: crossOriginIsolated, page_ms: Math.round(performance.now() - t0), http: disk.base.stats, ...r };`, { profile });
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
const { sent, sentAtPrompt, requests } = server.stats;
writeFileSync(o.out, JSON.stringify({ kernel_sha256: createHash("sha256").update(wasm).digest("hex"), image: url, image_sha256: o.sha256,
	image_bytes_sent: sent, image_bytes_sent_at_prompt: sentAtPrompt, image_requests: requests, ...r }, null, 2) + "\n");
console.log(r.error ?? summary(r));
console.log(`image: ${sentAtPrompt} bytes sent up to the prompt, ${sent} in all, ${requests} requests`);
process.exit(r.ok ? 0 : 1);
