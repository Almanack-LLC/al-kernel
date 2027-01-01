#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Run probe.mjs in headless Chrome, with the kernel, the disk and the scripts of
// a bundle of the complete system, but in a page of its own (chrome.mjs). It
// reads the disk by ranges and keeps what the guest writes in memory.
//
//   probe_chrome.mjs --bundle DIR --out report.json [probe.mjs's OPTIONS]
//
// With --pkg the page keeps the changes and is started twice: the package is
// installed and run, then run again and removed.

import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

import { imageUrl, openBundle, serve } from "./chrome.mjs";
import { OPTIONS, summary } from "./probe.mjs";

const { values: o } = parseArgs({ options: { ...OPTIONS, bundle: { type: "string" }, out: { type: "string" } } });
const b = await openBundle(o.bundle), url = imageUrl(b.sha256);
const server = await serve({ ...b, images: { [url]: b.image } });
const profile = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-chrome-"));
const start = (o) => server.run(`
	const t0 = performance.now();
	const module = await WebAssembly.compileStreaming(fetch("/kernel32.wasm"));
	const { disk, close } = await openRootDisk("${url}", { persist: ${!!o.pkg} });
	const backend = ${!!o.pkg} ? wispBackend(\`ws://\${location.host}/wisp/\`) : undefined;
	const r = await probe(host, { module, disk, backend, o: ${JSON.stringify(o)}, onPrompt: () => post("/prompt", {}) });
	await close();
	return { isolated: crossOriginIsolated, page_ms: Math.round(performance.now() - t0), http: disk.base.stats, ...r };`, { profile, seconds: o.pkg ? 1800 : 600 });
const reports = [];
for (const again of o.pkg ? [false, true] : [o.again]) {
	const before = { ...server.stats }, r = await start({ ...o, again });
	const { sent, sentAtPrompt, requests } = server.stats;
	reports.push({ image_bytes_sent: sent - before.sent, image_bytes_sent_at_prompt: sentAtPrompt - before.sent, image_requests: requests - before.requests, ...r });
	console.log(r.error ?? summary(r));
	console.log(`image: ${sentAtPrompt - before.sent} bytes sent up to the prompt, ${sent - before.sent} in all, ${requests - before.requests} requests`);
	if (!r.ok) break;
}
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
const head = { kernel_sha256: createHash("sha256").update(b.wasm).digest("hex"), image: url, image_sha256: b.sha256 };
writeFileSync(o.out, JSON.stringify(o.pkg ? { ...head, starts: reports } : { ...head, ...reports[0] }, null, 2) + "\n");
process.exit(reports.every((r) => r.ok) ? 0 : 1);
