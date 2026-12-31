#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The NSH page with the complete system, on this machine: open the printed
// address in Chrome. Development only, not the bundle's server.
//
//   serve.mjs --kernel kernel32.wasm --image IMAGE --sha256 HEX --app DIR [--port 8732]
//
// IMAGE is the sparse one and SHA256 its hash (build.sh prints it). DIR is the
// packaged app (release.sh's app step: nsh package of nsh/ and kernel/nsh_host.js).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { checkImage, imageUrl, serve } from "./chrome.mjs";

/** candidate-boot.json for this kernel and image. */
export const bootConf = (wasm, sha256) => ({ kernel: { sha256: createHash("sha256").update(wasm).digest("hex"), bytes: wasm.length }, system: { file: imageUrl(sha256) } });

if (import.meta.main) {
	const { values: o } = parseArgs({ options: { kernel: { type: "string" }, image: { type: "string" }, sha256: { type: "string" }, app: { type: "string" }, port: { type: "string", default: "8732" } } });
	const wasm = readFileSync(o.kernel);
	await checkImage(o.image, o.sha256);
	const { origin } = await serve({ wasm, images: { [imageUrl(o.sha256)]: o.image }, app: { dir: o.app, conf: bootConf(wasm, o.sha256) }, port: Number(o.port) });
	console.log(`${origin}/`);
}
