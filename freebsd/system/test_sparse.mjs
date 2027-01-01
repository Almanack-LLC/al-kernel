#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The disk read through its sparse file by ranges (sparse_base.mjs) is the
// image it was made from, and a damaged file is refused.
//
//   test_sparse.mjs --image system.img --sparse system.kwsparse	(or a bundle's system/fbsd-*.kwsparse)

import { closeSync, openSync, readSync, statSync } from "node:fs";
import { parseArgs } from "node:util";

import { HttpBase } from "../../js/core/block.ts";
import { encodeKwsparse } from "../../js/core/kwsparse.ts";
import { imageUrl, serve } from "./chrome.mjs";
import { openSparseBase } from "./sparse_base.mjs";

const { values: o } = parseArgs({ options: { image: { type: "string" }, sparse: { type: "string" } } });
let failed = 0;
const check = (name, ok, got = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : ` ${got}`}`); failed += !ok; };

const url = imageUrl("0".repeat(64)), server = await serve({ wasm: null, images: { [url]: o.sparse } });
const open = async () => openSparseBase(await HttpBase.open(server.origin + url, { strict: true, ignoreValidator: true, log: () => {} }));
const raw = openSync(o.image, "r"), size = statSync(o.image).size;
const want = (off, len) => { const b = Buffer.alloc(len); readSync(raw, b, 0, len, off); return b; };
const same = async (d, off, len) => { const got = await d.read(off, len); return got.length === len && want(off, len).equals(got); };

let d = await open();
check("size", d.size === size, d.size);
{	// Where data and nothing meet, first of all, while every chunk is still to be fetched.
	let bad = 0, runs = 0;
	for (let i = 0; i < d.index.length; i++) {
		if (i && d.index[i] === d.index[i - 1] + 1) continue;
		runs++;
		const at = d.index[i] * 4096;
		for (const [off, len] of [[at - 4096, 8192], [at - 512, 1024], [at, 512]]) if (off >= 0 && !await same(d, off, len)) bad++;
	}
	check(`the edges of ${runs} runs`, bad === 0, bad);
}
d = await open();
{
	let bad = 0, x = 1;
	const next = (n) => { x = (x * 48271) % 2147483647; return x % n; };	// the same reads every time
	for (let i = 0; i < 20000; i++) {
		const len = i % 4 ? 512 * (1 + next(256)) : 1 + next(200000), off = i % 4 ? 512 * next((size - len) / 512) : next(size - len);
		if (!await same(d, off, len)) bad++;
	}
	check("20000 reads anywhere", bad === 0, bad);
}
{
	let bad = 0;
	for (let off = 0; off < size; off += 1 << 20) if (!await same(d, off, Math.min(1 << 20, size - off))) bad++;
	check("the whole disk", bad === 0, bad);
	check("what is here needs no promise", !(d.read(0, 1 << 20) instanceof Promise));
}
server.close();
closeSync(raw);

const block = new Uint8Array(4096).fill(7), good = encodeKwsparse({ size: 1 << 20, blocks: [[3, block], [4, block], [200, block]] });
const memory = (b) => ({ size: b.length, read: (off, len) => b.subarray(off, off + len) });
const changed = (f) => { const b = good.slice(); f(new DataView(b.buffer)); return b; };
for (const [name, bytes, ok] of [
	["a small one", good, true],
	["one without blocks", encodeKwsparse({ size: 1 << 20, blocks: [] }), true],
	["no header", good.subarray(0, 10)],
	["another magic", changed((v) => v.setUint8(0, 0))],
	["another block size", changed((v) => v.setUint32(16, 512, true))],
	["no size", changed((v) => v.setBigUint64(8, 0n, true))],
	["half a block", changed((v) => v.setBigUint64(8, 1048577n, true))],
	["cut off", good.subarray(0, -1)],
	["a byte more", new Uint8Array([...good, 0])],
	["a block twice", changed((v) => v.setBigUint64(32, 3n, true))],
	["blocks out of order", changed((v) => v.setBigUint64(24, 5n, true))],
	["a block past the end", changed((v) => v.setBigUint64(40, 256n, true))],
	["a block far past the end", changed((v) => v.setBigUint64(40, 2n ** 32n + 200n, true))],
]) {
	const r = await openSparseBase(memory(bytes)).then(() => true, (e) => /damaged/.test(e.message) ? false : e);
	check(name, r === !!ok, r);
}
console.log(failed ? `FAIL ${failed}` : "PASS");
process.exit(failed ? 1 : 0);
