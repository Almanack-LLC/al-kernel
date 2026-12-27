#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1 tracked generator (F3): Wasm section breakdown, deterministic gzip/Brotli
// size analysis, and pinned wasi-sdk-34 `llvm-objcopy --strip-debug`
// verification. Records its own `generator_sha256` in emitted JSON receipts.
//
// Usage:
//   node freebsd/kernel/p1_strip_debug.mjs \
//     [--source freebsd/kernel/out/kernel32.unstripped.wasm] \
//     [--out-dir freebsd/kernel/out/p1]

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const OUT_ROOT = path.join(HERE, "out");

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

function sha256(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function readVarUint(buf, off) {
	let val = 0, shift = 0, b;
	do {
		b = buf[off++];
		val |= (b & 0x7f) << shift;
		shift += 7;
	} while (b & 0x80);
	return { val: val >>> 0, off };
}

const SECTION_NAMES = {
	0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
	5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
	10: "code", 11: "data", 12: "data_count",
};

function parseSectionsWithBytes(buf) {
	let off = 8;
	const out = [];
	while (off < buf.length) {
		const start = off;
		const id = buf[off++];
		const sz = readVarUint(buf, off);
		off = sz.off;
		const end = off + sz.val;
		let customName = null;
		if (id === 0) {
			const nl = readVarUint(buf, off);
			customName = buf.subarray(nl.off, nl.off + nl.val).toString("utf8");
		}
		out.push({
			id,
			kind: SECTION_NAMES[id] ?? `id_${id}`,
			custom_name: customName,
			total_bytes: end - start,
			payload_bytes: sz.val,
			sha256: sha256(buf.subarray(start, end)),
		});
		off = end;
	}
	return out;
}

function measureCompression(buf) {
	const gz6 = zlib.gzipSync(buf, { level: 6 }); gz6[4] = 0; gz6[5] = 0; gz6[6] = 0; gz6[7] = 0; gz6[9] = 3;
	const gz9 = zlib.gzipSync(buf, { level: 9 }); gz9[4] = 0; gz9[5] = 0; gz9[6] = 0; gz9[7] = 0; gz9[9] = 3;
	const br6 = zlib.brotliCompressSync(buf, {
		params: {
			[zlib.constants.BROTLI_PARAM_QUALITY]: 6,
			[zlib.constants.BROTLI_PARAM_LGWIN]: 22,
			[zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_GENERIC,
		},
	});
	const br11 = zlib.brotliCompressSync(buf, {
		params: {
			[zlib.constants.BROTLI_PARAM_QUALITY]: 11,
			[zlib.constants.BROTLI_PARAM_LGWIN]: 22,
			[zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_GENERIC,
		},
	});
	return {
		gzip_6: { bytes: gz6.length, ratio: Number((gz6.length / buf.length).toFixed(4)), sha256: sha256(gz6), params: "node:zlib gzipSync level=6 mtime=0 os=3" },
		gzip_9: { bytes: gz9.length, ratio: Number((gz9.length / buf.length).toFixed(4)), sha256: sha256(gz9), params: "node:zlib gzipSync level=9 mtime=0 os=3" },
		br_6: { bytes: br6.length, ratio: Number((br6.length / buf.length).toFixed(4)), sha256: sha256(br6), params: "node:zlib brotliCompressSync quality=6 lgwin=22 mode=generic" },
		br_11: { bytes: br11.length, ratio: Number((br11.length / buf.length).toFixed(4)), sha256: sha256(br11), params: "node:zlib brotliCompressSync quality=11 lgwin=22 mode=generic" },
	};
}

const pin = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));
const wasiSdk = process.env.FBSD_WASI_SDK || path.join(os.homedir(), ".local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34");
const toolPath = path.resolve(getArg("--objcopy") ?? path.join(wasiSdk, "bin", "llvm-objcopy"));
const srcPath = path.resolve(getArg("--source") ?? path.join(OUT_ROOT, "kernel32.unstripped.wasm"));
const outDir = path.resolve(getArg("--out-dir") ?? path.join(OUT_ROOT, "p1"));
mkdirSync(outDir, { recursive: true });

const generatorSha = sha256(readFileSync(SELF));
const toolSha = sha256(readFileSync(toolPath));
if (toolSha !== pin.wasi_sdk_34.llvm_objcopy_sha256) {
	throw new Error(`llvm-objcopy sha256=${toolSha} != PIN.json ${pin.wasi_sdk_34.llvm_objcopy_sha256}`);
}

const stripPath = path.join(outDir, "kernel32.stripped.wasm");
execFileSync(toolPath, ["--strip-debug", srcPath, stripPath]);

const origBuf = readFileSync(srcPath);
const stripBuf = readFileSync(stripPath);
const origSecs = parseSectionsWithBytes(origBuf);
const stripSecs = parseSectionsWithBytes(stripBuf);
const origNonDebug = origSecs.filter((s) => !(s.kind === "custom" && s.custom_name?.startsWith(".debug_")));
const removedSecs = origSecs.filter((s) => s.kind === "custom" && s.custom_name?.startsWith(".debug_"));
const nonDebugIdentical = origNonDebug.length === stripSecs.length && origNonDebug.every((s, i) =>
	s.id === stripSecs[i].id && s.custom_name === stripSecs[i].custom_name && s.total_bytes === stripSecs[i].total_bytes && s.sha256 === stripSecs[i].sha256,
);

const origMod = new WebAssembly.Module(origBuf);
const stripMod = new WebAssembly.Module(stripBuf);
const importsIdentical = JSON.stringify(WebAssembly.Module.imports(origMod)) === JSON.stringify(WebAssembly.Module.imports(stripMod));
const exportsIdentical = JSON.stringify(WebAssembly.Module.exports(origMod)) === JSON.stringify(WebAssembly.Module.exports(stripMod));

const result = {
	experiment: "p1_strip_debug_quarantine",
	experimental: true,
	release_approved: false,
	generator: path.relative(path.resolve(HERE, "../.."), SELF),
	generator_sha256: generatorSha,
	node_version: process.version,
	recorded_at: new Date().toISOString(),
	tool: {
		path: toolPath,
		sha256: toolSha,
		pin_expected_sha256: pin.wasi_sdk_34.llvm_objcopy_sha256,
		pin_match: true,
		flags: ["--strip-debug"],
	},
	source: { path: srcPath, bytes: origBuf.length, sha256: sha256(origBuf) },
	output: { path: stripPath, bytes: stripBuf.length, sha256: sha256(stripBuf) },
	bytes_removed: origBuf.length - stripBuf.length,
	pct_removed: Number((((origBuf.length - stripBuf.length) / origBuf.length) * 100).toFixed(3)),
	verification: {
		wasm_module_valid: true,
		all_non_dwarf_sections_byte_identical: nonDebugIdentical,
		imports_identical: importsIdentical,
		exports_identical: exportsIdentical,
		import_count: WebAssembly.Module.imports(stripMod).length,
		export_count: WebAssembly.Module.exports(stripMod).length,
		removed_sections: removedSecs.map((s) => ({ name: s.custom_name, total_bytes: s.total_bytes })),
		retained_sections: stripSecs,
	},
	compression: measureCompression(stripBuf),
};

const outJson = path.join(outDir, "p1_strip_debug_experiment.json");
writeFileSync(outJson, JSON.stringify(result, null, 2) + "\n");
console.log(JSON.stringify({ out_json: outJson, generator_sha256: generatorSha, output: result.output, verification: { valid: true, nonDebugIdentical, importsIdentical, exportsIdentical } }, null, 2));
if (!nonDebugIdentical || !importsIdentical || !exportsIdentical) process.exit(1);
