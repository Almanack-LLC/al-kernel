#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Candidate browser server for FreeBSD/Wasm.
// Separated from legacy dev control (freebsd/boot.json and freebsd/serve.ts):
//   - Requires a candidate manifest (default: freebsd/kernel/candidate_manifest.json)
//     verified against freebsd/kernel/PIN.json provenance policy.
//   - Enforces exact SHA-256, byte length, allowed Wasm imports, and required
//     exports on /kernel32.wasm (and exact SHA-256 + byte length on /initrd.tar
//     when declared in the manifest).
//   - Unconditionally rejects known legacy/GPL/dev-control hashes (even if
//     renamed and even if referenced in a custom manifest).
//   - Serves /js/ exclusively through host_allowlist.mjs (exact 44-file MIT
//     closure, exact SPDX "MIT" expression, no symlinks, no pnpm dist).
//
// Note: Passing this server's allowlist and manifest checks is a development /
// candidate guard only and does NOT constitute release-grade compliance.
//
// Usage:
//   node freebsd/kernel/serve_candidate.mjs [--manifest PATH] [--wasm PATH] [--initrd PATH] [--cmdline "-s"] [--port 8731]

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditNodeHostClosure, resolveAuditedJsFile } from "./host_allowlist.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");

export const CANDIDATE_MANIFEST_SCHEMA = "al-kernel.freebsd-wasm.candidate-manifest.v1";
export const CANDIDATE_POLICY_ID = "freebsd-wasm-gpl-free-candidate";

/**
 * Exact set of Wasm imports permitted for the FreeBSD/Wasm candidate kernel.
 * Legacy Linux/kwemu/device imports (kw_host_jit_*, kwblk, kwnet, etc.) are
 * strictly disallowed even if a custom manifest tries to permit them.
 */
export const POLICY_ALLOWED_WASM_IMPORTS = Object.freeze([
	"env.memory",
	"unkernel.wasm_driver_block_info",
	"unkernel.wasm_driver_block_reap",
	"unkernel.wasm_driver_block_submit",
	"unkernel.wasm_driver_console_size",
	"unkernel.wasm_driver_net_init",
	"unkernel.wasm_driver_net_recv",
	"unkernel.wasm_driver_net_rx_len",
	"unkernel.wasm_driver_net_send",
	"unkernel.wasm_switch_to",
	"unkernel.wasm_sync_begin",
	"unkernel.wasm_sync_end",
	"wasi_snapshot_preview1.args_get",
	"wasi_snapshot_preview1.args_sizes_get",
	"wasi_snapshot_preview1.clock_time_get",
	"wasi_snapshot_preview1.fd_close",
	"wasi_snapshot_preview1.fd_filestat_get",
	"wasi_snapshot_preview1.fd_prestat_dir_name",
	"wasi_snapshot_preview1.fd_prestat_get",
	"wasi_snapshot_preview1.fd_read",
	"wasi_snapshot_preview1.fd_write",
	"wasi_snapshot_preview1.path_open",
	"wasi_snapshot_preview1.poll_oneoff",
	"wasi_snapshot_preview1.proc_exit",
	"wasi_snapshot_preview1.random_get",
	"wasi_snapshot_preview1.sched_yield",
]);

const POLICY_IMPORT_SET = new Set(POLICY_ALLOWED_WASM_IMPORTS);

/**
 * Known legacy GPL-bearing and dev-control artifact digests unconditionally
 * rejected by the candidate server, even if renamed or listed in a custom
 * manifest.
 */
export const BLOCKED_DEV_AND_LEGACY_HASHES = Object.freeze({
	"47269b8784341b764df49efb7e4571ecfd7abcd63d2b7f7afd45688e90ae32d7": "legacy freebsd/boot.json GPL-bearing kernel (kernel-47269b8784341b76.wasm)",
	"960d15ddef7d8a6637e75de40ab3aff6d24527a6fbd2f98d8d62046ce5b033f3": "legacy freebsd/boot.json dev-control root image (minimal-960d15ddef7d8a66.uzip)",
	"3b2b584d5ea615bb9857dee7f9d28661630c1774c76d8301fadca265c666fc3b": "dev-control official FreeBSD 15.2 binary root (root-official.tar)",
	"b7d3ad7a9d5dfb490d597e887cb3494725e73e34471bdb55673f455ba6137ed4": "test-only EL0 fault/OOM injection kernel (compiled with injection sysctls)",
	"88cbbeecf48204d32b3c01fe6d6e3ffd4d3a75d2a72b11bf30b8333c29ebd614": "test-only EL0 fault/OOM injection kernel (out/el0-test/kernel32.wasm)",
});

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function isSha256Hex(v) {
	return typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
}

/**
 * Build the effective blocked-hash map combining hardcoded known dev/legacy
 * digests plus any live hashes found in freebsd/boot.json or js/unkernel.wasm.
 */
export function collectBlockedHashes(repoRoot) {
	const blocked = new Map(Object.entries(BLOCKED_DEV_AND_LEGACY_HASHES));

	const bootJsonPath = path.join(repoRoot, "freebsd", "boot.json");
	if (existsSync(bootJsonPath)) {
		try {
			const boot = JSON.parse(readFileSync(bootJsonPath, "utf8"));
			if (isSha256Hex(boot?.kernel?.sha256) && !blocked.has(boot.kernel.sha256)) {
				blocked.set(boot.kernel.sha256, "freebsd/boot.json dev-control kernel");
			}
			if (isSha256Hex(boot?.root?.sha256) && !blocked.has(boot.root.sha256)) {
				blocked.set(boot.root.sha256, "freebsd/boot.json dev-control root");
			}
		} catch {
			// Ignore malformed dev-control boot.json; hardcoded denylist still applies.
		}
	}

	const legacyUnkernelPath = path.join(repoRoot, "js", "unkernel.wasm");
	if (existsSync(legacyUnkernelPath)) {
		try {
			const h = sha256Hex(readFileSync(legacyUnkernelPath));
			blocked.set(h, "legacy GPL Linux js/unkernel.wasm");
		} catch {
			// Broken symlink or unreadable target; nothing to hash.
		}
	}

	const el0TestManifest = path.join(repoRoot, "freebsd", "kernel", "out", "el0-test", "build_manifest.json");
	if (existsSync(el0TestManifest)) {
		try {
			const tm = JSON.parse(readFileSync(el0TestManifest, "utf8"));
			for (const k of ["kernel32", "kernel64"]) {
				const h = tm?.outputs?.[k]?.sha256;
				if (isSha256Hex(h) && !blocked.has(h)) {
					blocked.set(h, `test-only el0-test ${k}`);
				}
			}
		} catch {
			// Ignore malformed test manifest.
		}
	}

	return blocked;
}

/**
 * Validate candidate manifest, PIN.json provenance alignment, blocked-hash
 * denylist, exact kernel/initrd SHA-256 + byte lengths, and Wasm module
 * import/export policy. Throws on any violation (fail-closed).
 */
export function verifyCandidateArtifacts({
	repoRoot = ROOT,
	manifestPath = path.join(HERE, "candidate_manifest.json"),
	wasmPath = null,
	initrdPath = null,
}) {
	const pinPath = path.join(repoRoot, "freebsd", "kernel", "PIN.json");
	if (!existsSync(pinPath)) {
		throw new Error(`Missing project pin file: ${pinPath}`);
	}
	const pin = JSON.parse(readFileSync(pinPath, "utf8"));

	if (!existsSync(manifestPath)) {
		throw new Error(`Missing candidate manifest: ${manifestPath}`);
	}
	const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));

	if (manifest.schema !== CANDIDATE_MANIFEST_SCHEMA) {
		throw new Error(`Invalid candidate manifest schema: ${manifest.schema}`);
	}
	if (manifest.policy !== CANDIDATE_POLICY_ID) {
		throw new Error(`Invalid candidate manifest policy: ${manifest.policy}`);
	}
	if (manifest.build_mode !== undefined && manifest.build_mode !== "candidate") {
		throw new Error(`Refusing non-candidate manifest build_mode: ${manifest.build_mode}`);
	}

	// Enforce project/build provenance alignment against PIN.json.
	const prov = manifest.provenance;
	if (!prov || typeof prov !== "object") {
		throw new Error("Candidate manifest missing provenance block");
	}
	if (prov.freebsd_upstream_commit !== pin.freebsd_upstream.commit) {
		throw new Error(`Provenance mismatch: freebsd_upstream_commit=${prov.freebsd_upstream_commit} != PIN ${pin.freebsd_upstream.commit}`);
	}
	if (prov.freebsd_wasm_bsd_commit !== pin.freebsd_wasm_bsd_base.commit) {
		throw new Error(`Provenance mismatch: freebsd_wasm_bsd_commit=${prov.freebsd_wasm_bsd_commit} != PIN ${pin.freebsd_wasm_bsd_base.commit}`);
	}
	if (prov.armuser_commit !== pin.armuser.commit) {
		throw new Error(`Provenance mismatch: armuser_commit=${prov.armuser_commit} != PIN ${pin.armuser.commit}`);
	}
	if (prov.source_date_epoch !== pin.reproducible.source_date_epoch) {
		throw new Error(`Provenance mismatch: source_date_epoch=${prov.source_date_epoch} != PIN ${pin.reproducible.source_date_epoch}`);
	}

	const blocked = collectBlockedHashes(repoRoot);

	// Validate kernel entry in manifest.
	const kspec = manifest.kernel;
	if (!kspec || !isSha256Hex(kspec.sha256) || !Number.isInteger(kspec.bytes) || kspec.bytes <= 0) {
		throw new Error("Candidate manifest kernel entry must declare valid sha256 and positive bytes");
	}
	if (kspec.memory_index !== "i32") {
		throw new Error(`Candidate browser kernel must be lowered i32 memory, got: ${kspec.memory_index}`);
	}
	if (blocked.has(kspec.sha256)) {
		throw new Error(`Manifest kernel sha256 ${kspec.sha256} is blocked (${blocked.get(kspec.sha256)})`);
	}
	if (!Array.isArray(kspec.allowed_imports) || !kspec.allowed_imports.every((i) => POLICY_IMPORT_SET.has(i))) {
		throw new Error("Candidate manifest kernel.allowed_imports contains imports forbidden by policy");
	}
	if (!Array.isArray(kspec.required_exports) || kspec.required_exports.length === 0) {
		throw new Error("Candidate manifest missing kernel.required_exports");
	}

	const resolvedWasmPath = wasmPath
		? path.resolve(wasmPath)
		: path.resolve(path.dirname(manifestPath), kspec.file);
	const wasmBytes = readFileSync(resolvedWasmPath);
	const wasmSha256 = sha256Hex(wasmBytes);

	// Reject known legacy/dev-control kernel hashes even if renamed.
	if (blocked.has(wasmSha256)) {
		throw new Error(`Refusing to serve blocked legacy/dev kernel hash ${wasmSha256} (${blocked.get(wasmSha256)})`);
	}
	if (wasmBytes.length !== kspec.bytes) {
		throw new Error(`Kernel byte length mismatch: got ${wasmBytes.length}, manifest expects ${kspec.bytes}`);
	}
	if (wasmSha256 !== kspec.sha256) {
		throw new Error(`Kernel sha256 mismatch: got ${wasmSha256}, manifest expects ${kspec.sha256}`);
	}

	// Reject test-inject kernels by binary signature even if renamed or custom-built.
	for (const pat of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
		if (wasmBytes.includes(Buffer.from(pat))) {
			throw new Error(`Refusing test-only EL0 injection kernel (contains ${pat})`);
		}
	}

	// Verify actual compiled Wasm module imports and exports against policy.
	const wasmMod = new WebAssembly.Module(wasmBytes);
	const actualImports = WebAssembly.Module.imports(wasmMod).map((i) => `${i.module}.${i.name}`);
	const manifestImportSet = new Set(kspec.allowed_imports);
	for (const imp of actualImports) {
		if (!POLICY_IMPORT_SET.has(imp) || !manifestImportSet.has(imp)) {
			throw new Error(`Kernel Wasm import forbidden by candidate policy: ${imp}`);
		}
	}
	const actualExports = new Set(WebAssembly.Module.exports(wasmMod).map((e) => e.name));
	const requiredExportSet = new Set(kspec.required_exports);
	for (const reqExp of kspec.required_exports) {
		if (!actualExports.has(reqExp)) {
			throw new Error(`Kernel Wasm missing required export: ${reqExp}`);
		}
	}
	for (const actExp of actualExports) {
		if (!requiredExportSet.has(actExp)) {
			throw new Error(`Kernel Wasm contains unexpected export forbidden by candidate policy: ${actExp}`);
		}
	}

	// Validate optional initrd strictly against manifest & denylist.
	let initrdBytes = null;
	let initrdSha256 = null;
	if (initrdPath !== null && initrdPath !== undefined) {
		if (!manifest.initrd || typeof manifest.initrd !== "object") {
			throw new Error("Refusing to serve undeclared initrd: candidate manifest sets initrd=null");
		}
		const ispec = manifest.initrd;
		if (!isSha256Hex(ispec.sha256) || !Number.isInteger(ispec.bytes) || ispec.bytes <= 0) {
			throw new Error("Candidate manifest initrd entry must declare valid sha256 and positive bytes");
		}
		if (blocked.has(ispec.sha256)) {
			throw new Error(`Manifest initrd sha256 ${ispec.sha256} is blocked (${blocked.get(ispec.sha256)})`);
		}
		const resolvedInitrdPath = path.resolve(initrdPath);
		initrdBytes = readFileSync(resolvedInitrdPath);
		initrdSha256 = sha256Hex(initrdBytes);
		if (blocked.has(initrdSha256)) {
			throw new Error(`Refusing to serve blocked legacy/dev initrd hash ${initrdSha256} (${blocked.get(initrdSha256)})`);
		}
		if (initrdBytes.length !== ispec.bytes) {
			throw new Error(`Initrd byte length mismatch: got ${initrdBytes.length}, manifest expects ${ispec.bytes}`);
		}
		if (initrdSha256 !== ispec.sha256) {
			throw new Error(`Initrd sha256 mismatch: got ${initrdSha256}, manifest expects ${ispec.sha256}`);
		}
	} else if (manifest.initrd !== null && manifest.initrd !== undefined) {
		throw new Error("Candidate manifest declares an initrd, but no --initrd path was supplied");
	}

	return {
		manifest,
		wasmPath: resolvedWasmPath,
		wasmBytes,
		wasmSha256,
		wasmImports: actualImports.sort(),
		wasmExports: [...actualExports].sort(),
		initrdBytes,
		initrdSha256,
		blockedHashCount: blocked.size,
	};
}

const NSH_MIME_TYPES = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json",
	".webmanifest": "application/manifest+json",
	".wasm": "application/wasm",
	".txt": "text/plain; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
};

function resolveAssetMinimalNshFile(nshDir, relPath) {
	const clean = relPath === "" || relPath.endsWith("/") ? `${relPath}index.html` : relPath;
	if (clean.includes("..") || clean.includes("\\") || clean.startsWith("/")) return null;
	// Never expose dotfiles (such as .fbsd-nsh-candidate-owned).
	if (clean.split("/").some((seg) => seg.startsWith("."))) return null;
	const low = clean.toLowerCase();
	// Never serve omitted syntax/math bundles or their compressed siblings.
	if (low.includes("nsh-syntaxes") || low.includes("nsh-math") || low.includes("syntaxes") || low.includes("math")) {
		return null;
	}
	let realRoot;
	try {
		realRoot = realpathSync(nshDir);
	} catch {
		return null;
	}
	const candidate = path.join(realRoot, clean);
	let lst;
	try {
		lst = lstatSync(candidate);
	} catch {
		return null;
	}
	if (lst.isSymbolicLink() || !lst.isFile()) return null;
	let realCandidate;
	try {
		realCandidate = realpathSync(candidate);
	} catch {
		return null;
	}
	if (!realCandidate.startsWith(realRoot + path.sep)) return null;
	const ext = path.extname(realCandidate);
	return {
		path: realCandidate,
		bytes: readFileSync(realCandidate),
		contentType: NSH_MIME_TYPES[ext] ?? "application/octet-stream",
	};
}

export function createCandidateServer({
	repoRoot = ROOT,
	manifestPath = path.join(HERE, "candidate_manifest.json"),
	wasmPath = null,
	initrdPath = null,
	nshDir = null,
	cmdline = "-s vfs.root.mountfrom=tarfs:/dev/md0",
	onRequest = null,
}) {
	const closureAudit = auditNodeHostClosure(repoRoot);
	const verified = verifyCandidateArtifacts({
		repoRoot,
		manifestPath,
		wasmPath,
		initrdPath,
	});
	const { wasmBytes, wasmSha256, initrdBytes, initrdSha256 } = verified;
	const resolvedNshDir = nshDir ? path.resolve(nshDir) : null;
	if (resolvedNshDir && !existsSync(path.join(resolvedNshDir, "index.html"))) {
		throw new Error(`Missing index.html in --nsh-dir: ${resolvedNshDir}`);
	}

	const bootPayload = JSON.stringify({
		policy: verified.manifest.policy,
		release_compliance_gate: verified.manifest.release_compliance_gate,
		memoryMiB: 256,
		cmdline,
		kernel: {
			url: "/kernel32.wasm",
			bytes: wasmBytes.length,
			sha256: wasmSha256,
		},
		initrd: initrdBytes
			? {
				url: "/initrd.tar",
				bytes: initrdBytes.length,
				sha256: initrdSha256,
			}
			: null,
	});

	const cfgJson = JSON.stringify({
		cmdline,
		hasInitrd: !!initrdBytes,
		wasmSha256,
		initrdSha256,
	});

	const indexHtml = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>FreeBSD/Wasm Candidate Console</title>
<style>
body { background:#111; color:#e6e6e6; font:14px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; margin:16px; }
#term { white-space:pre-wrap; word-break:break-word; border:1px solid #333; padding:12px; min-height:60vh; max-height:75vh; overflow:auto; }
#bar { margin-top:8px; display:flex; gap:8px; }
#in { flex:1; background:#1c1c1c; color:#fff; border:1px solid #444; padding:6px 8px; font:inherit; }
</style></head>
<body>
<div id="status">Booting FreeBSD/Wasm candidate...</div>
<pre id="term"></pre>
<form id="bar"><input id="in" placeholder="Type command and press Enter (empty Enter for /bin/sh)..." autocomplete="off"><button type="submit">Send</button></form>
<script type="module">
import { Kernel } from "/js/core/kernel.ts";
const CFG = ${cfgJson};
const term = document.getElementById("term");
const status = document.getElementById("status");
const input = document.getElementById("in");
const enc = new TextEncoder();
const dec = new TextDecoder();

const wasmResp = await fetch("/kernel32.wasm");
const wasmMod = await WebAssembly.compile(new Uint8Array(await wasmResp.arrayBuffer()));
let initrd = null;
if (CFG.hasInitrd) {
  const ir = await fetch("/initrd.tar");
  initrd = new Uint8Array(await ir.arrayBuffer());
}
const kernel = new Kernel({
  module: wasmMod,
  memoryMiB: 256,
  cmdline: CFG.cmdline,
  initrd,
  cpus: 1,
  jit: false,
  write: (chunk) => {
    term.textContent += dec.decode(chunk, { stream: true });
    term.scrollTop = term.scrollHeight;
  },
  log: (msg) => {
    term.textContent += "\\n[host] " + msg + "\\n";
  },
});
document.getElementById("bar").addEventListener("submit", (e) => {
  e.preventDefault();
  kernel.sendInput(enc.encode(input.value + "\\n"));
  input.value = "";
});
status.textContent = "Running FreeBSD/Wasm (kernel sha256=" + CFG.wasmSha256.slice(0, 12) + "...)";
const res = await kernel.boot();
status.textContent = "Exited: kind=" + res.kind + " code=" + res.code + " reason=" + res.reason;
</script></body></html>
`;

	const server = createServer((req, res) => {
		const record = (urlPath, status, bytes = 0) => {
			if (onRequest) onRequest({ method: req.method, path: urlPath, status, bytes });
		};
		try {
			if (req.method !== "GET" && req.method !== "HEAD") {
				record(req.url ?? "/", 405, 0);
				res.writeHead(405).end();
				return;
			}
			const rawUrl = req.url ?? "/";
			let urlPath;
			try {
				urlPath = decodeURIComponent(new URL(rawUrl, "http://127.0.0.1").pathname);
			} catch {
				record(rawUrl, 400, 0);
				res.writeHead(400).end();
				return;
			}
			if (urlPath === "/favicon.ico") {
				record(urlPath, 204, 0);
				res.writeHead(204, { "cache-control": "no-cache" }).end();
				return;
			}
			if (urlPath === "/candidate-boot.json") {
				record(urlPath, 200, Buffer.byteLength(bootPayload));
				res.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-cache" }).end(bootPayload);
				return;
			}
			if (resolvedNshDir && (urlPath === "/" || urlPath === "/nsh")) {
				record(urlPath, 302, 0);
				res.writeHead(302, { location: "/nsh/" }).end();
				return;
			}
			if (resolvedNshDir && urlPath.startsWith("/nsh/")) {
				const asset = resolveAssetMinimalNshFile(resolvedNshDir, urlPath.slice(5));
				if (!asset) {
					record(urlPath, 404, 0);
					res.writeHead(404).end();
					return;
				}
				record(urlPath, 200, asset.bytes.length);
				res.writeHead(200, { "content-type": asset.contentType, "cache-control": "no-cache" }).end(asset.bytes);
				return;
			}
			if (!resolvedNshDir && (urlPath === "/" || urlPath === "/index.html")) {
				record(urlPath, 200, Buffer.byteLength(indexHtml));
				res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" }).end(indexHtml);
				return;
			}
			if (urlPath === "/kernel32.wasm") {
				record(urlPath, 200, wasmBytes.length);
				res.writeHead(200, { "content-type": "application/wasm", "cache-control": "no-cache" }).end(wasmBytes);
				return;
			}
			if (urlPath === "/initrd.tar" && initrdBytes) {
				record(urlPath, 200, initrdBytes.length);
				res.writeHead(200, { "content-type": "application/x-tar", "cache-control": "no-cache" }).end(initrdBytes);
				return;
			}
			if (urlPath.startsWith("/js/")) {
				const resolved = resolveAuditedJsFile(repoRoot, urlPath);
				if (!resolved) {
					record(urlPath, 403, 0);
					res.writeHead(403, { "content-type": "text/plain" }).end("blocked by MIT host allowlist");
					return;
				}
				const body = Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }));
				record(urlPath, 200, body.length);
				res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" }).end(body);
				return;
			}
			record(urlPath, 404, 0);
			res.writeHead(404).end();
		} catch {
			record(req.url ?? "/", 404, 0);
			res.writeHead(404).end();
		}
	});

	return { server, closureAudit, verified, wasmSha256, initrdSha256 };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	const getArg = (flag) => {
		const idx = process.argv.indexOf(flag);
		return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
	};
	const manifestArg = getArg("--manifest");
	const manifestPath = manifestArg ? path.resolve(manifestArg) : path.join(HERE, "candidate_manifest.json");
	const wasmArg = getArg("--wasm");
	const wasmPath = wasmArg ? path.resolve(wasmArg) : null;
	const initrdArg = getArg("--initrd");
	const initrdPath = initrdArg ? path.resolve(initrdArg) : null;
	const nshDirArg = getArg("--nsh-dir");
	const defaultNshDir = path.join(HERE, "out", "nsh-candidate");
	const noNsh = process.argv.includes("--no-nsh");
	const nshDir = nshDirArg
		? path.resolve(nshDirArg)
		: (!noNsh && existsSync(path.join(defaultNshDir, "index.html")) ? defaultNshDir : null);
	const cmdline = getArg("--cmdline") ?? "-s vfs.root.mountfrom=tarfs:/dev/md0";
	const port = Number(getArg("--port") ?? 8731);

	const { server, closureAudit, verified, wasmSha256 } = createCandidateServer({
		manifestPath,
		wasmPath,
		initrdPath,
		nshDir,
		cmdline,
	});
	server.listen(port, "127.0.0.1", () => {
		console.log(JSON.stringify({
			url: `http://127.0.0.1:${port}/${nshDir ? "nsh/" : ""}`,
			manifest: manifestPath,
			nsh_dir: nshDir,
			wasm_sha256: wasmSha256,
			audited_mit_js_files: closureAudit.file_count,
			blocked_dev_legacy_hashes: verified.blockedHashCount,
			legacy_boot_json_exposed: false,
			release_compliance_gate: verified.manifest.release_compliance_gate,
		}));
	});
}
