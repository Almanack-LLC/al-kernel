// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Host-side static package directory server for FreeBSD/Wasm P2.1b.
// Serves audited single-file static packages (`awk-15.2.0`, `sed-15.2.0`,
// `flua-15.2.0`, `NOTICES-15.2.0.txt`) from a local directory over HTTP
// (standalone loopback server for Node directBackend, or same-origin `/pkg/`
// route handler for browser fetchRoutes() under strict CSP `connect-src 'self'`).
//
// Security properties:
//   - Fail-closed lexical + realpath + lstat containment (no `..`, no symlinks,
//     regular files only).
//   - Verifies package directory against `MANIFEST.tsv`
//     (`name\tversion\tfile\tsha256\tbytes\tlicenses`).
//   - Test-only fault-injection hooks (`corruptBytesFor`) for SHA-256 mismatch
//     negative acceptance tests.

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";

export function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

/**
 * Parse `MANIFEST.tsv` (`name\tversion\tfile\tsha256\tbytes\tlicenses`).
 */
export function parsePkgManifestTsv(manifestText) {
	const lines = manifestText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
	if (lines.length === 0) throw new Error("Empty MANIFEST.tsv");
	const entries = [];
	for (const line of lines) {
		const cols = line.split("\t");
		if (cols.length < 6) throw new Error(`Malformed MANIFEST.tsv row: ${line}`);
		const [name, version, file, sha256, bytesStr, licenses] = cols.map((s) => s.trim());
		const bytes = Number(bytesStr);
		if (!name || !file || !/^[0-9a-f]{64}$/.test(sha256) || !Number.isInteger(bytes) || bytes <= 0) {
			throw new Error(`Invalid MANIFEST.tsv fields: ${line}`);
		}
		entries.push({ name, version, file, sha256, bytes, licenses });
	}
	return entries;
}

/**
 * Verify every entry in `MANIFEST.tsv` exists as a regular non-symlink file
 * under `pkgFilesDir` with exact byte length and SHA-256.
 */
export function verifyPkgDirectory(pkgFilesDir, manifestPath) {
	const realRoot = realpathSync(pkgFilesDir);
	if (!existsSync(manifestPath)) throw new Error(`Missing MANIFEST.tsv at ${manifestPath}`);
	const entries = parsePkgManifestTsv(readFileSync(manifestPath, "utf8"));
	for (const e of entries) {
		const rel = e.file.replace(/^\/+/, "");
		if (rel.includes("..") || rel.includes("\\") || rel.includes("\0") || rel.includes("/")) {
			throw new Error(`Unsafe manifest file name: ${e.file}`);
		}
		const abs = path.join(realRoot, rel);
		const st = lstatSync(abs);
		if (!st.isFile() || st.isSymbolicLink()) {
			throw new Error(`Package file must be a regular non-symlink file: ${rel}`);
		}
		const realFile = realpathSync(abs);
		if (!realFile.startsWith(realRoot + path.sep)) {
			throw new Error(`Package file escapes pkgFilesDir: ${rel}`);
		}
		const buf = readFileSync(abs);
		if (buf.length !== e.bytes) {
			throw new Error(`Size mismatch for ${rel}: got ${buf.length}, manifest ${e.bytes}`);
		}
		const gotSha = sha256Hex(buf);
		if (gotSha !== e.sha256) {
			throw new Error(`SHA-256 mismatch for ${rel}: got ${gotSha}, manifest ${e.sha256}`);
		}
	}
	return entries;
}

/**
 * Create a reusable HTTP route handler for serving packages from `pkgFilesDir`
 * under `mountPrefix` (default `"/pkg/"`).
 */
export function createPkgRouteHandler(pkgFilesDir, opts = {}) {
	const realRoot = realpathSync(pkgFilesDir);
	const mountPrefix = opts.mountPrefix ?? "/pkg/";
	const corruptBytesFor = opts.corruptBytesFor ?? new Set();
	const stats = { requests: 0, served: 0, blocked: 0, notFound: 0, bytesSent: 0, byFile: {} };

	const handle = (req, res) => {
		const p = new URL(req.url, "http://127.0.0.1").pathname;
		if (!p.startsWith(mountPrefix)) return false;

		stats.requests++;
		if (req.method !== "GET" && req.method !== "HEAD") {
			res.writeHead(405, { "Content-Type": "text/plain" });
			res.end("Method Not Allowed\n");
			return true;
		}

		let rel;
		try {
			rel = decodeURIComponent(p.slice(mountPrefix.length));
		} catch {
			stats.blocked++;
			res.writeHead(400, { "Content-Type": "text/plain" });
			res.end("Bad Request\n");
			return true;
		}

		if (!rel || rel.startsWith("/") || rel.includes("\0") || rel.includes("\\") || rel.split("/").some((s) => s === "" || s === "." || s === "..")) {
			stats.blocked++;
			res.writeHead(403, { "Content-Type": "text/plain" });
			res.end("Forbidden\n");
			return true;
		}

		const candidate = path.join(realRoot, rel);
		if (!existsSync(candidate)) {
			stats.notFound++;
			res.writeHead(404, { "Content-Type": "text/plain" });
			res.end("Not Found\n");
			return true;
		}
		const st = lstatSync(candidate);
		if (!st.isFile() || st.isSymbolicLink()) {
			stats.blocked++;
			res.writeHead(403, { "Content-Type": "text/plain" });
			res.end("Forbidden\n");
			return true;
		}
		const realFile = realpathSync(candidate);
		if (!realFile.startsWith(realRoot + path.sep)) {
			stats.blocked++;
			res.writeHead(403, { "Content-Type": "text/plain" });
			res.end("Forbidden\n");
			return true;
		}

		let buf = readFileSync(candidate);
		if (corruptBytesFor.has(rel) && buf.length > 0) {
			buf = Buffer.from(buf);
			buf[Math.min(512, buf.length - 1)] ^= 0xff;
		}

		const ctype = rel.endsWith(".tsv") || rel.endsWith(".txt")
			? "text/plain; charset=utf-8"
			: "application/octet-stream";
		res.writeHead(200, { "Content-Type": ctype, "Content-Length": buf.length });
		if (req.method === "HEAD") {
			res.end();
		} else {
			stats.served++;
			stats.bytesSent += buf.length;
			stats.byFile[rel] = (stats.byFile[rel] ?? 0) + 1;
			res.end(buf);
		}
		return true;
	};

	return { handle, stats, corruptBytesFor };
}

/**
 * Start a standalone loopback-only static package HTTP server on 127.0.0.1.
 */
export function startPkgServer(pkgFilesDir, opts = {}) {
	const route = createPkgRouteHandler(pkgFilesDir, { mountPrefix: opts.mountPrefix ?? "/pkg/", ...opts });
	const server = createServer((req, res) => {
		if (!route.handle(req, res)) {
			res.writeHead(404, { "Content-Type": "text/plain" });
			res.end("Not Found\n");
		}
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			const port = server.address().port;
			resolve({
				server,
				port,
				baseUrl: `http://127.0.0.1:${port}/pkg`,
				...route,
				close() { server.close(); },
			});
		});
	});
}
