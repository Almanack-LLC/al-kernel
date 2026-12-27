#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.3 terminal sessions in Node: pty_scenario.mjs on the packaged
// interactive bundle (kernel32.wasm, initrd.tar), with its parallel
// install: the package set (--pkg-files) from a local HTTP server, which
// the guest reaches as the gateway (hostLoopback). Every other
// connection and lookup is refused, so the sessions themselves use no
// network beyond the process (fbsd_tty_host.mjs).
//
//   node test_p23_pty_node.mjs [--bundle DIR] [--pkg-files DIR] [--out FILE]

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const pkgFilesDir = path.resolve(getArg("--pkg-files") ?? path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset/files"));
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p23_pty_node_result.json"));

const { Kernel } = await import(path.join(REPO, "js/core/kernel.ts"));
const { NetStack } = await import(path.join(REPO, "js/core/net.ts"));
const { FbsdTtyHost } = await import(path.join(HERE, "fbsd_tty_host.mjs"));
const { runPtyScenario } = await import(path.join(HERE, "pty_scenario.mjs"));
const { directBackend } = await import(path.join(REPO, "js/node/net.ts"));
const { createPkgRouteHandler } = await import(path.join(HERE, "pkg_server.mjs"));

const pkg = createPkgRouteHandler(pkgFilesDir);
const srv = createServer((req, res) => { if (!pkg.handle(req, res)) { res.writeHead(404); res.end(); } });
const pkgPort = await new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));
const direct = directBackend();
// Only the package server: the gateway is 127.0.0.1 here (hostLoopback).
const inner = {
	connect(addr, ev) {
		if (addr.host === "127.0.0.1" && addr.port === pkgPort) return direct.connect(addr, ev);
		queueMicrotask(() => ev.onClose(new Error(`refused: ${addr.host}:${addr.port}`)));
		return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 };
	},
	lookup: async () => { throw Object.assign(new Error("no DNS"), { code: "ENOTFOUND" }); },
	close: () => direct.close?.(),
};

const t0 = Date.now();
const r = await runPtyScenario({
	Kernel, NetStack, FbsdTtyHost, inner, netOptions: { hostLoopback: true }, pkgRepo: `http://10.0.2.2:${pkgPort}/pkg`,
	module: new WebAssembly.Module(readFileSync(path.join(bundleDir, "kernel32.wasm"))),
	initrd: new Uint8Array(readFileSync(path.join(bundleDir, "initrd.tar"))),
	log: (m) => console.error(`[p23-pty] ${m}`),
});
srv.close();
direct.close?.();
const report = { test: "p23_pty_node", node: process.version, bundle: bundleDir, pkg_files: pkgFilesDir, pkg_stats: pkg.stats, ms: Date.now() - t0, ...r };
mkdirSync(path.dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ passed: r.passed, checks: r.checks, got: r.got, error: r.error }, null, 2));
process.exit(r.passed ? 0 : 1);
