#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Verify HTTP br/gzip/identity negotiation, Vary headers, decoded-byte SHA-256
// integrity, and measure real Headless Chromium wire bytes before first usable
// prompt & navigation-to-prompt latency (compressed vs identity) on the
// packaged `bin/serve_browser.mjs` of both stripped release candidates.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

import { evaluateReleaseGate } from "./release_gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const OUT_JSON = path.join(OUT, "p1", "p1_http_compression_result.json");
const RUNS_PER_MODE = Number(process.env.FBSD_COMP_RUNS ?? 5);
const KERNEL_GATE = path.join(ROOT, "vendor/freebsd-kernel-audit/3a689c47-d6f7f7ef/report-notices");
const KERNEL_DERIV = path.join(ROOT, "vendor/freebsd-kernel-audit/3a689c47-d6f7f7ef/derivation-ed0a0eab");
const NSH_GATE = path.join(ROOT, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-24");
const INT_ROOT_GATE = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-p22/closure");

const PROFILES = [
	{ name: "minimal", bundleDir: path.join(OUT, "release-candidate") },
	{ name: "interactive", bundleDir: path.join(OUT, "release-candidate-interactive") },
];

function sha256(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function rawGet(port, reqPath, acceptEncoding) {
	return new Promise((resolve, reject) => {
		const headers = {};
		if (acceptEncoding !== undefined) headers["accept-encoding"] = acceptEncoding;
		const req = http.request({ host: "127.0.0.1", port, path: reqPath, method: "GET", headers }, (res) => {
			const chunks = [];
			res.on("data", (c) => chunks.push(c));
			res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
		});
		req.on("error", reject);
		req.end();
	});
}

function percentile(arr, p) {
	const s = [...arr].sort((a, b) => a - b);
	return s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))];
}

class CdpClient {
	constructor(ws) {
		this.ws = ws; this.nextId = 1; this.pending = new Map(); this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id && this.pending.has(msg.id)) {
				const p = this.pending.get(msg.id); this.pending.delete(msg.id);
				if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else p.resolve(msg.result);
			} else if (msg.method) {
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
	send(method, params = {}, timeoutMs = 15000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, timeoutMs);
			t.unref();
			this.pending.set(id, { resolve: (v) => { clearTimeout(t); resolve(v); }, reject: (e) => { clearTimeout(t); reject(e); } });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() { try { this.ws.close(); } catch {} }
}

async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((resolve, reject) => {
		const t = setTimeout(() => reject(new Error("WS open timeout")), 10000);
		t.unref();
		ws.addEventListener("open", () => { clearTimeout(t); resolve(); }, { once: true });
		ws.addEventListener("error", (e) => { clearTimeout(t); reject(new Error(`WS error: ${e.message ?? e}`)); }, { once: true });
	});
	return new CdpClient(ws);
}

async function testProtocolAndIntegrity(bundleDir) {
	const { createBundleServer } = await import(pathToFileURL(path.join(bundleDir, "bin/serve_browser.mjs")).href);
	const { server, verified } = createBundleServer({ bundleRoot: bundleDir, compression: true });
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address();
	try {
		const nshWasmBrDisk = readFileSync(path.join(bundleDir, "nsh/nsh.a305d06137.wasm.br"));
		const nshWasmGzDisk = readFileSync(path.join(bundleDir, "nsh/nsh.a305d06137.wasm.gz"));

		const kBr = await rawGet(port, "/kernel32.wasm", "gzip, deflate, br");
		const kGz = await rawGet(port, "/kernel32.wasm", "gzip");
		const kId = await rawGet(port, "/kernel32.wasm", "identity");
		const kQ0 = await rawGet(port, "/kernel32.wasm", "br;q=0, gzip;q=0");
		const kNo = await rawGet(port, "/kernel32.wasm", undefined);

		const iBr = await rawGet(port, "/initrd.tar", "br, gzip");
		const iGz = await rawGet(port, "/initrd.tar", "gzip");
		const iId = await rawGet(port, "/initrd.tar", "identity");

		const nBr = await rawGet(port, "/nsh/nsh.a305d06137.wasm", "br, gzip");
		const nGz = await rawGet(port, "/nsh/nsh.a305d06137.wasm", "gzip");

		const jBr = await rawGet(port, "/js/core/kernel.ts", "br");

		const checks = {
			kernel_br_header_and_vary: kBr.status === 200 && kBr.headers["content-encoding"] === "br" && kBr.headers["vary"] === "Accept-Encoding",
			kernel_br_decoded_sha256_exact: sha256(zlib.brotliDecompressSync(kBr.body)) === verified.wasmSha256,
			kernel_gz_header_and_vary: kGz.status === 200 && kGz.headers["content-encoding"] === "gzip" && kGz.headers["vary"] === "Accept-Encoding",
			kernel_gz_decoded_sha256_exact: sha256(zlib.gunzipSync(kGz.body)) === verified.wasmSha256,
			kernel_identity_no_ce_and_exact: kId.status === 200 && !kId.headers["content-encoding"] && kId.headers["vary"] === "Accept-Encoding" && sha256(kId.body) === verified.wasmSha256,
			kernel_q0_rejected_to_identity: kQ0.status === 200 && !kQ0.headers["content-encoding"] && sha256(kQ0.body) === verified.wasmSha256,
			kernel_missing_ae_identity: kNo.status === 200 && !kNo.headers["content-encoding"] && sha256(kNo.body) === verified.wasmSha256,
			initrd_br_decoded_sha256_exact: iBr.headers["content-encoding"] === "br" && iBr.headers["vary"] === "Accept-Encoding" && sha256(zlib.brotliDecompressSync(iBr.body)) === verified.initrdSha256,
			initrd_gz_decoded_sha256_exact: iGz.headers["content-encoding"] === "gzip" && iGz.headers["vary"] === "Accept-Encoding" && sha256(zlib.gunzipSync(iGz.body)) === verified.initrdSha256,
			initrd_identity_exact: !iId.headers["content-encoding"] && sha256(iId.body) === verified.initrdSha256,
			nsh_wasm_serves_audited_br_sibling: nBr.headers["content-encoding"] === "br" && nBr.headers["vary"] === "Accept-Encoding" && nBr.body.equals(nshWasmBrDisk),
			nsh_wasm_serves_audited_gz_sibling: nGz.headers["content-encoding"] === "gzip" && nGz.headers["vary"] === "Accept-Encoding" && nGz.body.equals(nshWasmGzDisk),
			js_core_br_compressed: jBr.headers["content-encoding"] === "br" && jBr.headers["vary"] === "Accept-Encoding" && jBr.body.length < readFileSync(path.join(bundleDir, "js/core/kernel.ts")).length,
		};
		return {
			passed: Object.values(checks).every(Boolean),
			checks,
			wire_bytes: {
				kernel32_raw: kId.body.length,
				kernel32_br: kBr.body.length,
				kernel32_gz: kGz.body.length,
				initrd_raw: iId.body.length,
				initrd_br: iBr.body.length,
				initrd_gz: iGz.body.length,
				nsh_wasm_br_sibling: nBr.body.length,
				nsh_wasm_gz_sibling: nGz.body.length,
			},
		};
	} finally {
		server.closeAllConnections();
		await new Promise((r) => server.close(r));
	}
}

async function measureChromiumMode(bundleDir, compression, runs, throttle = null) {
	const { createBundleServer } = await import(pathToFileURL(path.join(bundleDir, "bin/serve_browser.mjs")).href);
	const serverReqs = [];
	const { server } = createBundleServer({
		bundleRoot: bundleDir,
		compression,
		onRequest: (rec) => serverReqs.push(rec),
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address();
	const samples = [];
	try {
		for (let i = 1; i <= runs; i++) {
			const reqStartIdx = serverReqs.length;
			const tmpDir = mkdtempSync(path.join(os.tmpdir(), `fbsd-comp-${compression ? "br" : "id"}-`));
			const child = spawn(CHROME_BIN, [
				"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
				"--window-size=1280,800", "--remote-debugging-port=0",
				`--user-data-dir=${path.join(tmpDir, "profile")}`,
				"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
			], { stdio: ["ignore", "pipe", "pipe"], detached: true });
			const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };
			let wsRes, wsRej, stderrBuf = "";
			const wsProm = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
			child.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/); if (m) wsRes(m[1]); });
			child.once("error", wsRej);
			child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (${c}/${s})`)));

			let browserCdp, pageCdp;
			try {
				const wsUrl = await wsProm;
				browserCdp = await connectWs(wsUrl);
				const { targetId } = await browserCdp.send("Target.createTarget", { url: "about:blank" });
				pageCdp = await connectWs(`ws://${new URL(wsUrl).host}/devtools/page/${targetId}`);
				await pageCdp.send("Page.enable");
				await pageCdp.send("Runtime.enable");
				await pageCdp.send("Network.enable");
				if (throttle) {
					await pageCdp.send("Network.emulateNetworkConditions", throttle);
				}

				let encodedBytes = 0;
				let reachedPrompt = false;
				pageCdp.on("Network.loadingFinished", (p) => {
					if (!reachedPrompt) encodedBytes += p.encodedDataLength ?? 0;
				});

				await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
					source: `
						window.__digestChecks = 0;
						const origDigest = crypto.subtle.digest.bind(crypto.subtle);
						crypto.subtle.digest = async function(alg, data) {
							window.__digestChecks++;
							return origDigest(alg, data);
						};
					`,
				});
				const evalVal = async (expr) => (await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true })).result?.value;
				const deadline = Date.now() + 25000;
				const waitUntil = async (label, fn) => {
					while (Date.now() < deadline) { const v = await fn(); if (v) return v; await new Promise((r) => setTimeout(r, 25)); }
					throw new Error(`Timeout waiting for ${label}`);
				};
				const sendEnter = async () => {
					await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
					await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
				};
				await pageCdp.send("Page.navigate", { url: `http://127.0.0.1:${port}/nsh/` });
				await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("document.body?.innerText || ''")));
				await sendEnter();
				await waitUntil("shell prompt", async () => /^#\s*$/m.test(await evalVal("document.body?.innerText || ''")));
				reachedPrompt = true;
				const navToPromptMs = Number((await evalVal("performance.now()")).toFixed(1));
				const digestChecks = await evalVal("window.__digestChecks");
				const runReqs = serverReqs.slice(reqStartIdx);
				const serverWireBytes = runReqs.reduce((s, r) => s + (r.wireBytes ?? 0), 0);
				const brCount = runReqs.filter((r) => r.contentEncoding === "br").length;
				samples.push({
					run: i,
					passed: digestChecks >= 2 && (compression ? brCount > 0 : brCount === 0),
					nav_to_prompt_ms: navToPromptMs,
					cdp_encoded_bytes: encodedBytes,
					server_wire_bytes: serverWireBytes,
					br_responses: brCount,
					total_responses: runReqs.length,
					decoded_digest_checks: digestChecks,
				});
			} finally {
				pageCdp?.close(); browserCdp?.close(); killGroup("SIGTERM");
				await new Promise((r) => { const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 800); k.unref(); child.once("exit", () => { clearTimeout(k); r(); }); });
				try { child.stdout?.destroy(); child.stderr?.destroy(); child.unref(); } catch {}
				try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
			}
		}
	} finally {
		server.closeAllConnections();
		await new Promise((r) => server.close(r));
	}
	const navs = samples.map((s) => s.nav_to_prompt_ms);
	const wires = samples.map((s) => s.cdp_encoded_bytes);
	return {
		mode: compression ? "br_compressed" : "identity",
		runs: samples.length,
		passed: samples.every((s) => s.passed),
		cdp_encoded_bytes_p50: percentile(wires, 0.5),
		server_wire_bytes_p50: percentile(samples.map((s) => s.server_wire_bytes), 0.5),
		nav_to_prompt_ms_p50: percentile(navs, 0.5),
		nav_to_prompt_ms_p95: percentile(navs, 0.95),
		samples,
	};
}

const THROTTLE_50MBPS_20MS = {
	offline: false,
	latency: 20,
	downloadThroughput: (50 * 1024 * 1024) / 8,
	uploadThroughput: (20 * 1024 * 1024) / 8,
};

// Negative test: mutating a precompressed NSH .br sibling to decode to wrong bytes MUST fail release_gate.mjs.
function testCorruptNshCompressedSiblingRejected() {
	const tmp = mkdtempSync(path.join(os.tmpdir(), "fbsd-neg-nsh-br-"));
	try {
		const copy = path.join(tmp, "bundle");
		cpSync(path.join(OUT, "release-candidate-interactive"), copy, { recursive: true });
		writeFileSync(path.join(copy, "nsh/index.html.br"), zlib.brotliCompressSync(Buffer.from("CORRUPTED_NSH_HTML")));
		const res = evaluateReleaseGate({
			bundleDir: copy,
			kernelGateDir: KERNEL_GATE,
			kernelDerivationDir: KERNEL_DERIV,
			rootClosureDir: INT_ROOT_GATE,
			nshGateDir: NSH_GATE,
		});
		const errs = res.gates.independent_nsh_gate.errors ?? [];
		return {
			rejected: !res.release_approved && res.gates.independent_nsh_gate.status === "rejected",
			has_compressed_sibling_mismatch_error: errs.some((e) => e.includes("nsh_compressed_sibling_mismatch")),
		};
	} finally {
		try { rmSync(tmp, { recursive: true, force: true }); } catch {}
	}
}

const negBrSibling = testCorruptNshCompressedSiblingRejected();

const out = {
	runner: "p1-http-compression-verification",
	node_version: process.version,
	recorded_at: new Date().toISOString(),
	throttle_profile: { label: "50Mbps_20ms_RTT", ...THROTTLE_50MBPS_20MS },
	negative_corrupt_nsh_br_sibling: negBrSibling,
	profiles: {},
};

for (const prof of PROFILES) {
	const proto = await testProtocolAndIntegrity(prof.bundleDir);
	const idLoop = await measureChromiumMode(prof.bundleDir, false, RUNS_PER_MODE, null);
	const brLoop = await measureChromiumMode(prof.bundleDir, true, RUNS_PER_MODE, null);
	const idThrot = await measureChromiumMode(prof.bundleDir, false, RUNS_PER_MODE, THROTTLE_50MBPS_20MS);
	const brThrot = await measureChromiumMode(prof.bundleDir, true, RUNS_PER_MODE, THROTTLE_50MBPS_20MS);
	const wireReductionPct = Number((((idLoop.cdp_encoded_bytes_p50 - brLoop.cdp_encoded_bytes_p50) / idLoop.cdp_encoded_bytes_p50) * 100).toFixed(2));
	const throttledNavImprovementPct = Number((((idThrot.nav_to_prompt_ms_p50 - brThrot.nav_to_prompt_ms_p50) / idThrot.nav_to_prompt_ms_p50) * 100).toFixed(2));
	out.profiles[prof.name] = {
		bundle_dir: prof.bundleDir,
		protocol_and_integrity: proto,
		chromium_loopback_identity: idLoop,
		chromium_loopback_br: brLoop,
		chromium_50mbps_20ms_identity: idThrot,
		chromium_50mbps_20ms_br: brThrot,
		wire_bytes_reduction_pct: wireReductionPct,
		throttled_50mbps_nav_p50_improvement_pct: throttledNavImprovementPct,
	};
}
out.passed = negBrSibling.rejected && negBrSibling.has_compressed_sibling_mismatch_error &&
	Object.values(out.profiles).every((p) =>
		p.protocol_and_integrity.passed &&
		p.chromium_loopback_identity.passed &&
		p.chromium_loopback_br.passed &&
		p.chromium_50mbps_20ms_identity.passed &&
		p.chromium_50mbps_20ms_br.passed,
	);

mkdirSync(path.dirname(OUT_JSON), { recursive: true });
writeFileSync(OUT_JSON, JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify({
	out_json: OUT_JSON,
	passed: out.passed,
	negative_corrupt_nsh_br_sibling: negBrSibling,
	summary: Object.fromEntries(Object.entries(out.profiles).map(([k, v]) => [k, {
		protocol_passed: v.protocol_and_integrity.passed,
		identity_wire_bytes: v.chromium_loopback_identity.cdp_encoded_bytes_p50,
		br_wire_bytes: v.chromium_loopback_br.cdp_encoded_bytes_p50,
		wire_bytes_reduction_pct: v.wire_bytes_reduction_pct,
		loopback_nav_p50_ms: { identity: v.chromium_loopback_identity.nav_to_prompt_ms_p50, br: v.chromium_loopback_br.nav_to_prompt_ms_p50 },
		throttled_50mbps_20ms_nav_p50_p95_ms: {
			identity: [v.chromium_50mbps_20ms_identity.nav_to_prompt_ms_p50, v.chromium_50mbps_20ms_identity.nav_to_prompt_ms_p95],
			br: [v.chromium_50mbps_20ms_br.nav_to_prompt_ms_p50, v.chromium_50mbps_20ms_br.nav_to_prompt_ms_p95],
			p50_improvement_pct: v.throttled_50mbps_nav_p50_improvement_pct,
		},
	}])),
}, null, 2));
if (!out.passed) process.exit(1);
