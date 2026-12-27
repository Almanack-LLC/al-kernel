#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Verify P2 Step 1 invariants on a packaged release-candidate bundle:
//   (a) Single-flight preload: /candidate-boot.json, /kernel32.wasm, and
//       /initrd.tar are each fetched exactly once (no re-fetch in boot()),
//       WebAssembly.compile/instantiate run once for kernel32.wasm, and the
//       guest reaches init prompt cleanly.
//   (b) Tampered preload negative: flipping 1 byte of /kernel32.wasm served
//       during preload surfaces a SHA-256 mismatch error in boot(), never
//       calls WebAssembly.compile() or WebAssembly.instantiate() on the
//       tampered bytes, and never re-fetches /kernel32.wasm.
//   (c) Startup pre-strip byte-identical: all 43 allowlisted /js/ host files
//       files served by bin/serve_browser.mjs (both identity and decoded br)
//       match on-the-fly stripTypeScriptTypes() byte-for-byte.
//
// Usage:
//   node freebsd/kernel/test_p2_prefetch.mjs --bundle <DIR> [--report <JSON>]

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

function getArg(flag, fallback = null) {
	const idx = process.argv.indexOf(flag);
	if (idx < 0 || idx + 1 >= process.argv.length) return fallback;
	return process.argv[idx + 1];
}

const bundleDir = path.resolve(getArg("--bundle", path.join(HERE, "out/release-candidate")));
const reportPath = getArg("--report", null);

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

class CdpClient {
	constructor(ws) {
		this.ws = ws;
		this.nextId = 1;
		this.pending = new Map();
		this.listeners = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id) {
				const p = this.pending.get(msg.id);
				if (p) {
					this.pending.delete(msg.id);
					if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
					else p.resolve(msg.result);
				}
			} else if (msg.method) {
				const arr = this.listeners.get(msg.method);
				if (arr) for (const fn of arr) fn(msg.params);
			}
		});
	}
	on(method, fn) {
		if (!this.listeners.has(method)) this.listeners.set(method, []);
		this.listeners.get(method).push(fn);
	}
	send(method, params = {}, timeoutMs = 15000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const t = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CDP timeout: ${method}`));
			}, timeoutMs);
			this.pending.set(id, {
				resolve: (v) => { clearTimeout(t); resolve(v); },
				reject: (e) => { clearTimeout(t); reject(e); },
			});
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() {
		try { this.ws.close(); } catch {}
	}
}

async function launchChromium() {
	const userDataDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p2-prefetch-chrome."));
	const proc = spawn(CHROME_BIN, [
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-extensions",
		"--remote-debugging-port=0",
		`--user-data-dir=${userDataDir}`,
		"about:blank",
	], { stdio: ["ignore", "pipe", "pipe"] });

	let stderr = "";
	const wsUrl = await new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`Chrome DevTools timeout: ${stderr.slice(-400)}`)), 15000);
		proc.stderr.on("data", (d) => {
			stderr += d.toString("utf8");
			const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
			if (m) {
				clearTimeout(timer);
				resolve(m[1]);
			}
		});
		proc.once("exit", (code) => {
			clearTimeout(timer);
			reject(new Error(`Chrome exited early (${code}): ${stderr.slice(-400)}`));
		});
	});

	const port = Number(new URL(wsUrl).port);
	const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
	const page = targets.find((t) => t.type === "page") || targets[0];
	const ws = new WebSocket(page.webSocketDebuggerUrl);
	await new Promise((resolve, reject) => {
		ws.addEventListener("open", resolve, { once: true });
		ws.addEventListener("error", reject, { once: true });
	});
	const cdp = new CdpClient(ws);
	return {
		cdp,
		async close() {
			cdp.close();
			proc.kill("SIGTERM");
			await new Promise((r) => proc.once("exit", r));
			rmSync(userDataDir, { recursive: true, force: true });
		},
	};
}

async function runBrowserProbe(port, { expectFailure = false } = {}) {
	const browser = await launchChromium();
	const { cdp } = browser;
	const logs = [];
	try {
		await cdp.send("Page.enable");
		await cdp.send("Runtime.enable");
		cdp.on("Runtime.consoleAPICalled", (p) => {
			logs.push((p.args || []).map((a) => a.value ?? a.description ?? "").join(" "));
		});

		// Instrument WebAssembly.compile / instantiate BEFORE any page script runs.
		// Track calls on buffers whose byteLength is in 2.5 MB..6 MB (kernel32.wasm is ~3.37 MB;
		// nsh wasm is ~19.8 MB), and tag the compiled WebAssembly.Module in a WeakSet so
		// unrelated tiny probe modules (e.g. JSPI capability probes) are not miscounted.
		await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
			source: `
				window.__p2Stats = { kernelCompileCalls: 0, kernelInstantiateCalls: 0 };
				const kernelMods = new WeakSet();
				const origCompile = WebAssembly.compile.bind(WebAssembly);
				WebAssembly.compile = async function(buf) {
					const len = buf?.byteLength ?? buf?.length ?? 0;
					const isKernel = len >= 2500000 && len <= 6000000;
					if (isKernel) window.__p2Stats.kernelCompileCalls++;
					const mod = await origCompile(buf);
					if (isKernel && mod instanceof WebAssembly.Module) kernelMods.add(mod);
					return mod;
				};
				const origInst = WebAssembly.instantiate.bind(WebAssembly);
				WebAssembly.instantiate = function(modOrBuf, imports) {
					if (modOrBuf instanceof WebAssembly.Module) {
						if (kernelMods.has(modOrBuf)) window.__p2Stats.kernelInstantiateCalls++;
					} else {
						const len = modOrBuf?.byteLength ?? modOrBuf?.length ?? 0;
						if (len >= 2500000 && len <= 6000000) window.__p2Stats.kernelInstantiateCalls++;
					}
					return origInst(modOrBuf, imports);
				};
			`,
		});

		await cdp.send("Page.navigate", { url: `http://127.0.0.1:${port}/nsh/` });

		const deadline = Date.now() + (expectFailure ? 15000 : 25000);
		let initPrompt = false;
		let errorText = null;
		while (Date.now() < deadline) {
			const res = await cdp.send("Runtime.evaluate", {
				expression: `(() => {
					const txt = document.body?.innerText || "";
					return {
						txt,
						stats: window.__p2Stats || null,
					};
				})()`,
				returnByValue: true,
			});
			const val = res?.result?.value || {};
			const txt = String(val.txt || "");
			if (txt.includes("Enter full pathname of shell")) {
				initPrompt = true;
				break;
			}
			const m = txt.match(/failed:[^\n]+(?:\n[^\n]+)?/i);
			if (m && expectFailure) {
				errorText = m[0].trim();
				// Wait briefly to confirm no late compile or retry occurs.
				await new Promise((r) => setTimeout(r, 500));
				break;
			}
			await new Promise((r) => setTimeout(r, 100));
		}

		const finalStats = (await cdp.send("Runtime.evaluate", {
			expression: `window.__p2Stats`,
			returnByValue: true,
		}))?.result?.value || { kernelCompileCalls: -1, kernelInstantiateCalls: -1 };

		return {
			init_prompt_reached: initPrompt,
			error_surfaced: errorText,
			kernel_compile_calls: finalStats.kernelCompileCalls,
			kernel_instantiate_calls: finalStats.kernelInstantiateCalls,
		};
	} finally {
		await browser.close();
	}
}

async function main() {
	const { createBundleServer } = await import(pathToFileURL(path.join(bundleDir, "bin/serve_browser.mjs")).href);
	const { AUDITED_JS_CORE_FILES, resolveAuditedJsFile } = await import(pathToFileURL(path.join(bundleDir, "bin/host_allowlist.mjs")).href);

	const counts = { boot_json: 0, kernel32: 0, initrd: 0 };
	const { server } = createBundleServer({
		bundleRoot: bundleDir,
		onRequest: (ev) => {
			if (ev.path === "/candidate-boot.json") counts.boot_json++;
			if (ev.path === "/kernel32.wasm") counts.kernel32++;
			if (ev.path === "/initrd.tar") counts.initrd++;
		},
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const port = server.address().port;

	// (c) Verify all 34 pre-stripped /js/core/*.ts files match on-the-fly stripTypeScriptTypes()
	const mismatches = [];
	for (const rel of AUDITED_JS_CORE_FILES) {
		const urlPath = "/js/" + rel;
		const resolved = resolveAuditedJsFile(bundleDir, urlPath);
		const expected = Buffer.from(stripTypeScriptTypes(resolved.source, { mode: "strip" }), "utf8");
		const expectedSha = sha256(expected);

		const idRes = await rawGet(port, urlPath, "identity");
		if (idRes.status !== 200 || sha256(idRes.body) !== expectedSha) {
			mismatches.push({ path: urlPath, mode: "identity", status: idRes.status });
		}
		const brRes = await rawGet(port, urlPath, "br");
		const brDecoded = brRes.headers["content-encoding"] === "br" ? zlib.brotliDecompressSync(brRes.body) : brRes.body;
		if (brRes.status !== 200 || sha256(brDecoded) !== expectedSha) {
			mismatches.push({ path: urlPath, mode: "br", status: brRes.status });
		}
	}
	const checkC = {
		matched: AUDITED_JS_CORE_FILES.length - mismatches.length,
		total: AUDITED_JS_CORE_FILES.length,
		mismatches,
		passed: mismatches.length === 0 && AUDITED_JS_CORE_FILES.length === 44,
	};

	// (a) Single-flight normal boot
	counts.boot_json = counts.kernel32 = counts.initrd = 0;
	const normal = await runBrowserProbe(port, { expectFailure: false });
	const checkA = {
		passed:
			normal.init_prompt_reached === true &&
			counts.boot_json === 1 &&
			counts.kernel32 === 1 &&
			counts.initrd === 1 &&
			normal.kernel_compile_calls === 1 &&
			normal.kernel_instantiate_calls === 1,
		counts: { ...counts },
		...normal,
	};

	// (b) Tampered preload negative via thin HTTP proxy flipping 1 byte of /kernel32.wasm
	const tamperCounts = { boot_json: 0, kernel32: 0, initrd: 0 };
	const proxy = http.createServer(async (req, res) => {
		const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
		if (p === "/candidate-boot.json") tamperCounts.boot_json++;
		if (p === "/kernel32.wasm") tamperCounts.kernel32++;
		if (p === "/initrd.tar") tamperCounts.initrd++;
		const upstream = await rawGet(port, req.url ?? "/", p === "/kernel32.wasm" ? "identity" : (req.headers["accept-encoding"] ?? "identity"));
		const headers = { ...upstream.headers };
		let body = upstream.body;
		if (p === "/kernel32.wasm") {
			body = Buffer.from(upstream.body);
			body[Math.floor(body.length / 2)] ^= 0x01;
			delete headers["content-encoding"];
			headers["content-length"] = String(body.length);
		}
		res.writeHead(upstream.status, headers);
		res.end(body);
	});
	await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
	const proxyPort = proxy.address().port;
	const tampered = await runBrowserProbe(proxyPort, { expectFailure: true });
	await new Promise((r) => proxy.close(r));
	await new Promise((r) => server.close(r));

	const checkB = {
		passed:
			tampered.init_prompt_reached === false &&
			tampered.kernel_compile_calls === 0 &&
			tampered.kernel_instantiate_calls === 0 &&
			tampered.error_surfaced !== null &&
			/sha256/i.test(tampered.error_surfaced) &&
			tamperCounts.kernel32 === 1,
		counts: tamperCounts,
		...tampered,
	};

	const result = {
		schema: "al-kernel.freebsd-wasm.p2-prefetch-checks.v1",
		bundle: bundleDir,
		c_prestrip_34_files_byte_identical: checkC,
		a_single_flight_normal_boot: checkA,
		b_tampered_preload_never_compiles: checkB,
		passed: checkC.passed && checkA.passed && checkB.passed,
	};

	if (reportPath) {
		mkdirSync(path.dirname(reportPath), { recursive: true });
		writeFileSync(reportPath, JSON.stringify(result, null, 2) + "\n", "utf8");
	}
	console.log(JSON.stringify(result, null, 2));
	process.exit(result.passed ? 0 : 1);
}

main().catch((err) => {
	console.error(err);
	process.exit(1);
});
