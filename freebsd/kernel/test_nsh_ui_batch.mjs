#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Browser NSH Terminal UI batch verification using the standard browser NSH
// entry (serve_candidate.mjs serving out/nsh-candidate/ unmodified) in
// Headless Chromium via CDP:
//   1. Actual Ctrl-C (Control + KeyC -> VINTR/SIGINT) interrupts a blocked
//      sh built-in (`read blocked_var`) and preserves the interactive shell.
//   2. Multi-byte UTF-8 sequences (3-byte CJK "中文" and 4-byte emoji "😀")
//      emitted across separate guest write() calls spaced beyond OUTPUT_BATCH_MS
//      are decoded intact in NSH's rendered Terminal DOM with zero U+FFFD.
//   3. Clean /sbin/halt -p -> NSH UI status `exited: halt (code 0)`, 0 UDF
//      faults, strict 0 HTTP errors (< 400), 0 omitted syntax/math fetches,
//      0 console errors/warnings, 0 page exceptions.
//
// Note: Candidate UI verification only; not a release license pass.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { createCandidateServer } from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

function getFlag(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}
const bundleArg = getFlag("--bundle");
const bundleRoot = bundleArg ? path.resolve(bundleArg) : null;
const omitCtrlC = process.argv.includes("--omit-ctrl-c");
const posArgs = [];
for (let i = 2; i < process.argv.length; i++) {
	const a = process.argv[i];
	if (a === "--bundle" || a === "--wasm" || a === "--initrd" || a === "--nsh-dir" || a === "--report" || a === "--out") {
		i++;
		continue;
	}
	if (!a.startsWith("--")) posArgs.push(a);
}
if (bundleRoot) {
	if (getFlag("--wasm") || getFlag("--initrd") || getFlag("--nsh-dir") || posArgs.length > 0) {
		throw new Error("In --bundle mode, conflicting --wasm/--initrd/--nsh-dir or positional artifact overrides are forbidden");
	}
}
const nshDir = path.resolve(getFlag("--nsh-dir") ?? (bundleRoot ? path.join(bundleRoot, "nsh") : path.join(OUT, "nsh-candidate")));
const wasmPath = path.resolve(getFlag("--wasm") ?? posArgs[0] ?? (bundleRoot ? path.join(bundleRoot, "kernel32.wasm") : path.join(OUT, "kernel32.wasm")));
const initrdPath = path.resolve(getFlag("--initrd") ?? posArgs[1] ?? (bundleRoot ? path.join(bundleRoot, "initrd.tar") : "/tmp/freebsd-root-p0/out/bootstrap/root-src.tar"));
const defaultOutJson = omitCtrlC
	? path.join(OUT, "chromium_nsh_ui_omit_ctrlc_neg_result.json")
	: path.join(OUT, "chromium_nsh_ui_batch_result.json");
const outJson = path.resolve(getFlag("--report") ?? getFlag("--out") ?? defaultOutJson);
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (omitCtrlC ? 12000 : 45000));

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-nsh-ui-batch-"));
const httpRequests = [];
let server;
let verified;
let servedVia;
let hostContractSha256 = null;
let launchParameters = null;

if (bundleRoot) {
	// Serve directly via the packaged bundle's own bin/serve_browser.mjs (uses the
	// bundle's 43 MIT /js/ host files, nsh/, kernel32.wasm, initrd.tar, and host_contract.json).
	const serveModUrl = pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href;
	const { createBundleServer } = await import(serveModUrl);
	const res = createBundleServer({
		bundleRoot,
		onRequest: (rec) => httpRequests.push(rec),
	});
	server = res.server;
	verified = res.verified;
	servedVia = "packaged_bin_serve_browser";
	hostContractSha256 = createHash("sha256").update(readFileSync(path.join(bundleRoot, "host_contract.json"))).digest("hex");
	launchParameters = verified.hostContract?.launch_parameters ?? null;
} else {
	const baseManifest = JSON.parse(readFileSync(path.join(HERE, "candidate_manifest.json"), "utf8"));
	const initrdBytes = readFileSync(initrdPath);
	const initrdSha256 = createHash("sha256").update(initrdBytes).digest("hex");
	const runtimeManifestPath = path.join(tmpDir, "nsh_ui_manifest.json");
	writeFileSync(runtimeManifestPath, JSON.stringify({
		...baseManifest,
		initrd: {
			file: path.basename(initrdPath),
			bytes: initrdBytes.length,
			sha256: initrdSha256,
		},
	}, null, 2));
	const res = createCandidateServer({
		repoRoot: ROOT,
		manifestPath: runtimeManifestPath,
		wasmPath,
		initrdPath,
		nshDir,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		onRequest: (rec) => httpRequests.push(rec),
	});
	server = res.server;
	verified = res.verified;
	servedVia = "repo_serve_candidate";
}

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const targetUrl = `http://127.0.0.1:${port}/nsh/`;
const userDataDir = path.join(tmpDir, "profile");

const child = spawn(
	chromeBin,
	[
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--window-size=1280,800",
		"--remote-debugging-port=0",
		`--user-data-dir=${userDataDir}`,
		"--enable-features=WebAssemblyJSPromiseIntegration",
		"about:blank",
	],
	{ stdio: ["ignore", "pipe", "pipe"], detached: true },
);

function killGroup(sig) {
	try { process.kill(-child.pid, sig); } catch {}
	try { child.kill(sig); } catch {}
}

let stderrBuf = "";
let wsUrlResolve;
let wsUrlReject;
const wsUrlPromise = new Promise((res, rej) => {
	wsUrlResolve = res;
	wsUrlReject = rej;
});
child.stderr.on("data", (chunk) => {
	stderrBuf += chunk.toString("utf8");
	const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
	if (m) wsUrlResolve(m[1]);
});
child.once("error", (err) => wsUrlReject(err));
child.once("exit", (code, sig) => wsUrlReject(new Error(`Chrome exited early (code=${code}, sig=${sig})`)));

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
				for (const fn of this.listeners.get(msg.method) ?? []) fn(msg.params);
			}
		});
	}
	on(method, fn) {
		if (!this.listeners.has(method)) this.listeners.set(method, []);
		this.listeners.get(method).push(fn);
	}
	send(method, params = {}) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			this.pending.set(id, { resolve, reject });
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}
	close() {
		try { this.ws.close(); } catch {}
	}
}

async function connectWs(url) {
	const ws = new WebSocket(url);
	await new Promise((resolve, reject) => {
		ws.addEventListener("open", resolve, { once: true });
		ws.addEventListener("error", (e) => reject(new Error(`WebSocket error: ${e.message ?? e}`)), { once: true });
	});
	return new CdpClient(ws);
}

const deadline = Date.now() + timeoutMs;
const consoleEvents = [];
const pageExceptions = [];
let browserCdp = null;
let pageCdp = null;

try {
	const browserWsUrl = await Promise.race([
		wsUrlPromise,
		new Promise((_, rej) => setTimeout(() => rej(new Error("Timed out waiting for Chrome DevTools URL")), 10000)),
	]);
	browserCdp = await connectWs(browserWsUrl);
	const { targetInfos } = await browserCdp.send("Target.getTargets");
	const pageTarget = targetInfos.find((t) => t.type === "page");
	if (!pageTarget) throw new Error("No page target found in headless Chrome");

	const portMatch = browserWsUrl.match(/^ws:\/\/([^/]+)/);
	pageCdp = await connectWs(`ws://${portMatch[1]}/devtools/page/${pageTarget.targetId}`);

	await pageCdp.send("Page.enable");
	await pageCdp.send("Runtime.enable");
	await pageCdp.send("Network.enable");

	pageCdp.on("Runtime.consoleAPICalled", (p) => {
		const txt = (p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" ");
		consoleEvents.push({ type: p.type, text: txt });
	});
	pageCdp.on("Runtime.exceptionThrown", (p) => {
		pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text ?? "exception");
	});

	// Read-only test-session observer: records raw WASI fd_write chunks (with timestamps)
	// so we can prove UTF-8 codepoints were genuinely split across separate guest writes
	// spaced further apart than nsh_host.js's OUTPUT_BATCH_MS (4 ms), without modifying
	// any deployable file.
	await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
		source: `(() => {
			window.__cdpGuestOut = "";
			window.__cdpRawChunks = [];
			const dec = new TextDecoder();
			const origInst = WebAssembly.instantiate;
			WebAssembly.instantiate = async function(mod, imports) {
				const wasi = imports && imports.wasi_snapshot_preview1;
				const mem = imports && imports.env && imports.env.memory;
				if (wasi && typeof wasi.fd_write === "function" && mem) {
					const origWrite = wasi.fd_write;
					wasi.fd_write = function(fd, iovs, iovsLen, nwritten) {
						if (fd === 1 || fd === 2) {
							try {
								const dv = new DataView(mem.buffer);
								const u8 = new Uint8Array(mem.buffer);
								const parts = [];
								let total = 0;
								for (let i = 0; i < iovsLen; i++) {
									const ptr = dv.getUint32(iovs + i * 8, true);
									const len = dv.getUint32(iovs + i * 8 + 4, true);
									const slice = u8.slice(ptr, ptr + len);
									parts.push(slice);
									total += len;
								}
								if (total > 0) {
									const merged = new Uint8Array(total);
									let off = 0;
									for (const s of parts) { merged.set(s, off); off += s.length; }
									window.__cdpGuestOut += dec.decode(merged, { stream: true });
									// Track chunks containing non-ASCII bytes (UTF-8 test proof).
									if (merged.some((b) => b >= 0x80)) {
										window.__cdpRawChunks.push({
											t: Math.round(performance.now()),
											bytes: [...merged],
										});
									}
								}
							} catch {}
						}
						return origWrite.apply(this, arguments);
					};
				}
				return origInst.apply(this, arguments);
			};
		})();`,
	});

	const t0 = performance.now();
	await pageCdp.send("Page.navigate", { url: targetUrl });

	const evalVal = async (expression) => {
		const r = await pageCdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};

	const waitUntil = async (label, pred) => {
		while (Date.now() < deadline) {
			const val = await pred();
			if (val) return val;
			await new Promise((r) => setTimeout(r, 80));
		}
		const diagOut = await evalVal("window.__cdpGuestOut || ''").catch(() => "");
		const diagDom = await evalVal("document.body ? document.body.innerText : ''").catch(() => "");
		throw new Error(`Timed out waiting for ${label}. DOM=${JSON.stringify(diagDom.slice(-300))} OUT=${JSON.stringify(diagOut.slice(-400))}`);
	};

	const sendEnter = async () => {
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
	};

	const sendLine = async (line) => {
		await pageCdp.send("Input.insertText", { text: line });
		await sendEnter();
	};

	// 1. Boot to /sbin/init prompt and enter /bin/sh.
	await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("window.__cdpGuestOut")));
	await sendEnter();
	await waitUntil("initial sh prompt #", async () => /\n# $|^# $/m.test(await evalVal("window.__cdpGuestOut")));

	// 2. Start a blocked sh built-in (`read blocked_var`), constructing the sentinel via
	//    printf placeholders so the echoed command line never contains `UNEXPECTED_READ=`.
	await sendLine('printf "%s_%s\\n" BLOCKING NOW; read blocked_var; printf "%s_%s=%s\\n" UNEXPECTED READ "$?"');
	await waitUntil("BLOCKING_NOW printed", async () => /^BLOCKING_NOW\r?$/m.test(await evalVal("window.__cdpGuestOut")));

	// Give the guest 250 ms to verify `read` stays blocked (must not return to `# ` or print anchored UNEXPECTED_READ=).
	await new Promise((r) => setTimeout(r, 250));
	const outWhileBlocked = await evalVal("window.__cdpGuestOut");
	const afterBlockingNow = outWhileBlocked.slice(outWhileBlocked.indexOf("\nBLOCKING_NOW") + 1);
	const stayedBlockedBeforeCtrlC = !/^UNEXPECTED_READ=/m.test(afterBlockingNow) && !/\n# $|^# $/m.test(afterBlockingNow);

	if (omitCtrlC) {
		// Negative verification: omit Ctrl-C for 1000 ms and assert `read` remains blocked
		// and shell NEVER returns to `# ` (proving the positive check truly requires Ctrl-C).
		await new Promise((r) => setTimeout(r, 1000));
		const outWithoutCtrlC = await evalVal("window.__cdpGuestOut");
		const afterBlock = outWithoutCtrlC.slice(outWithoutCtrlC.indexOf("\nBLOCKING_NOW") + 1);
		const stillBlocked = stayedBlockedBeforeCtrlC && !/^UNEXPECTED_READ=/m.test(afterBlock) && !/\n# $|^# $/m.test(afterBlock);
		const negReport = {
			runner: "chromium-nsh-ui-omit-ctrlc-negative",
			wasm_sha256: verified.wasmSha256,
			initrd_sha256: verified.initrdSha256,
			stayed_blocked_without_ctrl_c: stillBlocked,
			passed: stillBlocked,
		};
		writeFileSync(outJson, JSON.stringify(negReport, null, 2) + "\n");
		console.log(JSON.stringify(negReport, null, 2));
		if (!stillBlocked) process.exitCode = 1;
	} else {
		// Send actual Ctrl-C (Control down -> Control+c keyDown/keyUp -> Control up).
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Control", code: "ControlLeft", modifiers: 2, windowsVirtualKeyCode: 17, nativeVirtualKeyCode: 17 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "c", code: "KeyC", modifiers: 2, windowsVirtualKeyCode: 67, nativeVirtualKeyCode: 67 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "c", code: "KeyC", modifiers: 2, windowsVirtualKeyCode: 67, nativeVirtualKeyCode: 67 });
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Control", code: "ControlLeft", modifiers: 0, windowsVirtualKeyCode: 17, nativeVirtualKeyCode: 17 });

		// Wait for prompt to return after Ctrl-C interrupts `read`.
		await waitUntil("shell prompt after Ctrl-C", async () => {
			const out = await evalVal("window.__cdpGuestOut");
			const idx = out.indexOf("BLOCKING_NOW");
			return idx >= 0 && /\n# $|^# $/m.test(out.slice(idx));
		});

		// Verify shell is genuinely alive and preserved after Ctrl-C.
		await sendLine('printf "%s_%s\\n" SHELL_AFTER_CTRLC OK');
		await waitUntil("SHELL_AFTER_CTRLC_OK", async () => /^SHELL_AFTER_CTRLC_OK\r?$/m.test(await evalVal("window.__cdpGuestOut")));

		// 3. Emit multi-byte UTF-8 sequences split mid-codepoint across separate guest write() calls
		//    separated by three /usr/bin/uname forks each (well over the 4 ms OUTPUT_BATCH_MS; one
		//    fork takes about 2 ms on the interactive page) so nsh_host.js flushes incomplete UTF-8
		//    byte prefixes across separate host batches.
		const gap = "/usr/bin/uname >/dev/null; /usr/bin/uname >/dev/null; /usr/bin/uname >/dev/null";
		const splitUtf8Cmd = [
			'printf "%s=" UTF8_SPLIT',
			`printf "\\344"; ${gap}`,
			`printf "\\270"; ${gap}`,
			`printf "\\255\\346"; ${gap}`,
			`printf "\\226\\207 \\360\\237"; ${gap}`,
			'printf "\\230\\200\\n"',
		].join("; ");
		await sendLine(splitUtf8Cmd);
		await waitUntil("UTF8_SPLIT decoded in DOM", async () => {
			const dom = await evalVal("document.body ? document.body.innerText : ''");
			return /UTF8_SPLIT=\s*中文\s*😀/.test(dom);
		});

		// 4. Clean init-driven poweroff (graceful SIGTERM pass + PID 1 SIGUSR2).
		const tPoweroff = performance.now();
		await sendLine('trap "" TERM; kill -TERM -1; wait; kill -USR2 1');
		const finalDomText = await waitUntil("NSH status exited: halt (code 0)", async () => {
			const txt = await evalVal("document.body ? document.body.innerText : ''");
			return txt.includes("exited: halt (code 0)") ? txt : null;
		});

		const tEnd = performance.now();
		const elapsedMs = Math.round(tEnd - t0);
		const shutdownMs = Math.round(tEnd - tPoweroff);
		const guestOut = await evalVal("window.__cdpGuestOut");
		const rawUtf8Chunks = await evalVal("window.__cdpRawChunks");
		const userAgent = await evalVal("navigator.userAgent");

		const bootPaths = httpRequests.map((r) => r.path);
		const httpErrors = httpRequests.filter((r) => r.status >= 400);
		const anyOmittedRequested = bootPaths.some((p) => /syntaxes|math/i.test(p));
		const anyLegacyRequested = bootPaths.some((p) =>
			(p.includes("boot.json") && !p.includes("candidate-boot.json")) ||
			p.includes("unkernel.wasm") ||
			p.includes("/js/web.ts")
		);

		const utf8ChunkSpanMs = rawUtf8Chunks.length >= 2
			? rawUtf8Chunks[rawUtf8Chunks.length - 1].t - rawUtf8Chunks[0].t
			: 0;
		const hasSplitLeadByteChunk = rawUtf8Chunks.some((c) => c.bytes.length === 1 && c.bytes[0] === 0xe4);
		const hasSplitContinuationChunk = rawUtf8Chunks.some((c) => c.bytes.length === 1 && c.bytes[0] === 0xb8);

		const checks = {
			stayed_blocked_before_ctrl_c: stayedBlockedBeforeCtrlC,
			ctrl_c_echoed_and_interrupted_read: /BLOCKING_NOW\r?\n\^C\r?\n# /.test(guestOut) && !/^UNEXPECTED_READ=/m.test(guestOut),
			shell_preserved_after_ctrl_c: /^SHELL_AFTER_CTRLC_OK\r?$/m.test(guestOut) && /^SHELL_AFTER_CTRLC_OK$/m.test(finalDomText),
			utf8_actually_split_across_output_batches: rawUtf8Chunks.length >= 4 && hasSplitLeadByteChunk && hasSplitContinuationChunk && utf8ChunkSpanMs >= 10,
			utf8_decoded_intact_in_nsh_dom: /^UTF8_SPLIT=中文 😀\r?$/m.test(guestOut) && /UTF8_SPLIT=\s*中文\s*😀/.test(finalDomText) && !finalDomText.includes("\uFFFD") && !guestOut.includes("\uFFFD"),
			no_guest_udf_fault: !/armuser: guest fault/.test(guestOut),
			nsh_ui_clean_halt_exit_0: finalDomText.includes("exited: halt (code 0)"),
			zero_omitted_asset_fetches: !anyOmittedRequested,
			zero_http_errors: httpErrors.length === 0,
			zero_legacy_asset_fetches: !anyLegacyRequested,
			zero_page_exceptions: pageExceptions.length === 0,
			zero_console_errors_or_warnings: consoleEvents.filter((e) => e.type === "error" || e.type === "warning").length === 0,
		};
		const passed = Object.values(checks).every(Boolean);

		const report = {
			runner: "chromium-nsh-ui-batch",
			served_via: servedVia,
			bundle_root: bundleRoot,
			host_contract_sha256: hostContractSha256,
			launch_parameters: launchParameters,
			release_compliance_gate: bundleRoot ? (verified.manifest?.release_compliance_gate ?? "unknown") : "fail_closed_not_passed",
			note: "Browser NSH Terminal UI verification (Ctrl-C interrupt + split UTF-8 streaming decode).",
			user_agent: userAgent,
			wasm_sha256: verified.wasmSha256,
			initrd_sha256: verified.initrdSha256,
			elapsed_ms: elapsedMs,
			shutdown_ms: shutdownMs,
			http_request_count: httpRequests.length,
			raw_utf8_chunks: rawUtf8Chunks,
			utf8_chunk_span_ms: utf8ChunkSpanMs,
			console_events: consoleEvents,
			page_exceptions: pageExceptions,
			checks,
			passed,
			nsh_dom_text: finalDomText,
			guest_console_log: guestOut,
		};

		writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
		console.log(JSON.stringify({
			runner: report.runner,
			served_via: report.served_via,
			bundle_root: report.bundle_root,
			host_contract_sha256: report.host_contract_sha256,
			report_path: outJson,
			wasm_sha256: report.wasm_sha256,
			initrd_sha256: report.initrd_sha256,
			elapsed_ms: report.elapsed_ms,
			shutdown_ms: report.shutdown_ms,
			http_request_count: report.http_request_count,
			raw_utf8_chunk_count: rawUtf8Chunks.length,
			utf8_chunk_span_ms: utf8ChunkSpanMs,
			checks: report.checks,
			passed: report.passed,
		}, null, 2));

		if (!passed) {
			console.error("\n--- NSH DOM TEXT ---\n" + finalDomText);
			process.exitCode = 1;
		}
	}
} finally {
	pageCdp?.close();
	browserCdp?.close();
	if (child.exitCode === null && child.signalCode === null) {
		killGroup("SIGTERM");
		await new Promise((r) => {
			const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 1000);
			k.unref();
			child.once("exit", () => { clearTimeout(k); r(); });
		});
	} else {
		killGroup("SIGKILL");
	}
	try { child.stdout?.destroy(); } catch {}
	try { child.stderr?.destroy(); } catch {}
	try { child.unref(); } catch {}
	server.closeAllConnections();
	await new Promise((r) => {
		const k = setTimeout(r, 500);
		k.unref();
		server.close(() => { clearTimeout(k); r(); });
	});
	try { server.unref(); } catch {}
	try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
}
