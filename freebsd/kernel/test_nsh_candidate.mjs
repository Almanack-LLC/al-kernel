#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// End-to-end Headless Chromium verification of the asset-minimal NSH web
// candidate (built from real freebsd/nsh/App.tsx via build_nsh_candidate.sh)
// running on the candidate FreeBSD/Wasm kernel (e49a4d95...) + bootstrap static
// root (root-src.tar) with nsh-syntaxes.* and nsh-math.* omitted (including
// compressed siblings and HTML data references).
//
// Uses Chrome DevTools Protocol (built-in Node WebSocket) so out/nsh-candidate/
// is served unmodified without any test hooks baked into deployable files.
// Note: Proof of boot is NOT a release license pass (see freebsd/p0/nsh-web-inventory.md).

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createCandidateServer } from "./serve_candidate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");

const nshDir = path.join(OUT, "nsh-candidate");
const nshManifestPath = path.join(OUT, "nsh_candidate_manifest.json");
const wasmPath = path.join(OUT, "kernel32.wasm");
const initrdPath = process.argv[2] ? path.resolve(process.argv[2]) : "/tmp/freebsd-root-p0/out/bootstrap/root-src.tar";
const outJson = path.join(OUT, "chromium_nsh_candidate_result.json");
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.FBSD_NSH_TIMEOUT_MS ?? 45000);

const nshManifest = JSON.parse(readFileSync(nshManifestPath, "utf8"));
const baseManifest = JSON.parse(readFileSync(path.join(HERE, "candidate_manifest.json"), "utf8"));
const initrdBytes = readFileSync(initrdPath);
const initrdSha256 = createHash("sha256").update(initrdBytes).digest("hex");

// Temporary manifest binding the candidate kernel + bootstrap root-src.tar for this test.
const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-nsh-chrome-"));
const runtimeManifestPath = path.join(tmpDir, "nsh_test_manifest.json");
writeFileSync(runtimeManifestPath, JSON.stringify({
	...baseManifest,
	initrd: {
		file: path.basename(initrdPath),
		bytes: initrdBytes.length,
		sha256: initrdSha256,
	},
}, null, 2));

const httpRequests = [];
const { server, verified } = createCandidateServer({
	repoRoot: ROOT,
	manifestPath: runtimeManifestPath,
	wasmPath,
	initrdPath,
	nshDir,
	cmdline: "-s",
	onRequest: (rec) => httpRequests.push(rec),
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;
const targetUrl = `${baseUrl}/nsh/`;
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
	const pageWsUrl = `ws://${portMatch[1]}/devtools/page/${pageTarget.targetId}`;
	pageCdp = await connectWs(pageWsUrl);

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

	// Read-only test-session observer: tees WASI fd_write(1|2) output and captures
	// the NSH player's loadData method (if constructed) without modifying any deployed file.
	await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
		source: `(() => {
			window.__cdpGuestOut = "";
			window.__cdpNshDataCalls = [];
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
								for (let i = 0; i < iovsLen; i++) {
									const ptr = dv.getUint32(iovs + i * 8, true);
									const len = dv.getUint32(iovs + i * 8 + 4, true);
									window.__cdpGuestOut += dec.decode(u8.subarray(ptr, ptr + len), { stream: true });
								}
							} catch {}
						}
						return origWrite.apply(this, arguments);
					};
				}
				const res = await origInst.apply(this, arguments);
				const inst = res && res.instance ? res.instance : res;
				if (inst && inst.exports && typeof inst.exports.nsh_data === "function") {
					window.__cdpNshWasmExports = inst.exports;
				}
				return res;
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
			await new Promise((r) => setTimeout(r, 100));
		}
		const diagOut = await evalVal("window.__cdpGuestOut || ''").catch(() => "");
		const diagDom = await evalVal("document.body ? document.body.innerText : ''").catch(() => "");
		throw new Error(`Timed out waiting for ${label}. DOM=${JSON.stringify(diagDom.slice(0, 300))} OUT=${JSON.stringify(diagOut.slice(-400))}`);
	};

	// 1. Wait for real NSH Terminal to boot FreeBSD to init's shell prompt.
	await waitUntil("init shell prompt", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		return /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out);
	});

	// 2. Send real Chromium keyboard Enter into NSH's focused Terminal.
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });

	await waitUntil("sh prompt #", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		return /\n# $|^# $/m.test(out);
	});

	// 3. Type real commands into NSH's Terminal via Chromium Input.insertText + Enter:
	//    sh trap+kill SIGUSR1, forked pipeline, uname -s/-m, and clean /sbin/halt -p.
	//    Uses printf format placeholders so tty echo never matches anchored output lines.
	const cmd = [
		"trap 'printf \"%s_%s\\n\" TRAP USR1_OK' USR1; kill -USR1 $$",
		"(echo PIPE_A; echo PIPE_B) | (read x; read y; printf \"PIPE_OK=%s+%s\\n\" \"$x\" \"$y\")",
		"printf \"UNAME_S=%s\\nUNAME_M=%s\\n\" \"$(/usr/bin/uname -s)\" \"$(/usr/bin/uname -m)\"",
		"/sbin/halt -p",
	].join("; ");
	await pageCdp.send("Input.insertText", { text: cmd });
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
	await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });

	// 4. Wait for NSH's real UI status line to report clean halt exit code 0.
	const finalStatus = await waitUntil("NSH status exited: halt (code 0)", async () => {
		const txt = await evalVal("document.body ? document.body.innerText : ''");
		return txt.includes("exited: halt (code 0)") ? txt : null;
	});

	const elapsedMs = Math.round(performance.now() - t0);
	const guestOut = await evalVal("window.__cdpGuestOut");
	const userAgent = await evalVal("navigator.userAgent");
	const nshAppJson = await evalVal("JSON.parse(document.getElementById('nsh-app').textContent)");
	const terminalElementPresent = await evalVal("!!document.querySelector('#app canvas, #app [aria-label=\"FreeBSD console\"]')");

	// Snapshot HTTP requests during the complete Terminal boot -> uname -> halt session.
	const bootSessionRequests = [...httpRequests];

	// 5. Optional fetch behavior check: explicitly verify all omitted syntax/math
	//    canonical & hashed & compressed-sibling URLs return 404, and confirm
	//    nsh.*.js implements optional try/catch -> nsh_data(..., 0) fallback.
	const optionalFetchCheck = await evalVal(`(async () => {
		const paths = [
			"/nsh/nsh-syntaxes.bin",
			"/nsh/nsh-syntaxes.ea0da56d04.bin",
			"/nsh/nsh-syntaxes.ea0da56d04.bin.gz",
			"/nsh/nsh-syntaxes.ea0da56d04.bin.br",
			"/nsh/nsh-math.bin",
			"/nsh/nsh-math.cc869361ca.bin",
		];
		const out = {};
		for (const p of paths) {
			const r = await fetch(p);
			out[p] = r.status;
		}
		return out;
	})()`);

	const nshRuntimeFile = nshManifest.files.find((f) => /^nsh\.[0-9a-f]+\.js$/.test(f.path));
	const nshRuntimeSrc = nshRuntimeFile ? readFileSync(path.join(nshDir, nshRuntimeFile.path), "utf8") : "";
	const nshLoadDataOptionalFallback = /async loadData\([^)]*\)\{[\s\S]*?await fetch\([^)]*\)[\s\S]*?catch\([^)]*\)\{console\.warn[\s\S]*?nsh_data\(/.test(nshRuntimeSrc);

	const bootPaths = bootSessionRequests.map((r) => r.path);
	const anyOmittedAssetRequested = bootPaths.some((p) => /syntaxes|math/i.test(p));
	// Strict HTTP check with NO /favicon.ico exemption: every request must return < 400.
	const httpErrorsInBoot = bootSessionRequests.filter((r) => r.status >= 400);
	const anyLegacyPathRequested = bootPaths.some((p) =>
		(p.includes("boot.json") && !p.includes("candidate-boot.json")) ||
		p.includes("unkernel.wasm") ||
		p.includes("/js/web.ts")
	);
	const jsRequests = bootPaths.filter((p) => p.startsWith("/js/"));
	const allJsUnderCore = jsRequests.length > 0 && jsRequests.every((p) => p.startsWith("/js/core/") || p === "/js/fbsd/tty-host.mjs" || p === "/js/fbsd/idb-disk.mjs");

	const checks = {
		deployable_zero_omitted_files_and_refs: nshManifest.zero_omitted_files_present === true && nshManifest.zero_omitted_references_present === true,
		nsh_app_data_omits_syntaxes_and_math: !("syntaxes" in (nshAppJson.data ?? {})) && !("math" in (nshAppJson.data ?? {})),
		terminal_mounted_in_dom: terminalElementPresent === true,
		banner_present: /FreeBSD\s+16\.0-CURRENT/.test(guestOut),
		init_shell_prompt_seen: /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(guestOut),
		sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\r?$/m.test(guestOut),
		forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B\r?$/m.test(guestOut),
		terminal_keyboard_input_worked: /^UNAME_S=FreeBSD\r?$/m.test(guestOut) && /^UNAME_M=arm64\r?$/m.test(guestOut),
		no_guest_udf_fault: !/armuser: guest fault/.test(guestOut),
		nsh_ui_clean_halt_exit_0: finalStatus.includes("exited: halt (code 0)"),
		zero_omitted_asset_fetches_during_boot: !anyOmittedAssetRequested,
		zero_http_errors_during_boot: httpErrorsInBoot.length === 0,
		zero_legacy_asset_fetches: !anyLegacyPathRequested,
		only_allowlisted_js_core_fetched: allJsUnderCore,
		zero_page_exceptions: pageExceptions.length === 0,
		zero_console_errors_or_warnings: consoleEvents.filter((e) => e.type === "error" || e.type === "warning").length === 0,
		optional_absent_urls_all_return_404: Object.values(optionalFetchCheck).every((s) => s === 404),
		nsh_load_data_has_optional_fallback: nshLoadDataOptionalFallback,
	};
	const passed = Object.values(checks).every(Boolean);

	const report = {
		runner: "chromium-nsh-asset-minimal-candidate",
		release_compliance_gate: "fail_closed_not_passed",
		note: "Proof of asset-minimal NSH Terminal candidate boot/interaction only; NOT a release license pass (see freebsd/p0/nsh-web-inventory.md).",
		user_agent: userAgent,
		wasm_sha256: verified.wasmSha256,
		initrd_sha256: verified.initrdSha256,
		elapsed_ms: elapsedMs,
		nsh_omitted_files: nshManifest.omitted_bundles_and_siblings,
		nsh_deployable_file_count: nshManifest.deployable_file_count,
		boot_session_http_requests: bootSessionRequests,
		optional_fetch_check: optionalFetchCheck,
		nsh_ui_status_text: finalStatus.trim(),
		console_events: consoleEvents,
		page_exceptions: pageExceptions,
		checks,
		passed,
		guest_console_log: guestOut,
	};

	writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify({
		runner: report.runner,
		release_compliance_gate: report.release_compliance_gate,
		user_agent: report.user_agent,
		wasm_sha256: report.wasm_sha256,
		initrd_sha256: report.initrd_sha256,
		elapsed_ms: report.elapsed_ms,
		http_request_count: bootSessionRequests.length,
		js_requests_count: jsRequests.length,
		nsh_omitted_files: report.nsh_omitted_files,
		optional_fetch_check: report.optional_fetch_check,
		nsh_ui_status_text: report.nsh_ui_status_text,
		page_exceptions: report.page_exceptions,
		checks: report.checks,
		passed: report.passed,
	}, null, 2));

	if (!passed) {
		console.error("\n--- GUEST OUTPUT ---\n" + guestOut);
		process.exitCode = 1;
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
