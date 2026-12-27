#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Browser NSH Terminal resize (`stty size`) and `vi` save/readback verification
// using the standard browser NSH entry (serve_candidate.mjs serving unmodified
// out/nsh-candidate/) in Headless Chromium via CDP.
//
// Profiles (`--profile dev|interactive`, default `dev`):
//   - `dev`: separate dev-only root `/tmp/freebsd-root-p0/out/bootstrap/dev/root-dev.tar`
//     (mounts tmpfs on /tmp only; explicitly records missing `/var/tmp/vi.recover`
//     and other dev-root gaps).
//   - `interactive`: licensed interactive root (`root-interactive.tar`, default
//     `/tmp/freebsd-root-p0/out/bootstrap/interactive/root-interactive.tar`),
//     mounts tmpfs on both `/tmp` and `/var/tmp` and asserts `vi` creates sticky
//     `/var/tmp/vi.recover` (`RECDIR=0`) with no missing-recdir warning.
//
// Runtime `vi` disclosures (C-locale/iconv static dlopen stub warning,
// "Information on user id 0 not found", recovery limitations) are ALWAYS
// recorded explicitly in the JSON report and never hidden or waived.
//
// Options:
//   --profile dev|interactive   Profile selector (default: dev)
//   --wasm PATH                 Kernel32 Wasm path (default: out/kernel32.wasm)
//   --initrd PATH               Root tar path (default: profile-specific)
//   --report PATH / --out PATH  JSON report output path
//   (Positional `[wasmPath] [initrdPath]` also remain supported for dev profile.)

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
const profile = getFlag("--profile") ?? "dev";
if (profile !== "dev" && profile !== "interactive") {
	throw new Error(`Unsupported --profile '${profile}' (expected 'dev' or 'interactive')`);
}
const isInteractive = profile === "interactive";
const posArgs = [];
for (let i = 2; i < process.argv.length; i++) {
	const a = process.argv[i];
	if (a === "--profile" || a === "--wasm" || a === "--initrd" || a === "--bundle" || a === "--nsh-dir" || a === "--report" || a === "--out") {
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
const defaultInitrd = bundleRoot
	? path.join(bundleRoot, "initrd.tar")
	: isInteractive
		? "/tmp/freebsd-root-p0/out/bootstrap/interactive/root-interactive.tar"
		: "/tmp/freebsd-root-p0/out/bootstrap/dev/root-dev.tar";
const wasmPath = path.resolve(getFlag("--wasm") ?? posArgs[0] ?? (bundleRoot ? path.join(bundleRoot, "kernel32.wasm") : path.join(OUT, "kernel32.wasm")));
const initrdPath = path.resolve(getFlag("--initrd") ?? posArgs[1] ?? defaultInitrd);
const defaultOutJson = path.join(OUT, isInteractive ? "chromium_nsh_interactive_ui_result.json" : "chromium_nsh_dev_ui_result.json");
const outJson = path.resolve(getFlag("--report") ?? getFlag("--out") ?? defaultOutJson);
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const timeoutMs = Number(process.env.FBSD_NSH_TIMEOUT_MS ?? 60000);

const tmpDir = mkdtempSync(path.join(os.tmpdir(), `fbsd-nsh-${profile}-ui-`));
const httpRequests = [];
let server;
let verified;
let servedVia;
let rootGateLabel;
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
	rootGateLabel = verified.manifest?.initrd?.root_closure_gate ?? "interactive_release_candidate_bundle";
	hostContractSha256 = createHash("sha256").update(readFileSync(path.join(bundleRoot, "host_contract.json"))).digest("hex");
	launchParameters = verified.hostContract?.launch_parameters ?? null;
} else {
	const baseManifest = JSON.parse(readFileSync(path.join(HERE, "candidate_manifest.json"), "utf8"));
	const initrdBytes = readFileSync(initrdPath);
	const initrdSha256 = createHash("sha256").update(initrdBytes).digest("hex");
	rootGateLabel = isInteractive
		? "interactive_profile_separate_from_minimal_stock_root"
		: "dev_only_ui_root_separate_from_stock_closure";
	// Temporary manifest (never modifies shipped stock candidate manifests).
	const runtimeManifestPath = path.join(tmpDir, `nsh_${profile}_ui_manifest.json`);
	writeFileSync(runtimeManifestPath, JSON.stringify({
		...baseManifest,
		root_closure_gate: rootGateLabel,
		initrd: {
			file: path.basename(initrdPath),
			bytes: initrdBytes.length,
			sha256: initrdSha256,
			root_closure_gate: rootGateLabel,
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

	// Read-only test-session observer for raw guest console output & input (does not modify deployable assets).
	await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
		source: `(() => {
			window.__cdpGuestOut = "";
			window.__cdpGuestIn = [];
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
									if (len > 0) {
										window.__cdpGuestOut += dec.decode(u8.slice(ptr, ptr + len), { stream: true });
									}
								}
							} catch {}
						}
						return origWrite.apply(this, arguments);
					};
				}
				if (wasi && typeof wasi.fd_read === "function" && mem) {
					const origRead = wasi.fd_read;
					wasi.fd_read = function(fd, iovs, iovsLen, nreadPtr) {
						const r = origRead.apply(this, arguments);
						if (fd === 0 && r === 0) {
							try {
								const dv = new DataView(mem.buffer);
								const u8 = new Uint8Array(mem.buffer);
								let rem = dv.getUint32(nreadPtr, true);
								if (rem > 0) {
									const bytes = [];
									for (let i = 0; i < iovsLen && rem > 0; i++) {
										const ptr = dv.getUint32(iovs + i * 8, true);
										const len = Math.min(rem, dv.getUint32(iovs + i * 8 + 4, true));
										for (let j = 0; j < len; j++) bytes.push(u8[ptr + j]);
										rem -= len;
									}
									window.__cdpGuestIn.push({ t: Math.round(performance.now()), bytes, text: dec.decode(new Uint8Array(bytes)) });
								}
							} catch {}
						}
						return r;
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

	const sendKey = async (key, code, vk, text = undefined) => {
		const down = { type: "keyDown", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk };
		if (text !== undefined) down.text = text;
		await pageCdp.send("Input.dispatchKeyEvent", down);
		await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
	};

	const sendEnter = async () => sendKey("Enter", "Enter", 13);

	const sendLine = async (line) => {
		await pageCdp.send("Input.insertText", { text: line });
		await sendEnter();
	};

	// 1. Boot to /sbin/init prompt and enter /bin/sh.
	await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("window.__cdpGuestOut")));
	await sendEnter();
	await waitUntil("initial sh prompt #", async () => /(?:^|\n)# (?=$|\r|\n|\[)/.test(await evalVal("window.__cdpGuestOut")));

	const initialViewport = await evalVal("({ width: window.innerWidth, height: window.innerHeight })");

	// 2. Query initial terminal size via guest `/bin/stty size`.
	await sendLine('printf "%s=" STTY_INIT; /bin/stty size');
	const size1Match = await waitUntil("STTY_INIT", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		return out.match(/^STTY_INIT=(\d+)\s+(\d+)\r?$/m);
	});
	const initialStty = { rows: Number(size1Match[1]), cols: Number(size1Match[2]) };

	// 3. Trigger actual browser viewport resize via CDP Emulation.setDeviceMetricsOverride
	//    (fires real ResizeObserver -> NSH <Terminal> onResize -> freebsd.resize -> Kernel.setConsoleSize).
	await pageCdp.send("Emulation.setDeviceMetricsOverride", {
		width: 800,
		height: 480,
		deviceScaleFactor: 1,
		mobile: false,
	});
	await waitUntil("viewport resized to 800x480", async () => {
		const vp = await evalVal("({ width: window.innerWidth, height: window.innerHeight })");
		return vp.width === 800 && vp.height === 480 ? vp : null;
	});
	// Allow NSH ResizeObserver + Wasm console resize IRQ propagation.
	await new Promise((r) => setTimeout(r, 400));
	const resizedViewport = await evalVal("({ width: window.innerWidth, height: window.innerHeight })");

	await sendLine('printf "%s=" STTY_RESIZED; /bin/stty size');
	const size2Match = await waitUntil("STTY_RESIZED", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		return out.match(/^STTY_RESIZED=(\d+)\s+(\d+)\r?$/m);
	});
	const resizedStty = { rows: Number(size2Match[1]), cols: Number(size2Match[2]) };

	// 4. Mount writable tmpfs (on /tmp only for dev profile; on both /tmp and /var/tmp
	//    for interactive profile so nvi can create sticky /var/tmp/vi.recover) and
	//    exercise `/usr/bin/vi /tmp/vi_test.txt` with real browser keyboard input.
	const mountCmd = isInteractive
		? 'mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp && printf "%s=%s\\n" TMPFS_MOUNT "$?"'
		: 'mount -t tmpfs tmpfs /tmp && printf "%s=%s\\n" TMPFS_MOUNT "$?"';
	await sendLine(mountCmd);
	await waitUntil("TMPFS_MOUNT=0", async () => /^TMPFS_MOUNT=0\r?$/m.test(await evalVal("window.__cdpGuestOut")));

	const viMarker = "AlKernel vi line";
	const outBeforeViLen = (await evalVal("window.__cdpGuestOut")).length;
	const inBeforeViLen = (await evalVal("window.__cdpGuestIn.length"));
	await sendLine('TERM=xterm /usr/bin/vi /tmp/vi_test.txt; printf "\\n%s=%s\\n" VI_EXIT "$?"');

	// Wait for vi to initialize and finish its initial draw (and startup prompt if warnings trigger one).
	await waitUntil("vi startup settled", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		const delta = out.slice(outBeforeViLen);
		return delta.includes("\x1b[") && (delta.includes("Press any key to continue:") || delta.includes("/tmp/vi_test.txt"));
	});
	await new Promise((r) => setTimeout(r, 300));
	const viStartupOut = (await evalVal("window.__cdpGuestOut")).slice(outBeforeViLen);
	const viDevRootGaps = {
		input_encoding_conversion_unsupported: viStartupOut.includes("Input encoding conversion not supported"),
		missing_var_tmp_vi_recover: viStartupOut.includes("vi.recover"),
		user_id_0_not_found: viStartupOut.includes("Information on user id 0 not found"),
		press_any_key_prompt_shown: viStartupOut.includes("Press any key to continue:"),
		disclosed_limitations: [
			"Static nvi uses libc dlopen stub for citrus iconv: 'Input encoding conversion not supported' is expected in C locale (8-bit ASCII only).",
			"Without /etc/passwd in the minimal/interactive tarfs image, nvi logs 'Information on user id 0 not found' and cannot email recovery notices.",
			isInteractive
				? "Interactive profile mounts tmpfs on both /tmp and /var/tmp so nvi creates sticky /var/tmp/vi.recover (in-memory only; lost on shutdown)."
				: "Dev profile mounts tmpfs on /tmp only; /var/tmp/vi.recover remains read-only/absent and nvi shows 'Press any key to continue:'.",
		],
	};

	// If nvi paused at "Press any key to continue:" due to dev-root startup warnings,
	// explicitly dismiss it with a real browser Enter key before entering Insert mode.
	if (viDevRootGaps.press_any_key_prompt_shown) {
		const beforeAckLen = (await evalVal("window.__cdpGuestOut")).length;
		await sendEnter();
		await waitUntil("vi dismissed startup warning prompt", async () => {
			const out = await evalVal("window.__cdpGuestOut");
			return out.slice(beforeAckLen).includes("\x1b[H");
		});
		await new Promise((r) => setTimeout(r, 150));
	}

	// Drive vi with actual browser keyboard events: `i` -> insert text -> `Escape` -> `:wq` -> `Enter`.
	await sendKey("i", "KeyI", 73, "i");
	await new Promise((r) => setTimeout(r, 150));
	await pageCdp.send("Input.insertText", { text: viMarker });
	await new Promise((r) => setTimeout(r, 150));
	await sendKey("Escape", "Escape", 27);
	await new Promise((r) => setTimeout(r, 150));
	await pageCdp.send("Input.insertText", { text: ":wq" });
	await new Promise((r) => setTimeout(r, 150));
	await sendEnter();

	await waitUntil("VI_EXIT=0", async () => /^VI_EXIT=0\r?$/m.test(await evalVal("window.__cdpGuestOut")));
	const viInputTrace = (await evalVal("window.__cdpGuestIn")).slice(inBeforeViLen);

	// Read back saved file using printf placeholders so echoed input never contains `VI_READBACK=`.
	await sendLine('IFS= read -r vline < /tmp/vi_test.txt; printf "%s=%s\\n" VI_READBACK "$vline"');
	await waitUntil("VI_READBACK exact match", async () => {
		const out = await evalVal("window.__cdpGuestOut");
		return new RegExp(`^VI_READBACK=${viMarker}\\r?$`, "m").test(out);
	});

	if (isInteractive) {
		await sendLine('test -d /var/tmp/vi.recover && test -k /var/tmp/vi.recover; printf "%s=%s\\n" RECDIR "$?"');
		await waitUntil("RECDIR", async () => /^RECDIR=\d+\r?$/m.test(await evalVal("window.__cdpGuestOut")));
	}

	// 5. Clean init-driven poweroff (graceful SIGTERM pass + PID 1 SIGUSR2).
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
	const userAgent = await evalVal("navigator.userAgent");

	const bootPaths = httpRequests.map((r) => r.path);
	const httpErrors = httpRequests.filter((r) => r.status >= 400);
	const anyOmittedRequested = bootPaths.some((p) => /syntaxes|math/i.test(p));
	const anyLegacyRequested = bootPaths.some((p) =>
		(p.includes("boot.json") && !p.includes("candidate-boot.json")) ||
		p.includes("unkernel.wasm") ||
		p.includes("/js/web.ts")
	);

	const checks = {
		initial_stty_size_valid: initialStty.rows > 0 && initialStty.cols > 0,
		browser_viewport_resized: resizedViewport.width === 800 && resizedViewport.height === 480 && resizedViewport.width < initialViewport.width && resizedViewport.height < initialViewport.height,
		guest_stty_size_updated_after_resize: resizedStty.rows > 0 && resizedStty.cols > 0 && resizedStty.rows < initialStty.rows && resizedStty.cols < initialStty.cols,
		tmpfs_mounted: /^TMPFS_MOUNT=0\r?$/m.test(guestOut),
		...(isInteractive ? {
			vi_made_sticky_recovery_dir: /^RECDIR=0\r?$/m.test(guestOut),
			no_missing_vi_recover_error: !viDevRootGaps.missing_var_tmp_vi_recover,
		} : {}),
		vi_exited_cleanly: /^VI_EXIT=0\r?$/m.test(guestOut),
		vi_file_readback_exact: new RegExp(`^VI_READBACK=${viMarker}\\r?$`, "m").test(guestOut),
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
		runner: isInteractive ? "chromium-nsh-interactive-ui-resize-vi" : "chromium-nsh-dev-ui-resize-vi",
		profile,
		release_compliance_gate: "fail_closed_not_passed",
		root_closure_gate: rootGateLabel,
		note: isInteractive
			? "Browser NSH Terminal resize (stty size) + vi save/readback + /var/tmp/vi.recover verification on clean candidate kernel + licensed interactive root; C-locale/iconv and user-id-0 recovery warnings remain explicitly disclosed."
			: "Browser NSH Terminal resize (stty size) + vi save/readback verification on clean candidate kernel + separate dev-only root-dev.tar (/tmp mounted only); not a release license pass.",
		user_agent: userAgent,
		served_via: servedVia,
		bundle_root: bundleRoot,
		host_contract_sha256: hostContractSha256,
		launch_parameters: launchParameters,
		wasm_sha256: verified.wasmSha256,
		initrd_path: initrdPath,
		initrd_sha256: verified.initrdSha256,
		elapsed_ms: elapsedMs,
		shutdown_ms: shutdownMs,
		http_request_count: httpRequests.length,
		initial_viewport: initialViewport,
		resized_viewport: resizedViewport,
		initial_stty: initialStty,
		resized_stty: resizedStty,
		vi_marker: viMarker,
		vi_dev_root_gaps: viDevRootGaps,
		vi_runtime_disclosures: viDevRootGaps,
		vi_input_trace: viInputTrace,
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
		profile: report.profile,
		served_via: report.served_via,
		bundle_root: report.bundle_root,
		host_contract_sha256: report.host_contract_sha256,
		report_path: outJson,
		wasm_sha256: report.wasm_sha256,
		initrd_sha256: report.initrd_sha256,
		elapsed_ms: report.elapsed_ms,
		shutdown_ms: report.shutdown_ms,
		http_request_count: report.http_request_count,
		initial_viewport: report.initial_viewport,
		resized_viewport: report.resized_viewport,
		initial_stty: report.initial_stty,
		resized_stty: report.resized_stty,
		vi_marker: report.vi_marker,
		vi_dev_root_gaps: report.vi_dev_root_gaps,
		checks: report.checks,
		passed: report.passed,
	}, null, 2));

	if (!passed) {
		console.error("\n--- NSH DOM TEXT ---\n" + finalDomText);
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
