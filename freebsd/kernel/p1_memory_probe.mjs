#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P1 tracked generator (F3): Experimental NON-RELEASE memory-floor boot probe
// (e.g. 192 MiB and 128 MiB) against release-candidate bundles.
//
// - NEVER modifies approved host_contract.json, PIN.json, or either bundle.
// - Records its own `generator_sha256`, exact `cmdline`, actual
//   `WebAssembly.Memory` bytes, FreeBSD guest RAM markers, and explicit
//   `experimental: true`, `release_approved: false`.
//
// Usage:
//   node freebsd/kernel/p1_memory_probe.mjs [--mems 192,128] [--boots 2] [--out PATH]

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const HERE = path.dirname(SELF);
const REPO = path.resolve(HERE, "../..");
const CHROME_BIN = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

function getArg(flag) {
	const idx = process.argv.indexOf(flag);
	return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
}

const OUT_JSON = path.resolve(getArg("--out") ?? path.join(HERE, "out/p1/p1_memory_floor_probe.json"));
const MEM_SIZES_MIB = (getArg("--mems") ?? "192,128").split(",").map((s) => Number(s.trim())).filter((n) => n > 0);
const BOOTS_PER_SETTING = Number(getArg("--boots") ?? 2);
const PROFILES = [
	{ name: "minimal", bundleDir: path.join(HERE, "out/release-candidate") },
	{ name: "interactive", bundleDir: path.join(HERE, "out/release-candidate-interactive") },
];
const SMOKE_CMD = [
	'trap \'printf "%s_%s\\n" TRAP USR1_OK\' USR1; kill -USR1 $$',
	'(echo PIPE_A; echo PIPE_B) | (read x; read y; printf "PIPE_OK=%s+%s\\n" "$x" "$y")',
	'printf "UNAME_S=%s\\nUNAME_M=%s\\n" "$(/usr/bin/uname -s)" "$(/usr/bin/uname -m)"',
	'trap "" TERM; kill -TERM -1; wait; kill -USR2 1',
].join("; ") + "\n";

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function parseGuestRamMarkers(text) {
	const realM = text.match(/real memory\s*=\s*([^\r\n]+)/);
	const availM = text.match(/avail memory\s*=\s*([^\r\n]+)/);
	return {
		real_memory: realM ? realM[1].trim() : null,
		avail_memory: availM ? availM[1].trim() : null,
	};
}

if (process.argv.includes("--node-worker")) {
	const bundleDir = process.argv[process.argv.indexOf("--bundle") + 1];
	const memMiB = Number(process.argv[process.argv.indexOf("--mem") + 1]);
	const { verifySelfContainedBundle } = await import(pathToFileURL(path.join(bundleDir, "bin/verify_bundle.mjs")).href);
	const { Kernel } = await import(pathToFileURL(path.join(bundleDir, "js/core/kernel.ts")).href);
	const verified = verifySelfContainedBundle(bundleDir);
	const cmdline = verified.hostContract.launch_parameters.cmdline;
	const mod = new WebAssembly.Module(verified.wasmBytes);
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	let consoleText = "";
	let sentNl = false;
	let sentCmd = false;
	const t0 = performance.now();
	try {
		const kernel = new Kernel({
			module: mod,
			memoryMiB: memMiB,
			cmdline,
			initrd: new Uint8Array(verified.initrdBytes),
			cpus: 1,
			jit: false,
			write: (chunk) => {
				const s = dec.decode(chunk, { stream: true });
				consoleText += s;
				if (!sentNl && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(consoleText)) {
					sentNl = true;
					setTimeout(() => kernel.sendInput(enc.encode("\n")), 50);
				} else if (sentNl && !sentCmd && /(?:^|\n)# (?=$|\r|\n|\[)/.test(consoleText)) {
					sentCmd = true;
					setTimeout(() => kernel.sendInput(enc.encode(SMOKE_CMD)), 50);
				}
			},
			log: () => {},
		});
		const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), 30000);
		const exitRes = await kernel.boot();
		clearTimeout(timer);
		const elapsedMs = Math.round(performance.now() - t0);
		const actualMemBytes = kernel.memory?.buffer?.byteLength ?? null;
		const checks = {
			actual_wasm_memory_matches_requested: actualMemBytes === memMiB * 1024 * 1024,
			banner_present: /FreeBSD 16\.0-CURRENT UNKERNEL_SLICE arm64/.test(consoleText),
			tarfs_root_mounted: /Trying to mount root from tarfs:\/dev\/md0/.test(consoleText),
			sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK\r?$/m.test(consoleText),
			forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B\r?$/m.test(consoleText),
			uname_s_freebsd: /^UNAME_S=FreeBSD\r?$/m.test(consoleText),
			uname_m_arm64: /^UNAME_M=arm64\r?$/m.test(consoleText),
			no_guest_udf_fault: !/armuser: guest fault/.test(consoleText),
			clean_poweroff_halt: exitRes.kind === "halt" && exitRes.code === 0,
		};
		console.log(JSON.stringify({
			passed: Object.values(checks).every(Boolean),
			cmdline,
			elapsed_ms: elapsedMs,
			requested_memory_mib: memMiB,
			actual_wasm_memory_bytes: actualMemBytes,
			guest_ram_markers: parseGuestRamMarkers(consoleText),
			os_peak_rss_bytes: process.resourceUsage().maxRSS * 1024,
			exit: { kind: exitRes.kind, code: exitRes.code, reason: exitRes.reason },
			checks,
		}));
	} catch (err) {
		console.log(JSON.stringify({
			passed: false,
			cmdline,
			elapsed_ms: Math.round(performance.now() - t0),
			requested_memory_mib: memMiB,
			error: String(err?.stack || err),
			guest_ram_markers: parseGuestRamMarkers(consoleText),
		}));
	}
	process.exit(0);
}

async function runNodeBoot(bundleDir, memMiB) {
	return new Promise((resolve) => {
		const child = spawn(process.execPath, [SELF, "--node-worker", "--bundle", bundleDir, "--mem", String(memMiB)], {
			cwd: REPO,
			stdio: ["ignore", "pipe", "pipe"],
		});
		let out = "", err = "";
		child.stdout.on("data", (d) => { out += d.toString("utf8"); });
		child.stderr.on("data", (d) => { err += d.toString("utf8"); });
		child.once("exit", (code) => {
			try { resolve(JSON.parse(out.trim())); } catch { resolve({ passed: false, requested_memory_mib: memMiB, exit_code: code, error: `${out.slice(-300)} ${err.slice(-300)}` }); }
		});
	});
}

const MIME = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".mjs": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".wasm": "application/wasm", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".ttf": "font/ttf", ".bin": "application/octet-stream" };

class CdpClient {
	constructor(ws) {
		this.ws = ws; this.nextId = 1; this.pending = new Map();
		ws.addEventListener("message", (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id && this.pending.has(msg.id)) {
				const p = this.pending.get(msg.id); this.pending.delete(msg.id);
				if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else p.resolve(msg.result);
			}
		});
	}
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

async function runBrowserBoot(bundleDir, memMiB) {
	const { verifySelfContainedBundle } = await import(pathToFileURL(path.join(bundleDir, "bin/verify_bundle.mjs")).href);
	const { resolveAuditedJsFile } = await import(pathToFileURL(path.join(bundleDir, "bin/host_allowlist.mjs")).href);
	const verified = verifySelfContainedBundle(bundleDir);
	const cmdline = verified.hostContract.launch_parameters.cmdline;
	const nshRoot = realpathSync(path.join(bundleDir, "nsh"));
	const expBootJson = JSON.stringify({
		schema: verified.manifest.schema,
		policy: verified.manifest.policy,
		experimental: true,
		release_approved: false,
		release_compliance_gate: "experimental_non_release_memory_probe",
		cmdline,
		memoryMiB: memMiB,
		kernel: { file: "/kernel32.wasm", bytes: verified.wasmBytes.length, sha256: verified.wasmSha256 },
		initrd: { file: "/initrd.tar", bytes: verified.initrdBytes.length, sha256: verified.initrdSha256 },
	});
	const httpErrors = [];
	const server = createServer((req, res) => {
		const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
		const finish = (status, body, ct = "text/plain; charset=utf-8") => {
			if (status >= 400) httpErrors.push({ path: p, status });
			res.writeHead(status, { "content-type": ct, "cache-control": "no-store" });
			res.end(body);
		};
		if (p === "/favicon.ico") { res.writeHead(204); res.end(); return; }
		if (p === "/candidate-boot.json") return finish(200, expBootJson, "application/json; charset=utf-8");
		if (p === "/kernel32.wasm") return finish(200, verified.wasmBytes, "application/wasm");
		if (p === "/initrd.tar") return finish(200, verified.initrdBytes, "application/octet-stream");
		if (p.startsWith("/js/")) {
			const r = resolveAuditedJsFile(bundleDir, p);
			return r ? finish(200, stripTypeScriptTypes(r.source, { mode: "strip" }), "application/javascript; charset=utf-8") : finish(403, "Forbidden");
		}
		if (p === "/" || p === "/nsh" || p === "/nsh/" || p.startsWith("/nsh/")) {
			if (p === "/" || p === "/nsh") { res.writeHead(302, { location: "/nsh/" }); res.end(); return; }
			const rel = p === "/nsh/" ? "index.html" : p.slice("/nsh/".length);
			const full = path.join(nshRoot, rel);
			if (!existsSync(full)) return finish(404, "Not found");
			const st = lstatSync(full);
			if (st.isSymbolicLink() || !st.isFile()) return finish(403, "Forbidden");
			const realFull = realpathSync(full);
			if (!realFull.startsWith(nshRoot + path.sep)) return finish(403, "Forbidden");
			return finish(200, readFileSync(realFull), MIME[path.extname(realFull).toLowerCase()] ?? "application/octet-stream");
		}
		return finish(404, "Not found");
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address();
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), `fbsd-p1-mem-${memMiB}-`));
	const child = spawn(CHROME_BIN, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--window-size=1280,800", "--remote-debugging-port=0", `--user-data-dir=${path.join(tmpDir, "profile")}`, "--enable-features=WebAssemblyJSPromiseIntegration", "about:blank"], { stdio: ["ignore", "pipe", "pipe"], detached: true });
	const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} try { child.kill(sig); } catch {} };
	let wsRes, wsRej, stderrBuf = "";
	const wsProm = new Promise((res, rej) => { wsRes = res; wsRej = rej; });
	child.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/); if (m) wsRes(m[1]); });
	child.once("error", wsRej);
	child.once("exit", (c, s) => wsRej(new Error(`Chrome exited early (${c}/${s})`)));

	let browserCdp, pageCdp;
	const t0 = performance.now();
	try {
		const wsUrl = await wsProm;
		browserCdp = await connectWs(wsUrl);
		const { targetId } = await browserCdp.send("Target.createTarget", { url: "about:blank" });
		pageCdp = await connectWs(`ws://${new URL(wsUrl).host}/devtools/page/${targetId}`);
		await pageCdp.send("Page.enable");
		await pageCdp.send("Runtime.enable");
		await pageCdp.send("Page.addScriptToEvaluateOnNewDocument", {
			source: `window.__p1WasmMemBytes = []; const OrigMem = WebAssembly.Memory; WebAssembly.Memory = function(d){ const m = new OrigMem(d); window.__p1WasmMemBytes.push(m.buffer.byteLength); return m; }; WebAssembly.Memory.prototype = OrigMem.prototype;`,
		});
		const evalVal = async (expr) => (await pageCdp.send("Runtime.evaluate", { expression: expr, returnByValue: true })).result?.value;
		const deadline = Date.now() + 35000;
		const waitUntil = async (label, fn) => {
			while (Date.now() < deadline) { const v = await fn(); if (v) return v; await new Promise((r) => setTimeout(r, 40)); }
			throw new Error(`Timeout waiting for ${label}`);
		};
		const sendEnter = async () => {
			await pageCdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
			await pageCdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
		};
		await pageCdp.send("Page.navigate", { url: `http://127.0.0.1:${port}/nsh/` });
		await waitUntil("init prompt", async () => /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(await evalVal("document.body?.innerText || ''")));
		await new Promise((r) => setTimeout(r, 150));
		await sendEnter();
		await waitUntil("shell prompt", async () => /^#\s*$/m.test(await evalVal("document.body?.innerText || ''")));
		await pageCdp.send("Input.insertText", { text: SMOKE_CMD.trimEnd() });
		await sendEnter();
		const finalDom = await waitUntil("clean halt", async () => {
			const t = await evalVal("document.body?.innerText || ''");
			return t.includes("exited: halt (code 0)") ? t : null;
		});
		const memList = await evalVal("window.__p1WasmMemBytes") || [];
		const kernelMemBytes = memList.find((b) => b === memMiB * 1024 * 1024) ?? Math.max(0, ...memList);
		const checks = {
			actual_wasm_memory_matches_requested: kernelMemBytes === memMiB * 1024 * 1024,
			banner_present: /FreeBSD 16\.0-CURRENT UNKERNEL_SLICE arm64/.test(finalDom),
			sh_trap_kill_sigusr1_ok: /^TRAP_USR1_OK$/m.test(finalDom),
			forked_pipeline_ok: /^PIPE_OK=PIPE_A\+PIPE_B$/m.test(finalDom),
			uname_s_freebsd: /^UNAME_S=FreeBSD$/m.test(finalDom),
			uname_m_arm64: /^UNAME_M=arm64$/m.test(finalDom),
			no_guest_udf_fault: !/armuser: guest fault/.test(finalDom),
			nsh_ui_clean_halt_exit_0: finalDom.includes("exited: halt (code 0)"),
			zero_http_errors: httpErrors.length === 0,
		};
		return { passed: Object.values(checks).every(Boolean), cmdline, elapsed_ms: Math.round(performance.now() - t0), requested_memory_mib: memMiB, actual_wasm_memory_bytes: kernelMemBytes, all_wasm_memories_bytes: memList, guest_ram_markers: parseGuestRamMarkers(finalDom), checks };
	} catch (err) {
		return { passed: false, cmdline, elapsed_ms: Math.round(performance.now() - t0), requested_memory_mib: memMiB, error: String(err?.message || err) };
	} finally {
		pageCdp?.close(); browserCdp?.close(); killGroup("SIGTERM");
		await new Promise((r) => { const k = setTimeout(() => { killGroup("SIGKILL"); r(); }, 800); k.unref(); child.once("exit", () => { clearTimeout(k); r(); }); });
		try { child.stdout?.destroy(); child.stderr?.destroy(); child.unref(); } catch {}
		server.closeAllConnections();
		await new Promise((r) => { const k = setTimeout(r, 400); k.unref(); server.close(() => { clearTimeout(k); r(); }); });
		try { rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch {}
	}
}

const generatorSha = sha256Hex(readFileSync(SELF));
const results = [];
for (const prof of PROFILES) {
	const wasmSha = sha256Hex(readFileSync(path.join(prof.bundleDir, "kernel32.wasm")));
	const initrdSha = sha256Hex(readFileSync(path.join(prof.bundleDir, "initrd.tar")));
	for (const memMiB of MEM_SIZES_MIB) {
		for (let i = 1; i <= BOOTS_PER_SETTING; i++) {
			const nr = await runNodeBoot(prof.bundleDir, memMiB);
			results.push({ profile: prof.name, host: "node24", memory_mib: memMiB, boot_index: i, wasm_sha256: wasmSha, initrd_sha256: initrdSha, ...nr });
		}
		for (let i = 1; i <= BOOTS_PER_SETTING; i++) {
			const br = await runBrowserBoot(prof.bundleDir, memMiB);
			results.push({ profile: prof.name, host: "chromium_nsh", memory_mib: memMiB, boot_index: i, wasm_sha256: wasmSha, initrd_sha256: initrdSha, ...br });
		}
	}
}

mkdirSync(path.dirname(OUT_JSON), { recursive: true });
const report = {
	experiment: "p1_experimental_memory_floor_probe",
	experimental: true,
	release_approved: false,
	generator: path.relative(REPO, SELF),
	generator_sha256: generatorSha,
	non_release_scope: "Experimental memory-floor boot probes; delivered host_contract.json (tested_profile: 256 MiB) is NOT modified.",
	node_version: process.version,
	recorded_at: new Date().toISOString(),
	boots_total: results.length,
	boots_passed: results.filter((r) => r.passed).length,
	boots_failed: results.filter((r) => !r.passed).length,
	results,
};
writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ out_json: OUT_JSON, generator_sha256: generatorSha, boots_total: report.boots_total, boots_passed: report.boots_passed, boots_failed: report.boots_failed }, null, 2));
