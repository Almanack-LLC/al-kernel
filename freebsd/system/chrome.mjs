// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The development server and headless Chrome of the system disk's browser
// tests. The image is served by ranges as unkernel serves a distro image
// (web/server/range.ts). Not the bundle's server; but with `bundle` everything
// it serves is a file of the bundle, except the test's own page and probe.mjs.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";

import { distroReply } from "../../web/server/range.ts";
import { attachWispRelay } from "../kernel/wisp_relay.mjs";

const HERE = import.meta.dirname, JS = path.resolve(HERE, "../../js");
const CHROME = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const ISOLATED = { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp", "cache-control": "no-cache" };

/** Fail unless `file` has this SHA-256. */
export async function checkImage(file, sha256) {
	const hash = createHash("sha256");
	for await (const c of createReadStream(file, { highWaterMark: 1 << 20 })) hash.update(c);
	const got = hash.digest("hex");
	if (got !== sha256) throw new Error(`${file} is ${got}, not ${sha256}`);
}

/** The URL of a sparse image with this SHA-256 (openRootDisk() reads the hash from it). */
export const imageUrl = (sha256) => `/system/fbsd-${sha256.slice(0, 16)}.kwsparse`;

/** What the tests take from the bundle in `dir`, whose disk must be the one its manifest names. */
export async function openBundle(dir) {
	const { system } = JSON.parse(readFileSync(path.join(dir, "manifest.json"), "utf8"));
	const image = path.join(dir, system.file);
	await checkImage(image, system.sha256);
	return { bundle: path.resolve(dir), wasm: readFileSync(path.join(dir, "kernel32.wasm")), image, sha256: system.sha256 };
}

/** A page that runs `body` (a module's text) and posts what it returns, or { error }, to /report. */
const page = (body) => `<!doctype html><meta charset="utf-8"><title>FreeBSD system disk</title>
<script type="module">
import { Kernel } from "/js/core/kernel.ts";
import { fetchRoutes } from "/js/core/net-fetch.ts";
import { wispBackend } from "/js/core/net-wisp.ts";
import { NetStack } from "/js/core/net.ts";
import { FullSync } from "/js/fbsd/full-sync.mjs";
import { openRootDisk } from "/js/fbsd/root-disk.mjs";
import { FbsdTtyHost } from "/js/fbsd/tty-host.mjs";
import { probe } from "/js/fbsd/probe.mjs";
const host = { Kernel, NetStack, fetchRoutes, FbsdTtyHost };
const post = (path, body) => fetch(path, { method: "POST", body: JSON.stringify(body) });
const run = async () => {
${body}
};
run().catch((e) => ({ error: String(e?.stack ?? e) })).then((r) => post("/report", { user_agent: navigator.userAgent, ...r }));
</script>`;

const FBSD = {
	"/js/fbsd/full-sync.mjs": path.join(HERE, "../kernel/fbsd_full_sync.mjs"),
	"/js/fbsd/root-disk.mjs": path.join(HERE, "root_disk.mjs"),
	"/js/fbsd/sparse-base.mjs": path.join(HERE, "sparse_base.mjs"),
	"/js/fbsd/tty-host.mjs": path.join(HERE, "../kernel/fbsd_tty_host.mjs"),
	"/js/fbsd/probe.mjs": path.join(HERE, "probe.mjs"),
};

const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".wasm": "application/wasm", ".css": "text/css; charset=utf-8", ".json": "application/json", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".png": "image/png" };

/**
 * Serve `wasm` and `images` (URL: file). run() opens a page in a Chrome of its own and waits for its report.
 * With `bundle` (its directory) the scripts are the bundle's own, else this repository's.
 * `app` {dir, conf} is the packaged NSH page (serve.mjs) and its candidate-boot.json: it is then at /nsh/.
 */
export async function serve({ wasm, images, app, bundle, port = 0 }) {
	const stats = { sent: 0, sentAtPrompt: null, requests: 0 };
	let html = "", report = null;
	const answer = async (req, res) => {
		const url = path.posix.normalize(new URL(req.url, "http://127.0.0.1").pathname);
		const reply = (type, body) => res.writeHead(200, { ...ISOLATED, "content-type": type }).end(body);
		const script = (file) => reply("text/javascript; charset=utf-8", file.endsWith(".ts") ? stripTypeScriptTypes(readFileSync(file, "utf8"), { mode: "strip" }) : readFileSync(file));
		if (req.method === "POST") {
			const parts = [];
			for await (const c of req) parts.push(c);
			reply("text/plain", "ok");
			if (url === "/prompt") stats.sentAtPrompt = stats.sent;
			else if (url === "/report") report?.resolve(JSON.parse(Buffer.concat(parts)));
		} else if (app && url === "/") res.writeHead(302, { location: "/nsh/" }).end();
		else if (app && url === "/candidate-boot.json") reply(MIME[".json"], JSON.stringify(app.conf));
		else if (app && url.startsWith("/nsh/")) {
			const file = path.join(app.dir, url === "/nsh/" ? "index.html" : url.slice(5));
			if (!existsSync(file)) return res.writeHead(404).end();
			reply(MIME[path.extname(file)] ?? "application/octet-stream", readFileSync(file));
		} else if (url === "/") reply("text/html; charset=utf-8", html);
		else if (url === "/kernel32.wasm") reply("application/wasm", wasm);
		else if (bundle && url.startsWith("/js/") && url !== "/js/fbsd/probe.mjs") script(path.join(bundle, url));
		else if (FBSD[url]) script(FBSD[url]);
		else if (images[url]) {
			// It answers for the suffixes of whole images only.
			const r = distroReply(images[url], path.posix.basename(url, ".kwsparse") + ".ufs", req.method, (h) => req.headers[h]);
			res.writeHead(r.status, r.headers);
			if (typeof r.body !== "object") return res.end(r.body);
			stats.requests++;
			createReadStream(r.body.file, { start: r.body.start, end: r.body.end }).on("data", (c) => { stats.sent += c.length; }).on("error", () => res.destroy()).pipe(res);
		} else if (/^\/js\/(core|web)\/[\w-]+\.ts$/.test(url)) script(path.join(JS, url.slice(4)));
		else res.writeHead(404).end();
	};
	// A bad address or a missing file fails that request, not the server.
	const server = createServer((req, res) => answer(req, res).catch((e) => {
		if (res.headersSent) return res.destroy();
		res.writeHead(e.code === "ERR_INVALID_URL" ? 400 : e.code === "ENOENT" || e.code === "EISDIR" ? 404 : 500).end();
	}));
	const relay = attachWispRelay(server);	// the page's way out, as the bundle's server has it
	await new Promise((r) => server.listen(port, "127.0.0.1", r));
	return {
		stats, origin: `http://127.0.0.1:${server.address().port}`,
		/** `kill`: end Chrome at once, as a crash does; else let it close its files first. */
		async run(body, { profile, seconds = 600, kill = false }) {
			html = page(body);
			const reported = new Promise((resolve, reject) => { report = { resolve, reject }; });
			const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", `--user-data-dir=${profile}`,
				`http://127.0.0.1:${server.address().port}/`], { stdio: "ignore", detached: true });
			const gone = new Promise((done) => chrome.once("exit", done));
			chrome.once("error", report.reject);
			chrome.once("exit", (code, signal) => report.reject(new Error(`Chrome ended early (${code ?? signal})`)));
			const timer = setTimeout(() => report.reject(new Error(`no report in ${seconds} s`)), seconds * 1000);
			const r = await reported.catch((e) => ({ error: String(e.message) }));
			clearTimeout(timer);
			if (chrome.exitCode === null && chrome.signalCode === null) {
				const signal = (s) => { try { process.kill(-chrome.pid, s); } catch {} };
				signal(kill ? "SIGKILL" : "SIGTERM");
				const force = setTimeout(() => signal("SIGKILL"), 5000);
				await gone;
				clearTimeout(force);
			}
			return r;
		},
		close() {
			relay.close();
			server.close();
			server.closeAllConnections();
		},
	};
}
