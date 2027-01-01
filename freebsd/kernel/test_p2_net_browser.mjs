#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The NSH page's default guest network, as unkernel's page has it: TCP
// through Wisp to the bundle's own relay (bin/wisp_relay.mjs at /wisp/).
// Runs the interactive bundle's or the complete system's bin/serve_browser.mjs, with the
// relay's testHostMap naming one loopback server (net.test.local), in
// headless Chromium, and types into the page:
//   name        `fetch` by name through the relay gets a file
//   big         a 5 MiB download through the relay, its md5 as served
//   pkg         fbsd-pkg still installs sed from the page's /pkg/ (not in the
//               complete system, which has pkg: system/probe_chrome.mjs --pkg)
//   loopback    the gateway's other ports (the host's loopback, by
//               hostLoopback) are refused by the page and never reach the
//               relay; the relay refuses a name the host resolves
//               to loopback (`localhost`, sent by a Node wispBackend with the
//               page's origin: the guest's own localhost is its own);
//               isPublicAddress over a table of addresses
//   private     and 192.168.1.1, a private address
//   origin      a WebSocket to /wisp/ from another origin, or with no
//               Origin, is refused with 403; the page's own gets 101
//   net0        with ?net=0 the same fetch by name fails, and the relay
//               sees no stream
//   ca          netup put the root's CA bundle (/usr/share/certs/cert.pem,
//               the pinned tree's 118 trusted roots) at /etc/ssl/cert.pem,
//               byte for byte, and the page never asked for /certs/. The
//               complete system has them there from its build.
//   clean       no page exception, no HTTP error, no request off the origin
// With --internet it also fetches http://example.com/ through the relay
// (`internet`), https://example.com/ with certificate verification
// (`https`), and https://wrong.host.badssl.com/, which must fail it
// (`https_badhost`).
//
//   node test_p2_net_browser.mjs [--bundle DIR] [--internet] [--out FILE]

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { guestOf } from "./guest_profile.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const getFlag = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : null; };
const bundleRoot = path.resolve(getFlag("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const internet = process.argv.includes("--internet");
const GUEST = guestOf(bundleRoot);
const outJson = path.resolve(getFlag("--out") ?? path.join(HERE, "out/p2/p2_net_browser_result.json"));
const chromeBin = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const deadline = Date.now() + Number(process.env.FBSD_NSH_TIMEOUT_MS ?? (GUEST.system ? 900000 : 300000));

// The loopback server the guest reaches as net.test.local.
const BIG = Buffer.alloc(5 * 1024 * 1024);
for (let i = 0; i < BIG.length; i++) BIG[i] = (i * 2654435761) >>> 24;
const BIG_MD5 = createHash("md5").update(BIG).digest("hex");
const payload = createServer((req, res) => {
	if (req.url === "/hello.txt") return res.end("HELLO-THROUGH-WISP\n");
	if (req.url === "/big.bin") return res.writeHead(200, { "content-length": BIG.length }).end(BIG);
	res.writeHead(404).end();
});
await new Promise((r) => payload.listen(0, "127.0.0.1", r));
const PPORT = payload.address().port;

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p2-net-"));
const httpErrors = [];
const certRequests = [];
const { createBundleServer } = await import(pathToFileURL(path.join(bundleRoot, "bin", "serve_browser.mjs")).href);
const { server, relay } = createBundleServer({
	bundleRoot,
	wisp: { testHostMap: { "net.test.local": "127.0.0.1" } },
	onRequest: (r) => {
		if (r.status >= 400 && r.path !== "/favicon.ico") httpErrors.push(r);
		if (r.path.startsWith("/certs/")) certRequests.push(r.path);
	},
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const SPORT = server.address().port;
const origin = `http://127.0.0.1:${SPORT}`;

const child = spawn(chromeBin, [
	"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
	"--window-size=1280,800", "--remote-debugging-port=0", `--user-data-dir=${path.join(tmpDir, "profile")}`,
	"--enable-features=WebAssemblyJSPromiseIntegration", "about:blank",
], { stdio: ["ignore", "pipe", "pipe"], detached: true });
const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch {} };
let stderrBuf = "";
const wsUrl = new Promise((res, rej) => {
	child.stderr.on("data", (c) => { stderrBuf += c; const m = stderrBuf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); });
	child.once("exit", (code) => rej(new Error(`Chrome exited early (${code})`)));
	setTimeout(() => rej(new Error("no DevTools URL")), 10000).unref();
});

async function cdp(url) {
	const ws = new WebSocket(url);
	await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error("ws error")); });
	let id = 1; const pending = new Map(); const listeners = new Map();
	ws.onclose = () => { for (const p of pending.values()) p.rej(new Error("DevTools connection closed")); pending.clear(); };
	ws.onmessage = (ev) => {
		const m = JSON.parse(String(ev.data));
		if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(m.error.message)) : p.res(m.result); }
		else if (m.method) for (const fn of listeners.get(m.method) ?? []) fn(m.params);
	};
	return {
		send: (method, params = {}) => new Promise((res, rej) => { const i = id++; if (ws.readyState !== WebSocket.OPEN) return rej(new Error("DevTools connection closed")); pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); }),
		on: (method, fn) => { if (!listeners.has(method)) listeners.set(method, []); listeners.get(method).push(fn); },
		close: () => { try { ws.close(); } catch {} },
	};
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const checks = {}, got = {};
const pageExceptions = [], offOrigin = [];
const CON = "FreeBSD console";
let browser, devtools, error = null;
const pages = [];

async function openPage(query) {
	const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
	const page = await cdp(`ws://${devtools}/devtools/page/${targetId}`);
	await page.send("Page.enable");
	await page.send("Runtime.enable");
	await page.send("Network.enable");
	page.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
	page.on("Network.requestWillBeSent", (p) => { const u = p.request?.url ?? ""; if (!u.startsWith(origin) && !u.startsWith("data:") && !u.startsWith("blob:") && u !== "about:blank") offOrigin.push(u); });
	page.on("Network.webSocketCreated", (p) => { if (!String(p.url).startsWith(`ws://127.0.0.1:${SPORT}/`)) offOrigin.push(p.url); });
	const ev = async (expression) => {
		const r = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
		if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
		return r.result?.value;
	};
	const text = (label) => ev(`(() => {
		const i = document.querySelector('input[aria-label=${JSON.stringify(label)}]');
		const rows = i && i.parentElement && i.parentElement.parentElement && i.parentElement.parentElement.children[0];
		return rows ? [...rows.children].map((c) => [c.getBoundingClientRect().top, c.textContent]).sort((x, y) => x[0] - y[0]).map((r) => r[1]).join("\\n").replace(/\\s+$/, "") : null;
	})()`);
	const waitFor = async (what, pred, ms = 30000) => {
		const end = Math.min(deadline, Date.now() + ms);
		while (Date.now() < end) { const v = await pred(); if (v) return v; await sleep(60); }
		throw new Error(`timed out: ${what}`);
	};
	const waitText = (label, re, ms) => waitFor(`${re} in ${label}`, async () => (await text(label))?.match(re), ms);
	const key = async (k, code, vk) => {
		await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
		await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk });
	};
	const line = async (s) => { if (s) await page.send("Input.insertText", { text: s }); await key("Enter", "Enter", 13); };
	let seq = 0;
	const run = async (cmd, ms = 60000) => {
		const tag = `M${++seq}_`;
		await line(`${cmd}; echo ${tag}$?_`);
		const m = await waitText(CON, new RegExp(`\\n([\\s\\S]*)\\n${tag}(\\d+)_(?:\\n|$)`), ms);
		return { out: m[1], rc: Number(m[2]) };
	};
	await page.send("Page.navigate", { url: `${origin}/nsh/${query}` });
	const p = { page, ev, text, run, targetId };
	p.boot = async () => {
		await waitText(CON, GUEST.ready, GUEST.bootMs);
		await line(GUEST.start);
		await waitText(CON, /\n#(?:\n\[\s*\d+\.\d+\] [^\n]*)*$/, 60000);
	};
	p.halt = async () => {
		await line(GUEST.halt);
		await waitFor("halt status", async () => /exited: halt \(code 0\)/.test(await ev("document.body.innerText")), GUEST.haltMs);
	};
	p.close = async () => { page.close(); await browser.send("Target.closeTarget", { targetId }); };
	pages.push(p);
	return p;
}

/** The status of a WebSocket upgrade to /wisp/ with these headers. */
function upgradeStatus(headers) {
	return new Promise((resolve) => {
		const req = request({ host: "127.0.0.1", port: SPORT, path: "/wisp/", headers: {
			connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13",
			"sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==", ...headers,
		} });
		req.on("upgrade", (res, socket) => { socket.destroy(); resolve(res.statusCode); });
		req.on("response", (res) => { res.resume(); resolve(res.statusCode); });
		req.on("error", (e) => resolve(String(e.code ?? e)));
		req.end();
	});
}

try {
	devtools = (await wsUrl).match(/^ws:\/\/([^/]+)/)[1];
	browser = await cdp(await wsUrl);

	const a = await openPage("");
	await a.boot();
	const NAME = `http://net.test.local:${PPORT}`;
	const hello = await a.run(`fetch -T 20 -q -o - ${NAME}/hello.txt`);
	got.name = { rc: hello.rc, out: hello.out.slice(-200) };
	checks.name = hello.rc === 0 && /HELLO-THROUGH-WISP/.test(hello.out);

	const t0 = Date.now();
	const big = await a.run(`fetch -T 60 -q -o "$HOME/big.bin" ${NAME}/big.bin && md5 -q "$HOME/big.bin"; rm -f "$HOME/big.bin"`, 180000);
	got.big = { rc: big.rc, ms: Date.now() - t0, md5: big.out.trim().split("\n").pop(), want: BIG_MD5 };
	checks.big = big.rc === 0 && got.big.md5 === BIG_MD5;

	if (!GUEST.system) {
		const pkg = await a.run("fbsd-pkg install sed >/dev/null && [ -x /data/usr/local/bin/sed ] && echo PKG_OK", 120000);
		got.pkg = { rc: pkg.rc, out: pkg.out.slice(-300) };
		checks.pkg = /PKG_OK/.test(pkg.out);
	}

	const streamsAtLo = relay.stats.streams;
	// The gateway's other ports are the host's loopback (hostLoopback): refused by the page.
	const lo = await a.run(`fetch -T 10 -q -o - http://10.0.2.2:${PPORT}/hello.txt`);
	const guestBlocked = relay.stats.streams - streamsAtLo;
	// A name the host resolves to loopback, from a Node client with the page's origin.
	const { wispBackend } = await import(pathToFileURL(path.join(HERE, "../../js/core/net-wisp.ts")).href);
	const nb = wispBackend(`ws://127.0.0.1:${SPORT}/wisp/`, { headers: { Origin: origin } });
	const viaNode = (host) => new Promise((resolve) => {
		let data = "";
		nb.connect({ host, port: PPORT }, {
			onConnect() {}, onEnd() {}, onDrain() {},
			onData: (u8) => { data += Buffer.from(u8).toString(); },
			onClose: (err) => resolve({ data, err: err ? String(err.code ?? err.message) : null }),
		}).write?.(new TextEncoder().encode(`GET /hello.txt HTTP/1.0\r\nHost: x\r\n\r\n`));
	});
	const [nodeLocal] = await nb.lookup("localhost");
	const nodeMapped = await nb.lookup("net.test.local");
	const nLo = await viaNode(nodeLocal);
	const nOk = await viaNode(nodeMapped[0]);
	// The same loopback, spelled as an IPv6 address, as a "name" the relay gets.
	const nSpelled = await viaNode((await nb.lookup("0::ffff:7f00:1"))[0]);
	nb.close();
	const { isPublicAddress } = await import(pathToFileURL(path.join(bundleRoot, "bin", "wisp_relay.mjs")).href);
	const table = { "127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "198.18.0.5": false, "::1": false, "::ffff:127.0.0.1": false,
		"0::ffff:7f00:1": false, "::127.0.0.1": false, "fd00::1": false, "fe80::1": false, "::ffff:7f00:1": false, "::ffff:8.8.8.8": true, "64:ff9b::a00:1": false, "8.8.8.8": true, "93.184.215.14": true, "2606:4700:4700::1111": true };
	const tableBad = Object.entries(table).filter(([ip, want]) => isPublicAddress(ip) !== want).map(([ip]) => ip);
	got.loopback = { gateway_rc: lo.rc, gateway_hello: /HELLO-THROUGH-WISP/.test(lo.out.split(`10.0.2.2:${PPORT}`).pop()), gateway_relay_streams: guestBlocked, node_localhost: { data: nLo.data.length, err: nLo.err },
		node_spelled: { data: nSpelled.data.length, err: nSpelled.err }, node_mapped: { hello: /HELLO-THROUGH-WISP/.test(nOk.data) }, table_mismatches: tableBad };
	checks.loopback = lo.rc !== 0 && !got.loopback.gateway_hello && guestBlocked === 0 && nLo.data.length === 0 && nLo.err !== null && nSpelled.data.length === 0 && nSpelled.err !== null && got.loopback.node_mapped.hello && tableBad.length === 0;

	const ca = await a.run(`n=0; while IFS= read -r l; do case "$l" in "-----BEGIN CERTIFICATE-----") n=$((n+1));; esac; done < /etc/ssl/cert.pem; echo "CERTS=$n"; sha256 -q /etc/ssl/cert.pem${GUEST.system ? "" : " /usr/share/certs/cert.pem"}`);
	const caSums = ca.out.trim().split("\n").slice(-2);
	got.ca = { certs: Number((ca.out.match(/\nCERTS=(\d+)/) ?? [])[1] ?? -1), sha256: caSums, cert_requests: certRequests };
	checks.ca = got.ca.certs === 118 && /^[0-9a-f]{64}$/.test(caSums.at(-1)) && (GUEST.system || caSums.length === 2 && caSums[0] === caSums[1]) && certRequests.length === 0;

	const blockedMid = relay.stats.blocked;
	const pv = await a.run("fetch -T 10 -q -o /dev/null http://192.168.1.1/");
	got.private = { rc: pv.rc, blocked: relay.stats.blocked - blockedMid };
	checks.private = pv.rc !== 0 && got.private.blocked >= 1;

	if (internet) {
		const t1 = Date.now();
		// The root has no grep: the shell matches the page.
		const ex = await a.run(`fetch -T 20 -q -o "$HOME/ex.html" http://example.com/ && while IFS= read -r l; do case "$l" in *"Example Domain"*) echo EXAMPLE_OK; break;; esac; done < "$HOME/ex.html"`, 60000);
		got.internet = { rc: ex.rc, ms: Date.now() - t1, out: ex.out.split("http://example.com/").pop().slice(-300) };
		checks.internet = /\nEXAMPLE_OK$/.test(ex.out);
		const hs = await a.run(`fetch -T 20 -q -o "$HOME/ex2.html" https://example.com/ && while IFS= read -r l; do case "$l" in *"Example Domain"*) echo HTTPS_OK; break;; esac; done < "$HOME/ex2.html"; rm -f "$HOME/ex.html" "$HOME/ex2.html"`, 60000);
		got.https = { rc: hs.rc, out: hs.out.split("https://example.com/").pop().slice(-300) };
		checks.https = /\nHTTPS_OK$/.test(hs.out);
		const bad = await a.run(`fetch -T 20 -q -o /dev/null https://wrong.host.badssl.com/`, 60000);
		got.https_badhost = { rc: bad.rc, out: bad.out.split("https://wrong.host.badssl.com/").pop().slice(-300) };
		checks.https_badhost = bad.rc !== 0 && /Authentication error/.test(bad.out);
	}
	got.relay_stats = { ...relay.stats };
	await a.halt();
	await a.close();

	got.origin = {
		other: await upgradeStatus({ origin: "http://evil.example", host: `127.0.0.1:${SPORT}` }),
		none: await upgradeStatus({ host: `127.0.0.1:${SPORT}` }),
		self: await upgradeStatus({ origin: origin, host: `127.0.0.1:${SPORT}` }),
	};
	checks.origin = got.origin.other === 403 && got.origin.none === 403 && got.origin.self === 101;

	const streamsBefore = relay.stats.streams, socketsBefore = relay.stats.sockets;
	const b = await openPage("?net=0");
	await b.boot();
	const off = await b.run(`fetch -T 10 -q -o - ${NAME}/hello.txt`);
	got.net0 = { rc: off.rc, streams: relay.stats.streams - streamsBefore, sockets: relay.stats.sockets - socketsBefore };
	checks.net0 = off.rc !== 0 && !/HELLO-THROUGH-WISP/.test(off.out) && got.net0.streams === 0 && got.net0.sockets === 0;
	await b.halt();
	await b.close();
} catch (e) {
	error = String(e?.stack ?? e);
	got.terminals = [];
	for (const p of pages) got.terminals.push(await p.text(CON).then((t) => t?.slice(-900), () => null));
}
got.page_exceptions = pageExceptions;
got.http_errors = httpErrors;
got.off_origin_requests = offOrigin;
checks.clean = pageExceptions.length === 0 && httpErrors.length === 0 && offOrigin.length === 0;
const names = ["name", "big", ...(GUEST.system ? [] : ["pkg"]), "loopback", "ca", "private", "origin", "net0", "clean", ...(internet ? ["internet", "https", "https_badhost"] : [])];
for (const n of names) checks[n] = checks[n] === true;
const report = {
	test: "p2_net_browser",
	date: new Date().toISOString(),
	bundle: bundleRoot,
	internet,
	not_applicable: GUEST.system ? ["pkg"] : [],
	checks,
	got,
	error,
	passed: !error && names.every((n) => checks[n]),
};
mkdirSync(path.dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
for (const p of pages) p.page.close();
browser?.close();
killGroup("SIGKILL");
await new Promise((r) => { if (child.exitCode !== null || child.signalCode !== null) r(); else { child.once("exit", r); setTimeout(r, 5000).unref(); } });
relay?.close();
server.closeAllConnections?.();
server.close();
payload.close();
rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
process.exit(report.passed ? 0 : 1);
