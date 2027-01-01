// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The bundle's server (bin/serve_browser.mjs) goes on whatever it is sent. Any web
// page can make a browser send these, so a request that stops the server is a
// defect also where it is refused. With and without --no-net, each request plain
// and as an upgrade, from another origin:
//
//   targets      request targets that are no URL get 400, the others their answer
//   reset        a client that resets its connection right after an upgrade
//   spellings    2,000 spellings of one file's address, with more slashes or, for a
//                file system that takes them, other capitals: only the file's own is
//                served, so the server keeps nothing for the others
//   disk         (the complete system) its disk is sent by ranges, the bytes of the
//                file; no other name of it, no other method, nothing past its end
//   alive        after all of them the same process serves the page
//
//   node test_server_requests.mjs --bundle DIR [--out FILE]

import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { parseArgs } from "node:util";

const { values: opt } = parseArgs({ options: { bundle: { type: "string", default: path.join(import.meta.dirname, "out/release-candidate") }, out: { type: "string" } } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TARGETS = { "//": 400, "//[": 400, "http://[": 400, "http://a:b/": 400, "*": 404, "/%zz": 404, "/%00": 404, "/nsh/%2e%2e/%2e%2e/PIN.json": 404, "/nsh/x/..%2f..%2fPIN.json": 403, "/nsh/index.html/": 404, "/js/../PIN.json": 404, [`/${"a".repeat(8000)}`]: 404 };

async function start(args) {
	const probe = net.createServer();
	await new Promise((r) => probe.listen(0, "127.0.0.1", r));
	const port = probe.address().port;
	await new Promise((r) => probe.close(r));
	const child = spawn(process.execPath, [path.join(path.resolve(opt.bundle), "bin/serve_browser.mjs"), "--port", String(port), ...args], { stdio: ["ignore", "pipe", "pipe"] });
	let text = "";
	child.stderr.on("data", (d) => { text += d; });
	child.stdout.on("data", (d) => { text += d; });
	for (const end = Date.now() + 60000; !text.includes("serving http"); await sleep(20)) {
		if (child.exitCode !== null || Date.now() > end) throw new Error(`the server did not start: ${text.slice(-500)}`);
	}
	return { child, port, text: () => text };
}

/** The status of the answer to `target`, or null for a connection closed without one. */
function request(port, target, { upgrade, reset = false }) {
	return new Promise((resolve) => {
		let got = "";
		const s = net.connect(port, "127.0.0.1", () => {
			s.write(`GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: http://another.example\r\n` +
				(upgrade ? "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" : "Accept-Encoding: br\r\nConnection: close\r\n\r\n"),
			() => { if (reset) s.resetAndDestroy(); });
		});
		const status = () => Number(/^HTTP\/1\.1 (\d+)/.exec(got)?.[1]) || null;
		s.on("data", (d) => { got += d.toString("latin1"); if (status()) { s.destroy(); } });
		s.on("error", () => {});
		s.on("close", () => resolve(status()));
		s.setTimeout(5000, () => s.destroy());
	});
}

/** The disk's own answers: what of them is wrong. */
async function askDisk(port, { file, bytes }) {
	const url = `http://127.0.0.1:${port}/${file}`, wrong = [], fd = fs.openSync(path.join(path.resolve(opt.bundle), file), "r");
	const ask = async (what, want, to, init) => { const r = await fetch(to, init), body = Buffer.from(await r.arrayBuffer()); if (r.status !== want) wrong.push(`${what}: ${r.status}, not ${want}`); return { r, body }; };
	for (const [start, end] of [[0, 4095], [1 << 20, (1 << 20) + 262143], [bytes - 100, bytes - 1]]) {
		const { r, body } = await ask(`bytes ${start}-${end}`, 206, url, { headers: { range: `bytes=${start}-${end}` } });
		const own = Buffer.alloc(end - start + 1);
		fs.readSync(fd, own, 0, own.length, start);
		if (!own.equals(body) || r.headers.get("content-range") !== `bytes ${start}-${end}/${bytes}`) wrong.push(`bytes ${start}-${end}: not the file's`);
	}
	fs.closeSync(fd);
	const { r } = await ask("HEAD", 200, url, { method: "HEAD" });
	if (r.headers.get("content-length") !== String(bytes)) wrong.push(`HEAD: ${r.headers.get("content-length")} bytes`);
	await ask("past the end", 416, url, { headers: { range: `bytes=${bytes}-` } });
	await ask("POST", 405, url, { method: "POST" });
	for (const other of [url.toUpperCase().replace("HTTP", "http"), url.replace("/system/", "/system//"), url.replace(/[0-9a-f]{16}/, "0".repeat(16)), url.replace(".kwsparse", ".ufs"), `http://127.0.0.1:${port}/system/`]) await ask(other, 404, other);
	return { ok: wrong.length === 0, wrong };
}

const report = { bundle: path.resolve(opt.bundle), cases: {}, passed: true };
for (const [mode, args] of Object.entries({ net: [], no_net: ["--no-net"] })) {
	let server = await start(args);
	const wrong = [];
	let deaths = 0, n = 0;
	const check = async (what, want, got) => {
		n++;
		await sleep(20);
		if (server.child.exitCode !== null) {
			deaths++;
			wrong.push(`${what}: the server ended, ${/\w*Error[^\n]*/.exec(server.text())?.[0]}`);
			server = await start(args);
		} else if (want !== undefined && got !== want) wrong.push(`${what}: ${got}, not ${want}`);
	};
	for (const [target, want] of Object.entries(TARGETS)) {
		for (const upgrade of [false, true]) {
			const got = await request(server.port, target, { upgrade });
			// The relay refuses every upgrade it does not know with 404.
			await check(`${upgrade ? "upgrade " : ""}${target.slice(0, 40)}`, upgrade && mode === "net" && want !== 400 ? 404 : want, got);
		}
	}
	const targets = { ok: wrong.length === 0, requests: n, deaths, wrong: wrong.splice(0) };
	for (let i = 0; i < 20; i++) {
		await request(server.port, i % 2 ? "/wisp/" : "//", { upgrade: true, reset: true });
		await check("a reset upgrade");
	}
	const reset = { ok: wrong.length === 0, wrong: wrong.splice(0) };
	// A file that the bundle has no compressed copy of: the server compresses and keeps it.
	const nsh = path.join(path.resolve(opt.bundle), "nsh");
	const all = fs.readdirSync(nsh);
	const file = all.find((f) => f.endsWith(".js") && !all.includes(`${f}.br`) && fs.statSync(path.join(nsh, f)).size >= 256);
	if (!file) throw new Error("no file without a compressed copy");
	const served = await request(server.port, `/nsh/${file}`, { upgrade: false });
	let others = 0;
	const capitals = (i) => [...file].map((c) => { if (!/[a-z]/.test(c)) return c; const up = i & 1; i >>= 1; return up ? c.toUpperCase() : c; }).join("");
	for (let i = 1; i <= 1000; i++) {
		for (const t of ["/".repeat(i) + file, capitals(i)]) if (await request(server.port, `/nsh/${t}`, { upgrade: false }) === 200) others++;
	}
	const spellings = { ok: served === 200 && others === 0, file, served, others };
	await check("the spellings");
	const { system } = JSON.parse(fs.readFileSync(path.join(path.resolve(opt.bundle), "manifest.json"), "utf8"));
	const disk = system ? await askDisk(server.port, system) : null;
	const { pid } = server.child;
	const page = await request(server.port, "/nsh/", { upgrade: false }), wisp = await request(server.port, "/wisp/", { upgrade: true });
	const alive = { ok: page === 200 && wisp === (mode === "net" ? 403 : 404) && server.child.pid === pid && server.child.exitCode === null, page, wisp };
	server.child.kill("SIGKILL");
	for (const [name, r] of Object.entries({ targets, reset, spellings, ...(disk ? { disk } : {}), alive })) {
		report.cases[`${mode}_${name}`] = r;
		report.passed &&= r.ok;
		console.log(r.ok ? "ok  " : "FAIL", `${mode}_${name}`, JSON.stringify({ ...r, ok: undefined }));
	}
}
if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(report, null, 2) + "\n");
console.log(report.passed ? "passed" : "FAILED");
process.exit(report.passed ? 0 : 1);
