// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// wisp_relay.mjs on its own, with real sockets on 127.0.0.1 only. Name lookups
// are the test's own, and a connection to any other address is refused here, so
// nothing leaves this machine:
//
//   addresses    isPublicAddress over a table, and over random spellings of each
//                address: the answer does not depend on the spelling
//   loopback     a server on 127.0.0.1 is not reached through any spelling of its
//                address, nor through a name that has it among its addresses
//   works        a stream to an allowed name echoes 24 MiB, under the packet
//                credit, and MAX_HELD never closes it
//   closed_in_lookup   a stream closed while its name is looked up never connects
//   reused_id    the same, with the id used again meanwhile: one connection, the
//                new stream's, and it works; the relay's end closes it
//   old_events   a closed stream's connection does not close the next one with its id
//   lookups      lookups of closed streams count: no more than 128 at a time
//   lookups_left the same for the whole relay: lookups of WebSockets that have gone
//                count, no more than 256 at a time; when they end there is room again,
//                and none of them leads to a connection
//   slow_lookup  a name that does not resolve in 10 s ends its stream
//   held         data for a connection that does not take it is bounded: the stream
//                that holds the most is closed, another one still works
//   uploads      the page's own client (js/core/net-wisp.ts): 6 uploads that servers do
//                not take are all kept; of 20 some are closed, as throttled, and the
//                rest and a stream that works stay
//   tiny         the same with one-byte packets, and empty packets keep nothing
//   fragments    a message in parts works; one that grows past 1 MiB, an unmasked
//                frame, a frame out of order, a long ping and a message in very many
//                parts drop the WebSocket
//   targets      an upgrade whose request target is no URL gets 400, and nothing throws
//   unread       a client that does not read its answers is dropped
//   gone         a client that goes away without a close frame leaves no connection
//                and gives back its place: the 9th after 8 such works
//   half_open    clients that send a close frame and keep their end of the connection
//                open: what they send after it is not kept, they hold their places for
//                no more than 2 s, and so does one that is refused; close() ends all
//   small        a packet of one byte keeps no larger buffer
//   clean        no connection of the relay, on either side, is left at the end
//
//   node test_wisp_relay_unit.mjs [--relay FILE] [--out FILE] [CASE ...]

import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import v8 from "node:v8";
import vm from "node:vm";

const { values: opt, positionals } = parseArgs({ allowPositionals: true, options: {
	relay: { type: "string", default: path.join(import.meta.dirname, "wisp_relay.mjs") }, out: { type: "string" } } });

// --- lookups and connections of the relay ---
const names = new Map();	// name -> addresses, or a function that returns a promise of them
const looked = [];
dns.promises.lookup = async (host) => {
	looked.push(host);
	const a = names.get(host);
	if (typeof a === "function") return a();
	const list = a ?? (net.isIP(host) ? [host] : null);
	if (!list) throw Object.assign(new Error(`ENOTFOUND ${host}`), { code: "ENOTFOUND" });
	return list.map((address) => ({ address, family: net.isIP(address) }));
};
syncBuiltinESMExports();
const PUBLIC = "93.184.215.14";		// stands for the test's server; no packet goes there
const realConnect = net.connect.bind(net);
const dialed = [];			// {address, sock}
net.connect = (o, ...rest) => {
	if (!o?.relayTest) {
		const sock = o.host === PUBLIC ? realConnect({ ...o, host: "127.0.0.1" }, ...rest) : realConnect(o, ...rest);
		dialed.push({ address: o.host, sock });
		return sock;
	}
	return realConnect(o, ...rest);
};
const { attachWispRelay, isPublicAddress } = await import(pathToFileURL(path.resolve(opt.relay)).href);

v8.setFlagsFromString("--expose-gc");
const gc = vm.runInNewContext("gc");
/** Bytes that buffers hold, garbage not counted. */
const buffers = async () => { for (let i = 0; i < 3; i++) { gc(); await sleep(10); } return process.memoryUsage().arrayBuffers; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, f, ms = 5000) {
	const end = Date.now() + ms;
	for (;;) {
		const v = await f();
		if (v) return v;
		if (Date.now() > end) throw new Error(`timeout: ${what}`);
		await sleep(5);
	}
}
const listen = (s) => new Promise((r) => s.listen(0, "127.0.0.1", () => r(s.address().port)));

// echo: sends back what it gets. sink: never reads.
const reached = [];
const echo = net.createServer((s) => { reached.push(s); s.on("error", () => {}); s.pipe(s); });
const sink = net.createServer((s) => { s.on("error", () => {}); s.pause(); });
const echoPort = await listen(echo), sinkPort = await listen(sink);
names.set("echo.test", [PUBLIC]);

// --- a relay and a client ---
const servers = [], incoming = [];
async function relay(options) {
	const log = [];
	const srv = http.createServer((_, res) => res.end());
	const accepted = [];		// the server's ends of the clients' connections
	srv.on("connection", (s) => { accepted.push(s); incoming.push(s); });
	const r = attachWispRelay(srv, { log: (m) => log.push(m), ...options });
	const port = await listen(srv);
	servers.push({ srv, r });
	return { port, stats: r.stats, log, accepted, close: r.close };
}

function frame(op, payload, { fin = true, mask = true } = {}) {
	const n = payload.length, h = [(fin ? 0x80 : 0) | op];
	const m = mask ? 0x80 : 0;
	if (n < 126) h.push(m | n);
	else if (n < 65536) h.push(m | 126, n >> 8, n & 255);
	else { h.push(m | 127, 0, 0, 0, 0, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255); }
	// A mask of zeros is a mask.
	return Buffer.concat([Buffer.from(h), mask ? Buffer.alloc(4) : Buffer.alloc(0), payload]);
}

async function client(port, { allowHalfOpen = false } = {}) {
	const sock = realConnect({ host: "127.0.0.1", port, relayTest: true, allowHalfOpen });
	const c = { sock, closed: false, ended: false, streams: new Map(), pongs: 0, out: [] };
	const st = (id) => c.streams.get(id) ?? c.streams.set(id, { bytes: 0, chunks: [], credit: 128, reason: null }).get(id);
	c.st = st;
	sock.on("error", () => {});
	sock.on("close", () => { c.closed = true; });
	sock.on("end", () => { c.ended = true; });
	sock.write(`GET /wisp/ HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: http://127.0.0.1:${port}\r\nUpgrade: websocket\r\n` +
		"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
	let buf = Buffer.alloc(0), up = false;
	sock.on("data", (d) => {
		buf = Buffer.concat([buf, d]);
		if (!up) {
			const e = buf.indexOf("\r\n\r\n");
			if (e < 0) return;
			c.status = buf.subarray(9, 12).toString();
			buf = buf.subarray(e + 4);
			up = true;
		}
		while (buf.length >= 2) {
			let len = buf[1] & 0x7f, off = 2;
			if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
			else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
			if (buf.length < off + len) return;
			const op = buf[0] & 15, m = buf.subarray(off, off + len);
			buf = buf.subarray(off + len);
			if (op === 0xa) c.pongs++;
			if (op !== 2) continue;
			const s = st(m.readUInt32LE(1));
			if (m[0] === 2) { s.bytes += m.length - 5; if (s.bytes < 1 << 16) s.chunks.push(Buffer.from(m.subarray(5))); }
			else if (m[0] === 3) s.credit = m.readUInt32LE(5);
			else if (m[0] === 4) s.reason = m[5];
		}
	});
	const pkt = (type, id, body) => { const h = Buffer.alloc(5); h[0] = type; h.writeUInt32LE(id, 1); return Buffer.concat([h, body]); };
	c.raw = (b) => sock.write(b);
	c.packet = (type, id, body = Buffer.alloc(0)) => sock.write(frame(2, pkt(type, id, body)));
	c.wisp = pkt;
	c.connect = (id, host, port) => { c.streams.delete(id); const p = Buffer.alloc(3); p[0] = 1; p.writeUInt16LE(port, 1); c.packet(1, id, Buffer.concat([p, Buffer.from(host)])); };
	c.data = (id, b) => { st(id).credit--; return c.packet(2, id, Buffer.from(b)); };
	c.close = (id) => c.packet(4, id, Buffer.from([2]));
	c.text = (id) => Buffer.concat(st(id).chunks).toString();
	await until("the WebSocket", () => c.status);
	if (c.status !== "101" && !allowHalfOpen) throw new Error(`upgrade: ${c.status}`);
	return c;
}
const works = async (c, id, host = "echo.test") => {
	c.connect(id, host, echoPort);
	c.data(id, `hello ${id}`);
	await until(`the echo of stream ${id}`, () => c.text(id) === `hello ${id}`);
};

// --- addresses ---
let seed = 20261228;
const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor(seed / 2 ** 32 * n); };
/** `groups` written in a random way that net.isIP takes. */
function spell(groups) {
	const dotted = rnd(2) === 1;
	const parts = groups.slice(0, dotted ? 6 : 8).map((g) => { const h = g.toString(16); const s = "0".repeat(rnd(5 - h.length)) + h; return rnd(2) ? s.toUpperCase() : s; });
	if (dotted) parts.push(`${groups[6] >> 8}.${groups[6] & 255}.${groups[7] >> 8}.${groups[7] & 255}`);
	const runs = [];
	const hexParts = dotted ? 6 : 8;
	for (let a = 0; a < hexParts; a++) for (let b = a + 1; b <= hexParts && groups[b - 1] === 0; b++) runs.push([a, b]);
	if (runs.length && rnd(4)) {
		const [a, b] = runs[rnd(runs.length)];
		return `${parts.slice(0, a).join(":")}::${parts.slice(b).join(":")}`;
	}
	return parts.join(":");
}
const G = (s) => s.split(" ").map((x) => parseInt(x, 16));
const V6 = [	// groups, public
	["0 0 0 0 0 0 0 0", false], ["0 0 0 0 0 0 0 1", false], ["0 0 0 0 0 0 7f00 1", false], ["0 0 0 0 0 0 808 808", false],
	["0 0 0 0 0 ffff 7f00 1", false], ["0 0 0 0 0 ffff a00 1", false], ["0 0 0 0 0 ffff c0a8 101", false], ["0 0 0 0 0 ffff ac10 1", false],
	["0 0 0 0 0 ffff a9fe a9fe", false], ["0 0 0 0 0 ffff 0 0", false], ["0 0 0 0 0 ffff 6440 1", false], ["0 0 0 0 0 ffff e000 1", false],
	["0 0 0 0 0 ffff 808 808", true], ["0 0 0 0 0 ffff 5db8 d70e", true], ["0 0 0 0 ffff 0 7f00 1", false], ["0 0 0 0 ffff 0 808 808", false],
	["64 ff9b 0 0 0 0 7f00 1", false], ["64 ff9b 0 0 0 0 808 808", false], ["64 ff9b 1 0 0 0 7f00 1", false], ["100 0 0 0 0 0 0 1", false],
	["2001 0 0 0 0 0 0 1", false], ["2001 0 4136 e378 8000 63bf 3fff fdd2", false], ["2001 10 0 0 0 0 0 1", false], ["2001 1ff 0 0 0 0 0 1", false],
	["2001 200 0 0 0 0 0 1", true], ["2001 db8 0 0 0 0 0 1", false], ["2001 4860 4860 0 0 0 0 8888", true], ["2002 7f00 1 0 0 0 0 1", false],
	["2002 808 808 0 0 0 0 1", false], ["2606 4700 4700 0 0 0 0 1111", true], ["2a00 1450 4001 0 0 0 0 200e", true], ["3fff 0 0 0 0 0 0 1", false],
	["3fff fff 0 0 0 0 0 1", false], ["3fff 1000 0 0 0 0 0 1", true], ["4000 0 0 0 0 0 0 1", false], ["5f00 0 0 0 0 0 0 1", false],
	["fc00 0 0 0 0 0 0 1", false], ["fd12 3456 0 0 0 0 0 1", false], ["fe80 0 0 0 0 0 0 1", false], ["fec0 0 0 0 0 0 0 1", false], ["ff02 0 0 0 0 0 0 1", false],
];
const V4 = { "0.0.0.0": false, "10.1.2.3": false, "100.64.0.1": false, "100.128.0.1": true, "127.0.0.1": false, "127.255.255.254": false, "169.254.169.254": false,
	"172.16.0.1": false, "172.31.255.255": false, "172.32.0.1": true, "192.0.0.1": false, "192.0.2.1": false, "192.168.1.1": false, "192.169.1.1": true, "198.18.0.5": false,
	"203.0.113.9": false, "224.0.0.1": false, "255.255.255.255": false, "8.8.8.8": true, [PUBLIC]: true,
	"": false, "localhost": false, "0x7f.1": false, "2130706433": false, "fe80::1%lo0": false, "2606:4700::1%lo0": false, "::1%lo0": false };

const cases = {
	addresses() {
		const wrong = [];
		let n = 0;
		for (const [a, want] of Object.entries(V4)) { n++; if (isPublicAddress(a) !== want) wrong.push(a); }
		for (const [g, want] of V6) {
			for (let i = 0; i < 500; i++) {
				const s = spell(G(g));
				if (net.isIP(s) !== 6) throw new Error(`the test wrote ${s}`);
				n++;
				if (isPublicAddress(s) !== want) wrong.push(s);
			}
		}
		return { ok: wrong.length === 0, addresses: n, wrong: wrong.length, examples: wrong.slice(0, 5) };
	},
	async loopback() {
		const { port, stats } = await relay();
		const c = await client(port);
		const lo = G("0 0 0 0 0 ffff 7f00 1");
		const hosts = ["127.0.0.1", "0::ffff:7f00:1", "0:0::ffff:127.0.0.1", "::ffff:7f00:1", "::1", "rebind.test", "mixed.test", ...Array.from({ length: 60 }, () => spell(lo))];
		names.set("rebind.test", ["0::ffff:7f00:1"]);
		names.set("mixed.test", [PUBLIC, "127.0.0.1"]);
		const before = [reached.length, dialed.length];
		hosts.forEach((h, i) => { c.connect(i + 1, h, echoPort); c.data(i + 1, "x"); });
		await until("every answer", () => hosts.every((_, i) => c.st(i + 1).reason !== null || c.st(i + 1).bytes)).catch(() => {});
		await sleep(50);
		const through = hosts.filter((_, i) => c.st(i + 1).reason !== 0x48);
		c.sock.destroy();
		return { ok: through.length === 0 && reached.length === before[0] && dialed.length === before[1] && stats.blocked === hosts.length,
			hosts: hosts.length, not_blocked: through.slice(0, 5), connections: reached.length - before[0] };
	},
	async works() {
		const { port } = await relay();
		const c = await client(port);
		c.connect(7, "echo.test", echoPort);
		const chunk = Buffer.alloc(65536, 0x61), total = 24 << 20;
		for (let sent = 0; sent < total; sent += chunk.length) {
			await until("credit", () => c.st(7).credit > 0);
			c.data(7, chunk);
		}
		await until("the echo", () => c.st(7).bytes >= total, 20000);
		const r = { ok: c.st(7).bytes === total && c.st(7).reason === null, bytes: c.st(7).bytes };
		c.sock.destroy();
		return r;
	},
	async closed_in_lookup() {
		const { port } = await relay();
		const c = await client(port);
		let answer;
		names.set("slow.test", () => new Promise((r) => { answer = () => r([{ address: PUBLIC, family: 4 }]); }));
		const before = dialed.length;
		c.connect(1, "slow.test", echoPort);
		await until("the lookup", () => answer);
		c.close(1);
		await works(c, 2);
		answer();
		await sleep(50);
		c.sock.destroy();
		return { ok: dialed.length === before + 1, connections: dialed.length - before };
	},
	async reused_id() {
		const { port } = await relay();
		const c = await client(port);
		const answers = [];
		names.set("slow.test", () => new Promise((r) => answers.push(() => r([{ address: PUBLIC, family: 4 }]))));
		const before = dialed.length;
		c.connect(1, "slow.test", echoPort);
		await until("the lookup", () => answers.length === 1);
		c.close(1);
		c.connect(1, "slow.test", echoPort);
		c.data(1, "second");
		await until("the second lookup", () => answers.length === 2);
		answers[1](); answers[0]();
		await until("the echo", () => c.text(1) === "second");
		await sleep(50);
		const conns = dialed.slice(before);
		c.sock.destroy();
		await sleep(100);
		return { ok: conns.length === 1 && conns.every((d) => d.sock.destroyed), connections: conns.length, left: conns.filter((d) => !d.sock.destroyed).length };
	},
	async old_events() {
		const { port } = await relay();
		const c = await client(port);
		let lost = 0;
		for (let i = 0; i < 20; i++) {
			await works(c, 5);
			// In one write, so that the next stream is there before the first one's "close".
			const p = Buffer.alloc(3); p[0] = 1; p.writeUInt16LE(echoPort, 1);
			c.streams.delete(5);
			c.raw(Buffer.concat([frame(2, c.wisp(4, 5, Buffer.from([2]))), frame(2, c.wisp(1, 5, Buffer.concat([p, Buffer.from("echo.test")]))), frame(2, c.wisp(2, 5, Buffer.from("again")))]));
			await until("the second echo", () => c.text(5) === "again", 1000).catch(() => { lost++; });
			c.close(5);
		}
		c.sock.destroy();
		return { ok: lost === 0, lost };
	},
	async lookups() {
		const { port } = await relay();
		const c = await client(port);
		let under = 0, most = 0;
		const answers = [];
		names.set("never.test", () => { most = Math.max(most, ++under); return new Promise((_, no) => answers.push(() => { under--; no(new Error("no")); })); });
		for (let i = 1; i <= 400; i++) { c.connect(i, "never.test", echoPort); c.close(i); }
		await until("the last answer", () => c.st(400).reason !== null || most === 400);
		for (const a of answers) a();
		await sleep(20);
		await works(c, 1000);
		c.sock.destroy();
		return { ok: most === 128 && c.st(400).reason === 0x49, most };
	},
	async lookups_left() {
		const { port } = await relay();
		let under = 0, most = 0, throttled = 0;
		const answers = [];
		names.set("left.test", () => { most = Math.max(most, ++under); return new Promise((r) => answers.push(() => { under--; r([{ address: PUBLIC, family: 4 }]); })); });
		const before = dialed.length;
		for (let i = 0; i < 12; i++) {
			const c = await client(port);
			for (let id = 1; id <= 128; id++) c.connect(id, "left.test", echoPort);
			// The relay answers in order: at the pong it has seen every CONNECT.
			c.raw(frame(9, Buffer.alloc(0)));
			await until("the pong", () => c.pongs === 1);
			for (const s of c.streams.values()) if (s.reason === 0x49) throttled++;
			c.sock.end();
			await until("the WebSocket's end", () => c.closed);
		}
		const c = await client(port);
		c.connect(1, "echo.test", echoPort);
		const full = await until("the refusal", () => c.st(1).reason === 0x49, 500).catch(() => false);
		for (const a of answers) a();
		await sleep(50);
		const obsolete = dialed.length - before - (full ? 0 : 1);
		await works(c, 2);
		c.sock.destroy();
		return { ok: most === 256 && throttled === 12 * 128 - 256 && full === true && obsolete === 0, most, throttled, refused_when_full: full, obsolete };
	},
	async slow_lookup() {
		const { port } = await relay();
		const c = await client(port);
		names.set("never.test", () => new Promise(() => {}));
		const t = Date.now();
		c.connect(1, "never.test", echoPort);
		await until("the timeout", () => c.st(1).reason !== null, 12000).catch(() => {});
		c.sock.destroy();
		return { ok: c.st(1).reason === 0x43, reason: c.st(1).reason, ms: Date.now() - t };
	},
	async held() {
		const { port, log } = await relay();
		const c = await client(port);
		await works(c, 1);
		c.connect(2, "echo.test", sinkPort);
		const chunk = Buffer.alloc(1 << 19);
		let sent = 0;
		while (c.st(2).reason === null && sent < 200 << 20) {
			if (!c.data(2, chunk)) await until("room to send", () => !c.sock.writableNeedDrain || c.closed, 60000);
			sent += chunk.length;
			if (c.closed) break;
		}
		const closedAt = sent;
		c.data(1, " still");
		const other = await until("the other stream", () => c.text(1) === "hello 1 still").catch(() => false);
		c.sock.destroy();
		return { ok: c.st(2).reason === 0x49 && other === true && closedAt >= 64 << 20 && closedAt <= 100 << 20 && log.some((l) => /closed stream 2/.test(l)), reason: c.st(2).reason, sent_mib: closedAt >> 20 };
	},
	async uploads() {
		const { wispBackend } = await import(pathToFileURL(path.join(import.meta.dirname, "../../js/core/net-wisp.ts")).href);
		const out = {};
		for (const n of [6, 20]) {
			const { port, log } = await relay();
			const be = wispBackend(`ws://127.0.0.1:${port}/wisp/`, { headers: { Origin: `http://127.0.0.1:${port}` } });
			const dial = (p) => {
				const s = { got: "", closed: null };
				s.conn = be.connect({ host: "echo.test", port: p }, { onConnect() {}, onEnd() {}, onDrain() {}, onData: (d) => { s.got += Buffer.from(d); }, onClose: (e) => { s.closed = e?.message ?? "ok"; } });
				return s;
			};
			const good = dial(echoPort), ups = Array.from({ length: n }, () => dial(sinkPort));
			good.conn.write(Buffer.from("one "));
			// More than the credit lets the client send.
			for (const u of ups) for (let i = 0; i < 160; i++) u.conn.write(Buffer.alloc(65536));
			// Until all that will come has come: a round trip after it has gone quiet.
			let k = 0, last = -1;
			for (;;) {
				good.conn.write(Buffer.from("."));
				k++;
				await until("the stream that works", () => good.got.length === 4 + k, 20000);
				await sleep(100);
				if (log.length === last && k > 5) break;
				last = log.length;
			}
			const shut = ups.filter((u) => u.closed !== null);
			out[n] = { closed: shut.length, reasons: [...new Set(shut.map((u) => u.closed))], good: good.closed ?? "open" };
			be.close();
		}
		return { ok: out[6].closed === 0 && out[20].closed > 0 && out[20].closed < 20 - 6 && out[20].reasons.join() === "wisp: throttled" && [6, 20].every((n) => out[n].good === "open"), uploads: out };
	},
	async tiny() {
		const { port } = await relay();
		const c = await client(port);
		names.set("never.test", () => new Promise(() => {}));
		c.connect(1, "never.test", echoPort);
		c.connect(2, "never.test", echoPort);
		const many = (id, body, n) => Buffer.concat(Array.from({ length: n }, () => frame(2, c.wisp(2, id, body))));
		const empty = many(2, Buffer.alloc(0), 10000), one = many(1, Buffer.from("x"), 10000);
		for (let i = 0; i < 40; i++) c.raw(empty);
		let n = 0;
		while (c.st(1).reason === null && n < 1_000_000) { c.raw(one); n += 10000; await sleep(1); }
		const r = { ok: c.st(1).reason === 0x49 && c.st(2).reason === null, reason: c.st(1).reason, empty_stream: c.st(2).reason, packets: n };
		c.sock.destroy();
		return r;
	},
	async fragments() {
		const { port } = await relay();
		const c = await client(port);
		const p = Buffer.alloc(3); p[0] = 1; p.writeUInt16LE(echoPort, 1);
		const m = c.wisp(1, 9, Buffer.concat([p, Buffer.from("echo.test")]));
		c.raw(Buffer.concat([frame(2, m.subarray(0, 4), { fin: false }), frame(0, Buffer.alloc(0), { fin: false }), frame(9, Buffer.from("ping")), frame(0, m.subarray(4))]));
		c.data(9, "in parts");
		await until("the echo", () => c.text(9) === "in parts");
		const pong = c.pongs === 1;
		c.sock.destroy();
		const dropped = {};
		const part = Buffer.alloc(1 << 16);
		for (const [name, bytes] of Object.entries({
			grows: Buffer.concat([frame(2, part, { fin: false }), ...Array.from({ length: 40 }, () => frame(0, part, { fin: false }))]),
			too_long: frame(2, Buffer.alloc((1 << 20) + 1)),
			unmasked: frame(2, m, { mask: false }),
			continuation_first: frame(0, m),
			new_in_the_middle: Buffer.concat([frame(2, m, { fin: false }), frame(2, m)]),
			many_parts: Buffer.concat([frame(2, Buffer.from("x"), { fin: false }), ...Array.from({ length: 10000 }, () => frame(0, Buffer.from("x"), { fin: false }))]),
			long_ping: frame(9, Buffer.alloc(126)),
			split_ping: frame(9, Buffer.from("x"), { fin: false }),
		})) {
			const d = await client(port);
			d.raw(bytes);
			dropped[name] = await until(name, () => d.closed, 1000).catch(() => false);
			d.sock.destroy();
		}
		return { ok: pong && Object.values(dropped).every(Boolean), pong, dropped };
	},
	async targets() {
		const { port } = await relay();
		const thrown = [], got = {};
		const onThrow = (e) => thrown.push(e.message);
		process.on("uncaughtException", onThrow);
		for (const t of ["//", "//[", "http://[", "http://a:b/", "/%zz"]) {
			got[t] = await new Promise((resolve) => {
				let b = "";
				const s = realConnect({ host: "127.0.0.1", port, relayTest: true }, () => s.write(`GET ${t} HTTP/1.1\r\nHost: x\r\nOrigin: http://another.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`));
				s.on("data", (d) => { b += d; });
				s.on("error", () => {});
				s.on("close", () => resolve(b.slice(9, 12)));
				s.setTimeout(300, () => s.destroy());
			});
		}
		process.off("uncaughtException", onThrow);
		return { ok: thrown.length === 0 && Object.values(got).join() === "400,400,400,400,404", got, thrown: thrown.length };
	},
	async unread() {
		const { port } = await relay();
		const c = await client(port);
		c.sock.pause();
		const pings = Buffer.concat(Array.from({ length: 5000 }, () => frame(9, Buffer.alloc(125, 1))));
		let sent = 0;
		while (!c.closed && sent < 300 << 20) {
			if (!c.raw(pings)) await until("room to send", () => !c.sock.writableNeedDrain || c.closed, 500).catch(() => {});
			sent += pings.length;
			if (c.sock.errored || c.sock.destroyed) break;
			if (c.sock.writableLength > 64 << 20) break;	// the relay has stopped reading: not dropped
		}
		c.sock.resume();
		const closed = await until("the drop", () => c.closed, 3000).catch(() => false);
		c.sock.destroy();
		return { ok: closed === true && sent < 200 << 20, sent_mib: sent >> 20 };
	},
	async gone() {
		const { port } = await relay();
		const before = dialed.length;
		for (let i = 0; i < 8; i++) {
			const c = await client(port);
			await works(c, 1);
			c.sock.end();	// FIN only
		}
		const left = await until("the connections' end", () => dialed.slice(before).every((d) => d.sock.destroyed), 2000).catch(() => false);
		const c = await client(port).catch((e) => ({ error: e.message, sock: { destroy() {} } }));
		c.sock.destroy();
		return { ok: left === true && !c.error, all_ended: left, ninth: c.error ?? "ok" };
	},
	async half_open() {
		const { port, accepted, close } = await relay();
		const alive = () => accepted.filter((s) => !s.destroyed).length;
		const over = async () => {	// 8 that close, 1 that is refused
			const cs = [];
			for (let i = 0; i < 9; i++) {
				const c = await client(port, { allowHalfOpen: true });
				if (c.status === "101") c.raw(frame(8, Buffer.alloc(0)));
				await until("the relay's end", () => c.ended);
				cs.push(c);
			}
			return cs;
		};
		const before = await buffers();
		const t0 = Date.now();
		const first = await over();
		const statuses = first.map((c) => c.status).join();
		for (const c of first) for (let i = 0; i < 32; i++) c.raw(Buffer.alloc(1 << 16));
		await sleep(300);
		const kept = await buffers() - before;
		const held = alive();
		const ended = await until("the connections' end", () => alive() === 0, 3000).catch(() => false);
		const ms = Date.now() - t0;
		for (const c of first) c.sock.destroy();
		const second = await over();
		const again = second.map((c) => c.status).join();
		close();
		await sleep(50);
		const after_close = alive();
		for (const c of second) c.sock.destroy();
		const want = [...Array(8).fill("101"), "503"].join();
		return { ok: statuses === want && again === want && ended === true && ms < 3500 && kept < 4 << 20 && after_close === 0,
			statuses, again, held, ended, ms, kept_kib: kept >> 10, after_close };
	},
	async small() {
		const { port } = await relay();
		const c = await client(port);
		names.set("never.test", () => new Promise(() => {}));
		c.connect(1, "never.test", echoPort);
		// Between two packets, as much that is not kept as would fill a shared buffer.
		const one = Buffer.concat([frame(2, c.wisp(2, 1, Buffer.from("x"))), ...Array.from({ length: 70 }, () => frame(9, Buffer.alloc(125)))]);
		const before = await buffers();
		const n = 4000;
		for (let i = 0; i < n; i++) if (!c.raw(one)) await until("room to send", () => !c.sock.writableNeedDrain, 20000);
		await until("the pongs", () => c.pongs === 70 * n, 20000);
		const kept = await buffers() - before;
		const r = { ok: c.st(1).reason === null && kept < n * 1024, packets: n, kept_kib: kept >> 10 };
		c.sock.destroy();
		return r;
	},
	async clean() {
		await sleep(200);
		const left = dialed.filter((d) => !d.sock.destroyed).length + incoming.filter((s) => !s.destroyed).length;
		return { ok: left === 0, left, connections: dialed.length + incoming.length };
	},
};

const report = { cases: {}, passed: true };
for (const [name, f] of Object.entries(cases)) {
	if (positionals.length && !positionals.includes(name)) continue;
	let r;
	try { r = await f(); } catch (e) { r = { ok: false, error: e.message }; }
	report.cases[name] = r;
	report.passed &&= r.ok;
	console.log(r.ok ? "ok  " : "FAIL", name, JSON.stringify({ ...r, ok: undefined }));
}
for (const { srv, r } of servers) { r.close(); srv.close(); }
if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(report, null, 2) + "\n");
console.log(report.passed ? "passed" : "FAILED");
process.exit(report.passed ? 0 : 1);
