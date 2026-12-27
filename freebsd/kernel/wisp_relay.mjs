// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The release bundle's Wisp v1 relay: the NSH page's guest network.
// bin/serve_browser.mjs attaches it to its own HTTP server at /wisp/, so the
// page reaches it on its own origin, as unkernel's page reaches its Wisp
// server (js/core/net-wisp.ts is the client).
//
// Written from the Wisp v1 wire format (0x01 CONNECT, 0x02 DATA,
// 0x03 CONTINUE, 0x04 CLOSE) and RFC 6455 framing, on Node built-ins only.
//
// What it lets through:
//   - only a WebSocket from the page itself: the Origin must be the server's
//     own (http or https, the request's Host), else 403;
//   - TCP only (a UDP stream is closed as blocked, 0x48: the page's NetStack
//     answers DHCP and DNS itself, and wispBackend's names need no UDP);
//   - only to public addresses: the name is resolved here, every address
//     it has is checked against BLOCKED (loopback, private, link-local,
//     CGNAT, multicast, reserved, and IPv6's equivalents), and the relay
//     connects to the address it checked, so a name cannot rebind to an
//     internal one between check and connect;
//   - not port 0 or 25 (mail);
//   - at most MAX_STREAMS streams a WebSocket, MAX_SOCKETS WebSockets.
// `testHostMap` ({name: address}) lets a test reach its own loopback
// server by name; only code that creates the server can pass it.

import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import net from "node:net";

const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const CONNECT = 0x01, DATA = 0x02, CONTINUE = 0x03, CLOSE = 0x04;
const TCP = 0x01;
const R_VOLUNTARY = 0x02, R_NETWORK = 0x03, R_INVALID = 0x41, R_UNREACHABLE = 0x42,
	R_TIMEOUT = 0x43, R_REFUSED = 0x44, R_BLOCKED = 0x48, R_THROTTLED = 0x49;
const CREDIT = 128;		// packets the client may send a stream before a CONTINUE
const MAX_STREAMS = 128;
const MAX_SOCKETS = 8;
const CONNECT_TIMEOUT_MS = 10000;
const MAX_FRAME = 1 << 20;
const BLOCKED_PORTS = new Set([0, 25]);

// Two lists: a BlockList matches an IPv4 address against its IPv6 rules too
// (as ::ffff:a.b.c.d), so ::ffff:0:0/96 in one list would block all of IPv4.
// isPublicAddress checks an IPv4-mapped address as the IPv4 address.
export const BLOCKED_V4 = new net.BlockList();
export const BLOCKED_V6 = new net.BlockList();
for (const [a, p] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
	["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
	["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]]) {
	BLOCKED_V4.addSubnet(a, p, "ipv4");
}
for (const [a, p] of [["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64], ["2001:db8::", 32],
	["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8]]) {
	BLOCKED_V6.addSubnet(a, p, "ipv6");
}

/** Whether the relay may connect to `address` (an IP literal). */
export function isPublicAddress(address) {
	const family = net.isIP(address);
	if (family === 4) return !BLOCKED_V4.check(address, "ipv4");
	if (family === 6) {
		const a = address.toLowerCase();
		const mapped = a.match(/^(?:0*:)*:?ffff:(\d+\.\d+\.\d+\.\d+)$/) ?? a.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
		if (mapped) {
			const v4 = mapped.length === 2 ? mapped[1]
				: [parseInt(mapped[1], 16) >> 8, parseInt(mapped[1], 16) & 255, parseInt(mapped[2], 16) >> 8, parseInt(mapped[2], 16) & 255].join(".");
			return !BLOCKED_V4.check(v4, "ipv4");
		}
		if (/^::ffff:/.test(a) || /^(0{0,4}:){5}ffff:/.test(a)) return false;
		return !BLOCKED_V6.check(address, "ipv6");
	}
	return false;
}

function wsFrame(opcode, payload) {
	const n = payload.length;
	const h = n < 126 ? Buffer.from([0x80 | opcode, n])
		: n < 65536 ? Buffer.from([0x80 | opcode, 126, n >> 8, n & 255])
		: (() => { const b = Buffer.alloc(10); b[0] = 0x80 | opcode; b[1] = 127; b.writeBigUInt64BE(BigInt(n), 2); return b; })();
	return Buffer.concat([h, payload]);
}

function packet(type, id, payload) {
	const b = Buffer.allocUnsafe(5 + payload.length);
	b[0] = type;
	b.writeUInt32LE(id >>> 0, 1);
	payload.copy?.(b, 5) ?? b.set(payload, 5);
	return b;
}
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };

function sameOrigin(req) {
	const host = req.headers.host, origin = req.headers.origin;
	if (typeof host !== "string" || typeof origin !== "string") return false;
	return origin === `http://${host}` || origin === `https://${host}`;
}

/**
 * Attach the relay to `httpServer` at `/wisp/`. Other upgrades are refused.
 * Returns { stats, close() }.
 */
export function attachWispRelay(httpServer, { path: mountPath = "/wisp/", testHostMap = null, log = null } = {}) {
	const sockets = new Set();
	const stats = { sockets: 0, refusedSockets: 0, streams: 0, blocked: 0, failed: 0, rxBytes: 0, txBytes: 0 };
	const say = (m) => { try { log?.(`[wisp] ${m}`); } catch {} };

	httpServer.on("upgrade", (req, socket, head) => {
		const p = new URL(req.url ?? "/", "http://x").pathname;
		const refuse = (code, text) => {
			stats.refusedSockets++;
			socket.end(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
		};
		if (p !== mountPath && p !== mountPath.replace(/\/$/, "")) return refuse(404, "Not Found");
		if (String(req.headers.upgrade).toLowerCase() !== "websocket" || typeof req.headers["sec-websocket-key"] !== "string") return refuse(400, "Bad Request");
		if (!sameOrigin(req)) { say(`refused a WebSocket from origin ${req.headers.origin ?? "(none)"}`); return refuse(403, "Forbidden"); }
		if (sockets.size >= MAX_SOCKETS) return refuse(503, "Service Unavailable");

		const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + WS_MAGIC).digest("base64");
		socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			`Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
		socket.setNoDelay(true);
		sockets.add(socket);
		stats.sockets++;

		const streams = new Map();
		let closed = false;
		let wsBlocked = false;
		const send = (buf) => {
			if (closed || socket.destroyed) return;
			if (!socket.write(wsFrame(0x02, buf)) && !wsBlocked) {
				wsBlocked = true;
				for (const st of streams.values()) st.sock?.pause();
			}
		};
		socket.on("drain", () => {
			if (!wsBlocked) return;
			wsBlocked = false;
			for (const st of streams.values()) st.sock?.resume();
		});
		const closeStream = (id, reason) => {
			const st = streams.get(id);
			if (!st) return;
			streams.delete(id);
			clearTimeout(st.timer);
			try { st.sock?.destroy(); } catch {}
			if (reason !== null) send(packet(CLOSE, id, Buffer.from([reason])));
		};
		const shutdown = () => {
			if (closed) return;
			closed = true;
			sockets.delete(socket);
			for (const id of [...streams.keys()]) closeStream(id, null);
		};

		send(packet(CONTINUE, 0, u32(CREDIT)));

		const open = async (id, port, host) => {
			const st = { sock: null, pending: 0, blocked: false, timer: null, queue: [] };
			streams.set(id, st);
			let address = testHostMap?.[host] ?? null;
			if (!address) {
				if (BLOCKED_PORTS.has(port)) { stats.blocked++; return closeStream(id, R_BLOCKED); }
				let addrs;
				try { addrs = await lookup(host, { all: true, verbatim: true }); } catch { stats.failed++; return closeStream(id, R_UNREACHABLE); }
				if (!streams.has(id)) return;
				if (!addrs.length || !addrs.every((a) => isPublicAddress(a.address))) {
					stats.blocked++;
					say(`blocked ${host}:${port} (${addrs.map((a) => a.address).join(", ") || "no address"})`);
					return closeStream(id, R_BLOCKED);
				}
				address = addrs[0].address;
			}
			stats.streams++;
			const sock = net.connect({ host: address, port, noDelay: true });
			st.sock = sock;
			st.timer = setTimeout(() => { stats.failed++; closeStream(id, R_TIMEOUT); }, CONNECT_TIMEOUT_MS);
			sock.once("connect", () => {
				clearTimeout(st.timer);
				for (const b of st.queue.splice(0)) write(id, st, b);
			});
			if (wsBlocked) sock.pause();
			sock.on("data", (chunk) => {
				stats.txBytes += chunk.length;
				for (let off = 0; off < chunk.length; off += 32768) send(packet(DATA, id, chunk.subarray(off, off + 32768)));
			});
			sock.on("drain", () => {
				st.blocked = false;
				if (st.pending > 0) { st.pending = 0; send(packet(CONTINUE, id, u32(CREDIT))); }
			});
			sock.on("error", (err) => {
				if (!streams.has(id)) return;
				stats.failed++;
				closeStream(id, err?.code === "ECONNREFUSED" ? R_REFUSED
					: err?.code === "EHOSTUNREACH" || err?.code === "ENETUNREACH" ? R_UNREACHABLE : R_NETWORK);
			});
			sock.on("close", () => { if (streams.has(id)) closeStream(id, R_VOLUNTARY); });
		};
		const write = (id, st, payload) => {
			stats.rxBytes += payload.length;
			if (!st.sock.write(payload)) st.blocked = true;
			st.pending++;
			if (!st.blocked && st.pending >= CREDIT / 2) { st.pending = 0; send(packet(CONTINUE, id, u32(CREDIT))); }
		};

		const onWisp = (m) => {
			if (m.length < 5) return;
			const type = m[0], id = m.readUInt32LE(1), payload = m.subarray(5);
			if (type === CONNECT) {
				if (id === 0 || streams.has(id) || payload.length < 4) return send(packet(CLOSE, id, Buffer.from([R_INVALID])));
				if (payload[0] !== TCP) { stats.blocked++; return send(packet(CLOSE, id, Buffer.from([R_BLOCKED]))); }
				if (streams.size >= MAX_STREAMS) return send(packet(CLOSE, id, Buffer.from([R_THROTTLED])));
				const port = payload.readUInt16LE(1);
				const host = payload.subarray(3).toString("utf8").toLowerCase().replace(/\.$/, "");
				if (!host || host.length > 253) return send(packet(CLOSE, id, Buffer.from([R_INVALID])));
				void open(id, port, host);
			} else if (type === DATA) {
				const st = streams.get(id);
				if (!st) return;
				if (!st.sock || st.sock.connecting) { st.queue.push(Buffer.from(payload)); return; }
				write(id, st, payload);
			} else if (type === CLOSE) {
				closeStream(id, null);
			}
		};

		let buf = head?.length ? Buffer.from(head) : Buffer.alloc(0);
		let frags = [];
		socket.on("data", (chunk) => {
			buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
			while (buf.length >= 2 && !closed) {
				const fin = buf[0] & 0x80, op = buf[0] & 0x0f, masked = buf[1] & 0x80;
				let len = buf[1] & 0x7f, off = 2;
				if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
				else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
				if (!masked || len > MAX_FRAME) { shutdown(); socket.destroy(); return; }
				if (buf.length < off + 4 + len) return;
				const mask = buf.subarray(off, off + 4);
				const payload = Buffer.from(buf.subarray(off + 4, off + 4 + len));
				for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3];
				buf = buf.subarray(off + 4 + len);
				if (op === 0x8) { shutdown(); socket.end(wsFrame(0x8, Buffer.alloc(0))); return; }
				if (op === 0x9) { socket.write(wsFrame(0xa, payload)); continue; }
				if (op === 0xa) continue;
				if (op !== 0x0) frags = [];
				frags.push(payload);
				if (fin) {
					const msg = frags.length === 1 ? frags[0] : Buffer.concat(frags);
					frags = [];
					onWisp(msg);
				}
			}
		});
		socket.on("error", shutdown);
		socket.on("close", shutdown);
	});

	return {
		stats,
		close() {
			for (const s of sockets) { try { s.destroy(); } catch {} }
			sockets.clear();
		},
	};
}
