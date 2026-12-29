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
//     it has is checked (isPublicAddress: IPv4 outside the loopback, private,
//     link-local, CGNAT, multicast and reserved ranges; IPv6 only in the
//     global unicast range and not where it carries an IPv4 address), and the
//     relay connects to the address it checked, so a name cannot rebind to an
//     internal one between check and connect;
//   - not port 0 or 25 (mail);
//   - at most MAX_STREAMS streams a WebSocket, MAX_SOCKETS WebSockets, and
//     MAX_LOOKUPS name lookups under way for all of them. A lookup cannot be
//     cancelled, so it counts until it ends, also when its page has gone.
//     A WebSocket counts until its connection has closed, which the relay
//     forces CLOSE_TIMEOUT_MS after its own end, whatever the client does.
// What it queues for a WebSocket is bounded (buffers of the system and of Node
// come on top): MAX_HELD of the client's
// data that connections have not taken yet (past it the stream that holds the
// most is closed; a client that keeps to its packet credit has to stall several
// uploads for that), one message of MAX_FRAME, and MAX_UNSENT of answers the
// client does not read.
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
const MAX_LOOKUPS = 256;
const CONNECT_TIMEOUT_MS = 10000;
const CLOSE_TIMEOUT_MS = 2000;
const MAX_FRAME = 1 << 20;		// a message, in however many frames
const MAX_HELD = 64 << 20;
const PACKET_COST = 256;		// what keeping a packet costs besides its bytes
const MAX_UNSENT = 32 << 20;
const BLOCKED_PORTS = new Set([0, 25]);

const BLOCKED_V4 = new net.BlockList();
for (const [a, p] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
	["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
	["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]]) {
	BLOCKED_V4.addSubnet(a, p, "ipv4");
}

/** The eight 16-bit groups of `a`, which net.isIP() takes for IPv6 and which has no zone. */
function ipv6Groups(a) {
	const hex = a.replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (_, b0, b1, b2, b3) => `${(b0 << 8 | b1).toString(16)}:${(b2 << 8 | b3).toString(16)}`);
	const [left, right] = hex.split("::").map((s) => (s ? s.split(":").map((g) => parseInt(g, 16)) : []));
	return right ? [...left, ...new Array(8 - left.length - right.length).fill(0), ...right] : left;
}

/** Whether the relay may connect to `address` (an IP literal, in any spelling). */
export function isPublicAddress(address) {
	const family = net.isIP(address);
	if (family === 4) return !BLOCKED_V4.check(address, "ipv4");
	if (family !== 6 || address.includes("%")) return false;
	const g = ipv6Groups(address);
	// ::ffff:a.b.c.d is the IPv4 address: a socket connects to that.
	if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
		return !BLOCKED_V4.check([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join("."), "ipv4");
	}
	// Global unicast is 2000::/3. Everything else is loopback, private, link-local,
	// multicast, unassigned, or a form of IPv4 (::a.b.c.d, 64:ff9b::/96, 64:ff9b:1::/48).
	if (g[0] >> 13 !== 1) return false;
	if (g[0] === 0x2001 && g[1] < 0x200) return false;	// 2001::/23: Teredo and other protocols
	if (g[0] === 0x2001 && g[1] === 0xdb8) return false;	// documentation
	if (g[0] === 0x2002) return false;			// 6to4: an IPv4 address in it
	if (g[0] === 0x3fff && g[1] < 0x1000) return false;	// documentation
	return true;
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
/** `bytes` to keep: a copy if they are a small part of a larger buffer, which they would keep too. */
function own(bytes) {
	if (bytes.buffer.byteLength <= bytes.length + PACKET_COST) return bytes;
	const b = Buffer.allocUnsafeSlow(bytes.length);
	b.set(bytes);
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
	const sockets = new Set();	// WebSockets whose connection has not closed
	const refused = new Set();	// connections that get an HTTP error, until they have closed
	let lookups = 0;		// under way, those of WebSockets that have gone too
	const stats = { sockets: 0, refusedSockets: 0, streams: 0, blocked: 0, failed: 0, rxBytes: 0, txBytes: 0 };
	const say = (m) => { try { log?.(`[wisp] ${m}`); } catch {} };
	/** Send `last` and close the connection, whether or not the client closes its end. */
	const finish = (socket, last) => {
		const timer = setTimeout(() => socket.destroy(), CLOSE_TIMEOUT_MS);
		socket.once("close", () => clearTimeout(timer));
		socket.end(last);
	};

	httpServer.on("upgrade", (req, socket, head) => {
		// Any page can make a browser send an upgrade: nothing here may throw.
		const p = URL.parse(req.url ?? "/", "http://x")?.pathname;
		const refuse = (code, text) => {
			stats.refusedSockets++;
			refused.add(socket);
			socket.on("error", () => {});
			socket.on("close", () => refused.delete(socket));
			socket.resume();	// what it sends is dropped
			finish(socket, `HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
		};
		if (p === undefined) return refuse(400, "Bad Request");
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

		const streams = new Map();	// id -> stream; an id may be used again once its stream is closed
		let closed = false;		// the WebSocket; its connection may take a little longer
		let buf = Buffer.alloc(0);
		let frags = null, fragBytes = 0;	// a message that has not ended, and what keeping it costs
		let wsBlocked = false;
		let held = 0;			// of every stream's `held`
		let resolving = 0;		// lookups under way, those of closed streams too
		const sendFrame = (opcode, buf) => {
			if (closed || socket.destroyed) return;
			if (socket.writableLength > MAX_UNSENT) return abort("does not read its answers");
			if (!socket.write(wsFrame(opcode, buf)) && !wsBlocked) {
				wsBlocked = true;
				for (const st of streams.values()) st.sock?.pause();
			}
		};
		const send = (buf) => sendFrame(0x02, buf);
		socket.on("drain", () => {
			if (!wsBlocked) return;
			wsBlocked = false;
			for (const st of streams.values()) st.sock?.resume();
		});
		// Every callback of a stream asks this: its id can be another stream's by then.
		const live = (st) => streams.get(st.id) === st;
		const closeStream = (st, reason) => {
			if (!live(st)) return;
			streams.delete(st.id);
			clearTimeout(st.timer);
			held -= st.held;
			st.held = 0;
			st.queue = [];
			try { st.sock?.destroy(); } catch {}
			if (reason !== null) send(packet(CLOSE, st.id, Buffer.from([reason])));
		};
		const shutdown = () => {
			if (closed) return;
			closed = true;
			buf = Buffer.alloc(0);
			frags = null;
			for (const st of [...streams.values()]) closeStream(st, null);
		};
		const abort = (why) => {
			say(`dropped a WebSocket: it ${why}`);
			shutdown();
			socket.destroy();
		};

		send(packet(CONTINUE, 0, u32(CREDIT)));

		const open = async (id, port, host) => {
			const st = { id, sock: null, connected: false, pending: 0, blocked: false, timer: null, queue: [], held: 0 };
			streams.set(id, st);
			st.timer = setTimeout(() => { stats.failed++; closeStream(st, R_TIMEOUT); }, CONNECT_TIMEOUT_MS);
			let address = testHostMap?.[host] ?? null;
			if (!address) {
				if (BLOCKED_PORTS.has(port)) { stats.blocked++; return closeStream(st, R_BLOCKED); }
				let addrs = null;
				resolving++;
				lookups++;
				try { addrs = await lookup(host, { all: true, verbatim: true }); } catch {} finally { resolving--; lookups--; }
				if (!live(st)) return;
				if (!addrs) { stats.failed++; return closeStream(st, R_UNREACHABLE); }
				if (!addrs.length || !addrs.every((a) => isPublicAddress(a.address))) {
					stats.blocked++;
					say(`blocked ${host}:${port} (${addrs.map((a) => a.address).join(", ") || "no address"})`);
					return closeStream(st, R_BLOCKED);
				}
				address = addrs[0].address;
			}
			stats.streams++;
			const sock = st.sock = net.connect({ host: address, port, noDelay: true });
			sock.once("connect", () => {
				if (!live(st)) return;
				st.connected = true;
				clearTimeout(st.timer);
				for (const b of st.queue.splice(0)) write(st, b);
			});
			if (wsBlocked) sock.pause();
			sock.on("data", (chunk) => {
				if (!live(st)) return;
				stats.txBytes += chunk.length;
				for (let off = 0; off < chunk.length; off += 32768) send(packet(DATA, id, chunk.subarray(off, off + 32768)));
			});
			sock.on("drain", () => {
				if (!live(st)) return;
				st.blocked = false;
				if (st.pending > 0) { st.pending = 0; send(packet(CONTINUE, id, u32(CREDIT))); }
			});
			sock.on("error", (err) => {
				if (!live(st)) return;
				stats.failed++;
				closeStream(st, err?.code === "ECONNREFUSED" ? R_REFUSED
					: err?.code === "EHOSTUNREACH" || err?.code === "ENETUNREACH" ? R_UNREACHABLE : R_NETWORK);
			});
			sock.on("close", () => closeStream(st, R_VOLUNTARY));
		};
		// The payload is counted as held from its arrival until the connection has taken it.
		const write = (st, payload) => {
			stats.rxBytes += payload.length;
			const taken = () => {
				if (!live(st)) return;
				st.held -= payload.length + PACKET_COST;
				held -= payload.length + PACKET_COST;
			};
			if (!st.sock.write(payload, taken)) st.blocked = true;
			st.pending++;
			if (!st.blocked && st.pending >= CREDIT / 2) { st.pending = 0; send(packet(CONTINUE, st.id, u32(CREDIT))); }
		};
		const accepted = (st, payload) => {
			st.held += payload.length + PACKET_COST;
			held += payload.length + PACKET_COST;
			if (held > MAX_HELD) {
				let most = st;
				for (const s of streams.values()) if (s.held > most.held) most = s;
				say(`closed stream ${most.id}: ${most.held} bytes that its connection has not taken`);
				closeStream(most, R_THROTTLED);
			}
			if (!live(st)) return;
			if (st.connected) write(st, payload);
			else st.queue.push(payload);
		};

		const onWisp = (m) => {
			if (m.length < 5) return;
			const type = m[0], id = m.readUInt32LE(1), payload = m.subarray(5);
			const refuseStream = (reason) => send(packet(CLOSE, id, Buffer.from([reason])));
			if (type === CONNECT) {
				if (id === 0 || streams.has(id) || payload.length < 4) return refuseStream(R_INVALID);
				if (payload[0] !== TCP) { stats.blocked++; return refuseStream(R_BLOCKED); }
				if (streams.size >= MAX_STREAMS || resolving >= MAX_STREAMS || lookups >= MAX_LOOKUPS) return refuseStream(R_THROTTLED);
				const port = payload.readUInt16LE(1);
				const host = payload.subarray(3).toString("utf8").toLowerCase().replace(/\.$/, "");
				if (!host || host.length > 253) return refuseStream(R_INVALID);
				void open(id, port, host);
			} else if (type === DATA) {
				const st = streams.get(id);
				if (st && payload.length) accepted(st, own(payload));
			} else if (type === CLOSE) {
				const st = streams.get(id);
				if (st) closeStream(st, null);
			}
		};

		const onBytes = (chunk) => {
			if (closed) return;
			buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
			while (buf.length >= 2 && !closed) {
				const fin = buf[0] & 0x80, op = buf[0] & 0x0f, masked = buf[1] & 0x80;
				let len = buf[1] & 0x7f, off = 2;
				if (op >= 0x8 && (!fin || len > 125)) return abort("sent an invalid control frame");
				if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
				else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
				if (!masked) return abort("sent a frame without a mask");
				if (op < 0x8) {
					if ((op === 0x0) !== (frags !== null)) return abort("sent a frame out of order");
					if (len + (frags ? fragBytes : 0) > MAX_FRAME) return abort(`sent a message over ${MAX_FRAME} bytes`);
				}
				if (buf.length < off + 4 + len) return;
				const mask = buf.subarray(off, off + 4);
				const payload = Buffer.from(buf.subarray(off + 4, off + 4 + len));
				for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3];
				buf = buf.subarray(off + 4 + len);
				if (op === 0x8) { shutdown(); return finish(socket, wsFrame(0x8, Buffer.alloc(0))); }
				if (op === 0x9) { sendFrame(0xa, payload); continue; }
				if (op >= 0x8) continue;
				if (op !== 0x0) { frags = []; fragBytes = 0; }
				if (len) { frags.push(fin ? payload : own(payload)); fragBytes += len + PACKET_COST; }
				if (fin) {
					const msg = frags.length === 1 ? frags[0] : Buffer.concat(frags);
					frags = null;
					onWisp(msg);
				}
			}
		};
		socket.on("data", onBytes);
		socket.on("error", shutdown);
		// A page that goes away without a close frame: an HTTP server's sockets stay half open.
		socket.on("end", () => { shutdown(); finish(socket); });
		socket.on("close", () => { shutdown(); sockets.delete(socket); });
		if (head?.length) onBytes(Buffer.from(head));
	});

	return {
		stats,
		close() {
			for (const s of [...sockets, ...refused]) { try { s.destroy(); } catch {} }
		},
	};
}
