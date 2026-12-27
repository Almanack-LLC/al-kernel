// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Clean-room MIT Wisp v1 loopback test server for FreeBSD/Wasm browser
// networking acceptance tests.
//
// Provenance: written from scratch using Node.js built-ins (node:http,
// node:net, node:crypto) strictly from the Wisp v1 wire protocol specification
// (0x01 CONNECT, 0x02 DATA, 0x03 CONTINUE, 0x04 CLOSE) and RFC 6455 WebSocket
// framing. No GPL or third-party Wisp server code was read or used.
//
// Security: listens ONLY on 127.0.0.1 and connects ONLY to hosts explicitly
// permitted by `allowHosts` / `hostMap` (loopback-only test relay).

import { createHash } from "node:crypto";
import { createServer } from "node:http";
import net from "node:net";

const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WISP_CONNECT = 0x01;
const WISP_DATA = 0x02;
const WISP_CONTINUE = 0x03;
const WISP_CLOSE = 0x04;
const STREAM_TCP = 0x01;
const INITIAL_CREDIT = 128;

function encodeWsFrame(opcode, payload) {
	const len = payload.length;
	let hdr;
	if (len < 126) {
		hdr = Buffer.allocUnsafe(2);
		hdr[0] = 0x80 | (opcode & 0x0f);
		hdr[1] = len;
	} else if (len < 65536) {
		hdr = Buffer.allocUnsafe(4);
		hdr[0] = 0x80 | (opcode & 0x0f);
		hdr[1] = 126;
		hdr.writeUInt16BE(len, 2);
	} else {
		hdr = Buffer.allocUnsafe(10);
		hdr[0] = 0x80 | (opcode & 0x0f);
		hdr[1] = 127;
		hdr.writeBigUInt64BE(BigInt(len), 2);
	}
	return Buffer.concat([hdr, payload]);
}

function makeWispPacket(type, streamId, payload = Buffer.alloc(0)) {
	const buf = Buffer.allocUnsafe(5 + payload.length);
	buf[0] = type;
	buf.writeUInt32LE(streamId >>> 0, 1);
	if (payload.length > 0) payload.copy(buf, 5);
	return buf;
}

function makeContinuePacket(streamId, credit) {
	const p = Buffer.allocUnsafe(4);
	p.writeUInt32LE(credit >>> 0, 0);
	return makeWispPacket(WISP_CONTINUE, streamId, p);
}

function makeClosePacket(streamId, reason) {
	return makeWispPacket(WISP_CLOSE, streamId, Buffer.from([reason & 0xff]));
}

/**
 * Attach the loopback-only Wisp v1 WebSocket upgrade handler to an existing
 * Node http.Server (so the browser can connect same-origin under strict
 * `connect-src 'self'` CSP).
 */
export function attachWispUpgrade(httpServer, opts = {}) {
	const hostMap = opts.hostMap ?? { "wisp.p21.local": "127.0.0.1" };
	const allowPorts = opts.allowPorts ?? null;
	const activeSockets = new Set();
	const stats = { wsConnections: 0, tcpStreams: 0, tcpBlocked: 0, rxBytes: 0, txBytes: 0 };

	httpServer.on("upgrade", (req, socket) => {
		const key = req.headers["sec-websocket-key"];
		if (!key || typeof key !== "string") {
			socket.destroy();
			return;
		}
		const accept = createHash("sha1").update(key + WS_MAGIC).digest("base64");
		socket.write(
			"HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			`Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
		);
		socket.setNoDelay(true);
		activeSockets.add(socket);
		stats.wsConnections++;

		const streams = new Map();
		const sendBinary = (buf) => {
			if (!socket.destroyed && socket.writable) {
				socket.write(encodeWsFrame(0x02, buf));
			}
		};

		// Wisp v1 handshake: send initial per-stream packet credit on stream 0.
		sendBinary(makeContinuePacket(0, INITIAL_CREDIT));

		const closeAllStreams = () => {
			for (const st of streams.values()) {
				try { st.sock.destroy(); } catch {}
			}
			streams.clear();
		};

		const handleWisp = (msg) => {
			if (msg.length < 5) return;
			const type = msg[0];
			const streamId = msg.readUInt32LE(1);
			const payload = msg.subarray(5);

			if (type === WISP_CONNECT) {
				if (payload.length < 4) {
					sendBinary(makeClosePacket(streamId, 0x41));
					return;
				}
				const streamType = payload[0];
				const port = payload.readUInt16LE(1);
				const host = payload.subarray(3).toString("utf8").toLowerCase().replace(/\.$/, "");
				if (streamType !== STREAM_TCP) {
					sendBinary(makeClosePacket(streamId, 0x48));
					return;
				}
				const targetHost = hostMap[host];
				if (!targetHost || (allowPorts && !allowPorts.has(port))) {
					stats.tcpBlocked++;
					sendBinary(makeClosePacket(streamId, 0x48));
					return;
				}
				stats.tcpStreams++;
				const sock = net.connect({ host: targetHost, port, noDelay: true });
				const st = { sock, closed: false, rxPackets: 0 };
				streams.set(streamId, st);

				sock.on("data", (chunk) => {
					if (st.closed) return;
					stats.txBytes += chunk.length;
					// Split into <= 32 KiB Wisp DATA packets for smooth streaming.
					for (let off = 0; off < chunk.length; off += 32768) {
						sendBinary(makeWispPacket(WISP_DATA, streamId, chunk.subarray(off, Math.min(off + 32768, chunk.length))));
					}
				});
				sock.on("error", (err) => {
					if (st.closed) return;
					st.closed = true;
					streams.delete(streamId);
					const reason = err?.code === "ECONNREFUSED" ? 0x44 : 0x03;
					sendBinary(makeClosePacket(streamId, reason));
				});
				sock.on("close", () => {
					if (st.closed) return;
					st.closed = true;
					streams.delete(streamId);
					sendBinary(makeClosePacket(streamId, 0x02));
				});
			} else if (type === WISP_DATA) {
				const st = streams.get(streamId);
				if (!st || st.closed) return;
				stats.rxBytes += payload.length;
				st.sock.write(payload);
				st.rxPackets++;
				if (st.rxPackets >= 16) {
					st.rxPackets = 0;
					sendBinary(makeContinuePacket(streamId, INITIAL_CREDIT));
				}
			} else if (type === WISP_CLOSE) {
				const st = streams.get(streamId);
				if (st) {
					st.closed = true;
					streams.delete(streamId);
					try { st.sock.destroy(); } catch {}
				}
			}
		};

		// Minimal RFC 6455 frame parser (supports fragmented & multi-frame TCP reads).
		let rxBuf = Buffer.alloc(0);
		socket.on("data", (chunk) => {
			rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);
			while (rxBuf.length >= 2) {
				const b0 = rxBuf[0];
				const b1 = rxBuf[1];
				const opcode = b0 & 0x0f;
				const masked = (b1 & 0x80) !== 0;
				let payloadLen = b1 & 0x7f;
				let off = 2;
				if (payloadLen === 126) {
					if (rxBuf.length < 4) break;
					payloadLen = rxBuf.readUInt16BE(2);
					off = 4;
				} else if (payloadLen === 127) {
					if (rxBuf.length < 10) break;
					payloadLen = Number(rxBuf.readBigUInt64BE(2));
					off = 10;
				}
				const maskLen = masked ? 4 : 0;
				const frameLen = off + maskLen + payloadLen;
				if (rxBuf.length < frameLen) break;

				let payload = Buffer.from(rxBuf.subarray(off + maskLen, frameLen));
				if (masked) {
					const mask = rxBuf.subarray(off, off + 4);
					for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
				}
				rxBuf = rxBuf.subarray(frameLen);

				if (opcode === 0x02) {
					handleWisp(payload);
				} else if (opcode === 0x09) {
					if (!socket.destroyed && socket.writable) socket.write(encodeWsFrame(0x0a, payload));
				} else if (opcode === 0x08) {
					closeAllStreams();
					if (!socket.destroyed && socket.writable) socket.write(encodeWsFrame(0x08, Buffer.alloc(0)));
					socket.end();
					return;
				}
			}
		});

		socket.on("close", () => {
			activeSockets.delete(socket);
			closeAllStreams();
		});
		socket.on("error", () => {
			activeSockets.delete(socket);
			closeAllStreams();
		});
	});

	return {
		stats,
		dropAllClients() {
			for (const s of activeSockets) {
				try { s.destroy(); } catch {}
			}
			activeSockets.clear();
		},
		close() {
			for (const s of activeSockets) {
				try { s.destroy(); } catch {}
			}
			activeSockets.clear();
		},
	};
}

/**
 * Start a standalone loopback-only Wisp v1 WebSocket server.
 */
export function startWispTestServer(opts = {}) {
	const httpServer = createServer((_req, res) => {
		res.writeHead(426, { "Content-Type": "text/plain" });
		res.end("Upgrade Required\n");
	});
	const handle = attachWispUpgrade(httpServer, opts);
	return new Promise((resolve) => {
		httpServer.listen(0, "127.0.0.1", () => {
			const port = httpServer.address().port;
			resolve({
				port,
				url: `ws://127.0.0.1:${port}/`,
				stats: handle.stats,
				dropAllClients: handle.dropAllClients,
				close() {
					handle.close();
					httpServer.close();
				},
			});
		});
	});
}
