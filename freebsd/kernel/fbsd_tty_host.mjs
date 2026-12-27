// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The host side of fbsd-ttyd (freebsd/root/ttyd/fbsd-ttyd.c): terminal
// sessions on guest pseudo-terminals, carried by the guest's own network.
//
// NetStack only carries connections the guest opens, so fbsd-ttyd dials
// out: HOST_ADDR:HOST_PORT for control, HOST_PORT + 1 once per session.
// HOST_ADDR is 192.0.2.1, in TEST-NET-1 (RFC 5737), which nothing routes:
// not the gateway, which NetStack refuses, or sends to the host's own
// loopback with hostLoopback. backend(inner) wraps a NetBackend:
// connections to HOST_ADDR on those two ports stay in this page (no
// socket, no relay), everything else goes to `inner` unchanged. It works
// the same in Node and in a browser.
//
//   const tty = new FbsdTtyHost();
//   new NetStack({ backend: tty.backend(inner) });
//   await tty.ready();                       // fbsd-ttyd connected
//   const s = await tty.open({ cols, rows, onData, onExit });
//   s.write(bytes); s.resize(cols, rows); s.close();
//
// Protocol (fbsd-ttyd.c has it too): the control connection starts with
// "FBSD-TTYD 1\n"; the host sends "open ID COLS ROWS\n". A session
// connection starts with "session ID\n", then frames of type (1 byte),
// length (2 bytes, big-endian) and payload: 0 data, 1 window size (host to
// guest: cols, rows as 2-byte big-endian), 2 exit (guest to host: the
// shell's wait status, 4 bytes big-endian). Closing a session from the
// host hangs up its terminal.

export const HOST_ADDR = "192.0.2.1";
export const HOST_PORT = 7071;
const HELLO = "FBSD-TTYD 1";
const F_DATA = 0, F_WINSIZE = 1, F_EXIT = 2;
const MAX_FRAME = 0xffff;

const enc = new TextEncoder();
const dec = new TextDecoder();

function frame(type, payload) {
	const out = new Uint8Array(3 + payload.length);
	out[0] = type;
	out[1] = payload.length >> 8;
	out[2] = payload.length & 0xff;
	out.set(payload, 3);
	return out;
}

/** A NetConnection served in this page; `peer` is the NetStack's side. */
class LocalConnection {
	constructor(ev, onBytes, onGone) {
		this.ev = ev;
		this.onBytes = onBytes;
		this.onGone = onGone;
		this.closed = false;
		this.paused = false;
		this.pending = [];
		this.buffered = 0;
		queueMicrotask(() => { if (!this.closed) ev.onConnect(); });
	}
	// NetStack -> here (bytes from the guest).
	write(data) { if (!this.closed) this.onBytes(data.slice()); }
	end() { this.shut(null); }
	destroy() { this.closed = true; this.onGone(); }
	pause() { this.paused = true; }
	resume() {
		this.paused = false;
		while (!this.paused && this.pending.length && !this.closed) this.ev.onData(this.pending.shift());
	}
	// here -> NetStack (bytes to the guest).
	send(data) {
		if (this.closed) return;
		if (this.paused) this.pending.push(data);
		else this.ev.onData(data);
	}
	shut(err) {
		if (this.closed) return;
		this.closed = true;
		this.ev.onEnd();
		this.ev.onClose(err);
		this.onGone();
	}
}

export class FbsdTtyHost {
	constructor({ port = HOST_PORT } = {}) {
		this.port = port;
		this.control = null;
		this.nextId = 1;
		this.sessions = new Map();	// id -> session state
		this.waiters = [];
		this.hellos = 0;	// control connections that said hello
		this.onReady = null;	// (ready: boolean) => void, on connect and disconnect
	}

	/** `inner` with the two fbsd-ttyd ports served here. */
	backend(inner) {
		return {
			connect: (addr, ev) => {
				if (addr.host === HOST_ADDR && addr.port === this.port) return this.acceptControl(ev);
				if (addr.host === HOST_ADDR && addr.port === this.port + 1) return this.acceptSession(ev);
				return inner.connect(addr, ev);
			},
			udp: inner.udp ? (addr, ev) => inner.udp(addr, ev) : undefined,
			lookup: (name) => inner.lookup(name),
			ping: inner.ping ? (h, t) => inner.ping(h, t) : undefined,
			close: () => { this.dropAll(); inner.close?.(); },
		};
	}

	/** Resolves once fbsd-ttyd has connected and said hello. */
	ready() {
		if (this.control?.hello) return Promise.resolve();
		return new Promise((resolve) => this.waiters.push(resolve));
	}

	acceptControl(ev) {
		let buf = "";
		const state = { hello: false, conn: null };
		state.conn = new LocalConnection(ev, (data) => {
			buf += dec.decode(data, { stream: true });
			let nl;
			while ((nl = buf.indexOf("\n")) >= 0) {
				const line = buf.slice(0, nl);
				buf = buf.slice(nl + 1);
				if (!state.hello && line === HELLO) {
					state.hello = true;
					this.hellos++;
					if (this.control && this.control !== state) this.control.conn.shut(null);
					this.control = state;
					for (const w of this.waiters.splice(0)) w();
					this.onReady?.(true);
				}
			}
		}, () => {
			if (this.control !== state) return;
			this.control = null;
			this.onReady?.(false);
		});
		return state.conn;
	}

	acceptSession(ev) {
		let head = "", s = null;
		const conn = new LocalConnection(ev, (data) => {
			if (!s) {
				head += dec.decode(data);
				const nl = head.indexOf("\n");
				if (nl < 0) return;
				const m = /^session (\d+)$/.exec(head.slice(0, nl));
				s = m && this.sessions.get(Number(m[1]));
				if (!s || s.conn) { conn.shut(new Error("unknown session")); return; }
				s.conn = conn;
				const after = enc.encode(head.slice(nl + 1));
				s.attached();
				if (after.length) this.sessionBytes(s, after);
				return;
			}
			this.sessionBytes(s, data);
		}, () => { if (s) this.ended(s, null); });
		return conn;
	}

	sessionBytes(s, data) {
		const all = new Uint8Array(s.rest.length + data.length);
		all.set(s.rest);
		all.set(data, s.rest.length);
		let p = 0;
		while (all.length - p >= 3) {
			const n = all[p + 1] << 8 | all[p + 2];
			if (all.length - p < 3 + n) break;
			const body = all.subarray(p + 3, p + 3 + n);
			if (all[p] === F_DATA) s.onData(body.slice());
			else if (all[p] === F_EXIT && n === 4) s.status = (body[0] << 24 | body[1] << 16 | body[2] << 8 | body[3]) >>> 0;
			p += 3 + n;
		}
		s.rest = all.slice(p);
	}

	ended(s, err) {
		if (s.done) return;
		s.done = true;
		this.sessions.delete(s.id);
		s.onExit?.({ status: s.status, error: err });
	}

	/**
	 * A new session: a login shell on a new guest pty. Resolves when the
	 * guest has connected it; rejects after `timeoutMs` without fbsd-ttyd.
	 */
	open({ cols = 80, rows = 24, onData = () => {}, onExit = () => {}, timeoutMs = 10000 } = {}) {
		if (!this.control?.hello) return Promise.reject(new Error("fbsd-ttyd is not connected"));
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => { this.sessions.delete(id); reject(new Error(`session ${id}: the guest did not connect`)); }, timeoutMs);
			const s = {
				id, conn: null, rest: new Uint8Array(0), status: null, done: false, onData, onExit,
				attached: () => { clearTimeout(timer); resolve(handle); },
			};
			const handle = {
				id,
				write: (bytes) => {
					const b = typeof bytes === "string" ? enc.encode(bytes) : bytes;
					for (let i = 0; i < b.length; i += MAX_FRAME) s.conn?.send(frame(F_DATA, b.subarray(i, i + MAX_FRAME)));
				},
				resize: (c, r) => s.conn?.send(frame(F_WINSIZE, new Uint8Array([c >> 8, c & 0xff, r >> 8, r & 0xff]))),
				close: () => s.conn?.shut(null),
			};
			this.sessions.set(id, s);
			this.control.conn.send(enc.encode(`open ${id} ${cols} ${rows}\n`));
		});
	}

	dropAll() {
		for (const s of [...this.sessions.values()]) s.conn?.shut(null);
		this.control?.conn.shut(null);
	}
}
