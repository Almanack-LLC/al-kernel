// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// fbsd_tty_host.mjs on its own; the test speaks fbsd-ttyd's side of the protocol:
//
//   splits       a session's first line and three frames, with lengths and bytes that
//                are not UTF-8, cut in two at every place and sent byte by byte: the
//                same bytes come out, then the exit status
//   order        onOpen comes before the first output, and before an exit that is
//                in the same segment as the first line; then open() resolves
//   drop_opening dropAll() rejects an open() at once that the guest has not connected,
//                and hangs up the others; no session and no timer is left
//   control_gone the same when fbsd-ttyd goes away, and when another one takes over;
//                a session that connects after that is refused
//   timeout      without the guest open() rejects after its time
//   bad_lines    an unknown session, a second connection for one, a line that is no
//                session's, and endless ones on both ports are hung up
//
//   node test_tty_host_unit.mjs [--host FILE] [--out FILE]

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const { values: opt } = parseArgs({ options: { host: { type: "string", default: path.join(import.meta.dirname, "fbsd_tty_host.mjs") }, out: { type: "string" } } });
const { FbsdTtyHost, HOST_ADDR, HOST_PORT } = await import(pathToFileURL(path.resolve(opt.host)).href);
const enc = new TextEncoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const timers = () => process.getActiveResourcesInfo().filter((x) => x === "Timeout").length;

/** The guest's end of a connection to `port`. */
function dial(backend, port) {
	const c = { got: [], closed: false, err: null };
	c.conn = backend.connect({ host: HOST_ADDR, port }, { onConnect() {}, onData: (d) => c.got.push(Buffer.from(d)), onEnd() {}, onDrain() {}, onClose: (e) => { c.closed = true; c.err = e; } });
	c.send = (b) => c.conn.write(typeof b === "string" ? enc.encode(b) : b);
	return c;
}
const inner = { connect() { throw new Error("nothing else is dialled"); }, lookup: async () => [] };
async function daemon(tty = new FbsdTtyHost()) {
	const b = tty.backend(inner), control = dial(b, HOST_PORT);
	control.send("FBSD-TTYD 1\n");
	await tty.ready();
	return { tty, b, control };
}
const frame = (type, body) => Buffer.concat([Buffer.from([type, body.length >> 8, body.length & 255]), body]);
const settled = (p) => Promise.race([p.then(() => "resolved", (e) => `rejected: ${e.message}`), sleep(50).then(() => "pending")]);

const cases = {
	async splits() {
		const body = [Buffer.alloc(128, 0x41), Buffer.from("中文\u{1f600}\xff", "utf8"), Buffer.from(Array.from({ length: 256 }, (_, i) => 255 - i))];
		const want = Buffer.concat(body);
		const { tty, b } = await daemon();
		let bad = 0, n = 0;
		const run = async (cut) => {
			const got = [];
			let exit = null;
			const opening = tty.open({ onData: (d) => got.push(Buffer.from(d)), onExit: (e) => { exit = e; } });
			const bytes = Buffer.concat([Buffer.from(`session ${tty.nextId - 1}\n`), ...body.map((x) => frame(0, x)), frame(2, Buffer.from([0, 0, 0x81, 0]))]);
			const s = dial(b, HOST_PORT + 1);
			for (const part of cut(bytes)) if (part.length) s.send(part);
			s.conn.end();
			await opening;
			n++;
			if (!Buffer.concat(got).equals(want) || exit?.status !== 0x8100) bad++;
		};
		const length = 11 + want.length + 16;
		for (let i = 0; i <= length; i++) await run((x) => [x.subarray(0, i), x.subarray(i)]);
		await run((x) => Array.from(x, (_, i) => x.subarray(i, i + 1)));
		return { ok: bad === 0 && tty.sessions.size === 0, ways: n, bad };
	},
	async order() {
		const { tty, b } = await daemon();
		const seen = [];
		const opening = tty.open({ onOpen: (s) => seen.push(`open ${s.id}`), onData: (d) => seen.push(`data ${d.length}`), onExit: ({ status }) => seen.push(`exit ${status}`) }).then((s) => seen.push(`resolved ${s.id}`));
		const s = dial(b, HOST_PORT + 1);
		s.send(Buffer.concat([Buffer.from("session 1\n"), frame(0, Buffer.from("FreeBSD\n")), frame(2, Buffer.alloc(4))]));
		s.conn.end();
		await opening;
		return { ok: seen.join() === "open 1,data 8,exit 0,resolved 1", seen };
	},
	async drop_opening() {
		const { tty, b } = await daemon();
		const before = timers();
		let hung = 0;
		const attached = tty.open({ onExit: () => { hung++; } });
		dial(b, HOST_PORT + 1).send("session 1\n");
		await attached;
		const opening = [tty.open(), tty.open()];
		const results = opening.map(settled);
		tty.dropAll();
		const r = await Promise.all(results);
		await sleep(60);	// settled()'s own timers
		return { ok: r.every((x) => x === "rejected: the system has halted") && hung === 1 && tty.sessions.size === 0 && timers() === before, r, sessions: tty.sessions.size };
	},
	async control_gone() {
		const { tty, b, control } = await daemon();
		const first = settled(tty.open({ timeoutMs: 1000 }));
		control.conn.destroy();
		const r1 = await first;
		const late = dial(b, HOST_PORT + 1);
		late.send("session 1\n");
		await daemon(tty);
		const second = settled(tty.open({ timeoutMs: 1000 }));
		await daemon(tty);
		const r2 = await second;
		const ok = tty.open();
		dial(b, HOST_PORT + 1).send(`session ${tty.nextId - 1}\n`);
		return { ok: [r1, r2].every((x) => x === "rejected: fbsd-ttyd has disconnected") && late.closed && (await settled(ok)) === "resolved" && tty.sessions.size === 1, r1, r2, late: late.closed };
	},
	async timeout() {
		const { tty } = await daemon();
		const t = Date.now();
		const r = await tty.open({ timeoutMs: 60 }).then(() => "resolved", (e) => e.message);
		return { ok: r === "session 1: the guest did not connect" && Date.now() - t >= 55 && tty.sessions.size === 0, r };
	},
	async bad_lines() {
		const { tty, b, control } = await daemon();
		const hung = {};
		const opened = tty.open();
		const first = dial(b, HOST_PORT + 1);
		first.send("session 1\n");
		await opened;
		// Session 2 is waiting: a line for it that does not end is none.
		const waiting = settled(tty.open({ timeoutMs: 20 }));
		for (const [name, text] of Object.entries({ unknown: "session 9\n", again: "session 1\n", other: "sessions 1\n", padded: " session 1\n", endless: "x".repeat(300), endless_id: `session ${"0".repeat(247)}2`, endless_line: "session 1" + " ".repeat(300) + "\n" })) {
			const c = dial(b, HOST_PORT + 1);
			c.send(text);
			hung[name] = c.closed;
		}
		const c = dial(b, HOST_PORT);
		for (let i = 0; i < 300; i++) c.send("x");
		hung.control = c.closed;
		const r = await waiting;
		return { ok: Object.values(hung).every(Boolean) && r === "rejected: session 2: the guest did not connect" && !first.closed && !control.closed, hung, waiting: r };
	},
};

const report = { cases: {}, passed: true };
for (const [name, f] of Object.entries(cases)) {
	let r;
	try { r = await f(); } catch (e) { r = { ok: false, error: e.message }; }
	report.cases[name] = r;
	report.passed &&= r.ok;
	console.log(r.ok ? "ok  " : "FAIL", name, JSON.stringify({ ...r, ok: undefined }));
}
if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(report, null, 2) + "\n");
console.log(report.passed ? "passed" : "FAILED");
process.exit(report.passed ? 0 : 1);
