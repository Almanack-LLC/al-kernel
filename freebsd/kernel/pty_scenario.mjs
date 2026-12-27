// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.3 terminal sessions: one scenario for Node (test_p23_pty_node.mjs)
// and Chromium (test_p23_pty_browser.mjs). It boots the interactive root
// with a NetStack whose backend is FbsdTtyHost's (fbsd_tty_host.mjs) around
// `inner`, and then checks:
//   autostart    fbsd-ttyd connects by itself (/.profile starts it when the
//                guest has a network); once only, as no session's login
//                shell starts another (checked at the end)
//   independent  two sessions, each a login shell of its own (own $$), with
//                the size it was opened with (stty size)
//   resize       a resize reaches the pty (stty size)
//   unicode      UTF-8 typed in a session comes back intact; the login
//                shell has LANG=C.UTF-8 (/.profile) and TERM=xterm
//   interrupt    Ctrl-C kills the session's foreground child (exit 130) and
//                leaves the shell, and the other session, working
//   console      the console shell still answers while both sessions run
//   vi           vi in a session writes a file that the other one reads
//   hangup       closing a session from the host ends its shell (SIGHUP):
//                alive before, gone after, seen from the other session
//   exit         `exit 7` in a session reaches the host as wait status 7<<8
//   halt         the kernel halts cleanly
// and, with `pkgRepo` (an FBSD_PKG_REPO URL that `inner` serves):
//   parallel_install  while one session runs `fbsd-pkg install sed awk
//                flua` PKG_INSTALLS times onto a tmpfs /data, keystrokes
//                typed in the other echo back: at least PKG_MIN_SAMPLES,
//                p95 under PKG_P95_MS (the PB3 gate), every install exit 0
//
//   runPtyScenario({ Kernel, NetStack, FbsdTtyHost, inner, netOptions,
//                    module, initrd, pkgRepo, log })
//     -> { passed, checks, got, error, console, sessions }

const enc = new TextEncoder();
export const PKG_INSTALLS = 3, PKG_MIN_SAMPLES = 30, PKG_P95_MS = 100;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function quantile(a, q) {
	const s = [...a].sort((x, y) => x - y);
	return s.length ? Number(s[Math.max(0, Math.ceil(q * s.length) - 1)].toFixed(2)) : null;
}

export async function runPtyScenario({ Kernel, NetStack, FbsdTtyHost, inner, netOptions = {}, module, initrd, pkgRepo = null, memoryMiB = 256, log = () => {} }) {
	const tty = new FbsdTtyHost();
	const net = new NetStack({ ...netOptions, backend: tty.backend(inner) });
	const dec = new TextDecoder();
	let con = "", stage = 0, halted = false;
	const checks = {}, got = {};
	let sessionOut = ["", ""];
	let started, startedOk;
	const startedP = new Promise((res, rej) => { startedOk = res; started = rej; });
	const k = new Kernel({
		module, memoryMiB, cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0", initrd, cpus: 1, jit: false, net, log: () => {},
		write: (c) => {
			con += dec.decode(c, { stream: true });
			if (stage === 0 && /Enter full pathname of shell or RETURN/.test(con)) { stage = 1; setTimeout(() => k.sendInput(enc.encode("\n")), 20); }
			else if (stage === 1 && /(?:^|\n)# $/.test(con)) { stage = 2; startedOk(); }
		},
	});
	const waitFor = async (get, re, ms = 30000) => {
		const t0 = Date.now();
		for (;;) {
			const m = get().match(re);
			if (m) return m;
			if (Date.now() - t0 > ms) throw new Error(`timeout waiting for ${re} in ${JSON.stringify(get().slice(-300))}`);
			await sleep(25);
		}
	};
	const bootP = k.boot().then(() => { halted = true; });

	async function scenario() {
		await startedP;
		await Promise.race([tty.ready(), sleep(60000).then(() => { throw new Error("fbsd-ttyd did not connect by itself"); })]);
		log("fbsd-ttyd connected");

		const outs = ["", ""], exits = [null, null], ss = [];
	sessionOut = outs;
		const sizes = [[100, 30], [101, 31]];
		for (const i of [0, 1]) {
			ss.push(await tty.open({ cols: sizes[i][0], rows: sizes[i][1],
				onData: (b) => { outs[i] += dec.decode(b, { stream: true }); }, onExit: (e) => { exits[i] = e; } }));
		}
		for (const i of [0, 1]) await waitFor(() => outs[i], /# $/);
		const ids = [];
		for (const i of [0, 1]) {
			ss[i].write(`stty size; echo ID${i}_$$_\${LANG}_\${TERM}_\r`);
			const m = await waitFor(() => outs[i], new RegExp(`(\\d+) (\\d+)\\r\\nID${i}_(\\d+)_([^_]*)_([^_]*)_\\r`));
			ids.push({ rows: Number(m[1]), cols: Number(m[2]), pid: Number(m[3]), lang: m[4], term: m[5] });
		}
		got.sessions = ids;
		checks.independent = ids[0].pid !== ids[1].pid && ids.every((s, i) => s.cols === sizes[i][0] && s.rows === sizes[i][1]);

		ss[0].resize(132, 43);
		await sleep(200);
		ss[0].write("stty size; echo RS_\r");
		const rs = await waitFor(() => outs[0], /\r\n(\d+) (\d+)\r\nRS_\r/);
		got.resize = `${rs[2]}x${rs[1]}`;
		checks.resize = rs[1] === "43" && rs[2] === "132";

		ss[1].write("printf '%s=[%s]\\n' U8 '你好，世界'\r");
		got.unicode = (await waitFor(() => outs[1], /U8=\[(.*?)\]\r/))[1];
		checks.unicode = got.unicode === "你好，世界" && ids.every((s) => s.lang === "C.UTF-8" && s.term === "xterm") && !outs[1].includes("\ufffd");

		ss[0].write("/bin/sh -c 'while :; do :; done'\r");
		await sleep(500);
		ss[0].write("\x03");
		await waitFor(() => outs[0], /\^C\r?\n# $/);
		ss[0].write("echo INT_$?_\r");
		got.interrupt = Number((await waitFor(() => outs[0], /INT_(\d+)_\r/))[1]);
		ss[1].write("echo OTHER_OK\r");
		await waitFor(() => outs[1], /OTHER_OK\r/);
		checks.interrupt = got.interrupt === 130;

		const conMark = con.length;
		k.sendInput(enc.encode("echo CONSOLE_OK\r"));
		await waitFor(() => con.slice(conMark), /CONSOLE_OK\r/);
		checks.console = true;

		if (pkgRepo) {
			ss[0].write("mount -t tmpfs tmpfs /data && echo DATA_OK\r");
			await waitFor(() => outs[0], /DATA_OK\r/);
			const pkgMark = outs[0].length;
			ss[0].write(`i=0; while [ $i -lt ${PKG_INSTALLS} ]; do FBSD_PKG_PREFIX=/data/r$i FBSD_PKG_REPO=${pkgRepo} /usr/bin/fbsd-pkg install sed awk flua >/dev/null || break; i=$((i+1)); done; echo PKG_DONE_\${i}_\r`);
			const samples = [];
			let lost = 0, n = 0;
			while (!/PKG_DONE_\d+_\r/.test(outs[0].slice(pkgMark))) {
				const ch = String.fromCharCode(97 + (n % 26));
				if (n % 6 === 0) { ss[1].write("\x15"); await sleep(30); }
				n++;
				const mark = outs[1].length, t = performance.now();
				ss[1].write(ch);
				try {
					await waitFor(() => outs[1].slice(mark), new RegExp(ch), 5000);
					samples.push(performance.now() - t);
				} catch { lost++; }
				await sleep(20);
				if (n > 5000) break;
			}
			ss[1].write("\x15");
			const done = Number((await waitFor(() => outs[0].slice(pkgMark), /PKG_DONE_(\d+)_\r/, 120000))[1]);
			ss[0].write("/data/r0/bin/awk 'BEGIN{print 6*7}' | /data/r0/bin/sed 's/^/AWKSED_/'\r");
			const ran = (await waitFor(() => outs[0], /AWKSED_(\d+)\r/))[1];
			got.parallel_install = { installs: done, samples: samples.length, lost, p50_ms: quantile(samples, 0.5), p95_ms: quantile(samples, 0.95), max_ms: quantile(samples, 1), ran };
			checks.parallel_install = done === PKG_INSTALLS && lost === 0 && samples.length >= PKG_MIN_SAMPLES && got.parallel_install.p95_ms < PKG_P95_MS && ran === "42";
		}

		ss[0].write("mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp && echo TMP_OK\r");
		await waitFor(() => outs[0], /TMP_OK\r/);
		const viMark = outs[0].length;
		ss[0].write("vi /tmp/pty.txt\r");
		// nvi reports the missing encoding conversion (gaps.txt) and may ask
		// for a key before it edits.
		const vs = await waitFor(() => outs[0].slice(viMark), /Press any key to continue|new file/);
		if (/Press any key/.test(vs[0])) ss[0].write("\r");
		await sleep(500);
		ss[0].write("i世界 vi\x1b");
		await sleep(300);
		ss[0].write(":wq\r");
		await waitFor(() => outs[0], /# $/, 30000);
		ss[1].write("read -r l < /tmp/pty.txt; printf '%s=[%s]\\n' VI \"$l\"\r");
		got.vi = (await waitFor(() => outs[1], /VI=\[(.*?)\]\r/))[1];
		checks.vi = got.vi === "世界 vi";

		const pid1 = ids[1].pid;
		ss[0].write(`kill -0 ${pid1} && echo PRE_${pid1}_\r`);
		await waitFor(() => outs[0], new RegExp(`PRE_${pid1}_\\r`));
		const t0 = Date.now();
		ss[1].close();
		ss[0].write(`n=0; while kill -0 ${pid1} 2>/dev/null && [ $n -lt 100000 ]; do n=$((n+1)); done; kill -0 ${pid1} 2>/dev/null && echo HUP_ALIVE_ || echo HUP_GONE_\r`);
		const hup = await waitFor(() => outs[0], /(HUP_ALIVE_|HUP_GONE_)\r/, 60000);
		got.hangup = { result: hup[1], ms: Date.now() - t0 };
		checks.hangup = hup[1] === "HUP_GONE_";

		ss[0].write("exit 7\r");
		await waitFor(() => (exits[0] ? "x" : ""), /x/);
		got.exit = exits[0];
		checks.exit = exits[0].status === 7 << 8;
		// Three login shells read /.profile; none started a second daemon.
		got.hellos = tty.hellos;
		checks.autostart = tty.hellos === 1;

		k.sendInput(enc.encode("kill -USR2 1\r"));
		await Promise.race([bootP, sleep(60000)]);
		checks.halt = halted;
	}

	let error = null;
	try {
		await scenario();
	} catch (e) {
		error = String(e?.stack ?? e);
		try { k.sendInput(enc.encode("kill -USR2 1\r")); } catch {}
		await Promise.race([bootP, sleep(20000)]);
	}
	const names = ["autostart", "independent", "resize", "unicode", "interrupt", "console", ...(pkgRepo ? ["parallel_install"] : []), "vi", "hangup", "exit", "halt"];
	for (const n of names) checks[n] = checks[n] === true;
	return { passed: !error && names.every((n) => checks[n]), checks, got, error, console: con.slice(-2000), sessions: sessionOut.map((o) => o.slice(-3000)) };
}
