// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Start a UFS2 system disk (mkimage.py), run stock programs from it and shut
// down: the same list in Node (probe_node.mjs) and in Chrome
// (probe_chrome.mjs). Normally the disk has the layer, and the list runs in the
// session of `user` on the console; with `single` it runs in the single-user
// shell, on any image. Development only.

export const CMDLINE = "vfs.root.mountfrom=ufs:/dev/wd0";

const T = "~/probe";
/** What must not be on the console after a start. */
const BAD_START = /panic|WARNING: \$|not found|cannot|No such file|Permission denied|failed|core dumped/i;

/** A session in a tab (FbsdTtyHost), used and left as a person would. */
async function tab({ tty }, cols) {
	let out = "", exited;
	const done = new Promise((r) => { exited = r; });
	const d = new TextDecoder();
	let prompt;
	const ready = new Promise((r) => { prompt = r; });
	const s = await tty.open({ cols, rows: 30, onExit: exited, onData: (b) => {
		out += d.decode(b, { stream: true });
		if (/\$ $/.test(out)) prompt();
	} });
	const timer = setTimeout(() => s.close(), 30000);
	await Promise.race([ready, done]);
	s.write('id -un; pwd; tty; stty size; echo "$HOME $USER $LANG $TERM"; su root -c "id -u"; exit\n');
	await done;
	clearTimeout(timer);
	return out;
}
const tabOk = (out, cols) => new RegExp(`^user\\r\\n/home/user\\r\\n/dev/pts/\\d+\\r\\n30 ${cols}\\r\\n/home/user user C\\.UTF-8 xterm\\r\\n(?:[^]*\\n)?0\\r\\n`, "m").test(out);

/** Checks of a normal start. A function gets { tty, sh } and returns { ok, out }. */
const NORMAL = [
	["login", 'id; pwd; tty; echo "$HOME $USER $LANG"; hostname', /^uid=1000\(user\) gid=1000\(user\) groups=.*0\(wheel\).*\n\/home\/user\n\/dev\/console\n\/home\/user user C\.UTF-8\nfreebsd\n$/],
	["denied", "touch /etc/nope; ls /root/; cat /etc/master.passwd; ls -d /etc/nope; true", /^touch: .*Permission denied\n(?:.*\n)*cat: .*Permission denied\nls: .*No such file/],
	["su", "su root -c 'id -u; touch /etc/ok && rm /etc/ok'", /^0$/m],
	["net", "ping -c 1 10.0.2.2 | grep -c ' 0.0% packet loss'; fetch -q -o - http://web.test/", /^1\nhello from the host\n$/],
	["services", "su root -c 'service fbsd_ttyd status; service syslogd status'", /fbsd_ttyd is running[^]*syslogd is running/],
	["tabs", async (c) => {
		await c.tty.ready();
		const outs = await Promise.all([tab(c, 100), tab(c, 120)]);
		return { ok: tabOk(outs[0], 100) && tabOk(outs[1], 120), out: outs.join("\n==\n") };
	}],
];
/** A whole check that finds nothing: only for a root still mounted read-only, or not at all. */
export const FSCK = ["mount | grep '^/dev/wd0 on / (ufs, .*read-only' && fsck_ffs -n /dev/wd0", /Phase 5(?![^]*(?:UNEXPECTED|INCORRECT|WRONG|BAD|MISSING|SALVAGE))/];
// name, command, what the output must hold.
const SINGLE = [
	// First: the root is still read-only.
	["fsck", ...FSCK, 300],
	["mount-rw", "mount -uw / && mount", /^\/dev\/wd0 on \/ \(ufs, (?!.*read-only)/m],
];
const COMMON = [
	["kept", `cat ${T}/a`, /^one\nzwei\nthree\nfour\n$/],
	["setup", `mkdir -p ${T} && cd ${T} && printf 'one\\ntwo\\nthree\\n' > a && test -s a`, null],
	["uname", "uname -srmK; uname -U", /^FreeBSD 16\.0-CURRENT arm64 \d+\n1502\d+$/m],
	["cat", "cat a", /^one\ntwo\nthree\n$/],
	["cp", "cp a b && cmp a b && cp -Rp /etc/rc.d rc.d && diff -r /etc/rc.d rc.d", /^$/],
	["ls", "ls -la /etc/master.passwd /usr/bin/su /bin/sh; ls / | wc -l", /^-rw-------  1 root wheel .*master\.passwd\n[^]*^-r-sr-xr-x  1 root wheel .*\/usr\/bin\/su$/m],
	["ls-many", "ls -lR /usr/share/man | wc -l", /^ *\d{4,}$/m],
	["grep", "grep -n two a; grep -rl 'PROVIDE: root$' /etc/rc.d", /^2:two\n\/etc\/rc\.d\/root\n$/],
	["find", "find /etc -name 'rc.*' -type f 2>/dev/null | sort | head -3; find /usr/bin -links +1 | wc -l", /^\/etc\/[^]*\n *\d+\n$/],
	["awk-sed", "awk '{print NR, $1}' a | sed 's/3 /third /'", /^1 one\n2 two\nthird three\n$/],
	["pipes", "sort -r /etc/services | uniq | head -2 && tar -cf - -C /etc rc.d | tar -tf - | wc -l", /\n *\d{2,}\n$/],
	["ps", "ps aux", /^root +1 .*\/sbin\/init|^root +1 .*init/m],
	["top", "top -b -d 1 10", /last pid:[^]*PID +USERNAME/],
	["id", "id; id operator", /^uid=\d+\((?:root|user)\)[^]*uid=2\(operator\)/],
	["small-tools", "date -u -r 0; stat -f %z a; sha256 -q a; bc -e '2^64' -e quit", /1970[^]*\n14\n[0-9a-f]{64}\n18446744073709551616\n/],
	["ldd", "ldd /bin/ls", /libc\.so\.7 => \/lib\/libc\.so\.7/],
	["vi", null, null],
	["fs", "rm -rf rc.d && df -h / && df -i / | tail -1 && sync", /\/dev\/wd0/],
	["dmesg-errors", "dmesg | grep -i -E 'error|fault|signal|sig ' ; true", /^$/],
];

/** With `pkg`: FreeBSD's package manager with the real repository, first start and second. */
const PKG = [
	["pkg-install", "su root -c 'env ASSUME_ALWAYS_YES=yes pkg install tree'", /^New packages to be INSTALLED:[^]*\ttree: /m, 900],
	["pkg-cc", "su root -c 'env ASSUME_ALWAYS_YES=yes pkg install llvm21-lite' | tail -3", null, 900],	// the system has no compiler of its own
	["pkg-abi", "pkg config abi", /^FreeBSD:15:aarch64\n$/],
];
const PKG_AGAIN = [
	["pkg-delete", "su root -c 'pkg delete -y tree' && pkg info; test ! -e /usr/local/bin/tree", /^pkg-\d(?!.*\ntree-)/m, 300],
];
const PKG_RUN = [
	["cc", `printf 'int puts(const char*);int main(void){return puts("built here")<0;}' > c.c && clang21 -o c c.c && ./c`, /^built here$/m, 600],
	["pkg-run", "tree --version && tree --noreport /etc/ssh", /^tree v\d[^]*^\/etc\/ssh\n[^]*sshd_config\n$/m],
	["pkg-check", "pkg info -E tree && su root -c 'pkg check -s tree'", /^tree-\d/, 120],
];

export const testsOf = (o) => o.pkg ? (o.again ? [...PKG_RUN, ...PKG_AGAIN] : [...PKG, ...PKG_RUN]) : [...(o.single ? SINGLE : NORMAL), ...COMMON];

/** Options every runner takes (node:util parseArgs). */
export const OPTIONS = {
	single: { type: "boolean" }, pkg: { type: "boolean" },
	memory: { type: "string", default: "2048" }, only: { type: "string" }, skip: { type: "string", default: "" },
	again: { type: "boolean" }, run: { type: "string", multiple: true, default: [] }, verbose: { type: "boolean" },
};

/**
 * Run the list. `host` has the classes of js/core and FbsdTtyHost. `o` holds
 * OPTIONS' values: single (the single-user shell), pkg (install, use and, with
 * again, remove a package, instead of the list), only or skip (names), again
 * (first check what an earlier run left on the disk), run (more commands).
 * `backend` is the guest's way out, needed for pkg. onPrompt
 * is called at the first prompt. With leave(kernel, exited) the guest is not
 * halted: it is called after the list, and the machine is left as it is.
 */
export async function probe({ Kernel, NetStack, fetchRoutes, FbsdTtyHost }, { module, disk, o, backend, onText = () => {}, onLog = () => {}, onPrompt = () => {}, tests = testsOf(o), leave }) {
	const unknown = [o.only, o.skip].flatMap((l) => l ? l.split(",") : []).filter((n) => !tests.some(([name]) => name === n));
	if (unknown.length) throw new Error(`no such check: ${unknown}`);
	let text = "", ended = null, wake = () => {};
	const logs = [];
	const decoder = new TextDecoder();
	const cmdline = o.single ? `-s ${CMDLINE}` : CMDLINE;
	const tty = new FbsdTtyHost();
	const net = new NetStack({ backend: tty.backend(fetchRoutes(backend, { "web.test": async () => new Response("hello from the host\n") })) });
	const kernel = new Kernel({
		module, memoryMiB: Number(o.memory), cmdline, cpus: 1, jit: false, disks: [disk], net,
		write: (chunk) => {
			const s = decoder.decode(chunk, { stream: true });
			text += s;
			onText(s);
			wake();
		},
		log: (m) => { logs.push(m); onLog(m); },
	});
	const send = (s) => kernel.sendInput(new TextEncoder().encode(s));
	const run = kernel.boot().then((r) => { ended = r; wake(); return r; });

	/** Wait until the console output after `from` matches. */
	async function until(re, from, seconds) {
		const end = Date.now() + seconds * 1000;
		for (;;) {
			const m = re.exec(text.slice(from));
			if (m) return m;
			if (ended) throw new Error(`the guest ended (${ended.kind}: ${ended.reason}) before ${re}`);
			const left = end - Date.now();
			if (left <= 0) throw new Error(`no ${re} in ${seconds} s`);
			await new Promise((r) => { const t = setTimeout(r, left); wake = () => { clearTimeout(t); r(); }; });
		}
	}

	let seq = 0;
	/** Run a command line; its output and exit status. */
	async function sh(cmd, seconds = 60) {
		const n = ++seq, from = text.length, t = performance.now();
		send(`${cmd}; echo "@@${n}=$?@"\n`);
		const m = await until(new RegExp(`@@${n}=(\\d+)@`), from, seconds);
		const body = text.slice(from, from + m.index);
		// The terminal echoes the line, and the shell's editor may show it again and wrap it.
		const echo = [...body.matchAll(/=\$\?@"\r?\n/g)].at(-1);
		return { status: Number(m[1]), out: body.slice(echo ? echo.index + echo[0].length : 0).replaceAll("\r", ""), ms: Math.round(performance.now() - t) };
	}

	const results = [];
	let failure = null, boot_ms = 0, left;
	const t0 = performance.now();
	try {
		if (o.single) {
			// The kernel may print a message in the middle of it.
			await until(/Enter full pathname of shell or RETURN for [^]*\/bin\/sh: /, 0, 120);
			send("\n");
		}
		await until(o.single ? /# $/ : /\$ $/, 0, 120);
		boot_ms = Math.round(performance.now() - t0);
		onPrompt();
		await sh("unset ENV; PS1='# '; export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin TERM=vt100; stty rows 24 columns 80");
		if (!o.single) {
			const out = text.slice(text.indexOf("Trying to mount root"));
			results.push({ name: "start", ok: !BAD_START.test(out) && (!o.again || out.includes("FILE SYSTEM CLEAN; SKIPPING CHECKS")), out });
		}
		for (const [name, cmd, re, seconds] of [...tests, ...o.run.map((c) => ["run", c, null, 600])]) {
			if (o.only && !["mount-rw", "setup", ...(o.again ? ["fsck", "kept"] : []), "run", ...o.only.split(",")].includes(name)) continue;
			if (o.skip.split(",").includes(name) || (!o.again && ["fsck", "kept"].includes(name))) continue;
			let r;
			try {
				if (name === "vi") {
					const from = text.length;
					send("vi a\n");
					await until(/three/, from, 60);
					send("2Gcwzwei\x1bGofour\x1b:wq\n");
					await until(/a: \d+ lines/, from, 60);
					r = await sh("cat a");
					re_ok(r, /one\nzwei\nthree\nfour\n$/);
				} else if (typeof cmd === "function") {
					const t = performance.now();
					r = await cmd({ tty, sh });
					r.ms = Math.round(performance.now() - t);
				} else {
					r = await sh(cmd, seconds);
					re_ok(r, re);
				}
			} catch (e) {
				r = { ok: false, error: String(e.message), out: text.slice(-1500) };
				results.push({ name, cmd: String(cmd), ...r });
				if (ended) break;
				send("\x03"); // give the shell back
				await sh("true", 20);
				continue;
			}
			results.push({ name, cmd: String(cmd), ...r });
		}
		if (leave) left = await leave(kernel, run);
		else {
			const from = text.length;
			send(o.single ? "cd /; sync; halt -p\n" : "su root -c 'shutdown -p now'\n");
			await until(/Uptime|The operating system has halted|acpi|powered? off/i, from, 60).catch(() => {});
		}
	} catch (e) {
		failure = String(e.message);
	}
	function re_ok(r, re) { r.ok = r.status === 0 && (!re || re.test(r.out)); }

	const guard = setTimeout(() => kernel.stop({ reason: "timeout" }), 30000);
	const exit = leave && !failure ? { kind: "left", code: 0 } : await run;
	clearTimeout(guard);
	return {
		cmdline, memory_mib: Number(o.memory), boot_ms, exit: { code: exit.code, kind: exit.kind, reason: exit.reason }, failure,
		ok: !failure && results.every((r) => r.ok) && (exit.kind === "halt" || exit.kind === "left") && exit.code === 0, left, only: o.only, skip: o.skip, results, host_logs: logs, console: text,
	};
}

/** The report's lines for a terminal. */
export function summary(r) {
	return [
		...r.results.map((t) => `${t.ok ? "ok  " : "FAIL"} ${t.name} ${t.ms ?? "-"} ms${t.ok ? "" : ` status ${t.status} ${t.error ?? ""}`}`),
		`boot ${r.boot_ms} ms, exit ${r.exit.kind} ${r.exit.code} ${r.exit.reason ?? ""}${r.failure ? `, ${r.failure}` : ""}`,
	].join("\n");
}
