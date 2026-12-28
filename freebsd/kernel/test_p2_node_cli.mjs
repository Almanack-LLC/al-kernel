#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The interactive bundle's Node entry point (bin/run_node.mjs --interactive),
// end to end, as a user runs it: every check boots it as a child process with
// --input and reads its console.
//
//   smoke       the default mode (no --interactive) still passes its own checks
//   fresh       --data FILE is made from the bundle's template (not formatted
//               by the guest), dataup mounts it on /data, HOME=/data/home
//   gateway     the guest reaches this machine's 127.0.0.1 at 10.0.2.2:PORT
//   pkg         fbsd-pkg installs sed from the bundle's pkg/ (10.0.2.2:80)
//   persist     a second boot reads what the first wrote, and the installed sed
//   lock        a second process on the same FILE boots without /data
//   unclean     a run stopped from the host (--timeout) while it creates,
//               renames and removes files leaves a disk that the next boot's
//               dataup repairs (fsck_ffs -p) and mounts, with the earlier note,
//               the churn's start marker and some of its files
//   killed      the same with the process SIGKILLed: the next boot has
//               the disk and repairs it. A lock file, where one is used, is left
//               behind and refuses the disk until it is removed
//   no_net      --no-net boots with lo0 only
//   https       (--internet) https://example.com/ with the root's CA bundle,
//               and wrong.host.badssl.com refused
//   clean       no lock or half-made image is left behind
//
// node test_p2_node_cli.mjs [--bundle DIR] [--internet] [--out FILE]
// (--out FILE also writes every run's console to FILE.consoles.txt)

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (f) => { const i = process.argv.indexOf(f); return i > 0 ? process.argv[i + 1] : undefined; };
const BUNDLE = path.resolve(arg("--bundle") ?? path.join(HERE, "out", "release-candidate-interactive"));
const INTERNET = process.argv.includes("--internet");
const OUT = arg("--out");
const RUNNER = path.join(BUNDLE, "bin", "run_node.mjs");

const work = mkdtempSync(path.join(os.tmpdir(), "fbsd-node-cli-"));
const IMG = path.join(work, "data.img");

const consoles = [];
/** Runs the CLI; with killOn, SIGKILLs it killAfterMs after its output first matches killOn. */
function run(args, { timeoutMs = 240000, killOn = null, killAfterMs = 0 } = {}) {
	return new Promise((resolve) => {
		const child = spawn(process.execPath, [RUNNER, ...args], { stdio: ["ignore", "pipe", "pipe"] });
		let out = "", marked = false;
		const seen = (b) => {
			out += b;
			if (killOn && !marked && killOn.test(out.replace(/\r/g, ""))) {
				marked = true;
				setTimeout(() => child.kill("SIGKILL"), killAfterMs);
			}
		};
		child.stdout.on("data", seen);
		child.stderr.on("data", seen);
		const killer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
		child.on("close", (code, signal) => {
			clearTimeout(killer);
			out = out.replace(/\r/g, "");
			consoles.push(`$ run_node.mjs ${args.join(" ")}\n${out}\n[exit ${code ?? signal}]\n`);
			resolve({ code, signal, marked, out });
		});
	});
}
const has = (r, re) => re.test(r.out);
const line = (r, key) => (r.out.match(new RegExp(`^${key}=(.*)$`, "m")) ?? [])[1];

// The gateway: a page only this run knows.
const secret = createHash("sha256").update(`${process.pid}-${Date.now()}`).digest("hex");
const body = `fbsd node cli ${secret}\n`;
const server = createServer((req, res) => {
	if (req.url === "/hello") { res.writeHead(200, { "content-type": "text/plain" }); res.end(body); return; }
	res.writeHead(404); res.end();
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const PORT = server.address().port;

const checks = {};
const got = {};
const halt = "{2}kill -USR2 1\\n";

// smoke
{
	const r = await run([]);
	checks.smoke = r.code === 0 && has(r, /"passed": true/);
	got.smoke_exit = r.code;
}

// fresh, gateway, pkg
{
	const r = await run(["--interactive", "--data", IMG, "--timeout", "150", "--input",
		"\\n{3}echo HOME=$HOME\\n" +
		`{1}fetch -q -o ~/hello.txt http://10.0.2.2:${PORT}/hello; echo GW_RC=$?; echo GW_SHA=$(sha256 -q ~/hello.txt)\\n` +
		"{2}fbsd-pkg install sed; echo PKG_RC=$?\\n" +
		"{8}echo first > ~/note.txt; sed s/first/SED_OK/ ~/note.txt\\n" + halt]);
	got.fresh = { exit: r.code, home: line(r, "HOME") };
	checks.fresh = r.code === 0 && has(r, /made .*data\.img \(from the bundle's template\)/) && !has(r, /dataup: made a file system/)
		&& has(r, /^dataup: \/dev\/wd0 on \/data$/m) && line(r, "HOME") === "/data/home";
	checks.gateway = line(r, "GW_RC") === "0" && line(r, "GW_SHA") === createHash("sha256").update(body).digest("hex");
	checks.pkg = line(r, "PKG_RC") === "0" && has(r, /^SED_OK$/m);
	got.pkg_rc = line(r, "PKG_RC");
}

// persist, lock (a second process while the first runs)
{
	const first = run(["--interactive", "--data", IMG, "--timeout", "100", "--input",
		"\\n{3}sed s/first/PERSIST_OK/ ~/note.txt\\n{12}" + halt]);
	await new Promise((r) => setTimeout(r, 5000));
	const second = await run(["--interactive", "--data", IMG, "--no-net", "--timeout", "40", "--input",
		"\\n{2}mount; echo MOUNT_DONE\\n" + halt]);
	const r = await first;
	checks.persist = r.code === 0 && has(r, /^PERSIST_OK$/m);
	checks.lock = second.code === 0 && has(second, /is open in another process.*: booting without \/data/)
		&& has(second, /^MOUNT_DONE$/m) && !has(second, / on \/data \(/);
}

// unclean: stopped from the host while it creates, renames and removes files,
// once by --timeout (the kernel stops) and once by SIGKILL (the process dies,
// where that leaves a lock file, removing it): each time the next boot takes the disk, repairs it
// (fsck_ffs -p) and mounts it with the earlier note and the churn's start
// marker and files. Names are checked, not contents: file data may not be
// written back yet (the guest's syncer runs seconds behind), only metadata
// is written synchronously.
const churn = (tag) => `\\n{2}rm -rf ~/w; mkdir -p ~/w; : > ~/w/started.${tag}; echo CHURN_START; i=0; while :; do echo $i > ~/w/f.$((i % 97)); mkdir -p ~/w/d.$((i % 13)); ` +
	"echo $i > ~/w/d.$((i % 13))/g; mv ~/w/f.$((i % 97)) ~/w/m.$((i % 31)); rm -f ~/w/m.$(((i+7) % 31)); " +
	"[ $((i % 17)) = 0 ] && rm -rf ~/w/d.$((i % 13)); i=$((i+1)); done\\n";
const afterStop = (tag) => run(["--interactive", "--data", IMG, "--no-net", "--timeout", "60", "--input",
	`\\n{3}sed s/first/AFTER_STOP/ ~/note.txt; [ -e ~/w/started.${tag} ] && echo STARTED_KEPT; echo CHURN=$(echo ~/w/m.*)\\n` + halt]);
const churnFiles = (r) => ((r.out.match(/^CHURN=(.*)$/m) ?? [])[1] ?? "").split(" ").filter((x) => /\/w\/m\.\d+$/.test(x)).length;
{
	const r1 = await run(["--interactive", "--data", IMG, "--no-net", "--timeout", "14", "--input", churn("t")]);
	const r2 = await afterStop("t");
	got.unclean = { stopped_exit: r1.code, stopped_reason: (r1.out.match(/reason=(\S+)/) ?? [])[1], started: has(r1, /^CHURN_START$/m), files: churnFiles(r2) };
	checks.unclean = r1.code !== 0 && /timeout/.test(got.unclean.stopped_reason ?? "") && got.unclean.started
		&& r2.code === 0 && has(r2, /^dataup: \/dev\/wd0 on \/data$/m) && has(r2, /^AFTER_STOP$/m) && has(r2, /^STARTED_KEPT$/m) && got.unclean.files > 0;
}
{
	const r1 = await run(["--interactive", "--data", IMG, "--no-net", "--timeout", "120", "--input", churn("k")], { killOn: /^CHURN_START$/m, killAfterMs: 6000 });
	// The system's lock died with the process. A lock file stays, and keeps the
	// disk from being opened until it is removed.
	const lockLeft = existsSync(`${IMG}.lock`);
	let refused = null;
	if (lockLeft) {
		refused = has(await run(["--interactive", "--data", IMG, "--no-net", "--timeout", "40", "--input", halt]), /data\.img\.lock is left over.*booting without \/data/);
		rmSync(`${IMG}.lock`);
	}
	const r2 = await afterStop("k");
	got.killed = { signal: r1.signal, marked: r1.marked, lock_left: lockLeft, refused, files: churnFiles(r2), took_disk: !has(r2, /booting without \/data/) };
	checks.killed = r1.signal === "SIGKILL" && r1.marked && refused !== false && got.killed.took_disk
		&& r2.code === 0 && has(r2, /^dataup: \/dev\/wd0 on \/data$/m) && has(r2, /^AFTER_STOP$/m) && has(r2, /^STARTED_KEPT$/m) && got.killed.files > 0;
}

// no_net
{
	const r = await run(["--interactive", "--no-net", "--timeout", "40", "--input", "\\n{2}echo IFS=$(ifconfig -l)\\n" + halt]);
	checks.no_net = r.code === 0 && line(r, "IFS") === "lo0" && !has(r, /wn0:/);
}

if (INTERNET) {
	const r = await run(["--interactive", "--data", IMG, "--timeout", "120", "--input",
		"\\n{3}fetch -q -o ~/ex.html https://example.com/; echo HTTPS_RC=$?; echo HTTPS_SHA=$(sha256 -q ~/ex.html)\\n" +
		"{5}fetch -q -o ~/bad.html https://wrong.host.badssl.com/; echo BAD_RC=$?\\n{5}" + halt]);
	got.https_rc = line(r, "HTTPS_RC");
	got.bad_rc = line(r, "BAD_RC");
	checks.https = r.code === 0 && line(r, "HTTPS_RC") === "0" && line(r, "BAD_RC") !== "0" && has(r, /Authentication error/);
}

server.close();
const left = readdirSync(work).filter((n) => n !== "data.img");
checks.clean = left.length === 0 && existsSync(IMG);
got.left = left;

const passed = Object.values(checks).every(Boolean);
const report = { test: "p2-node-cli", bundle: BUNDLE, internet: INTERNET, checks, got, passed };
if (OUT) {
	writeFileSync(path.resolve(OUT), JSON.stringify(report, null, 2) + "\n");
	writeFileSync(path.resolve(`${OUT}.consoles.txt`), consoles.join("\n"));
}
console.log(JSON.stringify(report, null, 2));
rmSync(work, { recursive: true, force: true });
process.exit(passed ? 0 : 1);
