#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Full P2.1b Node acceptance suite on the adopted interactive bundle
// (`3d859f82...` + `4cf80996...`) and audited package set (`sed`, `awk`, `flua`):
//   P1: pkg_server manifest verification + traversal rejection
//   P2: Zero-net + zero-disk default-off invariance
//   P3: Persistent UFS2 /data install (`FBSD_PKG_REPO=... fbsd-pkg install sed awk flua`),
//       NOTICES fetched once, run all 3 tools, clean poweroff, zero-net cold reboot
//       still runs all 3 tools + reads /data/home/test.txt, initrd SHA-256 unchanged
//   P4: SHA-256 mismatch negative leaves nothing installed
//   P5: No-disk safe failure (refuses cleanly when /data is not writable)
//   P6: Invalid package name (`../x`, `nonexistent`) refused cleanly

import { closeSync, ftruncateSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { sha256Hex, startPkgServer, verifyPkgDirectory } from "./pkg_server.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const pkgSetRoot = path.resolve(getArg("--pkgset") ?? path.join(REPO, "vendor/freebsd-root/15.2.0/bootstrap-interactive-ca/pkgset"));
const pkgFilesDir = path.join(pkgSetRoot, "files");
const manifestPath = path.join(pkgSetRoot, "MANIFEST.tsv");
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p21b_node_result.json"));

const { Kernel } = await import(path.join(REPO, "js/core/kernel.ts"));
const { NetStack } = await import(path.join(REPO, "js/core/net.ts"));
const { directBackend } = await import(path.join(REPO, "js/node/net.ts"));
const { FileDisk } = await import(path.join(REPO, "js/node/disk.ts"));

const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const wasmMod = await WebAssembly.compile(wasmBytes);
const initrdPath = path.join(bundleDir, "initrd.tar");
const initrdBytes = readFileSync(initrdPath);
const initrdShaBefore = sha256Hex(initrdBytes);

function createBlankDiskFile(filePath, sizeMiB = 32) {
	const fd = openSync(filePath, "w+");
	ftruncateSync(fd, sizeMiB * 1024 * 1024);
	closeSync(fd);
}

function parseWasmNetStats(output) {
	const m = /wasm_net:\s*tx=(\d+)\s+rx=(\d+)\s+drops=(\d+)\s+errors=(\d+)\s+mbuf_cur=(\d+)\s+pack_cur=(\d+)\s+clust_cur=(\d+)/.exec(output);
	if (!m) return null;
	return { tx: Number(m[1]), rx: Number(m[2]), drops: Number(m[3]), errors: Number(m[4]), mbuf_cur: Number(m[5]), pack_cur: Number(m[6]), clust_cur: Number(m[7]) };
}

async function runGuestScript({ memoryMiB = 256, net = undefined, disks = undefined, commands = [], timeoutMs = 120000 }) {
	let output = "";
	let stepIdx = 0;
	let sentInitNl = false;
	let kernelRef = null;
	let finished = false;
	let timer = null;
	const encoder = new TextEncoder();
	const decoder = new TextDecoder();
	const sendLine = (line) => kernelRef.sendInput(encoder.encode(line + "\n"));

	const k = new Kernel({
		module: wasmMod,
		memoryMiB,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: new Uint8Array(initrdBytes),
		cpus: 1,
		jit: false,
		net,
		disks,
		log: () => {},
		write: (chunk) => {
			output += decoder.decode(chunk, { stream: true });
			if (!sentInitNl && output.includes("Enter full pathname of shell")) {
				sentInitNl = true;
				setTimeout(() => kernelRef.sendInput(encoder.encode("\n")), 50);
			}
			if (sentInitNl && stepIdx === 0 && /(?:^|\n)# (?=$|\r|\n|\[)/.test(output)) {
				stepIdx = 1;
				if (commands.length > 0) sendLine(`${commands[0]}; printf "__P%d_RC=%d__\\n" 0 $?`);
			} else if (stepIdx > 0 && stepIdx <= commands.length) {
				const prev = stepIdx - 1;
				if (new RegExp(`(?:^|\\r|\\n)__P${prev}_RC=(\\d+)__(?:\\r|\\n|$)`).test(output)) {
					if (stepIdx < commands.length) {
						const cur = stepIdx++;
						sendLine(`${commands[cur]}; printf "__P%d_RC=%d__\\n" ${cur} $?`);
					} else {
						stepIdx++;
						sendLine('trap "" TERM; kill -TERM -1; wait; kill -USR2 1');
					}
				}
			}
		},
	});
	kernelRef = k;

	const result = await new Promise((resolve, reject) => {
		timer = setTimeout(() => {
			if (!finished) {
				finished = true;
				try { k.stop({ reason: "timeout" }); } catch {}
				reject(new Error(`Timeout after ${timeoutMs}ms (step=${stepIdx}/${commands.length}). Tail:\n${output.slice(-1200)}`));
			}
		}, timeoutMs);
		k.boot().then(
			(res) => { if (!finished) { finished = true; clearTimeout(timer); resolve(res); } },
			(err) => { if (!finished) { finished = true; clearTimeout(timer); reject(err); } },
		);
	});
	return { result, output };
}

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-p21b-node-"));
const results = {
	runner: "p21b-node-acceptance",
	bundle_dir: bundleDir,
	kernel32_sha256: sha256Hex(wasmBytes),
	initrd_sha256: initrdShaBefore,
	manifest_sha256: sha256Hex(readFileSync(manifestPath)),
	checks: {},
};

try {
	// ---- P1: pkg_server manifest verify + traversal rejection ----
	const entries = verifyPkgDirectory(pkgFilesDir, manifestPath);
	const pkgSrv = await startPkgServer(pkgFilesDir);
	const rDotDot = await fetch(`${pkgSrv.baseUrl}/..%2fMANIFEST.tsv`);
	results.checks.P1_pkg_server_manifest_and_hygiene = {
		passed: entries.length === 4 && rDotDot.status === 403,
		verified_files: entries.map((e) => e.file),
		dotdot_status: rDotDot.status,
	};

	// ---- P2: Zero-net + zero-disk invariance ----
	const p2 = await runGuestScript({
		net: undefined,
		disks: undefined,
		commands: [
			"/sbin/ifconfig -l",
			"[ -e /dev/wd0 ] && echo HAS_WD0 || printf 'NO_%s\\n' WD0",
		],
		timeoutMs: 45000,
	});
	results.checks.P2_zero_net_zero_disk_unchanged = {
		passed: p2.result.kind === "halt" && p2.result.code === 0 && !/\bwn0\b/.test(p2.output) && p2.output.includes("NO_WD0"),
		exit: p2.result,
	};

	const pkgRepoUrl = `http://10.0.2.2:${pkgSrv.port}/pkg`;

	try {
		// ---- P3: Install sed, awk, flua onto persistent UFS2 /data -> run -> zero-net reboot -> re-run ----
		const diskPath = path.join(tmpDir, "data.img");
		createBlankDiskFile(diskPath, 32);
		const backend1 = directBackend();
		const stack1 = new NetStack({ backend: backend1, hostLoopback: true });
		const disk1 = new FileDisk(diskPath);
		const b1 = await runGuestScript({
			net: stack1,
			disks: [disk1],
			commands: [
				"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp",
				"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2",
				"/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data",
				"/usr/bin/fbsd-pkg list",
				`FBSD_PKG_REPO="${pkgRepoUrl}" /usr/bin/fbsd-pkg install sed awk flua`,
				"/usr/bin/fbsd-pkg installed",
				"printf 'SED1=%s\\n' \"$(echo hello | /data/usr/local/bin/sed 's/hello/world/')\"",
				"printf 'AWK1=%s\\n' \"$(/data/usr/local/bin/awk 'BEGIN{print 6*7}')\"",
				"printf 'LUA1=%s\\n' \"$(/data/usr/local/bin/flua -e 'print(math.floor(2^10))')\"",
				"/bin/mkdir -p /data/home && echo 'P21B_HOME_OK' > /data/home/test.txt",
			],
		});
		backend1.close();
		disk1.close();
		const b1Net = parseWasmNetStats(b1.output);
		const noticesFetches = pkgSrv.stats.byFile["NOTICES-15.2.0.txt"] ?? 0;

		// Zero-net cold reboot on exact same FileDisk!
		const disk2 = new FileDisk(diskPath);
		const b2 = await runGuestScript({
			net: undefined,
			disks: [disk2],
			commands: [
				"/sbin/fsck_ffs -p /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data",
				"/usr/bin/fbsd-pkg installed",
				"printf 'SED2=%s\\n' \"$(echo hello | /data/usr/local/bin/sed 's/hello/world/')\"",
				"printf 'AWK2=%s\\n' \"$(/data/usr/local/bin/awk 'BEGIN{print 6*7}')\"",
				"printf 'LUA2=%s\\n' \"$(/data/usr/local/bin/flua -e 'print(math.floor(2^10))')\"",
				"read line < /data/home/test.txt && echo \"$line\"",
			],
		});
		disk2.close();
		const initrdShaAfter = sha256Hex(readFileSync(initrdPath));

		results.checks.P3_install_run_and_zero_net_reboot_persist = {
			passed: b1.result.kind === "halt" && b1.result.code === 0 &&
				b1.output.includes("SED1=world") && b1.output.includes("AWK1=42") && b1.output.includes("LUA1=1024") &&
				noticesFetches === 1 && b1Net !== null && b1Net.drops === 0 && b1Net.errors === 0 &&
				b2.result.kind === "halt" && b2.result.code === 0 &&
				b2.output.includes("SED2=world") && b2.output.includes("AWK2=42") && b2.output.includes("LUA2=1024") &&
				b2.output.includes("P21B_HOME_OK") && initrdShaAfter === initrdShaBefore,
			notices_fetched_count: noticesFetches,
			boot1_wasm_net: b1Net,
			boot2_exit: b2.result,
			initrd_unchanged: initrdShaAfter === initrdShaBefore,
		};

		// ---- P4: SHA-256 mismatch negative leaves nothing installed ----
		const badDiskPath = path.join(tmpDir, "data-badsha.img");
		createBlankDiskFile(badDiskPath, 32);
		pkgSrv.corruptBytesFor.add("sed-15.2.0");
		const backend4 = directBackend();
		const stack4 = new NetStack({ backend: backend4, hostLoopback: true });
		const disk4 = new FileDisk(badDiskPath);
		const b4 = await runGuestScript({
			net: stack4,
			disks: [disk4],
			commands: [
				"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp",
				"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2",
				"/sbin/newfs -O 2 -u -b 4096 -f 512 /dev/wd0 && /sbin/mount -t ufs /dev/wd0 /data",
				`FBSD_PKG_REPO="${pkgRepoUrl}" /usr/bin/fbsd-pkg install sed; printf 'BADSHA_%s=%d\\n' RC $?`,
				"[ ! -e /data/usr/local/bin/sed ] && printf 'BADSHA_CLEAN_%s\\n' OK",
				`FBSD_PKG_REPO="${pkgRepoUrl}" /usr/bin/fbsd-pkg install ../x; printf 'TRAVNAME_%s=%d\\n' RC $?`,
				`FBSD_PKG_REPO="${pkgRepoUrl}" /usr/bin/fbsd-pkg install nonexistent; printf 'UNKNAME_%s=%d\\n' RC $?`,
			],
		});
		pkgSrv.corruptBytesFor.delete("sed-15.2.0");
		backend4.close();
		disk4.close();
		const badShaRc = Number((/BADSHA_RC=(\d+)/.exec(b4.output) ?? [0, 0])[1]);
		const travNameRc = Number((/TRAVNAME_RC=(\d+)/.exec(b4.output) ?? [0, 0])[1]);
		const unkNameRc = Number((/UNKNAME_RC=(\d+)/.exec(b4.output) ?? [0, 0])[1]);
		results.checks.P4_sha256_mismatch_and_bad_names_rejected = {
			passed: b4.result.kind === "halt" && b4.result.code === 0 &&
				badShaRc !== 0 && b4.output.includes("BADSHA_CLEAN_OK") &&
				travNameRc !== 0 && unkNameRc !== 0,
			bad_sha_rc: badShaRc,
			trav_name_rc: travNameRc,
			unk_name_rc: unkNameRc,
		};

		// ---- P5: No-disk safe failure ----
		const backend5 = directBackend();
		const stack5 = new NetStack({ backend: backend5, hostLoopback: true });
		const b5 = await runGuestScript({
			net: stack5,
			disks: undefined,
			commands: [
				"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp",
				"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2",
				`FBSD_PKG_REPO="${pkgRepoUrl}" /usr/bin/fbsd-pkg install sed; printf 'NODISK_%s=%d\\n' RC $?`,
			],
		});
		backend5.close();
		const noDiskRc = Number((/NODISK_RC=(\d+)/.exec(b5.output) ?? [0, 0])[1]);
		results.checks.P5_no_disk_safe_failure = {
			passed: b5.result.kind === "halt" && b5.result.code === 0 && noDiskRc !== 0,
			rc: noDiskRc,
		};
	} finally {
		pkgSrv.close();
	}
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}

results.passed = Object.values(results.checks).every((c) => c.passed);
writeFileSync(outPath, JSON.stringify(results, null, 2) + "\n");
console.log(JSON.stringify(results, null, 2));
if (!results.passed) process.exit(1);
