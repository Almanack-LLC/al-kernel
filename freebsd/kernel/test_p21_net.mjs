#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Tracked P2.1a Node acceptance suite against an adopted FreeBSD/Wasm
// interactive release-candidate bundle:
//   N1: Host Contract v3 positive + negatives (network_default, irq_bit)
//   N2: Zero-net invariance (default-off: wn0 absent, fetch fails, halt/0)
//   N3: Static bring-up, DNS (10.0.2.3), 5 MiB + 10 MiB HTTP fetch (directBackend)
//   N4: Oversized frame drop (1519/1600/2048 B -> exact drops=3, errors=0)
//   N5: Mid-transfer disconnect (rc!=0) + NetStack.close() reconnect
//   N6: 1 vs 20 vs 40 x 5 MiB downloads at 256 MiB -> UMA drain plateau (mbuf_cur/pack_cur/clust_cur)
//   N7: 64 MiB spot check (5 MiB download, drops=0, errors=0, halt/0)

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");

function getArg(flag) {
	const i = process.argv.indexOf(flag);
	return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out/release-candidate-interactive"));
const outPath = path.resolve(getArg("--out") ?? path.join(HERE, "out/p2/p21_net_node_result.json"));

const { Kernel } = await import(path.join(REPO, "js/core/kernel.ts"));
const { NetStack } = await import(path.join(REPO, "js/core/net.ts"));
const { directBackend } = await import(path.join(REPO, "js/node/net.ts"));
const { verifyHostContractAgainstArtifacts } = await import(path.join(HERE, "host_contract.mjs"));

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

function makePayload(sizeBytes) {
	const buf = Buffer.allocUnsafe(sizeBytes);
	for (let i = 0; i < sizeBytes; i++) buf[i] = (i * 31 + (i >> 8) * 17 + 0x5a) & 0xff;
	return buf;
}

const HELLO_BODY = Buffer.from("P2.1a-FREEBSD-WASM-NET-OK\n");
const PAYLOAD_5M = makePayload(5 * 1024 * 1024);
const PAYLOAD_10M = makePayload(10 * 1024 * 1024);

function startTestHttpServer() {
	return new Promise((resolve) => {
		const srv = createServer((req, res) => {
			if (req.url === "/hello.txt") {
				res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": HELLO_BODY.length });
				res.end(HELLO_BODY);
			} else if (req.url === "/payload-5m.bin") {
				res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": PAYLOAD_5M.length });
				res.end(PAYLOAD_5M);
			} else if (req.url === "/payload-10m.bin") {
				res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": PAYLOAD_10M.length });
				res.end(PAYLOAD_10M);
			} else if (req.url === "/drop-mid.bin") {
				res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": 2 * 1024 * 1024 });
				res.write(PAYLOAD_5M.subarray(0, 128 * 1024), () => {
					setTimeout(() => req.socket.destroy(), 30);
				});
			} else {
				res.writeHead(404);
				res.end("not found\n");
			}
		});
		srv.listen(0, "127.0.0.1", () => resolve({ server: srv, port: srv.address().port }));
	});
}

function makeTestNetStack() {
	const inner = directBackend();
	const backend = {
		connect({ host, port }, ev) {
			const realHost = host === "198.18.0.42" ? "127.0.0.1" : host;
			return inner.connect({ host: realHost, port }, ev);
		},
		udp: inner.udp ? ({ host, port }, ev) => inner.udp({ host, port }, ev) : undefined,
		async lookup(name) {
			if (name.toLowerCase().replace(/\.$/, "") === "test.p21.local") return ["198.18.0.42"];
			return inner.lookup(name);
		},
		close() { inner.close?.(); },
	};
	return { stack: new NetStack({ backend, hostLoopback: true }), backend };
}

function parseWasmNetShutdownStats(output) {
	const m = /wasm_net:\s*tx=(\d+)\s+rx=(\d+)\s+drops=(\d+)\s+errors=(\d+)\s+mbuf_cur=(\d+)\s+pack_cur=(\d+)\s+clust_cur=(\d+)/.exec(output);
	if (!m) return null;
	return {
		tx: Number(m[1]),
		rx: Number(m[2]),
		drops: Number(m[3]),
		errors: Number(m[4]),
		mbuf_cur: Number(m[5]),
		pack_cur: Number(m[6]),
		clust_cur: Number(m[7]),
	};
}

async function runGuestScript({ wasmMod, initrdBytes, memoryMiB = 256, net = undefined, commands = [], timeoutMs = 180000 }) {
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
		log: () => {},
		write: (chunk) => {
			output += decoder.decode(chunk, { stream: true });
			if (!sentInitNl && output.includes("Enter full pathname of shell")) {
				sentInitNl = true;
				setTimeout(() => kernelRef.sendInput(encoder.encode("\n")), 50);
			}
			if (sentInitNl && stepIdx === 0 && /(?:^|\n)# (?=$|\r|\n|\[)/.test(output)) {
				stepIdx = 1;
				if (commands.length > 0) {
					const cmd = commands[0];
					if (typeof cmd === "function") cmd(kernelRef, sendLine, 0);
					else sendLine(`${cmd}; printf "__S%d_RC=%d__\\n" 0 $?`);
				}
			} else if (stepIdx > 0 && stepIdx <= commands.length) {
				const prev = stepIdx - 1;
				if (new RegExp(`(?:^|\\r|\\n)__S${prev}_RC=(\\d+)__(?:\\r|\\n|$)`).test(output)) {
					if (stepIdx < commands.length) {
						const cur = stepIdx++;
						const cmd = commands[cur];
						if (typeof cmd === "function") cmd(kernelRef, sendLine, cur);
						else sendLine(`${cmd}; printf "__S%d_RC=%d__\\n" ${cur} $?`);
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
				reject(new Error(`Guest timed out after ${timeoutMs}ms (step=${stepIdx}/${commands.length}). Tail:\n${output.slice(-1200)}`));
			}
		}, timeoutMs);
		k.boot().then(
			(res) => { if (!finished) { finished = true; clearTimeout(timer); resolve(res); } },
			(err) => { if (!finished) { finished = true; clearTimeout(timer); reject(err); } },
		);
	});
	return { result, output };
}

const wasmBytes = readFileSync(path.join(bundleDir, "kernel32.wasm"));
const wasmMod = await WebAssembly.compile(wasmBytes);
const initrdBytes = readFileSync(path.join(bundleDir, "initrd.tar"));
const contract = JSON.parse(readFileSync(path.join(bundleDir, "host_contract.json"), "utf8"));
const pin = JSON.parse(readFileSync(path.join(HERE, "PIN.json"), "utf8"));

const results = {
	runner: "p21a-node-net-acceptance",
	bundle_dir: bundleDir,
	kernel32_sha256: sha256(wasmBytes),
	initrd_sha256: sha256(initrdBytes),
	wisp_server_not_shipped_in_bundle: !existsSync(path.join(bundleDir, "wisp_test_server.mjs")) &&
		!existsSync(path.join(bundleDir, "bin/wisp_test_server.mjs")),
	checks: {},
};

// ---- N1: Host Contract v3 positive + negatives ----
const v3Pos = verifyHostContractAgainstArtifacts({
	contract,
	wasmBytes,
	initrdBytes,
	pin,
	blockTsPath: path.join(REPO, "js/core/block.ts"),
	netFilesRoot: REPO,
});
const cBadDefault = structuredClone(contract);
cBadDefault.network.network_default = true;
const v3NegDefault = verifyHostContractAgainstArtifacts({ contract: cBadDefault, wasmBytes, initrdBytes, pin });
const cBadIrq = structuredClone(contract);
cBadIrq.network.irq_bit = 9;
const v3NegIrq = verifyHostContractAgainstArtifacts({ contract: cBadIrq, wasmBytes, initrdBytes, pin });
results.checks.N1_host_contract_v3 = {
	passed: v3Pos.valid && !v3NegDefault.valid && !v3NegIrq.valid && results.wisp_server_not_shipped_in_bundle,
	pos_errors: v3Pos.errors,
	neg_default_errors: v3NegDefault.errors,
	neg_irq_errors: v3NegIrq.errors,
};

// ---- N2: Zero-net invariance (default-off) ----
const n2 = await runGuestScript({
	wasmMod,
	initrdBytes,
	net: undefined,
	commands: [
		"/sbin/ifconfig -l",
		"/usr/bin/fetch -o /dev/null http://10.0.2.2:80/; printf 'ZERO_NET_%s=%d\\n' RC $?",
	],
	timeoutMs: 45000,
});
const n2HasWn0 = /\bwn0\b/.test(n2.output);
const n2ZeroRc = /ZERO_NET_RC=(\d+)/.exec(n2.output);
results.checks.N2_zero_net_default_off = {
	passed: n2.result.kind === "halt" && n2.result.code === 0 && !n2HasWn0 && n2ZeroRc !== null && Number(n2ZeroRc[1]) !== 0,
	exit: n2.result,
	has_wn0: n2HasWn0,
	fetch_without_net_rc: n2ZeroRc ? Number(n2ZeroRc[1]) : null,
};

const { server: httpSrv, port: httpPort } = await startTestHttpServer();
try {
	// ---- N3 + N4 + N5 ----
	const { stack: stack3, backend: backend3 } = makeTestNetStack();
	const n3 = await runGuestScript({
		wasmMod,
		initrdBytes,
		net: stack3,
		commands: [
			"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf && mount -t tmpfs tmpfs /tmp",
			"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2 && /sbin/ifconfig wn0",
			`/usr/bin/fetch -o /tmp/hello-gw.txt http://10.0.2.2:${httpPort}/hello.txt && read h < /tmp/hello-gw.txt && echo "$h"`,
			`/usr/bin/fetch -o /tmp/hello-dns.txt http://test.p21.local:${httpPort}/hello.txt && read h < /tmp/hello-dns.txt && echo "$h"`,
			`/usr/bin/fetch -o /tmp/p5.bin http://test.p21.local:${httpPort}/payload-5m.bin && printf 'P5M_%s\\n' OK`,
			`/usr/bin/fetch -o /tmp/p10.bin http://test.p21.local:${httpPort}/payload-10m.bin && printf 'P10M_%s\\n' OK`,
			(k, sendLine, cur) => {
				k.receiveFrame(new Uint8Array(1519));
				k.receiveFrame(new Uint8Array(1600));
				k.receiveFrame(new Uint8Array(2048));
				setTimeout(() => {
					sendLine(`/usr/bin/fetch -o /tmp/after-drop.txt http://test.p21.local:${httpPort}/hello.txt && read h < /tmp/after-drop.txt && echo "$h"; printf "__S%d_RC=%d__\\n" ${cur} $?`);
				}, 150);
			},
			`/usr/bin/fetch -o /tmp/drop.bin http://test.p21.local:${httpPort}/drop-mid.bin; printf "DROP_%s=%d\\n" RC $?`,
			(_k, sendLine, cur) => {
				stack3.close();
				sendLine(`/usr/bin/fetch -o /tmp/reconn.txt http://test.p21.local:${httpPort}/hello.txt && read h < /tmp/reconn.txt && echo "$h"; printf "__S%d_RC=%d__\\n" ${cur} $?`);
			},
		],
		timeoutMs: 120000,
	});
	backend3.close();

	const hasMac = n3.output.includes("52:54:00:12:34:56");
	const noCsumOffload = !/options=[0-9a-f]+<[^>]*CSUM/i.test(n3.output);
	const helloMatches = (n3.output.match(/P2\.1a-FREEBSD-WASM-NET-OK/g) ?? []).length;
	const dropRc = Number((/DROP_RC=(\d+)/.exec(n3.output) ?? [0, 0])[1]);
	const noFault = !/armuser: guest fault|panic:/i.test(n3.output);
	const n3Stats = parseWasmNetShutdownStats(n3.output);

	results.checks.N3_static_dns_http_5m_10m = {
		passed: n3.result.kind === "halt" && n3.result.code === 0 && noFault && hasMac && noCsumOffload &&
			helloMatches >= 4 && n3.output.includes("P5M_OK") && n3.output.includes("P10M_OK") &&
			n3Stats !== null && n3Stats.tx > 0 && n3Stats.rx > 0 && n3Stats.errors === 0 &&
			stack3.stats.dns >= 1 && stack3.stats.tcpOpened >= 6,
		wasm_net_stats: n3Stats,
		netstack_stats: stack3.stats,
	};
	results.checks.N4_oversized_frame_drop = {
		passed: noFault && helloMatches >= 3 && n3Stats !== null && n3Stats.drops === 3 && n3Stats.errors === 0,
		drops: n3Stats?.drops ?? null,
		errors: n3Stats?.errors ?? null,
	};
	results.checks.N5_disconnect_and_reconnect = {
		passed: dropRc !== 0 && helloMatches >= 4 && n3.result.kind === "halt" && n3.result.code === 0,
		drop_mid_exit_code: dropRc,
		reconnect_hello_count: helloMatches,
	};

	// ---- N6: 1 vs 20 vs 40 x 5 MiB downloads at 256 MiB -> UMA drain plateau ----
	const runLoop = async (count) => {
		const { stack, backend } = makeTestNetStack();
		const r = await runGuestScript({
			wasmMod,
			initrdBytes,
			memoryMiB: 256,
			net: stack,
			commands: [
				"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf",
				"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2",
				`i=0; ok=0; while [ $i -lt ${count} ]; do if /usr/bin/fetch -q -o /dev/null http://test.p21.local:${httpPort}/payload-5m.bin; then ok=$((ok+1)); fi; i=$((i+1)); done; printf "LOOP_${count}_%s=%d\\n" OK $ok`,
			],
			timeoutMs: 240000,
		});
		backend.close();
		const m = new RegExp(`LOOP_${count}_OK=(\\d+)`).exec(r.output);
		return {
			count,
			ok: m ? Number(m[1]) : 0,
			exit: r.result,
			stats: parseWasmNetShutdownStats(r.output),
		};
	};
	const dl1 = await runLoop(1);
	const dl20 = await runLoop(20);
	const dl40 = await runLoop(40);
	const plateauOk =
		dl1.stats !== null && dl20.stats !== null && dl40.stats !== null &&
		dl1.stats.pack_cur === 0 && dl20.stats.pack_cur === 0 && dl40.stats.pack_cur === 0 &&
		Math.abs(dl20.stats.mbuf_cur - dl1.stats.mbuf_cur) <= 1 &&
		Math.abs(dl40.stats.mbuf_cur - dl1.stats.mbuf_cur) <= 1 &&
		dl20.stats.clust_cur === dl40.stats.clust_cur &&
		Math.abs(dl20.stats.clust_cur - dl1.stats.clust_cur) <= 254;
	results.checks.N6_uma_drain_plateau_1_20_40 = {
		passed: dl1.ok === 1 && dl20.ok === 20 && dl40.ok === 40 &&
			dl1.stats?.errors === 0 && dl20.stats?.errors === 0 && dl40.stats?.errors === 0 &&
			dl1.stats?.drops === 0 && dl20.stats?.drops === 0 && dl40.stats?.drops === 0 &&
			plateauOk,
		dl1: dl1.stats,
		dl20: dl20.stats,
		dl40: dl40.stats,
		plateau_ok: plateauOk,
	};

	// ---- N7: 64 MiB spot check ----
	const { stack: stack7, backend: backend7 } = makeTestNetStack();
	const n7 = await runGuestScript({
		wasmMod,
		initrdBytes,
		memoryMiB: 64,
		net: stack7,
		commands: [
			"mount -t tmpfs tmpfs /etc && echo 'nameserver 10.0.2.3' > /etc/resolv.conf",
			"/sbin/ifconfig wn0 inet 10.0.2.15/24 up && /sbin/route add default 10.0.2.2",
			`/usr/bin/fetch -q -o /dev/null http://test.p21.local:${httpPort}/payload-5m.bin && printf "FETCH64_%s\\n" OK`,
		],
		timeoutMs: 90000,
	});
	backend7.close();
	const n7Stats = parseWasmNetShutdownStats(n7.output);
	results.checks.N7_64mib_spot_check = {
		passed: n7.result.kind === "halt" && n7.result.code === 0 && n7.output.includes("FETCH64_OK") &&
			n7Stats !== null && n7Stats.drops === 0 && n7Stats.errors === 0,
		exit: n7.result,
		wasm_net_stats: n7Stats,
	};
} finally {
	httpSrv.close();
}

results.passed = Object.values(results.checks).every((c) => c.passed);
writeFileSync(outPath, JSON.stringify(results, null, 2) + "\n");
console.log(JSON.stringify(results, null, 2));
if (!results.passed) process.exit(1);
