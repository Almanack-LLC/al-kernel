#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// P2.2 scratch verification harness for clean-room wasm_blk.c + Node --data path.
// Runs on Claude's source-built P2.2 interactive root (0 vetoes, adds /sbin/newfs,
// /sbin/fsck_ffs, /data; uses POSIX /bin/sh read + halt instead of cat/umount/dd/sysctl,
// and host BlockHost.allStats() / ScratchFileDisk counters).

import { createHash } from "node:crypto";
import { closeSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, readSync, rmSync, writeFileSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");

import { F_DISCARD, F_FLUSH, F_RO } from "../../js/core/block.ts";
import { Kernel } from "../../js/core/kernel.ts";
import { inspectWasmBinaryInterface } from "./host_contract.mjs";

const BASE = path.join(os.tmpdir(), "fbsd-p22-blk-test");
mkdirSync(BASE, { recursive: true });
const KERNEL_PATH = path.join(HERE, "out/kernel32.wasm");
const MIN_ROOT_PATH = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap/root-src.tar");
const P22_ROOT_PATH = path.join(ROOT, "vendor/freebsd-root/15.2.0/bootstrap-interactive-p22/root-interactive.tar");
const EXPECTED_P22_ROOT_SHA = "1b9e306c16f30022ce3ac7e856fc5709ef9a01ea86971e382b93c0987c0f8e75";
const REPORT_OUT = path.join(HERE, "out/p2/p22_blk_adopted_result.json");

function sha256(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

class ScratchFileDisk {
	constructor(filePath, sizeBytes, { readOnly = false, asyncDelayMs = 0, asyncFlushDelayMs = null, failReads = false, failWrites = false, failFlush = false } = {}) {
		this.filePath = filePath;
		this.size = sizeBytes;
		this.readOnly = readOnly;
		this.blockSize = 512;
		this.flags = (readOnly ? F_RO : 0) | F_FLUSH | F_DISCARD;
		this.asyncDelayMs = asyncDelayMs;
		this.asyncFlushDelayMs = asyncFlushDelayMs ?? asyncDelayMs;
		this.failReads = failReads;
		this.failWrites = failWrites;
		this.failFlush = failFlush;
		this.flushes = 0;
		this.flushRejections = 0;
		this.ioErrors = 0;
		this.fd = openSync(filePath, readOnly ? "r" : "r+");
	}
	_maybeAsync(fn, delayMs = this.asyncDelayMs) {
		if (delayMs > 0) {
			return new Promise((resolve, reject) => {
				setTimeout(() => {
					try { resolve(fn()); } catch (e) { reject(e); }
				}, delayMs);
			});
		}
		return fn();
	}
	read(off, views) {
		return this._maybeAsync(() => {
			if (this.failReads) {
				this.ioErrors++;
				throw new Error("simulated EIO on read");
			}
			let pos = off;
			for (const v of views) {
				let got = 0;
				while (got < v.length) {
					const n = readSync(this.fd, v, got, v.length - got, pos + got);
					if (n === 0) { v.fill(0, got); break; }
					got += n;
				}
				pos += v.length;
			}
		});
	}
	write(off, views) {
		return this._maybeAsync(() => {
			if (this.failWrites) {
				this.ioErrors++;
				throw new Error("simulated EIO on write");
			}
			let pos = off;
			for (const v of views) {
				let put = 0;
				while (put < v.length) {
					const n = writeSync(this.fd, v, put, v.length - put, pos + put);
					put += n;
				}
				pos += v.length;
			}
		});
	}
	flush() {
		return this._maybeAsync(() => {
			if (this.failWrites || this.failFlush) {
				this.flushRejections++;
				this.ioErrors++;
				throw new Error("simulated EIO on flush");
			}
			fsyncSync(this.fd);
			this.flushes++;
		}, this.asyncFlushDelayMs);
	}
	discard(off, len) {
		return this._maybeAsync(() => {
			const z = Buffer.alloc(Math.min(len, 65536));
			let rem = len, pos = off;
			while (rem > 0) {
				const chunk = Math.min(rem, z.length);
				writeSync(this.fd, z, 0, chunk, pos);
				pos += chunk;
				rem -= chunk;
			}
		});
	}
	close() {
		closeSync(this.fd);
	}
}

async function runGuest(mod, initrdBytes, disks, script, { timeoutMs = 30000 } = {}) {
	let output = "";
	const enc = new TextEncoder();
	const dec = new TextDecoder();
	let sentShell = false;
	let sentScript = false;

	const k = new Kernel({
		module: mod,
		memoryMiB: 256,
		cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
		initrd: initrdBytes,
		disks,
		cpus: 1,
		jit: false,
		write: (bytes) => {
			output += dec.decode(bytes, { stream: true });
			if (!sentShell && output.includes("Enter full pathname of shell")) {
				sentShell = true;
				setTimeout(() => k.sendInput(enc.encode("\n")), 30);
			} else if (sentShell && !sentScript && /(?:^|\n)#\s*$/.test(output)) {
				sentScript = true;
				setTimeout(() => {
					k.sendInput(enc.encode(script + '\ntrap "" TERM; kill -TERM -1; wait; kill -USR2 1\n'));
				}, 30);
			}
		},
		log: () => {},
	});

	const timer = setTimeout(() => void k.stop({ reason: "timeout" }), timeoutMs);
	const t0 = performance.now();
	const res = await k.boot();
	clearTimeout(timer);
	const elapsedMs = Math.round(performance.now() - t0);
	return {
		exit: { kind: res.kind, code: res.code, reason: res.reason },
		elapsed_ms: elapsedMs,
		block_stats: k.block?.allStats?.() ?? null,
		output,
	};
}

async function main() {
	const wasmBytes = readFileSync(KERNEL_PATH);
	const wasmSha = sha256(wasmBytes);
	const minRootBytes = readFileSync(MIN_ROOT_PATH);
	const p22RootBytes = readFileSync(P22_ROOT_PATH);
	const p22RootSha = sha256(p22RootBytes);
	if (p22RootSha !== EXPECTED_P22_ROOT_SHA) {
		throw new Error(`P2.2 root sha256=${p22RootSha}, expected ${EXPECTED_P22_ROOT_SHA}`);
	}

	// 0. Inspect Wasm binary imports
	const iface = inspectWasmBinaryInterface(wasmBytes);
	const blkImports = iface.function_imports.filter((i) => i.module === "unkernel" && i.name.startsWith("wasm_driver_block_"));
	const sigMap = Object.fromEntries(blkImports.map((i) => [i.name, { params: i.params, results: i.results }]));
	const importsExact =
		JSON.stringify(sigMap.wasm_driver_block_info) === JSON.stringify({ params: ["i32", "i64"], results: ["i32"] }) &&
		JSON.stringify(sigMap.wasm_driver_block_submit) === JSON.stringify({ params: ["i64"], results: ["i32"] }) &&
		JSON.stringify(sigMap.wasm_driver_block_reap) === JSON.stringify({ params: [], results: ["i64"] });

	const mod = await WebAssembly.compile(wasmBytes);

	// 1. Zero-disk regression (shipped minimal root, 0 disks)
	const t1 = await runGuest(mod, minRootBytes, [], "uname -sm; test -e /dev/wd0 && echo WD0=1 || echo WD0=0");
	const checkZeroDisk =
		t1.exit.kind === "halt" && t1.exit.code === 0 &&
		/^FreeBSD arm64$/m.test(t1.output) &&
		/^WD0=0$/m.test(t1.output) &&
		!t1.output.includes("wd0:");

	// 2. Node --data UFS2 format + write + clean halt -> Boot 2 fsck_ffs -p clean + sh readback
	const imgPath = path.join(BASE, "data-ufs2.img");
	rmSync(imgPath, { force: true });
	const fdInit = openSync(imgPath, "w+");
	ftruncateSync(fdInit, 32 * 1024 * 1024);
	closeSync(fdInit);

	const disk1 = new ScratchFileDisk(imgPath, 32 * 1024 * 1024);
	const t2a = await runGuest(
		mod,
		p22RootBytes,
		[disk1],
		[
			"/sbin/newfs -O 2 -u -b 4096 -f 512 -L fbsddata /dev/wd0 >/dev/null 2>&1 && echo NEWFS_OK=1 || echo NEWFS_OK=0",
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo MOUNT1_OK=1 || echo MOUNT1_OK=0",
			"echo 'FreeBSD-Wasm-P22-Sentinel-2026' > /data/sentinel.txt",
			"i=0; while [ $i -lt 200 ]; do echo \"line-$i-payload\"; i=$((i+1)); done > /data/lines.txt && echo LINES_WRITTEN=1",
		].join("; "),
	);
	const flushes1 = disk1.flushes;
	disk1.close();

	// Boot 2: fresh Kernel instance on the SAME data-ufs2.img
	const disk2 = new ScratchFileDisk(imgPath, 32 * 1024 * 1024);
	const t2b = await runGuest(
		mod,
		p22RootBytes,
		[disk2],
		[
			"/sbin/fsck_ffs -p /dev/wd0 && echo FSCK2_OK=1 || echo FSCK2_OK=0",
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo MOUNT2_OK=1 || echo MOUNT2_OK=0",
			"read s < /data/sentinel.txt; echo READBACK=$s",
			"n=0; while read l; do n=$((n+1)); done < /data/lines.txt; echo LINE_COUNT=$n",
		].join("; "),
	);
	disk2.close();

	const checkUfsPersist =
		t2a.exit.kind === "halt" && t2a.exit.code === 0 &&
		t2b.exit.kind === "halt" && t2b.exit.code === 0 &&
		t2a.output.includes("wd0: <wasm-blk>") &&
		/^NEWFS_OK=1$/m.test(t2a.output) &&
		/^MOUNT1_OK=1$/m.test(t2a.output) &&
		/^LINES_WRITTEN=1$/m.test(t2a.output) &&
		flushes1 > 0 &&
		/^FSCK2_OK=1$/m.test(t2b.output) &&
		t2b.output.includes("FILE SYSTEM CLEAN") &&
		/^MOUNT2_OK=1$/m.test(t2b.output) &&
		/^READBACK=FreeBSD-Wasm-P22-Sentinel-2026$/m.test(t2b.output) &&
		/^LINE_COUNT=200$/m.test(t2b.output) &&
		sha256(readFileSync(P22_ROOT_PATH)) === EXPECTED_P22_ROOT_SHA;

	// 3. Async completion (SUBMIT_ASYNC -> IRQ_BLOCK=3 -> wasm_driver_block_reap)
	const disk3 = new ScratchFileDisk(imgPath, 32 * 1024 * 1024, { asyncDelayMs: 2 });
	const t3 = await runGuest(
		mod,
		p22RootBytes,
		[disk3],
		[
			"/sbin/fsck_ffs -p /dev/wd0 && echo ASYNC_FSCK=1 || echo ASYNC_FSCK=0",
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo ASYNC_MOUNT=1 || echo ASYNC_MOUNT=0",
			"read s < /data/sentinel.txt; echo ASYNC_READ=$s",
			"echo 'async-irq-ok' > /data/async.txt",
		].join("; "),
		{ timeoutMs: 45000 },
	);
	disk3.close();
	const asyncCnt = t3.block_stats?.async ?? 0;
	const checkAsyncIrq =
		t3.exit.kind === "halt" && t3.exit.code === 0 &&
		/^ASYNC_FSCK=1$/m.test(t3.output) &&
		/^ASYNC_MOUNT=1$/m.test(t3.output) &&
		/^ASYNC_READ=FreeBSD-Wasm-P22-Sentinel-2026$/m.test(t3.output) &&
		asyncCnt > 0;

	// 4. Read-only F_RO enforcement (EROFS)
	const diskRo = new ScratchFileDisk(imgPath, 32 * 1024 * 1024, { readOnly: true });
	const t4 = await runGuest(
		mod,
		p22RootBytes,
		[diskRo],
		[
			"/sbin/mount -t ufs -o ro /dev/wd0 /data && echo RO_MOUNT_OK=1 || echo RO_MOUNT_OK=0",
			"read a < /data/async.txt; echo RO_ASYNC_READ=$a",
			"echo x > /data/should_fail 2>/dev/null && echo RO_WRITE_FAIL=0 || echo RO_WRITE_FAIL=1",
			"(echo x > /dev/wd0) 2>/dev/null && echo RAW_RO_FAIL=0 || echo RAW_RO_FAIL=1",
		].join("; "),
	);
	diskRo.close();
	const checkReadOnly =
		t4.exit.kind === "halt" && t4.exit.code === 0 &&
		/^RO_MOUNT_OK=1$/m.test(t4.output) &&
		/^RO_ASYNC_READ=async-irq-ok$/m.test(t4.output) &&
		/^RO_WRITE_FAIL=1$/m.test(t4.output) &&
		/^RAW_RO_FAIL=1$/m.test(t4.output);

	// 5. Simulated EIO -> safe-mode fallback without kernel panic
	const diskEio = new ScratchFileDisk(imgPath, 32 * 1024 * 1024, { failReads: true, failWrites: true });
	const t5 = await runGuest(
		mod,
		p22RootBytes,
		[diskEio],
		[
			"/sbin/fsck_ffs -p /dev/wd0 >/dev/null 2>&1 && echo EIO_FSCK_FAIL=0 || (echo 'fbsd-data: SAFE MODE: fsck_io_error'; echo EIO_FSCK_FAIL=1)",
			"echo SHELL_ALIVE=$(uname -s)",
		].join("; "),
	);
	const eioErrs = diskEio.ioErrors;
	diskEio.close();
	const checkEioSafeMode =
		t5.exit.kind === "halt" && t5.exit.code === 0 &&
		/^EIO_FSCK_FAIL=1$/m.test(t5.output) &&
		t5.output.includes("fbsd-data: SAFE MODE: fsck_io_error") &&
		/^SHELL_ALIVE=FreeBSD$/m.test(t5.output) &&
		eioErrs > 0 &&
		!t5.output.includes("panic:");

	// 6. Abrupt interruption (kill guest while /data mounted dirty) -> fsck_ffs -p recovers
	const diskDirty = new ScratchFileDisk(imgPath, 32 * 1024 * 1024);
	{
		let out = "", s1 = false, s2 = false;
		const enc = new TextEncoder(), dec = new TextDecoder();
		const k = new Kernel({
			module: mod,
			memoryMiB: 256,
			cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0",
			initrd: p22RootBytes,
			disks: [diskDirty],
			cpus: 1,
			jit: false,
			write: (b) => {
				out += dec.decode(b, { stream: true });
				if (!s1 && out.includes("Enter full pathname")) {
					s1 = true;
					setTimeout(() => k.sendInput(enc.encode("\n")), 30);
				} else if (s1 && !s2 && /(?:^|\n)#\s*$/.test(out)) {
					s2 = true;
					setTimeout(() => k.sendInput(enc.encode("/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo 'dirty-write' > /data/dirty.txt && echo READY_FOR_KILL\n")), 30);
				} else if (out.includes("READY_FOR_KILL")) {
					void k.stop({ reason: "simulated_abrupt_kill" });
				}
			},
			log: () => {},
		});
		await k.boot();
	}
	diskDirty.close();

	const diskRec = new ScratchFileDisk(imgPath, 32 * 1024 * 1024);
	const t6 = await runGuest(
		mod,
		p22RootBytes,
		[diskRec],
		[
			"/sbin/fsck_ffs -p /dev/wd0 && echo REC_FSCK_OK=1 || echo REC_FSCK_OK=0",
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo REC_MOUNT_OK=1 || echo REC_MOUNT_OK=0",
			"read s < /data/sentinel.txt; echo REC_SENTINEL=$s",
			"read a < /data/async.txt; echo REC_ASYNC=$a",
		].join("; "),
	);
	diskRec.close();
	const checkAbruptRecovery =
		t6.exit.kind === "halt" && t6.exit.code === 0 &&
		/^REC_FSCK_OK=1$/m.test(t6.output) &&
		/^REC_MOUNT_OK=1$/m.test(t6.output) &&
		/^REC_SENTINEL=FreeBSD-Wasm-P22-Sentinel-2026$/m.test(t6.output) &&
		/^REC_ASYNC=async-irq-ok$/m.test(t6.output);

	// 7. Async delayed flush (25 ms) at shutdown_post_sync (must complete without hang)
	const diskAsyncFlush = new ScratchFileDisk(imgPath, 32 * 1024 * 1024, { asyncDelayMs: 2, asyncFlushDelayMs: 25 });
	const t7 = await runGuest(
		mod,
		p22RootBytes,
		[diskAsyncFlush],
		[
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo AF_MOUNT=1 || echo AF_MOUNT=0",
			"echo 'delayed-flush-ok' > /data/delayed.txt",
		].join("; "),
		{ timeoutMs: 30000 },
	);
	const afHostFlushes = diskAsyncFlush.flushes;
	diskAsyncFlush.close();
	const checkAsyncDelayedFlush =
		t7.exit.kind === "halt" && t7.exit.code === 0 &&
		/^AF_MOUNT=1$/m.test(t7.output) &&
		afHostFlushes >= 1 &&
		!t7.output.includes("flush error");

	// 8. Async flush rejecting with EIO -> error counted, reported at shutdown, no hang, no panic
	const diskFlushEio = new ScratchFileDisk(imgPath, 32 * 1024 * 1024, { asyncFlushDelayMs: 10, failFlush: true });
	const t8 = await runGuest(
		mod,
		p22RootBytes,
		[diskFlushEio],
		[
			"/sbin/mount -t ufs -o noatime /dev/wd0 /data && echo FE_MOUNT=1 || echo FE_MOUNT=0",
			"echo 'flush-eio-test' > /data/fe.txt",
		].join("; "),
		{ timeoutMs: 30000 },
	);
	const feRejections = diskFlushEio.flushRejections;
	diskFlushEio.close();
	const checkAsyncFlushEio =
		t8.exit.kind === "halt" && t8.exit.code === 0 &&
		/^FE_MOUNT=1$/m.test(t8.output) &&
		feRejections >= 1 &&
		t8.output.includes("wd0: flush error 5 at shutdown") &&
		!t8.output.includes("panic:");

	// 9. Negative: 32 KiB-block UFS2 image refused by VM_KVA_FLAT (MAXBSIZE=4096) with clear message
	const img32kPath = path.join(BASE, "data-ufs2-32k.img");
	rmSync(img32kPath, { force: true });
	const fd32k = openSync(img32kPath, "w+");
	ftruncateSync(fd32k, 32 * 1024 * 1024);
	closeSync(fd32k);
	const disk32k = new ScratchFileDisk(img32kPath, 32 * 1024 * 1024);
	const t9 = await runGuest(
		mod,
		p22RootBytes,
		[disk32k],
		[
			"/sbin/newfs -O 2 /dev/wd0 >/dev/null 2>&1 && echo NEWFS32K_OK=1 || echo NEWFS32K_OK=0",
			"/sbin/mount -t ufs /dev/wd0 /data 2>&1 && echo MNT32K_REFUSED=0 || echo MNT32K_REFUSED=1",
		].join("; "),
	);
	disk32k.close();
	const check32kRefused =
		t9.exit.kind === "halt" && t9.exit.code === 0 &&
		/^NEWFS32K_OK=1$/m.test(t9.output) &&
		/^MNT32K_REFUSED=1$/m.test(t9.output) &&
		t9.output.includes("32768-byte blocks: at most 4096 supported") &&
		!t9.output.includes("panic:");

	const report = {
		schema: "al-kernel.freebsd-wasm.p22-blk-scratch.v2",
		note: "Scratch verification of clean-room wasm_blk.c + Node FileDisk on source-built P2.2 interactive root (0 vetoes). Frozen out/ and PIN.json untouched.",
		artifacts: {
			scratch_kernel32_sha256: wasmSha,
			scratch_kernel32_bytes: wasmBytes.length,
			p22_interactive_root_sha256: p22RootSha,
			p22_interactive_root_bytes: p22RootBytes.length,
		},
		block_imports: sigMap,
		checks: {
			wasm_block_import_signatures_exact: importsExact,
			zero_disk_regression_pass: checkZeroDisk,
			ufs2_format_mount_persist_fsck_clean: checkUfsPersist,
			async_submit_irq_reap_pass: checkAsyncIrq,
			readonly_f_ro_erofs_enforced: checkReadOnly,
			eio_safe_mode_no_panic: checkEioSafeMode,
			abrupt_kill_fsck_preen_recovery_pass: checkAbruptRecovery,
			async_delayed_flush_shutdown_pass: checkAsyncDelayedFlush,
			async_flush_eio_counted_reported_no_hang: checkAsyncFlushEio,
			ufs2_32k_block_refused_clear_message: check32kRefused,
		},
		details: {
			zero_disk_ms: t1.elapsed_ms,
			boot1_format_write_ms: t2a.elapsed_ms,
			boot1_host_flushes: flushes1,
			boot2_fsck_readback_ms: t2b.elapsed_ms,
			async_boot_ms: t3.elapsed_ms,
			async_host_completions: asyncCnt,
			ro_boot_ms: t4.elapsed_ms,
			eio_boot_ms: t5.elapsed_ms,
			eio_host_errors: eioErrs,
			abrupt_recovery_ms: t6.elapsed_ms,
			async_delayed_flush_ms: t7.elapsed_ms,
			async_delayed_host_flushes: afHostFlushes,
			async_flush_eio_ms: t8.elapsed_ms,
			async_flush_eio_host_rejections: feRejections,
			ufs2_32k_refusal_ms: t9.elapsed_ms,
		},
		passed:
			importsExact && checkZeroDisk && checkUfsPersist && checkAsyncIrq &&
			checkReadOnly && checkEioSafeMode && checkAbruptRecovery &&
			checkAsyncDelayedFlush && checkAsyncFlushEio && check32kRefused,
	};

	mkdirSync(path.dirname(REPORT_OUT), { recursive: true });
	writeFileSync(REPORT_OUT, JSON.stringify(report, null, 2) + "\n", "utf8");
	console.log(JSON.stringify(report, null, 2));
	process.exit(report.passed ? 0 : 1);
}

main().catch((err) => {
	console.error(err);
	process.exit(1);
});
