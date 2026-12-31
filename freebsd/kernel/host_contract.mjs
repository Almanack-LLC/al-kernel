// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Versioned, permissively licensed (MIT) typed host contract generator, actual
// Wasm binary section verifier, and runtime/host-service capability checker
// for delivered FreeBSD/Wasm bundles.
//
// Design properties:
//   - Decodes actual WebAssembly binary sections (Type, Import, Function,
//     Table, Memory, Global, Export) and fails closed on any signature,
//     memory32, launch-profile, continuation-lifecycle, or digest mismatch.
//   - Distinguishes generic stackful continuation semantics (satisfiable by
//     native/mobile Wasm engines via native stack switching) from the JSPI
//     adapter mechanism required by reference JavaScript runtimes.
//   - Distinguishes verified JS/Wasm engine support (via a real JSPI + i64
//     suspend/resume round-trip probe) from host service import verification
//     (never claiming all host requirements are verified when host imports
//     were not supplied).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const HOST_CONTRACT_SCHEMA = "al-kernel.freebsd-wasm.host-contract.v4";
export const HOST_CONTRACT_VERSION = "4.0.0";
export const HOST_CONTRACT_PROFILE = "freebsd-wasm-up-quick-shell";
export const HOST_CONTRACT_TESTED_MEMORY_MIB = 256;
export const HOST_CONTRACT_GUEST_INITRD_PATH = "initrd";
// The complete system (freebsd/system): its root is a disk, and it has no initrd.
export const SYSTEM_CONTRACT_VERSION = "4.1.0";
export const SYSTEM_CONTRACT_PROFILE = "freebsd-wasm-system";
export const SYSTEM_CONTRACT_TESTED_MEMORY_MIB = 2048;
export const SYSTEM_CONTRACT_CMDLINE = "vfs.root.mountfrom=ufs:/dev/wd0";
export const SYSTEM_CONTRACT_ROOT_DISK = Object.freeze({
	device_index: 0,
	guest_device: "/dev/wd0",
	root_fstype: "ufs",
	writable: true,
	file_format: "kwsparse",
	file_format_note: "Little-endian: \"KWSPARS1\", the disk's size (u64), the block size (u32), the number n of stored blocks (u32); n block numbers (u64), ascending; the n blocks. Every other block is zeros. The host serves the decoded disk and keeps what the guest writes apart from the file.",
	block_bytes: 4096,
});
export const PINNED_MIT_BLOCK_TS_SHA256 = "5d16cd067b949df6736408720f7965b6f9a8d2061faee937cc53bc59f7a1ce3a";
export const PINNED_MIT_KERNEL_TS_SHA256 = "a38131a69fceef2202677d412cdf78dbd3f66273fb0d07d56b449d42b3589192";
export const PINNED_MIT_NET_TS_SHA256 = "d6059e950ad28b99ed27956a82dca782f354e9ff56df553f4fce18b7c0c5a492";
export const PINNED_MIT_NET_WISP_TS_SHA256 = "21f8daf1324a34fabaab953ace5a83acff1ada512bad75da139f293e106c54c0";
export const PINNED_MIT_NET_FETCH_TS_SHA256 = "2ee32d7a86238ae69be6da21d26bbc546b37391c12cfb643b62f1efacbb9bcab";
export const PINNED_MIT_NODE_NET_TS_SHA256 = "9e27e5e3a5e5b0c1b9ec37bed286dc407aadf8d0a2973a40881d8b04dee87c38";

export const CANONICAL_NET_IMPORTS = Object.freeze([
	{ module: "unkernel", name: "wasm_driver_net_init", params: ["i64"], results: ["i64"], may_suspend: false },
	{ module: "unkernel", name: "wasm_driver_net_recv", params: ["i64", "i64"], results: ["i64"], may_suspend: false },
	{ module: "unkernel", name: "wasm_driver_net_rx_len", params: [], results: ["i64"], may_suspend: false },
	{ module: "unkernel", name: "wasm_driver_net_send", params: ["i64", "i64"], results: ["i64"], may_suspend: false },
]);

export const CANONICAL_NET_CONTRACT = Object.freeze({
	optional: true,
	network_default: false,
	interface_name: "wn0",
	irq_bit: 2,
	irq_name: "WASM_IRQ_NET",
	mtu_bytes: 1500,
	max_frame_bytes: 1518,
	rx_budget_frames: 64,
	checksum_offload: false,
	oversized_frame_policy: "drop_and_count_never_truncate",
	virtual_subnet: Object.freeze({
		cidr: "10.0.2.0/24",
		guest_ip: "10.0.2.15",
		gateway_ip: "10.0.2.2",
		dns_ip: "10.0.2.3",
	}),
	sysctl_counters: Object.freeze([
		"dev.wasm_net.attached",
		"dev.wasm_net.tx",
		"dev.wasm_net.rx",
		"dev.wasm_net.drops",
		"dev.wasm_net.errors",
	]),
	reference_host_implementations: Object.freeze([
		{ file: "js/core/kernel.ts", license: "MIT", sha256: PINNED_MIT_KERNEL_TS_SHA256 },
		{ file: "js/core/net.ts", license: "MIT", sha256: PINNED_MIT_NET_TS_SHA256 },
		{ file: "js/core/net-wisp.ts", license: "MIT", sha256: PINNED_MIT_NET_WISP_TS_SHA256 },
		{ file: "js/core/net-fetch.ts", license: "MIT", sha256: PINNED_MIT_NET_FETCH_TS_SHA256 },
		{ file: "js/node/net.ts", license: "MIT", sha256: PINNED_MIT_NODE_NET_TS_SHA256 },
	]),
	guest_driver_provenance: Object.freeze({
		file: "freebsd/kernel/clean_src/wasm_net.c",
		license: "BSD-2-Clause",
		clean_room_from_mit_kernel_ts_only: true,
		gpl_kwnet_used: false,
		virtio_net_used: false,
	}),
	imports: CANONICAL_NET_IMPORTS,
});

export const CANONICAL_SYNC_IMPORTS = Object.freeze([
	{ module: "unkernel", name: "wasm_sync_begin", params: [], results: [], may_suspend: false },
	{ module: "unkernel", name: "wasm_sync_end", params: [], results: [], may_suspend: false },
]);

/**
 * The full sync a host asks for by setting WASM_IRQ_SYNC. The kernel calls
 * wasm_sync_end under a spin lock, so a host must neither suspend nor
 * re-enter the kernel in it.
 */
export const CANONICAL_SYNC_CONTRACT = Object.freeze({
	irq_bit: 4,
	irq_name: "WASM_IRQ_SYNC",
	begin: "a run has begun: it covers every request made before",
	end: "that run wrote back every writable file system and flushed every writable disk without an error; a failed run has no end",
	write_error_policy: "after a write or discard fails, no run succeeds until the kernel restarts; a discard answered EOPNOTSUPP changed nothing and is not a failure, nor is a request refused before the host accepted it",
	report_constraints: "both reports only record the event: the kernel calls wasm_sync_end under a spin lock, so a host neither suspends nor re-enters the kernel in them",
	reference_host_implementation: Object.freeze({
		file: "js/core/kernel.ts",
		license: "MIT",
		sha256: PINNED_MIT_KERNEL_TS_SHA256,
	}),
	guest_provenance: Object.freeze({
		file: "freebsd/kernel/clean_src/wasm_sync.c",
		license: "BSD-2-Clause",
		clean_room_from_mit_kernel_ts_only: true,
		gpl_sync_c_used: false,
	}),
	imports: CANONICAL_SYNC_IMPORTS,
});

export const CANONICAL_BLOCK_IMPORTS = Object.freeze([
	{ module: "unkernel", name: "wasm_driver_block_info", params: ["i32", "i64"], results: ["i32"], may_suspend: false },
	{ module: "unkernel", name: "wasm_driver_block_reap", params: [], results: ["i64"], may_suspend: false },
	{ module: "unkernel", name: "wasm_driver_block_submit", params: ["i64"], results: ["i32"], may_suspend: false },
]);

export const CANONICAL_BLOCK_CONTRACT = Object.freeze({
	optional: true,
	persistence_default: false,
	max_devices: 16,
	sector_size_bytes: 512,
	max_io_bytes: 524288,
	max_segs: 130,
	irq_bit: 3,
	irq_name: "WASM_IRQ_BLOCK",
	ufs2_max_block_size_bytes: 4096,
	ufs2_format_note: "Under sys/wasm VM_KVA_FLAT, MAXBSIZE is PAGE_SIZE (4096); UFS2 volumes must be formatted with -b 4096 -f 512.",
	reference_host_implementation: Object.freeze({
		file: "js/core/block.ts",
		license: "MIT",
		sha256: PINNED_MIT_BLOCK_TS_SHA256,
	}),
	guest_driver_provenance: Object.freeze({
		file: "freebsd/kernel/clean_src/wasm_blk.c",
		license: "BSD-2-Clause",
		clean_room_from_mit_block_ts_only: true,
		gpl_kwblk_used: false,
	}),
	imports: CANONICAL_BLOCK_IMPORTS,
	op_codes: Object.freeze({
		OP_READ: 0,
		OP_WRITE: 1,
		OP_FLUSH: 2,
		OP_DISCARD: 3,
		OP_WRITE_ZEROES: 4,
	}),
	flags: Object.freeze({
		F_RO: 1,
		F_FLUSH: 2,
		F_DISCARD: 4,
		F_WRITE_ZEROES: 8,
		F_ANY_CPU: 16,
	}),
	submit_returns: Object.freeze({
		SYNC_OK: 0,
		ASYNC_QUEUED: 1,
		ERROR_CONVENTION: "negative Linux errno (< 0)",
	}),
	linux_errno_convention: Object.freeze({
		EIO: 5,
		ENODEV: 19,
		EROFS: 30,
		EOPNOTSUPP: 95,
	}),
	struct_layouts: Object.freeze({
		wasm_blk_info: Object.freeze({
			bytes: 16,
			packed: true,
			fields: Object.freeze([
				{ name: "size", type: "u64", offset: 0 },
				{ name: "flags", type: "u32", offset: 8 },
				{ name: "block_size", type: "u32", offset: 12 },
			]),
		}),
		wasm_blk_seg: Object.freeze({
			bytes: 16,
			packed: true,
			fields: Object.freeze([
				{ name: "addr", type: "u64", offset: 0 },
				{ name: "len", type: "u64", offset: 8 },
			]),
		}),
		wasm_blk_req_header: Object.freeze({
			bytes: 32,
			packed: true,
			fields: Object.freeze([
				{ name: "dev", type: "u32", offset: 0 },
				{ name: "op", type: "u32", offset: 4 },
				{ name: "sector", type: "u64", offset: 8 },
				{ name: "bytes", type: "u64", offset: 16 },
				{ name: "nr_segs", type: "u32", offset: 24 },
				{ name: "status", type: "s32", offset: 28 },
				{ name: "segs", type: "wasm_blk_seg[nr_segs]", offset: 32 },
			]),
		}),
	}),
	storage_isolation: Object.freeze({
		browser_idb_store: "fbsd-disk:data-v1",
		browser_opfs_dir: "fbsd-disk/data-v1",
		browser_lock_name: "fbsd-disk:data-v1",
		forbidden_stores: Object.freeze(["kwdisk:kwdata-v1", "kwdisk/kwdata-v1"]),
		flush_durability: "BIO_FLUSH / OP_FLUSH must resolve only after backing host fsync or IndexedDB readwrite transaction oncomplete.",
	}),
});
// Minimal WASI preview 1 initrd rights (pinned wasi-sdk-34 wasip1.h):
//   __WASI_RIGHTS_FD_READ         = (1 << 1)  = 0x2
//   __WASI_RIGHTS_FD_FILESTAT_GET = (1 << 21) = 0x200000
export const HOST_CONTRACT_INITRD_RIGHTS_BASE_NAMES = Object.freeze(["FD_READ", "FD_FILESTAT_GET"]);
export const HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK = "0x200002";
export const HOST_CONTRACT_INITRD_RIGHTS_BASE_DECIMAL = 2097154;
export const HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK = "0x0";
export const HOST_CONTRACT_INITRD_RIGHTS_INHERITING_DECIMAL = 0;

export const CANONICAL_SUSPENDING_IMPORTS = Object.freeze([
	"unkernel.wasm_switch_to",
	"wasi_snapshot_preview1.poll_oneoff",
	"wasi_snapshot_preview1.proc_exit",
	"wasi_snapshot_preview1.sched_yield",
]);

const SUSPENDING_IMPORT_SET = new Set(CANONICAL_SUSPENDING_IMPORTS);

const CANONICAL_SWITCH_PARAMETERS = Object.freeze([
	{
		name: "prev",
		type: "i64",
		role: "opaque ID of the outgoing task being suspended or disposed",
	},
	{
		name: "next",
		type: "i64",
		role: "opaque ID of the incoming task to resume or start",
	},
	{
		name: "is_new",
		type: "i32",
		role: "non-zero when next starts on a fresh stack via ret_from_fork(prev, next) (discarding any stale parked stack for next)",
	},
	{
		name: "prev_dead",
		type: "i32",
		role: "non-zero when prev is exiting and its continuation must be discarded immediately without ever resuming",
	},
]);

const CANONICAL_SWITCH_RETURN = Object.freeze({
	name: "resumed_from",
	type: "i64",
	role: "opaque ID of the task that later switched back into the resumed task",
});

const CANONICAL_FORK_ENTRY_PARAMETERS = Object.freeze([
	{
		name: "prev",
		type: "i64",
		role: "opaque ID of the task that switched into the newly started task",
	},
	{
		name: "next",
		type: "i64",
		role: "opaque ID of the newly started task",
	},
]);

const VALTYPE_NAMES = Object.freeze({
	0x7f: "i32",
	0x7e: "i64",
	0x7d: "f32",
	0x7c: "f64",
	0x7b: "v128",
	0x70: "funcref",
	0x6f: "externref",
});

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function deepEqualJson(a, b) {
	return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * Decode actual Type, Import, Function, Table, Memory, Global, and Export
 * sections from a WebAssembly binary buffer.
 */
export function inspectWasmBinaryInterface(wasmBytes) {
	const buf = Buffer.isBuffer(wasmBytes) ? wasmBytes : Buffer.from(wasmBytes);
	if (buf.length < 8 || buf[0] !== 0x00 || buf[1] !== 0x61 || buf[2] !== 0x73 || buf[3] !== 0x6d) {
		throw new Error("Invalid WebAssembly binary magic header");
	}
	const version = buf.readUInt32LE(4);
	if (version !== 1) throw new Error(`Unsupported WebAssembly binary version: ${version}`);

	let off = 8;
	const readU8 = () => {
		if (off >= buf.length) throw new Error("Unexpected EOF in Wasm binary");
		return buf[off++];
	};
	const readUleb = () => {
		let result = 0;
		let shift = 0;
		while (true) {
			const b = readU8();
			result += (b & 0x7f) * (2 ** shift);
			if ((b & 0x80) === 0) return result;
			shift += 7;
			if (shift > 56) throw new Error("LEB128 overflow in Wasm binary");
		}
	};
	const readSlebSkip = () => {
		let shift = 0;
		while (true) {
			const b = readU8();
			if ((b & 0x80) === 0) return;
			shift += 7;
			if (shift > 64) throw new Error("SLEB128 overflow in Wasm binary");
		}
	};
	const readStr = () => {
		const n = readUleb();
		if (off + n > buf.length) throw new Error("Truncated string in Wasm binary");
		const s = buf.subarray(off, off + n).toString("utf8");
		off += n;
		return s;
	};
	const readValType = () => {
		const b = readU8();
		return VALTYPE_NAMES[b] ?? `0x${b.toString(16)}`;
	};
	const readLimits = () => {
		const flags = readU8();
		const hasMax = Boolean(flags & 0x01);
		const shared = Boolean(flags & 0x02);
		const memory64 = Boolean(flags & 0x04);
		const min = readUleb();
		const max = hasMax ? readUleb() : null;
		return { flags, memory64, shared, min, max };
	};
	const skipInitExpr = () => {
		while (true) {
			const op = readU8();
			if (op === 0x0b) return;
			if (op === 0x41 || op === 0x42) readSlebSkip();
			else if (op === 0x43) off += 4;
			else if (op === 0x44) off += 8;
			else if (op === 0x23 || op === 0xd0 || op === 0xd2) readUleb();
			else throw new Error(`Unsupported init expr opcode 0x${op.toString(16)} in Wasm global`);
		}
	};

	const types = [];
	const importedFunctions = [];
	const importedTables = [];
	const importedMemories = [];
	const importedGlobals = [];
	const definedFuncTypeIndices = [];
	const definedTables = [];
	const definedMemories = [];
	const definedGlobals = [];
	const rawExports = [];

	while (off < buf.length) {
		const secId = readU8();
		const secSize = readUleb();
		const secEnd = off + secSize;
		if (secEnd > buf.length) throw new Error(`Truncated Wasm section ${secId}`);

		if (secId === 1) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const form = readU8();
				if (form !== 0x60) throw new Error(`Unsupported type form 0x${form.toString(16)}`);
				const pc = readUleb();
				const params = [];
				for (let j = 0; j < pc; j++) params.push(readValType());
				const rc = readUleb();
				const results = [];
				for (let j = 0; j < rc; j++) results.push(readValType());
				types.push({ params, results });
			}
		} else if (secId === 2) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const mod = readStr();
				const name = readStr();
				const kind = readU8();
				if (kind === 0x00) {
					const ti = readUleb();
					const sig = types[ti];
					if (!sig) throw new Error(`Invalid import type index ${ti}`);
					importedFunctions.push({ module: mod, name, params: sig.params, results: sig.results });
				} else if (kind === 0x01) {
					const elem = readValType();
					const lim = readLimits();
					importedTables.push({ module: mod, name, elem, min: lim.min, max: lim.max });
				} else if (kind === 0x02) {
					const lim = readLimits();
					importedMemories.push({
						module: mod,
						name,
						address_type: lim.memory64 ? "memory64" : "memory32",
						memory64: lim.memory64,
						shared: lim.shared,
						min_pages: lim.min,
						max_pages: lim.max,
					});
				} else if (kind === 0x03) {
					const type = readValType();
					const mutable = readU8() === 1;
					importedGlobals.push({ module: mod, name, type, mutable });
				} else {
					throw new Error(`Unsupported Wasm import kind ${kind}`);
				}
			}
		} else if (secId === 3) {
			const count = readUleb();
			for (let i = 0; i < count; i++) definedFuncTypeIndices.push(readUleb());
		} else if (secId === 4) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const elem = readValType();
				const lim = readLimits();
				definedTables.push({ elem, min: lim.min, max: lim.max });
			}
		} else if (secId === 5) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const lim = readLimits();
				definedMemories.push({
					address_type: lim.memory64 ? "memory64" : "memory32",
					memory64: lim.memory64,
					shared: lim.shared,
					min_pages: lim.min,
					max_pages: lim.max,
				});
			}
		} else if (secId === 6) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const type = readValType();
				const mutable = readU8() === 1;
				skipInitExpr();
				definedGlobals.push({ type, mutable });
			}
		} else if (secId === 7) {
			const count = readUleb();
			for (let i = 0; i < count; i++) {
				const name = readStr();
				const kind = readU8();
				const idx = readUleb();
				rawExports.push({ name, kind, idx });
			}
		}
		off = secEnd;
	}

	const allTables = [...importedTables, ...definedTables];
	const allGlobals = [...importedGlobals, ...definedGlobals];
	const allMemories = [...importedMemories, ...definedMemories];

	const exports = rawExports.map((e) => {
		if (e.kind === 0x00) {
			const sig = e.idx < importedFunctions.length
				? { params: importedFunctions[e.idx].params, results: importedFunctions[e.idx].results }
				: types[definedFuncTypeIndices[e.idx - importedFunctions.length]];
			return { name: e.name, kind: "function", params: sig.params, results: sig.results };
		}
		if (e.kind === 0x01) {
			const t = allTables[e.idx];
			return { name: e.name, kind: "table", elem: t.elem, min: t.min, max: t.max };
		}
		if (e.kind === 0x02) {
			const m = allMemories[e.idx];
			return { name: e.name, kind: "memory", ...m };
		}
		if (e.kind === 0x03) {
			const g = allGlobals[e.idx];
			return { name: e.name, kind: "global", type: g.type, mutable: g.mutable };
		}
		return { name: e.name, kind: `unknown(${e.kind})` };
	}).sort((a, b) => a.name.localeCompare(b.name));

	const sortedImpFuncs = [...importedFunctions].sort((a, b) =>
		`${a.module}.${a.name}`.localeCompare(`${b.module}.${b.name}`),
	);

	return {
		memories: importedMemories,
		defined_memories: definedMemories,
		function_imports: sortedImpFuncs,
		table_imports: importedTables,
		global_imports: importedGlobals,
		exports,
	};
}

/**
 * Build the canonical, versioned MIT typed host contract bound to the exact
 * kernel32.wasm and initrd.tar artifacts.
 */
export function buildHostContractDocument({
	wasmBytes,
	wasmSha256,
	initrdBytes = null,
	initrdSha256 = null,
	rootDisk = null,	// the complete system's { file, bytes, sha256, logical_bytes, image_sha256 }, instead of the initrd
	pin,
	cmdline = rootDisk ? SYSTEM_CONTRACT_CMDLINE : "-s vfs.root.mountfrom=tarfs:/dev/md0",
	memoryMiB = rootDisk ? SYSTEM_CONTRACT_TESTED_MEMORY_MIB : HOST_CONTRACT_TESTED_MEMORY_MIB,
}) {
	const iface = inspectWasmBinaryInterface(wasmBytes);
	if (iface.memories.length !== 1) {
		throw new Error(`Expected exactly 1 imported Wasm memory, found ${iface.memories.length}`);
	}
	const mem = iface.memories[0];
	if (mem.memory64 || mem.address_type !== "memory32") {
		throw new Error(`Expected memory32 import, got ${mem.address_type}`);
	}

	return {
		schema: HOST_CONTRACT_SCHEMA,
		contract_version: rootDisk ? SYSTEM_CONTRACT_VERSION : HOST_CONTRACT_VERSION,
		license: "MIT",
		copyright: "Copyright (C) 2026 Almanack LLC",
		profile: rootDisk ? SYSTEM_CONTRACT_PROFILE : HOST_CONTRACT_PROFILE,
		artifacts: {
			kernel: {
				file: "kernel32.wasm",
				bytes: wasmBytes.length,
				sha256: wasmSha256,
			},
			...(rootDisk ? { root_disk: { ...rootDisk } } : {
				initrd: {
					file: "initrd.tar",
					bytes: initrdBytes.length,
					sha256: initrdSha256,
				},
			}),
			provenance: {
				freebsd_upstream_commit: pin.freebsd_upstream.commit,
				freebsd_wasm_bsd_commit: pin.freebsd_wasm_bsd_base.commit,
				armuser_commit: pin.armuser.commit,
				source_date_epoch: pin.reproducible.source_date_epoch,
			},
		},
		launch_parameters: {
			cmdline,
			memory_mib: {
				tested_profile: memoryMiB,
				lower_memory_floor_measured: false,
				module_minimum_pages: mem.min_pages,
				module_minimum_bytes: mem.min_pages * 65536,
			},
			cpus: 1,
			jit: false,
			...(rootDisk ? { root_disk: { ...SYSTEM_CONTRACT_ROOT_DISK } } : { initrd_preopen: {
				preopen_dir: "/",
				host_os_root_mapped: false,
				backing_model: "isolated_readonly_dir_or_virtual_single_file_mount",
				preopen_dir_note: "Guest-visible WASI preopen name only; must be backed by an isolated read-only directory or virtual single-file mount exposing guest path 'initrd' from artifact 'initrd.tar', never the host OS root",
				guest_open_path: HOST_CONTRACT_GUEST_INITRD_PATH,
				host_artifact_file: "initrd.tar",
				root_fstype: "tarfs",
				wasi_rights: {
					spec: "wasi_snapshot_preview1",
					fs_rights_base_names: [...HOST_CONTRACT_INITRD_RIGHTS_BASE_NAMES],
					fs_rights_base_mask: HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK,
					fs_rights_base_decimal: HOST_CONTRACT_INITRD_RIGHTS_BASE_DECIMAL,
					fs_rights_inheriting_mask: HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK,
					fs_rights_inheriting_decimal: HOST_CONTRACT_INITRD_RIGHTS_INHERITING_DECIMAL,
					enforces_minimal_rights_only: true,
				},
			} }),
			console: {
				default_cols: 80,
				default_rows: 24,
				size_import: "unkernel.wasm_driver_console_size",
				size_encoding: "(rows << 16) | (cols & 0xffff)",
			},
		},
		memory_model: {
			module: mem.module,
			name: mem.name,
			address_type: "memory32",
			memory64: false,
			shared: false,
			page_bytes: 65536,
			min_pages: mem.min_pages,
			max_pages: mem.max_pages,
		},
		function_imports: iface.function_imports.map((imp) => {
			const fq = `${imp.module}.${imp.name}`;
			const maySuspend = SUSPENDING_IMPORT_SET.has(fq);
			return {
				module: imp.module,
				name: imp.name,
				params: imp.params,
				results: imp.results,
				may_suspend: maySuspend,
				reference_js_jspi_suspending: maySuspend,
			};
		}),
		exports: iface.exports,
		forbidden_exports: ["kw_resume"],
		forbidden_binary_strings: ["armuser_oom_inject", "armuser_stuck_fault_inject"],
		block_devices: JSON.parse(JSON.stringify(CANONICAL_BLOCK_CONTRACT)),
		network: JSON.parse(JSON.stringify(CANONICAL_NET_CONTRACT)),
		full_sync: JSON.parse(JSON.stringify(CANONICAL_SYNC_CONTRACT)),
		continuation_semantics: {
			mechanism: "stackful_suspend_resume_or_jspi",
			note: "Generic ABI requires stackful task suspend/resume/unwind with opaque i64 task IDs; native/mobile Wasm engines may implement this with native continuations without JSPI constructors. Reference JS (Node/browser) hosts implement it with WebAssembly JSPI (WebAssembly.Suspending and WebAssembly.promising).",
			thread_id_type: "opaque_i64",
			switch_import: "unkernel.wasm_switch_to",
			switch_parameters: CANONICAL_SWITCH_PARAMETERS,
			switch_return: CANONICAL_SWITCH_RETURN,
			fork_entry_export: "ret_from_fork",
			fork_entry_parameters: CANONICAL_FORK_ENTRY_PARAMETERS,
			fork_entry_results: [],
			fork_entry_must_not_return: true,
			fork_entry_replaces_parked_next: true,
			start_export: "_start",
			reference_js_adapter: {
				mechanism: "jspi",
				start_promising: true,
				fork_entry_promising: true,
			},
			suspending_imports: [...CANONICAL_SUSPENDING_IMPORTS],
			prev_dead_disposal: true,
			parked_task_disposal_on_exit: true,
			proc_exit_import: "wasi_snapshot_preview1.proc_exit",
			proc_exit_prevents_resumption: true,
			proc_exit_semantics: "Records guest exit code, disposes all parked task continuations, unwinds the active stack, and prevents any subsequent task resumption.",
			irq_delivery: {
				export: "wasm_host_irqs",
				global_type: "i64",
				mutable: false,
				semantics: "Immutable guest linear-memory address of the 32-bit pending-IRQ bitmask word updated by the host before resuming a suspended continuation.",
			},
		},
		host_requirements: {
			generic_abi_capabilities: [
				"wasm32",
				"memory32",
				"i64_opaque_task_ids",
				"stackful_continuations_or_jspi",
				"wasi_preview1_subset",
			],
			reference_js_engine_capabilities: [
				"wasm32",
				"memory32",
				"bigint_i64",
				"jspi_roundtrip",
			],
			host_service_namespaces: [
				"env.memory",
				"unkernel",
				"wasi_snapshot_preview1",
			],
		},
	};
}

/**
 * Verify a delivered `host_contract.json` against the actual `kernel32.wasm`
 * binary sections, `initrd.tar` bytes, `PIN.json`, and ALL operational contract
 * fields (exact supported version/profile, launch/preopen alias distinction,
 * suspending flags, and canonical continuation lifecycle semantics).
 * Fails closed on any mismatch.
 */
export function verifyHostContractAgainstArtifacts({
	contract,
	wasmBytes,
	initrdBytes = null,
	rootDisk = null,	// as buildHostContractDocument's, from the bundle's own file
	pin = null,
	blockTsPath = null,
	netFilesRoot = null,
}) {
	const errors = [];
	if (!contract || typeof contract !== "object") {
		return { valid: false, errors: ["host_contract.json is missing or not an object"] };
	}
	if (contract.schema !== HOST_CONTRACT_SCHEMA) {
		errors.push(`unexpected host contract schema: ${contract.schema} (expected ${HOST_CONTRACT_SCHEMA})`);
	}
	const version = rootDisk ? SYSTEM_CONTRACT_VERSION : HOST_CONTRACT_VERSION, profile = rootDisk ? SYSTEM_CONTRACT_PROFILE : HOST_CONTRACT_PROFILE;
	const testedMemory = rootDisk ? SYSTEM_CONTRACT_TESTED_MEMORY_MIB : HOST_CONTRACT_TESTED_MEMORY_MIB;
	if (contract.contract_version !== version) {
		errors.push(`unsupported host contract_version: ${contract.contract_version} (supported: ${version})`);
	}
	if (contract.license !== "MIT") {
		errors.push(`host contract license must be exact 'MIT', got '${contract.license}'`);
	}
	if (contract.profile !== profile) {
		errors.push(`unsupported host contract profile: ${contract.profile} (expected ${profile})`);
	}

	const wasmBuf = Buffer.isBuffer(wasmBytes) ? wasmBytes : Buffer.from(wasmBytes);
	const actualWasmSha = sha256Hex(wasmBuf);

	if (contract.artifacts?.kernel?.file !== "kernel32.wasm") {
		errors.push(`unexpected artifacts.kernel.file: ${contract.artifacts?.kernel?.file}`);
	}
	if (contract.artifacts?.kernel?.sha256 !== actualWasmSha || contract.artifacts?.kernel?.bytes !== wasmBuf.length) {
		errors.push(`host contract kernel digest/size mismatch (contract=${contract.artifacts?.kernel?.sha256}, actual=${actualWasmSha})`);
	}
	if (rootDisk) {
		if (!deepEqualJson(contract.artifacts?.root_disk, rootDisk)) {
			errors.push(`host contract root_disk mismatch (contract=${JSON.stringify(contract.artifacts?.root_disk)}, actual=${JSON.stringify(rootDisk)})`);
		}
		if (contract.artifacts?.initrd !== undefined || contract.launch_parameters?.initrd_preopen !== undefined) {
			errors.push("a system's host contract must not name an initrd");
		}
	} else {
		const initrdBuf = Buffer.isBuffer(initrdBytes) ? initrdBytes : Buffer.from(initrdBytes);
		const actualInitrdSha = sha256Hex(initrdBuf);
		if (contract.artifacts?.initrd?.file !== "initrd.tar") {
			errors.push(`unexpected artifacts.initrd.file: ${contract.artifacts?.initrd?.file}`);
		}
		if (contract.artifacts?.initrd?.sha256 !== actualInitrdSha || contract.artifacts?.initrd?.bytes !== initrdBuf.length) {
			errors.push(`host contract initrd digest/size mismatch (contract=${contract.artifacts?.initrd?.sha256}, actual=${actualInitrdSha})`);
		}
	}
	if (pin) {
		if (contract.artifacts?.provenance?.freebsd_upstream_commit !== pin.freebsd_upstream?.commit) {
			errors.push("host contract freebsd_upstream_commit mismatch with PIN.json");
		}
		if (contract.artifacts?.provenance?.freebsd_wasm_bsd_commit !== pin.freebsd_wasm_bsd_base?.commit) {
			errors.push("host contract freebsd_wasm_bsd_commit mismatch with PIN.json");
		}
		if (contract.artifacts?.provenance?.armuser_commit !== pin.armuser?.commit) {
			errors.push("host contract armuser_commit mismatch with PIN.json");
		}
		if (contract.artifacts?.provenance?.source_date_epoch !== pin.reproducible?.source_date_epoch) {
			errors.push("host contract source_date_epoch mismatch with PIN.json");
		}
	}

	// Binary section inspection.
	let iface;
	try {
		iface = inspectWasmBinaryInterface(wasmBuf);
	} catch (e) {
		return { valid: false, errors: [...errors, `failed to inspect kernel32.wasm binary: ${e.message}`] };
	}

	// Memory32 + non-shared enforcement.
	if (iface.memories.length !== 1) {
		errors.push(`expected 1 imported Wasm memory in binary, found ${iface.memories.length}`);
	} else {
		const m = iface.memories[0];
		const cm = contract.memory_model ?? {};
		if (cm.address_type !== "memory32" || cm.memory64 !== false || m.memory64 !== false) {
			errors.push(`memory model must be memory32 (contract=${cm.address_type}, binary=${m.address_type})`);
		}
		if (cm.shared !== false || m.shared !== false) {
			errors.push(`memory model must be non-shared for UP profile (contract=${cm.shared}, binary=${m.shared})`);
		}
		if (cm.page_bytes !== 65536) {
			errors.push(`memory_model.page_bytes must be 65536, got ${cm.page_bytes}`);
		}
		if (cm.module !== m.module || cm.name !== m.name || cm.min_pages !== m.min_pages || cm.max_pages !== m.max_pages) {
			errors.push(`memory descriptor mismatch between contract (${cm.module}.${cm.name} min=${cm.min_pages} max=${cm.max_pages}) and binary (${m.module}.${m.name} min=${m.min_pages} max=${m.max_pages})`);
		}
	}
	if (iface.table_imports.length > 0 || iface.global_imports.length > 0) {
		errors.push(`unexpected table/global imports in kernel32.wasm (${iface.table_imports.length}/${iface.global_imports.length})`);
	}

	// Operational launch_parameters validation (no unmeasured min/max claims; exact guest alias vs host file).
	const lp = contract.launch_parameters ?? {};
	if (typeof lp.cmdline !== "string" || lp.cmdline.trim().length === 0) {
		errors.push(`launch_parameters.cmdline must be a non-empty string, got ${JSON.stringify(lp.cmdline)}`);
	}
	if (lp.cpus !== 1) {
		errors.push(`launch_parameters.cpus must be 1 for UP profile, got ${lp.cpus}`);
	}
	if (lp.jit !== false) {
		errors.push(`launch_parameters.jit must be false, got ${lp.jit}`);
	}
	const lm = lp.memory_mib ?? {};
	if (lm.tested_profile !== testedMemory) {
		errors.push(`launch_parameters.memory_mib.tested_profile must be ${testedMemory}, got ${lm.tested_profile}`);
	}
	if ("min" in lm || "max" in lm) {
		errors.push("launch_parameters.memory_mib must not advertise unmeasured min/max bounds");
	}
	if (typeof lm.lower_memory_floor_measured !== "boolean") {
		errors.push("launch_parameters.memory_mib.lower_memory_floor_measured must be a boolean");
	}
	if (iface.memories.length === 1) {
		const expectedMinPages = iface.memories[0].min_pages;
		if (lm.module_minimum_pages !== expectedMinPages || lm.module_minimum_bytes !== expectedMinPages * 65536) {
			errors.push(`launch_parameters.memory_mib module_minimum_pages/bytes mismatch with binary (${expectedMinPages} pages)`);
		}
	}
	if (rootDisk) {
		if (!deepEqualJson(lp.root_disk, SYSTEM_CONTRACT_ROOT_DISK)) errors.push("launch_parameters.root_disk differs from the canonical 4.1.0 specification");
		if (lp.cmdline !== SYSTEM_CONTRACT_CMDLINE) errors.push(`launch_parameters.cmdline must be '${SYSTEM_CONTRACT_CMDLINE}', got '${lp.cmdline}'`);
	} else {
		const pre = lp.initrd_preopen ?? {};
		if (pre.preopen_dir !== "/") {
			errors.push(`launch_parameters.initrd_preopen.preopen_dir must be '/', got '${pre.preopen_dir}'`);
		}
		if (pre.host_os_root_mapped !== false) {
			errors.push(`launch_parameters.initrd_preopen.host_os_root_mapped must be false (preopen_dir '/' is a guest-visible WASI preopen name, never the host OS root), got '${pre.host_os_root_mapped}'`);
		}
		if (pre.backing_model !== "isolated_readonly_dir_or_virtual_single_file_mount") {
			errors.push(`launch_parameters.initrd_preopen.backing_model must be 'isolated_readonly_dir_or_virtual_single_file_mount', got '${pre.backing_model}'`);
		}
		if (typeof pre.preopen_dir_note !== "string" || pre.preopen_dir_note.length === 0) {
			errors.push("launch_parameters.initrd_preopen.preopen_dir_note must be a non-empty string");
		}
		if (pre.guest_open_path !== HOST_CONTRACT_GUEST_INITRD_PATH) {
			errors.push(`launch_parameters.initrd_preopen.guest_open_path must be '${HOST_CONTRACT_GUEST_INITRD_PATH}' (matches clean_src/wasi.c & js/core/wasi.ts), got '${pre.guest_open_path}'`);
		}
		if (pre.host_artifact_file !== contract.artifacts?.initrd?.file) {
			errors.push(`launch_parameters.initrd_preopen.host_artifact_file ('${pre.host_artifact_file}') must match artifacts.initrd.file ('${contract.artifacts?.initrd?.file}')`);
		}
		if (pre.root_fstype !== "tarfs") {
			errors.push(`launch_parameters.initrd_preopen.root_fstype must be 'tarfs', got '${pre.root_fstype}'`);
		}
		const wr = pre.wasi_rights ?? {};
		if (
			wr.spec !== "wasi_snapshot_preview1" ||
			!deepEqualJson(wr.fs_rights_base_names, HOST_CONTRACT_INITRD_RIGHTS_BASE_NAMES) ||
			wr.fs_rights_base_mask !== HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK ||
			wr.fs_rights_base_decimal !== HOST_CONTRACT_INITRD_RIGHTS_BASE_DECIMAL ||
			wr.fs_rights_inheriting_mask !== HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK ||
			wr.fs_rights_inheriting_decimal !== HOST_CONTRACT_INITRD_RIGHTS_INHERITING_DECIMAL ||
			wr.enforces_minimal_rights_only !== true
		) {
			errors.push(
				`launch_parameters.initrd_preopen.wasi_rights must require exact minimal FD_READ|FD_FILESTAT_GET (${HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK}, inheriting ${HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK})`,
			);
		}
	}
	const con = lp.console ?? {};
	if (!(Number.isInteger(con.default_cols) && con.default_cols > 0) || !(Number.isInteger(con.default_rows) && con.default_rows > 0)) {
		errors.push("launch_parameters.console default_cols/default_rows must be positive integers");
	}
	if (con.size_import !== "unkernel.wasm_driver_console_size" || con.size_encoding !== "(rows << 16) | (cols & 0xffff)") {
		errors.push("launch_parameters.console size_import/size_encoding mismatch");
	}

	// Exact 1:1 typed function import comparison + suspending flag verification.
	const actualImpMap = new Map(iface.function_imports.map((f) => [`${f.module}.${f.name}`, f]));
	const contractImps = Array.isArray(contract.function_imports) ? contract.function_imports : [];
	const contractImpMap = new Map();
	for (const ci of contractImps) {
		const key = `${ci.module}.${ci.name}`;
		if (contractImpMap.has(key)) errors.push(`duplicate contract function import: ${key}`);
		contractImpMap.set(key, ci);
	}
	if (contractImpMap.size !== actualImpMap.size) {
		errors.push(`function import count mismatch: contract=${contractImpMap.size}, binary=${actualImpMap.size}`);
	}
	for (const [key, actual] of actualImpMap) {
		const ci = contractImpMap.get(key);
		if (!ci) {
			errors.push(`binary imports undeclared function: ${key}`);
			continue;
		}
		if (!deepEqualJson(ci.params, actual.params) || !deepEqualJson(ci.results, actual.results)) {
			errors.push(`typed signature mismatch for import ${key}: contract=(${(ci.params ?? []).join(",")})->(${(ci.results ?? []).join(",")}), binary=(${actual.params.join(",")})->(${actual.results.join(",")})`);
		}
		const wantSuspend = SUSPENDING_IMPORT_SET.has(key);
		if (ci.may_suspend !== wantSuspend) {
			errors.push(`import ${key} may_suspend=${ci.may_suspend}, expected ${wantSuspend}`);
		}
		if (ci.reference_js_jspi_suspending !== wantSuspend) {
			errors.push(`import ${key} reference_js_jspi_suspending=${ci.reference_js_jspi_suspending}, expected ${wantSuspend}`);
		}
	}
	for (const key of contractImpMap.keys()) {
		if (!actualImpMap.has(key)) errors.push(`contract declares import absent from binary: ${key}`);
	}

	// Exact 1:1 typed export comparison against binary Export + Function/Table/Global sections.
	const actualExpMap = new Map(iface.exports.map((e) => [e.name, e]));
	const contractExps = Array.isArray(contract.exports) ? contract.exports : [];
	const contractExpMap = new Map();
	for (const ce of contractExps) {
		if (contractExpMap.has(ce.name)) errors.push(`duplicate contract export: ${ce.name}`);
		contractExpMap.set(ce.name, ce);
	}
	if (contractExpMap.size !== actualExpMap.size) {
		errors.push(`export count mismatch: contract=${contractExpMap.size}, binary=${actualExpMap.size}`);
	}
	for (const [name, actual] of actualExpMap) {
		const ce = contractExpMap.get(name);
		if (!ce) {
			errors.push(`binary exports undeclared symbol: ${name}`);
			continue;
		}
		if (!deepEqualJson(ce, actual)) {
			errors.push(`typed export mismatch for ${name}: contract=${JSON.stringify(ce)}, binary=${JSON.stringify(actual)}`);
		}
	}
	for (const name of contractExpMap.keys()) {
		if (!actualExpMap.has(name)) errors.push(`contract declares export absent from binary: ${name}`);
	}

	// Forbidden exports and binary strings.
	const forbExps = Array.isArray(contract.forbidden_exports) ? contract.forbidden_exports : [];
	if (!forbExps.includes("kw_resume")) errors.push("forbidden_exports must include 'kw_resume'");
	for (const forb of forbExps) {
		if (actualExpMap.has(forb)) errors.push(`forbidden export present in binary: ${forb}`);
	}
	const forbStrs = Array.isArray(contract.forbidden_binary_strings) ? contract.forbidden_binary_strings : [];
	for (const reqForb of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
		if (!forbStrs.includes(reqForb)) errors.push(`forbidden_binary_strings must include '${reqForb}'`);
	}
	for (const pat of forbStrs) {
		if (wasmBuf.includes(Buffer.from(pat))) errors.push(`forbidden binary string present: ${pat}`);
	}

	// Host Contract v2: frozen block_devices ABI, binary import signatures, and MIT js/core/block.ts pin.
	if (!deepEqualJson(contract.block_devices, CANONICAL_BLOCK_CONTRACT)) {
		errors.push("block_devices contract differs from canonical v2 specification (layouts/op_codes/flags/errno/storage_isolation/block_ts_pin)");
	}
	for (const req of CANONICAL_BLOCK_IMPORTS) {
		const fq = `${req.module}.${req.name}`;
		const bin = actualImpMap.get(fq);
		if (!bin) {
			errors.push(`kernel32.wasm missing required v2 block import: ${fq}`);
			continue;
		}
		if (!deepEqualJson(bin.params, req.params) || !deepEqualJson(bin.results, req.results)) {
			errors.push(`kernel32.wasm block import ${fq} signature mismatch: got (${bin.params.join(",")})->(${bin.results.join(",")})`);
		}
		const ci = contractImpMap.get(fq);
		if (!ci || ci.may_suspend !== false || ci.reference_js_jspi_suspending !== false) {
			errors.push(`contract block import ${fq} must declare may_suspend=false and reference_js_jspi_suspending=false`);
		}
	}
	if (blockTsPath) {
		const actualBlockSha = sha256Hex(readFileSync(blockTsPath));
		if (actualBlockSha !== PINNED_MIT_BLOCK_TS_SHA256) {
			errors.push(`js/core/block.ts sha256=${actualBlockSha} != pinned ${PINNED_MIT_BLOCK_TS_SHA256}`);
		}
	}

	// Host Contract v3: frozen network ABI, binary import signatures, default-off, and MIT net file pins.
	if (!deepEqualJson(contract.network, CANONICAL_NET_CONTRACT)) {
		errors.push("network contract differs from canonical v3 specification (imports/irq/mtu/rx_budget/default_off/provenance)");
	}
	for (const req of CANONICAL_NET_IMPORTS) {
		const fq = `${req.module}.${req.name}`;
		const bin = actualImpMap.get(fq);
		if (!bin) {
			errors.push(`kernel32.wasm missing required v3 net import: ${fq}`);
			continue;
		}
		if (!deepEqualJson(bin.params, req.params) || !deepEqualJson(bin.results, req.results)) {
			errors.push(`kernel32.wasm net import ${fq} signature mismatch: got (${bin.params.join(",")})->(${bin.results.join(",")})`);
		}
		const ci = contractImpMap.get(fq);
		if (!ci || ci.may_suspend !== false || ci.reference_js_jspi_suspending !== false) {
			errors.push(`contract net import ${fq} must declare may_suspend=false and reference_js_jspi_suspending=false`);
		}
	}
	// Host Contract v4: the full sync's interrupt and its two reports.
	if (!deepEqualJson(contract.full_sync, CANONICAL_SYNC_CONTRACT)) {
		errors.push("full_sync contract differs from canonical v4 specification (irq/reports/error policy/provenance)");
	}
	for (const req of CANONICAL_SYNC_IMPORTS) {
		const fq = `${req.module}.${req.name}`;
		const bin = actualImpMap.get(fq);
		if (!bin) {
			errors.push(`kernel32.wasm missing required v4 sync import: ${fq}`);
			continue;
		}
		if (!deepEqualJson(bin.params, req.params) || !deepEqualJson(bin.results, req.results)) {
			errors.push(`kernel32.wasm sync import ${fq} signature mismatch: got (${bin.params.join(",")})->(${bin.results.join(",")})`);
		}
		const ci = contractImpMap.get(fq);
		if (!ci || ci.may_suspend !== false || ci.reference_js_jspi_suspending !== false) {
			errors.push(`contract sync import ${fq} must declare may_suspend=false and reference_js_jspi_suspending=false`);
		}
	}
	if (netFilesRoot) {
		for (const ref of CANONICAL_NET_CONTRACT.reference_host_implementations) {
			const actualSha = sha256Hex(readFileSync(`${netFilesRoot}/${ref.file}`));
			if (actualSha !== ref.sha256) {
				errors.push(`${ref.file} sha256=${actualSha} != pinned ${ref.sha256}`);
			}
		}
	}

	// Canonical continuation & lifecycle semantics validation.
	const cont = contract.continuation_semantics ?? {};
	if (cont.mechanism !== "stackful_suspend_resume_or_jspi") {
		errors.push(`continuation_semantics.mechanism must be 'stackful_suspend_resume_or_jspi', got '${cont.mechanism}'`);
	}
	if (cont.thread_id_type !== "opaque_i64") {
		errors.push(`continuation_semantics.thread_id_type must be 'opaque_i64', got '${cont.thread_id_type}'`);
	}
	if (cont.switch_import !== "unkernel.wasm_switch_to") {
		errors.push(`continuation_semantics.switch_import must be 'unkernel.wasm_switch_to', got '${cont.switch_import}'`);
	}
	if (!deepEqualJson(cont.switch_parameters, CANONICAL_SWITCH_PARAMETERS)) {
		errors.push("continuation_semantics.switch_parameters must match canonical named (prev:i64, next:i64, is_new:i32, prev_dead:i32)");
	}
	if (!deepEqualJson(cont.switch_return, CANONICAL_SWITCH_RETURN)) {
		errors.push("continuation_semantics.switch_return must match canonical resumed_from:i64");
	}
	const swImp = actualImpMap.get(cont.switch_import);
	if (!swImp || !deepEqualJson(swImp.params, ["i64", "i64", "i32", "i32"]) || !deepEqualJson(swImp.results, ["i64"])) {
		errors.push("continuation_semantics switch_import must bind to binary (i64,i64,i32,i32)->(i64)");
	}
	if (cont.fork_entry_export !== "ret_from_fork") {
		errors.push(`continuation_semantics.fork_entry_export must be 'ret_from_fork', got '${cont.fork_entry_export}'`);
	}
	if (!deepEqualJson(cont.fork_entry_parameters, CANONICAL_FORK_ENTRY_PARAMETERS) || !deepEqualJson(cont.fork_entry_results, [])) {
		errors.push("continuation_semantics.fork_entry_parameters/results must match canonical (prev:i64, next:i64)->()");
	}
	if (cont.fork_entry_must_not_return !== true || cont.fork_entry_replaces_parked_next !== true) {
		errors.push("continuation_semantics must require fork_entry_must_not_return=true and fork_entry_replaces_parked_next=true");
	}
	const forkExp = actualExpMap.get(cont.fork_entry_export);
	if (!forkExp || forkExp.kind !== "function" || !deepEqualJson(forkExp.params, ["i64", "i64"]) || !deepEqualJson(forkExp.results, [])) {
		errors.push("continuation_semantics fork_entry_export must bind to binary function (i64,i64)->()");
	}
	if (cont.start_export !== "_start") {
		errors.push(`continuation_semantics.start_export must be '_start', got '${cont.start_export}'`);
	}
	const startExp = actualExpMap.get(cont.start_export);
	if (!startExp || startExp.kind !== "function" || !deepEqualJson(startExp.params, []) || !deepEqualJson(startExp.results, [])) {
		errors.push("continuation_semantics start_export must bind to binary function ()->()");
	}
	const jsAd = cont.reference_js_adapter ?? {};
	if (jsAd.mechanism !== "jspi" || jsAd.start_promising !== true || jsAd.fork_entry_promising !== true) {
		errors.push("continuation_semantics.reference_js_adapter must set mechanism='jspi', start_promising=true, fork_entry_promising=true");
	}
	if (!deepEqualJson(cont.suspending_imports, CANONICAL_SUSPENDING_IMPORTS)) {
		errors.push(`continuation_semantics.suspending_imports must exactly equal ${JSON.stringify(CANONICAL_SUSPENDING_IMPORTS)}`);
	}
	if (cont.prev_dead_disposal !== true) {
		errors.push("continuation_semantics.prev_dead_disposal must be true");
	}
	if (cont.parked_task_disposal_on_exit !== true) {
		errors.push("continuation_semantics.parked_task_disposal_on_exit must be true");
	}
	if (cont.proc_exit_import !== "wasi_snapshot_preview1.proc_exit" || cont.proc_exit_prevents_resumption !== true) {
		errors.push("continuation_semantics must set proc_exit_import='wasi_snapshot_preview1.proc_exit' and proc_exit_prevents_resumption=true");
	}
	const exitImp = actualImpMap.get(cont.proc_exit_import);
	if (!exitImp || !deepEqualJson(exitImp.params, ["i32"]) || !deepEqualJson(exitImp.results, [])) {
		errors.push("continuation_semantics proc_exit_import must bind to binary (i32)->()");
	}
	const irqExp = actualExpMap.get(cont.irq_delivery?.export);
	if (cont.irq_delivery?.export !== "wasm_host_irqs" || cont.irq_delivery?.global_type !== "i64" || cont.irq_delivery?.mutable !== false || !irqExp || irqExp.kind !== "global" || irqExp.type !== "i64" || irqExp.mutable !== false) {
		errors.push("continuation_semantics irq_delivery must bind to immutable i64 global wasm_host_irqs");
	}

	// Host requirement declarations.
	const reqGeneric = new Set(Array.isArray(contract.host_requirements?.generic_abi_capabilities) ? contract.host_requirements.generic_abi_capabilities : []);
	for (const cap of ["wasm32", "memory32", "i64_opaque_task_ids", "stackful_continuations_or_jspi", "wasi_preview1_subset"]) {
		if (!reqGeneric.has(cap)) errors.push(`host_requirements.generic_abi_capabilities missing '${cap}'`);
	}
	const reqJs = new Set(Array.isArray(contract.host_requirements?.reference_js_engine_capabilities) ? contract.host_requirements.reference_js_engine_capabilities : []);
	for (const cap of ["wasm32", "memory32", "bigint_i64", "jspi_roundtrip"]) {
		if (!reqJs.has(cap)) errors.push(`host_requirements.reference_js_engine_capabilities missing '${cap}'`);
	}

	return {
		valid: errors.length === 0,
		function_import_count: actualImpMap.size,
		export_count: actualExpMap.size,
		memory_model: iface.memories[0] ?? null,
		errors,
	};
}

// Minimal valid WebAssembly module (54 bytes) for a live JSPI + i64 BigInt round-trip probe:
//   (type (func (param i64) (result i64)))
//   (import "env" "suspend" (func 0 (type 0)))
//   (func 1 (type 0) (local.get 0) (call 0))
//   (export "run" (func 1))
const JSPI_PROBE_WASM = new Uint8Array([
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	0x01, 0x06, 0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e,
	0x02, 0x0f, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x07, 0x73, 0x75, 0x73, 0x70, 0x65, 0x6e, 0x64, 0x00, 0x00,
	0x03, 0x02, 0x01, 0x00,
	0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x01,
	0x0a, 0x08, 0x01, 0x06, 0x00, 0x20, 0x00, 0x10, 0x00, 0x0b,
]);

/**
 * Execute an actual WebAssembly JSPI + i64 suspend/resume round-trip probe.
 */
export async function probeJspiRoundTrip(runtime = globalThis) {
	const WA = runtime?.WebAssembly;
	if (!WA || typeof WA.Module !== "function" || typeof WA.Instance !== "function" || typeof WA.Suspending !== "function" || typeof WA.promising !== "function") {
		return { ok: false, error: "WebAssembly.Suspending or WebAssembly.promising unavailable" };
	}
	try {
		const mod = new WA.Module(JSPI_PROBE_WASM);
		const suspend = new WA.Suspending((x) => new Promise((resolve) => queueMicrotask(() => resolve(x + 1n))));
		const inst = new WA.Instance(mod, { env: { suspend } });
		const run = WA.promising(inst.exports.run);
		const out = await run(41n);
		if (out !== 42n) return { ok: false, error: `unexpected JSPI probe return value: ${out}` };
		return { ok: true, error: null };
	} catch (e) {
		return { ok: false, error: e?.message ?? String(e) };
	}
}

/**
 * Runtime engine + host-service capability check.
 *
 * Explicitly separates:
 *   1. Reference JS engine capabilities (verified via a real JSPI + i64
 *      suspend/resume round-trip probe).
 *   2. Host service imports (`env.memory`, `unkernel.*`, `wasi_snapshot_preview1.*`):
 *      verified ONLY when `hostImports` is explicitly supplied; otherwise marked
 *      `host_services_status: "unverified_not_supplied"` and
 *      `all_requirements_verified: false` (never claiming unchecked host
 *      services are supported).
 */
export async function checkHostRuntimeCapabilities(contract, { runtime = globalThis, hostImports = null } = {}) {
	const engineMissing = [];
	const reqJs = new Set(Array.isArray(contract?.host_requirements?.reference_js_engine_capabilities)
		? contract.host_requirements.reference_js_engine_capabilities
		: ["wasm32", "memory32", "bigint_i64", "jspi_roundtrip"]);
	const WA = runtime?.WebAssembly;

	if (reqJs.has("wasm32") && (!WA || typeof WA.Module !== "function" || typeof WA.Instance !== "function")) {
		engineMissing.push("wasm32 (WebAssembly.Module/Instance unavailable)");
	}
	if (reqJs.has("memory32") && (!WA || typeof WA.Memory !== "function")) {
		engineMissing.push("memory32 (WebAssembly.Memory unavailable)");
	}
	if (reqJs.has("bigint_i64") && typeof runtime?.BigInt !== "function") {
		engineMissing.push("bigint_i64 (BigInt unavailable)");
	}

	let jspiRoundtripOk = false;
	if (reqJs.has("jspi_roundtrip")) {
		const probe = await probeJspiRoundTrip(runtime);
		jspiRoundtripOk = probe.ok;
		if (!probe.ok) {
			engineMissing.push(`jspi_roundtrip (${probe.error})`);
		}
	}

	const engineSupported = engineMissing.length === 0;

	// Host services check: validate every declared import if hostImports is supplied;
	// otherwise explicitly mark unverified.
	if (!hostImports) {
		return {
			engine_supported: engineSupported,
			engine_missing: engineMissing,
			jspi_roundtrip_ok: jspiRoundtripOk,
			host_services_status: "unverified_not_supplied",
			host_services_verified: false,
			host_services_missing: [],
			unverified_capabilities: ["wasi_preview1_subset", "unkernel_host_imports", "env.memory"],
			all_requirements_verified: false,
		};
	}

	const hostMissing = [];
	const memMod = contract?.memory_model?.module ?? "env";
	const memName = contract?.memory_model?.name ?? "memory";
	const memObj = hostImports?.[memMod]?.[memName];
	if (!memObj || !(memObj instanceof (WA?.Memory ?? WebAssembly.Memory))) {
		hostMissing.push(`${memMod}.${memName} (WebAssembly.Memory instance required)`);
	}
	for (const imp of contract?.function_imports ?? []) {
		const val = hostImports?.[imp.module]?.[imp.name];
		const isSuspendingObj = WA?.Suspending && val instanceof WA.Suspending;
		if (imp.reference_js_jspi_suspending) {
			if (!isSuspendingObj) {
				hostMissing.push(`${imp.module}.${imp.name} (WebAssembly.Suspending wrapper required on JS host)`);
			}
		} else if (typeof val !== "function" && !isSuspendingObj) {
			hostMissing.push(`${imp.module}.${imp.name} (function required)`);
		}
	}

	const hostVerified = hostMissing.length === 0;
	return {
		engine_supported: engineSupported,
		engine_missing: engineMissing,
		jspi_roundtrip_ok: jspiRoundtripOk,
		host_services_status: hostVerified ? "verified" : "failed",
		host_services_verified: hostVerified,
		host_services_missing: hostMissing,
		unverified_capabilities: [],
		all_requirements_verified: engineSupported && hostVerified,
	};
}
