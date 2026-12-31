// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The system disk in a browser: the sparse image by HTTP ranges, never written,
// and the blocks the guest changes in IndexedDB (unkernel's CowDisk and
// IdbStore). Changes belong to one image: the store is named after it and is
// never cleared here, so another image starts without them and leaves them.

import { CowDisk, HttpBase } from "../core/block.ts";
import { IdbStore } from "../web/disk.ts";
import { openSparseBase } from "./sparse-base.mjs";

const BLOCK = 4096, RETRY_MS = 5000;

class RootStore extends IdbStore {
	constructor(name, { onSave, ...options }) {
		super(name, options);
		this.name = name;	// IdbStore names its database kwdisk:NAME, which is unkernel's
		this.onSave = onSave;
	}

	async save(...args) {
		try {
			await super.save(...args);
		} catch (e) {
			this.onSave(e);
			throw e;
		}
		this.onSave(null);
	}
}

/** Hold the Web Lock `name`: its release function, or null when another tab has it. */
function takeLock(name) {
	return new Promise((resolve, reject) => {
		navigator.locks.request(name, { mode: "exclusive", ifAvailable: true }, (lock) => {
			if (!lock) return resolve(null);
			return new Promise((release) => resolve(release));
		}).catch(reject);
	});
}

/**
 * Open the image at `url`, whose file name is fbsd-<16 hex digits of its
 * SHA-256>.kwsparse. Without `persist` the changes stay in memory. Resolves the
 * disk and close(), for after the guest has stopped: it saves and lets another
 * tab have the disk. When it cannot save it rejects, and the disk stays open and
 * this tab's, for another close(). { locked: true } when a tab has the disk now.
 * onPersistState(error) is called when saves begin to fail (a full quota), and
 * with null when they work again; meanwhile a save is tried every few seconds.
 */
export async function openRootDisk(url, { persist = true, onPersistState, log } = {}) {
	const hash = /\/fbsd-([0-9a-f]{16})\.kwsparse$/.exec(url)?.[1];
	if (!hash) throw new Error(`${url} is not named after its content`);
	const openBase = async () => {
		const file = await HttpBase.open(url, { strict: true, ignoreValidator: true, cacheTurns: true, log });
		const base = await openSparseBase(file);
		// Not the URL or the server's validator: they change when the same image is deployed again.
		base.identity = `${hash} ${base.size}`;
		return base;
	};
	if (!persist) return { disk: new CowDisk(await openBase(), { log }), close: async () => {} };
	const name = `fbsd-disk:root-${hash}`;
	const release = await takeLock(name);
	if (!release) return { locked: true };
	let disk, failing = false, retry = 0, closing = null;
	const again = () => Promise.resolve(disk.flush()).catch(() => {});	// its failure comes to onSave
	const onSave = (error) => {
		clearTimeout(retry);
		if (error && !closing) retry = setTimeout(again, RETRY_MS);
		if (failing === !!error) return;
		failing = !!error;
		onPersistState?.(error);
	};
	const store = new RootStore(name, { log, onSave });
	try {
		disk = await new CowDisk(await openBase(), { store, log }).open({ onMismatch: "refuse" });
		return {
			disk,
			close() {
				return closing ??= (async () => {
					clearTimeout(retry);
					await disk.flush();
					await store.close();
					release();
				})().catch((e) => { closing = null; throw e; });
			},
		};
	} catch (e) {
		await store.close();
		release();
		throw e;
	}
}

// The changes as a file, gzipped: MAGIC, the length of the identity (u32) and the
// identity, the disk's size (u64), then for each changed block, ascending, its
// number (u32), its length (u16: 4096, or 0 for zeros) and its bytes. All
// little-endian. It fits only the image that it was made on.
const MAGIC = "FBSDCHG1", BATCH = 1024;

/** Everything changed on `disk`, what could not be saved included. Not while a guest writes to it. */
export async function exportChanges(disk) {
	const identity = new TextEncoder().encode(disk.base.identity);
	const head = new Uint8Array(MAGIC.length + 4 + identity.length + 8), dv = new DataView(head.buffer);
	head.set(new TextEncoder().encode(MAGIC));
	dv.setUint32(MAGIC.length, identity.length, true);
	head.set(identity, MAGIC.length + 4);
	dv.setBigUint64(head.length - 8, BigInt(disk.size), true);
	const parts = [head], keys = [...new Set([...disk.stored, ...disk.mem.keys()])].sort((a, b) => a - b);
	for (let i = 0; i < keys.length; i += BATCH) {
		const batch = keys.slice(i, i + BATCH), saved = await disk.store.getBlocks(batch.filter((b) => !disk.mem.has(b))), list = [];
		for (const b of batch) {
			const v = disk.mem.get(b) ?? saved.get(b), h = new DataView(new ArrayBuffer(6));
			if (!v) throw new Error(`block ${b} is missing from the browser's storage`);
			h.setUint32(0, b, true);
			h.setUint16(4, v.length, true);
			list.push(h.buffer, v);
		}
		parts.push(new Blob(list));	// lets the browser keep it out of the page's memory
	}
	const blob = await new Response(new Blob(parts).stream().pipeThrough(new CompressionStream("gzip"))).blob();
	return { blob, blocks: keys.length };
}

/** Replace all changes on `disk`, on which nothing runs, with those of `file`. Nothing is touched unless the whole file is right. */
export async function importChanges(disk, file) {
	const bad = (why) => { throw new Error(`${file.name ?? "the file"} ${why}`); };
	let u8;
	try {
		u8 = new Uint8Array(await new Response(file.stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
	} catch {
		bad("is not an export of this page, or it is damaged");
	}
	const dv = new DataView(u8.buffer), text = (from, n) => new TextDecoder().decode(u8.subarray(from, from + n));
	if (u8.length < MAGIC.length + 4 || text(0, MAGIC.length) !== MAGIC) bad("is not an export of this page");
	let at = MAGIC.length + 4 + dv.getUint32(MAGIC.length, true);
	if (at + 8 > u8.length) bad("is cut off");
	if (text(MAGIC.length + 4, at - MAGIC.length - 4) !== disk.base.identity || Number(dv.getBigUint64(at, true)) !== disk.size) bad("belongs to another system image");
	at += 8;
	const blocks = [];	// number, offset, length
	for (let last = -1; at < u8.length;) {
		if (at + 6 > u8.length) bad("is cut off");
		const b = dv.getUint32(at, true), n = dv.getUint16(at + 4, true);
		at += 6;
		if (b <= last || (b + 1) * BLOCK > disk.size || (n !== BLOCK && n !== 0)) bad("is damaged");
		if (at + n > u8.length) bad("is cut off");
		blocks.push([b, at, n]);
		at += n;
		last = b;
	}
	// slice(): a view would be stored with the whole file behind it.
	await disk.store.seed((function* () { for (const [b, from, n] of blocks) yield [b, u8.slice(from, from + n)]; })(), disk.base.identity);
	return { blocks: blocks.length };
}
