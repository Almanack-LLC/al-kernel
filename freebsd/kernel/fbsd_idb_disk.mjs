// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Browser persistent BlockDevice for FreeBSD/Wasm using IndexedDB + Web Locks.
// Strictly isolated from unkernel's kwdisk/kwdata-v1 and kwdisk:kwdata-v1:
// default store and lock name is "fbsd-disk:data-v1" (and refuses any "kwdisk"
// prefix). Writes are also saved AUTO_COMMIT_MS after they complete, without
// waiting for a flush of the guest's (its block driver sends one after 1 s).
// BIO_FLUSH / flush() serializes on in-flight transactions, merges
// dirty/deleted sets back on transaction error/abort, and resolves ONLY after
// the IndexedDB readwrite transaction oncomplete event fires.
//
// Blocks are cached in memory: at most about CACHE_BLOCKS of them, besides those
// not saved yet, which stay until a save holds them.

export const FBSD_IDB_DEFAULT_STORE = "fbsd-disk:data-v1";
const BLOCK_SIZE = 4096;
const CACHE_BLOCKS = 4096;	// 16 MiB
const STORE_NAME = "blocks";

const F_FLUSH = 2;
/** A write is saved this long after it completes (_scheduleAutoCommit), a target: timers may run late. */
const AUTO_COMMIT_MS = 1000;
/** After a failed save, retry after this long, doubling up to AUTO_RETRY_MAX_MS. */
const AUTO_RETRY_MS = 1000, AUTO_RETRY_MAX_MS = 30000;
/** A save completes only once the engine has written it to disk, not just to its cache. */
const TX_OPTIONS = { durability: "strict" };
const F_DISCARD = 4;

function assertIsolatedStoreName(name) {
	if (typeof name !== "string" || !name.startsWith("fbsd-disk:")) {
		throw new Error(`Refusing non-FreeBSD store name '${name}' (must start with 'fbsd-disk:')`);
	}
	if (name.toLowerCase().includes("kwdisk") || name.toLowerCase().includes("kwdata")) {
		throw new Error(`Refusing colliding unkernel store name '${name}'`);
	}
}

function openIdb(dbName) {
	return new Promise((resolve, reject) => {
		const req = indexedDB.open(dbName, 1);
		req.onupgradeneeded = () => {
			const db = req.result;
			if (!db.objectStoreNames.contains(STORE_NAME)) {
				db.createObjectStore(STORE_NAME);
			}
		};
		req.onsuccess = () => resolve(req.result);
		req.onerror = () => reject(req.error || new Error(`IndexedDB open failed for ${dbName}`));
	});
}

/**
 * The key, beside the block numbers, that says a disk has been made: written
 * in the transaction that stores its first image, so an interrupted one leaves
 * neither. A store with blocks and no mark is a disk from before the mark.
 */
const INITIALIZED_KEY = "initialized";
const isBlock = (key) => typeof key === "number";

function idbGetAllKeys(db) {
	return new Promise((resolve, reject) => {
		const tx = db.transaction(STORE_NAME, "readonly");
		const req = tx.objectStore(STORE_NAME).getAllKeys();
		req.onsuccess = () => resolve(req.result || []);
		req.onerror = () => reject(req.error || new Error("IndexedDB getAllKeys failed"));
	});
}

function idbGetBlock(db, blkNo) {
	return new Promise((resolve, reject) => {
		const tx = db.transaction(STORE_NAME, "readonly");
		const req = tx.objectStore(STORE_NAME).get(blkNo);
		req.onsuccess = () => {
			const val = req.result;
			if (!val) return resolve(null);
			resolve(val instanceof Uint8Array ? new Uint8Array(val) : new Uint8Array(val));
		};
		req.onerror = () => reject(req.error || new Error(`IndexedDB get(${blkNo}) failed`));
	});
}

export class FbsdIdbBlockDevice {
	constructor(db, dbName, sizeBytes, presentKeys, releaseLock) {
		this.db = db;
		this.dbName = dbName;
		this.size = sizeBytes;
		this.blockSize = 512;
		this.flags = F_FLUSH | F_DISCARD;
		this.readOnly = false;
		this.persistent = true;
		const keys = [...presentKeys];
		this.presentKeys = new Set(keys.filter(isBlock));
		/** This disk has been made (importImage()): never make it again. */
		this.initialized = keys.includes(INITIALIZED_KEY) || this.presentKeys.size > 0;
		this.cache = new Map();	// least recently used first
		this.cacheBlocks = CACHE_BLOCKS;
		/** Reads and writes waiting for blocks: nothing is dropped from the cache meanwhile. */
		this.loading = 0;
		this.dirty = new Set();
		this.deleted = new Set();
		this.releaseLock = releaseLock;
		this.flushSeq = 0;
		this.flushedSeq = 0;
		this.committedTxCount = 0;
		this.saving = null;
		this.autoTimer = null;
		this.retryMs = 0;
		this.closed = false;
		/** The last save failed (an Error), or null; see onPersistState. */
		this.persistError = null;
		/** The first write that failed for good (an Error): no later save makes up for it. */
		this.failure = null;
		/** Called with (error or null) when saving starts failing or recovers. */
		this.onPersistState = null;
		this.flushWaiters = [];
	}

	/**
	 * Resolves once a flush issued after the `after`-th one has saved (BlockDevice.whenFlushed).
	 * It says nothing of what the guest has not written back: ask with fbsd_full_sync.mjs.
	 */
	whenFlushed(after) {
		if (this.flushedSeq > after) return Promise.resolve();
		return new Promise((resolve) => this.flushWaiters.push({ after, resolve }));
	}

	_flushed(seq) {
		this.flushedSeq = seq;
		this.flushWaiters = this.flushWaiters.filter((w) => (w.after < seq ? (w.resolve(), false) : true));
	}

	_setPersistError(err) {
		err ??= this.failure;
		const was = this.persistError;
		this.persistError = err;
		if ((was === null) !== (err === null)) try { this.onPersistState?.(err); } catch {}
	}

	/**
	 * Save what was written within AUTO_COMMIT_MS, as a guest flush does.
	 * FFS without soft updates takes a completed write as durable and never
	 * sends BIO_FLUSH. This project's kernel flushes about as often by itself
	 * (wasm_blk.c); a kernel that does not would otherwise keep only what the
	 * last halt saved. Each save holds every write completed
	 * before it, in one transaction, so the store is always the disk at some
	 * moment, which fsck_ffs -p repairs like a power cut (unkernel's guest
	 * gets the same from ext4's commit=1).
	 */
	_scheduleAutoCommit(delay = AUTO_COMMIT_MS) {
		if (this.autoTimer !== null || this.closed) return;
		this.autoTimer = setTimeout(() => {
			this.autoTimer = null;
			if (!this.dirty.size && !this.deleted.size) return;
			this.flush().catch(() => {});
		}, delay);
	}

	/**
	 * Drop clean blocks beyond the limit, down to three quarters of it. Not during a
	 * save: until it commits, the cache alone holds what it writes.
	 */
	_trimCache() {
		if (this.cache.size <= this.cacheBlocks || this.loading || this.saving) return;
		for (const b of this.cache.keys()) {
			if (this.cache.size <= this.cacheBlocks * 3 / 4) break;
			if (!this.dirty.has(b)) this.cache.delete(b);
		}
	}

	/** `load`, then `finish`, with the cache kept whole in between. */
	async _whenLoaded(load, finish) {
		this.loading++;
		try {
			await load;
			finish();
		} finally {
			this.loading--;
			this._trimCache();
		}
	}

	_ensureBlocksLoaded(firstBlk, lastBlk) {
		const missing = [];
		for (let b = firstBlk; b <= lastBlk; b++) {
			if (!this.cache.has(b) && this.presentKeys.has(b)) {
				missing.push(b);
			}
		}
		if (missing.length === 0) return null;
		return Promise.all(
			missing.map(async (b) => {
				const data = await idbGetBlock(this.db, b);
				if (!this.cache.has(b)) {
					this.cache.set(b, data ?? new Uint8Array(BLOCK_SIZE));
				}
			}),
		);
	}

	read(off, views) {
		let total = 0;
		for (const v of views) total += v.length;
		if (total === 0) return;
		const firstBlk = Math.floor(off / BLOCK_SIZE);
		const lastBlk = Math.floor((off + total - 1) / BLOCK_SIZE);
		const finish = () => {
			let pos = off;
			for (const v of views) {
				let dstOff = 0;
				while (dstOff < v.length) {
					const blk = Math.floor(pos / BLOCK_SIZE);
					const blkOff = pos - blk * BLOCK_SIZE;
					const chunk = Math.min(v.length - dstOff, BLOCK_SIZE - blkOff);
					const cached = this.cache.get(blk);
					if (cached) {
						this.cache.delete(blk);
						this.cache.set(blk, cached);
						v.set(cached.subarray(blkOff, blkOff + chunk), dstOff);
					} else {
						v.fill(0, dstOff, dstOff + chunk);
					}
					pos += chunk;
					dstOff += chunk;
				}
			}
		};
		const loadP = this._ensureBlocksLoaded(firstBlk, lastBlk);
		return loadP ? this._whenLoaded(loadP, finish) : finish();
	}

	write(off, views) {
		let total = 0;
		for (const v of views) total += v.length;
		if (total === 0) return;
		const firstBlk = Math.floor(off / BLOCK_SIZE);
		const lastBlk = Math.floor((off + total - 1) / BLOCK_SIZE);
		// Only need to pre-load edge blocks if partially overwritten
		const edgeMissing = [];
		const checkEdge = (b) => {
			if (!this.cache.has(b) && this.presentKeys.has(b)) edgeMissing.push(b);
		};
		if (off % BLOCK_SIZE !== 0 || total < BLOCK_SIZE) checkEdge(firstBlk);
		if ((off + total) % BLOCK_SIZE !== 0 && lastBlk !== firstBlk) checkEdge(lastBlk);

		const finish = () => {
			let pos = off;
			for (const v of views) {
				let srcOff = 0;
				while (srcOff < v.length) {
					const blk = Math.floor(pos / BLOCK_SIZE);
					const blkOff = pos - blk * BLOCK_SIZE;
					const chunk = Math.min(v.length - srcOff, BLOCK_SIZE - blkOff);
					let buf = this.cache.get(blk);
					if (!buf) {
						buf = new Uint8Array(BLOCK_SIZE);
						this.cache.set(blk, buf);
					}
					buf.set(v.subarray(srcOff, srcOff + chunk), blkOff);
					this.dirty.add(blk);
					this.presentKeys.add(blk);
					this.deleted.delete(blk);
					pos += chunk;
					srcOff += chunk;
				}
			}
			this._scheduleAutoCommit();
		};
		if (edgeMissing.length === 0) {
			finish();
			return;
		}
		return this._whenLoaded(Promise.all(
			edgeMissing.map(async (b) => {
				const data = await idbGetBlock(this.db, b);
				if (!this.cache.has(b)) this.cache.set(b, data ?? new Uint8Array(BLOCK_SIZE));
			}),
		), finish).catch((err) => {
			this.failure ??= err instanceof Error ? err : new Error(String(err));
			this._setPersistError(this.failure);
			throw err;
		});
	}

	discard(off, len) {
		const firstFull = Math.ceil(off / BLOCK_SIZE);
		const lastFull = Math.floor((off + len) / BLOCK_SIZE) - 1;
		for (let b = firstFull; b <= lastFull; b++) {
			this.cache.delete(b);
			this.dirty.delete(b);
			if (this.presentKeys.delete(b)) {
				this.deleted.add(b);
			}
		}
		this._scheduleAutoCommit();
	}

	_commitOnce(seq) {
		const toPut = [];
		for (const b of this.dirty) {
			const data = this.cache.get(b);
			if (data) toPut.push([b, new Uint8Array(data)]);
		}
		const toDel = [...this.deleted];
		this.dirty.clear();
		this.deleted.clear();

		if (toPut.length === 0 && toDel.length === 0) {
			this._flushed(seq);
			return Promise.resolve();
		}

		const restoreOnFailure = () => {
			for (const [b] of toPut) {
				if (!this.deleted.has(b)) this.dirty.add(b);
			}
			for (const b of toDel) {
				if (!this.dirty.has(b)) this.deleted.add(b);
			}
		};

		// BIO_FLUSH MUST resolve ONLY after the IndexedDB readwrite transaction commits (tx.oncomplete).
		return new Promise((resolve, reject) => {
			let tx, error = null;
			try {
				tx = this.db.transaction(STORE_NAME, "readwrite", TX_OPTIONS);
			} catch (err) {
				restoreOnFailure();
				reject(err);
				return;
			}
			// "complete" or "abort" ends it, once. A request's "error" comes before the
			// abort it causes: nothing is restored or handed on until then, or a flush
			// queued behind this one would start from half of it.
			tx.oncomplete = () => {
				this._flushed(seq);
				this.committedTxCount++;
				resolve();
			};
			tx.onabort = () => {
				restoreOnFailure();
				reject(error || tx.error || new Error("IndexedDB flush transaction aborted"));
			};
			try {
				const st = tx.objectStore(STORE_NAME);
				for (const [b, data] of toPut) st.put(data, b);
				for (const b of toDel) st.delete(b);
			} catch (err) {
				error = err;
				tx.abort();
			}
		});
	}

	flush() {
		const seq = ++this.flushSeq;
		// Start immediately when idle; serialize behind any in-flight IDB transaction (even if nothing is dirty).
		const chain = this.saving ? this.saving.then(() => this._commitOnce(seq)) : this._commitOnce(seq);
		// Keep a swallowed tail on this.saving so rejected flushes never cause unhandledRejection.
		const settled = chain.then(
			() => {
				if (this.saving === settled) this.saving = null;
				this.retryMs = 0;
				this._setPersistError(null);
				this._trimCache();
			},
			// A failed save, the guest's or an automatic one, keeps its blocks dirty
			// (restoreOnFailure): tell the host, and retry with back-off even if the
			// guest writes nothing more.
			(err) => {
				if (this.saving === settled) this.saving = null;
				this._setPersistError(err instanceof Error ? err : new Error(String(err)));
				this.retryMs = Math.min(this.retryMs ? this.retryMs * 2 : AUTO_RETRY_MS, AUTO_RETRY_MAX_MS);
				this._scheduleAutoCommit(this.retryMs);
			},
		);
		this.saving = settled;
		return chain;
	}

	async exportBlockSummary() {
		await this.flush();
		const keys = await idbGetAllKeys(this.db);
		return {
			dbName: this.dbName,
			sizeBytes: this.size,
			blockSize: BLOCK_SIZE,
			allocatedBlocks: keys.filter(isBlock).length,
			committedTxCount: this.committedTxCount,
		};
	}

	/**
	 * The whole disk as one image (sizeBytes), after a flush: what the guest last
	 * flushed. With `current`, the disk as the guest left it, without saving
	 * first: also what the store refuses to take.
	 */
	async exportImage({ current = false } = {}) {
		const image = new Uint8Array(this.size);
		if (current) {
			await this.saving;
			for (const b of [...this.presentKeys]) {
				const data = this.cache.get(b) ?? await idbGetBlock(this.db, b);
				if (data) image.set(data.subarray(0, BLOCK_SIZE), b * BLOCK_SIZE);
			}
			return image;
		}
		await this.flush();
		const keys = await idbGetAllKeys(this.db);
		for (const b of keys) {
			if (typeof b !== "number" || b < 0 || (b + 1) * BLOCK_SIZE > this.size) continue;
			const data = await idbGetBlock(this.db, b);
			if (data) image.set(data.subarray(0, BLOCK_SIZE), b * BLOCK_SIZE);
		}
		return image;
	}

	/**
	 * Replace the whole disk with `image` (exactly sizeBytes), in one IndexedDB
	 * transaction: the old blocks go, the image's non-zero blocks are stored.
	 * Only for a disk no kernel is using.
	 */
	async importImage(image) {
		if (!(image instanceof Uint8Array) || image.length !== this.size) {
			throw new Error(`a data disk image must be ${this.size} bytes, got ${image?.length}`);
		}
		if (this.saving) { try { await this.saving; } catch {} }
		const blocks = [];
		for (let b = 0; b * BLOCK_SIZE < this.size; b++) {
			const blk = image.subarray(b * BLOCK_SIZE, (b + 1) * BLOCK_SIZE);
			if (blk.some((x) => x !== 0)) blocks.push([b, new Uint8Array(blk)]);
		}
		await new Promise((resolve, reject) => {
			const tx = this.db.transaction(STORE_NAME, "readwrite", TX_OPTIONS);
			const st = tx.objectStore(STORE_NAME);
			st.clear();
			for (const [b, data] of blocks) st.put(data, b);
			st.put(true, INITIALIZED_KEY);
			tx.oncomplete = () => resolve();
			tx.onabort = () => reject(tx.error || new Error("IndexedDB import transaction aborted"));
		});
		this.cache.clear();
		this.dirty.clear();
		this.deleted.clear();
		this.presentKeys = new Set(blocks.map(([b]) => b));
		this.initialized = true;
		this.committedTxCount++;
		return { blocks: blocks.length };
	}

	/**
	 * Save what is still dirty, then close the store and release the lock.
	 * Call it once the guest has stopped (the kernel has exited). Resolves
	 * { saved: true } once every write is in the store, or { saved: false,
	 * error } if the final save failed after retries: those writes are lost.
	 * With `keep` a disk that failed to save stays open, its writes in memory and
	 * its lock held: exportImage({ current: true }) has them, and close() tries again.
	 */
	async close({ keep = false } = {}) {
		this.closed = true;
		if (this.autoTimer !== null) clearTimeout(this.autoTimer);
		this.autoTimer = null;
		let error = null;
		try {
			if (this.saving) await this.saving;
		} catch {}
		for (let attempt = 0; attempt < 3 && (this.dirty.size || this.deleted.size); attempt++) {
			try {
				await this.flush();
				error = null;
			} catch (err) {
				error = err instanceof Error ? err : new Error(String(err));
				await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
			}
		}
		error ??= this.failure;
		if (error && keep) return { saved: false, error };
		try { this.db.close(); } catch {}
		if (this.releaseLock) {
			const fn = this.releaseLock;
			this.releaseLock = null;
			fn();
		}
		return error ? { saved: false, error } : { saved: true };
	}
}

/**
 * Open the isolated FreeBSD persistent data disk with an exclusive non-blocking
 * Web Lock. If another tab holds the lock, returns { locked: true, disk: null }
 * without opening IndexedDB so the caller can fall back to safe mode cleanly.
 */
export async function openFbsdDataDisk({
	name = FBSD_IDB_DEFAULT_STORE,
	sizeBytes = 64 * 1024 * 1024,
} = {}) {
	assertIsolatedStoreName(name);

	let releaseLock = null;
	const lockAcquired = await new Promise((resolve, reject) => {
		if (!navigator.locks || typeof navigator.locks.request !== "function") {
			return reject(new Error("Web Locks API (navigator.locks) is required for safe persistent disk locking"));
		}
		navigator.locks.request(name, { mode: "exclusive", ifAvailable: true }, (lock) => {
			if (!lock) {
				resolve(false);
				return;
			}
			return new Promise((doneLock) => {
				releaseLock = doneLock;
				resolve(true);
			});
		}).catch(reject);
	});

	if (!lockAcquired) {
		return { locked: true, disk: null, release: () => {} };
	}

	try {
		const db = await openIdb(name);
		const keys = await idbGetAllKeys(db);
		const disk = new FbsdIdbBlockDevice(db, name, sizeBytes, keys, releaseLock);
		return { locked: false, disk, release: (opts) => disk.close(opts) };
	} catch (err) {
		if (releaseLock) releaseLock();
		throw err;
	}
}
