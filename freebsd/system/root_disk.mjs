// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The system disk in a browser: the image over HTTP by ranges, never written,
// and the blocks the guest changes in IndexedDB (unkernel's CowDisk and
// IdbStore). Changes belong to one image: the store is named after it and is
// never cleared here, so another image starts without them and leaves them.

import { CowDisk, HttpBase } from "../core/block.ts";
import { IdbStore } from "../web/disk.ts";

/** IdbStore names its database kwdisk:NAME, which is unkernel's. */
class RootStore extends IdbStore {
	constructor(name, options) {
		super(name, options);
		this.name = name;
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
 * SHA-256>.ufs. Without `persist` the changes stay in memory. Resolves the
 * disk and close(), for after the guest has stopped: it saves and lets another
 * tab have the disk. When it cannot save it rejects, and the disk stays open and
 * this tab's, for another close(). { locked: true } when a tab has the disk now.
 */
export async function openRootDisk(url, { persist = true, onError, log } = {}) {
	const hash = /\/fbsd-([0-9a-f]{16})\.ufs$/.exec(url)?.[1];
	if (!hash) throw new Error(`${url} is not named after its content`);
	const openBase = async () => {
		const base = await HttpBase.open(url, { strict: true, ignoreValidator: true, cacheTurns: true, log });
		// Not the URL or the server's validator: they change when the same image is deployed again.
		base.identity = `${hash} ${base.size}`;
		return base;
	};
	if (!persist) return { disk: new CowDisk(await openBase(), { log }), close: async () => {} };
	const name = `fbsd-disk:root-${hash}`;
	const release = await takeLock(name);
	if (!release) return { locked: true };
	const store = new RootStore(name, { log });
	try {
		const disk = await new CowDisk(await openBase(), { store, log, onError }).open({ onMismatch: "refuse" });
		let closing = null;
		return {
			disk,
			close() {
				return closing ??= (async () => {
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
