// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Full sync for the FreeBSD/Wasm hosts: everything the guest had written when
// it was asked for is on the persistent disks (Kernel.requestSync(), whose
// kernel side is clean_src/wasm_sync.c). Served, and shipped in the bundle, as
// js/fbsd/full-sync.mjs.
//
//   const sync = new FullSync(kernel, kernel.boot());
//   const r = await sync.run({ timeout: 5000 });	// { ok: true } or { ok: false, reason }
//
// Reasons: "no-disk" (nothing to save), "not-running" (the kernel has not
// started, or it stopped before the sync ended), "unsupported" (a kernel that
// does not report its syncs, for which requestSync() can say true wrongly),
// "error" (the request itself threw: `error`) and "timeout". A failed sync shows as a timeout, unless a later one
// succeeds in time: the kernel reports only success, and says why on its
// console. A timeout cancels nothing in the kernel.
//
// requestSync() clears the interrupt bit when it times out, also for another
// request that waits. So one request runs at a time, and calls that come
// meanwhile share the next one: the one that runs may not cover their writes.

/** How long one request may take, whatever its callers wait. */
const REQUEST_MS = 10_000;

export class FullSync {
	constructor(kernel, exited) {
		this.kernel = kernel;
		this.active = null;
		this.queued = null;
		this.stopped = false;
		const stop = () => { this.stopped = true; };
		this.exited = Promise.resolve(exited).then(stop, stop);
	}

	_unavailable() {
		const k = this.kernel;
		if (!k.block.disks.some((d) => d.persistent)) return "no-disk";
		if (this.stopped || k.result || k.irqAddr === undefined) return "not-running";
		return k.syncReports ? null : "unsupported";
	}

	_request() {
		// A queued request starts later: look again.
		const reason = this._unavailable();
		const ask = async () => {
			if (reason) return { ok: false, reason };
			try {
				return await Promise.race([
					this.kernel.requestSync({ timeout: REQUEST_MS }).then((ok) => (ok === true ? { ok } : { ok: false, reason: "timeout" })),
					this.exited.then(() => ({ ok: false, reason: "not-running" })),
				]);
			} catch (error) {
				return { ok: false, reason: "error", error };
			}
		};
		const mine = ask().finally(() => { if (this.active === mine) this.active = null; });
		return (this.active = mine);
	}

	run({ timeout = 5000 } = {}) {
		const reason = this._unavailable();
		if (reason) return Promise.resolve({ ok: false, reason });
		let request;
		// Between the active request's end and the queued one's start, active is null.
		if (!this.active && !this.queued) request = this._request();
		else {
			request = this.queued ??= this.active.then(() => {
				this.queued = null;
				return this._request();
			});
		}
		let timer;
		const late = new Promise((resolve) => { timer = setTimeout(resolve, timeout, { ok: false, reason: "timeout" }); });
		return Promise.race([request, late]).finally(() => clearTimeout(timer));
	}
}
