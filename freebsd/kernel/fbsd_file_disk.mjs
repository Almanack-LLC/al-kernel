// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The FreeBSD/Wasm data disk in Node: an image file, read and written in
// place (synchronous pread/pwrite, fdatasync on BIO_FLUSH), as unkernel's
// FileDisk (js/node/disk.ts) without its snapshot sidecar. It is the Node
// counterpart of the page's IndexedDB disk (fbsd_idb_disk.mjs), served in a
// bundle as js/fbsd/file-disk.mjs.
//
//   const opened = openFbsdFileDisk(path, { template, sizeBytes });
//   opened.disk     a BlockDevice for Kernel({ disks: [opened.disk] })
//   opened.created  true when the image was made now
//   opened.release()
//
// A missing image is made from `template`, the bundle's data disk template
// (an empty UFS2 of sizeBytes, gunzipped by the caller), as unkernel's CLI
// makes --data from its template: the guest never formats a disk. Without a
// template a missing image is an error, and nothing is made.
// As in unkernel, nothing locks the image: two kernels on one image corrupt it.

import fs from "node:fs";
import path from "node:path";

const F_FLUSH = 2;	// js/core/block.ts: F_RO = 1, F_FLUSH = 2
const SECTOR = 512;

function writeAll(fd, view, off) {
	let done = 0;
	while (done < view.length) {
		const n = fs.writeSync(fd, view, done, view.length - done, off + done);
		if (!n) throw new Error(`disk write made no progress at ${off + done}`);
		done += n;
	}
}

function readAll(fd, view, off) {
	let done = 0;
	while (done < view.length) {
		const n = fs.readSync(fd, view, done, view.length - done, off + done);
		if (!n) break;
		done += n;
	}
	view.fill(0, done);
}

/** Resolves once every flush issued so far has reached the file (Kernel.requestSync). */
class Flushes {
	seq = 0;
	done = 0;
	waiters = [];
	begin() { return ++this.seq; }
	end(seq) {
		this.done = Math.max(this.done, seq);
		this.waiters = this.waiters.filter((w) => (w.after < this.done ? (w.resolve(), false) : true));
	}
	whenFlushed(after) {
		if (this.done > after) return Promise.resolve();
		return new Promise((resolve) => this.waiters.push({ after, resolve }));
	}
}

export class FbsdFileDisk {
	constructor(path) {
		this.path = path;
		this.fd = fs.openSync(path, "r+");
		const bytes = fs.fstatSync(this.fd).size;
		if (bytes === 0 || bytes % SECTOR) throw new Error(`${path}: ${bytes} bytes is not a whole number of ${SECTOR}-byte sectors`);
		this.size = bytes;
		this.flags = F_FLUSH;
		this.readOnly = false;
		this.persistent = true;
		this.flushes = new Flushes();
		/** The first failed fdatasync. */
		this.syncError = null;
		/** The first failed write or fdatasync: from then on the image may lack something. */
		this.failure = null;
	}
	get flushSeq() { return this.flushes.seq; }
	whenFlushed(after) { return this.flushes.whenFlushed(after); }
	read(off, views) {
		for (const v of views) {
			readAll(this.fd, v, off);
			off += v.length;
		}
	}
	write(off, views) {
		try {
			for (const v of views) {
				writeAll(this.fd, v, off);
				off += v.length;
			}
		} catch (e) {
			this.failure ??= e;
			throw e;
		}
	}
	/**
	 * After one failed fdatasync every later flush fails too: the operating
	 * system may drop the pages it could not write and then report success.
	 */
	flush() {
		const seq = this.flushes.begin();
		if (this.syncError) throw this.syncError;
		try {
			fs.fdatasyncSync(this.fd);
		} catch (e) {
			this.syncError = e;
			this.failure ??= e;
			throw e;
		}
		this.flushes.end(seq);
	}
	close() {
		if (this.fd >= 0) fs.closeSync(this.fd);
		this.fd = -1;
	}
}

/** Make `file` from `template`: written beside it and linked into place, so a cut run leaves no half image. */
function makeImage(file, template) {
	const tmp = `${file}.tmp-${process.pid}`;
	const fd = fs.openSync(tmp, "wx", 0o644);
	try {
		try {
			writeAll(fd, template, 0);
			fs.fsyncSync(fd);
		} finally {
			fs.closeSync(fd);
		}
		fs.linkSync(tmp, file);	// fails if file exists
	} finally {
		fs.rmSync(tmp, { force: true });
	}
}

export function openFbsdFileDisk(file, { template = null, sizeBytes } = {}) {
	if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0 || sizeBytes % SECTOR) throw new Error(`bad data disk size ${sizeBytes}`);
	if (template && template.length !== sizeBytes) throw new Error(`the template is ${template.length} bytes, the disk ${sizeBytes}`);
	const full = path.resolve(file);
	const created = !fs.existsSync(full);
	if (created) {
		if (!template) throw new Error(`${file} does not exist, and there is no template to make it from`);
		makeImage(full, template);
	}
	const disk = new FbsdFileDisk(full);
	return { disk, created, release: () => disk.close() };
}
