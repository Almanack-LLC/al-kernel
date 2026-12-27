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
//   opened.disk     a BlockDevice for Kernel({ disks: [opened.disk] }), or
//                   null when another process holds the image
//   opened.created  true when the image was made now
//   opened.release()
//
// A missing image is made from `template`, the bundle's data disk template
// (an empty UFS2 of sizeBytes, gunzipped by the caller), as unkernel's CLI
// makes --data from its template: the guest never formats a disk. Without a
// template a missing image is an error, and nothing is made.
// One owner at a time: `<image>.lock` holds the owner's pid and a random
// token (takeLock); a lock whose pid no longer runs is taken over, and a
// second open in the same process is refused.

import { randomBytes } from "node:crypto";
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

function pidRuns(pid) {
	try {
		process.kill(pid, 0);
		return true;
	} catch (e) {
		return e.code === "EPERM";
	}
}

/** Images this process has open (real paths): a second open here is refused too. */
const openHere = new Set();

/** A lock file's owner: "pid token", or null if it is not one. */
function readLock(file) {
	let text;
	try {
		text = fs.readFileSync(file, "utf8");
	} catch (e) {
		if (e.code === "ENOENT") return undefined;
		throw e;
	}
	const m = /^(\d+) ([0-9a-f]{32})\n$/.exec(text);
	return m ? { pid: Number(m[1]), token: m[2], text } : null;
}

/**
 * Take `lock` for this process, or return null when a running process has it.
 * The lock file is made whole beside it and hard-linked into place, which
 * fails if it exists: no process ever sees a half-written lock. A lock whose
 * pid no longer runs is renamed aside, then checked to be the one inspected
 * (a live owner's new lock taken by mistake is linked back) before it goes.
 * Ownership is the random token, not the pid. A pid reused by an unrelated
 * process keeps a stale lock (remove FILE.lock by hand); pids say nothing
 * across machines, so a shared folder needs one machine at a time.
 */
function takeLock(lock) {
	const token = randomBytes(16).toString("hex");
	const mine = `${process.pid} ${token}\n`;
	const tmp = `${lock}.${process.pid}-${token}`;
	fs.writeFileSync(tmp, mine, { flag: "wx", mode: 0o644 });
	try {
		for (let tries = 0; tries < 4; tries++) {
			try {
				fs.linkSync(tmp, lock);
				return token;
			} catch (e) {
				if (e.code !== "EEXIST") throw e;
			}
			const seen = readLock(lock);
			if (seen === undefined) continue;	// gone meanwhile: try again
			// Empty or malformed: someone is making it the old way, or it is damaged. Not ours to take.
			if (seen === null) return null;
			if (seen.pid === process.pid || pidRuns(seen.pid)) return null;
			const aside = `${lock}.stale-${token}`;
			try {
				fs.renameSync(lock, aside);
			} catch (e) {
				if (e.code === "ENOENT") continue;
				throw e;
			}
			const moved = readLock(aside);
			if (moved && moved.text === seen.text) {
				fs.rmSync(aside, { force: true });
				continue;
			}
			// Not the stale lock we looked at: a live owner's. Put it back.
			try { fs.linkSync(aside, lock); } catch {}
			fs.rmSync(aside, { force: true });
			return null;
		}
		return null;
	} finally {
		fs.rmSync(tmp, { force: true });
	}
}

/** Remove `lock` only if it is still this token's. */
function dropLock(lock, token) {
	const aside = `${lock}.drop-${token}`;
	try {
		fs.renameSync(lock, aside);
	} catch {
		return;
	}
	const seen = readLock(aside);
	if (!seen || seen.token !== token) {
		try { fs.linkSync(aside, lock); } catch {}
	}
	fs.rmSync(aside, { force: true });
}

function fsyncDir(dir) {
	let fd;
	try {
		fd = fs.openSync(dir, "r");
		fs.fsyncSync(fd);
	} catch {} finally {
		if (fd !== undefined) fs.closeSync(fd);
	}
}

export function openFbsdFileDisk(file, { template = null, sizeBytes } = {}) {
	if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0 || sizeBytes % SECTOR) throw new Error(`bad data disk size ${sizeBytes}`);
	if (template && template.length !== sizeBytes) throw new Error(`the template is ${template.length} bytes, the disk ${sizeBytes}`);
	const full = path.resolve(file);
	const key = path.join(fs.realpathSync(path.dirname(full)), path.basename(full));
	const lock = `${full}.lock`;
	if (openHere.has(key)) return { disk: null, created: false, locked: true, release() {} };
	const token = takeLock(lock);
	if (token === null) return { disk: null, created: false, locked: true, release() {} };
	openHere.add(key);
	let created = false;
	const tmp = `${full}.new-${process.pid}-${token}`;
	try {
		if (!fs.existsSync(full)) {
			if (!template) throw new Error(`${file} does not exist, and there is no template to make it from`);
			// Made beside it and linked into place, so a cut run leaves no half image,
			// and one that something else made meanwhile is opened, not replaced.
			const fd = fs.openSync(tmp, "wx", 0o644);
			try {
				writeAll(fd, template, 0);
				fs.ftruncateSync(fd, sizeBytes);
				fs.fdatasyncSync(fd);
			} finally {
				fs.closeSync(fd);
			}
			try {
				fs.linkSync(tmp, full);
				created = true;
			} catch (e) {
				if (e.code !== "EEXIST") throw e;
			}
			fs.rmSync(tmp, { force: true });
			fsyncDir(path.dirname(full));
		}
		const disk = new FbsdFileDisk(full);
		let released = false;
		return {
			disk,
			created,
			locked: false,
			release() {
				if (released) return;
				released = true;
				disk.close();
				openHere.delete(key);
				dropLock(lock, token);
			},
		};
	} catch (e) {
		fs.rmSync(tmp, { force: true });
		openHere.delete(key);
		dropLock(lock, token);
		throw e;
	}
}
