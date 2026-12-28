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
//                   null when the image is open elsewhere (opened.locked)
//   opened.created  true when the image was made now
//   opened.lockFile the lock file, where one is used, or null
//   opened.release()
//
// A missing image is made from `template`, the bundle's data disk template
// (an empty UFS2 of sizeBytes, gunzipped by the caller), as unkernel's CLI
// makes --data from its template: the guest never formats a disk. Without a
// template a missing image is an error, and nothing is made.
// One owner at a time, whatever name the image is opened by:
//   - where open(2) can lock (macOS, FreeBSD: O_EXLOCK), the open image itself
//     is locked. The system drops the lock when its owner dies, so nothing is
//     left over. This needs a file system whose locks belong to the file and
//     not to a name of it, which each open tries out (locksFiles): a VM's
//     shared folder can give one file two locks, and gets the lock file.
//   - elsewhere `<image>.lock` is made, and removed at release. One left by a
//     killed process is never taken over (that cannot be done safely by
//     looking at a pid): the user removes it. The image is locked as well if it
//     can be, so that openers of the two kinds exclude each other too.
//   - an open that cannot tell which of the two it is fails.
//   - symbolic links and other spellings of the name are resolved to the real
//     one first, and an image with a second hard link is refused: a lock file
//     would hold for one of its names only.
// Locks say nothing across machines: a shared folder needs one machine at a time.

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
	/** `fd` is the image, open for reading and writing, if the caller has it open. */
	constructor(path, fd = fs.openSync(path, "r+")) {
		this.path = path;
		this.fd = fd;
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

/** open(2)'s O_EXLOCK, which Node does not name, or 0. */
const O_EXLOCK = process.platform === "darwin" || process.platform === "freebsd" ? 0x20 : 0;

/** Open `file` locked, or return null when someone has the lock. */
function openLocked(file, exlock) {
	try {
		return fs.openSync(file, fs.constants.O_RDWR | fs.constants.O_NONBLOCK | exlock);
	} catch (e) {
		if (e.code === "EAGAIN") return null;
		throw e;
	}
}

/** Errors that say the file system has no locks (or no hard links to try them with), not that the call failed. */
const UNSUPPORTED = new Set(["ENOTSUP", "EOPNOTSUPP", "ENOSYS"]);

/**
 * Whether open(2) locks the file itself beside `file`: a lock taken by one hard
 * link holds for another. Throws when that cannot be tried (no descriptor left,
 * a full disk, no permission): that is no answer.
 */
function locksFiles(file, exlock, token) {
	if (!exlock) return false;
	const a = `${file}.try-${token}`, b = `${a}-2`;
	let one = null, two = null;
	try {
		fs.writeFileSync(a, "", { flag: "wx" });
		try {
			fs.linkSync(a, b);
			one = openLocked(a, exlock);
			two = openLocked(b, exlock);
		} catch (e) {
			if (UNSUPPORTED.has(e.code)) return false;
			throw e;
		}
		return one !== null && two === null;
	} finally {
		for (const fd of [one, two]) if (fd !== null) fs.closeSync(fd);
		for (const f of [a, b]) fs.rmSync(f, { force: true });
	}
}

/** Make the lock file, or return false if there is one. */
function makeLockFile(lock, token) {
	let fd;
	try {
		fd = fs.openSync(lock, "wx", 0o644);
	} catch (e) {
		if (e.code === "EEXIST") return false;
		throw e;
	}
	try { fs.writeSync(fd, `${process.pid} ${token}\n`); } finally { fs.closeSync(fd); }
	return true;
}

/** Remove the lock file unless the user removed it and another process made its own. */
function dropLockFile(lock, token) {
	try {
		if (fs.readFileSync(lock, "utf8").endsWith(` ${token}\n`)) fs.unlinkSync(lock);
	} catch {}
}

/**
 * The one name of an existing file: links resolved, and each component as its
 * directory lists it (a shared folder may accept other spellings and resolve none).
 */
function realName(file) {
	const real = fs.realpathSync.native(file);
	let at = path.parse(real).root;
	for (const part of real.slice(at.length).split(path.sep).filter(Boolean)) {
		let name = part;
		try {
			const names = fs.readdirSync(at);
			if (!names.includes(part)) {
				const want = fs.lstatSync(path.join(at, part), { bigint: true });
				name = names.filter((n) => n.normalize("NFC").toLowerCase() === part.normalize("NFC").toLowerCase()).find((n) => {
					const st = fs.lstatSync(path.join(at, n), { bigint: true });
					return st.ino === want.ino && st.dev === want.dev;
				}) ?? part;
			}
		} catch {}	// a directory that cannot be listed: the name as given
		at = path.join(at, name);
	}
	return at;
}

/**
 * Refuse an image with a second hard link. A temporary name that makeImage() of
 * another process has not removed yet, or never will, is removed instead.
 */
function requireOneLink(file, fd) {
	const dir = path.dirname(file), base = `${path.basename(file)}.new-`;
	for (let tries = 0; ; tries++) {
		const st = fs.fstatSync(fd, { bigint: true });
		// By name too: a descriptor's count can be stale on a shared folder.
		const named = fs.statSync(file, { bigint: true });
		if (named.ino !== st.ino || named.dev !== st.dev) throw new Error(`${file} was replaced while it was being opened`);
		if (st.nlink <= 1n && named.nlink <= 1n) return;
		if (tries === 10) throw new Error(`${file} has another hard link: one disk image must have one name`);
		for (const n of fs.readdirSync(dir)) {
			if (!n.startsWith(base) || !/^\d+-[0-9a-f]{32}$/.test(n.slice(base.length))) continue;
			const other = path.join(dir, n);
			try { if (fs.lstatSync(other, { bigint: true }).ino === st.ino) fs.unlinkSync(other); } catch {}
		}
		if (tries) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
	}
}

/**
 * Make `file` from `template`: made beside it and linked into place, so a cut
 * run leaves no half image, and one that something else made meanwhile is
 * kept, not replaced. Returns whether this call made it.
 */
function makeImage(file, template, token) {
	const tmp = `${file}.new-${process.pid}-${token}`;
	try {
		const fd = fs.openSync(tmp, "wx", 0o644);
		try {
			writeAll(fd, template, 0);
			fs.fdatasyncSync(fd);
		} finally {
			fs.closeSync(fd);
		}
		try {
			fs.linkSync(tmp, file);
			return true;
		} catch (e) {
			if (e.code !== "EEXIST") throw e;
			return false;
		}
	} finally {
		fs.rmSync(tmp, { force: true });
		fsyncDir(path.dirname(file));
	}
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

/** `exlock` is for tests: 0 uses the lock file also where the system can lock. */
export function openFbsdFileDisk(file, { template = null, sizeBytes, exlock = O_EXLOCK } = {}) {
	if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0 || sizeBytes % SECTOR) throw new Error(`bad data disk size ${sizeBytes}`);
	if (template && template.length !== sizeBytes) throw new Error(`the template is ${template.length} bytes, the disk ${sizeBytes}`);
	const given = path.resolve(file);
	const token = randomBytes(16).toString("hex");
	let created = false;
	if (!fs.existsSync(given)) {
		if (!template) throw new Error(`${file} does not exist, and there is no template to make it from`);
		created = makeImage(given, template, token);
	}
	const full = realName(given);
	const lockFile = locksFiles(full, exlock, token) ? null : `${full}.lock`;
	const locked = { disk: null, created, locked: true, lockFile, release() {} };
	let fd = null;
	if (lockFile && !makeLockFile(lockFile, token)) return locked;
	try {
		try {
			fd = openLocked(full, exlock);
		} catch (e) {
			if (!lockFile || !UNSUPPORTED.has(e.code)) throw e;
			fd = fs.openSync(full, "r+");
		}
		if (fd === null) {	// the image itself is locked, whatever the lock file says
			if (lockFile) dropLockFile(lockFile, token);
			return { ...locked, lockFile: null };
		}
		requireOneLink(full, fd);
		const disk = new FbsdFileDisk(full, fd);
		let released = false;
		return {
			disk,
			created,
			locked: false,
			lockFile,
			release() {
				if (released) return;
				released = true;
				disk.close();
				if (lockFile) dropLockFile(lockFile, token);
			},
		};
	} catch (e) {
		if (fd !== null) fs.closeSync(fd);
		if (lockFile) dropLockFile(lockFile, token);
		throw e;
	}
}
