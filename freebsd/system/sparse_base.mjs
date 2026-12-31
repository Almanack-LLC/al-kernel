// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// A disk whose blocks that are not zero are in a kwsparse file
// (js/core/kwsparse.ts), read as they are needed: the base of a CowDisk over
// another one that reads the file (HttpBase, by ranges).

const MAGIC = "KWSPARS1", HEADER = 24, BLOCK = 4096;

/** Read the file's index and check it. */
export async function openSparseBase(file) {
	const bad = (why) => { throw new Error(`the disk's file is damaged: ${why}`); };
	const view = async (off, len) => { const b = await file.read(off, len); return new DataView(b.buffer, b.byteOffset, b.length); };
	if (file.size < HEADER) bad("no header");
	const head = await view(0, HEADER);
	for (let i = 0; i < MAGIC.length; i++) if (head.getUint8(i) !== MAGIC.charCodeAt(i)) bad("not a kwsparse image");
	const size = Number(head.getBigUint64(8, true)), n = head.getUint32(20, true), data = HEADER + 8 * n;
	if (head.getUint32(16, true) !== BLOCK || !size || size % BLOCK || size / BLOCK > 2 ** 32) bad("its size");
	if (file.size !== data + n * BLOCK) bad(`${file.size} bytes for ${n} blocks`);
	const index = new Uint32Array(n), list = n ? await view(HEADER, 8 * n) : null;
	for (let i = 0, last = -1; i < n; i++) {
		const b = Number(list.getBigUint64(8 * i, true));
		if (b <= last || b >= size / BLOCK) bad("its index");
		index[i] = last = b;
	}
	return new SparseBase(file, size, index, data);
}

class SparseBase {
	identity = "";

	constructor(file, size, index, data) {
		Object.assign(this, { file, size, index, data });
	}

	get stats() { return this.file.stats; }

	/** The bytes, or a promise of them when some must be fetched, as HttpBase has it. */
	read(off, len) {
		const { index, file, data } = this, end = off + len, parts = [], at = [];
		let i = 0;
		for (let hi = index.length; i < hi;) {	// the first block here that ends after `off`
			const m = Math.floor((i + hi) / 2);
			if ((index[m] + 1) * BLOCK <= off) i = m + 1;
			else hi = m;
		}
		while (i < index.length && index[i] * BLOCK < end) {	// neighbours on the disk are neighbours in the file
			let j = i + 1;
			while (j < index.length && index[j] === index[j - 1] + 1 && index[j] * BLOCK < end) j++;
			const first = index[i] * BLOCK, from = Math.max(off, first), to = Math.min(end, first + (j - i) * BLOCK);
			parts.push(file.read(data + i * BLOCK + from - first, to - from));
			at.push(from - off);
			i = j;
		}
		const join = (parts) => {
			if (parts.length === 1 && parts[0].length === len) return parts[0];
			const out = new Uint8Array(len);
			parts.forEach((p, k) => out.set(p, at[k]));
			return out;
		};
		return parts.some((p) => p instanceof Promise) ? Promise.all(parts).then(join) : join(parts);
	}
}
