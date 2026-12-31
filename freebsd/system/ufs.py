#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Read a UFS2 image back and compare it with the mtree manifest it was made
# from (mkimage.py), so that what inventory.py says of the manifest's files is
# true of the image: the same names, and for each its type, mode, owner,
# flags, time, link and content, with the same hard links; no other inode in
# use.
#
#   ufs.py IMAGE MANIFEST     prints the differences; status 1 if there are any

import collections
import hashlib
import mmap
import os
import re
import stat
import struct
import sys

SBLOCK, MAGIC, DINODE, ROOT = 65536, 0x19540119, 256, 2
# struct fs (sys/ufs/ffs/fs.h), byte offsets, and st_flags by mtree's names.
FIELDS = dict(iblkno=16, ncg=44, bsize=48, fsize=52, ipg=184, fpg=188, symlinklen=1320, magic=1372)
FLAGS = {"nodump": 1, "uchg": 2, "uarch": 0x800, "schg": 0x20000, "sunlnk": 0x100000}
KINDS = {stat.S_IFDIR: "dir", stat.S_IFREG: "file", stat.S_IFLNK: "link"}
Inode = collections.namedtuple("Inode", "kind mode nlink uid gid size time flags blocks raw extra")


class Image:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.d = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        if len(self.d) < SBLOCK + 8192:
            raise ValueError("too short for a UFS2 file system")
        for k, o in FIELDS.items():
            setattr(self, k, struct.unpack_from("<i", self.d, SBLOCK + o)[0])
        if self.magic != MAGIC:
            raise ValueError("not a UFS2 file system")

    def inode(self, n):
        cg, i = divmod(n, self.ipg)
        o = (self.fpg * cg + self.iblkno) * self.fsize + i * DINODE
        raw = self.d[o:o + DINODE]
        mode, nlink, uid, gid, _, size = struct.unpack_from("<HhIIIQ", raw)
        flags, extra = struct.unpack_from("<II", raw, 88)
        return Inode(KINDS.get(stat.S_IFMT(mode), oct(mode)), mode, nlink, uid, gid, size, struct.unpack_from("<q", raw, 40)[0], flags,
                     struct.unpack_from("<15q", raw, 112), raw[112:232], extra)

    def data(self, i):
        """The content, block by block: 12 direct ones, then three trees of pointers."""
        left = i.size

        def leaves(block, depth):
            if depth == 0:
                yield block
                return
            n = self.bsize // 8
            for b in struct.unpack_from(f"<{n}q", self.d, block * self.fsize) if block else [0] * n:
                yield from leaves(b, depth - 1)

        for block, depth in [(b, 0) for b in i.blocks[:12]] + list(zip(i.blocks[12:], (1, 2, 3))):
            for b in leaves(block, depth):
                if not left:
                    return
                n = min(left, self.bsize)
                yield self.d[b * self.fsize:b * self.fsize + n] if b else bytes(n)
                left -= n

    def link(self, i):
        return i.raw[:i.size] if i.size < self.symlinklen else b"".join(self.data(i))

    def walk(self):
        """(path, inode number) of every name, the root as "."."""
        todo = [(b".", ROOT)]
        while todo:
            path, n = todo.pop()
            yield os.fsdecode(path), n
            if self.inode(n).kind != "dir":
                continue
            d, o = b"".join(self.data(self.inode(n))), 0
            while o < len(d):
                ino, length, _, size = struct.unpack_from("<IHBB", d, o)
                name = d[o + 8:o + 8 + size]
                if length < 8:
                    raise ValueError(f"{path}: a bad directory entry")
                if ino and name not in (b".", b".."):
                    todo.append((path + b"/" + name, ino))
                o += length

    def used(self):
        return {n for n in range(ROOT, self.ncg * self.ipg) if self.inode(n).mode}


def unvis(t):
    return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), os.fsencode(t))


def digest(blocks):
    h = hashlib.sha256()
    for b in blocks:
        h.update(b)
    return h.hexdigest()


def read_file(path):
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            yield b


def compare(image, manifest):
    """[(path, what differs)]."""
    try:
        fs = Image(image)
        have = collections.defaultdict(list)
        for path, n in fs.walk():
            have[path].append(n)
    except (ValueError, struct.error) as e:
        return [("-", f"the image cannot be read: {e}")]
    out, want, groups, sums = [(p, "is there twice") for p, ns in have.items() if len(ns) > 1], set(), {}, {}
    with open(manifest, encoding="utf-8") as f:
        lines = [line.split() for line in f if line[0] != "#"]
    for name, *words in lines:
        kv, path = dict(w.split("=", 1) for w in words), os.fsdecode(unvis(name))
        want.add(path)
        if path not in have:
            out.append((path, "is not in the image"))
            continue
        n = have[path][0]
        i = fs.inode(n)
        got = dict(type=i.kind, uid=i.uid, gid=i.gid, mode=stat.S_IMODE(i.mode), time=i.time, flags=i.flags, attributes=i.extra)
        exp = dict(type=kv["type"], uid=int(kv["uid"]), gid=int(kv["gid"]), mode=int(kv["mode"], 8), time=int(kv["time"].partition(".")[0]),
                   flags=sum(FLAGS[x] for x in kv["flags"].split(",")) if kv.get("flags") else 0, attributes=0)
        out += [(path, f"has {k} {got[k]}, the manifest {v}") for k, v in exp.items() if got[k] != v]
        if kv["type"] == "link" and fs.link(i) != unvis(kv["link"]):
            out.append((path, "links elsewhere"))
        if kv["type"] == "file":
            if n not in sums:
                sums[n] = digest(fs.data(i))
            if sums[n] != digest(read_file(kv["contents"])):
                out.append((path, "has another content"))
            s = os.stat(kv["contents"])
            groups.setdefault((s.st_dev, s.st_ino) if s.st_nlink > 1 else path, set()).add((path, n))
    out += [(p, "is not in the manifest") for p in have if p not in want]
    out += [(min(g)[0], "is not one file with its other names") for g in groups.values() if len({n for _, n in g}) > 1]
    shared = collections.Counter(n for g in groups.values() for n in {n for _, n in g})
    out += [(f"inode {n}", "is several files of the manifest") for n, c in shared.items() if c > 1]
    names = collections.Counter(n for ns in have.values() for n in ns)
    out += [(f"inode {n}", f"has {fs.inode(n).nlink} links and {names[n]} names") for n in names if fs.inode(n).kind != "dir" and fs.inode(n).nlink != names[n]]
    return out + [(f"inode {n}", "is in use without a name") for n in sorted(fs.used() - set(names))]


if __name__ == "__main__":
    found = compare(*sys.argv[1:3])
    print("".join(f"{p}: {w}\n" for p, w in found) or "the image is the manifest's")
    sys.exit(bool(found))
