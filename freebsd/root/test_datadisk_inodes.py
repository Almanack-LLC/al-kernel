#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# datadisk-inodes.py against the shipped template and broken copies of it.
#
#   test_datadisk_inodes.py TEMPLATE.img.gz
#
# The template has had the script applied already, so applying it again must
# change nothing. Then it is rebuilt with cg_initediblk = 32 in each group
# (what makefs writes), and the script must restore it byte for byte. The
# broken copies must all be refused: not UFS2, metadata check-hashes, a
# nonzero inode past the mark, a truncated image, and a bad cylinder group.

import gzip
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "datadisk-inodes.py")
SB = 65536


def run(img):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(img)
        path = f.name
    try:
        r = subprocess.run([sys.executable, "-I", SCRIPT, path], capture_output=True, text=True)
        with open(path, "rb") as f:
            return r.returncode, f.read(), (r.stdout + r.stderr).strip()
    finally:
        os.unlink(path)


def main(tpl):
    good = gzip.open(tpl).read()
    u32 = lambda b, o: struct.unpack_from("<I", b, o)[0]
    ncg, fsize, fpg, cblkno, iblkno = u32(good, SB + 44), u32(good, SB + 52), u32(good, SB + 188), u32(good, SB + 12), u32(good, SB + 16)
    cgs = [(fpg * c + cblkno) * fsize for c in range(ncg)]
    results = {}

    rc, out, _ = run(good)
    results["idempotent"] = rc == 0 and out == good

    lazy = bytearray(good)
    for cg in cgs:
        struct.pack_into("<I", lazy, cg + 120, 32)
    rc, out, _ = run(bytes(lazy))
    results["restores"] = rc == 0 and out == good

    def refused(mut, want):
        b = bytearray(lazy)
        b = mut(b) or b
        rc, out, msg = run(bytes(b))
        return rc != 0 and want in msg and out == bytes(b)

    def magic(b):
        struct.pack_into("<I", b, SB + 1372, 0x11954)
    def ckhash(b):
        struct.pack_into("<I", b, SB + 1308, 0x2)
    def inode(b):
        b[(fpg * 0 + iblkno) * fsize + 40 * 256] = 1
    def truncated(b):
        return b[: len(b) // 2]
    def badcg(b):
        struct.pack_into("<I", b, cgs[1] + 4, 0)

    results["not_ufs2"] = refused(magic, "not a UFS2")
    results["metackhash"] = refused(ckhash, "check-hashes")
    results["nonzero_inode"] = refused(inode, "not all zero")
    results["truncated"] = refused(truncated, "do not fit")
    results["bad_cg"] = refused(badcg, "is not one")

    for k, v in results.items():
        print(f"{'ok  ' if v else 'FAIL'} {k}")
    sys.exit(0 if all(results.values()) else 1)


if __name__ == "__main__":
    main(sys.argv[1])
