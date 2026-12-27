#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Mark every inode block of the data disk template as initialized, in place:
# in each cylinder group, cg_initediblk = cg_niblk (build.sh datadisk, after
# makefs).
#
# Why: UFS2 initializes inode blocks lazily. A new inode block is written
# at once, but the cylinder group that records it (cg_initediblk) is a
# delayed write when soft updates are off, as in this kernel. fsck_ffs
# trusts cg_initediblk and does not look at inodes past it, so after a host
# stop (a closed tab, Ctrl-], a killed process) the newest files' directory
# entries point at inodes fsck_ffs -p calls UNALLOCATED, and it gives up.
# With every block initialized up front the kernel never initializes one
# lazily, fsck_ffs reads every inode, and what a stop leaves is what
# fsck_ffs -p repairs: the kernel's synchronous inode and directory writes.
#
# The blocks makefs did not initialize are all zero, which is a free inode
# (fsck_ffs accepts it; the kernel gives it a generation when it allocates
# it); this script checks that rather than writing them. It refuses a file
# system with metadata check-hashes (fs_metackhash), whose cylinder groups
# would need theirs recomputed.
#
#   datadisk-inodes.py IMAGE

import struct
import sys

SBLOCK = 65536
FS_UFS2_MAGIC, CG_MAGIC = 0x19540119, 0x090255
# struct fs and struct cg (sys/ufs/ffs/fs.h), byte offsets.
FS_CBLKNO, FS_NCG, FS_FSIZE, FS_BSIZE, FS_IPG, FS_FPG = 12, 44, 52, 48, 184, 188
FS_IBLKNO, FS_METACKHASH, FS_MAGIC = 16, 1308, 1372
CG_MAGIC_OFF, CG_CGX, CG_NIBLK, CG_INITEDIBLK = 4, 12, 116, 120
UFS2_DINODE = 256


def die(msg):
    sys.exit(f"datadisk-inodes: {msg}")


def main(path):
    with open(path, "r+b") as f:
        img = bytearray(f.read())
        if len(img) < SBLOCK + 1376:
            die("too short for a UFS2 superblock")
        u32 = lambda off: struct.unpack_from("<I", img, off)[0]
        if u32(SBLOCK + FS_MAGIC) != FS_UFS2_MAGIC:
            die("not a UFS2 file system")
        if u32(SBLOCK + FS_METACKHASH):
            die("the file system has metadata check-hashes")
        ncg, fsize, bsize = u32(SBLOCK + FS_NCG), u32(SBLOCK + FS_FSIZE), u32(SBLOCK + FS_BSIZE)
        ipg, fpg = u32(SBLOCK + FS_IPG), u32(SBLOCK + FS_FPG)
        cblkno, iblkno = u32(SBLOCK + FS_CBLKNO), u32(SBLOCK + FS_IBLKNO)
        if not (0 < ncg <= 65536 and fsize in (512, 1024, 2048, 4096, 8192) and bsize in (4096, 8192, 16384, 32768, 65536)):
            die(f"implausible geometry: ncg {ncg}, fsize {fsize}, bsize {bsize}")
        if ipg == 0 or fpg == 0 or ipg * UFS2_DINODE % bsize:
            die(f"{ipg} inodes per group do not fill whole blocks")
        # The last group may be short; it must still start inside the image.
        if fpg * fsize * (ncg - 1) >= len(img):
            die(f"{ncg} cylinder groups of {fpg * fsize} bytes do not fit in {len(img)} bytes")
        changed = 0
        for c in range(ncg):
            cg = (fpg * c + cblkno) * fsize
            if cg + 168 > len(img):
                die(f"cylinder group {c} lies past the end")
            if u32(cg + CG_MAGIC_OFF) != CG_MAGIC or u32(cg + CG_CGX) != c:
                die(f"cylinder group {c} is not one")
            niblk, inited = u32(cg + CG_NIBLK), u32(cg + CG_INITEDIBLK)
            if niblk != ipg or inited > niblk:
                die(f"cylinder group {c}: niblk {niblk}, initediblk {inited}, ipg {ipg}")
            first = (fpg * c + iblkno) * fsize + inited * UFS2_DINODE
            last = (fpg * c + iblkno) * fsize + niblk * UFS2_DINODE
            if last > len(img) or last > (fpg * (c + 1)) * fsize:
                die(f"cylinder group {c}: its inode table lies past the end or its group")
            if any(img[first:last]):
                die(f"cylinder group {c}: inodes past initediblk {inited} are not all zero")
            if inited != niblk:
                struct.pack_into("<I", img, cg + CG_INITEDIBLK, niblk)
                changed += 1
        f.seek(0)
        f.write(img)
    print(f"datadisk-inodes: {ncg} cylinder groups, {ipg} inodes each, {changed} marked initialized")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        die("usage: datadisk-inodes.py IMAGE")
    main(sys.argv[1])
