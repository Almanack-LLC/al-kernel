#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Make a UFS2 system disk from an official FreeBSD base archive, unmodified:
# every entry with its owner, mode, flags and hard links; all get the archive's
# newest time, so that the same archive always gives the same image. Development only: the archive's licenses are not reviewed, so the image goes into no
# bundle, commit or release.
#
#   mkimage.py --base base.txz --sha256 HEX --makefs MAKEFS --work NEWDIR
#              --out IMAGE [--size 2g] [--density 8192]
#
# The files go to WORK under numbers, and makefs(8) gets an mtree manifest
# that names them: macOS cannot keep the owners, nor names that differ only
# in case (usr/bin/cc and usr/bin/CC). The kernel mounts UFS2 with 4096-byte
# blocks only (kernel/clean_src/wasm_blk.c), and wants every inode block
# initialized (root/datadisk-inodes.py).

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))


def die(msg):
    sys.exit(f"mkimage: {msg}")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def vis(name):
    """A path as mtree(5) wants it: anything unusual as \\ooo."""
    return "".join(chr(b) if 33 <= b < 127 and chr(b) not in "\\#*?[" else f"\\{b:03o}" for b in name.encode())


def main():
    ap = argparse.ArgumentParser()
    for a in ("base", "sha256", "makefs", "work", "out"):
        ap.add_argument(f"--{a}", required=True)
    ap.add_argument("--size", default="2g")
    ap.add_argument("--density", default="8192")
    o = ap.parse_args()
    if sha256(o.base) != o.sha256:
        die(f"{o.base} is not {o.sha256}")
    os.makedirs(os.path.join(o.work, "files"))
    lines, blob, count, newest = ["#mtree"], {}, {}, 0
    with tarfile.open(o.base) as tar:
        for m in tar:
            newest = max(newest, int(m.mtime))
            name = "." if m.name in (".", "./") else "./" + m.name.removeprefix("./").rstrip("/")
            kw = f"uid={m.uid} gid={m.gid} mode={m.mode & 0o7777:04o} time={int(m.mtime)}.0"
            if flags := m.pax_headers.get("SCHILY.fflags"):
                kw += f" flags={flags}"
            if m.isdir():
                kind = "dir"
            elif m.issym():
                kind, kw = "link", f"{kw} link={vis(m.linkname)}"
            elif m.isreg() or m.islnk():
                kind = "file"
                if m.islnk():
                    path = blob["./" + m.linkname.removeprefix("./")]
                    # makefs sees a hard link by the host file's link count.
                    if not os.path.exists(path + ".l"):
                        os.link(path, path + ".l")
                else:
                    path = os.path.join(o.work, "files", str(len(blob)))
                    with open(path, "wb") as f, tar.extractfile(m) as src:
                        while b := src.read(1 << 20):
                            f.write(b)
                blob[name] = path
                kw += f" contents={vis(os.path.abspath(path))}"
            else:
                die(f"{m.name}: type {m.type!r}")
            count[kind] = count.get(kind, 0) + 1
            lines.append(f"{vis(name)} type={kind} {kw}")
    manifest = os.path.join(o.work, "manifest.mtree")
    with open(manifest, "w") as f:
        f.write("\n".join(lines) + "\n")
    cmd = [o.makefs, "-t", "ffs", "-B", "little", "-o", f"version=2,bsize=4096,fsize=512,density={o.density},label=fbsdroot",
           "-T", str(newest), "-s", o.size, o.out, manifest]
    subprocess.run(cmd, check=True)
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "root", "datadisk-inodes.py"), o.out], check=True)
    print(json.dumps({"base_sha256": o.sha256, "entries": count, "makefs": cmd[1:-2], "image_bytes": os.path.getsize(o.out),
                      "image_sha256": sha256(o.out)}, indent=2))


if __name__ == "__main__":
    main()
