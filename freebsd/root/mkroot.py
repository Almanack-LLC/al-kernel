#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Writes a POSIX ustar archive for tarfs(5) from an explicit list, so the
# root holds exactly what is named and the same inputs give the same bytes:
# entries sorted by path, parents created, owner root:wheel (0:0), one
# fixed mtime, no pax or GNU headers, and no host metadata. Prints one line
# per entry (type, mode, size, sha256, path; a hard link shows its target).
# Hard links come after every other entry: tarfs resolves a link's target
# while it reads the archive, so the target must come first.
#
#   mkroot.py OUT.tar --mtime SECONDS [--dir PATH:MODE]... [--file PATH:MODE:SOURCE]...
#             [--link PATH:TARGET]...
#
# Run it with python3 -I.
import argparse
import hashlib
import io
import sys
import tarfile


def octal_mode(s):
    m = int(s, 8)
    if m & ~0o7777:
        raise argparse.ArgumentTypeError(f"bad mode {s}")
    if m & 0o6000:
        raise argparse.ArgumentTypeError(f"setuid/setgid not allowed: {s}")
    return m


def clean(path):
    if not path.startswith("/") or "//" in path or path != "/" and path.endswith("/"):
        raise SystemExit(f"mkroot: path must be absolute and normal: {path!r}")
    parts = path[1:].split("/")
    if any(p in ("", ".", "..") for p in parts) or len(path) > 100:
        raise SystemExit(f"mkroot: bad path {path!r}")
    return "/".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--mtime", type=int, required=True)
    ap.add_argument("--dir", action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--link", action="append", default=[], help="hard link PATH to the file TARGET")
    a = ap.parse_args()

    entries = {}  # name -> (type, mode, data)
    for spec in a.dir:
        path, mode = spec.rsplit(":", 1)
        entries[clean(path)] = ("dir", octal_mode(mode), None)
    for spec in a.file:
        path, mode, src = spec.split(":", 2)
        name = clean(path)
        if name in entries:
            raise SystemExit(f"mkroot: {path} given twice")
        with open(src, "rb") as f:
            entries[name] = ("file", octal_mode(mode), f.read())
    links = {}
    for spec in a.link:
        path, target = spec.split(":", 1)
        name, tname = clean(path), clean(target)
        if name in entries or name in links:
            raise SystemExit(f"mkroot: {path} given twice")
        if entries.get(tname, ("",))[0] != "file":
            raise SystemExit(f"mkroot: link {path}: {target} is not a file of the archive")
        links[name] = tname
    for name in list(entries) + list(links):
        parts = name.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            if parent not in entries:
                entries[parent] = ("dir", 0o755, None)
            elif entries[parent][0] != "dir":
                raise SystemExit(f"mkroot: /{parent} is a file and a directory")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(entries):
            kind, mode, data = entries[name]
            ti = tarfile.TarInfo(name)
            ti.mode, ti.mtime = mode, a.mtime
            ti.uid = ti.gid = 0
            ti.uname, ti.gname = "root", "wheel"
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tar.addfile(ti)
                print(f"d {mode:04o} {'-':>9} {'-':64} /{name}")
            else:
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
                print(f"f {mode:04o} {len(data):9d} {hashlib.sha256(data).hexdigest()} /{name}")
        for name in sorted(links):
            target = links[name]
            ti = tarfile.TarInfo(name)
            ti.type, ti.linkname = tarfile.LNKTYPE, target
            ti.mode, ti.mtime = entries[target][1], a.mtime
            ti.uid = ti.gid = 0
            ti.uname, ti.gname = "root", "wheel"
            tar.addfile(ti)
            print(f"h {ti.mode:04o} {'-':>9} {'-':64} /{name} => /{target}")
    with open(a.out, "wb") as f:
        f.write(buf.getvalue())


if __name__ == "__main__":
    sys.exit(main())
