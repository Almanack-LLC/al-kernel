#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Make a UFS2 system disk from an official FreeBSD base archive: every entry
# with its owner, mode, flags and hard links; all get the archive's newest
# time, so that the same archive always gives the same image. Development
# only: the archive's licenses are not reviewed, so the image goes into no
# bundle, commit or release.
#
#   mkimage.py --base base.txz --sha256 HEX --makefs MAKEFS --work NEWDIR
#              --out IMAGE [--size 2g] [--density 8192]
#              [--layer DIR --pwd-mkdb PWD_MKDB --ttyd FBSD_TTYD]
#
# Without --layer the archive is unmodified. With it (layer/) the disk starts
# as unkernel's distro images do: the layer's files on top, `user` (uid 1000,
# in wheel, no password) logged in on the console, fbsd-ttyd for the tabs.
# MAKEFS and PWD_MKDB are the pinned tree's own (root/build.sh, legacy tools).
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
import re
import shutil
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


CONSOLE = (r"(?m)^console\t.*$", 'console\t"/usr/libexec/getty kw"\t\txterm\ton secure')
GETTY = "\nkw|the host's console, user logged in:\\\n\t:ht:np:sp#115200:al=user:\n"
USER = "user:{}1000:1000:{}User:/home/user:/bin/sh\n"


def add_layer(o, entries, new):
    """Put the layer on top: new(name, kind, mode, uid=0, gid=0, data=None, **kw) makes or replaces an entry."""
    def text(name):
        with open(entries[name]["path"], encoding="utf-8") as f:
            return f.read()

    def edit(name, data):
        e = entries[name]
        new(name, "file", e["mode"], e["uid"], e["gid"], data.encode())

    for top, dirs, files in os.walk(o.layer):
        dirs.sort()
        rel = os.path.relpath(top, o.layer)
        for d in dirs:
            if (name := os.path.normpath(f"{rel}/{d}")) and f"./{name}" not in entries:
                new(f"./{name}", "dir", 0o755)
        for f in sorted(files):
            path = os.path.join(top, f)
            with open(path, "rb") as src:
                new(f"./{os.path.normpath(f'{rel}/{f}')}", "file", 0o755 if os.access(path, os.X_OK) else 0o644, data=src.read())
    if "./usr/local/sbin" not in entries:
        new("./usr/local/sbin", "dir", 0o755)
    with open(o.ttyd, "rb") as src:
        new("./usr/local/sbin/fbsd-ttyd", "file", 0o555, data=src.read())

    ttys, n = re.subn(*CONSOLE, text("./etc/ttys"))
    if n != 1:
        die("etc/ttys: no console line")
    edit("./etc/ttys", ttys)
    edit("./etc/gettytab", text("./etc/gettytab") + GETTY)

    # The user, as `pw useradd user -u 1000 -m -G wheel -w none` makes it.
    group = text("./etc/group")
    if "\nwheel:*:0:root\n" not in f"\n{group}":
        die("etc/group: no wheel line")
    edit("./etc/group", group.replace("wheel:*:0:root\n", "wheel:*:0:root,user\n", 1) + "user:*:1000:\n")
    db = os.path.join(o.work, "pwd")
    os.mkdir(db)
    with open(os.path.join(db, "new"), "w") as f:
        f.write(text("./etc/master.passwd") + USER.format(":", ":0:0:"))
    subprocess.run([o.pwd_mkdb, "-p", "-d", db, os.path.join(db, "new")], check=True)
    for f in ("master.passwd", "passwd", "pwd.db", "spwd.db"):
        with open(os.path.join(db, f), "rb") as src:
            e = entries[f"./etc/{f}"]
            new(f"./etc/{f}", "file", e["mode"], e["uid"], e["gid"], src.read())
    if "./home" not in entries:
        new("./home", "dir", 0o755)
    new("./home/user", "dir", 0o755, 1000, 1000)
    for name in [n for n in entries if n.startswith("./usr/share/skel/dot.")]:
        with open(entries[name]["path"], "rb") as src:
            new("./home/user/" + name.rsplit("/dot", 1)[1], "file", entries[name]["mode"], 1000, 1000, src.read())


def main():
    ap = argparse.ArgumentParser()
    for a in ("base", "sha256", "makefs", "work", "out"):
        ap.add_argument(f"--{a}", required=True)
    ap.add_argument("--size", default="2g")
    ap.add_argument("--density", default="8192")
    ap.add_argument("--layer")
    ap.add_argument("--pwd-mkdb")
    ap.add_argument("--ttyd")
    o = ap.parse_args()
    if o.layer and not (o.pwd_mkdb and o.ttyd):
        die("--layer needs --pwd-mkdb and --ttyd")
    if sha256(o.base) != o.sha256:
        die(f"{o.base} is not {o.sha256}")
    os.makedirs(os.path.join(o.work, "files"))
    entries, newest, files = {}, 0, 0

    def new(name, kind, mode, uid=0, gid=0, data=None, flags="", link="", path=None):
        nonlocal files
        if kind == "file" and path is None:
            path = os.path.join(o.work, "files", str(files))
            files += 1
            with open(path, "wb") as f:
                shutil.copyfileobj(data, f) if hasattr(data, "read") else f.write(data)
        entries[name] = dict(kind=kind, mode=mode, uid=uid, gid=gid, flags=flags, link=link, path=path)

    with tarfile.open(o.base) as tar:
        for m in tar:
            newest = max(newest, int(m.mtime))
            name = "." if m.name in (".", "./") else "./" + m.name.removeprefix("./").rstrip("/")
            own = dict(mode=m.mode & 0o7777, uid=m.uid, gid=m.gid, flags=m.pax_headers.get("SCHILY.fflags", ""))
            if m.isdir():
                new(name, "dir", **own)
            elif m.issym():
                new(name, "link", link=m.linkname, **own)
            elif m.islnk():
                path = entries["./" + m.linkname.removeprefix("./")]["path"]
                # makefs sees a hard link by the host file's link count.
                if not os.path.exists(path + ".l"):
                    os.link(path, path + ".l")
                new(name, "file", path=path, **own)
            elif m.isreg():
                with tar.extractfile(m) as src:
                    new(name, "file", data=src, **own)
            else:
                die(f"{m.name}: type {m.type!r}")
    if o.layer:
        add_layer(o, entries, new)
    lines, count = ["#mtree"], {}
    for name, e in entries.items():
        kw = f"uid={e['uid']} gid={e['gid']} mode={e['mode']:04o} time={newest}.0"
        if e["flags"]:
            kw += f" flags={e['flags']}"
        if e["link"]:
            kw += f" link={vis(e['link'])}"
        if e["path"]:
            kw += f" contents={vis(os.path.abspath(e['path']))}"
        count[e["kind"]] = count.get(e["kind"], 0) + 1
        lines.append(f"{vis(name)} type={e['kind']} {kw}")
    manifest = os.path.join(o.work, "manifest.mtree")
    with open(manifest, "w") as f:
        f.write("\n".join(lines) + "\n")
    cmd = [o.makefs, "-t", "ffs", "-B", "little", "-o", f"version=2,bsize=4096,fsize=512,density={o.density},label=fbsdroot",
           "-T", str(newest), "-s", o.size, o.out, manifest]
    subprocess.run(cmd, check=True)
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "root", "datadisk-inodes.py"), o.out], check=True)
    print(json.dumps({"base_sha256": o.sha256, "layer": bool(o.layer), "entries": count, "makefs": cmd[1:-2], "image_bytes": os.path.getsize(o.out),
                      "image_sha256": sha256(o.out)}, indent=2))


if __name__ == "__main__":
    main()
