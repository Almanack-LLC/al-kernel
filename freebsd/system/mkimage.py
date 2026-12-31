#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Make a UFS2 system disk from a FreeBSD system: every entry with its owner,
# mode, flags and hard links; all get one time, so that the same system always
# gives the same image. The system is one of
#   --tree DIR --time SECONDS   what installworld and distribution put into DIR
#                               with -DNO_ROOT (build.sh install), by its
#                               METALOG. inventory.py then reads the manifest.
#   --base base.txz --sha256 HEX  an official base archive, at its newest time.
#                               Development only: its licenses are not reviewed,
#                               so the image goes into no bundle, commit or release.
#
#   mkimage.py (--tree ... | --base ...) --makefs MAKEFS --work NEWDIR
#              --out IMAGE [--size 2g] [--density 8192]
#              [--layer DIR --ttyd FBSD_TTYD] [--leave-out leave-out.tsv]
#              [--tools DIR --scratch DIR]
#
# --leave-out names files that do not go into the image, with the reason; the
# index of the manual pages (mandoc.db) is then made of the others.
# Without --layer the system is unmodified. With it (layer/) the disk starts
# as unkernel's distro images do: the layer's files on top, `user` (uid 1000,
# in wheel, no password) logged in on the console, fbsd-ttyd for the tabs.
# MAKEFS is the pinned tree's own (root/build.sh), and so are pwd_mkdb and
# makewhatis in --tools, the build's legacy/bin. SCRATCH is a directory on a
# case-sensitive volume. What is changed here is changed by functions of a
# text, so that inventory.py can make each such file again.
#
# The files go to WORK under numbers, and makefs(8) gets an mtree manifest
# that names them: macOS cannot keep the owners, nor names that differ only
# in case (usr/bin/cc and usr/bin/CC). The kernel mounts UFS2 with 4096-byte
# blocks only (kernel/clean_src/wasm_blk.c), and wants every inode block
# initialized (root/datadisk-inodes.py).

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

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


def ttys(text):
    text, n = re.subn(*CONSOLE, text)
    if n != 1:
        die("etc/ttys: no console line")
    return text


def gettytab(text):
    return text + GETTY


# The user, as `pw useradd user -u 1000 -m -G wheel -w none` makes it.
def group(text):
    if "\nwheel:*:0:root\n" not in f"\n{text}":
        die("etc/group: no wheel line")
    return text.replace("wheel:*:0:root\n", "wheel:*:0:root,user\n", 1) + "user:*:1000:\n"


def passwords(tools, text):
    """{name: content} of the four files pwd_mkdb(8) makes of a master.passwd, with the user."""
    with tempfile.TemporaryDirectory() as db:
        with open(os.path.join(db, "new"), "w", encoding="utf-8") as f:
            f.write(text + USER.format(":", ":0:0:"))
        subprocess.run([os.path.join(tools, "pwd_mkdb"), "-p", "-d", db, os.path.join(db, "new")], check=True)
        return {n: read(os.path.join(db, n)) for n in ("master.passwd", "passwd", "pwd.db", "spwd.db")}


def read(path):
    with open(path, "rb") as f:
        return f.read()


def man_index(tools, scratch, pages):
    """makewhatis(8)'s mandoc.db for a directory of pages, {name in it: (file or None, link)}.
    It has one entry for all names of a file, so hard links count."""
    with tempfile.TemporaryDirectory(dir=scratch) as top:
        first = {}
        for name, (path, link) in sorted(pages.items()):
            p = os.path.join(top, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if path is None:
                os.symlink(link, p)
                continue
            s = os.stat(path)
            if (s.st_dev, s.st_ino) in first:
                os.link(first[s.st_dev, s.st_ino], p)
            else:
                shutil.copyfile(path, first.setdefault((s.st_dev, s.st_ino), p))
        subprocess.run([os.path.join(tools, "makewhatis"), top], check=True)
        return read(os.path.join(top, "mandoc.db"))


def add_layer(o, entries, new):
    """Put the layer on top: new(name, kind, mode, uid=0, gid=0, data=None, **kw) makes or replaces an entry."""
    def text(name):
        return read(entries[name]["path"]).decode()

    def edit(name, data):
        e = entries[name]
        new(name, "file", e["mode"], e["uid"], e["gid"], data)

    for top, dirs, files in os.walk(o.layer):
        dirs.sort()
        rel = os.path.relpath(top, o.layer)
        for d in dirs:
            if (name := os.path.normpath(f"{rel}/{d}")) and f"./{name}" not in entries:
                new(f"./{name}", "dir", 0o755)
        for f in sorted(files):
            path = os.path.join(top, f)
            new(f"./{os.path.normpath(f'{rel}/{f}')}", "file", 0o755 if os.access(path, os.X_OK) else 0o644, data=read(path))
    if "./usr/local/sbin" not in entries:
        new("./usr/local/sbin", "dir", 0o755)
    new("./usr/local/sbin/fbsd-ttyd", "file", 0o555, data=read(o.ttyd))

    for name, change in (("./etc/ttys", ttys), ("./etc/gettytab", gettytab), ("./etc/group", group)):
        edit(name, change(text(name)).encode())
    for f, data in passwords(o.tools, text("./etc/master.passwd")).items():
        edit(f"./etc/{f}", data)
    if "./home" not in entries:
        new("./home", "dir", 0o755)
    new("./home/user", "dir", 0o755, 1000, 1000)
    for name in [n for n in entries if n.startswith("./usr/share/skel/dot.")]:
        new("./home/user/" + name.rsplit("/dot", 1)[1], "file", entries[name]["mode"], 1000, 1000, read(entries[name]["path"]))


def add_archive(base, entries, new):
    """Every entry of the archive; its newest time."""
    newest = 0
    with tarfile.open(base) as tar:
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
    return newest


def add_tree(tree, time, new):
    """Every file of the tree, with the owner, mode and flags METALOG has for it; `time`."""
    ids = []
    for db in ("master.passwd", "group"):
        with open(os.path.join(tree, "etc", db), encoding="utf-8") as f:
            ids.append({x[0]: int(x[2]) for x in (line.split(":") for line in f if line[0] != "#")})
    unvis = lambda t: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), t)
    log = {}
    with open(os.path.join(tree, "METALOG"), encoding="utf-8") as f:
        for line in f:
            if line[0] == "#":
                continue
            name, *words = line.split()
            log.setdefault(os.path.normpath(unvis(name)), {}).update(w.split("=", 1) for w in words)
    seen = set()
    for top, dirs, names in os.walk(tree):
        for n in ["."] * (top == tree) + sorted(dirs) + sorted(names):
            path = os.path.normpath(os.path.join(top, n))
            rel = os.path.relpath(path, tree)
            if rel == "METALOG":
                continue
            if rel not in log:
                die(f"{rel} is not in METALOG")
            seen.add(rel)
            e = log[rel]
            kind = "link" if os.path.islink(path) else "dir" if os.path.isdir(path) else "file"
            if e["type"] != kind:
                die(f"{rel} is a {kind}, METALOG says {e['type']}")
            new("." if rel == "." else "./" + rel, kind, int(e["mode"], 8), ids[0][e["uname"]], ids[1][e["gname"]], flags=e.get("flags", ""),
                link=os.readlink(path) if kind == "link" else "", path=path if kind == "file" else None)
    if gone := sorted(set(log) - seen):
        die(f"METALOG has {len(gone)} entries the tree does not have, as {gone[0]}")
    return time


def main():
    ap = argparse.ArgumentParser()
    for a in ("makefs", "work", "out"):
        ap.add_argument(f"--{a}", required=True)
    ap.add_argument("--tree")
    ap.add_argument("--time", type=int)
    ap.add_argument("--base")
    ap.add_argument("--sha256")
    ap.add_argument("--size", default="2g")
    ap.add_argument("--density", default="8192")
    ap.add_argument("--layer")
    ap.add_argument("--tools")
    ap.add_argument("--scratch")
    ap.add_argument("--ttyd")
    ap.add_argument("--leave-out")
    o = ap.parse_args()
    if o.layer and not (o.tools and o.ttyd) or o.leave_out and not (o.tools and o.scratch):
        die("--layer needs --tools and --ttyd, --leave-out --tools and --scratch")
    if bool(o.tree) == bool(o.base) or (o.tree and o.time is None) or (o.base and not o.sha256):
        die("give --tree and --time, or --base and --sha256")
    if o.base and sha256(o.base) != o.sha256:
        die(f"{o.base} is not {o.sha256}")
    os.makedirs(os.path.join(o.work, "files"))
    entries, files = {}, 0

    def new(name, kind, mode, uid=0, gid=0, data=None, flags="", link="", path=None):
        nonlocal files
        if kind == "file" and path is None:
            path = os.path.join(o.work, "files", str(files))
            files += 1
            with open(path, "wb") as f:
                shutil.copyfileobj(data, f) if hasattr(data, "read") else f.write(data)
        entries[name] = dict(kind=kind, mode=mode, uid=uid, gid=gid, flags=flags, link=link, path=path)

    newest = add_tree(o.tree, o.time, new) if o.tree else add_archive(o.base, entries, new)
    if o.layer:
        add_layer(o, entries, new)
    for g in [line.split("\t")[0] for line in open(o.leave_out, encoding="utf-8") if line.strip() and line[0] != "#"] if o.leave_out else []:
        out = [n for n in entries if fnmatch.fnmatch(n[2:], g)]
        if not out:
            die(f"{o.leave_out}: {g} is not there")
        for n in out:
            del entries[n]
    for name in [n for n in entries if n.endswith("/man/mandoc.db")] if o.leave_out else []:
        e, top = entries[name], name.removesuffix("mandoc.db")
        new(name, "file", e["mode"], e["uid"], e["gid"], man_index(o.tools, o.scratch, {
            n.removeprefix(top): (x["path"], x["link"]) for n, x in entries.items() if n.startswith(top) and n != name and x["kind"] != "dir"}))
    lines, count = ["#mtree"], {}
    for name, e in entries.items():
        kw = f"uid={e['uid']} gid={e['gid']} mode={e['mode']:04o} time={newest}.0"
        if e["flags"]:
            kw += f" flags={e['flags']}"
        if e["link"]:
            kw += f" link={vis(e['link'])}"
        if e["path"]:
            # makefs(8) takes this one as it is written.
            if re.search(r"[\s\\#]", path := os.path.abspath(e["path"])):
                die(f"{path}: makefs cannot read a file with this name")
            kw += f" contents={path}"
        count[e["kind"]] = count.get(e["kind"], 0) + 1
        lines.append(f"{vis(name)} type={e['kind']} {kw}")
    manifest = os.path.join(o.work, "manifest.mtree")
    with open(manifest, "w") as f:
        f.write("\n".join(lines) + "\n")
    cmd = [o.makefs, "-t", "ffs", "-B", "little", "-o", f"version=2,bsize=4096,fsize=512,density={o.density},label=fbsdroot",
           "-T", str(newest), "-s", o.size, o.out, manifest]
    subprocess.run(cmd, check=True)
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "root", "datadisk-inodes.py"), o.out], check=True)
    print(json.dumps({**({"tree_time": o.time} if o.tree else {"base_sha256": o.sha256}), "layer": bool(o.layer), "entries": count, "makefs": cmd[1:-2], "image_bytes": os.path.getsize(o.out),
                      "image_sha256": sha256(o.out)}, indent=2))


if __name__ == "__main__":
    main()
