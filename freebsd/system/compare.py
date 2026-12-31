#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# What an image that was built from source has less, more or otherwise than the
# official base.txz of the same release, each with its reason.
#
#   compare.py --base base.txz --manifest WORK/manifest.mtree --src SRC --conf src.conf
#              --leave-out leave-out.tsv --reasons differences.tsv --out report.tsv
#
# A missing file has its reason from src.conf, if FreeBSD's own list
# (tools/build/mk/OptionalObsoleteFiles.inc) says that one of the options there
# removes it, or from leave-out.tsv. The rest is in differences.tsv.
# A row of differences.tsv is a kind (missing, extra, or changed: type, mode,
# owner or link target), a glob over the path and the reason. A difference
# without a row, or a row without a difference, and the exit status is 1.
# Contents are not compared: the official build is not reproduced here.
# Reads the names in base.txz; nothing of it goes anywhere.

import argparse
import collections
import fnmatch
import os
import re
import sys
import tarfile


PAGES = re.compile(r"^usr/share/(?:openssl/)?man/.*\.gz$")


def official(path):
    """Owners are names there; manual pages are compressed, here they are not."""
    out = {}
    with tarfile.open(path) as t:
        ids = {}
        for f in ("etc/master.passwd", "etc/group"):
            text = t.extractfile(f"./{f}").read().decode()
            ids[f] = {c[0]: int(c[2]) for c in (line.split(":") for line in text.splitlines()) if len(c) > 3 and c[2].isdigit()}
        for m in t.getmembers():
            name = m.name.removeprefix("./").rstrip("/")
            if name in ("", "."):
                continue
            if name != plain(name):
                name, m.linkname = plain(name), m.linkname.removesuffix(".gz")
            kind = "dir" if m.isdir() else "link" if m.issym() else "file"
            out[name] = (kind, m.mode & 0o7777, ids["etc/master.passwd"][m.uname], ids["etc/group"][m.gname], m.linkname if m.issym() else "")
    for name, e in out.items():
        if e[0] == "link":
            out[name] = ("link", 0, 0, 0, e[4])
    return out


def plain(name):
    """A manual page's name without the compression."""
    return name[:-3] if PAGES.match(name) else name


def optional(src, conf):
    """path -> the option in conf that removes it."""
    with open(conf, encoding="utf-8") as f:
        off = set(re.findall(r"(?m)^WITHOUT_(\w+)=", f.read()))
    out, blocks = {}, []
    with open(os.path.join(src, "tools/build/mk/OptionalObsoleteFiles.inc"), encoding="utf-8") as f:
        for line in f:
            if m := re.match(r"\.\s*(if|for|elif|else|endif|endfor)\b(.*)", line):
                if m[1] in ("elif", "else", "endif", "endfor"):
                    blocks.pop()
                if m[1] not in ("endif", "endfor"):
                    c = re.fullmatch(r"\s*\$\{MK_(\w+)\} == \"?no\"?\s*", m[2])
                    blocks.append(c[1] if c and m[1] == "if" else None)
            elif (m := re.match(r"OLD_(?:FILES|DIRS|LIBS)\+=\s*([^\s$]+)\s*$", line)) and blocks and all(blocks):
                if hit := [b for b in blocks if b in off]:
                    out[plain(m[1])] = hit[-1]
    return out


def ours(path):
    out = {}
    unvis = lambda t: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), t).encode("latin-1").decode()
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line[0] == "#":
                continue
            name, *words = line.split()
            kv, name = dict(w.split("=", 1) for w in words if "=" in w), unvis(name).removeprefix("./")
            if name == ".":
                continue
            if kv["type"] == "link":
                out[name] = ("link", 0, 0, 0, unvis(kv["link"]))
            else:
                out[name] = (kv["type"], int(kv["mode"], 8), int(kv["uid"]), int(kv["gid"]), "")
    return out


def main():
    ap = argparse.ArgumentParser()
    for n in ("base", "manifest", "src", "conf", "leave-out", "reasons", "out"):
        ap.add_argument(f"--{n}", required=True)
    a = ap.parse_args()
    b, w = official(a.base), ours(a.manifest)
    diffs = [("missing", n, "") for n in b.keys() - w.keys()] + [("extra", n, "") for n in w.keys() - b.keys()]
    diffs += [("changed", n, f"{b[n]} -> {w[n]}") for n in b.keys() & w.keys() if b[n] != w[n]]
    with open(a.reasons, encoding="utf-8") as f:
        rows = [tuple(line.rstrip("\n").split("\t")) for line in f if line.strip() and line[0] != "#"]
    for i, (kind, glob, why) in enumerate(rows):
        rows[i] = (kind, glob, rows[i - 1][2] if why == "as above" else why)
    with open(a.leave_out, encoding="utf-8") as f:
        left = [line.split("\t")[0].strip() for line in f if line.strip() and line[0] != "#"]
    options = optional(a.src, a.conf)
    used, bad = collections.Counter(), []
    with open(a.out, "w", encoding="utf-8") as f:
        for kind, name, what in sorted(diffs):
            if kind == "missing" and (why := f"WITHOUT_{options[name]}" if name in options else "leave-out.tsv" if any(fnmatch.fnmatchcase(name, g) for g in left) else None):
                f.write("\t".join((kind, name, what, why)) + "\n")
                continue
            row = next((r for r in rows if r[0] == kind and fnmatch.fnmatchcase(name, r[1])), None)
            used[row] += 1
            if row is None:
                bad.append(f"{kind} {name} {what}")
            f.write("\t".join((kind, name, what, row[2] if row else "NO REASON")) + "\n")
    bad += [f"no difference for the row: {r[0]} {r[1]}" for r in rows if not used[r]]
    print("\n".join(bad[:200]))
    print(f"{len(b)} official entries, {len(w)} here; " + ", ".join(f"{n} {k}" for k, n in sorted(collections.Counter(d[0] for d in diffs).items())) + f"; {len(bad)} without a reason")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
