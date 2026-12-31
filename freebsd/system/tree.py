#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# What is in a directory, from the bytes of its files.
#
#   tree.py check DIR TREE     DIR has the files of this tree of its git
#                              repository, the same bytes, modes and links, and
#                              no others. Git's index, attributes and filters
#                              have no say.
#   tree.py seal DIR [SUBDIR]  SHA-256 and path of every file, for inventory.py

import hashlib
import os
import stat
import subprocess
import sys


def files(top):
    """The path of everything that is not a directory, but the .git at the top."""
    for d, dirs, names in os.walk(top):
        links = [n for n in dirs if os.path.islink(os.path.join(d, n))]
        for n in names + links:
            rel = os.path.relpath(os.path.join(d, n), top)
            if rel != ".git":
                yield rel
        if d == top and ".git" in dirs:
            dirs.remove(".git")


def blob(path):
    """The mode and hash git has for a file of these bytes."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        mode, data = "120000", os.fsencode(os.readlink(path))
    elif stat.S_ISREG(st.st_mode):
        mode = "100755" if st.st_mode & 0o100 else "100644"
        with open(path, "rb") as f:
            data = f.read()
    else:
        return "neither file nor link", ""
    return mode, hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def check(top, tree):
    out = subprocess.run(["git", "-C", top, "ls-tree", "-r", "-z", "--full-tree", tree], check=True, capture_output=True).stdout
    want = {}
    for e in out.split(b"\0")[:-1]:
        head, name = e.split(b"\t", 1)
        mode, _, h = head.decode().split()
        want[os.fsdecode(name)] = mode, h
    have = {rel: blob(os.path.join(top, rel)) for rel in files(top)}
    return sorted(n for n in want.keys() | have.keys() if want.get(n) != have.get(n))


def seal(top, sub="."):
    out = {}
    for rel in files(os.path.join(top, sub)):
        p = os.path.normpath(os.path.join(sub, rel))
        if not os.path.islink(os.path.join(top, p)):
            with open(os.path.join(top, p), "rb") as f:
                out[p] = hashlib.file_digest(f, "sha256").hexdigest()
    return out


def main():
    what, top, *rest = sys.argv[1:]
    if what == "seal":
        for p, h in sorted(seal(top, *rest).items()):
            print(f"{h}\t{p}")
        return 0
    other = check(top, *rest)
    print("".join(f"{n}\n" for n in other[:10]), end="")
    return 1 if other else 0


if __name__ == "__main__":
    sys.exit(main())
