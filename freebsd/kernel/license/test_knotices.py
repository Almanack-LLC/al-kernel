#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Tests of the kernel's complete notices (knotices.py) on small fixtures in a
# new temporary directory: a staged tree, a kclosure.py-shaped report
# (files.tsv, notices.txt) and pinned SPDX templates. Each mutation must be
# rejected for its reason; the passing report must carry each file's whole
# permission and warranty text, not only its copyright lines.
#
#   python3 -I test_knotices.py
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("knotices", os.path.join(HERE, "knotices.py"))
kn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kn)

T = tempfile.mkdtemp(prefix="test-knotices.")
failures = 0


def result(name, ok, detail=""):
    global failures
    failures += not ok
    print(("ok   " if ok else "FAIL ") + name + (f": {str(detail)[:200]}" if detail else ""))


def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


MIT_HPND = """/*-
 * Copyright 1998 Massachusetts Institute of Technology
 *
 * Permission to use, copy, modify, and distribute this software and
 * its documentation for any purpose and without fee is hereby
 * granted, provided that both the above copyright notice and this
 * permission notice appear in all copies.
 *
 * THIS SOFTWARE IS PROVIDED BY M.I.T. ``AS IS''.  M.I.T. DISCLAIMS
 * ALL EXPRESS OR IMPLIED WARRANTIES WITH REGARD TO THIS SOFTWARE.
 */
int rman;
"""
BSD2 = """/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2001 A. Author
 */
int b;
"""
BEER = """/*-
 * SPDX-License-Identifier: Beerware
 *
 * "THE BEER-WARE LICENSE" (Revision 42):
 * <x@example.org> wrote this file.  As long as you retain this notice you
 * can do whatever you want with this stuff.
 */
int beer;
"""
STAGE = os.path.join(T, "stage")
TPL = os.path.join(T, "templates")
w(os.path.join(TPL, "BSD-2-Clause.template.txt"),
  "<<var;name=\"copyright\";original=\"Copyright (c) <year> <owner>\";match=\".+\">>\nRedistribution and use ...\n")
PINS = w(os.path.join(T, "pins.tsv"), "# id\tblob\tsha256\nBSD-2-Clause\t-\t"
         + sha(open(os.path.join(TPL, "BSD-2-Clause.template.txt"), "rb").read()) + "\n")
COLS = ("kind", "path", "origin", "detail", "license", "basis", "blob", "sha256", "veto")


def report(name, files, ship=None, stage_over=None):
    """files: [(path, text, license, basis, veto)]; the staged tree gets the
    text unless stage_over gives other bytes (or None: absent)."""
    d = os.path.join(T, name)
    st = os.path.join(d, "stage")
    rows = ["\t".join(COLS)]
    for path, text, lic, basis, veto in files:
        b = text.encode()
        over = (stage_over or {}).get(path, b)
        if over is not None:
            w(os.path.join(st, path), over)
        rows.append("\t".join(["stage", path, "port:freebsd", "-", lic, basis, "-", sha(b), veto]))
    rep = os.path.join(d, "report")
    w(os.path.join(rep, "files.tsv"), "\n".join(rows) + "\n")
    ship = ship if ship is not None else {"COPYRIGHT": ("COPYRIGHT text\n", None)}
    nt = "# ship\n"
    for label, (text, recorded) in ship.items():
        w(os.path.join(st, label), text)
        nt += f"ship\tstage:{label}\t{recorded or sha(text)}\n"
    w(os.path.join(rep, "notices.txt"), nt)
    w(os.path.join(rep, "summary.json"), json.dumps({"status": "pass"}))
    info = kn.complete(rep, st, T, os.path.join(T, "rustlib", "a", "b", "c", "d", "e"), TPL, PINS)
    kn.finish(rep, info)
    return rep, info


def want(name, files, needle, **kw):
    rep, info = report(name, files, **kw)
    hit = [p for p in info["problems"] if needle in p]
    s = json.load(open(os.path.join(rep, "summary.json")))
    result(name, bool(hit) and s["status"] == "VETOED", hit[0] if hit else info["problems"])


GOOD = [("sys/kern/subr_rman.c", MIT_HPND, "HPND-style(no SPDX)", "notice", ""),
        ("sys/kern/b.c", BSD2, "BSD-2-Clause", "notice", ""),
        ("sys/kern/beer.c", BEER, "Beerware", "notice", "")]

rep, info = report("the real shape", GOOD)
s = json.load(open(os.path.join(rep, "summary.json")))
on_disk = {os.path.relpath(os.path.join(dp, f), rep) for dp, _, fn in os.walk(rep) for f in fn} - {"summary.json"}
result("the real shape passes", not info["problems"] and s["status"] == "pass" and s["notices"]["schema"] == "kernel-notices/1",
       info["problems"])
result("report_files binds every other report file", set(s["report_files"]) == on_disk
       and all(s["report_files"][r] == sha(open(os.path.join(rep, r), "rb").read()) for r in on_disk))
result("notices.files binds each notice", all(s["notices"]["files"][r] == sha(open(os.path.join(rep, r), "rb").read())
                                              for r in s["notices"]["files"]))
rman = open(os.path.join(rep, "notices/files/sys/kern/subr_rman.c")).read()
result("an HPND notice ships whole, permission and disclaimer included",
       "Permission to use, copy, modify, and distribute" in rman and "DISCLAIMS" in rman and "int rman" not in rman, rman)
allnot = open(os.path.join(rep, "NOTICES.txt")).read()
result("NOTICES.txt carries the disclaimer, not only copyright lines", "M.I.T. DISCLAIMS" in allnot)
result("an SPDX license ships its full pinned text", os.path.isfile(os.path.join(rep, "notices/licenses/BSD-2-Clause.txt")))
result("a ship file is copied whole", open(os.path.join(rep, "notices/ship/stage/COPYRIGHT")).read() == "COPYRIGHT text\n")

late = MIT_HPND + "/* Copyright (c) 2009 Later Author */\nint more;\n"
rep, info = report("a later copyright", [("sys/kern/late.c", late, "HPND-style(no SPDX)", "notice", "")])
result("a copyright after the leading block ships the whole file", not info["problems"]
       and "Later Author" in open(os.path.join(rep, "notices/files/sys/kern/late.c")).read(), info["problems"])

want("source bytes not files.tsv's", GOOD, "not the bytes files.tsv records",
     stage_over={"sys/kern/subr_rman.c": MIT_HPND.replace("DISCLAIMS", "disclaims").encode()})
want("a source file missing", GOOD, "sys/kern/b.c: missing", stage_over={"sys/kern/b.c": None})
want("a vetoed closure file", GOOD[:2] + [("sys/kern/x.c", BSD2, "BSD-2-Clause", "notice", "GPL header")], "vetoed")
want("a GPL-family file", [("sys/kern/g.c", BSD2, "GPL-2.0-only", "notice", "")], "GPL-2.0-only")
want("an SPDX license with no pinned text", [("sys/kern/z.c", BSD2.replace("BSD-2-Clause", "Zlib"), "Zlib", "notice", "")],
     "Zlib has no pinned full text")
want("Beerware without its body", [("sys/kern/nb.c", BSD2.replace("BSD-2-Clause", "Beerware"), "Beerware", "notice", "")],
     "Beerware has no pinned full text and its notice has no body")
want("a ship file altered", GOOD, "ship stage:COPYRIGHT: not the sha256", ship={"COPYRIGHT": ("COPYRIGHT text\n", "0" * 64)})
want("an unknown basis", [("sys/kern/u.c", BSD2, "BSD-2-Clause", "guess", "")], "basis guess")
w(os.path.join(TPL, "BSD-2-Clause.template.txt"), "altered\n")
want("a template not the pinned one", GOOD, "the template is not the pinned one")

print(f"{failures} failures (scratch: {T})")
shutil.rmtree(T) if not failures else None
sys.exit(1 if failures else 0)
