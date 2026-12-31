#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# compare.py on a small base.txz: which differences it lets pass, and which not.

import io
import os
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LIST = '.if ${MK_GAMES} == no\nOLD_FILES+=usr/bin/chess\n.endif\n.if ${MK_MAIL} == no\nOLD_FILES+=usr/bin/post\n.endif\n'
BASE = {"etc/master.passwd": "root::0:0::0:0:x:/:/bin/sh\n", "etc/group": "wheel:*:0:\n", "bin/sh": "x", "usr/bin/chess": "x", "usr/bin/post": "x",
        "usr/share/man/man1/sh.1.gz": "x", "bin/odd": "x", "bin/left": "x"}
SAME = ("etc/master.passwd", "etc/group", "bin/sh", "usr/bin/post", "usr/share/man/man1/sh.1")
ROWS = "missing\tbin/odd\tnot wanted\nextra\tbin/new\tours\n"


def run(files, rows=ROWS, modes={}):
    with tempfile.TemporaryDirectory() as d:
        p = lambda n: os.path.join(d, n)
        with tarfile.open(p("base"), "w:xz") as t:
            for n, text in BASE.items():
                m = tarfile.TarInfo("./" + n)
                m.size, m.mode, m.uname, m.gname = len(text), 0o644, "root", "wheel"
                t.addfile(m, io.BytesIO(text.encode()))
        os.makedirs(p("src/tools/build/mk"))
        for n, text in {"src/tools/build/mk/OptionalObsoleteFiles.inc": LIST, "conf": "WITHOUT_GAMES=\n", "leave": "bin/left\tits license\n", "rows": rows,
                        "manifest": "#mtree\n. type=dir mode=755 uid=0 gid=0\n" + "".join(f"./{n} type=file mode={modes.get(n, '644')} uid=0 gid=0\n" for n in files)}.items():
            with open(p(n), "w") as f:
                f.write(text)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "compare.py"), "--base", p("base"), "--manifest", p("manifest"), "--src", p("src"), "--conf", p("conf"),
                            "--leave-out", p("leave"), "--reasons", p("rows"), "--out", p("out")], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr


NEW = SAME + ("bin/new",)
CASES = [
    ("every difference has its reason", (NEW,), 0, "0 without a reason"),
    ("a missing file", (tuple(n for n in NEW if n != "bin/sh"),), 1, "missing bin/sh"),
    ("missing by an option that src.conf does not set", (tuple(n for n in NEW if n != "usr/bin/post"),), 1, "missing usr/bin/post"),
    ("one file too many", (NEW + ("bin/stray",),), 1, "extra bin/stray"),
    ("another mode", (NEW, ROWS, {"bin/sh": "4755"}), 1, "changed bin/sh"),
    ("a row without a difference", (NEW, ROWS + "missing\tbin/gone\told\n"), 1, "no difference for the row: missing bin/gone"),
]


def main():
    failed = 0
    for name, args, code, text in CASES:
        got, out = run(*args)
        ok = got == code and text in out
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": exit {got}, {out}"))
        failed += not ok
    print("PASS" if not failed else f"FAIL: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
