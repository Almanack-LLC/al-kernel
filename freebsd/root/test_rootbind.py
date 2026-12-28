#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Tests of the root binding (closure.bind_root_tar) and of the notices
# (notices.py), on small fixtures in a new temporary directory: a git tree
# with a data file, fake program bytes, tars made with mkroot.py, and a
# one-file closure. Each mutation must be rejected for its reason.
#
#   python3 -I test_rootbind.py
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import closure as cl  # noqa: E402

T = tempfile.mkdtemp(prefix="test-rootbind.")
failures = 0


def result(name, ok, detail=""):
    global failures
    failures += not ok
    print(("ok   " if ok else "FAIL ") + name + (f": {str(detail)[:160]}" if detail else ""))


def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def sha(b):
    return hashlib.sha256(b).hexdigest()


# A pinned source tree: one data file, committed.
SRC = os.path.join(T, "src")
w(os.path.join(SRC, "share/termcap/termcap"), "# termcap\nvt100|dec vt100:co#80:\n")
w(os.path.join(SRC, "lib/a.c"), "/*\n * Copyright (c) 2001 A. Author\n *\n * Redistribution and use in source and binary forms, with or without\n * modification, are permitted provided that the following conditions\n * are met:\n * 1. Redistributions of source code must retain the above copyright\n *    notice.\n */\nint a;\n")
git = lambda *a: subprocess.run(["git", "-C", SRC, *a], check=True, capture_output=True)
git("init", "-q")
git("-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "pin")

INIT, SH, SEED = b"\x7fELF init", b"\x7fELF sh", b"\x7fELF seed"
ELF_OF = {"init": sha(INIT), "sh": sha(SH), "reroot_seed": sha(SEED)}
DB = w(os.path.join(T, "regen/termcap.db"), b"db bytes")


def tar(name, files, links=(), extra_args=()):
    out = os.path.join(T, name + ".tar")
    args = []
    for path, data in files.items():
        args += ["--file", f"{path}:0444:{w(os.path.join(T, name, path.lstrip('/')), data)}"]
    for a, b in links:
        args += ["--link", f"{a}:{b}"]
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "mkroot.py"), out, "--mtime", "0", "--dir", "/dev:0555",
                    *args, *extra_args], check=True, capture_output=True)
    return out


GOOD = {"/sbin/init": INIT, "/bin/sh": SH, "/usr/share/misc/termcap": open(os.path.join(SRC, "share/termcap/termcap"), "rb").read(),
        "/usr/share/misc/termcap.db": b"db bytes"}
DATA = {"usr/share/misc/termcap": "share/termcap/termcap"}
GEN = {"usr/share/misc/termcap.db": DB}


def bind(name, files, want, data=DATA, gen=GEN, elf_of=ELF_OF, links=()):
    r = cl.bind_root_tar(tar(name, files, links), elf_of, SRC, data, gen, {"reroot_seed"})
    if want is None:
        ok = not r["problems"] and set(r["files"]) == {p.lstrip("/") for p in files}
        result("bind: " + name, ok, r["problems"] or "")
    else:
        hit = [p for p in r["problems"] if want in p]
        result("bind: " + name, bool(hit), hit[0] if hit else r["problems"])


bind("the real shape", GOOD, None)
r = cl.bind_root_tar(tar("kinds", GOOD), ELF_OF, SRC, DATA, GEN, {"reroot_seed"})
result("bind: each entry's kind and sha256", r["files"]["sbin/init"] == {"kind": "program", "program": "init", "sha256": sha(INIT)}
       and r["files"]["usr/share/misc/termcap"]["kind"] == "data" and r["files"]["usr/share/misc/termcap.db"]["kind"] == "generated",
       r["files"])
bind("a base program changed by a byte", {**GOOD, "/bin/sh": b"\x7fELF sH"}, "is none of the closure's programs")
bind("a base program missing", {k: v for k, v in GOOD.items() if k != "/bin/sh"}, "sh: a program of the closure the root does not ship")
bind("an undeclared extra file", {**GOOD, "/etc/motd": b"hi"}, "etc/motd")
bind("a data file altered", {**GOOD, "/usr/share/misc/termcap": b"# termcap\nvt100|dec vt100:co#81:\n"}, "not share/termcap/termcap of the source tree's commit")
bind("a data file missing", {k: v for k, v in GOOD.items() if k != "/usr/share/misc/termcap"}, "declared, and the root does not have it")
bind("a data file not in the commit", GOOD, "is not a file of the source tree's commit",
     data={"usr/share/misc/termcap": "share/termcap/termcap.local"})
bind("the generated db altered", {**GOOD, "/usr/share/misc/termcap.db": b"db bytez"}, "differs from the regenerated")
bind("the generated db missing", {k: v for k, v in GOOD.items() if k != "/usr/share/misc/termcap.db"}, "declared, and the root does not have it")
bind("a program in a data file's place", {**GOOD, "/usr/share/misc/termcap": INIT}, "not share/termcap/termcap")
r = cl.bind_root_tar(tar("link", GOOD, links=[("/sbin/halt", "/sbin/init")]), ELF_OF, SRC, DATA, GEN, {"reroot_seed"})
result("bind: a hard link to a program in the root", not r["problems"], r["problems"])
r = cl.bind_root_tar(tar("noembed", GOOD), ELF_OF, SRC, DATA, GEN, set())
result("bind: reroot_seed neither shipped nor embedded", any("reroot_seed" in p for p in r["problems"]), r["problems"])

# A file of this repository (kind "repo"): freebsd/root/pkg/fbsd-pkg, MIT by its notice.
REPO_TOP = os.path.realpath(os.path.join(HERE, "..", ".."))
FP = open(os.path.join(HERE, "pkg/fbsd-pkg"), "rb").read()
ALLOW = cl.load_allow(os.path.join(HERE, "spdx-allow.tsv"))
def rbind(name, files, repo, want):
    r = cl.bind_root_tar(tar(name, files), ELF_OF, SRC, DATA, GEN, {"reroot_seed"}, repo, ALLOW)
    if want is None:
        ok = not r["problems"] and r["files"].get("usr/bin/fbsd-pkg", {}).get("kind") == "repo" \
            and r["files"]["usr/bin/fbsd-pkg"]["license"] == "MIT"
        result("bind: " + name, ok, r["problems"] or r["files"].get("usr/bin/fbsd-pkg"))
    else:
        hit = [p for p in r["problems"] if want in p]
        result("bind: " + name, bool(hit), hit[0] if hit else r["problems"])
REPO = {"usr/bin/fbsd-pkg": "freebsd/root/pkg/fbsd-pkg"}
rbind("a repository file, MIT", {**GOOD, "/usr/bin/fbsd-pkg": FP}, REPO, None)
rbind("a repository file altered", {**GOOD, "/usr/bin/fbsd-pkg": FP + b"#"}, REPO, "differs from freebsd/root/pkg/fbsd-pkg")
rbind("a repository file outside freebsd/root", {**GOOD, "/usr/bin/fbsd-pkg": FP}, {"usr/bin/fbsd-pkg": "freebsd/root/../nsh/x"}, "is not a file of freebsd/root/")
rbind("a repository file missing from the root", GOOD, REPO, "declared, and the root does not have it")
# The license gate: closure.py in a scratch tree whose freebsd/root/ holds a GPL file.
import importlib.util, shutil
FAKE = os.path.join(T, "fake", "freebsd", "root"); os.makedirs(FAKE)
shutil.copy(os.path.join(HERE, "closure.py"), FAKE)
GPL = b"#!/bin/sh\n# SPDX-License-Identifier: GPL-2.0-only\n# Copyright (C) 2026 X\necho\n"
w(os.path.join(FAKE, "gpl.sh"), GPL)
spec = importlib.util.spec_from_file_location("closure_fake", os.path.join(FAKE, "closure.py"))
fcl = importlib.util.module_from_spec(spec); spec.loader.exec_module(fcl)
r = fcl.bind_root_tar(tar("gpl", {**GOOD, "/usr/bin/x": GPL}), ELF_OF, SRC, DATA, GEN, {"reroot_seed"}, {"usr/bin/x": "freebsd/root/gpl.sh"}, ALLOW)
hit = [p for p in r["problems"] if "GPL-2.0-only" in p]
result("bind: a repository file licensed GPL-2.0-only", bool(hit) and "usr/bin/x" not in r["files"], hit[0] if hit else r["problems"])

# The notices: a one-file closure of lib/a.c (BSD-2-Clause by its notice).
TPL = os.path.join(T, "templates")
w(os.path.join(TPL, "BSD-2-Clause.template.txt"), "<<var;name=\"copyright\";original=\"Copyright (c) <year> <owner>\";match=\".+\">>\nRedistribution and use ...\n")
PINS = w(os.path.join(T, "pins.tsv"), "# id\tblob\tsha256\nBSD-2-Clause\t-\t" + sha(open(os.path.join(TPL, "BSD-2-Clause.template.txt"), "rb").read()) + "\n")
RULES = w(os.path.join(T, "licenses.tsv"), "")


def closure_dir(name, lic="BSD-2-Clause(no SPDX)", path="lib/a.c", h=None, kind="src"):
    d = os.path.join(T, name)
    os.makedirs(d)
    p = os.path.join(T if kind == "generated" else SRC, path)
    data = open(p, "rb").read() if os.path.exists(p) else b""
    w(os.path.join(d, "closure.tsv"), "program\tkind\tlicense\tbasis\tsha256\tpath\torigin\n"
      f"sh\t{kind}\t{lic}\tnotice\t{h or sha(data)}\t{path}\t-\n")
    w(os.path.join(d, "summary.json"), json.dumps({"sh": {"vetoes": []}}))
    return d


def notices(name, want, data=(), **kw):
    d = closure_dir(name, **kw)
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "notices.py"), "--closure", d, "--src", SRC,
                        "--objtop", T, "--rules", RULES, "--templates", TPL, "--template-pins", PINS,
                        *sum((["--data", x] for x in data), [])], capture_output=True, text=True)
    s = json.load(open(os.path.join(d, "summary.json")))
    if want is None:
        n = s.get("notices", {})
        on_disk = {os.path.relpath(os.path.join(dp, f), d) for dp, _, fn in os.walk(d) for f in fn} - {"summary.json"}
        ok = r.returncode == 0 and not n.get("problems") and set(s.get("report_files", {})) == on_disk
        result("notices: " + name, ok, r.stdout + r.stderr)
        return d, s
    hit = [p for p in s.get("notices", {}).get("problems", []) if want in p]
    result("notices: " + name, r.returncode != 0 and bool(hit), hit[0] if hit else r.stdout + r.stderr)
    return d, s


d, s = notices("a file's own notice", None)
got = open(os.path.join(d, "notices/files/lib/a.c")).read()
result("notices: the shipped notice is the verbatim leading block", got.startswith("/*\n * Copyright (c) 2001 A. Author") and "int a;" not in got, got)
w(os.path.join(SRC, "lib/late.c"), open(os.path.join(SRC, "lib/a.c")).read() + "/* Copyright (c) 2009 Later Author */\nint b;\n")
d, s = notices("a later copyright line", None, path="lib/late.c")
result("notices: a copyright after the leading block ships the whole file",
       "Later Author" in open(os.path.join(d, "notices/files/lib/late.c")).read(), "")
# A generated file, shipped whole for its later copyright, does not say where it was built.
REAL = os.path.realpath(T)
gen = open(os.path.join(SRC, "lib/late.c")).read()
w(os.path.join(T, "lib/gen.c"), f'#line 2 "{REAL}/src/lib/a.y"\n#line 9 "{REAL}/lib/gen.c"\n' + gen)
d, s = notices("a generated file's #line directives", None, path="lib/gen.c", kind="generated")
got = open(os.path.join(d, "notices/files/obj/lib/gen.c")).read()
result("notices: they name /usr/src and /usr/obj", got == '#line 2 "/usr/src/lib/a.y"\n#line 9 "/usr/obj/lib/gen.c"\n' + gen, got)
w(os.path.join(T, "lib/leak.c"), f'char *s = "{REAL}/src";\n' + gen)
notices("a notice that names the build directory", "names the build directory", path="lib/leak.c", kind="generated")
notices("source bytes not the closure's", "not the bytes closure.tsv records", h="0" * 64)
notices("a source file missing", "missing", path="lib/b.c")
notices("a GPL-family file", "GPL", lic="GPL-family(no SPDX)")
notices("an SPDX license with no pinned text", "has no pinned full text", lic="Zlib")
notices("a no-template license without its body", "has no pinned full text and its notice has no body", lic="RSA-MD")
d, s = notices("an SPDX license's full text", None, lic="BSD-2-Clause")
lt = open(os.path.join(d, "notices/licenses/BSD-2-Clause.txt")).read()
result("notices: the template rendered with its original text", lt.startswith("Copyright (c) <year> <owner>\n") and "<<" not in lt, lt)
w(os.path.join(TPL, "BSD-2-Clause.template.txt"), "altered\n")
notices("a template not the pinned one", "the template is not the pinned one", lic="BSD-2-Clause")
notices("a data file without a notice", "share/termcap/termcap: UNREVIEWED", data=["share/termcap/termcap"])
print(f"{failures} failures (scratch: {T})")
shutil.rmtree(T) if not failures else None
sys.exit(1 if failures else 0)
