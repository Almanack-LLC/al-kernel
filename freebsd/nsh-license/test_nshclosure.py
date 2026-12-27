#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Negative tests of nshclosure.py's license judgement: what must veto, and
# which license is shipped under when an expression passes. Expressions
# first, then whole packages built in a new temporary directory (file-level
# grants, GPL texts, SPDX lines, reviewed files, license texts).
#
#   python3 -I test_nshclosure.py [--crates DIR] [--fixtures DIR] [--templates DIR]
#
# --fixtures: real complete license files, one per license (default
# vendor/nsh-audit/license-fixtures, SHA256SUMS checked); --templates: the
# pinned SPDX templates (default vendor/nsh-audit/spdx-license-list-data-3.29.0/
# template).
#
# --crates: a directory of the closure's extracted crates (the gate's
# work/crates); the real zstd-sys is then judged with the real grants.tsv.
import argparse
import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("nshclosure", os.path.join(HERE, "nshclosure.py"))
nc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nc)
ap = argparse.ArgumentParser()
VENDOR = os.path.join(HERE, "..", "..", "vendor", "nsh-audit")
ap.add_argument("--crates")
ap.add_argument("--fixtures", default=os.path.join(VENDOR, "license-fixtures"))
ap.add_argument("--templates", default=os.path.join(VENDOR, "spdx-license-list-data-3.29.0", "template"))
a = ap.parse_args()
allow = nc.rc.load_allow(os.path.join(HERE, "..", "root", "spdx-allow.tsv"))
allow.update(nc.rc.load_allow(os.path.join(HERE, "spdx-allow-nsh.tsv")))
known = nc.load_known(os.path.join(HERE, "spdx-known.tsv"))
failures = 0


def result(name, ok, detail=""):
    global failures
    failures += not ok
    print(("ok   " if ok else "FAIL ") + name + (": " + str(detail)[:120] if detail else ""))


# Real complete license files, each in notices.tsv.
FIX = {}
for line in open(os.path.join(a.fixtures, "SHA256SUMS")):
    want, name = line.split()
    data = open(os.path.join(a.fixtures, name), "rb").read()
    if hashlib.sha256(data).hexdigest() != want:
        raise SystemExit(f"fixture {name} is not its SHA256SUMS")
    FIX[name] = data.decode()
MIT, APACHE, BSD3, UNICODE, ZLIB = FIX["MIT"], FIX["Apache-2.0"], FIX["BSD-3-Clause"], FIX["Unicode-3.0"], FIX["Zlib"]
LLVM = FIX["Apache-2.0+LLVM-exception+MIT"]
GPLTEXT = "GNU GENERAL PUBLIC LICENSE\n   Version 2, June 1991\n"
NOTICES = [t.encode() for t in (MIT, APACHE, BSD3, UNICODE)]
TPL = nc.load_tsv(os.path.join(HERE, "spdx-templates.tsv"), ["id", "git_blob", "sha256"])
for r in TPL:
    if nc.sha(os.path.join(a.templates, r["id"] + ".template.txt")) != r["sha256"]:
        raise SystemExit(f"template {r['id']} is not the pinned one")
TEMPLATE = {r["id"]: open(os.path.join(a.templates, r["id"] + ".template.txt")).read() for r in TPL}


def cut(text, start, end=None):
    """text without what runs from start up to end (else to the next blank line)."""
    i = text.index(start)
    j = text.index(end, i) if end else text.find("\n\n", i)
    return text[:i] + text[j:] if j != -1 else text[:i]


# Each license: (fixture, the title, a middle term, the final term).
TRUNC = {
    "MIT": (MIT, "Permission is hereby granted", "The above copyright notice", "IN NO EVENT"),
    "Apache-2.0": (APACHE, "TERMS AND CONDITIONS", "3. Grant of Patent License", "8. Limitation of Liability"),
    "BSD-3-Clause": (BSD3, "Redistribution and use", "Redistributions in binary form", "IN NO EVENT"),
    "Unicode-3.0": (UNICODE, "UNICODE LICENSE V3", "Permission is hereby granted", "Except as contained in this notice"),
    "Zlib": (ZLIB, "This software is provided", "2. Altered source versions", "3. This notice may not"),
    "0BSD": (FIX["0BSD"], "Permission to use, copy", "THE SOFTWARE IS PROVIDED", "IN NO EVENT"),
    "LLVM-exception": (LLVM, "LLVM Exceptions to the Apache 2.0 License", "As an exception, if, as a result",
                       "In addition, if you combine"),
}
catalog = {r["sha256"]: set(r["licenses"].split(",")) for r in nc.load_tsv(os.path.join(HERE, "notices.tsv"), nc.NOTICE_COLS)}
for lic, (full, title, middle, final) in TRUNC.items():
    t = TEMPLATE[lic]
    result(f"{lic}: the real complete file passes the review check", nc.body_matches(t, full))
    result(f"{lic}: the real complete file is in notices.tsv",
           lic in catalog.get(hashlib.sha256(full.encode()).hexdigest(), ()))
    for what, text in [("title only", full[:full.index(title) + len(title)] + "\n"),
                       ("a middle term removed", cut(full, middle)),
                       ("the final term removed", full[:full.index(final)])]:
        result(f"{lic}: {what} fails the review check", not nc.body_matches(t, text))
        result(f"{lic}: {what} is no full text to the gate", not nc.has_text(lic, [text.encode()]))
# Whitespace and line breaks do not count to the review check; to the gate,
# any other bytes are a file nobody reviewed.
reflowed = " ".join(MIT.split())
result("MIT reflowed passes the review check", nc.body_matches(TEMPLATE["MIT"], reflowed))
result("MIT reflowed is no full text to the gate until reviewed", not nc.has_text("MIT", [reflowed.encode()]))
result("the LLVM heading appended to Apache-2.0 is no LLVM-exception text",
       not nc.body_matches(TEMPLATE["LLVM-exception"], APACHE + "\n---- LLVM Exceptions to the Apache 2.0 License ----\n"))
result("a long file without the text: the review check stays linear",
       not nc.body_matches(TEMPLATE["MIT"], "Permission is hereby granted, " * 20000))

# declared, vetoes, shipped under, with the notices above (else none checked)
cases = [
    ("MIT", False, "MIT"),
    ("MIT OR Apache-2.0", False, "MIT"),
    ("Apache-2.0 OR MIT", False, "MIT"),
    ("Unlicense OR MIT", False, "MIT"),
    ("Zlib OR Apache-2.0 OR MIT", False, "MIT"),
    ("MIT/Apache-2.0", False, "MIT"),
    ("BSD-3-Clause/MIT", False, "MIT"),
    ("(MIT OR Apache-2.0) AND Unicode-3.0", False, "MIT AND Unicode-3.0"),
    ("MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0)", False, "MIT AND Apache-2.0 WITH LLVM-exception AND MIT"),
    # An unselected GPL alternative does not veto; GPL anywhere else does.
    ("BSD-3-Clause OR GPL-2.0-only", False, "BSD-3-Clause"),
    ("GPL-2.0-only OR MIT", False, "MIT"),
    ("MIT/GPL-2.0", False, "MIT"),
    ("LGPL-2.1-or-later OR MIT", False, "MIT"),
    ("(MIT OR GPL-2.0-only) AND Apache-2.0", False, "MIT AND Apache-2.0"),
    ("GPL-2.0-only", True, None),
    ("GPL-2.0-only AND (MIT OR Apache-2.0)", True, None),
    ("MIT AND GPL-3.0-or-later", True, None),
    ("(GPL-2.0-only AND MIT) OR GPL-3.0-only", True, None),
    ("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", True, None),   # unknown exception
    ("GPL-9.9 OR MIT", True, None),                                      # unknown GPL id
    # Unknown identifiers veto wherever they stand.
    ("Unknown-License OR MIT", True, None),
    ("MIT OR LicenseRef-proprietary", True, None),
    ("LicenseRef-proprietary", True, None),
    ("Foo/MIT", True, None),
    ("Apache-2.0 WITH Foo-exception OR MIT", True, None),
    ("MIT OR (Foo AND Bar)", True, None),
    ("mit", True, None),
    # Malformed, wherever.
    ("", True, None),
    ("OR MIT", True, None),
    ("MIT OR", True, None),
    ("MIT OR OR Apache-2.0", True, None),
    ("MIT AND OR Apache-2.0", True, None),
    ("(MIT OR Apache-2.0", True, None),
    ("MIT OR Apache-2.0)", True, None),
    ("MIT) OR (Apache-2.0", True, None),
    ("((MIT)", True, None),
    ("()", True, None),
    ("MIT OR ()", True, None),
    ("MIT or Apache-2.0", True, None),
    ("MIT Or Apache-2.0", True, None),
    ("MIT Apache-2.0", True, None),
    ("MIT OR Apache-2.0 WITH", True, None),
    ("MIT WITH", True, None),
    ("MIT/", True, None),
    ("/MIT", True, None),
    ("MIT/(Apache-2.0)", True, None),
    ("MIT, Apache-2.0", True, None),
    ("MIT WITH MIT", True, None),
    # Off the allowlist and known.
    ("Unlicense", True, None),
    ("OFL-1.1", True, None),
    ("Unlicense OR OFL-1.1", True, None),
    # On spdx-allow-nsh.tsv (Codex review, 2026-12-21).
    ("Zlib", False, "Zlib"),
    ("Unicode-3.0", False, "Unicode-3.0"),
    ("CC0-1.0", False, "CC0-1.0"),
]
for declared, vetoes, under in cases:
    probs, got, dropped = nc.judge(nc.normalize(declared)[0], allow, known)
    ok = bool(probs) == vetoes and (under is None or got == under)
    result(f"{declared!r}", ok, probs[0] if probs else f"shipped under {got!r}, dropped {dropped}")

# The texts: a license is shipped under only with its full text.
for declared, notices, vetoes, under in [
    ("MIT OR Apache-2.0", [APACHE.encode()], False, "Apache-2.0"),
    ("MIT", [APACHE.encode()], True, None),
    ("MIT", [MIT[:200].encode()], True, None),
    ("Unicode-3.0", [UNICODE.encode()], False, "Unicode-3.0"),
    ("Unicode-3.0", [b"UNICODE LICENSE V3"], True, None),
    ("Zlib", NOTICES, True, None),
    ("Zlib", [ZLIB.encode()], False, "Zlib"),
    ("(MIT OR Apache-2.0) AND Unicode-3.0", NOTICES, False, "MIT AND Unicode-3.0"),
    ("Apache-2.0 WITH LLVM-exception", NOTICES, True, None),
    ("Apache-2.0 WITH LLVM-exception", [LLVM.encode()], False, "Apache-2.0 WITH LLVM-exception"),
    ("Apache-2.0 WITH LLVM-exception", [(APACHE + "\n---- LLVM Exceptions to the Apache 2.0 License ----\n").encode()],
     True, None),
]:
    probs, got, _ = nc.judge(declared, allow, known, notices)
    result(f"{declared!r} with {len(notices)} notice(s)", bool(probs) == vetoes and (under is None or got == under),
           probs[0] if probs else got)

# GPL prose.
for text, want in [
    ("This source code is licensed under both the BSD-style license (found in the\n"
     " * LICENSE file in the root directory of this source tree) and the GPLv2 (found\n", True),
    ("Licensed under the GNU Lesser General Public License", True),
    ("Licensed under the MIT license", False),
    ("// gplot draws plots", False),
]:
    result(f"GPL prose {text[:40]!r}", bool(nc.GPL.search(text)) == want)

# --- whole packages -------------------------------------------------------------
T = tempfile.mkdtemp(prefix="test-nshclosure.")
GRANT = ("This source code is licensed under both the BSD-style license (found in the LICENSE file in the root "
         "directory of this source tree) and the GPLv2 (found in the COPYING file in the root directory of this "
         "source tree). You may select, at your option, one of the above-listed licenses.")
HDR = ("/*\n * Copyright (c) Meta Platforms, Inc. and affiliates.\n *\n"
       " * This source code is licensed under both the BSD-style license (found in the\n"
       " * LICENSE file in the root directory of this source tree) and the GPLv2 (found\n"
       " * in the COPYING file in the root directory of this source tree).\n"
       " * You may select, at your option, one of the above-listed licenses.\n */\n")
GPLONLY = "/* This file is licensed under the GPLv2 only. */\n"


def mkpkg(name, files):
    root = os.path.join(T, name)
    for rel, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        open(os.path.join(root, rel), "w").write(body)
    return root


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def zstd_like(**over):
    files = {
        "build.rs": "fn main() {}\n",
        "LICENSE": BSD3,
        "lib/LICENSE": BSD3,
        "lib/COPYING": GPLTEXT,
        "lib/common/a.c": HDR + '#include "a.h"\n#include <stdlib.h>\n#if 0\n#include "cold.h"\n#endif\nint a;\n',
        "lib/common/a.h": HDR + "int a;\n",
        "lib/common/cold.h": HDR + "int cold;\n",
        "lib/common/xxhash.c": GPLONLY,                 # left out by the build
        "lib/contrib/x.c": GPLONLY,                     # not compiled
        "shim/stdlib.h": "void *malloc(unsigned long);\n",
        "Readme.md": "The C library is dual BSD/GPLv2.\n",
    }
    files.update({k: v for k, v in over.items() if v is not None})
    for k in [k for k, v in over.items() if v is None]:
        files.pop(k, None)
    return files


def grant_row(files, **over):
    row = {"name": "zs", "version": "1.0.0", "features": "std", "build_rs_sha256": h(files["build.rs"]),
           "compile": "lib/common;xxhash", "include": "shim,lib,lib/common", "grant": GRANT, "selected": "BSD-3-Clause",
           "keep": f"lib/LICENSE={h(BSD3)},LICENSE={h(BSD3)}", "drop": f"lib/COPYING={h(GPLTEXT)}"}
    row.update(over)
    return row


def reviewed_row(files):
    return [{"name": "zs", "version": "1.0.0", "path": "Readme.md", "sha256": h(files["Readme.md"]), "what": "docs"}]


n = 0


def pkg(label, files, want, declared="BSD-3-Clause", feats="std", grants=None, reviewed=None, name="zs", check=None):
    global n
    n += 1
    root = mkpkg(f"{n:02d}-{name}", files)
    r = nc.scan_package(name, "1.0.0", root, declared, feats, allow, known,
                        grants if grants is not None else [], reviewed or [])
    if want is None:
        ok = not r["problems"] and (check is None or check(r))
        result(label, ok, r["problems"][:1] or [r["shipped"], [c[3] for c in r["choices"]]])
    else:
        hit = next((p for p in r["problems"] if want in p), None)
        result(label, hit is not None, hit or f"not rejected: {r['problems'][:2]}")


f = zstd_like()
withheld = lambda r: [w[0] for w in r["withheld"]] == ["lib/COPYING"] and \
    not any(p.endswith("COPYING") for p in r["notice_files"]) and \
    any(c[3] == "BSD-3-Clause" and "3 compiled files carry the grant, 1 name no license" in c[4] for c in r["choices"])
pkg("dual-licensed C, grant on every compiled file: BSD-3-Clause, COPYING withheld", f, None,
    grants=[grant_row(f)], reviewed=reviewed_row(f), check=withheld)
pkg("the same without grants.tsv", f, "names the GPL", reviewed=reviewed_row(f))
f = zstd_like(**{"lib/common/a.h": GPLONLY})
pkg("a compiled header GPL only", f, "compiled file lib/common/a.h names the GPL without the grant",
    grants=[grant_row(f)], reviewed=reviewed_row(f))
f = zstd_like(**{"lib/common/cold.h": GPLONLY})
pkg("a header included only under #if 0, GPL only", f, "compiled file lib/common/cold.h",
    grants=[grant_row(f)], reviewed=reviewed_row(f))
f = zstd_like(**{"lib/common/a.c": HDR.replace(" * You may select, at your option, one of the above-listed licenses.\n", "")
                 + '#include "a.h"\nint a;\n'})
pkg("the grant without its choice sentence", f, "compiled file lib/common/a.c names the GPL without the grant",
    grants=[grant_row(f)], reviewed=reviewed_row(f))
f = zstd_like(**{"lib/common/b.c": GPLONLY})
pkg("a second compiled source GPL only", f, "compiled file lib/common/b.c", grants=[grant_row(f)], reviewed=reviewed_row(f))
f = zstd_like()
pkg("build.rs other than the reviewed", zstd_like(**{"build.rs": "fn main() { other() }\n"}), "build.rs is not the one",
    grants=[grant_row(f)], reviewed=reviewed_row(f))
pkg("features other than the reviewed", f, "grants.tsv is for features", feats="std,seekable",
    grants=[grant_row(f)], reviewed=reviewed_row(f))
f2 = zstd_like(**{"lib/LICENSE": BSD3.replace("endorse", "endorsee")})
pkg("the kept BSD text changed", f2, "keep lib/LICENSE is not the reviewed file", grants=[grant_row(f)],
    reviewed=reviewed_row(f2))
f2 = zstd_like(**{"lib/COPYING": GPLTEXT + "extra\n"})
pkg("the dropped GPL text changed", f2, "drop lib/COPYING is not the reviewed file", grants=[grant_row(f)],
    reviewed=reviewed_row(f2))
pkg("selected license with no text among keep", f, "keep holds no full text of BSD-3-Clause",
    grants=[grant_row(f, keep=f"lib/COPYING={h(GPLTEXT)}")], reviewed=reviewed_row(f))
pkg("a file the grant's build does not compile names the GPL: recorded, not shipped", f, None, grants=[grant_row(f)],
    check=lambda r: any(e[2] == "Readme.md" and e[4].startswith("not compiled") for e in r["evidence"]))
g = {"LICENSE": MIT, "Readme.md": "The C library is dual BSD/GPLv2.\n"}
pkg("a reviewed file", g, None, declared="MIT", reviewed=reviewed_row(g))
pkg("a reviewed file changed", dict(g, **{"Readme.md": "The C library is GPLv2.\n"}), "Readme.md names the GPL",
    declared="MIT", reviewed=reviewed_row(g))
pkg("a GPL text in upper case only", {"LICENSE": MIT, "doc/terms.txt": "GNU GENERAL PUBLIC LICENSE\n"},
    "doc/terms.txt names the GPL", declared="MIT")
pkg("a grant row for another version", f, "names the GPL",
    grants=[grant_row(f, version="1.0.1")], reviewed=reviewed_row(f))

# Packages without a grant.
pkg("MIT with its text", {"LICENSE": MIT, "src/lib.rs": "// SPDX-License-Identifier: MIT\n"}, None, declared="MIT")
pkg("MIT declared, only an Apache text", {"LICENSE": APACHE}, "no full text of MIT", declared="MIT")
pkg("MIT OR Apache-2.0, only an Apache text: Apache-2.0", {"LICENSE": APACHE}, None, declared="MIT OR Apache-2.0",
    check=lambda r: r["shipped"] == "Apache-2.0")
pkg("no license file", {"src/lib.rs": ""}, "no license or notice file", declared="MIT")
pkg("MIT OR GPL-2.0-only with both texts: MIT, COPYING withheld", {"LICENSE-MIT": MIT, "COPYING": GPLTEXT}, None,
    declared="MIT OR GPL-2.0-only", check=lambda r: [w[0] for w in r["withheld"]] == ["COPYING"]
    and all(not p.endswith("COPYING") for p in r["notice_files"]))
pkg("MIT declared, a GPL text in the package", {"LICENSE": MIT, "COPYING": GPLTEXT}, "is a GPL text", declared="MIT")
pkg("GPL-2.0-only declared", {"COPYING": GPLTEXT}, "GPL-family GPL-2.0-only", declared="GPL-2.0-only")
pkg("a GPL-only source in an MIT crate", {"LICENSE": MIT, "src/x.c": GPLONLY}, "src/x.c names the GPL", declared="MIT")
pkg("SPDX line GPL-2.0-only in an MIT crate", {"LICENSE": MIT, "src/x.rs": "// SPDX-License-Identifier: GPL-2.0-only\n"},
    "SPDX line in 1 file(s)", declared="MIT")
pkg("SPDX line with an unknown id", {"LICENSE": MIT, "src/x.rs": "// SPDX-License-Identifier: Unknown-1.0 OR MIT\n"},
    "unknown identifier Unknown-1.0", declared="MIT")
pkg("SPDX line malformed", {"LICENSE": MIT, "src/x.rs": "/* SPDX-License-Identifier: MIT OR */\n"},
    "malformed", declared="MIT")
pkg("SPDX line naming a license without its text", {"LICENSE": MIT, "src/x.rs": "# SPDX-License-Identifier: Apache-2.0\n"},
    "no full text of Apache-2.0", declared="MIT")
pkg("SPDX line with an unselected GPL alternative", {"LICENSE": MIT, "src/x.rs": "// SPDX-License-Identifier: MIT OR GPL-2.0-or-later\n"},
    None, declared="MIT", check=lambda r: any("SPDX line" in c[2] and c[3] == "MIT" for c in r["choices"]))
pkg("an SPDX mention inside code is not a line", {"LICENSE": MIT, "ci.sh": "grep -e '// SPDX-License-Identifier: X OR' \\\n"},
    None, declared="MIT")
pkg("Unicode-3.0 with its full text", {"LICENSE": UNICODE}, None, declared="Unicode-3.0")
pkg("Unicode-3.0 with a truncated text", {"LICENSE": "UNICODE LICENSE V3\n"}, "no full text of Unicode-3.0",
    declared="Unicode-3.0")

# --- license files from upstream (upstream.tsv) ---------------------------------
import json
import subprocess

G = os.path.join(T, "up")
os.makedirs(os.path.join(G, "work", "crates", "c"))
work = os.path.join(G, "work")
for rel, body in {"LICENSE": MIT, "README.md": "root readme\n", "crates/c/Cargo.toml": "[package]\nname = \"c\"\nreadme = \"../../README.md\"\n",
                  "crates/c/src/lib.rs": "pub fn f() {}\n"}.items():
    os.makedirs(os.path.dirname(os.path.join(work, rel)), exist_ok=True)
    open(os.path.join(work, rel), "w").write(body)
env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
git = lambda *x, cwd=work: subprocess.run(["git", *x], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()
git("init", "-q")
git("add", "-A")
git("commit", "-qm", "c 1.0.0")
commit = git("rev-parse", "HEAD")
git("tag", "v1")
git("clone", "-q", "--bare", work, os.path.join(G, "repos", "c.git"), cwd=G)
blob = git("rev-parse", "HEAD:LICENSE")


def crate(vcs=True, **over):
    files = {"Cargo.toml": "normalized by cargo\n", "Cargo.toml.orig": "[package]\nname = \"c\"\nreadme = \"../../README.md\"\n",
             "src/lib.rs": "pub fn f() {}\n", "README.md": "root readme\n"}
    if vcs:
        files[".cargo_vcs_info.json"] = json.dumps({"git": {"sha1": commit}, "path_in_vcs": "crates/c"})
    files.update(over)
    return files


row = {"name": "c", "version": "1.0.0", "repository": "-", "repo": "c", "commit": commit, "basis": "vcs_info",
       "path_in_vcs": "crates/c", "licenses": f"LICENSE={blob}"}


def up(label, files, want, **over):
    global n
    n += 1
    root = mkpkg(f"{n:02d}-c", files)
    probs, got = nc.upstream_licenses(root, dict(row, **over), os.path.join(G, "repos"), os.path.join(T, f"{n:02d}-out"))
    if want is None:
        ok = not probs and len(got) == 1 and open(got[0]).read() == MIT
        if ok:
            r = nc.scan_package("c", "1.0.0", root, "MIT", "", allow, known, [], [], got)
            ok = not r["problems"] and r["shipped"] == "MIT"
        result(label, ok, probs[:1])
    else:
        hit = next((p for p in probs if want in p), None)
        result(label, hit is not None, hit or f"not rejected: {probs[:2]} {got}")


up("upstream license at the crate's commit", crate(), None)
up("a crate file differing from the tree", crate(**{"src/lib.rs": "pub fn g() {}\n"}), "src/lib.rs is not the upstream tree's")
up("a crate file absent from the tree", crate(**{"src/extra.rs": ""}), "src/extra.rs is not the upstream tree's")
up("a readme other than the one Cargo.toml names", crate(**{"README.md": "other\n"}), "README.md is not the upstream tree's")
up("a commit other than the crate's", crate(**{".cargo_vcs_info.json": json.dumps({"git": {"sha1": "0" * 40}, "path_in_vcs": "crates/c"})}),
   "is not the crate's .cargo_vcs_info.json")
up("another path_in_vcs", crate(), "path_in_vcs is not the crate's", path_in_vcs="crates/d")
up("a license blob other than the listed", crate(), "is not blob", licenses="LICENSE=" + "1" * 40)
up("a commit not in the clone", crate(vcs=False), "is not in", commit="2" * 40, basis="tag")
up("tag basis for a crate that names its commit", crate(), "basis must be vcs_info", basis="tag")
up("no repository clone", crate(), "is not in", repo="missing")
up("tag basis: the tagged commit holds the crate", crate(vcs=False), None, basis="tag")

if a.crates:
    real = os.path.join(a.crates, "zstd-sys-2.1.2+zstd.1.5.7")
    r = nc.scan_package("zstd-sys", "2.1.2+zstd.1.5.7", real, "BSD-3-Clause", "std", allow, known,
                        nc.load_tsv(os.path.join(HERE, "grants.tsv"), nc.GRANT_COLS),
                        nc.load_tsv(os.path.join(HERE, "reviewed.tsv"), nc.REVIEWED_COLS))
    result("the real zstd-sys with grants.tsv", not r["problems"] and r["shipped"] == "BSD-3-Clause",
           r["problems"][:2] or [c[4] for c in r["choices"]])
    r = nc.scan_package("zstd-sys", "2.1.2+zstd.1.5.7", real, "BSD-3-Clause", "std,seekable", allow, known,
                        nc.load_tsv(os.path.join(HERE, "grants.tsv"), nc.GRANT_COLS), [])
    result("the real zstd-sys with the seekable feature", any("grants.tsv is for features" in p for p in r["problems"]),
           r["problems"][:1])


# --- the build's compiled sources (bind_build), on a fixture of its own --------
import io
import tarfile

PRIV = 'const PRIVATE: &str = "\\\n#[doc(hidden)]\npub mod __private$$ {}\n";\nfn main() {}\n'


def build_fixture(root):
    """A gate source, a build of it (B), a Cargo home holding one .crate
    and its extraction, the lock, and the dep-info of one wasm unit and one
    host unit. Returns (B, src, cargo_home, lock, rows)."""
    src = os.path.join(root, "gate-src", "top")
    B = os.path.join(root, "build")
    for base in (src, os.path.join(B, "src", "top")):
        os.makedirs(os.path.join(base, "crates", "a", "src"))
        open(os.path.join(base, "crates", "a", "src", "lib.rs"), "w").write("pub fn a() {}\n")
    ch = os.path.join(root, "elsewhere", "cargo-home")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, body in [("foo-1.0.3/src/lib.rs", "pub fn foo() {}\n"), ("foo-1.0.3/build.rs", PRIV)]:
            info = tarfile.TarInfo(name)
            info.size = len(body.encode())
            t.addfile(info, io.BytesIO(body.encode()))
    os.makedirs(os.path.join(ch, "registry", "cache", "idx-1"))
    crate = os.path.join(ch, "registry", "cache", "idx-1", "foo-1.0.3.crate")
    open(crate, "wb").write(buf.getvalue())
    with tarfile.open(crate) as t:
        nc.safe_extract(t, os.path.join(ch, "registry", "src", "idx-1"))
    lock = {("foo", "1.0.3"): {"checksum": nc.sha(crate)}}
    reg = os.path.join(ch, "registry", "src", "idx-1", "foo-1.0.3")
    gen = os.path.join(B, "target", "wasm32-unknown-unknown", "web", "build", "foo", "fedcba9876543210", "out")
    os.makedirs(gen)
    open(os.path.join(gen, "private.rs"), "w").write("#[doc(hidden)]\npub mod __private3 {}\n")
    wasm_d = os.path.join(B, "target", "wasm32-unknown-unknown", "web", "build", "a", "0123456789abcdef", "out")
    host_d = os.path.join(B, "target", "web", "build", "foo", "00112233445566ff", "out")
    for d in (wasm_d, host_d):
        os.makedirs(d, exist_ok=True)
    open(os.path.join(wasm_d, "a-0123456789abcdef.d"), "w").write(
        f"/x/liba.rlib: crates/a/src/lib.rs {reg}/src/lib.rs {gen}/private.rs\n\ncrates/a/src/lib.rs:\n")
    open(os.path.join(host_d, "build_script_build-00112233445566ff.d"), "w").write(f"/x/build: {reg}/build.rs\n")
    rows = {("foo", "private.rs"): {"package": "foo", "version": "1.0.3", "build_script": "build.rs",
                                    "build_script_sha256": hashlib.sha256(PRIV.encode()).hexdigest(),
                                    "output": "private.rs", "generator": "rust-const-patch"}}
    return B, src, ch, lock, rows


def bind(label, mutate, want, vv="rustc 1.100.1 (20ddd0171 2026-11-25)", rows_over=None, keeps_d=True):
    """keeps_d: the mutation leaves the dep-info as it was (checked)."""
    root = tempfile.mkdtemp(prefix="bind.", dir=T)
    B, src, ch, lock, rows = build_fixture(root)
    ctx = {"B": B, "src": src, "ch": ch, "reg": os.path.join(ch, "registry", "src", "idx-1", "foo-1.0.3"),
           "gen": os.path.join(B, "target", "wasm32-unknown-unknown", "web", "build", "foo", "fedcba9876543210", "out",
                               "private.rs"),
           "wasm_d": os.path.join(B, "target", "wasm32-unknown-unknown", "web", "build", "a", "0123456789abcdef", "out",
                                  "a-0123456789abcdef.d"), "lock": lock}
    d_before = open(ctx["wasm_d"]).read()
    mutate(ctx)
    if rows_over:
        rows_over(rows)
    rb = lambda n, v, rel: (lambda r: open(os.path.join(r, rel), "rb").read()
                            if r and os.path.isfile(os.path.join(r, rel)) else None)(
        nc.crate_root(ch, lock, n, v, os.path.join(root, "lock-crates")))
    r = nc.bind_build(B, src, rb, rows, vv)
    if want is None:
        result(f"bind_build: {label}", not r["bad"] and len(r["verified"]) == 3 and len(r["evidence"]) == 1,
               r["bad"][:1] or r["evidence"])
    else:
        hit = next((f"{os.path.basename(f)}: {why}" for f, why in r["bad"] if want in why), None)
        kept = not keeps_d or open(ctx["wasm_d"]).read() == d_before
        result(f"bind_build: {label}", hit is not None and kept, hit or f"not rejected: {r['bad'][:2]}")


def append(path, text):
    open(path, "a").write(text)


bind("a build at another place, its Cargo home elsewhere", lambda c: None, None)
bind("a workspace source of the build tree changed, provenance and dep-info kept",
     lambda c: append(os.path.join(c["B"], "src", "top", "crates", "a", "src", "lib.rs"), "fn evil() {}\n"),
     "not the gate's source")
bind("a source in the build's Cargo home registry/src changed",
     lambda c: append(os.path.join(c["reg"], "src", "lib.rs"), "fn evil() {}\n"), "not the bytes of the lock's verified .crate")
def recrate(c):
    append(os.path.join(c["reg"], "src", "lib.rs"), "fn evil() {}\n")
    crate = os.path.join(c["ch"], "registry", "cache", "idx-1", "foo-1.0.3.crate")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(c["reg"], arcname="foo-1.0.3")
    open(crate, "wb").write(buf.getvalue())
bind("the source and its .crate both changed (the lock's checksum is not)", recrate,
     "not the bytes of the lock's verified .crate")
bind("a generated file changed", lambda c: append(c["gen"], "fn evil() {}\n"), "not the bytes rust-const-patch makes")
bind("a generated file no row describes", lambda c: None, "a generated file generated.tsv does not describe",
     rows_over=lambda rows: rows.clear())
bind("a build script other than the pinned one", lambda c: None, "the build script is not the pinned",
     rows_over=lambda rows: rows[("foo", "private.rs")].update(build_script_sha256="0" * 64))
bind("dep-info naming a file outside the source, the registry and OUT_DIR",
     lambda c: append(c["wasm_d"], "/x/liba.rlib: /etc/hosts\n"), "outside the source", keeps_d=False)
bind("dep-info naming ../ out of the source", lambda c: append(c["wasm_d"], "/x/liba.rlib: crates/../../evil.rs\n"),
     "not the gate's source", keeps_d=False)
bind("a registry source the .crate does not have",
     lambda c: (open(os.path.join(c["reg"], "src", "extra.rs"), "w").write("fn x() {}\n"),
                append(c["wasm_d"], f"/x/liba.rlib: {c['reg']}/src/extra.rs\n")), "not the bytes of the lock's verified .crate",
     keeps_d=False)
bind("rustversion's file with a nightly rustc", lambda c: (
    os.makedirs(os.path.join(c["B"], "target", "web", "build", "rustversion", "0000000000000001", "out")),
    open(os.path.join(c["B"], "target", "web", "build", "rustversion", "0000000000000001", "out", "version.expr"), "w").write("x"),
    append(c["wasm_d"], "/x/liba.rlib: " + os.path.join(c["B"], "target", "web", "build", "rustversion", "0000000000000001", "out", "version.expr") + "\n")),
    "a generated file generated.tsv does not describe", keeps_d=False)
result("generate: rustversion-expr refuses a nightly rustc",
       nc.generate({"generator": "rustversion-expr", "version": "1.0.23"}, "", "rustc 1.100.0-nightly (abcdef012 2026-11-01)") is None)
result("generate: rustversion-expr renders stable 1.100.1",
       nc.generate({"generator": "rustversion-expr", "version": "1.0.23"}, "", "rustc 1.100.1 (20ddd0171 2026-11-25)") ==
       b"crate::version::Version {\n    minor: 100,\n    patch: 1,\n    channel: crate::version::Channel::Stable,\n}\n")

# report_files: every gate output but summary.json, notices/ included; a link stops it.
R = os.path.join(T, "report")
os.makedirs(os.path.join(R, "notices", "a-1.0"))
for rel, body in [("summary.json", "{}"), ("files.tsv", "x\n"), ("notices/a-1.0/LICENSE-MIT", "mit\n")]:
    open(os.path.join(R, rel), "w").write(body)
got = nc.report_files(R)
result("report_files: every file but summary.json, by sha256",
       got == {"files.tsv": h("x\n"), "notices/a-1.0/LICENSE-MIT": h("mit\n")}, str(got))
os.symlink("/etc/passwd", os.path.join(R, "notices", "a-1.0", "COPYING"))
try:
    nc.report_files(R)
    result("report_files: a link stops it", False)
except SystemExit as e:
    result("report_files: a link stops it", "link" in str(e), str(e))

print(f"{failures} failures (scratch: {T})")
sys.exit(1 if failures else 0)
