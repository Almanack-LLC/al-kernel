#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# What inventory.py must refuse. A small object tree and image are made here;
# each case spoils one thing in it. Needs what build.sh has: xbin (a clang and
# ld.lld for aarch64 ELF), the build's own tools (legacy/bin) and makefs.
#
#   test_inventory.py --bin XBIN --tools LEGACY/bin --makefs MAKEFS --scratch DIR

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import mkimage  # noqa: E402
import tree  # noqa: E402
BSD = "/*- SPDX-License-Identifier: BSD-2-Clause */\n"
GPL = "/* This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License. */\n"
SUN = "/* Users may copy or modify Sun RPC without charge, but are not authorized to license or distribute it to anyone else. See LICENSE. */\n"
TABLES = {
    "licenses.tsv": "component\tcontrib/part/*\tMIT\tcontrib/part/LICENSE\tits license\nfreebsd-default\tlib/*\tBSD-2-Clause\tCOPYRIGHT\tFreeBSD's\n"
                    "generated\tbin/hello/gen.txt\tBSD-2-Clause\tCOPYRIGHT,lib/gen.src\tmade there\n"
                    "object\tbin/hello/embed.o\tinherit\tlib/embed.s\tholds a program\n"
                    + "".join(f"installed\t{n}\t{'BSD-2-Clause' if s == 'COPYRIGHT' else 'inherit'}\t{s}\tmade by the installation\n" for n, s in (
                        ("etc/ttys", "etc/ttys.src"), ("etc/gettytab", "etc/gettytab.src"), ("etc/group", "etc/group.src"), ("etc/*passwd", "etc/master.src"),
                        ("etc/*pwd.db", "etc/master.src"), ("etc/login.conf.db", "etc/login.src"), ("var/db/services.db", "etc/services.src"), ("*/man/mandoc.db", "COPYRIGHT"), ("etc/db", "COPYRIGHT"))),
    "allow.tsv": "".join(f"license\t{t}\tkeep\n" for t in ("BSD-2-Clause", "MIT", "ISC", "LicenseRef-Unicode-mapping")),
    "notices.tsv": "ISC\tlib/*\tdo as you please with it\ta sentence\nLicenseRef-Unicode-mapping\tshare/table.src\tuse the information\ta table\n",
    "dual.tsv": "lib/dual.h\tMIT\tEither the MIT license or, alternatively, the GNU General Public License\tcontrib/part/LICENSE\toffered under both\nlib/tag.h\tMIT\tSPDX\tcontrib/part/LICENSE\ta tag\n",
    "scoped.tsv": "",
}
TEXTS = {t: f"The terms of {t}.\n" for t in ("BSD-2-Clause", "MIT")}	# and none of ISC's


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(text if isinstance(text, bytes) else text.encode())


class World:
    def __init__(self, top, a):
        self.top, self.bin, self.a = top, a.bin, a
        self.src, self.obj, self.image = (os.path.join(top, d) for d in ("src", "obj", "image"))
        self.files, self.sources = {}, {
            "COPYRIGHT": BSD, "contrib/part/LICENSE": "/* SPDX-License-Identifier: MIT */\n", "contrib/part/part.h": "/* see LICENSE */\n",
            "lib/plain.h": "#define PLAIN 1\n", "lib/gen.src": "# SPDX-License-Identifier: BSD-2-Clause\n", "lib/old.c": "/* Do as you please with it. */\nint old;\n",
            "lib/dual.h": "/* Either the MIT license or, alternatively, the GNU General Public License. */\n",
            "bin/hello/hello.c": BSD + '#include "../../contrib/part/part.h"\n#include "../../lib/plain.h"\n#include "../../lib/dual.h"\nextern int old;\nint _start(void) { return old; }\n',
            "share/page": BSD, "share/man/man1/one.1": '.\\" SPDX-License-Identifier: BSD-2-Clause\n.Dd May 1, 2020\n.Dt ONE 1\n.Os\n.Sh NAME\n.Nm one\n.Nd a page\n',
            "etc/ttys.src": "# SPDX-License-Identifier: BSD-2-Clause\nconsole\tnone\tunknown\toff secure\n", "etc/gettytab.src": "# SPDX-License-Identifier: BSD-2-Clause\ndefault:np:\n",
            "etc/group.src": "# SPDX-License-Identifier: BSD-2-Clause\nwheel:*:0:root\n", "etc/master.src": "# SPDX-License-Identifier: BSD-2-Clause\nroot::0:0::0:0:Charlie &:/root:/bin/sh\n",
            "etc/login.src": "# SPDX-License-Identifier: BSD-2-Clause\ndefault:\\\n\t:umask=022:\n", "etc/services.src": "# SPDX-License-Identifier: BSD-2-Clause\nssh\t22/tcp\n",
        }
        self.extra, self.spoilt = {}, {}
        self.gen = "generated\n"

    def build(self):
        for n, t in self.sources.items():
            write(os.path.join(self.src, n), t)
        d = os.path.join(self.obj, "bin/hello")
        os.makedirs(d)
        os.makedirs(os.path.join(self.obj, "tmp"))
        for c in ("bin/hello/hello.c", "lib/old.c"):
            o = os.path.basename(c)[:-2] + ".o"
            subprocess.run([f"{self.bin}/clang", "-target", "aarch64-unknown-freebsd15.2", "-MD", f"-MF.depend.{o}", "-c", "-o", o, os.path.join(self.src, c)], cwd=d, check=True)
        subprocess.run([f"{self.bin}/ld.lld", "-Map=hello.map", "-o", "hello", "hello.o", "old.o"], cwd=d, check=True)
        write(os.path.join(d, "gen.txt"), self.gen)
        self.files = {"bin/hello": os.path.join(d, "hello"), "share/page": os.path.join(self.src, "share/page"), "share/gen.txt": os.path.join(d, "gen.txt"),
                      "share/man/man1/one.1": os.path.join(self.src, "share/man/man1/one.1")}
        self.installed()
        for n, b in self.extra.items():
            self.files[n] = os.path.join(self.image, n)
            write(self.files[n], b)

    def installed(self):
        """What an installation makes, with the tools it uses."""
        text = lambda n: self.sources[f"etc/{n}.src"]
        tools, out = self.a.tools, os.path.join(self.top, "made")
        os.makedirs(out)
        files = {"etc/ttys": mkimage.ttys(text("ttys")), "etc/gettytab": mkimage.gettytab(text("gettytab")), "etc/group": mkimage.group(text("group"))}
        files |= {f"etc/{n}": b for n, b in mkimage.passwords(tools, text("master")).items()}
        write(os.path.join(out, "login.conf"), text("login"))
        subprocess.run([f"{tools}/cap_mkdb", "-l", os.path.join(out, "login.conf")], check=True)
        subprocess.run([f"{tools}/services_mkdb", "-l", "-q", "-o", os.path.join(out, "services.db"), os.path.join(self.src, "etc/services.src")], check=True)
        files |= {"etc/login.conf.db": mkimage.read(os.path.join(out, "login.conf.db")), "var/db/services.db": mkimage.read(os.path.join(out, "services.db")),
                  "share/man/mandoc.db": mkimage.man_index(tools, self.a.scratch, {"man1/one.1": (self.files["share/man/man1/one.1"], "")})}
        for n, b in files.items():
            self.files[n] = os.path.join(self.image, n)
            write(self.files[n], b)

    def seal(self):
        """As build.sh does after the build."""
        write(os.path.join(self.top, "made.tsv"), "".join(f"{h}\t{p}\n" for p, h in tree.seal(self.obj).items()))

    def makefs(self):
        """The manifest and the image of it."""
        dirs = sorted({"."} | {"/".join(["."] + n.split("/")[:i]) for n in self.files for i in range(1, n.count("/") + 1)})
        with open(os.path.join(self.top, "manifest"), "w") as f:
            f.write("#mtree\n" + "".join(f"{d} type=dir uid=0 gid=0 mode=0755 time=1.0\n" for d in dirs)
                    + "".join(f"./{n} type=file uid=0 gid=0 mode=0644 time=1.0 contents={p}\n" for n, p in self.files.items())
                    + "./share/link type=link uid=0 gid=0 mode=0755 time=1.0 link=../bin/hello\n")
        subprocess.run([self.a.makefs, "-t", "ffs", "-B", "little", "-o", "version=2,bsize=4096,fsize=512", "-T", "1", "-s", "8m", os.path.join(self.top, "image.ufs"), os.path.join(self.top, "manifest")],
                       check=True, stdout=subprocess.DEVNULL)

    def sparse(self):
        """The image as kernel/tools/kwsparse.mjs writes it."""
        data = mkimage.read(os.path.join(self.top, "image.ufs"))
        blocks = [(i // 4096, data[i:i + 4096].ljust(4096, b"\0")) for i in range(0, len(data), 4096) if any(data[i:i + 4096])]
        self.write_sparse((len(data) + 4095) // 4096 * 4096, blocks)

    def write_sparse(self, size, blocks):
        self.blocks = size, blocks
        write(os.path.join(self.top, "image.kwsparse"), struct.pack("<8sQII", b"KWSPARS1", size, 4096, len(blocks)) + b"".join(struct.pack("<Q", i) for i, _ in blocks) + b"".join(b for _, b in blocks))

    def run(self):
        for n, t in TABLES.items():
            write(os.path.join(self.top, n), t)
        for n, t in TEXTS.items():
            write(os.path.join(self.top, "templates", n + ".template.txt"), t)
        write(os.path.join(self.top, "pins.tsv"), "".join(f"{n}\t-\t{hashlib.sha256(t.encode()).hexdigest()}\n" for n, t in TEXTS.items()))
        for n, t in self.spoilt.items():
            write(os.path.join(self.top, n), t)
        t, out = lambda n: os.path.join(self.top, n), os.path.join(self.top, "out")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "inventory.py"), "--src", self.src, "--objtop", self.obj, "--manifest", t("manifest"), "--image", t("image.ufs"), "--sparse", t("image.kwsparse"), "--templates", t("templates"), "--template-pins", t("pins.tsv"),
                            "--tools", self.a.tools, "--scratch", self.a.scratch,
                            "--strip", f"{self.bin}/strip", "--rules", t("licenses.tsv"), "--allow", t("allow.tsv"), "--notices", t("notices.tsv"), "--dual", t("dual.tsv"),
                            "--scoped", t("scoped.tsv"), "--changes", t("changes"), "--seal", t("made.tsv"), "--out", out], capture_output=True, text=True)
        if not os.path.exists(os.path.join(out, "problems.tsv")):
            raise RuntimeError(r.stderr)
        with open(os.path.join(out, "problems.tsv"), encoding="utf-8") as f:
            return r.returncode, [list(x) for x in sorted({tuple(line.rstrip("\n").split("\t")[:2]) for line in f.readlines()[1:]})]


TABLE = "MAP\n# License: You may use the information here.\n0x21 = 0x22\n"
CERT = "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"


def change(w, notice):
    w.sources["lib/new.c"] = notice + "int replaced;\n"
    write(os.path.join(w.top, "changes/files/lib/new.c"), w.sources["lib/new.c"])


def made(w, rel, name):
    w.files[name] = os.path.join(w.obj, rel)
    write(w.files[name], b"\1made")


def bundle(w):
    w.files["etc/cert.pem"] = os.path.join(w.top, "bundle")
    write(w.files["etc/cert.pem"], CERT % "QQ==" + CERT % "Qg==")


def spoil_byte(w):
    with open(w.files["bin/hello"], "rb") as f:
        b = bytearray(f.read())
    b[-1] ^= 1
    w.files["bin/hello"] = os.path.join(w.top, "changed")
    write(w.files["bin/hello"], bytes(b))


def host_object(w):
    p = os.path.join(w.obj, "bin/hello/stray.o")
    write(p[:-1] + "c", "int stray;\n")
    subprocess.run([f"{w.bin}/clang", "-target", "aarch64-unknown-freebsd15.2", "-c", "-o", p, p[:-1] + "c"], check=True)
    os.unlink(p[:-1] + "c")


def installed(name):
    """GPL text where an installation puts a file it makes."""
    return (f"another file as {name}", None, lambda w: write(w.files[name], GPL + "anything\n"), [["file", name]])


def link(w, *objects):
    subprocess.run([f"{w.bin}/ld.lld", "-Map=hello.map", "-o", "hello", "hello.o", "old.o", *objects], cwd=os.path.join(w.obj, "bin/hello"), check=True)


def foreign(w, hide):
    p, m = os.path.join(w.top, "foreign"), os.path.join(w.obj, "bin/hello/hello.map")
    write(p + ".c", GPL + "int foreign(void) { return 23; }\n")
    subprocess.run([f"{w.bin}/clang", "-target", "aarch64-unknown-freebsd15.2", "-c", "-o", p + ".o", p + ".c"], check=True)
    link(w, p + ".o")
    if hide:
        lines = mkimage.read(m).decode().splitlines(True)
        write(m, "".join(x for x in lines if "foreign" not in x))


def embed(w, data):
    d = os.path.join(w.obj, "bin/hello")
    write(os.path.join(w.src, "lib/embed.s"), BSD + '.incbin "held"\n')
    write(os.path.join(d, "held"), data or mkimage.read(os.path.join(d, "hello")))
    subprocess.run([f"{w.bin}/clang", "-target", "aarch64-unknown-freebsd15.2", "-c", "-o", "embed.o", os.path.join(w.src, "lib/embed.s")], cwd=d, check=True)
    os.unlink(os.path.join(d, "held"))


def depend(w, text):
    write(os.path.join(w.obj, "bin/hello/.depend.old.o"), text)


def when(stage):
    """A change after the image is made (late) or after the build's record (sealed)."""
    def mark(change):
        change.when = stage
        return change
    return mark


late, sealed, sparse = when("late"), when("sealed"), when("sparse")


def forget(w, header):
    """The dependency file without a header that the compiler did read."""
    p = os.path.join(w.obj, "bin/hello/.depend.hello.o")
    lines = mkimage.read(p).decode().splitlines(True)
    kept = [x for x in lines if header not in x]
    assert len(kept) == len(lines) - 1 and kept[-1].endswith("\n")
    write(p, "".join(kept[:-1]) + kept[-1].replace("\\\n", "\n"))


def in_tree(name, text):
    return sealed(lambda w: write(os.path.join(w.obj, "bin/hello", name), text))


def patched(w, old, new):
    """The image with other bytes in one place."""
    p = os.path.join(w.top, "image.ufs")
    data = mkimage.read(p)
    assert data.count(old) >= 1 and len(old) == len(new)
    write(p, data.replace(old, new, 1))


def one_more(w):
    """An image of one file more than the manifest says."""
    manifest = mkimage.read(os.path.join(w.top, "manifest"))
    w.files["share/more"] = os.path.join(w.src, "share/page")
    w.makefs()
    write(os.path.join(w.top, "manifest"), manifest)


# name, a change before the build, a change after it, the problems it must give,
# what system-notices.txt and license-texts.json must have and must not have
CASES = [
    ("as it should be", None, None, [], ["lib/old.c\n====\n/* Do as you please with it. */", "contrib/part/LICENSE\n====\n/* SPDX-License-Identifier: MIT */", "\nCOPYRIGHT\n", "\nlib/gen.src\n",
                                         "the license MIT\n====\nThe terms of MIT.", "the license BSD-2-Clause\n====\n"], ["int old", "PLAIN", "ONE 1", "share/page"]),
    ("a notice after the code", lambda w: w.sources.update({"lib/old.c": "/* The old one. */\nint old;\n/* License: do as you please with it. */\n/* A secret. */\n"}), None, [], ["====\n/* License: do as you please with it. */\n"], ["int old", "secret"]),
    ("a license in the comment and a copyright elsewhere", lambda w: w.sources.update({"lib/old.c": '/* Do as you please with it. */\nint old;\nchar c[] = "Copyright 1990 Somebody";\n'}), None, [], ["Copyright 1990 Somebody"], []),
    ("code of somebody else further down", lambda w: w.sources.update({"lib/old.c": "/* License: do as you please with it. */\nint old;\n/* Copyright (c) 1990 Somebody */\n", "contrib/part/part.h": "/* see LICENSE */\n#define PART 1\n/* taken from there, see LICENSE\n * Copyright 1991 Another */\n"}), None, [],
     ["lib/old.c\n====\n/* License: do as you please with it. */\n/* Copyright (c) 1990 Somebody */\n", "contrib/part/part.h\n====\n/* taken from there, see LICENSE\n * Copyright 1991 Another */\n"], ["int old", "PART"]),
    *((f"an owner told by {mark}", (lambda mark: lambda w: w.sources.update({"contrib/part/part.h": f"/*\n * part.h\n * {mark} An Owner\n *\n * See the file LICENSE for the license\n */\n#define PART 1\n/* {mark} Another */\n"}))(mark), None, [],
       [f"contrib/part/part.h\n====\n/*\n * part.h\n * {mark} An Owner\n", f"contrib/part/part.h\n====\n/* {mark} Another */\n"], ["PART 1"]) for mark in ("(c) 2005, 2006", "(C)2005", "(c)", "©", "© 2005", "Copr. 2005", "COPYRIGHT")),
    ("an owner in a last line without its end", lambda w: w.sources.update({"contrib/part/part.h": "/* see LICENSE */\n#define PART 1\n// (c) 2005 An Owner"}), None, [], ["contrib/part/part.h\n====\n// (c) 2005 An Owner\n"], ["PART 1"]),
    ("terms after the first notice", lambda w: w.sources.update({"lib/old.c": "/* Do as you please with it. */\nint old;\n/* An acknowledgement of Somebody must be kept. */\n"}), None, [],
     ["lib/old.c\n====\n/* Do as you please with it. */\n", "lib/old.c\n====\n/* An acknowledgement of Somebody must be kept. */\n"], ["int old"]),
    ("the name of a license of our own and no terms", lambda w: w.sources.update({"lib/plain.h": "/* SPDX-License-Identifier: LicenseRef-Unicode-mapping */\n"}), None, [["notice", "lib/plain.h"]]),
    ("a license with neither a pinned text nor its words", lambda w: w.sources.update({"lib/plain.h": "/* SPDX-License-Identifier: ISC */\n"}), None, [["notice", "lib/plain.h"]]),
    ("another text of a license", None, lambda w: w.spoilt.update({"templates/MIT.template.txt": "Other terms.\n"}), [["notice", "MIT"]]),
    ("a table with its notice among the data", lambda w: w.sources.update({"share/table.src": TABLE.replace("# ", "")}), lambda w: made(w, "share/table.mps", "table.mps"), [["notice", "share/table.src"]], [], ["0x21"]),
    ("a byte changed in the sparse file", None, sparse(lambda w: w.write_sparse(w.blocks[0], w.blocks[1][:-1] + [(w.blocks[1][-1][0], b"\1" * 4096)])), [["sparse", "image.kwsparse"]]),
    ("a block gone from the sparse file", None, sparse(lambda w: w.write_sparse(w.blocks[0], w.blocks[1][:-1])), [["sparse", "image.kwsparse"]]),
    ("another size of the sparse disk", None, sparse(lambda w: w.write_sparse(w.blocks[0] + 4096, w.blocks[1])), [["sparse", "image.kwsparse"]]),
    ("a sparse file out of order", None, sparse(lambda w: w.write_sparse(w.blocks[0], w.blocks[1][::-1])), [["sparse", "image.kwsparse"]]),
    ("a sparse file cut off in its header", None, sparse(lambda w: write(os.path.join(w.top, "image.kwsparse"), b"KWSPARS1")), [["sparse", "image.kwsparse"]]),
    ("a sparse file of nothing", None, sparse(lambda w: w.write_sparse(0, [])), [["sparse", "image.kwsparse"]]),
    ("something else as the sparse file", None, sparse(lambda w: write(os.path.join(w.top, "image.kwsparse"), b"\0" * 24)), [["sparse", "image.kwsparse"]]),
    ("a GPL source", lambda w: w.sources.update({"lib/old.c": GPL + "int old;\n"}), None, [["source", "lib/old.c"]]),
    ("a GPL header, though its directory has a rule", lambda w: w.sources.update({"lib/plain.h": GPL}), None, [["source", "lib/plain.h"]]),
    ("a notice nobody knows", lambda w: w.sources.update({"lib/plain.h": "/* Copyright 1989 AT&T, all rights reserved */\n"}), None, [["source", "lib/plain.h"]]),
    ("a part's file that takes the license back", lambda w: w.sources.update({"contrib/part/part.h": SUN}), None, [["source", "contrib/part/part.h"]]),
    ("a known notice that is taken back", lambda w: w.sources.update({"lib/old.c": "/* All rights reserved. Do as you please with it. Confidential. */\nint old;\n"}), None, [["source", "lib/old.c"]]),
    ("a table made from a mapping", lambda w: w.sources.update({"share/table.src": TABLE}), lambda w: made(w, "share/table.mps", "table.mps"), [], ["\nshare/table.src\n====\n# License: You may use the information here.\n", '"LicenseRef-Unicode-mapping": [\n  {\n   "source": "share/table.src",\n   "text": "# License: You may use the information here."'], ["0x21"]),
    ("the mapping itself", lambda w: w.sources.update({"share/table.src": TABLE}), lambda w: w.files.update({"share/table.src": os.path.join(w.src, "share/table.src")}), [["file", "share/table.src"]]),
    ("a certificate bundle with one part refused", lambda w: w.sources.update({"certs/a.pem": BSD + CERT % "QQ==", "certs/b.pem": GPL + CERT % "Qg=="}), lambda w: bundle(w), [["file", "etc/cert.pem"]]),
    ("a dual license without a row", lambda w: w.sources.update({"lib/plain.h": w.sources["lib/dual.h"]}), None, [["source", "lib/plain.h"]]),
    ("a dual row for a file that is GPL alone", lambda w: w.sources.update({"lib/dual.h": GPL}), None, [["source", "lib/dual.h"]]),
    ("a dual row for a permission under the GPL alone", lambda w: w.sources.update({"lib/dual.h": "/* You may distribute this file under the terms of the GNU General Public License version 2 only. */\n"}), None, [["source", "lib/dual.h"]]),
    *((f"a dual row for the tag {tag}", (lambda tag: lambda w: w.sources.update({"lib/tag.h": f"/* SPDX-License-Identifier: {tag} */\n", "bin/hello/hello.c": w.sources["bin/hello/hello.c"] + '#include "../../lib/tag.h"\n'}))(tag), None, [["source", "lib/tag.h"]] if bad else [])
      for tag, bad in (("GPL-2.0-only OR MIT", 0), ("(MIT OR GPL-2.0-only)", 0), ("GPL-2.0-only", 1), ("GPL-2.0-only OR GPL-3.0-only", 1), ("MIT AND GPL-2.0-only", 1), ("(MIT OR ISC) AND GPL-2.0-only", 1), ("GPL-2.0-only OR LGPL-2.1-only", 1))),
    ("a changed source under a good license", lambda w: change(w, BSD), None, []),
    ("a changed source under the GPL", lambda w: change(w, GPL), None, [["change", "lib/new.c"]]),
    ("a changed source that is not in the tree", lambda w: change(w, BSD), lambda w: write(os.path.join(w.src, "lib/new.c"), BSD + "int other;\n"), [["change", "lib/new.c"]]),
    *((f"a source of a generated file under {what}", (lambda text: lambda w: w.sources.update({"lib/gen.src": text}))(text), None, [["file", "share/gen.txt"]]) for what, text in (
        ("the GPL", GPL), ("a license not allowed", "/* SPDX-License-Identifier: CC-BY-SA-3.0 */\n"), ("no license", "/* Copyright 1989 AT&T. All rights reserved. Confidential and proprietary. */\n"))),
    ("a GPL data file", lambda w: w.sources.update({"share/page": GPL}), None, [["file", "share/page"]]),
    ("a file of unknown origin", lambda w: w.extra.update({"usr/lib/data": b"where from\n"}), None, [["file", "usr/lib/data"]]),
    ("a program from elsewhere", lambda w: w.extra.update({"bin/foreign": b"\x7fELF\2\1\1" + bytes(64)}), None, [["file", "bin/foreign"]]),
    ("one byte of a program changed", None, spoil_byte, [["file", "bin/hello"]]),
    ("an object without its sources", None, host_object, [["object", "bin/hello/stray.o"]]),
    ("a link without a map", None, lambda w: os.unlink(os.path.join(w.obj, "bin/hello/hello.map")), [["link", "bin/hello/hello"]]),
    ("GPL text beside a permissive sentence", lambda w: w.sources.update({"lib/old.c": GPL + "/* Do as you please with it. */\nint old;\n"}), None, [["source", "lib/old.c"]]),
    ("GPL text beside a BSD tag", lambda w: w.sources.update({"lib/old.c": BSD + GPL + "int old;\n"}), None, [["source", "lib/old.c"]]),
    *(installed(n) for n in ("etc/ttys", "etc/gettytab", "etc/group", "etc/master.passwd", "etc/passwd", "etc/pwd.db", "etc/spwd.db", "etc/login.conf.db", "var/db/services.db", "share/man/mandoc.db")),
    *((f"a GPL source of {', '.join(names)}", (lambda s: lambda w: w.sources.update({s: w.sources[s].replace("BSD-2-Clause", "GPL-2.0-only")}))(source), None, [["file", n] for n in names]) for source, names in (
        ("etc/ttys.src", ["etc/ttys"]), ("etc/gettytab.src", ["etc/gettytab"]), ("etc/group.src", ["etc/group"]), ("etc/master.src", ["etc/master.passwd", "etc/passwd", "etc/pwd.db", "etc/spwd.db"]),
        ("etc/login.src", ["etc/login.conf.db"]), ("etc/services.src", ["var/db/services.db"]), ("share/man/man1/one.1", ["share/man/man1/one.1"]))),
    ("a file by a rule that nothing makes again", lambda w: w.extra.update({"etc/db": b"made\n"}), None, [["file", "etc/db"]]),
    ("an empty dependency file", None, lambda w: depend(w, ""), [["object", "bin/hello/old.o"]]),
    ("a dependency file cut short", None, lambda w: depend(w, f"old.o: {w.src}/lib/old.c \\\n"), [["object", "bin/hello/old.o"]]),
    ("another object's dependency file", None, lambda w: depend(w, f"hello.o: {w.src}/lib/old.c\n"), [["object", "bin/hello/old.o"]]),
    ("a dependency file without a header that was read", lambda w: w.sources.update({"contrib/part/part.h": GPL}), sealed(lambda w: forget(w, "contrib/part/part.h")), [["seal", "bin/hello/.depend.hello.o"]]),
    ("a map changed since the build", None, sealed(lambda w: write(os.path.join(w.obj, "bin/hello/hello.map"), mkimage.read(os.path.join(w.obj, "bin/hello/hello.map")) + b"\n")), [["link", "bin/hello/hello"], ["seal", "bin/hello/hello.map"]]),
    ("a file that came after the build", None, in_tree("more.h", BSD), [["seal", "bin/hello/more.h"]]),
    ("a file gone since the build", None, sealed(lambda w: os.unlink(os.path.join(w.obj, "bin/hello/.depend.old.o"))), [["object", "bin/hello/old.o"], ["seal", "bin/hello/.depend.old.o"]]),
    ("a foreign object linked in", None, lambda w: foreign(w, False), [["link", "bin/hello/hello"]]),
    ("a foreign object linked in, its lines gone from the map", None, lambda w: foreign(w, True), [["link", "bin/hello/hello"]]),
    ("a map with lines after its end", None, lambda w: write(os.path.join(w.obj, "bin/hello/hello.map"), mkimage.read(os.path.join(w.obj, "bin/hello/hello.map")) + b"Cross Reference\n"), [["link", "bin/hello/hello"]]),
    ("a program held by another", None, lambda w: embed(w, None), []),
    ("something else held by a program", None, lambda w: embed(w, b"not a program of this tree"), [["object", "bin/hello/embed.o"]]),
    ("another file as the image", None, late(lambda w: write(os.path.join(w.top, "image.ufs"), GPL)), [["image", "-"], ["sparse", "image.kwsparse"]]),
    ("a file more in the image", None, late(one_more), [["image", "./share/more"]]),
    ("a file changed in the image", None, late(lambda w: patched(w, b"generated\n", b"degenerate")), [["image", "./share/gen.txt"]]),
    ("a link changed in the image", None, late(lambda w: patched(w, b"../bin/hello", b"../bin/other")), [["image", "./share/link"]]),
    ("a source that is gone", None, lambda w: os.unlink(os.path.join(w.src, "lib/plain.h")), None),
]


def main():
    ap = argparse.ArgumentParser()
    for n in ("bin", "tools", "makefs", "scratch"):
        ap.add_argument(f"--{n}", required=True, type=os.path.realpath)
    a = ap.parse_args()
    failed = 0
    for name, before, after, want, *texts in CASES:
        top = os.path.realpath(tempfile.mkdtemp())
        w = World(top, a)
        if before:
            before(w)
        w.build()
        stage = getattr(after, "when", "build")
        for now, step in (("build", w.seal), ("sealed", w.makefs), ("late", w.sparse), ("sparse", None)):
            if after and stage == now:
                after(w)
            if step:
                step()
        code, got = w.run()
        ok = (code == 1 and any(g[0] == "source" for g in got)) if want is None else code == bool(want) and got == want
        if texts:
            told = mkimage.read(os.path.join(top, "out/system-notices.txt")).decode() + mkimage.read(os.path.join(top, "out/license-texts.json")).decode()
            got += [x for x in texts[0] if x not in told] + [x for x in texts[1] if x in told]
            ok = ok and got == want
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": exit {code}, {json.dumps(got)}"))
        failed += not ok
        shutil.rmtree(top)
    print("PASS" if not failed else f"FAIL: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
