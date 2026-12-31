#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# License inventory of a system image that was built from source: every file
# that mkimage.py put into it, and everything a compiler read for it.
#
#   inventory.py --src SRC --objtop OBJTOP --manifest WORK/manifest.mtree --image IMAGE --sparse KWSPARSE --strip STRIP
#       --tools LEGACY/bin --scratch DIR
#       --rules root/licenses.tsv --rules system/licenses.tsv --allow root/spdx-allow.tsv
#       --allow system/spdx-allow.tsv --scoped root/scoped-allow.tsv --notices system/notices.tsv --dual system/dual.tsv [--overlay COPY=DIR]... [--repo DIR]... [--changes DIR] --seal MADE.tsv [--seal MADE.tsv]...
#       --templates SPDX_TEMPLATE_DIR --template-pins nsh-license/spdx-templates.tsv --out DIR
#
# root/closure.py answers for a few static programs from their link maps. A
# whole system gets a wider net, with the same notice reader, rules and gate:
#   seal      the object tree is, file for file, what build.sh recorded right
#             after building it from a checked source and an empty directory.
#             That one build is trusted to have written down what it read; what
#             follows holds for it, and for nothing changed since.
#   sources   every file named by any dependency file (-MD) of the target's
#             object tree must have an allowed license, linked in or not. Every
#             ELF object of the tree, whatever its suffix, must have such a
#             file: whole, naming that object, a source first. Only an object that holds nothing but a
#             program of this tree (.incbin) has a rule instead (type object).
#             A program the build runs on this machine is not part of it. A
#             staged header must be a file of SRC or a generated one, by content.
#   links     every link map must account for its whole output (closure.py's
#             read_map), and every input in it must be such an object, or a
#             member of an archive made only of them.
#   image     the image, read back (ufs.py), must hold what the manifest says.
#   files     every file of the image is one of
#               built      an ELF file or archive of the object tree, as install
#                          strips it; a linked one has its map there
#               src        a file of SRC, by content; its license, not only its origin
#               generated  a file of the object tree, by content, under a rule
#               installed  made by the installation itself, under a rule (type
#                          installed, matched by its path in the image), and
#                          the same when made here again (Makers)
#               repo       a file of this repository (--repo), by its own notice
#             and every library an ELF file needs is in the image.
# Anything else, and any license that is not allowed, is a problem; one
# problem and the exit status is 1. A file offered under several licenses
# passes only if all are allowed (root/spdx-allow.tsv), or if dual.tsv names
# the one it is used under and the file has the row's words of offer. A file
# that speaks of the GPL needs such a row whatever else it says.
#
# SRC may have the changes of --changes: files/ replaces files of the pinned
# source, *.patch edits some. Each such file is judged whether a compiler read
# it or not, a replacement by its own notice; summary.json has their hashes.
#
# Two rule types beside root/licenses.tsv's: object (glob over the object
# tree) and installed (glob over the image). Both inherit from their evidence,
# which is what the file is made from; only the index of manual pages does not.
#
# In DIR: files.tsv (each file of the image), sources.tsv (each source),
# problems.tsv, evidence.tsv, COPYRIGHT (FreeBSD's), summary.json (with the hashes
# of these, the image and the manifest). Run it with python3 -I on a clean build's object tree.

import argparse
import collections
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", ".."))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(HERE, "..", "root"))
sys.path.insert(1, HERE)
import closure  # noqa: E402
import elfinfo  # noqa: E402
import mkimage  # noqa: E402
import notice_texts  # noqa: E402
import tree  # noqa: E402
import ufs  # noqa: E402

sha = closure.sha
# A file that may also be used under the GPL says so in one of these ways.
OFFERS = re.compile(rb"\b(?:alternatively|either|dual|both|you may (?:use|distribute))\b.{0,300}?\b(?:gnu (?:lesser |library )?(?:general )?public|gnu gpl|l?gpl(?:v?[23])?)\b")
GPL = re.compile(rb"\bgnu (?:lesser |library |affero )?general public\b|\b(?:licensed|released|distributed|covered) (?:under|by) (?:the )?(?:terms of )?(?:the )?(?:gnu )?[al]?gpl")
# What lld's --cref appends to a map, to the end: symbols and the files that have them.
CROSS = re.compile(r"\n+Cross Reference Table\n\nSymbol +File\n(?:(?:\S+)? +\S+\n)*\Z")
SOURCE = (".c", ".cc", ".cpp", ".cxx", ".S", ".s", ".sx")


def unvis(t):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), t).encode("latin-1").decode()


def magic(path):
    with open(path, "rb") as f:
        return f.read(8)


# Words that make a file's license its own business, not a directory's.
WORDS = re.compile(rb"copyright|\blicen[sc]|redistribut|public domain|rights reserved|permission (?:is|to)\b|warrant(?:y|ies)|\bfreely\b")
# "See LICENSE": those of a component's file that points at the component's.
REFERS = re.compile(rb"\b(?:see|under|read|in|to|with|from)\b.{0,70}?\b(?:licen[sc]e|copying|copyright|readme|notice)\b")
# But not if its own words take something back.
REFUSES = re.compile(rb"\bnot authorized\b|\bproprietary\b|\ball rights are reserved\b|\bconfidential\b|\bnon ?commercial\b")
# What may ship as the tables made from it, not as the file itself.
MADE_ONLY = "LicenseRef-Unicode-mapping"
# The one file made from many: the image's pages, each judged by itself.
INDEX = "*/man/mandoc.db"
TOKENS = re.compile(rb"^#define \w+ 257$", re.M)
LINE = re.compile(rb'^#\s*(?:line\s+)?\d+ "([^"<>]+\.[a-z]+)"', re.M)


def words(data):
    """A text as the notice patterns read it: lower case, no comment marks."""
    return re.sub(rb"[\s*#;/\\!\"'`.,-]+", b" ", data).lower()


class Licenser(closure.Licenser):
    """root/closure.py's, with what a whole system needs beside it:
    notices.tsv   more permissive notices, known by the sentences they consist of
    #line         a file that yacc or lex made has the license of its source
    dual.tsv      a file that may be used under the GPL or another license passes
                  only under a row there, if the file itself makes that offer
    and a rule for more than one file does not cover a file with a notice of
    its own that nothing here knows."""
    def __init__(self, src, rules, scoped, notices, dual, allow):
        super().__init__(src, rules, scoped)
        self.notices = [(n["license"], n["glob"], [words(p.encode()) for p in n["sentences"].split(" ... ")]) for n in notices]
        self.dual, self.allow, self.seen = dual, allow, {}

    def of(self, kind, rel, path, depth=0):
        if (kind, rel) not in self.seen:
            self.seen[kind, rel] = self.find(kind, rel, path, depth)
        return self.seen[kind, rel]

    def made_from(self, rel, path, data):
        """The sources of a file the build made: the grammar or lexer that its #line
        directives name, else a source of the same name (X.LC_TIME from X.src, X_xdr.c from X.x)."""
        lines = {os.path.realpath(os.path.join(os.path.dirname(path), m.decode())) for m in LINE.findall(data)}
        if made := sorted(os.path.relpath(m, self.src) for m in lines if m.startswith(self.src + os.sep) and m.endswith((".y", ".l", ".lex"))):
            return made
        d, name = os.path.split(rel)
        stem = os.path.splitext(name)[0]
        if name.endswith(".h") and TOKENS.search(data):	# the token numbers of a grammar, made with a .c file beside it
            sources = set()
            for c in glob.glob(os.path.join(glob.escape(os.path.dirname(path)), "*.c")):
                with open(c, "rb") as f:
                    sources.update(m for m in self.made_from(os.path.join(d, os.path.basename(c)), c, f.read()) if m.endswith(".y"))
            return sorted(sources)
        for c in [os.path.join(d, x) for x in (stem + ".src", stem + ".msg", name + ".in", name + ".src", name + ".uu")] + [
                os.path.join(x, re.sub(r"_(svc|xdr|clnt)$", "", stem) + ".x") for x in (d, "include/rpcsvc")]:
            if os.path.isfile(os.path.join(self.src, c)):
                return [c]
        return []

    def find(self, kind, rel, path, depth):
        license_, basis = super().of(kind, rel, path, depth)
        license_ = license_.rstrip('",')	# a tag inside a C string
        with open(path, "rb") as f:
            data = f.read()
        binary = b"\0" in data[:4096]
        text = b"" if binary else words(data[:16384] + b"\n" + data[16384:][-8192:])
        if basis == "none" or basis.startswith("rule:") or license_.endswith("(no SPDX)") and license_ not in self.allow:
            known = next((t for t, where, sentences in self.notices if fnmatch.fnmatch(rel, where) and all(x in text for x in sentences) and (where == rel or not REFUSES.search(text))), None)
            made = self.made_from(rel, path, b"" if binary else data) if kind == "generated" else ()
            if known:
                license_, basis = known, f"notice:{known}"
            elif made and depth < 3:
                got = sorted({self.of("src", m, os.path.join(self.src, m), depth + 1)[0] for m in made})
                self.evidence.update((m, sha(os.path.join(self.src, m))) for m in made)
                license_, basis = "UNREVIEWED" if "UNREVIEWED" in got else " AND ".join(got), "from:" + ",".join(made)
            elif re.search(r"[*?[]", basis) and (m := WORDS.search(text)) and not (basis.startswith(("rule:component", "rule:generated")) and REFERS.search(text) and not REFUSES.search(text)):
                license_, basis = "UNREVIEWED", f"{basis}, but the file says: {text[max(0, m.start() - 60):m.end() + 60].decode(errors='replace')}"
        if basis.startswith("rule:generated:"):	# with a license of its own a rule does not hide that of a source it names
            named = next(r["evidence"] for r in self.rules if f"rule:{r['type']}:{r['glob']}" == basis)
            for e in named:
                if not os.path.isabs(e) and ((its := self.of("src", e, os.path.join(self.src, e), depth + 1)[0]) == "UNREVIEWED" or closure.gate(its, self.allow)):
                    return "UNREVIEWED", f"{basis}, but {e} is {its}"
        if row := next((d for d in self.dual if fnmatch.fnmatch(rel, d["glob"]) and self.offered(d, license_, text)), None):
            self.evidence[row["evidence"]] = sha(os.path.join(self.src, row["evidence"]))
            return row["license"], f"dual:{row['glob']}"
        if "GPL" not in license_ and (GPL.search(text) or OFFERS.search(text[:16384])):
            license_ = f"{license_} AND GPL-family(no SPDX)"
        return license_, basis

    @staticmethod
    def offered(row, license_, text):
        """Whether a file offers the license of a dual.tsv row: with the row's own
        words, or as one of the licenses of its SPDX tag."""
        tag = license_ if "GPL" in license_.upper() and not license_.endswith("(no SPDX)") else None
        if tag or row["offer"] == "SPDX":
            if tag and " AND " in tag.upper():
                return False
            choices = re.split(r" or ", (tag or "").strip("()"), flags=re.I)
            return len(choices) > 1 and row["license"].upper() in [c.strip().upper() for c in choices]
        return words(row["offer"].encode()).strip() in text


def load_table(paths, names):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                if line.strip() and line[0] != "#":
                    rows.append(dict(zip(names, line.rstrip("\n").split("\t"))))
    return rows


class Inventory:
    def __init__(self, a):
        self.src, self.objtop = os.path.realpath(a.src), os.path.realpath(a.objtop)
        self.sysroot = os.path.join(self.objtop, "tmp")
        self.rules = sorted((r for p in a.rules for r in closure.load_rules(p)), key=lambda r: (bool(re.search(r"[*?[]", r["glob"])), r["type"] == "freebsd-default"))	# a file's own rule first, then its component's
        for r in self.rules:
            r["evidence"] = [os.path.join(REPO, e[2:]) if e.startswith("@/") else e for e in r["evidence"]]	# as an absolute path join() keeps it
        self.scoped, self.allow = closure.load_scoped(a.scoped), {k: v for p in a.allow for k, v in closure.load_allow(p).items()}
        self.lic = Licenser(self.src, [r for r in self.rules if r["type"] not in ("object", "installed")], self.scoped,
                            load_table(a.notices, ("license", "glob", "sentences", "note")), load_table(a.dual, ("glob", "license", "offer", "evidence", "note")), self.allow)
        self.overlays = [tuple(os.path.realpath(x) for x in o.split("=", 1)) for o in a.overlay]
        self.repos = [os.path.realpath(r) for r in a.repo]
        self.problems, self.sources, self.files = [], {}, []
        self.by_depend, self.partial = collections.Counter(), []
        self.tools, self.scratch = a.tools, a.scratch

    def problem(self, kind, path, why):
        self.problems.append((kind, path, why))

    def judge(self, kind, path, license_, basis):
        """Put a license through the gate."""
        if license_ in ("UNREVIEWED", "MISSING"):
            return self.problem(kind, path, f"{license_}: {basis}" if ", but " in basis else license_)
        allow = self.allow
        if basis.startswith("scoped:"):
            allow = dict(allow, **{self.scoped[basis[7:]]["token"]: "license"})
        if why := closure.gate(license_, allow):
            self.problem(kind, path, f"{license_}: not allowed: {', '.join(why)}")

    def changes(self, top):
        """The changes to the pinned source: the hash of each."""
        out, files = {}, os.path.join(top, "files")
        for d, _, names in os.walk(top):
            for n in names:
                p = os.path.join(d, n)
                out[os.path.relpath(p, top)] = sha(p)
                if p.startswith(files + os.sep):
                    rel = os.path.relpath(p, files)
                    if not os.path.isfile(os.path.join(self.src, rel)) or sha(os.path.join(self.src, rel)) != sha(p):
                        self.problem("change", rel, "SRC has another file")
                    self.judge("change", rel, closure.notice(p), "notice")
                elif n.endswith(".patch"):
                    with open(p, encoding="utf-8") as f:
                        for rel in re.findall(r"(?m)^\+\+\+ b/(\S+)$", f.read()):
                            self.judge("change", rel, *self.lic.of("src", rel, os.path.join(self.src, rel)))
        return dict(sorted(out.items()))

    def by_rule(self, type_, path):
        """(license, basis) from an object or installed rule."""
        for r in self.rules:
            if r["type"] == type_ and fnmatch.fnmatch(path, r["glob"]):
                if r["license"] != "inherit" and r["glob"] != INDEX:
                    return "UNREVIEWED", f"rule:{type_}:{r['glob']}, but it does not inherit the license of what the file is made from"
                got = set()
                for e in r["evidence"]:
                    p = os.path.join(self.src, e)
                    if not os.path.isfile(p):
                        return "MISSING", f"rule:{type_}:{r['glob']} (no {e})"
                    self.lic.evidence[e] = sha(p)
                    got.add(self.lic.of("src", e, p)[0])
                if r["license"] != "inherit":
                    return r["license"], f"rule:{type_}:{r['glob']}"
                bad = [x for x in got if x in ("UNREVIEWED", "MISSING")]
                return bad[0] if bad else " AND ".join(sorted(f"({x})" if " OR " in x else x for x in got)), f"rule:{type_}:{r['glob']}"
        return "UNREVIEWED", "none"

    def make(self, name, entries):
        """The file of an installed rule, made again: its content, or None. The
        rule's first evidence is the source; an index of pages is made of the
        image's own, each of which is judged by itself."""
        rule = next(r for r in self.rules if r["type"] == "installed" and fnmatch.fnmatch(name, r["glob"]))
        source, base = os.path.join(self.src, rule["evidence"][0]), os.path.basename(name)
        if change := {"etc/ttys": mkimage.ttys, "etc/gettytab": mkimage.gettytab, "etc/group": mkimage.group}.get(name):
            return change(mkimage.read(source).decode()).encode()
        if name in ("etc/master.passwd", "etc/passwd", "etc/pwd.db", "etc/spwd.db"):
            return mkimage.passwords(self.tools, mkimage.read(source).decode())[base]
        if base == "mandoc.db":
            top = name.removesuffix(base)
            return mkimage.man_index(self.tools, self.scratch, {n.removeprefix(top): (kv.get("contents"), unvis(kv.get("link", "")))
                                                                for n, kv in entries.items() if n.startswith(top) and n != name and kv["type"] != "dir"})
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, base)
            if name == "etc/login.conf.db":
                subprocess.run([os.path.join(self.tools, "cap_mkdb"), "-l", "-f", out.removesuffix(".db"), source], check=True)
            elif name == "var/db/services.db":
                subprocess.run([os.path.join(self.tools, "services_mkdb"), "-l", "-q", "-o", out, source], check=True)
            else:
                return None
            return mkimage.read(out)

    def sealed(self, seals):
        """The object tree is what build.sh recorded when it had been built. All
        that is said below of how a file was made rests on that: the compiler's
        and linker's own records of one build, from a checked source and an empty
        object tree, not changed since."""
        want = {}
        for s in seals:
            with open(s, encoding="utf-8") as f:
                for line in f:
                    h, p = line.rstrip("\n").split("\t")
                    if p in want:
                        self.problem("seal", p, "recorded twice")
                    want[p] = h
        have = tree.seal(self.objtop)
        for p in want.keys() | have.keys():
            if want.get(p) != have.get(p):
                self.problem("seal", p, "not in the record of the build" if p not in want else "gone since the build" if p not in have else "changed since the build")

    def index(self):
        """SRC and the object tree by content."""
        self.src_by, self.certs = collections.defaultdict(list), {}
        for top, dirs, names in os.walk(self.src):
            dirs[:] = [d for d in dirs if d != ".git"]
            for n in names:
                p = os.path.join(top, n)
                if not os.path.islink(p):
                    self.src_by[sha(p)].append(os.path.relpath(p, self.src))
                    if n.endswith(".pem") and len(c := self.certificates(p)) == 1:
                        self.certs[c[0]] = os.path.relpath(p, self.src)
        self.repo_by = {sha(p): p for r in self.repos for top, _, names in os.walk(r) for p in (os.path.join(top, n) for n in names)}
        self.obj_by, self.objects, self.archives, self.linked, self.host = collections.defaultdict(list), {}, {}, collections.defaultdict(list), set()
        self.depends = []
        for top, dirs, names in os.walk(self.objtop):
            if top == self.objtop:
                dirs.remove("tmp")
            for n in names:
                p = os.path.join(top, n)
                if os.path.islink(p):
                    continue
                if n.startswith(".depend"):
                    if n != ".depend":
                        self.depends.append(p)
                    continue
                m = magic(p)
                if m[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
                    self.host.update((f"{top}/.depend.{n}", f"{os.path.dirname(top)}/.depend.{os.path.basename(top)}_{n}"))	# a build tool for this machine
                elif m[:4] == b"BC\xc0\xde":
                    self.objects[p] = sha(p)	# for the linker to compile (LTO)
                elif m[:4] == b"\x7fELF":
                    with open(p, "rb") as f:
                        f.seek(16)
                        rel = f.read(2) == b"\x01\x00"
                    if rel:
                        self.objects[p] = sha(p)
                    else:
                        self.linked[n].append(p)
                elif m == b"!<arch>\n":
                    self.archives[p] = sha(p)
                elif not n.endswith((".map", ".meta")):
                    self.obj_by[sha(p)].append(os.path.relpath(p, self.objtop))

    @staticmethod
    def certificates(path):
        """The certificates in a PEM file: certctl(8) copies them without the rest."""
        with open(path, "rb") as f:
            return re.findall(rb"-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----", f.read())

    def source(self, dep, base):
        """One name of a dependency file."""
        p = os.path.realpath(dep if os.path.isabs(dep) else os.path.join(base, dep))
        if p in self.sources or p in self.objects:
            return
        if not os.path.isfile(p):
            self.sources[p] = ("missing", "MISSING", "-", "-", "-")
            return self.problem("source", p, "MISSING")
        h = sha(p)
        if magic(p) == b"!<arch>\n" and h in self.archives.values():
            return
        over = next(((c, r) for c, r in self.overlays if p.startswith(c + os.sep)), None)
        if over:
            rel, mine = os.path.relpath(p, over[0]), os.path.join(over[1], os.path.basename(p))
            orig = os.path.join(self.src, rel)
            if os.path.isfile(orig) and sha(orig) == h:
                kind, origin, (license_, basis) = "src", rel, self.lic.of("src", rel, orig)
            elif os.path.isfile(mine) and sha(mine) == h:
                kind, origin, license_, basis = "repo", mine, closure.notice(mine), "notice"
            else:
                kind, origin, license_, basis = "repo", p, "MISSING", "differs from the overlay"
        elif p.startswith(self.sysroot + os.sep) and "/usr/lib/clang/" not in p:
            if h in self.src_by:
                kind, origin, (license_, basis) = "header", *self.best_src(h, p)
            elif h in self.obj_by:
                origin = self.obj_by[h][0]
                kind, (license_, basis) = "header", self.lic.of("generated", origin, os.path.join(self.objtop, origin))
            else:
                kind, origin, license_, basis = "header", os.path.relpath(p, self.objtop), "UNREVIEWED", "neither a source nor a generated file"
        elif p.startswith(self.src + os.sep):
            origin = os.path.relpath(p, self.src)
            kind, (license_, basis) = "src", self.lic.of("src", origin, p)
        elif p.startswith(self.objtop + os.sep) and not p.startswith(self.sysroot + os.sep):
            origin = os.path.relpath(p, self.objtop)
            kind, (license_, basis) = "generated", self.lic.of("generated", origin, p)
        else:
            kind, origin, license_, basis = "toolchain", p, closure.notice(p), "notice"
        self.sources[p] = (kind, license_, basis, h, origin)
        self.judge("source", origin, license_, basis)

    def best_src(self, h, path):
        """(source path, (license, basis)) for content that SRC has, the file of the same name first."""
        name = os.path.basename(path)
        rel = min(self.src_by[h], key=lambda r: (os.path.basename(r) != name, r))
        return rel, self.lic.of("src", rel, os.path.join(self.src, rel))

    def depend_of(self, p):
        """An object's dependency file: beside it, or of a directory above, with
        the path in the name (sys.mk), or with its program's name (.depend.PROG.OBJ)."""
        top, n = os.path.split(p)
        beside = [d for d in self.beside[top] if d.endswith("." + n)]
        while top.startswith(self.objtop):
            if f"{top}/.depend.{n}" in self.named:
                return f"{top}/.depend.{n}"
            top, d = os.path.split(top)
            n = f"{d}_{n}"
        return beside[0] if len(beside) == 1 else None

    @staticmethod
    def bad_depend(d, p):
        """Why a dependency file does not answer for an object, or None."""
        with open(d, encoding="utf-8", errors="replace") as f:
            text = f.read()
        m = re.match(r"(\S+):\s+(?:\\\n\s*)?(\S+)", text)
        if not m or not text.endswith("\n") or text.endswith("\\\n"):
            return "its dependency file is not whole"
        if os.path.basename(m[1]) != os.path.basename(p):
            return f"its dependency file is {m[1]}'s"
        if not m[2].endswith(SOURCE):
            return f"its dependency file starts with {m[2]}, not a source"
        return None

    def compiled(self):
        self.named, self.beside = set(self.depends) - self.host, collections.defaultdict(list)
        for d in self.depends:
            self.beside[os.path.dirname(d)].append(d)
            if d in self.host:
                self.by_depend["build tool"] += 1
                continue
            for dep in closure.parse_depend(d):
                self.source(dep, os.path.dirname(d))
        good, rest = set(), []
        for p, h in self.objects.items():
            if d := self.depend_of(p):
                self.by_depend["depend"] += 1
                if why := self.bad_depend(d, p):
                    self.problem("object", os.path.relpath(p, self.objtop), why)
                else:
                    good.add(h)
            else:
                rest.append((p, h))
        programs = {sha(p) for ps in self.linked.values() for p in ps}
        for p, h in rest:
            if h in good:	# a copy of such an object
                self.by_depend["copy"] += 1
                continue
            if os.path.exists(p + ".map"):	# put together from other objects
                self.by_depend["link"] += 1
                self.partial.append(p)
                continue
            rel, data = os.path.relpath(p, self.objtop), mkimage.read(p)
            license_, basis = self.by_rule("object", rel)
            self.by_depend["rule" if basis != "none" else "none"] += 1
            held = [data[o:o + n] for _, type_, _, _, o, n, _ in closure.elf_sections(data) if type_ == 1 and n] if data[:4] == b"\x7fELF" else [b""]
            if basis != "none" and not (held and all(hashlib.sha256(x).hexdigest() in programs for x in held)):
                license_, basis = "UNREVIEWED", f"{basis}, but it holds more than a program of this tree"
            self.judge("object", rel, license_, basis)
        known = set(self.objects.values())
        self.good_archives = set()
        for p, h in self.archives.items():
            bad = [n for n, datas in closure.ar_members(p).items() for b in datas if hashlib.sha256(b).hexdigest() not in known]
            if bad:
                self.problem("archive", os.path.relpath(p, self.objtop), f"{len(bad)} members no object has, as {bad[0]}")
            else:
                self.good_archives.add(h)
        self.objects_known = known
        self.checked = {}
        for p in self.partial + [p for ps in self.linked.values() for p in ps]:
            self.link(p)

    def link(self, elf):
        """The inputs of one link, from its map, which must account for all of it."""
        rel, m = os.path.relpath(elf, self.objtop), elf + ".map"
        if not os.path.isfile(m):
            return self.problem("link", rel, "no link map")
        text = mkimage.read(m).decode(errors="replace")
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as f:
            f.write(CROSS.sub("\n", text))
            f.flush()
            inputs, wrong = closure.read_map(f.name, elf)
            for w in wrong:
                self.problem("link", rel, w.replace(f.name, os.path.basename(m)))
        for i in inputs:
            i = re.sub(r"\([^()]*\)$", "", i) if ".a(" in i else i
            p = os.path.realpath(i if os.path.isabs(i) else os.path.join(os.path.dirname(elf), i))
            if p not in self.checked:
                self.checked[p] = p in self.objects or (os.path.isfile(p) and sha(p) in (self.objects_known | self.good_archives))
            if not self.checked[p]:
                self.problem("link", rel, f"reads {i}, not built here")

    def built(self, strip):
        """The object tree's ELF files as install(1) leaves them: hash -> path."""
        out = {}
        for p in [p for ps in self.linked.values() for p in ps] + list(self.objects) + list(self.archives):
            out.setdefault(sha(p), p)
        with tempfile.TemporaryDirectory() as tmp:
            for p in [p for ps in self.linked.values() for p in ps]:
                t = os.path.join(tmp, "s")
                subprocess.run([strip, "-o", t, p], check=True)
                out.setdefault(sha(t), p)
        return out

    def installed(self, manifest, strip):
        built, names, needs, entries = self.built(strip), set(), {}, {}
        with open(manifest, encoding="utf-8") as f:
            for line in f:
                if line[0] != "#":
                    name, *words = line.split()
                    entries[unvis(name).removeprefix("./")] = dict(w.split("=", 1) for w in words)
        for name, kv in entries.items():
            names.add(os.path.basename(name))
            if kv["type"] != "file":
                continue
            path = kv["contents"]
            h, m = sha(path), magic(path)
            kind, origin, license_, basis = "?", "-", "UNREVIEWED", "none"
            repo = self.repo_by.get(h)
            if not m:
                kind, license_, basis = "empty", "-", "-"
            elif m[:4] == b"\x7fELF" or m == b"!<arch>\n":
                if h in built:
                    kind, origin, license_, basis = "built", os.path.relpath(built[h], self.objtop), "-", "sources.tsv"
                    if m[:4] == b"\x7fELF" and built[h] not in self.objects:
                        needs[name] = elfinfo.info(path)["needed"]
                else:
                    kind = "built"
                    basis = "not a file of the object tree"
            elif repo:
                kind, origin, license_, basis = "repo", os.path.relpath(repo, REPO), closure.notice(repo), "notice"
            elif h in self.src_by:
                kind = "src"
                origin, (license_, basis) = self.best_src(h, name)
            elif m == b"-----BEG" and (c := {self.certs.get(x) for x in self.certificates(path)}) and None not in c:
                kind, origin = "src", " ".join(sorted(c))
                *more, (license_, basis) = sorted({self.lic.of("src", x, os.path.join(self.src, x)) for x in c})
                for x in more:	# each on its own: one may be scoped
                    self.judge("file", name, *x)
            elif h in self.obj_by:
                kind, origin = "generated", self.obj_by[h][0]
                license_, basis = self.lic.of("generated", origin, os.path.join(self.objtop, origin))
            if license_ == "UNREVIEWED" and kind in ("?", "repo", "generated"):
                l2, b2 = self.by_rule("installed", name)
                if b2 != "none" and self.make(name, entries) == mkimage.read(path):
                    license_, basis = l2, b2
                    kind = "installed" if kind == "?" else kind
                elif b2 != "none":
                    basis = f"{b2}, but made again it is another file"
            self.files.append((name, kind, license_, basis, h, origin))
            if kind != "generated" and MADE_ONLY in license_:
                self.problem("file", name, f"{license_}: only for what is made from the file")
            elif license_ != "-":
                self.judge("file", name, license_, basis)
        for name, libs in needs.items():
            for lib in libs:
                if lib not in names:
                    self.problem("needed", name, f"{lib} is not in the image")


def sparse_sha(path):
    """The hash of the disk that a kwsparse file (js/core/kwsparse.ts) holds."""
    h, at, none = hashlib.sha256(), 0, bytes(1 << 20)
    with open(path, "rb") as f, open(path, "rb") as data:
        magic_, size, block, n = struct.unpack("<8sQII", f.read(24).ljust(24, b"\0"))
        if magic_ != b"KWSPARS1" or block != 4096 or not size or size % block or size // block > 1 << 32 or os.path.getsize(path) != 24 + n * (8 + block):
            return "not a kwsparse file"
        data.seek(24 + 8 * n)
        for (i,) in struct.iter_unpack("<Q", f.read(8 * n)):
            if i * block < at or i * block >= size:
                return "a damaged index"
            while at < i * block:
                at += h.update(none[:i * block - at]) or min(len(none), i * block - at)
            h.update(data.read(block))
            at += block
        while at < size:
            at += h.update(none[:size - at]) or min(len(none), size - at)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    for n in ("src", "objtop", "manifest", "image", "sparse", "strip", "tools", "scratch", "scoped", "templates", "template-pins", "out"):
        ap.add_argument(f"--{n}", required=True)
    for n in ("rules", "allow", "notices", "dual", "overlay", "repo", "seal"):
        ap.add_argument(f"--{n}", action="append", default=[])
    ap.add_argument("--changes")
    a = ap.parse_args()
    v = Inventory(a)
    v.sealed(a.seal)
    v.index()
    changes = v.changes(a.changes) if a.changes else {}
    v.compiled()
    v.installed(a.manifest, a.strip)
    texts = notice_texts.Texts(v, words, a.templates, a.template_pins)
    if not v.problems:	# or what is refused would be told twice
        texts.collect()
    os.makedirs(a.out, exist_ok=True)
    texts.licenses(os.path.join(a.out, "license-texts.json"))
    for path, what in ufs.compare(a.image, a.manifest):
        v.problem("image", path, what)
    if (held := sparse_sha(a.sparse)) != sha(a.image):
        v.problem("sparse", os.path.basename(a.sparse), f"holds another disk than the image: {held}")

    def table(name, head, rows):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as f:
            f.writelines("\t".join(r) + "\n" for r in [head, *sorted(rows)])

    table("files.tsv", ("path", "kind", "license", "basis", "sha256", "origin"), v.files)
    table("sources.tsv", ("path", "kind", "license", "basis", "sha256"), {(s[4], *s[:4]) for s in v.sources.values()})
    table("problems.tsv", ("kind", "path", "problem"), set(v.problems))
    table("evidence.tsv", ("path", "sha256"), ((e.replace(REPO, "@", 1) if e.startswith(REPO) else e, h) for e, h in v.lic.evidence.items()))
    shutil.copyfile(os.path.join(a.src, "COPYRIGHT"), os.path.join(a.out, "COPYRIGHT"))
    count = lambda xs: dict(collections.Counter(xs).most_common())
    summary = {
        "image_sha256": sha(a.image), "sparse_sha256": sha(a.sparse), "notices": texts.write(os.path.join(a.out, "system-notices.txt")), "manifest_sha256": sha(a.manifest), "seal_sha256": [sha(s) for s in a.seal], "changes": changes,
        "files": count(f[1] for f in v.files), "file_licenses": count(f[2] for f in v.files),
        "sources": count(s[0] for s in v.sources.values()), "source_licenses": count(s[1] for s in v.sources.values()),
        "objects": dict(v.by_depend), "archives": len(v.archives), "links": sum(1 for f in v.files if f[1] == "built"),
        "problems": count(p[0] for p in set(v.problems)),
        "reports": {n: sha(os.path.join(a.out, n)) for n in ("COPYRIGHT", "evidence.tsv", "files.tsv", "license-texts.json", "problems.tsv", "sources.tsv")},
    }
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    print(json.dumps(summary, indent=2))
    return 1 if v.problems else 0


if __name__ == "__main__":
    sys.exit(main())
