# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# The notices that go with the system image, for inventory.py: one file with
# every distinct text once, after the names of the files it is from.
#
# A file that is in the image as it is in the source has its own notice there.
# For all others, and for what a notice only refers to, by the basis on which
# the file has its license:
#   notice, notice:, scoped:  its leading comment, if that has the whole notice, else all
#                             comments that speak of a license, else the file
#                             (never a table of characters)
#   from:                     the notices of the sources it was made from
#   rule:, dual:              the evidence of the rule
# With them go every other comment of a compiled file that names an owner or
# speaks of terms, and the full text of each license that ../nsh-license/spdx-templates.tsv has.
#
# And license-texts.json, for the SBOM: the words of each license that has no
# name of SPDX's (LicenseRef-*), as the files that are under it have them.

import collections
import fnmatch
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "root"))
import closure  # noqa: E402
import notices as root  # noqa: E402

# The files that the notices of others point to.
WITH = {
    "crypto/krb5/src/": "crypto/krb5/NOTICE",
    "secure/caroot/": os.path.join(REPO, "freebsd/root/caroot/MPL-2.0.txt"),
    "libexec/bootpd/tools/bootptest/bootptest.c": "libexec/bootpd/tools/bootptest/print-bootp.c",
}
# Unicode's own copyright line, for the tables made from Unihan (unihan.md); CLDR's begins later.
UNICODE = ("https://www.unicode.org/license.txt", "Copyright © 1991-2026 Unicode, Inc.\nThe terms are those of Unicode-3.0, below.\n", "share/i18n/csmapper/")
# Words of the licenses that have no pinned text: a file with only the name of one is a problem.
BODY = dict(root.BODY, **{
    "FSFAP": "copying and distribution of this file, with or without modification", "Beerware": "as long as you retain this notice you can do whatever you want",
    "MPL-2.0": "Mozilla Public License Version 2.0 1. Definitions", "OpenVision": "OpenVision also retains copyright to derivative works", "Caldera-no-preamble": "redistribution and use in source and binary forms",
})
SAME = dict(root.NO_SPDX_FULL, **{"BSD-2-Clause-FreeBSD": "BSD-2-Clause"})
REFS = {"BSD-4.3TAHOE": "LicenseRef-BSD-4.3TAHOE"}	# as release_gate.mjs calls it in the SBOM
FREE = {"Unlicense", "LicenseRef-public-domain"}	# ask for no notice
COMMENTS = re.compile(r"/\*.*?\*/|(?://[^\n]*(?:\n[ \t]*|\Z))+", re.S)
HASHED = re.compile(r"(?:^#[^\n]*(?:\n|\Z))+", re.M)
ROFF = re.compile(r"(?:^[.']\\\"[^\n]*(?:\n|\Z))+", re.M)
# An owner or terms. A comment too many does no harm.
SPEAKS = re.compile(r"copyright|\(c\)\s*\w|©|\bcopr\b|licen[sc]|public domain|re-?distribut|rights? (?:reserved|to)\b|permission (?:is|to)\b|warrant(?:y|ies)|acknowledge?ment|provided that|freely", re.I)


def norm(t):
    return re.sub(r"[^a-z0-9]+", " ", t.lower())


def comments(rel, text):
    return ([] if rel.endswith(".src") else COMMENTS.findall(text)) + ([] if rel.endswith(root.C_LIKE) else HASHED.findall(text))


def own(rel, text, same):
    """The part of a file that is its notice: the first that `same` knows as the
    file's license, with every copyright line of the file's beginning. A table
    is never its own notice: some may only be passed on as what is made of them."""
    table = rel.endswith(".src")	# only its # lines are comments
    lines = [x for x in root.copyright_lines(text) if not table or x.startswith("#")]
    for part in (lambda: root.leading_block(rel, text, table), lambda: "\n".join(c for c in comments(rel, text) if SPEAKS.search(c))):
        if (t := part()) and same(t) and all(x in t for x in lines):
            return t
    return None if table else text


def classified(text):
    with tempfile.NamedTemporaryFile("wb") as f:
        f.write(text.encode("utf-8", "surrogateescape"))
        f.flush()
        return closure.notice(f.name)


class Texts:
    def __init__(self, v, words, templates, pins):
        self.v, self.words, self.templates, self.pins = v, words, templates, {}
        with open(pins, encoding="utf-8") as f:
            for line in f:
                if line.strip() and line[0] != "#":
                    name, _, h = line.rstrip("\n").split("\t")[:3]
                    self.pins[name] = h
        self.texts, self.done = collections.defaultdict(set), set()

    def add(self, name, text):
        if text is None:
            return self.v.problem("notice", name, "its notice cannot be told from the table")
        b = root.map_lines(text.encode("utf-8", "surrogateescape"), ((self.v.src, "/usr/src"), (self.v.objtop, "/usr/obj")))
        if any(os.fsencode(d) in b for d in (self.v.src, self.v.objtop)):
            return self.v.problem("notice", name, "names the build's directories")
        self.texts[b.strip(b"\n") + b"\n"].add(name)

    def full(self, name, license_, text):
        """The full text of each license of an expression, or the check that `text` has it."""
        for t in root.tokens(license_):
            t = SAME.get(t, t)
            if t in self.pins:
                p = os.path.join(self.templates, t + ".template.txt")
                if not os.path.isfile(p) or closure.sha(p) != self.pins[t]:
                    self.v.problem("notice", t, "no pinned text of this license")
                else:
                    with open(p, encoding="utf-8") as f:
                        self.add(f"the license {t}", root.render_template(f.read()))
            elif text is not None and t not in FREE and not t.endswith("(no SPDX)") and (t not in BODY or norm(BODY[t]) not in norm(text)):
                self.v.problem("notice", name, f"{t}: neither a pinned text nor its words in the file")

    def source(self, rel):
        """The notices of a file of the source tree, or of this repository (an absolute path)."""
        path = os.path.join(self.v.src, rel)
        if os.path.isabs(rel):
            license_, basis = closure.notice(path), "notice"
        else:
            license_, basis = self.v.lic.of("src", rel, path)
        self.file(rel, path, license_, basis)

    def evidence(self, rel):
        if rel in self.done:
            return
        self.done.add(rel)
        path = os.path.join(self.v.src, rel)
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text, license_ = f.read(), closure.notice(path)
        self.add(self.name(rel), own(rel, text, lambda t: classified(t) == license_))

    @staticmethod
    def name(rel):
        return os.path.relpath(rel, REPO) if rel.startswith(REPO + os.sep) else "toolchain/" + os.path.basename(rel) if os.path.isabs(rel) else rel

    def file(self, rel, path, license_, basis, generated=False, shipped=False):
        """The notices of one file. `shipped`: it is in the image as it is."""
        if (rel, generated, shipped) in self.done:
            return
        self.done.add((rel, generated, shipped))
        with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
            text = f.read()
        name = ("obj/" if generated else "") + self.name(rel)
        way = basis.split(":", 1)[0]
        whole = text
        for part, notice in WITH.items():
            if rel.startswith(part):
                self.evidence(notice)
                with open(os.path.join(self.v.src, notice), encoding="utf-8", errors="surrogateescape") as f:
                    whole += f.read()
        if rel.startswith(UNICODE[2]) and "Unihan" in text[:4096]:
            self.add(*UNICODE[:2])
        if way in ("notice", "scoped"):
            self.full(name, license_, whole if basis == "notice" else None)	# the other two are known by their words
            if shipped:
                return
            if basis == "notice":
                same = lambda t: classified(t) == license_
            elif way == "notice":
                rows = [ss for l, g, ss in self.v.lic.notices if l == license_ and fnmatch.fnmatch(rel, g)]
                same = lambda t: any(all(s in self.words(t.encode("utf-8", "surrogateescape")) for s in ss) for ss in rows)
            else:
                same = lambda t: closure.scoped_notice(t.encode("utf-8", "surrogateescape"), self.v.scoped[basis[7:]]["notice"])
            notice = own(rel, text, same)
            self.add(name, notice)
            return self.others(name, rel, text, notice or "")
        self.full(name, license_, None)
        if way == "from":
            for s in basis[5:].split(","):
                self.source(s)
        elif way == "rule":
            _, type_, glob = basis.split(":", 2)
            for e in next(r for r in self.v.rules if (r["type"], r["glob"]) == (type_, glob))["evidence"]:
                (self.source if type_ in ("generated", "installed") else self.evidence)(e)
        elif way == "dual":
            self.evidence(next(d for d in self.v.lic.dual if d["glob"] == basis[5:])["evidence"])
        else:
            return self.v.problem("notice", name, f"no notice for the basis {basis}")
        if not shipped:
            if SPEAKS.search(block := root.leading_block(rel, text) or ""):
                self.add(name, block)
            self.others(name, rel, text, block)

    def others(self, name, rel, text, told):
        """The comments of the kind that `told` does not have, as of code taken from elsewhere."""
        for c in comments(rel, text):
            if SPEAKS.search(c) and c.strip() not in told:
                self.add(name, c)

    def collect(self):
        v = self.v
        for path, (kind, license_, basis, _, origin) in v.sources.items():
            if kind != "missing" and license_ not in ("UNREVIEWED", "MISSING"):
                gen = kind == "generated" or kind == "header" and not os.path.isfile(os.path.join(v.src, origin))
                self.file(origin, path, license_, basis, generated=gen)
        for name, kind, license_, basis, _, origin in v.files:
            if license_ in ("-", "UNREVIEWED", "MISSING"):
                continue
            if kind == "installed" or basis.startswith("rule:installed:"):
                for e in next(r for r in v.rules if f"rule:installed:{r['glob']}" == basis)["evidence"]:
                    self.source(e)
            elif kind in ("src", "generated"):
                for o in origin.split(" "):
                    path = os.path.join(v.src if kind == "src" else v.objtop, o)
                    self.file(o, path, *(v.lic.of("src", o, path) if kind == "src" else (license_, basis)), generated=kind == "generated", shipped=True)

    def holds(self, rel, text, sentences):
        """The shortest of a file's comments, or line of a manual page, that has the sentences, else the file (never a table)."""
        has = lambda t: all(s in self.words(t.encode("utf-8", "surrogateescape")) for s in sentences)
        table, page = rel.endswith(".src"), re.search(r"\.\d$", rel)
        parts = comments(rel, text) + [root.leading_block(rel, text, table) or ""] + (ROFF.findall(text) + text.splitlines() if page else [])
        return min((p for p in parts if has(p)), key=len, default=None if table or not has(text) else text)

    @staticmethod
    def refs(license_):
        return [t for t in (REFS.get(t, t) for t in root.tokens(license_)) if t.startswith("LicenseRef-")]

    def grants(self, rel, path, license_, basis, got):
        """Put where the words of a file's LicenseRefs are into `got`: license -> rule -> its texts."""
        way, _, what = basis.partition(":")
        refs = self.refs(license_)
        if not refs or (rel, basis) in self.granted:
            return
        self.granted.add((rel, basis))
        if way == "notice" and what:
            with open(path, encoding="utf-8", errors="surrogateescape") as f:
                text = f.read()
            for i, (l, g, ss) in enumerate(self.v.lic.notices):
                if l == license_ and fnmatch.fnmatch(rel, g) and (t := self.holds(rel, text, ss)):
                    for r in refs:
                        got[r][way, i].append((self.name(rel), t))
        elif way == "notice":	# known by its tag; the text has the words
            for t in set(REFS) & set(root.tokens(license_)):
                with open(path, encoding="utf-8", errors="surrogateescape") as f:
                    text = f.read()
                if norm(BODY[t]) in norm(text):
                    got[REFS[t]][way, t].append((self.name(rel), own(rel, text, lambda x: classified(x) == license_)))
        elif way == "from":
            for s in what.split(","):
                self.grants(s, p := os.path.join(self.v.src, s), *self.v.lic.of("src", s, p), got)
        elif way in ("rule", "dual"):
            type_, _, glob = what.partition(":")
            evidence = next(r for r in self.v.rules if (r["type"], r["glob"]) == (type_, glob))["evidence"] if way == "rule" else [next(d for d in self.v.lic.dual if d["glob"] == what)["evidence"]]
            for e in evidence:
                p = os.path.join(self.v.src, e)
                if type_ in ("generated", "installed"):	# its sources
                    self.grants(e, p, *((closure.notice(p), "notice") if os.path.isabs(e) else self.v.lic.of("src", e, p)), got)
                    continue
                with open(p, encoding="utf-8", errors="surrogateescape") as f:
                    text, its = f.read(), closure.notice(p)
                offer = [self.words(d["offer"].encode()).strip() for d in self.v.lic.dual if way == "dual" and d["glob"] == what]
                for r in refs:
                    got[r][way, what].append((self.name(e), self.holds(e, text, offer) if offer else own(e, text, lambda t: classified(t) == its)))

    def licenses(self, out):
        """license-texts.json: for each LicenseRef-* of the image, a text by every rule that knew it.
        Empty if there is a problem already."""
        v, got, self.granted = self.v, collections.defaultdict(lambda: collections.defaultdict(list)), set()
        refs = set()
        for path, (_, license_, basis, _, origin) in v.sources.items() if not v.problems else ():
            refs.update(self.refs(license_))
            self.grants(origin, path, license_, basis, got)
        for _, kind, license_, basis, _, origin in v.files if not v.problems else ():
            refs.update(self.refs(license_))
            for o in origin.split(" ") if kind in ("src", "generated") else [origin]:
                path = os.path.join(v.objtop if kind == "generated" else v.src, o)
                self.grants(o, path, *(v.lic.of("src", o, path) if kind == "src" else (license_, basis)), got)
        told = {}
        for ref in sorted(refs):
            ways, texts = got[ref], {}
            for (way, _), found in sorted(ways.items(), key=str):
                found = [x for x in found if x[1]]
                if found and (way != "dual" or all(w == "dual" for w, _ in ways)):
                    source, text = min(found, key=lambda x: (len(x[1]), x))
                    text = text.encode("utf-8", "surrogateescape").strip(b"\n")
                    texts.setdefault(self.words(text), {"source": source, "text": text.decode("utf-8", "replace")})
            told[ref] = sorted(texts.values(), key=lambda t: t["source"])
            if not told[ref]:
                v.problem("notice", ref, "no file has its words")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(told, f, indent=1, ensure_ascii=False)
            f.write("\n")

    def write(self, out):
        with open(out, "wb") as f:
            for i, (names, text) in enumerate(sorted((sorted(n), t) for t, n in self.texts.items()), 1):
                f.write(f"==== Notice {i} of {len(self.texts)}, from:\n".encode() + "".join(n + "\n" for n in names).encode() + b"====\n" + text + b"\n")
        return {"texts": len(self.texts), "names": len({n for s in self.texts.values() for n in s}), "bytes": os.path.getsize(out), "sha256": closure.sha(out)}
