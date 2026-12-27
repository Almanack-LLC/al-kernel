#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Release gate of the NSH web package (`nsh package --target web`): every
# shipped file must trace to a pinned source with an allowlisted license and
# its notices, and anything it cannot trace vetoes. It fails closed: a GPL
# operand anywhere (also in an OR), a license off the allowlist, a crate
# without license text, a symbol of the runtime from outside the resolved
# closure, or a shipped file it cannot attribute all veto.
#
#   python3 -I nshclosure.py --archive nsh.tar.gz --archive-sha SHA \
#       --lock-sha SHA --rust-src rust-src-1.100.1.tar.xz --rust-src-sha SHA \
#       --cargo CARGO --cargo-home HOME --sdk WASI_SDK \
#       --runtime nsh-browser.wasm --package PKG --app freebsd/nsh \
#       --allow ../root/spdx-allow.tsv --work NEW_DIR --out OUT
#
# Python 3.11 or later (tomllib). --cargo-home must hold the crates of the
# lock (cargo fetch --locked); each is checked against the lock's checksum
# here, again. Writes only --work (which must not exist) and --out.
#
# Steps:
#  1. The source: the archive's SHA-256, extracted here; its Cargo.lock's.
#  2. The Rust closure, from cargo itself (cargo tree --locked --offline):
#     nsh-platform-web as nsh-cli builds the published-page runtime
#     (runtime.rs WebKind::Browser) for wasm32-unknown-unknown, normal
#     dependencies without proc-macros (what is linked); and std's, from the
#     rust-src of the rustc that built the runtime (its /rustc/<commit>/
#     paths), with std and panic_abort.
#  3. Binding to the runtime: every Rust symbol's crates, every unmangled
#     symbol's defining crate, and every source path in the runtime and the
#     shipped wasm must be in that closure.
#  4. Licenses: each package's declared expression, every SPDX line and
#     license file in it; elections for OR recorded in choices.tsv.
#  5. Notices: every license, notice and copyright file of each package,
#     verbatim, into OUT/notices/.
#  6. The package: each shipped file attributed (byte copy of a pinned
#     file, the app's, the runtime as linked, a compressed sibling), or it
#     vetoes.
import argparse
import collections
import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "root"))
import closure as rc  # noqa: E402  (the root gate's SPDX grammar and allowlist)

GPL = re.compile(r"\b(?:A|L)?GPL(?:-\d|v\d|\b)|(?i:\bGNU\s+(?:Lesser\s+|Library\s+|Affero\s+)?General\s+Public\s+License)")
GPL_TEXT = re.compile(r"GNU (?:LESSER |LIBRARY |AFFERO )?GENERAL PUBLIC LICENSE\s+Version", re.I)
LICENSE_FILE = re.compile(r"^(?:LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|AUTHORS)(?:[-_.].*)?$", re.I)
# A top-level directory of license texts (.licenses/, LICENSES/ as REUSE has it).
LICENSE_DIR = re.compile(r"^\.?licen[cs]es$", re.I)


def is_license_path(rel):
    """A license file, or a file in a top-level license directory."""
    parts = rel.split(os.sep)
    return bool(LICENSE_FILE.match(parts[-1])) or (len(parts) == 2 and bool(LICENSE_DIR.match(parts[0])))
# An SPDX line is a comment of its own: a mention inside code or a string
# (zerocopy's ci script greps for one) is not one.
SPDX_LINE = re.compile(rb"^[ \t]*(?:#+|//+|/\*+|\*|--|;+|<!--|%+|\(\*)?[ \t]*SPDX-License-Identifier:[ \t]*(.*?)"
                       rb"[ \t]*(?:\*/|-->|\*\))?[ \t]*\r?$", re.M)
ID = re.compile(r"^[A-Za-z0-9.+-]+(?::[A-Za-z0-9.+-]+)?$")
GPL_ID = re.compile(r"^(?:A|L)?GPL-\d")
# Preference among operands of an OR when more than one passes: the
# first in this list is elected; its text ships (and so do all others found).
PREFER = ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "0BSD", "Zlib", "Unicode-3.0", "CC0-1.0"]
# A license is shipped under only if its full text is among the package's
# notices: one notice file, whole, must be a reviewed file that holds it
# (notices.tsv, by sha256). review_notices.py proposes rows by checking the
# license's full SPDX template body (body_matches); a file nobody reviewed is
# not a full text.
NOTICE_CATALOG = {}     # sha256 -> set of licenses held in full


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def safe_extract(tar, dest):
    for m in tar.getmembers():
        n = os.path.normpath(m.name)
        if n.startswith("..") or os.path.isabs(n):
            raise SystemExit(f"unsafe archive member {m.name}")
    tar.extractall(dest, filter="data")


def flat(text):
    return " ".join(text.split())


NOTICE_COLS = ["sha256", "licenses", "example"]


def load_notice_catalog(path=None):
    NOTICE_CATALOG.clear()
    for r in load_tsv(path or os.path.join(HERE, "notices.tsv"), NOTICE_COLS):
        NOTICE_CATALOG[r["sha256"]] = set(r["licenses"].split(","))


def has_text(lic, notices):
    """Whether one of notices (the bytes of whole files) is a reviewed file
    holding lic's full text."""
    if not NOTICE_CATALOG:
        load_notice_catalog()
    return any(lic in NOTICE_CATALOG.get(hashlib.sha256(n).hexdigest(), ()) for n in notices)


# --- The review check (review_notices.py, tests; not the gate's decision) ---

def canon(text):
    """Text as the SPDX matching guidelines compare it: case, whitespace,
    quote and dash forms, and line-start comment markers do not count."""
    text = re.sub(r"(?m)^[ \t]*(?://+|#+|/?\*+/?|;+|--)", " ", text)
    for a_, b_ in (("\u2018", "'"), ("\u2019", "'"), ("\u201c", "'"), ("\u201d", "'"), ('"', "'"), ("`", "'"),
                   ("\u2013", "-"), ("\u2014", "-"), ("\u2010", "-"), ("\u00a9", "(c)"), ("licence", "license")):
        text = text.replace(a_, b_)
    return re.sub(r"\s+", "", text.lower())


TOKEN = re.compile(r"<<(beginOptional|endOptional|var;((?:[^>]|>(?!>))*))>>")
GAP_MAX = 6000          # characters a var or an optional part may take


def template_parts(t):
    """The template as [literal, gap, literal, gap, ... literal]: literals are
    the canon() text outside every var and optional part; each gap is a
    regex (over canon() text) for the vars and optional parts between."""
    parts, cur, gap, depth, pos = [], [], [], 0, 0
    for m in TOKEN.finditer(t):
        lit = canon(t[pos:m.start()])
        pos = m.end()
        if depth:
            gap.append(re.escape(lit))
        elif lit:
            if gap:
                parts += ["".join(cur), "".join(gap)]
                cur, gap = [], []
            cur.append(lit)
        if m.group(1) == "beginOptional":
            gap.append("(?:")
            depth += 1
        elif m.group(1) == "endOptional":
            if not depth:
                raise ValueError("endOptional without beginOptional")
            gap.append(")?")
            depth -= 1
        else:
            mm = re.search(r'match="((?:[^"\\]|\\.)*)"', m.group(2))
            if not mm:
                raise ValueError("a var without match")
            gap.append("(?:" + re.sub(r"\\s[+*?]?| ", "", mm.group(1)) + ")")
    if depth:
        raise ValueError("beginOptional without endOptional")
    lit = canon(t[pos:])
    if lit:
        if gap:
            parts += ["".join(cur), "".join(gap)]
            cur, gap = [], []
        cur.append(lit)
    parts.append("".join(cur))
    # A leading or trailing gap (title, copyright line, appendix) is outside
    # the body: dropped.
    if parts[0] == "" and len(parts) > 1:
        parts = parts[2:]
    return [p if i % 2 == 0 else re.compile(p, re.I | re.S) for i, p in enumerate(parts)]


def body_matches(template, text):
    """Whether text holds the template's whole body: every literal, in order,
    and between two literals only what the template's vars and optional
    parts there allow (at most GAP_MAX characters each). Linear in the text
    but for the bounded gap checks."""
    parts, c = template_parts(template), canon(text)

    def from_(i, start):
        """Literal i occurs at start; the rest follows."""
        end = start + len(parts[i])
        if i == len(parts) - 1:
            return True
        lit, gap = parts[i + 2], parts[i + 1]
        j = c.find(lit, end)
        while j != -1 and j - end <= GAP_MAX:
            if gap.fullmatch(c, end, j) and from_(i + 2, j):
                return True
            j = c.find(lit, j + 1)
        return False

    if not parts[0]:
        return False
    k = c.find(parts[0])
    while k != -1:
        if from_(0, k):
            return True
        k = c.find(parts[0], k + 1)
    return False


def load_known(path):
    known = {}
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        t, tok = line.rstrip("\n").split("\t")[:2]
        if t not in ("gpl", "other", "exception") or (t == "gpl") != bool(GPL_ID.match(tok)):
            raise SystemExit(f"{path}: bad line: {line!r}")
        known[tok] = t
    return known


def normalize(expr):
    """Cargo's legacy `A/B` is `A OR B` (cargo reads it so); nothing else is
    rewritten."""
    if "/" in expr and not re.search(r"\b(?:AND|OR|WITH)\b|[()]", expr):
        return " OR ".join(p.strip() for p in expr.split("/")), "cargo slash form read as OR"
    return expr, ""


def parse(expr):
    """The SPDX expression grammar, whole, or ValueError:
        or  := and ("OR" and)*     and := op ("AND" op)*
        op  := "(" or ")" | id ["WITH" id]
    Operators are upper case; every token must be used. A tree of
    ("or", [..]), ("and", [..]), ("id", license, exception or None)."""
    toks = re.findall(r"\(|\)|[^\s()]+", expr)
    if not toks:
        raise ValueError("empty expression")
    for t in toks:
        if t not in ("(", ")") and not ID.match(t):
            raise ValueError(f"not an SPDX token: {t!r}")
    i = 0

    def peek():
        return toks[i] if i < len(toks) else None

    def op():
        nonlocal i
        t = peek()
        if t is None:
            raise ValueError("missing operand at the end")
        if t == "(":
            i += 1
            node = or_()
            if peek() != ")":
                raise ValueError("unclosed group")
            i += 1
            return node
        if t in (")", "AND", "OR", "WITH") or t.upper() in ("AND", "OR", "WITH"):
            raise ValueError(f"operand expected, found {t!r}")
        i += 1
        exc = None
        if peek() == "WITH":
            i += 1
            exc = peek()
            if exc is None or exc in ("(", ")", "AND", "OR", "WITH"):
                raise ValueError("exception expected after WITH")
            i += 1
        return ("id", t, exc)

    def seq(kind, sub, word):
        nonlocal i
        kids = [sub()]
        while peek() == word:
            i += 1
            kids.append(sub())
        return kids[0] if len(kids) == 1 else (kind, kids)

    def and_():
        return seq("and", op, "AND")

    def or_():
        return seq("or", and_, "OR")

    node = or_()
    if i != len(toks):
        raise ValueError(f"unexpected {toks[i]!r}")
    return node


def render(node):
    if node[0] == "id":
        return node[1] + (f" WITH {node[2]}" if node[2] else "")
    inner = [render(k) if k[0] == "id" or (node[0] == "or" and k[0] == "and") else f"({render(k)})" for k in node[1]]
    return f" {node[0].upper()} ".join(inner)


def judge(expr, allow, known, notices=None):
    """(problems, shipped under, dropped alternatives) of a license
    expression. It must parse whole, and every identifier must be known
    (allowlisted, or spdx-known.tsv's): an unknown one vetoes even as an OR
    operand. An OR elects the operand that passes (PREFER's order); one
    that fails, a GPL-family one included, is dropped and recorded. AND
    needs every side. A GPL-family identifier anywhere but a dropped OR
    alternative vetoes. With notices, a license is shipped under only if
    its full text is among them."""
    try:
        tree = parse(expr)
    except ValueError as e:
        return [f"malformed: {e} in {expr!r}"], None, []
    ids = []

    def walk(n):
        if n[0] == "id":
            ids.append((n[1], "license"))
            if n[2]:
                ids.append((n[2], "exception"))
        else:
            for k in n[1]:
                walk(k)
    walk(tree)
    def is_known(t, role):
        if role == "exception":
            return allow.get(t) == "exception" or known.get(t) == "exception"
        return allow.get(t) in ("license", "notice") or known.get(t) in ("gpl", "other")
    unknown = list(dict.fromkeys(t for t, role in ids if not is_known(t, role)))
    if unknown:
        return [f"unknown identifier {', '.join(unknown)} in {expr!r}"], None, []

    def ev(n):
        """(shipped under or None, why not, dropped)"""
        if n[0] == "id":
            lic, exc = n[1], n[2]
            if known.get(lic) == "gpl":
                return None, [f"GPL-family {lic}"], []
            if allow.get(lic) not in ("license", "notice"):
                return None, [f"{lic} is not allowlisted"], []
            if exc and (allow.get(exc) != "exception" or allow.get(lic) != "license"):
                return None, [f"{lic} WITH {exc} is not allowlisted"], []
            if notices is not None:
                missing = [x for x in (lic, exc) if x and not has_text(x, notices)]
                if missing:
                    return None, [f"no full text of {', '.join(missing)} in the notices"], []
            return render(n), [], []
        res = [ev(k) for k in n[1]]
        if n[0] == "and":
            if all(r[0] for r in res):
                return " AND ".join(r[0] if " OR " not in r[0] else f"({r[0]})" for r in res), [], \
                    [d for r in res for d in r[2]]
            return None, [w for r in res for w in r[1]], []
        ok = [(r, k) for r, k in zip(res, n[1]) if r[0]]
        if not ok:
            return None, [w for r in res for w in r[1]], []
        rank = lambda rk: PREFER.index(rk[0][0]) if rk[0][0] in PREFER else len(PREFER)
        best = min(ok, key=rank)
        dropped = [render(k) for r, k in zip(res, n[1]) if k is not best[1]]
        return best[0][0], [], best[0][2] + dropped

    under, why, dropped = ev(tree)
    if under is None:
        return [f"{'; '.join(dict.fromkeys(why))} in {expr!r}"], None, []
    return [], under, dropped


INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"]+)[>"]', re.M)


def load_tsv(path, cols):
    rows = []
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) != len(cols):
            raise SystemExit(f"{path}: {len(f)} fields, want {len(cols)}: {line!r}")
        rows.append(dict(zip(cols, f)))
    return rows


GRANT_COLS = ["name", "version", "features", "build_rs_sha256", "compile", "include", "grant", "selected", "keep", "drop"]
REVIEWED_COLS = ["name", "version", "path", "sha256", "what"]


def compiled_set(root, row):
    """The files a grant row's build compiles: its C sources and, from
    them, every header they include (each #include, whatever #if guards
    it), resolved as cc would (the including file's directory, then the
    include directories). Returns (relative paths, includes found nowhere
    in the package, which come from the compiler)."""
    dirs, _, minus = row["compile"].partition(";")
    todo = []
    for d in dirs.split(","):
        for f in sorted(os.listdir(os.path.join(root, d))):
            if f.endswith(".c") and not (minus and minus in f):
                todo.append(os.path.join(d, f))
    inc = row["include"].split(",")
    seen, outside = set(), set()
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        text = open(os.path.join(root, rel), "rb").read().decode("latin-1")
        for kind, name in INCLUDE.findall(text):
            cands = ([os.path.dirname(rel)] if kind == '"' else []) + inc
            hit = next((os.path.normpath(os.path.join(c, name)) for c in cands
                        if os.path.isfile(os.path.join(root, c, name))), None)
            if hit:
                todo.append(hit)
            else:
                outside.add(name)
    return seen, outside


def scan_package(name, ver, root, declared, feats, allow, known, grants, reviewed, inherited=()):
    """The license judgement of one package, from its declaration and every
    one of its files. Returns a dict: problems (each a veto), shipped
    (license shipped under), choices (rows for choices.tsv), notices
    (files that ship), withheld (license texts not shipped, and why),
    evidence (rows for file-evidence.tsv). inherited: the workspace's
    license files, for a package without its own."""
    out = {"problems": [], "shipped": None, "choices": [], "notices": [], "withheld": [], "evidence": [],
           "spdx": collections.Counter()}
    P = out["problems"]
    files, license_files = [], []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "target"))
        for f in sorted(fn):
            fp = os.path.join(dp, f)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            rel = os.path.relpath(fp, root)
            files.append(rel)
            if (LICENSE_FILE.match(f) and rel.count(os.sep) < 2) or \
                    (rel.count(os.sep) == 1 and LICENSE_DIR.match(rel.split(os.sep)[0])):
                license_files.append(rel)
    data = {rel: open(os.path.join(root, rel), "rb").read() for rel in files}
    text = {rel: b.decode("latin-1") for rel, b in data.items()}
    grant = [g for g in grants if g["name"] == name and g["version"] == ver]
    grant = grant[0] if grant else None
    compiled, dropped_texts = None, {}
    if grant:
        if feats != grant["features"]:
            P.append(f"grants.tsv is for features {grant['features']!r}, the build has {feats!r}")
        elif hashlib.sha256(data.get("build.rs", b"")).hexdigest() != grant["build_rs_sha256"]:
            P.append("build.rs is not the one grants.tsv was reviewed with")
        else:
            compiled, outside = compiled_set(root, grant)
            out["outside_includes"] = sorted(outside)
            g = flat(grant["grant"])
            covered = bare = 0
            for rel in sorted(compiled):
                t = flat(re.sub(r"(?m)^\s*(?:/\*+|\*+/?|//+)", " ", text[rel]))
                if g in t:
                    covered += 1
                    out["evidence"].append((name, ver, rel, hashlib.sha256(data[rel]).hexdigest(),
                                            f"compiled; grants {grant['selected']} or the GPL; {grant['selected']} selected"))
                elif GPL.search(text[rel]):
                    P.append(f"compiled file {rel} names the GPL without the grant")
                else:
                    bare += 1
                    out["evidence"].append((name, ver, rel, hashlib.sha256(data[rel]).hexdigest(),
                                            f"compiled; no license statement: the declared {declared}"))
            for spec_ in grant["drop"].split(","):
                rel, _, h = spec_.partition("=")
                if hashlib.sha256(data.get(rel, b"")).hexdigest() != h:
                    P.append(f"grants.tsv drop {rel} is not the reviewed file")
                dropped_texts[rel] = "the GPL alternative of the grant, not shipped under"
            keep = []
            for spec_ in grant["keep"].split(","):
                rel, _, h = spec_.partition("=")
                if hashlib.sha256(data.get(rel, b"")).hexdigest() != h:
                    P.append(f"grants.tsv keep {rel} is not the reviewed file")
                keep.append(data.get(rel, b""))
            if not has_text(grant["selected"], keep):
                P.append(f"grants.tsv keep holds no full text of {grant['selected']}")
            out["choices"].append((name, ver, f"file-level grant (grants.tsv): BSD-style or GPLv2, at your option",
                                   grant["selected"],
                                   f"{covered} compiled files carry the grant, {bare} name no license; "
                                   f"{', '.join(dropped_texts)} not shipped"))
    rev = {(r["path"], r["sha256"]): r["what"] for r in reviewed if r["name"] == name and r["version"] == ver}
    gpl_alt = False
    for rel in files:
        # SPDX lines are judged as expressions (below), not as prose.
        hit = GPL.search(SPDX_LINE.sub(b"", data[rel]).decode("latin-1"))
        is_compiled = compiled is not None and rel in compiled
        if rel in dropped_texts:
            out["withheld"].append((rel, dropped_texts[rel]))
        elif hit:
            h = hashlib.sha256(data[rel]).hexdigest()
            if is_compiled:
                pass                    # judged above: it carries the grant
            elif compiled is not None and not is_license_path(rel):
                out["evidence"].append((name, ver, rel, h, "not compiled (grants.tsv build); names the GPL"))
            elif (rel, h) in rev:
                out["evidence"].append((name, ver, rel, h, "reviewed: " + rev[(rel, h)]))
            elif is_license_path(rel) and GPL_TEXT.search(text[rel]):
                out["withheld"].append((rel, "GPL text"))   # allowed only for a dropped GPL alternative, below
            else:
                P.append(f"{rel} names the GPL: {flat(text[rel][max(0, hit.start() - 60):hit.end() + 40])!r}")
        if compiled is not None and not is_compiled and not is_license_path(rel):
            continue                    # SPDX lines of files the build leaves out are not shipped
        for m in SPDX_LINE.finditer(data[rel]):
            e = m.group(1).decode("latin-1").strip()
            out["spdx"][e] += 1
    notice_files = [os.path.join(root, r) for r in license_files if r not in dict(out["withheld"])]
    if not notice_files:
        # Path packages take their workspace's license files.
        notice_files = list(inherited)
    notices = [open(f, "rb").read() for f in notice_files]
    out["notice_files"] = notice_files
    # The declared expression, and every SPDX line of a shipped file.
    expr, how = normalize(declared)
    if not expr.strip():
        P.append("no license declared")
    else:
        probs, under, dropped = judge(expr, allow, known, notices if notices else None)
        P.extend(probs)
        out["shipped"] = under
        if under and (dropped or how):
            out["choices"].append((name, ver, declared, under,
                                   "; ".join(x for x in [how, dropped and "OR: not shipped under " + ", ".join(dropped)] if x)))
        if any(GPL_ID.match(d.split()[0]) or known.get(d) == "gpl" for d in dropped):
            gpl_alt = True
    for e, n in sorted(out["spdx"].items()):
        probs, under, dropped = judge(normalize(e)[0], allow, known, notices if notices else None)
        for pr in probs:
            P.append(f"SPDX line in {n} file(s): {pr}")
        if under and dropped:
            out["choices"].append((name, ver, f"SPDX line in {n} file(s): {e}", under, "OR: not shipped under " + ", ".join(dropped)))
    for rel, why in out["withheld"]:
        if why == "GPL text" and not gpl_alt:
            P.append(f"{rel} is a GPL text and the package offers no other license for it")
    if not notice_files:
        P.append("no license or notice file in the package")
    return out


UPSTREAM_COLS = ["name", "version", "repository", "repo", "commit", "basis", "path_in_vcs", "licenses"]
# Files cargo writes into a .crate itself: not in the repository as such.
CARGO_GENERATED = {"Cargo.toml", ".cargo_vcs_info.json", ".cargo_ok", "Cargo.lock"}


GENERATED_COLS = ["package", "version", "build_script", "build_script_sha256", "output", "generator"]


def generate(row, script, rustc_vv):
    """The bytes a generated.tsv row's build script writes, or None."""
    if row["generator"] == "rust-const-patch":
        # const PRIVATE: &str = "\<newline>...";  (no escapes but \<newline>)
        m = re.search(r'const PRIVATE: &str = "((?:[^"\\]|\\\n)*)";', script)
        if not m:
            return None
        return m.group(1).replace("\\\n", "", 1).replace("$$", row["version"].split(".")[2]).encode()
    if row["generator"] == "rustversion-expr":
        m = re.fullmatch(r"rustc 1\.(\d+)\.(\d+) \([0-9a-f]{9,} \d{4}-\d\d-\d\d\)", rustc_vv)
        if not m:   # only a stable release renders as Channel::Stable
            return None
        return (f"crate::version::Version {{\n    minor: {int(m.group(1))},\n    patch: {int(m.group(2))},\n"
                f"    channel: crate::version::Channel::Stable,\n}}\n").encode()
    return None


def crate_root(cargo_home, lock, name, ver, dest):
    """name-ver's .crate from cargo_home's registry/cache, extracted into dest
    if its sha256 is the lock's checksum; else None."""
    root_ = os.path.join(dest, f"{name}-{ver}")
    if os.path.isdir(root_):
        return root_
    lk = lock.get((name, ver))
    cache = os.path.join(cargo_home, "registry", "cache")
    cr = [c for c in (os.path.join(cache, x, f"{name}-{ver}.crate") for x in os.listdir(cache)) if os.path.exists(c)]
    if not lk or len(cr) != 1 or sha(cr[0]) != lk.get("checksum"):
        return None
    with tarfile.open(cr[0]) as t:
        safe_extract(t, dest)
    return root_ if os.path.isdir(root_) else None


REGISTRY_SRC = re.compile(r"^(.*/registry/src/[^/]+)/([A-Za-z0-9_.+-]+?)-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)/(.+)$")


def bind_build(B, src, registry_bytes, gen_rows, rustc_vv):
    """Bind every source a runtime build (build_nsh.sh, in B) compiled to the
    gate's own bytes, by rustc's dep-info of each unit: the wasm32 crates,
    and the host's proc-macros and build scripts, which generate code.
    - A relative path is a workspace source: its bytes in B/src/<top> must
      be src's (the gate's extracted, patched source).
    - .../registry/src/<index>/<name>-<version>/<file>, wherever the build's
      CARGO_HOME was: its bytes must be registry_bytes(name, version, file),
      the file in the lock's verified .crate.
    - B/target/.../out/<file> (OUT_DIR): its bytes must be what its row of
      gen_rows makes from the pinned build script (generate()).
    - Anything else is rejected."""
    bsrc = os.path.join(B, "src", os.path.basename(src))
    units = {"wasm": sorted(glob.glob(os.path.join(B, "target", "wasm32-unknown-unknown", "web", "build", "*", "*", "out", "*.d"))),
             "host": sorted(glob.glob(os.path.join(B, "target", "web", "build", "*", "*", "out", "*.d")))}
    verified, generated, bad, evidence, registries = {}, [], [], [], set()
    seen_bad = set()
    unit_pkgs = {"wasm": set(), "host": set()}
    for kind, dfiles in units.items():
        for dd in dfiles:
            unit_pkgs[kind].add(dd.split(os.sep)[-4])
            for line in open(dd):
                if line.startswith("#") or ": " not in line:
                    continue
                for f in re.split(r"(?<!\\)\s+", line.rstrip("\n").partition(": ")[2].strip()):
                    # rustc lists include_str!/include_bytes! files as written
                    # (src/../README.md): normalized, they must stay inside.
                    f = f.replace("\\ ", " ")
                    if not f:
                        continue
                    f = os.path.normpath(f)
                    if f in verified or f in generated or f in seen_bad:
                        continue
                    if not os.path.isabs(f):
                        built, ours = os.path.join(bsrc, f), os.path.join(src, f)
                        if f.startswith("..") or not (os.path.isfile(built) and os.path.isfile(ours)) \
                                or sha(built) != sha(ours):
                            bad.append((f, "not the gate's source"))
                        else:
                            verified[f] = sha(built)
                        continue
                    m = REGISTRY_SRC.match(f)
                    if m:
                        registries.add(m.group(1))
                        want_ = registry_bytes(m.group(2), m.group(3), m.group(4))
                        got_ = open(f, "rb").read() if os.path.isfile(f) else None
                        if want_ is not None and want_ == got_:
                            verified[f] = hashlib.sha256(got_).hexdigest()
                        else:
                            bad.append((f, "not the bytes of the lock's verified .crate"))
                    elif f.startswith(os.path.join(B, "target") + os.sep) and "/out/" in f:
                        generated.append(f)
                    else:
                        bad.append((f, "a compiled source outside the source, the registry and OUT_DIR"))
    seen_bad.clear()
    bad = [b_ for b_ in bad if not (b_[0] in seen_bad or seen_bad.add(b_[0]))]
    for f in sorted(generated):
        m = re.search(r"/build/([A-Za-z0-9_.+-]+)/[0-9a-f]{16}/out/([^/]+)$", f)
        row = gen_rows.get((m.group(1), m.group(2))) if m else None
        if not row:
            bad.append((f, "a generated file generated.tsv does not describe"))
            continue
        script = registry_bytes(row["package"], row["version"], row["build_script"])
        if script is None or hashlib.sha256(script).hexdigest() != row["build_script_sha256"]:
            bad.append((f, f"the build script is not the pinned {row['build_script_sha256'][:12]}"))
            continue
        want_ = generate(row, script.decode(), rustc_vv)
        got_ = open(f, "rb").read() if os.path.isfile(f) else None
        if want_ is None or got_ != want_:
            bad.append((f, f"not the bytes {row['generator']} makes"))
            continue
        evidence.append((row["package"], row["version"], os.path.relpath(f, B), hashlib.sha256(got_).hexdigest(),
                         f"generated: {row['generator']} of {row['build_script']} {row['build_script_sha256'][:12]}"))
    return {"units": units, "unit_pkgs": unit_pkgs, "verified": verified, "generated": generated, "bad": bad,
            "evidence": evidence, "registries": registries}


def upstream_licenses(root, row, repos, dest):
    """Re-check an upstream.tsv row offline; returns (problems, license
    files written under dest). The crate's files must be the tree's at
    the commit, and the commit the one the crate was published from."""
    P = []
    repo = os.path.join(repos, row["repo"] + ".git")
    commit = row["commit"]

    def git(*args):
        return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    if not os.path.isdir(repo) or git("cat-file", "-t", commit).stdout.strip() != b"commit":
        return [f"upstream commit {commit} is not in {repo}"], []
    vcs = os.path.join(root, ".cargo_vcs_info.json")
    if row["basis"] == "vcs_info":
        got = json.load(open(vcs)).get("git", {}).get("sha1") if os.path.exists(vcs) else None
        if got != commit:
            return [f"upstream.tsv commit {commit} is not the crate's .cargo_vcs_info.json ({got})"], []
        if (json.load(open(vcs)).get("path_in_vcs") or "") != row["path_in_vcs"]:
            return ["upstream.tsv path_in_vcs is not the crate's"], []
    elif row["basis"] == "tag":
        if os.path.exists(vcs):
            return ["the crate names its commit: basis must be vcs_info"], []
        tags = git("tag", "--points-at", commit).stdout.split()
        if not tags:
            return [f"upstream commit {commit} has no tag"], []
    else:
        return [f"upstream.tsv basis {row['basis']!r} not understood"], []
    tree = {}
    for line in git("ls-tree", "-r", "-z", commit).stdout.split(b"\0"):
        if line:
            meta, p = line.split(b"\t", 1)
            tree[p.decode()] = meta.split()[2].decode()
    base = row["path_in_vcs"]
    try:
        readme = tomllib.load(open(os.path.join(root, "Cargo.toml.orig"), "rb")).get("package", {}).get("readme")
    except (OSError, tomllib.TOMLDecodeError):
        readme = None
    readme_at = os.path.normpath(os.path.join(base, readme)) if isinstance(readme, str) else None
    n = 0
    for dp, dn, fn in os.walk(root):
        for f in fn:
            rel = os.path.relpath(os.path.join(dp, f), root)
            if rel in CARGO_GENERATED:
                continue
            b = open(os.path.join(root, rel), "rb").read()
            h = hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest()
            key = os.path.normpath(os.path.join(base, "Cargo.toml" if rel == "Cargo.toml.orig" else rel))
            # cargo packages a readme from outside the crate (`readme =
            # "../../README.md"`) as README.md at its top.
            if tree.get(key) != h and not (readme_at and rel == os.path.basename(readme_at)
                                           and tree.get(readme_at) == h):
                P.append(f"{rel} is not the upstream tree's at {commit[:12]}")
            n += 1
    out = []
    for spec_ in row["licenses"].split(","):
        path, _, blob = spec_.partition("=")
        if tree.get(path) != blob:
            P.append(f"upstream {path} at {commit[:12]} is not blob {blob}")
            continue
        os.makedirs(dest, exist_ok=True)
        fp = os.path.join(dest, "upstream-" + path.replace("/", "__"))
        open(fp, "wb").write(git("cat-file", "blob", blob).stdout)
        out.append(fp)
    return P, out



def report_files(out):
    """Every regular file under out but summary.json, by its relative path
    (/-separated, no . or .. part) to its sha256. Anything else under out
    (a link, a device, an unsafe name) stops the gate."""
    files = {}
    for dp, dn, fn in os.walk(out):
        for n in dn + fn:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, out).replace(os.sep, "/")
            parts = rel.split("/")
            if os.path.islink(p) or any(x in ("", ".", "..") for x in parts) or any(c in rel for c in "\t\n\r\\"):
                raise SystemExit(f"report file {rel!r} is a link or has an unsafe name")
            if n in fn:
                if not os.path.isfile(p):
                    raise SystemExit(f"report file {rel!r} is not a regular file")
                if rel != "summary.json":
                    files[rel] = sha(p)
    return dict(sorted(files.items()))

def main():
    ap = argparse.ArgumentParser()
    for n in ("archive", "archive-sha", "lock-sha", "rust-src", "rust-src-sha", "cargo", "cargo-home",
              "sdk", "runtime", "package", "app", "work", "out"):
        ap.add_argument("--" + n, required=True)
    ap.add_argument("--allow", action="append", required=True, help="an allowlist; may be repeated")
    ap.add_argument("--known", default=os.path.join(HERE, "spdx-known.tsv"))
    ap.add_argument("--grants", default=os.path.join(HERE, "grants.tsv"))
    ap.add_argument("--generated", default=os.path.join(HERE, "generated.tsv"))
    ap.add_argument("--notices", default=os.path.join(HERE, "notices.tsv"), help="reviewed full license texts")
    ap.add_argument("--reviewed", default=os.path.join(HERE, "reviewed.tsv"))
    ap.add_argument("--upstream-tsv", default=os.path.join(HERE, "upstream.tsv"))
    ap.add_argument("--upstream", help="directory of the bare clones upstream.tsv names")
    ap.add_argument("--patch", action="append", default=[], metavar="FILE=SHA256",
                    help="a patch applied to the source (patch -p1), pinned; may be repeated")
    ap.add_argument("--features", default="published-page", help="nsh-platform-web's features of the runtime")
    ap.add_argument("--build", help="build_nsh.sh's output: the runtime must be its, and the package is "
                                    "made again with its nsh from --app-file")
    ap.add_argument("--app-file", action="append", default=[], metavar="NAME=PATH",
                    help="a file of the app as nsh package reads it (with --build); may be repeated")
    ap.add_argument("--ignore", action="append", default=[], help="a file of --package that does not ship "
                                                                   "(a builder's marker); recorded")
    ap.add_argument("--rustc-commit", default="20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
    a = ap.parse_args()
    load_notice_catalog(a.notices)
    if os.path.exists(a.work):
        raise SystemExit(f"{a.work} exists")
    os.makedirs(a.work)
    # Every file in OUT is the gate's (summary.json's report_files).
    if os.path.exists(a.out) and (not os.path.isdir(a.out) or os.listdir(a.out)):
        raise SystemExit(f"{a.out} exists and is not an empty directory")
    os.makedirs(a.out, exist_ok=True)
    allow = {}
    for f in a.allow:
        allow.update(rc.load_allow(f))
    known = load_known(a.known)
    grants = load_tsv(a.grants, GRANT_COLS)
    reviewed = load_tsv(a.reviewed, REVIEWED_COLS)
    upstream = {(r["name"], r["version"]): r for r in load_tsv(a.upstream_tsv, UPSTREAM_COLS)}
    # summary.json: schema nsh-gate-report/1. status is "pass" only with no
    # veto; package_files lists every judged file of --package by sha256;
    # report_files every other file of OUT, notices/ included, by sha256.
    vetoes, info = [], {"schema": "nsh-gate-report/1"}
    evidence = []           # rows of file-evidence.tsv

    def veto(kind, what, why):
        vetoes.append({"kind": kind, "what": what, "why": why})

    # 1. The source.
    if sha(a.archive) != a.archive_sha:
        raise SystemExit("the archive is not the pinned one")
    with tarfile.open(a.archive) as t:
        safe_extract(t, os.path.join(a.work, "src"))
    tops = os.listdir(os.path.join(a.work, "src"))
    if len(tops) != 1:
        raise SystemExit(f"archive has {tops} at the top")
    SRC = os.path.join(a.work, "src", tops[0])
    lockp = os.path.join(SRC, "Cargo.lock")
    if sha(lockp) != a.lock_sha:
        raise SystemExit("Cargo.lock is not the pinned one")
    patches = {}
    for spec_ in a.patch:
        path, _, want = spec_.partition("=")
        if sha(path) != want:
            raise SystemExit(f"{path} is not the pinned patch {want}")
        r = subprocess.run(["patch", "-p1", "--forward"], cwd=SRC, stdin=open(path, "rb"), capture_output=True)
        if r.returncode:
            raise SystemExit(f"{path} does not apply: {r.stdout.decode()[-400:]}")
        patches[os.path.basename(path)] = want
    if sha(lockp) != a.lock_sha:
        raise SystemExit("a patch changed Cargo.lock")
    lock = tomllib.load(open(lockp, "rb"))
    LOCK = {(p["name"], p["version"]): p for p in lock["package"]}
    if sha(a.rust_src) != a.rust_src_sha:
        raise SystemExit("rust-src is not the pinned one")
    with tarfile.open(a.rust_src) as t:
        safe_extract(t, os.path.join(a.work, "rust"))
    RTOP = os.path.join(a.work, "rust", os.listdir(os.path.join(a.work, "rust"))[0])
    commit = open(os.path.join(RTOP, "git-commit-hash")).read().strip()
    if commit != a.rustc_commit:
        raise SystemExit(f"rust-src is {commit}, the runtime's rustc is {a.rustc_commit}")
    LIB = os.path.join(RTOP, "rust-src", "lib", "rustlib", "src", "rust", "library")
    info["source"] = {"archive": a.archive_sha, "cargo_lock": a.lock_sha, "rust_src": a.rust_src_sha,
                      "rustc": open(os.path.join(RTOP, "version")).read().strip(), "patches": patches,
                      "features": a.features}

    # 2. The closure, from cargo.
    env = dict(os.environ, CARGO_HOME=os.path.abspath(a.cargo_home),
               CARGO_TARGET_DIR=os.path.join(os.path.abspath(a.work), "target"))
    fmt = "{p}|{f}|{l}"

    def tree(cwd, pkgs, extra, e, env):
        args = [a.cargo, "tree", "--locked", "--offline", "--target", "wasm32-unknown-unknown",
                "-e", e, "--prefix", "none", "-f", fmt]
        for p in pkgs:
            args += ["-p", p]
        out = run(args + extra, cwd=cwd, env=env)
        rows = set()
        for line in out.splitlines():
            line = line.removesuffix(" (*)")
            if not line:
                continue          # cargo tree separates the -p roots by a blank line
            m = re.match(r"^(\S+) v(\S+)(?: \(proc-macro\))?(?: \((?!proc-macro\))([^)]*)\))?(?: \(proc-macro\))?\|([^|]*)\|(.*)$", line)
            if not m:
                raise SystemExit(f"cargo tree line not understood: {line!r}")
            rows.add((m.group(1), m.group(2), m.group(3) or "", m.group(4), m.group(5)))
        return rows

    # What is linked, and with proc-macros: their expansions (and what they
    # embed) are compiled into the runtime too, so their packages and theirs
    # are in the license closure ("compile-time" in packages.tsv).
    feats_ = ["--no-default-features", "--features", a.features]
    linked = tree(SRC, ["nsh-platform-web"], feats_, "normal,no-proc-macro", env)
    with_macros = tree(SRC, ["nsh-platform-web"], feats_, "normal", env)
    linked_keys = {(r[0], r[1]) for r in linked}
    macro_rows = {r for r in with_macros if (r[0], r[1]) not in linked_keys}
    # std's manifests use cargo-features (public-dependency): nightly syntax.
    std = tree(LIB, ["std", "panic_abort"], [], "normal,no-proc-macro", dict(env, RUSTC_BOOTSTRAP="1"))
    info["closure"] = {"nsh": len(linked), "compile_time": len(macro_rows), "std": len(std)}

    # The packages: (name, version) -> dict.
    pkgs = {}
    crates_dir = os.path.join(a.work, "crates")
    os.makedirs(crates_dir)
    for name, ver, path, feats, lic in sorted(linked | macro_rows | std):
        row = (name, ver, path, feats, lic)
        key = (name, ver, "std" if row in std else "compile-time" if row in macro_rows else "nsh")
        if path:
            root = os.path.realpath(path)
            if not (root.startswith(os.path.realpath(SRC) + os.sep) or root.startswith(os.path.realpath(LIB) + os.sep)):
                veto("package", f"{name} {ver}", f"path package outside the pinned sources: {path}")
                continue
        elif key[2] == "std":
            root = os.path.join(LIB, "vendor", f"{name}-{ver}")
            if not os.path.isdir(root):
                veto("package", f"{name} {ver}", "std dependency not vendored in rust-src")
                continue
        else:
            lk = LOCK.get((name, ver))
            if not lk or not lk.get("checksum"):
                veto("package", f"{name} {ver}", "not a registry package of the lock")
                continue
            crate = [os.path.join(d, f"{name}-{ver}.crate") for d in
                     (os.path.join(a.cargo_home, "registry", "cache", x) for x in
                      os.listdir(os.path.join(a.cargo_home, "registry", "cache")))]
            crate = [c for c in crate if os.path.exists(c)]
            if len(crate) != 1 or sha(crate[0]) != lk["checksum"]:
                veto("package", f"{name} {ver}", "no .crate with the lock's checksum")
                continue
            with tarfile.open(crate[0]) as t:
                safe_extract(t, crates_dir)
            root = os.path.join(crates_dir, f"{name}-{ver}")
        pkgs.setdefault((name, ver), {"name": name, "version": ver, "root": root, "license": lic,
                                      "in": set(), "features": feats})["in"].add(key[2])

    # 3. Binding to the runtime.
    nm = run([os.path.join(a.sdk, "bin", "llvm-nm"), "--defined-only", a.runtime])
    syms = [l.split()[-1] for l in nm.splitlines() if l.split() and l.split()[-2] in "TtWDdBbRr"]
    rust = [s for s in syms if s.startswith("_R")]
    plain = sorted({s for s in syms if not s.startswith(("_R", ".L"))})
    dem = run([os.path.join(a.sdk, "bin", "llvm-cxxfilt")], input="\n".join(rust))
    crate_names = collections.defaultdict(set)
    for p in pkgs.values():
        crate_names[p["name"].replace("-", "_")].add((p["name"], p["version"]))
        # A library may be renamed in its own manifest ([lib] name).
        try:
            m = tomllib.load(open(os.path.join(p["root"], "Cargo.toml"), "rb"))
            if m.get("lib", {}).get("name"):
                crate_names[m["lib"]["name"]].add((p["name"], p["version"]))
        except (OSError, tomllib.TOMLDecodeError):
            pass
    roots = collections.Counter()
    for line in dem.splitlines():
        for r in re.findall(r"(?<![\w:])([A-Za-z_][A-Za-z0-9_]*)::", line):
            roots[r] += 1
    used = set()
    for r, n in sorted(roots.items()):
        if r == "__rustc":
            # rustc's own namespace for the allocator shim it generates
            # (__rustc::__rust_alloc and kin), linked with std.
            used |= {(p["name"], p["version"]) for p in pkgs.values() if p["name"] == "std"}
        elif r in crate_names:
            used |= crate_names[r]
        elif r in ("dyn", "impl", "for", "as", "unsafe", "fn", "extern", "const", "mut"):
            continue
        else:
            veto("symbol", r, f"{n} Rust symbols name crate {r!r}, which is not in the closure")
    # Unmangled symbols: the crate whose sources define them. Exact shapes
    # only: the linker's and rustc's synthetic names; a C function's static
    # (`func.var`), by its function; a name a C macro pastes together
    # (`ZSTD_BtFindBestMatch_##dictMode##_##mls`), by its pasted prefix.
    synth = re.compile(r"^(?:__stack_pointer|__indirect_function_table|anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+)$")
    owner = {}
    for s_ in plain:
        if synth.match(s_):
            owner[s_] = None
        else:
            owner[s_] = s_.split(".", 1)[0]
    defs = collections.defaultdict(set)
    pasted = collections.defaultdict(set)
    ctoks = collections.defaultdict(set)
    want = {o for o in owner.values() if o}
    for p in pkgs.values():
        for dp, dn, fn in os.walk(p["root"]):
            for f in fn:
                if not f.endswith((".c", ".h", ".rs", ".S", ".s")):
                    continue
                try:
                    text = open(os.path.join(dp, f), "rb").read().decode("latin-1")
                except OSError:
                    continue
                for w in want & set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)):
                    defs[w].add((p["name"], p["version"]))
                if f.endswith((".c", ".h")):
                    ctoks[(p["name"], p["version"])] |= set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text))
                    for w in re.findall(r"([A-Za-z_][A-Za-z0-9_]{5,})\s*##", text):
                        pasted[w].add((p["name"], p["version"]))
    synthetic = 0
    for s_ in plain:
        o = owner[s_]
        if o is None:
            synthetic += 1
            continue
        got = defs.get(o) or set().union(*[v for k, v in pasted.items() if o.startswith(k)] or [set()])
        if not got:
            # Pasted by a macro of two arguments (xxhash's XXH_NAME2(A, B) is
            # A##B): both halves are tokens of the same crate's C sources.
            got = {k for k, t in ctoks.items()
                   if any(o[:i + 1] in t and o[i + 1:] in t for i, c in enumerate(o[:-1]) if c == "_")}
        if not got:
            veto("symbol", s_, "unmangled symbol defined by no source of the closure")
        used |= got
    info["runtime"] = {"sha256": sha(a.runtime), "rust_symbols": len(rust), "plain_symbols": len(plain), "synthetic_symbols": synthetic,
                       "packages_with_symbols": len(used)}
    # Source paths in the runtime and the shipped wasm.
    shipped_wasm = [f for f in os.listdir(a.package) if re.match(r"^nsh\.[0-9a-f]+\.wasm$", f)]
    if len(shipped_wasm) != 1:
        veto("package", "nsh.*.wasm", f"expected one shipped wasm, found {shipped_wasm}")
    paths = {}
    for label, path in [("runtime", a.runtime)] + [("shipped", os.path.join(a.package, f)) for f in shipped_wasm]:
        data = open(path, "rb").read()
        reg = set(re.findall(rb"registry/src/index\.crates\.io-[0-9a-f]+/([A-Za-z0-9_.+-]+?)-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)/", data))
        rs = set(re.findall(rb"/rustc/([0-9a-f]{40})/library/([a-z_]+)/", data))
        ws = set(re.findall(rb"(?<![\w/])crates/([a-z0-9_-]+)/src/", data))
        paths[label] = {"registry": len(reg), "rustc": len(rs), "workspace": len(ws)}
        for n, v in sorted(reg):
            n, v = n.decode(), v.decode()
            if (n, v) not in pkgs:
                veto("path", f"{label}: {n}-{v}", "a source path of a crate outside the closure")
        for c, lib in sorted(rs):
            if c.decode() != a.rustc_commit:
                veto("path", f"{label}: /rustc/{c.decode()}", "std from another rustc")
            elif not any(p["name"] == lib.decode() and "std" in p["in"] for p in pkgs.values()):
                veto("path", f"{label}: library/{lib.decode()}", "std crate outside std's closure")
        for c in sorted(ws):
            if (c.decode(), "0.9.0") not in pkgs:
                veto("path", f"{label}: crates/{c.decode()}", "workspace crate outside the closure")
    info["paths"] = paths

    # 3b. The build of the runtime (build_nsh.sh): its provenance, and every
    # Rust source it compiled (its dep-info) in a package of the closure.
    if a.build:
        B = os.path.abspath(a.build)
        prov = json.load(open(os.path.join(B, "provenance.json")))
        want = {"archive": a.archive_sha, "cargo_lock": a.lock_sha}
        for k, v in want.items():
            if prov["source"].get(k) != v:
                veto("build", k, f"the build's {k} is {prov['source'].get(k)}, not {v}")
        if prov.get("patches", {}) != patches:
            veto("build", "patches", f"the build applied {prov.get('patches')}, the gate {patches}")
        if f"--features {a.features} " not in prov["commands"]["runtime"] + " ":
            veto("build", "features", f"the build's runtime is {prov['commands']['runtime']!r}")
        if a.rustc_commit[:9] not in prov["rust"]["rustc"]:
            veto("build", "rustc", f"the build's rustc is {prov['rust']['rustc']}")
        for rel, h in prov["outputs"].items():
            if sha(os.path.join(B, rel)) != h:
                veto("build", rel, "differs from the build's provenance")
        if prov["outputs"].get("runtime/web/nsh-browser.wasm") != sha(a.runtime):
            veto("build", "runtime", "--runtime is not the build's nsh-browser.wasm")
        # Every crate the runtime build compiled, by rustc's own dep-info:
        # its bytes (bind_build).
        lock_extract = os.path.join(a.work, "lock-crates")

        def registry_bytes(name, ver, rel):
            """The bytes of rel in the lock's verified .crate of name-ver."""
            if (name, ver) in pkgs and not pkgs[(name, ver)]["root"].startswith(os.path.realpath(SRC)):
                root_ = pkgs[(name, ver)]["root"]
            else:
                root_ = crate_root(a.cargo_home, LOCK, name, ver, lock_extract)
            fp = os.path.join(root_, rel) if root_ else None
            return open(fp, "rb").read() if fp and os.path.isfile(fp) else None

        gen_rows = {(r["package"], r["output"]): r for r in load_tsv(a.generated, GENERATED_COLS)}
        rustc_vv = open(os.path.join(B, "logs", "rustc-vV.txt")).read().splitlines()[0]
        bb = bind_build(B, SRC, registry_bytes, gen_rows, rustc_vv)
        units, unit_pkgs, verified, bad = bb["units"], bb["unit_pkgs"], bb["verified"], bb["bad"]
        generated = bb["generated"]
        evidence += bb["evidence"]
        for f, why in bad:
            veto("build", f, why)
        # Every rustc the build ran has its dep-info, and every package of
        # the closure was compiled.
        log = open(os.path.join(B, "logs", "runtime.log")).read()
        ran = len(re.findall(r"Running `\S*rustc --crate-name", log))
        if ran != len(units["wasm"]) + len(units["host"]):
            veto("build", "dep-info", f"{ran} rustc invocations in runtime.log, "
                                      f"{len(units['wasm']) + len(units['host'])} dep-info files")
        linked_names = {k[0] for k in linked_keys}
        for n_ in sorted(linked_names - unit_pkgs["wasm"]):
            veto("build", n_, "a linked package of the closure the build did not compile for wasm32")
        for n_ in sorted(unit_pkgs["wasm"] - linked_names):
            veto("build", n_, "the build compiled a wasm32 package outside the closure")
        # Every registry package of the closure, whole, as the build saw it.
        if len(bb["registries"]) > 1:
            veto("build", "registry", f"sources from more than one registry: {sorted(bb['registries'])}")
        for (n_, v_), p_ in sorted(pkgs.items()):
            if p_["root"].startswith(crates_dir + os.sep):
                theirs = [d for r_ in bb["registries"] for d in [os.path.join(r_, f"{n_}-{v_}")] if os.path.isdir(d)]
                if len(theirs) != 1:
                    veto("build", f"{n_} {v_}", "not in the build's CARGO_HOME registry/src")
                    continue
                for dp, dn, fn in os.walk(p_["root"]):
                    for f in fn:
                        rel = os.path.relpath(os.path.join(dp, f), p_["root"])
                        t_ = os.path.join(theirs[0], rel)
                        if not os.path.isfile(t_) or sha(t_) != sha(os.path.join(dp, f)):
                            veto("build", f"{n_} {v_}: {rel}", "the build's registry source is not the verified .crate's")
        bound = {os.path.relpath(f, B): sha(f) for f in
                 [os.path.join(B, "provenance.json"), *glob.glob(os.path.join(B, "logs", "*")),
                  os.path.join(B, prov["dep_info"]["runtime"]), *units["wasm"], *units["host"]]}
        info["build"] = {"provenance": sha(os.path.join(B, "provenance.json")),
                         "units": {k: len(v) for k, v in units.items()}, "rustc_invocations": ran,
                         "sources_verified": len(verified), "generated": len(generated), "rejected": len(bad),
                         "registries": sorted(os.path.relpath(r_, B) if r_.startswith(B) else "CARGO_HOME:" + r_.split("/registry/src/", 1)[1]
                                              for r_ in bb["registries"]),
                         "bound_files": bound}

    # 4 and 5. Licenses and notices.
    notices = os.path.join(a.out, "notices")
    os.makedirs(notices, exist_ok=True)
    choices, lic_rows = [], []
    for (name, ver), p in sorted(pkgs.items()):
        inherited = []
        if p["in"] <= {"nsh", "compile-time"} and p["root"].startswith(os.path.realpath(SRC)):
            inherited = [os.path.join(SRC, "LICENSE-APACHE")]
        elif "std" in p["in"] and p["root"].startswith(os.path.realpath(LIB)):
            # The license files of the directories it is in, up to library/
            # (compiler-builtins' LICENSE.txt), then Rust's own.
            inherited, d = [], os.path.dirname(p["root"])
            while d.startswith(os.path.realpath(LIB) + os.sep):
                inherited += [os.path.join(d, f) for f in sorted(os.listdir(d))
                              if LICENSE_FILE.match(f) and os.path.isfile(os.path.join(d, f))]
                d = os.path.dirname(d)
            inherited += [os.path.join(RTOP, f) for f in ("COPYRIGHT", "LICENSE-APACHE", "LICENSE-MIT")]
        up = upstream.get((name, ver))
        if up and not inherited:
            if not a.upstream:
                veto("notice", f"{name} {ver}", "its license file is upstream (upstream.tsv) and --upstream is not given")
            else:
                probs, inherited = upstream_licenses(p["root"], up, a.upstream, os.path.join(a.work, "upstream", f"{name}-{ver}"))
                for pr in probs:
                    veto("notice", f"{name} {ver}", pr)
                if not probs:
                    evidence.append((name, ver, "-", up["commit"], f"license from {up['repository']} at {up['commit']} "
                                     f"({up['basis']}); every file of the crate equals that tree's"))
        r = scan_package(name, ver, p["root"], p["license"], p["features"], allow, known, grants, reviewed, inherited)
        for pr in r["problems"]:
            veto("license", f"{name} {ver}", pr)
        choices.extend(r["choices"])
        evidence.extend(r["evidence"])
        d = os.path.join(notices, f"{name}-{ver}")
        os.makedirs(d, exist_ok=True)
        for fp in r["notice_files"]:
            rel = os.path.relpath(fp, p["root"]) if fp.startswith(p["root"] + os.sep) else os.path.basename(fp)
            # Not hidden: .licenses/X is copied as licenses__X.
            shutil.copyfile(fp, os.path.join(d, rel.replace(os.sep, "__").lstrip(".")))
        for rel, why in r["withheld"]:
            evidence.append((name, ver, rel, sha(os.path.join(p["root"], rel)), "license text not shipped: " + why))
        lic_rows.append((name, ver, ",".join(sorted(p["in"])), p["license"], r["shipped"] or "-",
                         "yes" if (name, ver) in used else "no",
                         ";".join(f"{k}={v}" for k, v in r["spdx"].most_common()) or "-",
                         ",".join(os.path.basename(f) for f in r["notice_files"]) or "-"))

    # 6. The package.
    src_by_hash = collections.defaultdict(list)
    for dp, dn, fn in os.walk(SRC):
        for f in fn:
            fp = os.path.join(dp, f)
            if os.path.isfile(fp) and not os.path.islink(fp):
                src_by_hash[sha(fp)].append(os.path.relpath(fp, SRC))
    app_by_hash = {sha(os.path.join(a.app, f)): f for f in os.listdir(a.app)
                   if os.path.isfile(os.path.join(a.app, f))}
    file_rows = []
    if a.build:
        # 6 with --build: the package is nsh package's, made again here by
        # the build's nsh (pinned source) from its runtime and the app.
        app = os.path.join(a.work, "app")
        os.makedirs(app)
        staged = {}
        for spec_ in a.app_file:
            name, _, path = spec_.partition("=")
            shutil.copyfile(path, os.path.join(app, name))
            staged[name] = sha(path)
        info["app"] = staged
        repro = os.path.join(a.work, "repro")
        r = subprocess.run([os.path.join(B, "bin", "nsh"), "package", "--target", "web", "-o", repro, "."], cwd=app,
                           env={"HOME": os.environ.get("HOME", "/"), "PATH": "/usr/bin:/bin",
                                "NSH_RUNTIME": os.path.join(B, "runtime")}, capture_output=True, text=True)
        open(os.path.join(a.out, "package.log"), "w").write(r.stdout + r.stderr)
        made = os.listdir(repro) if r.returncode == 0 else []
        if len(made) != 1:
            veto("package", "nsh package", f"failed or made {made}: see package.log")
            made_dir = None
        else:
            made_dir = os.path.join(repro, made[0])

        def files_of(d):
            out = {}
            for dp, dn, fn in os.walk(d):
                for f in fn:
                    out[os.path.relpath(os.path.join(dp, f), d)] = os.path.join(dp, f)
            return out
        shipped = {k: v for k, v in files_of(a.package).items() if k not in a.ignore}
        info["ignored"] = sorted(set(files_of(a.package)) - set(shipped))
        again = files_of(made_dir) if made_dir else {}
        for rel in sorted(set(again) - set(shipped)):
            veto("package", rel, "nsh package makes it and the package does not have it")
        for rel, fp in sorted(shipped.items()):
            h = sha(fp)
            if rel not in again:
                veto("package", rel, "not a file nsh package makes")
                file_rows.append((rel, h, "UNATTRIBUTED", "-"))
                continue
            same = h == sha(again[rel])
            if not same and rel.endswith((".gz", ".br")):
                raw = gzip.open(fp).read() if rel.endswith(".gz") else \
                    subprocess.run(["brotli", "-dc", fp], check=True, capture_output=True).stdout
                same = rel[:-3] in shipped and hashlib.sha256(raw).hexdigest() == sha(shipped[rel[:-3]]) \
                    and sha(shipped[rel[:-3]]) == sha(again.get(rel[:-3], "/dev/null"))
            if not same:
                veto("package", rel, "differs from nsh package's")
                continue
            base = os.path.basename(rel)
            if re.match(r"^nsh\.[0-9a-f]+\.wasm", base):
                lic = "the Rust closure (packages.tsv, notices/)"
            elif re.match(r"^(?:app|host)\.[0-9a-f]+\.js", base):
                lic = "the app (its SPDX line)"
            else:
                lic = "NSH's Apache-2.0 (its web sources)"
            file_rows.append((rel, h, "nsh package (build_nsh.sh, pinned source) from the runtime and the app", lic))
        info["package"] = {"files": len(shipped), "reproduced": len(file_rows)}
    for dp, dn, fn in os.walk(a.package) if not a.build else ():
        for f in sorted(fn):
            fp = os.path.join(dp, f)
            rel = os.path.relpath(fp, a.package)
            h = sha(fp)
            if f.endswith((".gz", ".br")):
                orig = fp[:-3]
                if not os.path.exists(orig):
                    veto("package", rel, "compressed file without its original")
                    continue
                raw = gzip.open(fp).read() if f.endswith(".gz") else \
                    subprocess.run(["brotli", "-dc", fp], check=True, capture_output=True).stdout
                how = "compressed copy of " + os.path.basename(orig) if hashlib.sha256(raw).hexdigest() == sha(orig) else None
                if not how:
                    veto("package", rel, "compressed file differs from its original")
                    continue
                file_rows.append((rel, h, how, "as its original"))
            elif h in app_by_hash:
                file_rows.append((rel, h, "the app: freebsd/nsh/" + app_by_hash[h], "the app's SPDX line"))
            elif h in src_by_hash:
                s = src_by_hash[h][0]
                lic_note = "NSH's Apache-2.0"
                if s.endswith("katex.pack.zst"):
                    lic_note = "OFL-1.1 (" + os.path.join(os.path.dirname(s), "katex.LICENSE.txt") + ")"
                    if allow.get("OFL-1.1") != "license":
                        veto("license", rel, "KaTeX fonts: OFL-1.1 is not allowlisted")
                file_rows.append((rel, h, "byte copy of " + s, lic_note))
            elif f in shipped_wasm:
                file_rows.append((rel, h, "the runtime as nsh package pruned it; closure above",
                                  "the Rust closure"))
                veto("package", rel, "the pruning of the runtime is not reproduced: the shipped wasm is bound to "
                                     "the closure by its source paths only")
            else:
                file_rows.append((rel, h, "UNATTRIBUTED", "-"))
                veto("package", rel, "not a byte copy of a pinned file (transformed by nsh package?)")

    # Outputs.
    with open(os.path.join(a.out, "packages.tsv"), "w") as f:
        f.write("name\tversion\tclosure\tdeclared\telected\tsymbols\tspdx_lines\tnotice_files\n")
        for r in lic_rows:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(a.out, "choices.tsv"), "w") as f:
        f.write("name\tversion\tdeclared\tshipped under\tbasis\n")
        for r in choices:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(a.out, "file-evidence.tsv"), "w") as f:
        f.write("name\tversion\tfile\tsha256\tstatus\n")
        for r in evidence:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(a.out, "files.tsv"), "w") as f:
        f.write("file\tsha256\torigin\tlicense\n")
        for r in sorted(file_rows):
            f.write("\t".join(r) + "\n")
    with open(os.path.join(a.out, "vetoes.txt"), "w") as f:
        for v in vetoes:
            f.write(f"{v['kind']}\t{v['what']}\t{v['why']}\n")
    info["package_files"] = {r[0]: r[1] for r in sorted(file_rows)}
    info["gate"] = {"nshclosure.py": sha(os.path.abspath(__file__)),
                    **{os.path.basename(f): sha(f) for f in [*a.allow, a.known, a.grants, a.reviewed, a.upstream_tsv, a.generated, a.notices]}}
    info["vetoes"] = len(vetoes)
    info["status"] = "pass" if not vetoes else "veto"
    info["report_files"] = report_files(a.out)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(info, f, indent=1)
        f.write("\n")
    print(json.dumps(info, indent=1))
    by = collections.Counter(v["kind"] for v in vetoes)
    print(f"{len(vetoes)} vetoes {dict(by)}")
    return 1 if vetoes else 0


if __name__ == "__main__":
    sys.exit(main())
