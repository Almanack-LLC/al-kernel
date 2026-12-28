#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# The notices a root must carry, from the closure of its programs
# (closure.py's closure.tsv), written into the closure's directory:
#
#   notices.py --closure DIR --src SRC --objtop OBJTOP --rules licenses.tsv \
#       --templates SPDX_TEMPLATE_DIR --template-pins spdx-templates.tsv
#
# For each distinct file of closure.tsv (its bytes checked against the
# recorded sha256 again):
#   - licensed by its own notice: its leading comment block, verbatim
#     (notices/files/<source path>). The block must classify as the whole
#     file does (closure.notice) and hold every line of the file's first
#     16 KiB that says "copyright"; otherwise the whole file is shipped;
#   - licensed by a rule of licenses.tsv: the rule's evidence files, whole
#     (COPYRIGHT, a component's LICENSE; a generator's sources by their own
#     notices, as above), and the file's own leading block when it has a
#     copyright line;
#   - each --data file (a data file of the root, from the source tree) by
#     its own notice, as above;
#   - for each license its SPDX line names, the full text: the pinned SPDX
#     template with its original text (notices/licenses/<id>.txt). A license
#     with no pinned template must have its body in the file's own block.
# A generated file's #line directives name the build's directories: in a notice
# they name /usr/src and /usr/obj instead, as the compiler's prefix maps do, so
# that the notices do not depend on where the root was built (source_sha256 is
# still the generated file's own). A notice that names them elsewhere fails.
# Outputs: notices/ ; notices.tsv (notice, sha256, kind, source,
# source_sha256, license, programs); NOTICES.txt (every notice, in
# notices.tsv's order); and in summary.json "notices" (schema root-notices/1:
# files, counts, problems) and "report_files" (every file of DIR but
# summary.json, by sha256). Exit status 1 on any problem: nothing is waived.
# Run with python3 -I.
import argparse
import collections
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import closure as cl  # noqa: E402

COMMENT_C = re.compile(r"\A(?:[ \t]*(?:/\*.*?\*/|//[^\n]*)?[ \t]*\n)+", re.S)
COMMENT_SH = re.compile(r"\A(?:#![^\n]*\n)?(?:[ \t]*(?:#[^\n]*)?\n)+")
C_LIKE = (".c", ".h", ".S", ".s", ".y", ".l", ".inc", ".cc", ".cpp", ".hpp", ".pat", ".def")
SPDX_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*(?:\(no SPDX\))?")
# Licenses with no pinned template whose body must be in the file's block.
BODY = {
    "BSD-1-Clause": "redistribution and use in source and binary forms",
    "BSD-4-Clause": "redistribution and use in source and binary forms",
    "BSD-4.3TAHOE": "redistribution and use",
    "MIT-CMU": "permission to use, copy, modify",
    "RSA-MD": "license to copy and use this software is granted",
}
# Notice classes whose block only refers to a license (OpenSSL 3: "Licensed
# under the Apache License 2.0 ... in the file LICENSE"): the block, and the
# license's pinned full text.
NO_SPDX_FULL = {"Apache-2.0(no SPDX)": "Apache-2.0"}


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


# Data files whose notice is their leading block of # comments, whatever
# their name: the scoped notices of the C.UTF-8 LC_CTYPE inputs.
HASH_COMMENT_NOTICES = {"unicode-3.0-charmap", "cldr-generated", "utf8proc-generated"}


def map_lines(b, prefixes):
    """The #line directives of b with each (directory, name) prefix replaced."""
    for old, new in prefixes:
        b = re.sub(rb'(?m)^(#[ \t]*(?:line[ \t]+)?\d+[ \t]+")' + re.escape(os.fsencode(old)) + rb'(?=/)',
                   lambda m: m[1] + os.fsencode(new), b)
    return b


def leading_block(rel, text, hash_comments=False):
    """The file's leading comments (and blank lines), or None."""
    pat = COMMENT_C if rel.endswith(C_LIKE) and not hash_comments else COMMENT_SH
    if not hash_comments and "." in os.path.basename(rel) and not rel.endswith(C_LIKE) \
            and not rel.endswith((".sh", ".awk")):
        return None
    m = pat.match(text)
    return m.group(0) if m and m.group(0).strip() else None


def copyright_lines(text):
    return [ln.strip() for ln in text[:16384].splitlines() if "copyright" in ln.lower()]


def own_notice(rel, data, license_of_file):
    """(text, kind): the verbatim leading block when it carries the whole
    notice, else the whole file."""
    text = data.decode("utf-8", "replace")
    block = leading_block(rel, text)
    if block is not None:
        import tempfile
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(block.encode("utf-8", "surrogateescape"))
        try:
            same = cl.notice(f.name) == license_of_file
        finally:
            os.unlink(f.name)
        if same and all(ln in block for ln in copyright_lines(text)):
            return block, "header"
    return text, "whole-file"


def render_template(t):
    t = re.sub(r"<<var;(?:[^>]|>(?!>))*?original=\"((?:[^\"\\]|\\.)*)\"(?:[^>]|>(?!>))*>>",
               lambda m: m.group(1).replace('\\"', '"'), t)
    t = t.replace("<<beginOptional>>", "").replace("<<endOptional>>", "")
    if "<<" in t:
        raise SystemExit("an SPDX template part is not understood")
    return t


def tokens(expr):
    return [x for x in SPDX_TOKEN.findall(expr) if x not in ("AND", "OR", "WITH")]


def main():
    ap = argparse.ArgumentParser()
    for x in ("closure", "src", "objtop", "rules", "templates", "template_pins"):
        ap.add_argument("--" + x.replace("_", "-"), required=True)
    ap.add_argument("--scoped", help="scoped-allow.tsv, as given to closure.py")
    ap.add_argument("--repo", action="append", default=[], metavar="REPOREL",
                    help="a file of this repository (freebsd/root/...) the root ships, licensed by its own notice")
    ap.add_argument("--data", action="append", default=[], metavar="SRCREL",
                    help="a data file the root ships (or makes from), licensed by its own notice")
    a = ap.parse_args()
    d, src, objtop = a.closure, os.path.realpath(a.src), os.path.realpath(a.objtop)
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(d, "notices")):
        raise SystemExit(f"{d}/notices exists: run closure.py into a new directory first")
    problems = []
    rules = cl.load_rules(a.rules)
    scoped = cl.load_scoped(a.scoped)
    pins = {}
    for line in open(a.template_pins):
        if line.startswith("#") or not line.strip():
            continue
        lid, _, h = line.rstrip("\n").split("\t")[:3]
        pins[lid] = h

    rows = [r.rstrip("\n").split("\t") for r in open(os.path.join(d, "closure.tsv"))][1:]
    files = collections.OrderedDict()   # (kind, path) -> row, programs
    progs = collections.defaultdict(set)
    for r in rows:
        prog, kind, lic, basis, h, path, origin = r
        files[(kind, path)] = r
        progs[(kind, path)].add(prog)

    notices = {}   # notice rel -> (text bytes, kind, source, source sha, license, programs)
    need_full = set()   # scoped tokens whose full text a scoped file must supply

    def add(rel, text, kind, source, ssha, lic, pr):
        b = text.encode("utf-8", "surrogateescape") if isinstance(text, str) else text
        if source.startswith("obj/"):
            b = map_lines(b, ((src, "/usr/src"), (objtop, "/usr/obj")))
        if os.fsencode(src) in b or os.fsencode(objtop) in b:
            problems.append(f"{rel}: names the build directory")
        if rel in notices and notices[rel][0] != b:
            problems.append(f"{rel}: two different notices")
            return
        old = notices.get(rel)
        notices[rel] = (b, kind, source, ssha, lic, (old[5] if old else set()) | pr)

    def locate(kind, path):
        if os.path.isabs(path):
            return path
        if kind == "generated":
            return os.path.join(objtop, path)
        if kind == "repo":
            return os.path.join(here, path)
        return os.path.join(src, path)

    def source_name(kind, path, origin):
        if kind == "header" and origin not in ("-", "NO SOURCE MATCH"):
            return origin
        if kind == "generated":
            return "obj/" + path
        if kind == "repo":
            return "freebsd/root/" + path
        if os.path.isabs(path):
            return "toolchain/" + os.path.basename(path)
        return path


    licenser = cl.Licenser(src, rules)
    scoped_licenser = cl.Licenser(src, [], scoped)   # data and repo files: their own notice or scoped row only

    def notice_for(path, name, data, h, lic, basis, pr, depth):
        """Add the notices of one file licensed as (lic, basis)."""
        if "GPL" in lic or "UNREVIEWED" in lic or "MISSING" in lic or depth > 3:
            problems.append(f"{name}: {lic} ({basis})")
            return
        if basis == "notice":
            text, how = own_notice(path, data, lic)
            add("files/" + name, text, how, name, h, lic, pr)
            ids = [NO_SPDX_FULL.get(t, t) for t in tokens(lic)
                   if (t in NO_SPDX_FULL or not t.endswith("(no SPDX)")) and t != "LicenseRef-public-domain"]
            for t in ids:
                if t in pins:
                    tp = os.path.join(a.templates, t + ".template.txt")
                    if not os.path.isfile(tp) or cl.sha(tp) != pins[t]:
                        problems.append(f"{t}: the template is not the pinned one")
                        continue
                    add(f"licenses/{t}.txt", render_template(open(tp, encoding="utf-8").read()), "license-text",
                        f"spdx-license-list-data template/{t}.template.txt", pins[t], t, pr)
                elif t in BODY:
                    norm = lambda x: re.sub(r"[^a-z0-9]+", " ", x.lower())
                    if norm(BODY[t]) not in norm(re.sub(r"(?m)^.*SPDX-License-Identifier.*$", "", text)):
                        problems.append(f"{name}: {t} has no pinned full text and its notice has no body")
                else:
                    problems.append(f"{name}: {t} has no pinned full text")
            return
        if basis.startswith("scoped:"):
            # One named file (scoped-allow.tsv): its leading block when that
            # holds the reviewed notice, else the whole file; the full text of
            # every allowlisted license its expression names; the scoped
            # token's terms are the notice itself.
            row = scoped.get(basis[7:])
            text = data.decode("utf-8", "replace")
            if row is None or lic != row["expression"]:
                problems.append(f"{name}: scoped basis {basis} is not in scoped-allow.tsv as {lic}")
                return
            hashc = row["notice"] in HASH_COMMENT_NOTICES
            block = leading_block(path, text, hashc)
            # In a # data file a copyright line outside its comments is data
            # (map.UTF-8 defines <COPYRIGHT_SIGN>), not a notice.
            cls = [ln for ln in copyright_lines(text) if ln.startswith("#")] if hashc else copyright_lines(text)
            if block is not None and cl.scoped_notice(block.encode("utf-8", "surrogateescape"), row["notice"]) \
                    and all(ln in block for ln in cls):
                add("files/" + name, block, "header", name, h, lic, pr)
            else:
                add("files/" + name, text, "whole-file", name, h, lic, pr)
            for t in tokens(lic):
                if t == row["token"]:
                    # Its terms are the scoped notice; a full text it needs
                    # comes from a scoped file that holds it (SCOPED_FULL_TEXT).
                    if t in cl.SCOPED_FULL_TEXT:
                        need_full.add(t)
                    continue
                if t in pins:
                    tp = os.path.join(a.templates, t + ".template.txt")
                    if not os.path.isfile(tp) or cl.sha(tp) != pins[t]:
                        problems.append(f"{t}: the template is not the pinned one")
                        continue
                    add(f"licenses/{t}.txt", render_template(open(tp, encoding="utf-8").read()), "license-text",
                        f"spdx-license-list-data template/{t}.template.txt", pins[t], t, pr)
                else:
                    problems.append(f"{name}: {t} has no pinned full text")
            return
        if not basis.startswith("rule:"):
            problems.append(f"{name}: basis {basis}")
            return
        _, typ, glob = basis.split(":", 2)
        rule = next((x for x in rules if x["type"] == typ and x["glob"] == glob), None)
        if rule is None:
            problems.append(f"{name}: rule {typ} {glob} is not in licenses.tsv")
            return
        for e in rule["evidence"]:
            ep = os.path.join(src, e)
            eb = open(ep, "rb").read()
            if typ == "generated":
                # A generator's source, licensed as closure.py licensed it.
                elic, ebasis = licenser.of("src", e, ep, 1)
                notice_for(e, e, eb, sha_bytes(eb), elic, ebasis, pr, depth + 1)
            else:
                add("files/" + e, eb, "evidence", e, sha_bytes(eb), rule["license"], pr)
        block = leading_block(path, data.decode("utf-8", "replace"))
        if block and copyright_lines(block):
            add("files/" + name, block, "header", name, h, lic, pr)

    for (kind, path), r in files.items():
        prog, kind, lic, basis, h, _, origin = r
        pr = progs[(kind, path)]
        p = locate(kind, path)
        try:
            data = open(p, "rb").read()
        except OSError:
            problems.append(f"{path}: missing")
            continue
        if sha_bytes(data) != h:
            problems.append(f"{path}: not the bytes closure.tsv records")
            continue
        if "GPL" in lic or "UNREVIEWED" in lic or "MISSING" in lic:
            problems.append(f"{path}: {lic}")
            continue
        notice_for(path, source_name(kind, path, origin), data, h, lic, basis, pr, 0)

    def data_license(rel, path):
        """A data file's license: its own notice, or its scoped-allow.tsv row."""
        if rel in scoped:
            lic, basis = scoped_licenser.of("src", rel, path)
            if basis != "scoped:" + rel:
                problems.append(f"{rel}: does not hold its scoped-allow.tsv notice as found (got {lic}, {basis})")
                return "UNREVIEWED", "none"
            return lic, basis
        return cl.notice(path), "notice"

    for e in a.data:
        ep = os.path.join(src, e)
        if not os.path.isfile(ep):
            problems.append(f"{e}: missing")
            continue
        eb = open(ep, "rb").read()
        notice_for(e, e, eb, sha_bytes(eb), *data_license(e, ep), {"data"}, 0)

    top = os.path.realpath(os.path.join(here, "..", ".."))
    for e in a.repo:
        ep = os.path.realpath(os.path.join(top, e))
        if not e.startswith("freebsd/root/") or not os.path.isfile(ep):
            problems.append(f"{e}: not a file of freebsd/root/")
            continue
        eb = open(ep, "rb").read()
        notice_for(e, e, eb, sha_bytes(eb), *data_license(e, ep), {"data"}, 0)

    # A scoped token that needs its full text: some scoped file holding the
    # full-text notice must have shipped whole (or as its block).
    for t in sorted(need_full):
        want = cl.SCOPED_FULL_TEXT[t]
        if not any(r["notice"] == want and ("files/" + p) in notices for p, r in scoped.items()):
            problems.append(f"{t}: no scoped file with its full text ({want}) is in the notices")

    out = os.path.join(d, "notices")
    order = sorted(notices)
    for rel in order:
        p = os.path.join(out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(notices[rel][0])
    with open(os.path.join(d, "notices.tsv"), "w") as f:
        f.write("notice\tsha256\tkind\tsource\tsource_sha256\tlicense\tprograms\n")
        for rel in order:
            b, kind, source, ssha, lic, pr = notices[rel]
            f.write("\t".join(["notices/" + rel, sha_bytes(b), kind, source, ssha, lic, ",".join(sorted(pr))]) + "\n")
    with open(os.path.join(d, "NOTICES.txt"), "wb") as f:
        for rel in order:
            f.write(f"==== {notices[rel][2]} ({notices[rel][1]}) ====\n".encode())
            f.write(notices[rel][0].rstrip(b"\n") + b"\n\n")
    sp = os.path.join(d, "summary.json")
    summary = json.load(open(sp))
    summary["notices"] = {
        "schema": "root-notices/1",
        "files": {"notices/" + rel: sha_bytes(notices[rel][0]) for rel in order},
        "by_kind": dict(collections.Counter(notices[r][1] for r in order)),
        "closure_files": len(files),
        "problems": problems,
    }
    summary["report_files"] = cl_report_files(d)
    with open(sp, "w") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    print(f"notices: {len(order)} files {summary['notices']['by_kind']} from {len(files)} closure files, "
          f"{len(problems)} problems")
    for p in problems[:20]:
        print("  " + p)
    return 1 if problems else 0


def cl_report_files(d):
    out = {}
    for dp, dn, fn in os.walk(d):
        for n in dn + fn:
            p = os.path.join(dp, n)
            if os.path.islink(p):
                raise SystemExit(f"{p} is a link")
        for n in fn:
            rel = os.path.relpath(os.path.join(dp, n), d).replace(os.sep, "/")
            if rel != "summary.json":
                out[rel] = cl.sha(os.path.join(dp, n))
    return dict(sorted(out.items()))


if __name__ == "__main__":
    sys.exit(main())
