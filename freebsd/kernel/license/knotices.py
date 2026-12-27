#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# The complete notices of the kernel, from a kclosure.py report: written
# into that report's directory, as freebsd/root/notices.py does for a root.
#
#   python3 -I knotices.py --report DIR --stage SRC-STAGED --repo-root REPO \
#       --rustlib RUSTLIB --templates SPDX_TEMPLATE_DIR --template-pins spdx-templates.tsv
#
# DIR is kclosure.py's --out (files.tsv, notices.txt, armuser-evidence/,
# summary.json). kclosure.py calls complete() itself, and a problem is a veto
# of its report; run alone, this completes an older report (copy it first:
# DIR is written to). For each file of
# files.tsv, its bytes must be the sha256 files.tsv records:
#   - licensed by its own notice (basis "notice"): its verbatim leading
#     comment block, or the whole file when the block does not carry the
#     file's whole notice (freebsd/root/notices.py, own_notice); and the
#     full text of each license its SPDX line names, from the pinned SPDX
#     template (a license with no pinned template must have its body in the
#     block);
#   - licensed by a rule: its own leading block when that has a copyright
#     line (the rule's evidence is shipped whole, below);
#   - generated files and crates: nothing of their own (their generators and
#     license files are in the closure or shipped).
# Every "ship" file of notices.txt (license texts and notice files) is copied
# whole, its sha256 checked against notices.txt. Outputs: notices/
# (files/<path>, licenses/<id>.txt, ship/<label>), notices.tsv (notice,
# sha256, kind, source, source_sha256, license), NOTICES.txt (every notice in
# notices.tsv's order), and in summary.json "notices" (schema
# kernel-notices/1: files by sha256, counts, problems) and "report_files"
# (every file of DIR but summary.json, by sha256). Exit 1 on any problem.
import argparse
import collections
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rootnotices", os.path.join(HERE, "..", "..", "root", "notices.py"))
rn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rn)
SCHEMA = "kernel-notices/1"
# The root's licenses whose body must be in the file's block, and Beerware.
BODY = {**rn.BODY, "Beerware": "as long as you retain this notice you can do whatever you want with this stuff"}


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def safe(rel):
    parts = rel.replace(":", "/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(rel)
    return "/".join(parts)


def complete(report, stage, repo_root, rustlib, templates, pins_path):
    """Write the notices into report; return summary.json's "notices"."""
    if os.path.exists(os.path.join(report, "notices")):
        raise SystemExit(f"{report}/notices exists")
    pins = {}
    for line in open(pins_path):
        if line.startswith("#") or not line.strip():
            continue
        lid, _, h = line.rstrip("\n").split("\t")[:3]
        pins[lid] = h
    problems, notices = [], {}

    def add(rel, data, kind, source, ssha, lic):
        b = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else data
        if rel in notices and notices[rel][0] != b:
            problems.append(f"{rel}: two different notices")
            return
        notices[rel] = (b, kind, source, ssha, lic)

    def locate(kind, path):
        if kind == "stage":
            return os.path.join(stage, path)
        if kind == "rust":
            return os.path.join(repo_root, path)
        if kind == "armuser":
            return os.path.join(report, "armuser-evidence", path.split(":", 1)[1])
        return None

    rows = list(csv_rows(os.path.join(report, "files.tsv")))
    for r in rows:
        kind, path, lic, basis, h = r["kind"], r["path"], r["license"], r["basis"], r["sha256"]
        if r.get("veto"):
            problems.append(f"{path}: vetoed ({r['veto']})")
            continue
        if kind in ("generated", "crate"):
            continue
        p = locate(kind, path)
        if p is None:
            problems.append(f"{path}: kind {kind} has no notice rule")
            continue
        try:
            data = open(p, "rb").read()
        except OSError:
            problems.append(f"{path}: missing")
            continue
        if sha_bytes(data) != h:
            problems.append(f"{path}: not the bytes files.tsv records")
            continue
        if "GPL" in lic or "UNREVIEWED" in lic or "MISSING" in lic:
            problems.append(f"{path}: {lic}")
            continue
        name = safe(path)
        if basis == "notice":
            text, how = rn.own_notice(path, data, lic)
            add("files/" + name, text, how, path, h, lic)
            for t in [x for x in rn.tokens(lic) if not x.endswith("(no SPDX)") and x != "LicenseRef-public-domain"]:
                if t in pins:
                    tp = os.path.join(templates, t + ".template.txt")
                    if not os.path.isfile(tp) or rn.cl.sha(tp) != pins[t]:
                        problems.append(f"{t}: the template is not the pinned one")
                        continue
                    add(f"licenses/{t}.txt", rn.render_template(open(tp, encoding="utf-8").read()), "license-text",
                        f"spdx-license-list-data template/{t}.template.txt", pins[t], t)
                elif t in BODY:
                    norm = lambda x: " ".join("".join(c if c.isalnum() else " " for c in x.lower()).split())
                    body = "\n".join(ln for ln in text.splitlines() if "SPDX-License-Identifier" not in ln)
                    if norm(BODY[t]) not in norm(body):
                        problems.append(f"{path}: {t} has no pinned full text and its notice has no body")
                else:
                    problems.append(f"{path}: {t} has no pinned full text")
        elif basis.startswith("rule:"):
            block = rn.leading_block(path, data.decode("utf-8", "replace"))
            if block and rn.copyright_lines(block):
                add("files/" + name, block, "header", path, h, lic)
        else:
            problems.append(f"{path}: basis {basis}")

    # The files kclosure.py says ship whole, each by its recorded sha256.
    toolchain = os.path.normpath(os.path.join(rustlib, *[".."] * 5))
    bases = {"stage": stage, "rustlib": rustlib, "rustdoc": os.path.join(toolchain, "share", "doc", "rust"),
             "armuser": os.path.join(report, "armuser-evidence"), "lic": HERE}
    for line in open(os.path.join(report, "notices.txt")):
        f = line.rstrip("\n").split("\t")
        if f[0] != "ship":
            continue
        label, want = f[1], f[2]
        root, _, rel = label.partition(":")
        p = os.path.join(bases[root], rel) if root in bases else None
        if p is None or not os.path.isfile(p):
            problems.append(f"ship {label}: missing")
            continue
        b = open(p, "rb").read()
        if sha_bytes(b) != want:
            problems.append(f"ship {label}: not the sha256 notices.txt records")
            continue
        add("ship/" + safe(label), b, "ship", label, want, "-")

    out = os.path.join(report, "notices")
    order = sorted(notices)
    for rel in order:
        p = os.path.join(out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(notices[rel][0])
    with open(os.path.join(report, "notices.tsv"), "w") as fh:
        fh.write("notice\tsha256\tkind\tsource\tsource_sha256\tlicense\n")
        for rel in order:
            b, kind, source, ssha, lic = notices[rel]
            fh.write("\t".join(["notices/" + rel, sha_bytes(b), kind, source, ssha, lic]) + "\n")
    with open(os.path.join(report, "NOTICES.txt"), "wb") as fh:
        for rel in order:
            fh.write(f"==== {notices[rel][2]} ({notices[rel][1]}) ====\n".encode())
            fh.write(notices[rel][0].rstrip(b"\n") + b"\n\n")
    return {
        "schema": SCHEMA,
        "files": {"notices/" + rel: sha_bytes(notices[rel][0]) for rel in order},
        "by_kind": dict(collections.Counter(notices[r][1] for r in order)),
        "closure_files": len(rows),
        "problems": problems,
    }


def finish(report, info):
    """Record the notices and every report file but summary.json in it."""
    sp = os.path.join(report, "summary.json")
    summary = json.load(open(sp))
    summary["notices"] = info
    if info["problems"]:
        summary["status"] = "VETOED"
    summary["report_files"] = rn.cl_report_files(report)
    with open(sp, "w") as fh:
        json.dump(summary, fh, indent=1)
        fh.write("\n")


def csv_rows(path):
    with open(path) as f:
        head = f.readline().rstrip("\n").split("\t")
        for line in f:
            yield dict(zip(head, line.rstrip("\n").split("\t")))


def main():
    ap = argparse.ArgumentParser()
    for x in ("report", "stage", "repo_root", "rustlib", "templates", "template_pins"):
        ap.add_argument("--" + x.replace("_", "-"), required=True)
    a = ap.parse_args()
    info = complete(a.report, a.stage, a.repo_root, a.rustlib, a.templates, a.template_pins)
    finish(a.report, info)
    problems = info["problems"]
    print(f"notices: {len(info['files'])} files {info['by_kind']}, {len(problems)} problems")
    for p in problems[:20]:
        print("  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
