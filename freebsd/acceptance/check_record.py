#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Whether SUPPORT.md and the accepted run it names agree, and the run is
# complete: every step of steps.txt passed, once, and no other. It cannot tell
# whether the run took place; the record's evidence hash is for that.
#
#   python3 -I freebsd/acceptance/check_record.py [DIR]     DIR: freebsd/

import json, os, re, sys

HASHES = ["kernel", "root-minimal", "root-interactive", "disk-template"]
KEYS = {"commit": 40, "changes": 64, "bundle-minimal": 64, "bundle-interactive": 64, "pin": 64, "evidence": 64, **{k: 64 for k in HASHES}}
ROWS = {"Source": "commit", "Kernel": "kernel", "Minimal root": "root-minimal", "Interactive root": "root-interactive",
        "Data disk template": "disk-template"}


def read(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return f.read()


def check(top):
    """(errors, notes)"""
    doc = read(top, "SUPPORT.md")
    m = re.search(r"\(acceptance/(\d{4}-\d\d-\d\d[\w-]*\.txt)\)", doc)
    if not m:
        return ["SUPPORT.md names no record"], []
    name, bad, notes = m.group(1), [], []
    head, _, body = read(top, "acceptance", name).partition("\n\n")
    rec = dict(l.split(" ", 1) for l in head.split("\n") if l and not l.startswith("#") and " " in l)
    bad += [f"{name}: no valid {k}" for k, n in KEYS.items() if not re.fullmatch(f"[0-9a-f]{{{n}}}", rec.get(k, ""))]
    if not rec.get("host"):
        bad.append(f"{name}: no host")

    rows = dict(re.findall(r"^\| ([^|]+?) \| `([0-9a-f]{7,64})`", doc, re.M))
    bad += [f"{row}: SUPPORT.md has {rows.get(row)}, {name} {rec.get(key)}" for row, key in ROWS.items()
            if row not in rows or not rec.get(key, "").startswith(rows[row])]

    want = [l for l in read(top, "acceptance", "steps.txt").split("\n") if l and not l.startswith("#")]
    lines = body.strip("\n").split("\n")
    passed = []
    for l in lines[:-1]:
        s = re.fullmatch(r"(\S+) pass \d+s", l)
        if s: passed.append(s.group(1))
        else: bad.append(f"{name}: not a passed step: {l!r}")
    if not want or len(set(want)) != len(want):
        bad.append("steps.txt is empty or names a step twice")
    bad += [f"{name}: {s} is missing" for s in want if s not in passed]
    bad += [f"{name}: {s} is not in steps.txt" for s in dict.fromkeys(passed) if s not in want]
    bad += [f"{name}: {s} is there twice" for s in dict.fromkeys(passed) if passed.count(s) > 1]
    if lines[-1] != f"{len(want)} passed, 0 failed, 0 skipped":
        bad.append(f"{name}: the last line is {lines[-1]!r}, not {len(want)} passed, 0 failed, 0 skipped")
    if f"{len(want)} steps passed" not in " ".join(doc.split()):
        bad.append(f"SUPPORT.md does not say that {len(want)} steps passed")

    pin = json.loads(read(top, "kernel", "PIN.json"))
    now = [pin["kernel_gate"]["derivation"]["derived_sha256"], pin["root_gate"]["minimal"]["initrd_sha256"],
           pin["root_gate"]["interactive"]["initrd_sha256"], pin["data_disk"]["template_gz_sha256"]]
    notes += [f"note: PIN.json has another {k} than the accepted run: {v}" for k, v in zip(HASHES, now) if rec.get(k) != v]
    return bad, notes


if __name__ == "__main__":
    errors, notes = check(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    print("\n".join(errors + notes))
    sys.exit(bool(errors))
