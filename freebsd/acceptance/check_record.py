#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Whether SUPPORT.md and the two accepted runs it names agree, and the runs are
# complete: every step of steps.txt (the small bundles) or steps-system.txt (the
# complete system, whose record's name ends in -system) passed, once, and no
# other. It cannot tell whether a run took place; its evidence hash is for that.
#
#   python3 -I freebsd/acceptance/check_record.py [DIR]     DIR: freebsd/

import json, os, re, sys

COMMON = {"commit": 40, "changes": 64, "pin": 64, "evidence": 64, "kernel": 64}
# For each run: its record's name in SUPPORT.md, its list of steps, the hashes
# its record has, SUPPORT.md's rows, and where PIN.json has those artifacts.
RUNS = [
    (r"\d{4}-\d\d-\d\d(?:-\d+)?\.txt", "steps.txt", ["bundle-minimal", "bundle-interactive", "root-minimal", "root-interactive", "disk-template"],
     {"Source": "commit", "Kernel": "kernel", "Minimal root": "root-minimal", "Interactive root": "root-interactive", "Data disk template": "disk-template"},
     {"kernel": ("kernel_gate", "derivation", "derived_sha256"), "root-minimal": ("root_gate", "minimal", "initrd_sha256"),
      "root-interactive": ("root_gate", "interactive", "initrd_sha256"), "disk-template": ("data_disk", "template_gz_sha256")}),
    (r"\d{4}-\d\d-\d\d(?:-\d+)?-system\.txt", "steps-system.txt", ["bundle-system", "disk", "disk-whole"],
     {"Source": "commit", "Kernel": "kernel", "System disk": "disk"},
     {"kernel": ("kernel_gate", "derivation", "derived_sha256"), "disk": ("system", "sparse_sha256"), "disk-whole": ("system", "image_sha256")}),
]


def read(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return f.read()


def check(top):
    """(errors, notes)"""
    bad, notes = [], []
    for run in RUNS:
        b, n = check_run(top, *run)
        bad += b; notes += n
    return bad, notes


def check_run(top, file, steps, hashes, ROWS, pins):
    doc = read(top, "SUPPORT.md")
    m = re.search(rf"\(acceptance/({file})\)", doc)
    if not m:
        return [f"SUPPORT.md names no record for {steps}"], []
    name, bad, notes = m.group(1), [], []
    head, _, body = read(top, "acceptance", name).partition("\n\n")
    rec = dict(l.split(" ", 1) for l in head.split("\n") if l and not l.startswith("#") and " " in l)
    bad += [f"{name}: no valid {k}" for k, n in {**COMMON, **{h: 64 for h in hashes}}.items() if not re.fullmatch(f"[0-9a-f]{{{n}}}", rec.get(k, ""))]
    if not rec.get("host"):
        bad.append(f"{name}: no host")

    rows = dict(re.findall(r"^\| ([^|]+?) \| `([0-9a-f]{7,64})`", doc, re.M))
    bad += [f"{row}: SUPPORT.md has {rows.get(row)}, {name} {rec.get(key)}" for row, key in ROWS.items()
            if row not in rows or not rec.get(key, "").startswith(rows[row])]

    want = [l for l in read(top, "acceptance", steps).split("\n") if l and not l.startswith("#")]
    lines = body.strip("\n").split("\n")
    passed = []
    for l in lines[:-1]:
        s = re.fullmatch(r"(\S+) pass \d+s", l)
        if s: passed.append(s.group(1))
        else: bad.append(f"{name}: not a passed step: {l!r}")
    if not want or len(set(want)) != len(want):
        bad.append(f"{steps} is empty or names a step twice")
    bad += [f"{name}: {s} is missing" for s in want if s not in passed]
    bad += [f"{name}: {s} is not in {steps}" for s in dict.fromkeys(passed) if s not in want]
    bad += [f"{name}: {s} is there twice" for s in dict.fromkeys(passed) if passed.count(s) > 1]
    if lines[-1] != f"{len(want)} passed, 0 failed, 0 skipped":
        bad.append(f"{name}: the last line is {lines[-1]!r}, not {len(want)} passed, 0 failed, 0 skipped")
    if f"{len(want)} steps passed" not in " ".join(doc.split()):
        bad.append(f"SUPPORT.md does not say that {len(want)} steps passed")

    pin = json.loads(read(top, "kernel", "PIN.json"))
    for k, path in pins.items():
        v = pin
        for key in path:
            v = v.get(key, {})
        if rec.get(k) != v:
            notes.append(f"note: PIN.json has another {k} than {name}: {v or 'none'}")
    return bad, notes


if __name__ == "__main__":
    errors, notes = check(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    print("\n".join(errors + notes))
    sys.exit(bool(errors))
