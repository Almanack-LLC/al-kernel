#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Negative tests of nshclosure.py --build against a real build (build_nsh.sh)
# and the package its nsh makes: the real package must pass, and each
# mutation must veto for its reason. Writes only a new temporary directory.
#
#   python3 -I test_build_gate.py RUN PACKAGE
#
# RUN is a script taking (work dir, out dir, package dir, extra args...)
# that runs nshclosure.py with every other argument (the gate's README, Run).
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

run_sh, package = sys.argv[1:3]
T = tempfile.mkdtemp(prefix="test-build-gate.")
failures = 0


def gate(name, pkg, want, *extra):
    global failures
    d = os.path.join(T, re.sub(r"\W+", "-", name))
    r = subprocess.run([run_sh, d + "-work", d + "-out", pkg, *extra], capture_output=True, text=True)
    vt = open(os.path.join(d + "-out", "vetoes.txt")).read() if os.path.exists(os.path.join(d + "-out", "vetoes.txt")) else ""
    blob = vt + r.stdout[-2000:] + r.stderr[-2000:]
    if want is None:
        ok = r.returncode == 0 and not vt.strip()
        detail = vt.strip().splitlines()[:3] if not ok else ""
        if ok:
            # summary.json's report_files is every other output file, by sha256.
            o = d + "-out"
            on_disk = {os.path.relpath(os.path.join(dp, f), o): sha256(os.path.join(dp, f))
                       for dp, _, fn in os.walk(o) for f in fn}
            on_disk.pop("summary.json")
            rf = json.load(open(os.path.join(o, "summary.json"))).get("report_files")
            ok = rf == on_disk and any(k.startswith("notices/") for k in rf)
            detail = "" if ok else f"report_files differs from the output: {sorted(set(on_disk) ^ set(rf or {}))[:3]}"
    else:
        hit = re.search(want, blob)
        ok = r.returncode != 0 and hit is not None
        detail = hit.group(0) if hit else f"rc {r.returncode}: {blob.strip().splitlines()[-1:] if blob.strip() else ''}"
    failures += not ok
    print(("ok   " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))


def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def copy_pkg(name, mutate):
    p = os.path.join(T, name + "-pkg")
    shutil.copytree(package, p)
    mutate(p)
    return p


def flip(path):
    b = bytearray(open(path, "rb").read())
    b[len(b) // 2] ^= 0xFF
    open(path, "wb").write(b)


wasm = next(f for f in os.listdir(package) if re.match(r"^nsh\.[0-9a-f]+\.wasm$", f))
gate("the real package", package, None)
gate("the shipped wasm changed by one byte", copy_pkg("wasm", lambda p: flip(os.path.join(p, wasm))),
     re.escape(wasm) + r"\tdiffers from nsh package's")
gate("a file nsh package does not make", copy_pkg("extra", lambda p: open(os.path.join(p, "extra.js"), "w").write("1")),
     r"extra\.js\tnot a file nsh package makes")
gate("a file nsh package makes is missing", copy_pkg("missing", lambda p: os.unlink(os.path.join(p, "index.html"))),
     r"index\.html\tnsh package makes it and the package does not have it")
gate("a compressed sibling that is not its original's",
     copy_pkg("gz", lambda p: open(os.path.join(p, wasm + ".gz"), "wb").write(
         subprocess.run(["gzip", "-c"], input=b"other", capture_output=True).stdout)),
     re.escape(wasm) + r"\.gz\tdiffers from nsh package's")
gate("the build's features other than the gate's", package, r"features\tthe build's runtime is", "--features", "published-page")
print(f"{failures} failures (scratch: {T})")
sys.exit(1 if failures else 0)
