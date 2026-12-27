#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Tests for kderive.py. Synthetic modules exercise the section comparison; the
# real checks run when the pinned inputs exist (KDERIVE_SOURCE, KDERIVE_DERIVED,
# KDERIVE_GATE, KDERIVE_OBJCOPY, KDERIVE_PIN). Run with python3 -I.
import contextlib, hashlib, io, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kderive as kd  # noqa: E402

fails = 0


def ok(cond, label):
    global fails
    print(("ok   " if cond else "FAIL ") + label)
    fails += 0 if cond else 1


def u(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def sec(sid, payload):
    return bytes([sid]) + u(len(payload)) + payload


def custom(name, data):
    nb = name.encode()
    return sec(0, u(len(nb)) + nb + data)


HDR = b"\0asm\x01\0\0\0"
TYPE = sec(1, b"\x01\x60\x00\x00")
CODE = sec(10, b"\x01\x02\x00\x0b")
DBG = custom(".debug_info", b"x" * 40) + custom(".debug_line", b"y" * 9)
PROD = custom("producers", b"\x00")
SRC = HDR + TYPE + CODE + DBG + PROD
GOOD = HDR + TYPE + CODE + PROD

p, rem, kept = kd.check(SRC, GOOD)
ok(p == [] and kept == 3 and [r["name"] for r in rem] == [".debug_info", ".debug_line"], "good strip passes")
ok(kd.check(SRC, HDR + TYPE + sec(10, b"\x01\x02\x00\x01") + PROD)[0] != [], "altered code section rejected")
ok(kd.check(SRC, HDR + TYPE + CODE)[0] != [], "removed non-debug custom section rejected")
ok(kd.check(SRC, GOOD + custom("extra", b""))[0] != [], "appended section rejected")
ok(kd.check(SRC, HDR + CODE + TYPE + PROD)[0] != [], "reordered sections rejected")
ok(kd.check(SRC, HDR + TYPE + CODE + custom(".debug_line", b"y" * 9) + PROD)[0] != [], "leftover debug section rejected")
ok(kd.check(HDR + TYPE + CODE + PROD, HDR + TYPE + CODE + PROD)[0] != [], "source without debug sections rejected")
ok(kd.check(SRC, GOOD[:-1])[0] != [], "truncated derived rejected")
ok(kd.check(SRC, b"junk")[0] != [], "non-wasm derived rejected")

env = {k: os.environ.get("KDERIVE_" + k) for k in ("SOURCE", "DERIVED", "GATE", "OBJCOPY", "PIN")}
if all(v and os.path.exists(v) for v in env.values()):
    td = tempfile.mkdtemp(prefix="kderive-test-")

    def run(name, **over):
        a = dict(env, **over)
        out = os.path.join(td, name)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = kd.main(["--pin", a["PIN"], "--gate", a["GATE"], "--source", a["SOURCE"],
                          "--derived", a["DERIVED"], "--objcopy", a["OBJCOPY"], "--out", out])
        return rc, out

    rc, out = run("pass")
    s = json.load(open(os.path.join(out, "summary.json")))
    ok(rc == 0 and s["derivation"]["status"] == "pass", "real pinned pair passes")
    with open(os.path.join(out, "derivation.json"), "rb") as fh:
        ok(s["report_files"] == {"derivation.json": hashlib.sha256(fh.read()).hexdigest()}, "report_files binds derivation.json")

    def bad(name, label, **over):
        rc, out = run(name, **over)
        st = json.load(open(os.path.join(out, "summary.json")))["derivation"]["status"]
        ok(rc == 1 and st == "fail", label)

    der = open(env["DERIVED"], "rb").read()
    flip = os.path.join(td, "flip.wasm")
    with open(flip, "wb") as fh:  # one byte in the code section
        fh.write(der[:20000] + bytes([der[20000] ^ 1]) + der[20001:])
    bad("flip", "flipped code byte rejected", DERIVED=flip)
    bad("wrong-source", "unpinned source rejected", SOURCE=flip)
    fake_tool = os.path.join(td, "objcopy")
    shutil.copy(env["OBJCOPY"], fake_tool)
    with open(fake_tool, "ab") as fh:
        fh.write(b"\0")
    os.chmod(fake_tool, 0o755)
    bad("wrong-tool", "unpinned objcopy rejected", OBJCOPY=fake_tool)
    pin = json.load(open(env["PIN"]))
    pin["kernel_gate"]["gate_summary_sha256"] = "0" * 64
    fpin = os.path.join(td, "PIN.json")
    json.dump(pin, open(fpin, "w"))
    bad("wrong-pin", "gate summary not pinned rejected", PIN=fpin)
    try:
        run("pass")
        ok(False, "existing output refused")
    except SystemExit:
        ok(True, "existing output refused")
    shutil.rmtree(td)
else:
    print("skip real-input checks (set KDERIVE_SOURCE/DERIVED/GATE/OBJCOPY/PIN)")

print(f"{fails} failure(s)")
sys.exit(1 if fails else 0)
