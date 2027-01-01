#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# check_record.py passes the records of this directory and refuses changed ones.
#
#   python3 -I freebsd/acceptance/test_check_record.py

import importlib.util, os, re, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("check_record", os.path.join(HERE, "check_record.py"))
cr = importlib.util.module_from_spec(spec); spec.loader.exec_module(cr)
DOC = open(os.path.join(HERE, "..", "SUPPORT.md"), encoding="utf-8").read()
REC, SYS = ("acceptance/" + re.search(rf"\(acceptance/({file})\)", DOC).group(1) for file, *_ in cr.RUNS)
failed = 0


def case(name, file, change, want):
    """want: a pattern an error must match, or None for a pass"""
    global failed
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "kernel"))
        shutil.copy(os.path.join(HERE, "..", "SUPPORT.md"), d)
        shutil.copy(os.path.join(HERE, "..", "kernel", "PIN.json"), os.path.join(d, "kernel"))
        shutil.copytree(HERE, os.path.join(d, "acceptance"))
        if file:
            p = os.path.join(d, file); old = open(p, encoding="utf-8").read(); new = change(old)
            assert new != old, name
            open(p, "w", encoding="utf-8").write(new)
        errors, _ = cr.check(d)
    ok = not errors if want is None else any(re.search(want, e) for e in errors)
    print("ok  " if ok else "FAIL", name, "" if ok else errors)
    failed += not ok


def body(new):
    return lambda t: t.partition("\n\n")[0] + "\n\n" + new(t.partition("\n\n")[2])


def count(t, by):
    return re.sub(r"^\d+(?= passed)", lambda m: str(int(m.group()) + by), t, flags=re.M)


case("the record as it is", None, None, None)
case("no step at all", REC, body(lambda b: "0 passed, 0 failed, 0 skipped\n"), "kderive is missing")
case("an empty run", REC, body(lambda b: ""), "is missing")
case("a step left out, the count too", REC, body(lambda b: count(re.sub(r"gate-int pass \d+s\n", "", b), -1)), "gate-int is missing")
case("a step twice, the count too", REC, body(lambda b: count("kderive pass 0s\n" + b, 1)), "kderive is there twice")
case("a step in another's place", REC, body(lambda b: b.replace("gate-int pass", "gate-min pass")), "gate-int is missing")
case("an unknown step", REC, body(lambda b: count("extra pass 1s\n" + b, 1)), "extra is not in steps.txt")
case("a failed step", REC, body(lambda b: re.sub(r"\nvi pass", "\nvi FAIL exit=1", b)), "not a passed step")
case("a skipped step", REC, body(lambda b: re.sub(r"\nvi pass \d+s", "\nvi skip (no root)", b)), "not a passed step")
case("an incomplete run's last line", REC, lambda t: t.replace("0 skipped", "0 skipped: not a complete run"), "the last line")
case("a wrong count", REC, body(lambda b: count(b, 1)), "the last line")
case("no evidence", REC, lambda t: re.sub(r"^evidence .*$", "evidence none", t, flags=re.M), "no valid evidence")
case("another root in SUPPORT.md", "SUPPORT.md", lambda t: re.sub(r"(\| Interactive root \| `)[0-9a-f]", r"\1f", t), "Interactive root")
case("no kernel in SUPPORT.md", "SUPPORT.md", lambda t: re.sub(r"^\| Kernel \|.*\n", "", t, flags=re.M), "Kernel")
case("another count in SUPPORT.md", "SUPPORT.md", lambda t: re.sub(r"\d+ steps passed", "7 steps passed", t), "does not say")
case("no record in SUPPORT.md", "SUPPORT.md", lambda t: t.replace(REC, "acceptance/x"), "names no record")
case("the system: a step left out, the count too", SYS, body(lambda b: count(re.sub(r"pkg-node pass \d+s\n", "", b), -1)), "pkg-node is missing")
case("the system: a failed step", SYS, body(lambda b: re.sub(r"\npersist pass", "\npersist FAIL exit=1", b)), "not a passed step")
case("the system: another disk in SUPPORT.md", "SUPPORT.md", lambda t: re.sub(r"(\| System disk \| `)[0-9a-f]", r"\1f", t), "System disk")
case("the system: no record in SUPPORT.md", "SUPPORT.md", lambda t: t.replace(SYS, "acceptance/x"), "no record for steps-system.txt")
case("the system: no disk in its record", SYS, lambda t: re.sub(r"^disk .*\n", "", t, flags=re.M), "no valid disk")
case("an empty step list", "acceptance/steps.txt", lambda t: "# none\n", "steps.txt is empty")
print(f"{failed} failures")
sys.exit(bool(failed))
