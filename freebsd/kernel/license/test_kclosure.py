#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Negative tests of kclosure.py: maps that must be rejected against the real
# kernel they claim to describe, and file licenses that must veto.
#
#   python3 -I test_kclosure.py --map WORK/relink/kernel.map \
#       --kernel OBJ/kernel.full --kernel32 kernel32.wasm --objdir OBJ \
#       --lib libarmuser_kernel_shim.a --system-objs WORK/relink/system_objs.txt
#
# --map is the map a kclosure.py run made (its --work); it must be accepted
# as it is, and every mutation of it rejected.
import argparse
import importlib.util
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("kclosure", os.path.join(HERE, "kclosure.py"))
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)

ap = argparse.ArgumentParser()
for n in ("map", "kernel", "kernel32", "objdir", "lib", "system-objs"):
    ap.add_argument("--" + n, required=True)
a = ap.parse_args()
lib = os.path.abspath(a.lib)
system_objs = open(a.system_objs).read().split()
real = open(a.map).read()
lines = real.split("\n")
failures = 0


def first(pred):
    return next(i for i, l in enumerate(lines) if pred(l))


def check(name, text, want, kernel=None):
    """want: None to accept; else a regex one problem must match."""
    global failures
    with tempfile.NamedTemporaryFile("w", suffix=".map", delete=False) as f:
        f.write(text)
    try:
        inputs, _, problems = kc.read_map(f.name, kernel or a.kernel, a.objdir, lib, system_objs)
    finally:
        os.unlink(f.name)
    if want is None:
        ok = not problems and len(inputs) > 100
    else:
        ok = any(re.search(want, p) for p in problems)
    if not ok:
        failures += 1
        print(f"FAIL {name}: {problems[:3]} (inputs {len(inputs)})")
    else:
        print(f"ok   {name}" + (f": {next(p for p in problems if re.search(want, p))[:90]}" if want else ""))


code_in = first(lambda l: re.search(r"^\s+-\s+\S+\s+\S+ {9}locore\.o:\(", l) is not None)
member = first(lambda l: "libarmuser_kernel_shim.a(" in l)
code_sec = first(lambda l: l.endswith(" CODE"))

check("the real map", real, None)
check("empty file", "", "no wasm-ld map header")
check("blank lines", "\n\n\n", "no wasm-ld map header")
check("header only", lines[0] + "\n", "sections are not the kernel's")
check("truncated to 10 lines", "\n".join(lines[:10]) + "\n", "sections are not the kernel's")
check("truncated in CODE", "\n".join(lines[:code_in + 500]) + "\n", "CODE records|sections are not")
check("truncated at half", "\n".join(lines[:len(lines) // 2]) + "\n", "sections are not the kernel's")
check("last line cut mid-way", real.rstrip("\n")[:-30], "unparsed|sections are not")
check("one CODE record dropped", "\n".join(lines[:code_in] + lines[code_in + 1:]), "CODE records for the kernel's")
check("garbage line", real + "this is not a map line\n", "unparsed")
check("other linker's header", real.replace(lines[0], "VMA LMA Size Align Out In Symbol", 1), "no wasm-ld map header")
# Move the CODE section by one byte, whatever its offset in this kernel.
moved = re.sub(r"^(\s*\S+\s+)([0-9a-f]+)", lambda m: m.group(1) + format(int(m.group(2), 16) + 1, "x"), lines[code_sec], count=1)
assert moved != lines[code_sec]
check("section moved", "\n".join(lines[:code_sec] + [moved] + lines[code_sec + 1:]),
      "sections are not the kernel's")
check("foreign object", "\n".join(lines[:code_in] + [lines[code_in].replace("locore.o", "kwemu_stub.o")]
                                  + lines[code_in + 1:]), "unrecognized contributing record")
check("object not in SYSTEM_OBJS", "\n".join(lines[:code_in] + [lines[code_in].replace("locore.o", "kernel.full")]
                                             + lines[code_in + 1:]), "unrecognized contributing record")
check("member of another archive", "\n".join(lines[:member] + [lines[member].replace(lib, "/tmp/libkwemu.a")]
                                             + lines[member + 1:]), "unrecognized contributing record|forbidden input")
check("forbidden symbol", "\n".join(lines[:code_in + 1] + ["       -     40c0       10                 kw_run"]
                                    + lines[code_in + 1:]), "forbidden symbol kw_run")
check("symbol before any input", "\n".join(lines[:2] + ["       -        8      bda                 orphan"]
                                           + lines[2:]), "symbol without an input")
sp = first(lambda l: l.strip().endswith("__stack_pointer"))
glob = first(lambda l: l.endswith(" GLOBAL"))
def with_line(i, new):
    return "\n".join(lines[:i] + [new] + lines[i + 1:])
check("synthetic global, nonzero size", with_line(sp, lines[sp].replace("        0         __", "        8         __")),
      "synthetic global .* not in wasm-ld's shape")
check("synthetic global, nonzero address", with_line(sp, re.sub(r"^(\s*)0", r"\g<1>10", lines[sp], count=1)),
      "synthetic global .* not in wasm-ld's shape")
check("synthetic global twice", "\n".join(lines[:sp + 1] + [lines[sp]] + lines[sp + 1:]),
      "synthetic global .* not in wasm-ld's shape")
check("synthetic global outside GLOBAL", "\n".join(lines[:code_sec + 1] + [lines[sp]] + lines[code_sec + 1:]),
      "synthetic global .* not in wasm-ld's shape")
check("other bare name in GLOBAL", with_line(sp, lines[sp].replace("__stack_pointer", "__kw_state")),
      "input record not understood")
check("bare object row in GLOBAL", "\n".join(lines[:glob + 1] + ["       0        0        0         locore.o"] + lines[glob + 1:]),
      "input record not understood")
check("real map, other kernel (kernel32)", real, "sections are not the kernel's", kernel=a.kernel32)

with tempfile.TemporaryDirectory() as t:
    allow = kc.rc.load_allow(os.path.join(HERE, "kernel-allow.tsv"))
    fixtures = {
        "gpl-spdx.c": ("/* SPDX-License-Identifier: GPL-2.0-only */\n", True),
        "gpl-later-spdx.c": ("// SPDX-License-Identifier: GPL-2.0-or-later\n", True),
        "lgpl-spdx.c": ("/* SPDX-License-Identifier: LGPL-2.1-or-later */\n", True),
        "dual-gpl.c": ("/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only */\n", True),
        "gpl-text.c": ("/* This program is free software; you can redistribute it and/or modify it under\n"
                       " * the terms of the GNU General Public License as published by the Free Software\n"
                       " * Foundation. */\n", True),
        "unknown.c": ("/* All rights reserved. Do not copy. */\nint x;\n", True),
        "no-header.c": ("int x;\n", True),
        "licenseref.c": ("/* SPDX-License-Identifier: LicenseRef-proprietary */\n", True),
        "malformed.c": ("/* SPDX-License-Identifier: MIT OR */\n", True),
        "mit.c": ("/* SPDX-License-Identifier: MIT */\n", False),
        "bsd2-text.c": ("/* Redistribution and use in source and binary forms, with or without\n"
                        " * modification, are permitted provided that the following conditions */\n", False),
    }
    for name, (text, veto) in fixtures.items():
        p = os.path.join(t, name)
        with open(p, "w") as f:
            f.write(text)
        got = kc.license_problems(kc.rc.notice(p), allow)
        if bool(got) != veto:
            failures += 1
            print(f"FAIL license {name}: {got}")
        else:
            print(f"ok   license {name}: {got[0] if got else 'passes'}")

# Scoped licenses (scoped-allow.tsv): Beerware passes only for a listed
# path, with its reviewed expression and phk's notice verbatim.
BEER = (" * ----------------------------------------------------------------------------\n"
        " * \"THE BEER-WARE LICENSE\" (Revision 42):\n"
        " * <phk@FreeBSD.ORG> wrote this file.  As long as you retain this notice you\n"
        " * can do whatever you want with this stuff. If we meet some day, and you think\n"
        " * this stuff is worth it, you can buy me a beer in return.   Poul-Henning Kamp\n"
        " * ----------------------------------------------------------------------------\n */\n")
scoped = {r[1]: (r[0], r[2], r[3]) for r in kc.load_tsv(os.path.join(HERE, "scoped-allow.tsv"), 5)}
allow = kc.rc.load_allow(os.path.join(HERE, "kernel-allow.tsv"))
assert "Beerware" not in allow, "Beerware must not be on the closure-wide allowlist"
cases = [
    # name, path, SPDX expression, text after the SPDX line, passes
    ("Beerware, exact notice, listed file", "sys/kern/kern_tc.c", "Beerware", BEER, True),
    ("Beerware, lower-case address", "sys/sys/smp.h", "Beerware", BEER.replace("FreeBSD.ORG", "FreeBSD.org"), True),
    ("Beerware AND BSD-3-Clause, md.c", "sys/dev/md/md.c", "(Beerware AND BSD-3-Clause)", BEER, True),
    ("Beerware, file not listed", "sys/kern/kern_other.c", "Beerware", BEER, False),
    ("Beerware, no notice", "sys/kern/kern_tc.c", "Beerware", " */\n", False),
    ("Beerware, other revision", "sys/kern/kern_tc.c", "Beerware", BEER.replace("Revision 42", "Revision 43"), False),
    ("Beerware, notice cut", "sys/kern/kern_tc.c", "Beerware", BEER.replace(" * this stuff is worth it, you can buy me a beer in return.   Poul-Henning Kamp\n", ""), False),
    ("Beerware, other author", "sys/kern/kern_tc.c", "Beerware", BEER.replace("phk@", "someone@"), False),
    ("listed file, Beerware OR GPL-2.0-only", "sys/kern/kern_tc.c", "Beerware OR GPL-2.0-only", BEER, False),
    ("listed file, Beerware AND GPL-2.0-only", "sys/kern/kern_tc.c", "Beerware AND GPL-2.0-only", BEER, False),
    ("listed file, GPL-2.0-only", "sys/kern/kern_tc.c", "GPL-2.0-only", BEER, False),
    ("md.c, Beerware alone", "sys/dev/md/md.c", "Beerware", BEER, False),
]
with tempfile.TemporaryDirectory() as t:
    for name, rel, expr, rest, passes in cases:
        p = os.path.join(t, "f.c")
        with open(p, "w") as f:
            f.write(f"/*-\n * SPDX-License-Identifier: {expr}\n{rest}int x;\n")
        data = open(p, "rb").read()
        got, text = kc.file_license_problems(rel, kc.rc.notice(p), data, allow, scoped)
        ok = (not got and text is not None) if passes else bool(got)
        if not ok:
            failures += 1
            print(f"FAIL scoped {name}: {got} {text is not None}")
        else:
            print(f"ok   scoped {name}: {got[0][:90] if got else 'passes, notice shipped'}")

print(f"{failures} failures")
sys.exit(1 if failures else 0)
