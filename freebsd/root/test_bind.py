#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Negative tests of closure.py's binding of maps, objects and the release
# root to the real build: every mutation must be rejected, and the real
# artifacts accepted. Nothing outside a new temporary directory is written.
#
#   python3 -I test_bind.py --src SRC --objtop OBJTOP --out OUT
#
# OUT is build.sh's output directory (bin/, replay/, root-src.tar).
import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("closure", os.path.join(HERE, "closure.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

ap = argparse.ArgumentParser()
for n in ("src", "objtop", "out"):
    ap.add_argument("--" + n, required=True)
ap.add_argument("--ovl", default="/private/tmp/freebsd-root-p0/ovl")
ap.add_argument("--govl", default="/private/tmp/freebsd-root-p0/ovl-gdtoa")
a = ap.parse_args()
BIN = os.path.join(a.out, "bin")
DIRS = {"init": "sbin/init", "reroot_seed": "sbin/reroot_seed", "sh": "bin/sh",
        "uname": "usr.bin/uname", "reboot": "sbin/reboot"}
failures = 0


def result(name, ok, detail):
    global failures
    if not ok:
        failures += 1
    print(("ok   " if ok else "FAIL ") + name + (": " + detail[:110] if detail else ""))


# --- read_map: the map against its ELF ---------------------------------------
init_map = open(os.path.join(BIN, "init.map")).read()
lines = init_map.rstrip("\n").split("\n")
ELF = os.path.join(BIN, "init")


def check_map(name, text, want, elf=ELF):
    with tempfile.NamedTemporaryFile("w", suffix=".map", delete=False) as f:
        f.write(text)
    try:
        inputs, problems = c.read_map(f.name, elf)
    finally:
        os.unlink(f.name)
    if want is None:
        result(name, not problems and len(inputs) > 100, f"{problems[:2]} {len(inputs)} inputs")
    else:
        hit = next((p for p in problems if re.search(want, p)), None)
        result(name, hit is not None, hit or f"not rejected: {problems[:2]}")


def first(pred, start=0):
    return next(i for i in range(start, len(lines)) if pred(lines[i]))


sec = lambda l: re.match(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+\d+ \S", l) is not None
inp = lambda l: re.match(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+\d+ {9}\S", l) is not None
text_sec = first(lambda l: l.endswith(" .text"))
text_end = first(sec, text_sec + 1)
sized = lambda l: inp(l) and int(l.split()[2], 16) > 0
last_text_in = max(i for i in range(text_sec, text_end) if sized(lines[i]))
mid_text_in = [i for i in range(text_sec, text_end) if sized(lines[i])][len([1 for i in range(text_sec, text_end) if sized(lines[i])]) // 2]
eh = first(lambda l: l.endswith(" .eh_frame"))
relro = first(lambda l: l.endswith(" .relro_padding"))
join = lambda ls: "\n".join(ls) + "\n"

for p in DIRS:
    check_map(f"the real map of {p}", open(os.path.join(BIN, p + ".map")).read(), None, os.path.join(BIN, p))
check_map("empty map", "", "no lld map header")
check_map("blank lines", "\n\n\n", "no lld map header")
check_map("header only", lines[0] + "\n", "sections are not")
check_map("truncated to 10 lines", join(lines[:10]), "sections are not")
check_map("truncated at half", join(lines[:len(lines) // 2]), "sections are not")
check_map("last line cut mid-way", init_map.rstrip("\n")[:-25], "sections are not|unparsed|end before")
check_map("last section dropped", join(lines[:first(lambda l: l.endswith(" .strtab"))]), "sections are not")
check_map("last input with bytes of .text dropped", join(lines[:last_text_in] + lines[last_text_in + 1:]), "end before|a hole")
check_map("an input in the middle of .text dropped", join(lines[:mid_text_in] + lines[mid_text_in + 1:]), "a hole")
victim = re.search(r"(\S+):\(", lines[mid_text_in]).group(1)
check_map(f"every record of {os.path.basename(victim)} dropped",
          "\n".join(l for l in lines if victim + ":(" not in l) + "\n", "a hole|end before")
check_map("garbage line", init_map + "this is not a map line\n", "unparsed")
check_map("GNU ld's header", init_map.replace(lines[0], "Memory Configuration", 1), "no lld map header")
check_map("section size changed", join(lines[:text_sec] + [re.sub(r"^(\s*\S+\s+\S+\s+)([0-9a-f]+)",
                                                                  lambda m: m.group(1) + format(int(m.group(2), 16) + 4, "x"),
                                                                  lines[text_sec])] + lines[text_sec + 1:]),
          "sections are not")
check_map("another program's map", open(os.path.join(BIN, "sh.map")).read(), "sections are not")
check_map("input outside its section", join(lines[:text_sec + 1] + ["               0                0       10     4         "
                                                                     "/x/y.o:(.text)"] + lines[text_sec + 1:]), "outside")
check_map(".eh_frame ending 8 bytes past its inputs",
          join(lines[:eh] + [re.sub(r"^(\s*\S+\s+\S+\s+)([0-9a-f]+)",
                                    lambda m: m.group(1) + format(int(m.group(2), 16) + 4, "x"), lines[eh])] + lines[eh + 1:]),
          "sections are not|end before")
check_map(".relro_padding with an object's input",
          join(lines[:relro + 1] + [lines[relro + 1].replace("<internal>", "/x/pad.o")] + lines[relro + 2:]), "end before")
check_map("symbol before any section", join(lines[:1] + ["          200270           200270        0     1"
                                                       "                 $d"] + lines[1:]), "symbol before any section")
check_map("input line with no section", join(lines[:1] + ["          200270           200270       18     4         "
                                                        "/x/crt1.o:(.note.tag)"] + lines[1:]), "input record not understood")
check_map("input record in another form", join(lines[:text_sec + 1] + [lines[last_text_in].replace(":(", " (")]
                                                + lines[text_sec + 1:]), "input record not understood")

# --- whole runs: objects, archive members, embedding, the root ----------------
t = tempfile.mkdtemp(prefix="test-bind.")


def run(name, maps, want, extra=(), replay=True, root=os.path.join(a.out, "root-src.tar")):
    out = os.path.join(t, re.sub(r"\W+", "-", name))
    cmd = [sys.executable, "-I", os.path.join(HERE, "closure.py"), "--src", a.src, "--objtop", a.objtop,
           "--sysroot", os.path.join(a.objtop, "tmp"), "--rules", os.path.join(HERE, "licenses.tsv"),
           "--allow", os.path.join(HERE, "spdx-allow.tsv"), "--out", out,
           "--overlay", f"{a.ovl}={os.path.join(HERE, 'libedit')}", "--overlay", f"{a.govl}={os.path.join(HERE, 'gdtoa')}"]
    if replay:
        cmd += ["--replay", os.path.join(a.out, "replay", "csu", "obj"),
                "--replay", os.path.join(a.out, "replay", "compiler_rt", "obj")]
    if root:
        cmd += ["--root-tar", root]
    r = subprocess.run(cmd + list(extra) + maps, capture_output=True, text=True)
    blob = r.stdout + r.stderr
    for fn in ("inputs.tsv", "summary.json"):
        p = os.path.join(out, fn)
        if os.path.exists(p):
            blob += open(p).read()
    if want is None:
        result(name, r.returncode == 0, blob.strip().splitlines()[-1] if r.returncode else "")
    else:
        hit = re.search(want, blob)
        result(name, r.returncode != 0 and hit is not None, hit.group(0) if hit else f"rc {r.returncode}")


def spec_of(p, map_path=None, objdir=None):
    return f"{map_path or os.path.join(BIN, p + '.map')}@{objdir or os.path.join(a.objtop, DIRS[p])}"


ALL = [spec_of(p) for p in DIRS]
run("the real build", ALL, None)
run("csu objects without their replay", ALL, r"UNRESOLVED \(no built or replayed object", replay=False)
run("init without reroot_seed's map", [spec_of("init")], r"embeds reroot_seed, whose map is not in this run", root=None)

# reroot_seed's ELF changed by one byte inside a section: its map still
# matches (sections only), but init's .incbin no longer holds its bytes.
d = os.path.join(t, "seed")
os.makedirs(d)
shutil.copy(os.path.join(BIN, "reroot_seed.map"), d)
data = bytearray(open(os.path.join(BIN, "reroot_seed"), "rb").read())
secs = c.elf_sections(bytes(data))
text = next(s for s in secs if s[0] == ".text")
data[text[4] + 16] ^= 0xff
open(os.path.join(d, "reroot_seed"), "wb").write(data)
run("init embeds bytes other than reroot_seed's", [spec_of("init"), spec_of("reroot_seed", os.path.join(d, "reroot_seed.map"))],
    r"holds no section with reroot_seed's bytes|is not .*the link's output", root=None)

# An archive member tampered with: a copy of libc.a with one member's byte
# changed, and uname's map naming the copy.
libc = os.path.join(a.objtop, "tmp", "usr", "lib", "libc.a")
uname_map = open(os.path.join(BIN, "uname.map")).read()
member = re.search(re.escape(libc) + r"\(([^()]+\.o)\)", uname_map).group(1)
raw = bytearray(open(libc, "rb").read())
members = c.ar_members(libc)
body = members[member][0]
at = bytes(raw).index(body)
raw[at + len(body) // 2] ^= 0xff
fake = os.path.join(t, "libc.a")
open(fake, "wb").write(raw)
d = os.path.join(t, "uname")
os.makedirs(d)
open(os.path.join(d, "uname.map"), "w").write(uname_map.replace(libc + "(" + member + ")", fake + "(" + member + ")"))
shutil.copy(os.path.join(BIN, "uname"), d)
run(f"libc.a member {member} tampered with", [spec_of("uname", os.path.join(d, "uname.map"))],
    r"UNRESOLVED \(no built or replayed object has these bytes", root=None)
open(os.path.join(d, "uname.map"), "w").write(uname_map.replace(libc + "(" + member + ")", libc + "(no_such_member.o)"))
run("a member the archive does not have", [spec_of("uname", os.path.join(d, "uname.map"))],
    r"no such member in the archive", root=None)

# The release root: an extra file, and a program changed.
def tar_with(name, mutate):
    p = os.path.join(t, name + ".tar")
    with tarfile.open(os.path.join(a.out, "root-src.tar")) as src, tarfile.open(p, "w", format=tarfile.USTAR_FORMAT) as dst:
        for m in src.getmembers():
            f = src.extractfile(m) if m.isreg() else None
            mutate(dst, m, f)
    return p


def extra_file(dst, m, f):
    dst.addfile(m, f)
    if m.name.endswith("sbin/init"):
        import io
        i = tarfile.TarInfo("./etc/motd")
        i.size = 6
        dst.addfile(i, io.BytesIO(b"hello\n"))


def changed_sh(dst, m, f):
    if m.name.endswith("bin/sh") and m.isreg():
        import io
        b = bytearray(f.read())
        b[-1] ^= 0xff
        dst.addfile(m, io.BytesIO(bytes(b)))
    else:
        dst.addfile(m, f)


run("root with a file no program is", ALL, r"etc/motd: [0-9a-f]+ is none of the closure's programs",
    root=tar_with("extra", extra_file))
run("root with sh changed", ALL, r"bin/sh: [0-9a-f]+ is none of the closure's programs", root=tar_with("sh", changed_sh))

print(f"{failures} failures (scratch: {t})")
sys.exit(1 if failures else 0)
