#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Release license gate of the FreeBSD/Wasm kernel: the closure of what
# wasm-ld linked, from the linker's map, down to every source and header.
#
#   python3 -I kclosure.py --objdir OBJ --lib libarmuser_kernel_shim.a \
#       --sdk WASI_SDK --bmake BMAKE --mk SHARE_MK --wasm-opt WASM_OPT \
#       --kernel32 kernel32.wasm --work NEW_DIR --stage SRC-STAGED --repo REPO \
#       --kdir freebsd/kernel --rust-dep libarmuser_kernel_shim.d \
#       --rustlib RUSTLIB --armuser-tgz TGZ --out DIR
#
# The map is not an input. The gate makes it, in the new directory --work,
# by relinking OBJ/kernel.full with relink-map.sh, and uses it only if the
# relinked kernel is byte-identical to OBJ/kernel.full and the map parses
# completely: its sections are exactly the kernel's (offsets and sizes),
# it has one CODE record per function body, and every contributing record
# is an object of the build or a member of --lib. kernel32 is bound the
# same way: OBJ/kernel.full lowered again with build.sh's flags must be
# --kernel32 byte for byte. release-binding.json records both. Then:
#
# 1. Inputs. Every object and archive member the map shows contributing a
#    section. No input may be a kwemu object, and no symbol a kw_*, kwemu or
#    a64. symbol.
# 2. Sources. A C or assembly object: its .depend file, every path in it.
#    An object-directory file is generated: generators.tsv traces it to its
#    generator and inputs, which join the closure. The Rust LTO member: the
#    source files of cargo's dep-info, plus the crates core and
#    compiler_builtins (crate-level, from their Cargo.toml and license files).
# 3. Origin. A staged file must be the pinned port's file (git blob of the
#    port HEAD), that file with the reviewed wiring patch applied (verified by
#    applying it), or one of this directory's clean-room files
#    byte for byte. The port HEAD's file is then upstream FreeBSD (blob of the
#    upstream base), modified by the port (its license header must not
#    change), or added by the port: an added file passes only as a byte copy
#    of an upstream file or with a "keep" verdict in port-notices.tsv for its
#    exact blob. armuser files must equal the pinned tarball with its patch.
# 4. License. Each file's own SPDX line or notice (../../root/closure.py,
#    notice()), else a reviewed rule (licenses.tsv); the expression must pass
#    the SPDX grammar over kernel-allow.tsv (../../root/closure.py, gate()).
#
# Anything that does not resolve vetoes. Output in --out: files.tsv,
# objects.tsv, vetoes.txt, notices.txt (the files to ship whole), the
# complete notices of knotices.py (notices/, notices.tsv, NOTICES.txt; a
# problem is a veto) and summary.json, which binds every other file of --out
# by sha256 in report_files. Exit status 1 if there is any veto.
import argparse
import collections
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rootclosure", os.path.join(HERE, "..", "..", "root", "closure.py"))
rc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rc)

FORBIDDEN_SYMBOL = re.compile(r"^(?:kw_|kwemu|a64\.)|kwemu")
FORBIDDEN_INPUT = re.compile(r"kwemu|libkwemu|(?:^|/)kw(?:blk|net|snd|gpu|virtio|vsock)")
# PIN.json's excluded paths: none may be in the closure, whatever their notice.
EXCLUDED = ("sys/wasm/include/kw_emu.h", "sys/wasm/include/wasi.h", "sys/wasm/wasm/trap.c",
            "sys/wasm/wasm/park.c", "sys/wasm/wasm/snapshot.c", "sys/wasm/dev/")
# Staged files that build.sh copies from this directory (build.sh, step 4).
OVERLAY = {
    "sys/wasm/wasm/wasi.c": "clean_src/wasi.c",
    "sys/wasm/wasm/wasm_blk.c": "clean_src/wasm_blk.c",
    "sys/wasm/wasm/wasm_net.c": "clean_src/wasm_net.c",
    "sys/wasm/wasm/wasm_sync.c": "clean_src/wasm_sync.c",
    "sys/wasm/wasm/swtch.S": "clean_src/swtch.S",
    "sys/wasm/wasm/armuser_glue.c": "clean_src/armuser_glue.c",
    "sys/wasm/include/kpark.h": "clean_src/kpark_noop.h",
    "sys/wasm/conf/UNKERNEL_SLICE": "conf/UNKERNEL_SLICE",
    # Written here to replace the port's unlicensed configuration
    # (license/proposed/conf/, until build.sh stages them from conf/).
    "sys/conf/options.wasm": "conf/options.wasm",
    "sys/wasm/conf/DEFAULTS": "conf/DEFAULTS",
    "sys/wasm/conf/UNKERNEL.hints": "conf/UNKERNEL.hints",
}
# The two one-line headers build.sh writes with printf (build.sh, step 4).
BUILD_SH_WRITTEN = {
    "sys/wasm/include/armuser_compat/stddef.h": b"#include <sys/stddef.h>\n",
    "sys/wasm/include/armuser_compat/stdint.h": b"#include <sys/stdint.h>\n",
}
ARMUSER_HEADERS = "sys/wasm/include/armuser_compat/armuser/"


def blob(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def tree(repo, rev):
    """path -> blob id of a commit, for the paths a kernel build can read."""
    out = {}
    for line in git(repo, "ls-tree", "-r", rev, "--", "sys", "usr.sbin/config", "COPYRIGHT").decode().splitlines():
        meta, path = line.split("\t", 1)
        out[path] = meta.split()[2]
    return out


def license_problems(lic, allow):
    """Why a file's license fails: [] if it passes."""
    if lic in ("UNREVIEWED", "MISSING") or "GPL" in lic:
        return [f"license: {lic}"]
    return [f"gate: {g}" for g in rc.gate(lic, allow)]


def file_license_problems(rel, lic, data, allow, scoped):
    """license_problems() for one file, with the scoped-allow.tsv row for its
    path (rel; None for a file outside the stage) if there is one: (problems,
    the verbatim notice to ship or None)."""
    sc = scoped.get(rel) if rel else None
    if not sc:
        return license_problems(lic, allow), None
    token, expr, name = sc
    if lic != expr:
        return [f"scoped {token}: license is {lic!r}, not the reviewed {expr!r}"], None
    text = scoped_notice(data, name)
    if text is None:
        return [f"scoped {token}: the exact {name} notice is not in the file"], None
    problems = license_problems(lic, dict(allow, **{token: "license"}))
    return problems, (None if problems else text)


def conjoin(lics):
    """One AND expression of several, each operand grouped if compound."""
    ops = sorted({f"({x})" if " " in x and not (x.startswith("(") and x.endswith(")")) else x for x in lics})
    return " AND ".join(ops)


# Notices a scoped-allow.tsv row may require, as notice_lines() gives them
# (whitespace collapsed); the address is compared without case, as FreeBSD
# spells it both ways.
SCOPED_NOTICES = {
    "beerware-42": [
        "----------------------------------------------------------------------------",
        "\"THE BEER-WARE LICENSE\" (Revision 42):",
        "<phk@freebsd.org> wrote this file. As long as you retain this notice you",
        "can do whatever you want with this stuff. If we meet some day, and you think",
        "this stuff is worth it, you can buy me a beer in return. Poul-Henning Kamp",
        "----------------------------------------------------------------------------",
    ],
}


def scoped_notice(data, name):
    """The verbatim lines of notice name in data (a C file), or None if they
    are not there as one block."""
    want = SCOPED_NOTICES[name]
    raw = data.decode("utf-8", "replace").split("\n")
    norm = [re.sub(r"\s+", " ", re.sub(r"^\s*(/\*-?|\*/|\*)?", "", l)).strip() for l in raw]
    for i in range(len(norm) - len(want) + 1):
        if all(norm[i + j].lower() == w.lower() for j, w in enumerate(want)):
            return raw[i:i + len(want)]
    return None


def notice_lines(data):
    """The notice block of a C file: its first comment's lines from the
    first Copyright line to the disclaimer's end, without comment marks or
    spacing differences."""
    out, on = [], False
    for raw in data.decode("utf-8", "replace").split("\n"):
        l = re.sub(r"\s+", " ", re.sub(r"^\s*(/\*-?|\*/|\*)?", "", raw)).strip()
        if not on and re.match(r"Copyright \(c\)", l, re.I):
            on = True
        if on and l:
            out.append(l)
        if on and ("SUCH DAMAGE." in l or raw.strip().endswith("*/")):
            break
    return out


def notice_missing(upstream, staged):
    """The first line of upstream's notice block that staged does not hold,
    in order (other copyright lines may come between); None if all are there,
    and the block itself if upstream has none."""
    want, have = notice_lines(upstream), notice_lines(staged)
    if not want or "SUCH DAMAGE." not in want[-1]:
        return "(upstream has no complete notice block)"
    i = 0
    for l in want:
        while i < len(have) and have[i] != l:
            i += 1
        if i == len(have):
            return l
        i += 1
    return None


def load_tsv(path, ncols):
    rows = []
    with open(path) as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) < ncols:
                raise SystemExit(f"{path}: expected {ncols} columns: {line!r}")
            rows.append(cols)
    return rows


class Gate:
    def __init__(self, a):
        self.a = a
        self.allow = rc.load_allow(a.allow)
        self.rules = [dict(zip(("type", "glob", "license", "evidence", "note"), r[:5]))
                      for r in load_tsv(a.rules, 5)]
        self.gens = [dict(zip(("glob", "evidence", "check", "note"), r[:4])) for r in load_tsv(a.generators, 4)]
        # path -> (token, exact expression, required notice): a license
        # allowed for these files alone (scoped-allow.tsv).
        self.scoped = {}
        for r in load_tsv(a.scoped, 5):
            if r[3] not in SCOPED_NOTICES:
                raise SystemExit(f"{a.scoped}: unknown notice {r[3]!r}")
            self.scoped[r[1]] = (r[0], r[2], r[3])
        self.verbatim = collections.defaultdict(list)  # notice text -> paths
        self.sources = {(r[0], r[1]): r[2] for r in load_tsv(os.path.join(HERE, "evidence", "SOURCES.tsv"), 4)}
        self.reviews = {}
        for r in load_tsv(a.reviews, 5):
            self.reviews[(r[0], r[1])] = {"verdict": r[2], "upstream": r[3], "note": r[4]}
        self.head = tree(a.repo, a.head)
        self.base = tree(a.repo, a.base)
        self.base_by_blob = collections.defaultdict(list)
        for p, b in self.base.items():
            self.base_by_blob[b].append(p)
        self.files = {}      # key -> record
        self.ship = {}       # license texts a binary must carry: label -> path
        self.vetoes = []
        self.patched = self.apply_patch()
        self.armuser = self.armuser_tree()

    # -- origins ---------------------------------------------------------

    def apply_patch(self):
        """Staged path -> bytes of the port HEAD's file with the patches applied, in order."""
        names = []
        for patch in self.a.patch:
            with open(patch, "rb") as f:
                for line in f:
                    if line.startswith(b"+++ b/"):
                        n = line[6:].split(b"\t")[0].strip().decode()
                        if n not in names:
                            names.append(n)
        out = {}
        with tempfile.TemporaryDirectory() as t:
            for n in names:
                os.makedirs(os.path.join(t, os.path.dirname(n)), exist_ok=True)
                with open(os.path.join(t, n), "wb") as f:
                    f.write(git(self.a.repo, "show", f"{self.a.head}:{n}"))
            for patch in self.a.patch:
                with open(patch, "rb") as p:
                    subprocess.run(["patch", "-d", t, "-p1", "--batch", "--quiet"], stdin=p, check=True)
            for n in names:
                with open(os.path.join(t, n), "rb") as f:
                    out[n] = f.read()
        return out

    def armuser_tree(self):
        """Pinned armuser tarball, patched: relative path -> bytes."""
        got = rc.sha(self.a.armuser_tgz)
        if got != self.a.armuser_sha256:
            raise SystemExit(f"armuser tarball {got} is not the pinned {self.a.armuser_sha256}")
        with tempfile.TemporaryDirectory() as t:
            with tarfile.open(self.a.armuser_tgz) as tf:
                for m in tf.getmembers():
                    parts = m.name.split("/")
                    if not m.isfile() or m.name.startswith("/") or ".." in parts:
                        continue
                    dst = os.path.join(t, *parts)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as f:
                        f.write(tf.extractfile(m).read())
            top = os.path.join(t, os.listdir(t)[0])
            with open(self.a.armuser_patch, "rb") as p:
                subprocess.run(["patch", "-d", top, "-p1", "--batch", "--quiet"], stdin=p, check=True)
            out = {}
            for d, _, fs in os.walk(top):
                for n in fs:
                    full = os.path.join(d, n)
                    with open(full, "rb") as f:
                        out[os.path.relpath(full, top)] = f.read()
            return out

    def stage_origin(self, rel, data):
        """(origin, detail, base_rel) of a staged file, or a veto string as origin."""
        if any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in EXCLUDED):
            return "EXCLUDED PATH", "PIN.json excludes it", None
        if rel in OVERLAY:
            src = os.path.join(self.a.kdir, OVERLAY[rel])
            if not os.path.isfile(src):
                return "OVERLAY MISSING", "freebsd/kernel/" + OVERLAY[rel] + " does not exist", None
            with open(src, "rb") as f:
                ok = f.read() == data
            return ("repo" if ok else "OVERLAY MISMATCH"), "freebsd/kernel/" + OVERLAY[rel], None
        if rel in BUILD_SH_WRITTEN:
            ok = BUILD_SH_WRITTEN[rel] == data
            return ("build.sh" if ok else "BUILD.SH MISMATCH"), "printf in freebsd/kernel/build.sh", None
        if rel.startswith(ARMUSER_HEADERS):
            src = "include/armuser/" + rel[len(ARMUSER_HEADERS):]
            ok = self.armuser.get(src) == data
            return ("armuser" if ok else "ARMUSER MISMATCH"), src, None
        b = blob(data)
        if rel in self.patched:
            if self.patched[rel] != data:
                return "PATCH MISMATCH", ", ".join(os.path.basename(x) for x in self.a.patch), None
            how = "patched"
            b = self.head.get(rel)
        elif self.head.get(rel) != b:
            return "NO SOURCE MATCH", "not the port HEAD's blob", None
        else:
            how = "port"
        if self.base.get(rel) == b:
            return how + ":freebsd", self.a.base[:12], rel
        if rel in self.base:
            return how + ":port-modified", f"{self.a.base[:12]}..{self.a.head[:12]}", rel
        copies = self.base_by_blob.get(b)
        if copies:
            return how + ":port-added-copy", copies[0], copies[0]
        return how + ":port-added", self.a.head[:12], None

    # -- licenses --------------------------------------------------------

    def rule_license(self, rec):
        origin = rec["origin"]
        for r in self.rules:
            rel = rec["path"]
            if r["type"] == "freebsd-default":
                # A byte copy of an upstream file is judged as that file.
                if origin.endswith(":port-added-copy"):
                    rel = rec["detail"]
                if (rec["kind"] != "stage" or rel.startswith("sys/contrib/")
                        or origin.split(":")[-1] not in ("freebsd", "port-modified", "port-added-copy")):
                    continue
            elif r["type"] == "build.sh":
                if origin != "build.sh":
                    continue
            elif r["type"] != "component":
                continue
            if not fnmatch.fnmatch(rel, r["glob"]):
                continue
            if any(e.startswith("lic:") for e in r["evidence"].split(",")) and \
                    self.sources.get(("covers", rel)) != rec.get("blob"):
                continue  # evidence kept here covers only the recorded blob
            lics = []
            for e in r["evidence"].split(","):
                path = self.evidence_path(e)
                if not path or not os.path.isfile(path):
                    lics = None
                    break
                lics.append(rc.notice(path))
            if lics is None:
                continue
            if r["type"] != "build.sh":
                for e in r["evidence"].split(","):
                    if re.search(r"(?i)(licen[cs]e|copyright|copying|notice)[^/]*$", e):
                        self.ship[e] = self.evidence_path(e)
            if r["license"] == "inherit":
                return conjoin(lics), f"rule:{r['type']}:{r['glob']}"
            return r["license"], f"rule:{r['type']}:{r['glob']}"
        return "UNREVIEWED", "none"

    def evidence_path(self, e):
        root, _, rel = e.partition(":")
        if root == "lic":
            # Kept here verbatim; used only with its recorded blob.
            p = os.path.join(HERE, rel)
            want = self.sources.get(("evidence", rel))
            if not want or not os.path.isfile(p) or blob(open(p, "rb").read()) != want:
                return None
            return p
        # rustlib is <toolchain>/lib/rustlib/src/rust/library; rustdoc is
        # <toolchain>/share/doc/rust, where rustup puts the license texts.
        toolchain = os.path.normpath(os.path.join(self.a.rustlib, *[".."] * 5))
        bases = {"stage": self.a.stage, "kdir": self.a.kdir, "rustlib": self.a.rustlib,
                 "rustdoc": os.path.join(toolchain, "share", "doc", "rust")}
        if root == "armuser":
            return self.armuser_file(rel)
        return os.path.join(bases[root], rel) if root in bases else None

    def armuser_file(self, rel):
        if rel not in self.armuser:
            return None
        path = os.path.join(self.a.out, "armuser-evidence", rel)
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(self.armuser[rel])
        return path

    def judge(self, rec, path):
        lic = rc.notice(path)
        basis = "notice"
        if lic == "UNREVIEWED":
            lic, basis = self.rule_license(rec)
        rec["license"], rec["basis"] = lic, basis
        why = []
        o = rec["origin"]
        if o.isupper():
            why.append(f"origin: {o} ({rec['detail']})")
        problems, text = file_license_problems(rec["path"] if rec["kind"] == "stage" else None,
                                               lic, open(path, "rb").read(), self.allow, self.scoped)
        if text:
            self.verbatim["\n".join(text)].append(rec["path"])
            rec["detail"] += f"; {self.scoped[rec['path']][0]} allowed for this file (scoped-allow.tsv)"
        why += problems
        if o.endswith(":port-added"):
            # A review is of the port's file; the wiring patch is this repository's.
            port_blob = self.head.get(rec["path"], rec["blob"])
            rv = self.reviews.get((rec["path"], port_blob))
            if not rv:
                why.append("port notice: not reviewed (port-notices.tsv)")
            elif rv["verdict"] == "restore-notice":
                missing = notice_missing(git(self.a.repo, "show", f"{self.a.base}:{rv['upstream']}"),
                                         open(path, "rb").read())
                if missing:
                    why.append(f"port notice: restore {rv['upstream']}'s notice; first line missing: {missing!r}")
                else:
                    rec["detail"] += f"; {rv['upstream']}'s notice restored"
            elif rv["verdict"] != "keep":
                why.append(f"port notice: {rv['verdict']} ({rv['note']})")
            else:
                rec["detail"] += f"; reviewed against {rv['upstream']}"
        if o.endswith(":port-modified"):
            old = git(self.a.repo, "show", f"{self.a.base}:{rec['path']}")
            with tempfile.NamedTemporaryFile() as t:
                t.write(old)
                t.flush()
                was = rc.notice(t.name)
            if was != lic and basis == "notice":
                why.append(f"port changed the license header: {was} -> {lic}")
        rec["veto"] = "; ".join(why)
        return rec

    # -- files -----------------------------------------------------------

    def stage_file(self, rel):
        key = "stage:" + rel
        if key in self.files:
            return key
        path = os.path.join(self.a.stage, rel)
        rec = {"key": key, "kind": "stage", "path": rel}
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            rec.update(origin="MISSING", detail="", blob="", sha256="", license="MISSING", basis="none",
                       veto="origin: MISSING")
            self.files[key] = rec
            return key
        rec["blob"], rec["sha256"] = blob(data), hashlib.sha256(data).hexdigest()
        rec["origin"], rec["detail"], _ = self.stage_origin(rel, data)
        self.files[key] = self.judge(rec, path)
        return key

    def generated_file(self, rel, deps_out):
        """An object-directory file: trace it, add its evidence to deps_out."""
        key = "obj:" + rel
        path = os.path.join(self.a.objdir, rel)
        if key in self.files:
            deps_out.extend(self.files[key].get("evidence_keys", []))
            return key
        rec = {"key": key, "kind": "generated", "path": rel, "origin": "generated", "detail": ""}
        with open(path, "rb") as f:
            data = f.read()
        rec["blob"], rec["sha256"] = blob(data), hashlib.sha256(data).hexdigest()
        self.files[key] = rec
        g = next((g for g in self.gens if fnmatch.fnmatch(rel, g["glob"])), None)
        if not g:
            rec.update(origin="NO GENERATOR", license="UNREVIEWED", basis="none",
                       veto="origin: NO GENERATOR (generators.tsv)")
            return key
        why, ev_keys = [], []
        text = data.decode("latin-1")
        m_src = None
        if g["check"] == "makeobjops":
            m = re.search(r"Created from source file\s*\n\s*\*\s+(\S+)\s*\n\s*\* with\s*\n\s*\*\s+makeobjops\.awk", text)
            if not m or not m.group(1).startswith(self.a.stage + "/"):
                why.append("makeobjops header does not name a staged .m file")
            else:
                m_src = m.group(1)[len(self.a.stage) + 1:]
        elif g["check"] == "generated-mark" and "@generated" not in text[:400]:
            why.append("no @generated mark")
        elif g["check"] == "defines-only":
            for line in text.splitlines():
                if line.strip() and not re.match(r"#(define|ifndef|endif)\b", line):
                    why.append(f"not only #define lines: {line[:60]!r}")
                    break
        elif g["check"] == "no-include" and "#include" in text:
            why.append("has an #include")
        for e in g["evidence"].split(","):
            if e == "{m}":
                if m_src:
                    ev_keys.append(self.stage_file(m_src))
            elif e.startswith("obj:"):
                ev_keys.extend(self.object_sources(e[4:]))
            else:
                ev_keys.append(self.stage_file(e))
        lics = sorted({self.files[k]["license"] for k in ev_keys})
        bad = [k for k in ev_keys if self.files[k]["veto"]]
        if bad:
            why.append("evidence vetoed: " + ", ".join(self.files[k]["path"] for k in bad[:3]))
        rec.update(license=conjoin(lics) if lics else "UNREVIEWED", basis="generator:" + g["glob"],
                   detail=g["note"], evidence_keys=ev_keys)
        if not lics:
            why.append("no evidence")
        else:
            why += [f"gate: {x}" for x in rc.gate(rec["license"], self.allow)]
        rec["veto"] = "; ".join(dict.fromkeys(why))
        deps_out.extend(ev_keys)
        return key

    def object_sources(self, obj):
        """Keys of every file in an object's closure."""
        dep = os.path.join(self.a.objdir, ".depend." + obj)
        keys = []
        if obj == "vers.o":
            names = ["vers.c"]
        elif not os.path.isfile(dep):
            k = "obj:" + obj + "(no .depend)"
            self.files[k] = {"key": k, "kind": "object", "path": obj, "origin": "NO DEPEND", "detail": "",
                             "blob": "", "sha256": "", "license": "UNREVIEWED", "basis": "none",
                             "veto": "origin: NO DEPEND"}
            return [k]
        else:
            names = rc.parse_depend(dep)
        for n in names:
            if n.startswith(self.a.stage + "/"):
                keys.append(self.stage_file(os.path.normpath(n[len(self.a.stage) + 1:])))
                continue
            if os.path.isabs(n):
                k = "abs:" + n
                self.files.setdefault(k, {"key": k, "kind": "external", "path": n, "origin": "OUTSIDE STAGE",
                                          "detail": "", "blob": "", "sha256": "", "license": "UNREVIEWED",
                                          "basis": "none", "veto": "origin: OUTSIDE STAGE"})
                keys.append(k)
                continue
            full = os.path.join(self.a.objdir, n)
            real = os.path.realpath(full)
            stage_real = os.path.realpath(self.a.stage)
            if real.startswith(stage_real + "/"):
                keys.append(self.stage_file(os.path.relpath(real, stage_real)))
            else:
                keys.append(self.generated_file(n, keys))
        return keys

    # -- Rust ------------------------------------------------------------

    def rust_member(self, member):
        keys = []
        if member.startswith("compiler_builtins-"):
            return [self.crate("compiler_builtins", "compiler-builtins/compiler-builtins/Cargo.toml",
                               ["rustlib:compiler-builtins/LICENSE.txt"])]
        if not member.startswith("armuser_kernel_shim-"):
            k = "member:" + member
            self.files[k] = {"key": k, "kind": "member", "path": member, "origin": "UNKNOWN MEMBER", "detail": "",
                             "blob": "", "sha256": "", "license": "UNREVIEWED", "basis": "none",
                             "veto": "origin: UNKNOWN MEMBER"}
            return [k]
        with open(self.a.rust_dep) as f:
            text = f.read().replace("\\\n", " ")
        head, _, deps = text.partition(": ")
        if not head.strip().endswith("libarmuser_kernel_shim.a"):
            raise SystemExit(f"{self.a.rust_dep}: not the dep-info of libarmuser_kernel_shim.a")
        for p in deps.split():
            keys.append(self.rust_file(p))
        # armuser's THIRD-PARTY-NOTICES: "Whoever redistributes a built
        # artifact in binary form passes on this file" (the Arm table).
        self.ship["armuser:THIRD-PARTY-NOTICES"] = self.armuser_file("THIRD-PARTY-NOTICES")
        keys.append(self.crate("core", "core/Cargo.toml", RUST_DOC_TEXTS))
        return keys

    def rust_file(self, p):
        key = "rust:" + p
        if key in self.files:
            return key
        with open(p, "rb") as f:
            data = f.read()
        m = re.search(r"/armuser-[0-9a-f]{40,64}/(.*)$", p)
        rec = {"key": key, "kind": "rust", "blob": blob(data), "sha256": hashlib.sha256(data).hexdigest()}
        if p.endswith("/shim/src/lib.rs"):
            with open(os.path.join(self.a.kdir, "clean_src/armuser_shim/lib.rs"), "rb") as f:
                ok = f.read() == data
            rec.update(path="freebsd/kernel/clean_src/armuser_shim/lib.rs",
                       origin="repo" if ok else "OVERLAY MISMATCH", detail="copied by build.sh")
        elif m:
            rel = m.group(1)
            ok = self.armuser.get(rel) == data
            rec.update(path="armuser:" + rel, origin="armuser" if ok else "ARMUSER MISMATCH",
                       detail=self.a.armuser_sha256[:12] + " + patch")
        else:
            rec.update(path=p, origin="OUTSIDE PINS", detail="")
        rec["kind"] = "rust" if not m else "armuser"
        self.files[key] = self.judge(rec, p)
        return key

    def crate(self, name, cargo_toml, texts):
        key = "crate:" + name
        if key in self.files:
            return key
        for t in texts:
            self.ship[t] = self.evidence_path(t)
        path = os.path.join(self.a.rustlib, cargo_toml)
        with open(path) as f:
            m = re.search(r'(?m)^license\s*=\s*"([^"]+)"', f.read())
        rec = {"key": key, "kind": "crate", "path": f"rustlib:{cargo_toml}", "origin": "rust-src",
               "detail": f"nightly rust-src, {self.a.rustlib_note}", "blob": "", "sha256": rc.sha(path),
               "license": m.group(1) if m else "UNREVIEWED", "basis": "Cargo.toml license field"}
        why = [] if m else ["no license field"]
        why += [f"gate: {g}" for g in rc.gate(rec["license"], self.allow)] if m else []
        rec["veto"] = "; ".join(why)
        self.files[key] = rec
        return key




# -- the map -------------------------------------------------------------

MAP_HEADER = "    Addr      Off     Size Out     In      Symbol"
MAP_LINE = re.compile(r"^\s*(-|[0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+) (\s{8}|\s{16})?(\S.*)$")
SECTION_NAMES = {1: "TYPE", 2: "IMPORT", 3: "FUNCTION", 4: "TABLE", 5: "MEMORY", 6: "GLOBAL", 7: "EXPORT",
                 8: "START", 9: "ELEM", 10: "CODE", 11: "DATA", 12: "DATACOUNT", 13: "TAG"}
REQUIRED_SYMBOLS = ("_start", "ret_from_fork", "wasm_host_irqs")
REQUIRED_INPUTS = ("locore.o", "vers.o")
# Globals wasm-ld defines itself, listed in GLOBAL without an input file.
SYNTHETIC_GLOBALS = ("__stack_pointer",)


def leb(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7f) << s
        s += 7
        if x < 0x80:
            return r, i


def wasm_sections(path):
    """[(name, offset, size)] as wasm-ld's map reports them (size counts the
    section's id and length bytes), and the number of function bodies."""
    with open(path, "rb") as f:
        b = f.read()
    if b[:8] != b"\0asm\1\0\0\0":
        raise ValueError(f"{path}: not a wasm module")
    out, bodies, i = [], None, 8
    while i < len(b):
        sid = b[i]
        size, j = leb(b, i + 1)
        if sid == 0:
            n, k = leb(b, j)
            name = f"CUSTOM({b[k:k + n].decode()})"
        else:
            name = SECTION_NAMES.get(sid, f"UNKNOWN({sid})")
        if sid == 10:
            bodies = leb(b, j)[0]
        out.append((name, i, j + size - i))
        i = j + size
    return out, bodies


def read_map(map_path, kernel, objdir, lib, system_objs):
    """(inputs, symbols, problems): a map is accepted only if it parses
    completely, describes exactly the kernel's sections, has one CODE record
    per function body, and every contributing record is an object of the
    build. Anything else is a problem, and every problem vetoes."""
    problems = []
    inputs, symbols = collections.OrderedDict(), collections.defaultdict(set)
    try:
        with open(map_path, errors="strict") as f:
            lines = f.read().split("\n")
    except (OSError, UnicodeDecodeError) as e:
        return inputs, symbols, [f"map unreadable: {e}"]
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != MAP_HEADER:
        return inputs, symbols, ["map: no wasm-ld map header"]
    sections, segments, code_records = [], [], 0
    section = inp = None
    synthetic_seen = set()
    for n, line in enumerate(lines[1:], 2):
        m = MAP_LINE.match(line)
        if not m:
            problems.append(f"map line {n}: unparsed: {line[:80]!r}")
            continue
        addr, off, size, indent, rest = m.groups()
        if indent is None:
            if re.fullmatch(r"[A-Z]+|CUSTOM\(.+\)", rest):
                section, inp = rest, None
                sections.append((rest, int(off, 16), int(size, 16)))
            elif section == "DATA":
                segments.append(rest)
                inp = None
            else:
                problems.append(f"map line {n}: output record {rest!r} outside DATA")
        elif len(indent) == 8:
            mi = re.fullmatch(r"(.+?):\((.*)\)", rest)
            if not mi and rest in SYNTHETIC_GLOBALS:
                # wasm-ld's own global: "0 0 0" with the input indent, in
                # GLOBAL, once. Any other shape is an unexplained record.
                if section != "GLOBAL" or (addr, off, size) != ("0", "0", "0") or rest in synthetic_seen:
                    problems.append(f"map line {n}: synthetic global {rest!r} not in wasm-ld's shape: {line.strip()[:80]!r}")
                synthetic_seen.add(rest)
                inp = None
                continue
            if not mi or section is None:
                problems.append(f"map line {n}: input record not understood: {rest[:80]!r}")
                inp = None
                continue
            inp = mi.group(1)
            if section == "CODE":
                code_records += 1
            inputs.setdefault(inp, set()).add(section)
        else:
            if inp is None:
                problems.append(f"map line {n}: symbol without an input: {rest[:80]!r}")
                continue
            symbols[inp].add(rest)
    try:
        want, bodies = wasm_sections(kernel)
    except (OSError, ValueError) as e:
        return inputs, symbols, problems + [f"kernel: {e}"]
    if sections != want:
        problems.append(f"map: its {len(sections)} sections are not the kernel's {len(want)} "
                        f"(first difference: {next((x, y) for x, y in zip(sections + [None] * len(want), want + [None] * len(sections)) if x != y)})")
    if code_records != bodies:
        problems.append(f"map: {code_records} CODE records for the kernel's {bodies} function bodies")
    if not segments:
        problems.append("map: no data segments")
    allowed = set(system_objs) | {"vers.o"}
    lib_re = re.compile(re.escape(lib) + r"\((.+)\)")
    members = 0
    for name in inputs:
        if name.startswith("<internal>"):
            continue
        ml = lib_re.fullmatch(name)
        if ml:
            members += 1
        elif name not in allowed or not os.path.isfile(os.path.join(objdir, name)):
            problems.append(f"map: unrecognized contributing record {name!r}")
        if FORBIDDEN_INPUT.search(name):
            problems.append(f"forbidden input {name}")
        for s in symbols[name]:
            if FORBIDDEN_SYMBOL.search(s):
                problems.append(f"forbidden symbol {s} from {name}")
    for r in REQUIRED_INPUTS:
        if r not in inputs:
            problems.append(f"map: required input {r} missing")
    if not members:
        problems.append("map: no member of the armuser archive")
    code_syms = {s for i, secs in inputs.items() if "CODE" in secs for s in symbols[i]}
    for s in REQUIRED_SYMBOLS:
        if s not in code_syms:
            problems.append(f"map: exported function {s} not in CODE")
    return inputs, symbols, problems


# The Rust standard library's license texts and notice (rustup's
# share/doc/rust): core is "MIT OR Apache-2.0".
RUST_DOC_TEXTS = ["rustdoc:licenses/MIT.txt", "rustdoc:licenses/Apache-2.0.txt",
                  "rustdoc:licenses/LLVM-exception.txt", "rustdoc:COPYRIGHT-library.html"]


# -- lowering ------------------------------------------------------------

# build.sh, step 7: the flags that lower kernel.full to kernel32.wasm.
LOWER_FLAGS = ["--enable-memory64", "--enable-bulk-memory", "--enable-sign-ext", "--enable-mutable-globals",
               "--enable-nontrapping-float-to-int", "--enable-multivalue", "--enable-reference-types",
               "--memory64-lowering", "--table64-lowering", "-O2"]


def main():
    ap = argparse.ArgumentParser()
    for name in ("objdir", "lib", "sdk", "bmake", "mk", "wasm-opt", "kernel32", "work", "stage", "repo", "kdir",
                 "rust-dep", "rustlib", "armuser-tgz", "out"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--base", default="a9067a537fb2f664ac96d33bcb1b6d424a7116ed")
    ap.add_argument("--head", default="6fb6d50001b9277b0c624280dc450146793fcc90")
    ap.add_argument("--armuser-sha256", default="aa69333149dea9edccb8a46a10ef06c534601554b94fa40bde023179c7ad3846")
    ap.add_argument("--rustlib-note", default="nightly-2026-12-05")
    ap.add_argument("--patch", action="append", help="a patch build.sh applies to the staged tree, in order (default: every patches/*.patch)")
    ap.add_argument("--armuser-patch")
    ap.add_argument("--allow", default=os.path.join(HERE, "kernel-allow.tsv"))
    ap.add_argument("--rules", default=os.path.join(HERE, "licenses.tsv"))
    ap.add_argument("--generators", default=os.path.join(HERE, "generators.tsv"))
    ap.add_argument("--reviews", default=os.path.join(HERE, "port-notices.tsv"))
    ap.add_argument("--scoped", default=os.path.join(HERE, "scoped-allow.tsv"))
    ap.add_argument("--templates", default=os.path.join(HERE, "..", "..", "..", "vendor", "nsh-audit",
                                                       "spdx-license-list-data-3.29.0", "template"))
    ap.add_argument("--template-pins", default=os.path.join(HERE, "..", "..", "nsh-license", "spdx-templates.tsv"))
    a = ap.parse_args()
    for n in ("objdir", "lib", "stage", "kdir", "out", "rustlib", "work"):
        setattr(a, n, os.path.abspath(getattr(a, n)))
    # By default every patch in freebsd/kernel/patches, in name order: the
    # staged tree must be what applying all of them gives.
    a.patch = a.patch or sorted(os.path.join(a.kdir, "patches", n)
                                for n in os.listdir(os.path.join(a.kdir, "patches")) if n.endswith(".patch"))
    a.armuser_patch = a.armuser_patch or os.path.join(a.kdir, "..", "p0", "wasm64", "patches",
                                                      "0001-core-opt-in-embedder-allocator-names.patch")
    if os.path.exists(a.work):
        raise SystemExit(f"--work {a.work} exists: the map is made fresh for each audit")
    os.makedirs(a.out, exist_ok=True)
    kernel = os.path.join(a.objdir, "kernel.full")
    vetoes = []

    # 1. The map, made here from the objects of the kernel under audit.
    relink = os.path.join(a.work, "relink")
    os.makedirs(a.work)
    r = subprocess.run(["sh", os.path.join(HERE, "relink-map.sh"), a.objdir, a.lib, a.sdk, a.bmake, a.mk, relink],
                       capture_output=True, text=True)
    if r.returncode != 0:
        vetoes.append(f"relink-map.sh failed ({r.returncode}): {r.stderr.strip()[-300:]}")
    map_path = os.path.join(relink, "kernel.map")
    k_sha = rc.sha(kernel)
    r_sha = rc.sha(os.path.join(relink, "kernel.full")) if os.path.isfile(os.path.join(relink, "kernel.full")) else ""
    if k_sha != r_sha:
        vetoes.append(f"map: the relinked kernel {r_sha or 'missing'} is not the kernel under audit {k_sha}")
    system_objs = open(os.path.join(relink, "system_objs.txt")).read().split() if r.returncode == 0 else []

    # 2. kernel32: the audited kernel, lowered again, must be it byte for byte.
    lower = os.path.join(a.work, "lower", "kernel32.wasm")
    os.makedirs(os.path.dirname(lower))
    lr = subprocess.run([a.wasm_opt, *LOWER_FLAGS, kernel, "-o", lower], capture_output=True, text=True)
    k32 = rc.sha(a.kernel32)
    l32 = rc.sha(lower) if lr.returncode == 0 else ""
    if k32 != l32:
        vetoes.append(f"kernel32: {a.kernel32} ({k32}) is not the audited kernel lowered ({l32 or lr.stderr[-200:]})")

    inputs, symbols, problems = (read_map(map_path, kernel, a.objdir, a.lib, system_objs)
                                 if os.path.isfile(map_path) else ({}, {}, ["map: not written"]))
    vetoes += problems

    # 3. The closure of every contributing input.
    g = Gate(a)
    objects = []
    for inp in inputs:
        if inp.startswith("<internal>"):
            continue
        m = re.fullmatch(re.escape(a.lib) + r"\((.+)\)", inp)
        if m:
            name, keys = os.path.basename(a.lib) + "(" + m.group(1) + ")", g.rust_member(m.group(1))
        elif inp in system_objs or inp == "vers.o":
            name, keys = inp, g.object_sources(inp)
        else:
            continue  # read_map has vetoed it
        keys = list(dict.fromkeys(keys))
        if not keys:
            vetoes.append(f"input {name}: no source files")
        objects.append({"input": name, "sections": ",".join(sorted(inputs[inp])), "files": keys,
                        "vetoed": sorted({g.files[k]["path"] for k in keys if g.files[k]["veto"]})})
    if not objects or not g.files:
        vetoes.append("closure: empty")

    for k, rec in sorted(g.files.items()):
        if rec["veto"]:
            vetoes.append(f"{rec['kind']} {rec['path']}: {rec['veto']}")

    cols = ("kind", "path", "origin", "detail", "license", "basis", "blob", "sha256", "veto")
    with open(os.path.join(a.out, "files.tsv"), "w") as f:
        f.write("\t".join(cols) + "\n")
        for k in sorted(g.files):
            f.write("\t".join(str(g.files[k].get(c, "")) for c in cols) + "\n")
    with open(os.path.join(a.out, "objects.tsv"), "w") as f:
        f.write("input\tsections\tfiles\tvetoed\n")
        for o in objects:
            f.write(f"{o['input']}\t{o['sections']}\t{len(o['files'])}\t{','.join(o['vetoed'])}\n")
    with open(os.path.join(a.out, "vetoes.txt"), "w") as f:
        f.write("".join(v + "\n" for v in vetoes))

    # Notices a binary distribution must carry: distinct copyright lines.
    holders = collections.Counter()
    for rec in g.files.values():
        if rec["kind"] in ("stage", "armuser", "rust") and not rec["veto"]:
            path = (os.path.join(a.stage, rec["path"]) if rec["kind"] == "stage"
                    else g.armuser_file(rec["path"][8:]) if rec["kind"] == "armuser"
                    else os.path.join(a.kdir, "clean_src/armuser_shim/lib.rs"))
            with open(path, "rb") as fh:
                head = fh.read(16384).decode("utf-8", "replace")
            for line in re.findall(r"(?im)^[\s*#/;-]*(copyright\s*(?:\(c\)|©)?\s*\d.*)$", head):
                holders[re.sub(r"\s+", " ", line.strip())] += 1
    with open(os.path.join(a.out, "notices.txt"), "w") as f:
        f.write("# License texts and notice files to ship with the binary\n")
        for label, path in sorted(g.ship.items()):
            if not path or not os.path.isfile(path):
                vetoes.append(f"notice file {label}: missing")
                f.write(f"ship\t{label}\tMISSING\n")
            else:
                f.write(f"ship\t{label}\t{rc.sha(path)}\n")
        f.write("# Notices without a copyright line, to reproduce verbatim, and the files that carry them\n")
        for text, paths in sorted(g.verbatim.items()):
            for p in sorted(set(paths)):
                f.write(f"verbatim-for\t{p}\n")
            f.write(text + "\n")
        f.write("# Copyright lines of the closure's files (count, line)\n")
        for h, n in sorted(holders.items()):
            f.write(f"{n}\t{h}\n")

    # The complete notices (knotices.py): each a file's own verbatim notice or
    # the whole file, full license texts, and the files above shipped whole.
    if os.path.exists(os.path.join(a.out, "notices")):
        raise SystemExit(f"{a.out}/notices exists: give a new --out")
    kn_spec = importlib.util.spec_from_file_location("knotices", os.path.join(HERE, "knotices.py"))
    kn = importlib.util.module_from_spec(kn_spec)
    kn_spec.loader.exec_module(kn)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump({}, f)
    kinfo = kn.complete(a.out, a.stage, os.path.normpath(os.path.join(a.kdir, "..", "..")), a.rustlib,
                        a.templates, a.template_pins)
    vetoes += [f"notice {p}" for p in kinfo["problems"]]
    with open(os.path.join(a.out, "vetoes.txt"), "w") as f:
        f.write("".join(v + "\n" for v in vetoes))

    origins = collections.Counter(r["origin"] for r in g.files.values())
    lic = collections.Counter(r["license"] for r in g.files.values())
    files_sha = rc.sha(os.path.join(a.out, "files.tsv"))
    binding = {
        "kernel64": {"path": kernel, "sha256": k_sha},
        "relinked_kernel64_sha256": r_sha,
        "map_sha256": rc.sha(map_path) if os.path.isfile(map_path) else "",
        "kernel32": {"path": os.path.abspath(a.kernel32), "sha256": k32, "relowered_sha256": l32,
                     "wasm_opt": a.wasm_opt, "wasm_opt_sha256": rc.sha(a.wasm_opt), "flags": LOWER_FLAGS},
        "armuser_lib_sha256": rc.sha(a.lib),
        "files_tsv_sha256": files_sha,
        "status": "pass" if not vetoes else "VETOED",
    }
    summary = {
        "kernel_sha256": k_sha, "kernel32_sha256": k32, "inputs": len(objects), "files": len(g.files),
        "origins": dict(origins.most_common()), "licenses": dict(lic.most_common()),
        "vetoes": len(vetoes), "status": binding["status"],
    }
    with open(os.path.join(a.out, "release-binding.json"), "w") as f:
        json.dump(binding, f, indent=1)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    kn.finish(a.out, kinfo)
    print(json.dumps({k: summary[k] for k in ("kernel_sha256", "kernel32_sha256", "inputs", "files", "vetoes",
                                              "status")}))
    return 1 if vetoes else 0


if __name__ == "__main__":
    sys.exit(main())
