#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Bind a debug-stripped kernel to its gated original (schema kernel-derivation/1).
#
#   kderive.py --pin PIN.json --gate GATE_DIR --source kernel32.wasm
#              --derived kernel32.stripped.wasm --objcopy PATH --out DIR
#
# The kernel gate (kclosure.py) inventories the linked inputs of the original
# kernel32.wasm; it does not read DWARF. A stripped module carries the same code
# and data, so it needs no new inventory, only proof that it is that original
# minus debug information. This tool proves it and fails closed:
#
# - GATE_DIR/summary.json has the sha256 PIN.json kernel_gate.gate_summary_sha256
#   records, status "pass", zero vetoes, and the kernel32_sha256 of the pin.
# - --source has that kernel32 sha256; --objcopy has the sha256 PIN.json
#   wasi_sdk_34.llvm_objcopy_sha256 records.
# - Running `objcopy --strip-debug` on --source again yields --derived byte for
#   byte (the derivation is reproducible with the pinned tool).
# - Section by section, --derived is --source without its custom sections
#   named ".debug_*": every other section is byte-identical, framing and order
#   included. Nothing else may differ; no removed section may be a non-debug one.
#
# DIR (must not exist) receives derivation.json and summary.json, which holds
# "derivation" and "report_files" (every file of DIR but summary.json, by
# sha256). Exit 1 on any problem; the summary then has status "fail".
import argparse, hashlib, json, os, subprocess, sys, tempfile

SCHEMA = "kernel-derivation/1"
FLAGS = ["--strip-debug"]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def leb(b, i):
    r = s = 0
    while True:
        if i >= len(b):
            raise ValueError("truncated LEB128")
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, i


def sections(b):
    """Return [(id, custom_name, raw bytes incl. framing)] or raise ValueError."""
    if b[:8] != b"\0asm\x01\0\0\0":
        raise ValueError("not a wasm 1.0 module")
    i, out = 8, []
    while i < len(b):
        st, sid = i, b[i]
        n, i = leb(b, i + 1)
        end = i + n
        if end > len(b):
            raise ValueError("section past end of file")
        name = None
        if sid == 0:
            ln, j = leb(b, i)
            if j + ln > end:
                raise ValueError("custom section name past section end")
            name = b[j:j + ln].decode("utf-8")
        out.append((sid, name, b[st:end]))
        i = end
    return out


def is_debug(s):
    return s[0] == 0 and s[1] is not None and s[1].startswith(".debug_")


def check(src, dst):
    """Return (problems, removed, kept_count) comparing src and dst modules."""
    problems = []
    try:
        a, b = sections(src), sections(dst)
    except ValueError as e:
        return [f"parse: {e}"], [], 0
    keep = [s for s in a if not is_debug(s)]
    removed = [{"name": s[1], "bytes": len(s[2])} for s in a if is_debug(s)]
    if len(keep) != len(b):
        problems.append(f"derived has {len(b)} sections, expected {len(keep)}")
    for k, (x, y) in enumerate(zip(keep, b)):
        if x != y:
            problems.append(f"section {k} ({x[0]} {x[1]}) differs from the source")
    if any(is_debug(s) for s in b):
        problems.append("derived still has .debug_* sections")
    if not removed:
        problems.append("source has no .debug_* sections to strip")
    exp = 8 + sum(len(s[2]) for s in keep)
    if len(dst) != exp:
        problems.append(f"derived is {len(dst)} bytes, expected {exp}")
    return problems, removed, len(keep)


def report_files(d):
    out = {}
    for dp, dn, fn in os.walk(d):
        for n in dn + fn:
            if os.path.islink(os.path.join(dp, n)):
                raise SystemExit(f"{os.path.join(dp, n)} is a link")
        for n in fn:
            rel = os.path.relpath(os.path.join(dp, n), d).replace(os.sep, "/")
            if rel != "summary.json":
                with open(os.path.join(dp, n), "rb") as fh:
                    out[rel] = sha(fh.read())
    return dict(sorted(out.items()))


def read(p):
    if os.path.islink(p):
        raise SystemExit(f"{p} is a link")
    with open(p, "rb") as fh:
        return fh.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    for a in ("--pin", "--gate", "--source", "--derived", "--objcopy", "--out"):
        ap.add_argument(a, required=True)
    o = ap.parse_args(argv)
    if os.path.exists(o.out):
        raise SystemExit(f"{o.out} exists")

    pin = json.loads(read(o.pin))
    kg = pin.get("kernel_gate") or {}
    want_tool = (pin.get("wasi_sdk_34") or {}).get("llvm_objcopy_sha256")
    problems = []

    gate_raw = read(os.path.join(o.gate, "summary.json"))
    gate = json.loads(gate_raw)
    if sha(gate_raw) != kg.get("gate_summary_sha256"):
        problems.append("gate summary is not the one PIN.json kernel_gate pins")
    if gate.get("status") != "pass" or gate.get("vetoes") != 0:
        problems.append("gate summary does not pass with zero vetoes")
    if gate.get("kernel32_sha256") != kg.get("kernel32_sha256"):
        problems.append("gate summary kernel32_sha256 is not the pinned kernel32")

    src, dst, tool = read(o.source), read(o.derived), read(o.objcopy)
    if sha(src) != kg.get("kernel32_sha256"):
        problems.append("source is not the pinned kernel32")
    if not want_tool or sha(tool) != want_tool:
        problems.append("objcopy is not the pinned llvm-objcopy")

    # Reproduce the derivation with the pinned tool, outside every input folder.
    reproduced = None
    if not problems:
        with tempfile.TemporaryDirectory(prefix="kderive-") as td:
            out = os.path.join(td, "k.wasm")
            r = subprocess.run([o.objcopy, *FLAGS, o.source, out], capture_output=True)
            if r.returncode != 0:
                problems.append(f"objcopy exited {r.returncode}: {r.stderr.decode(errors='replace')[:200]}")
            else:
                reproduced = sha(read(out))
                if reproduced != sha(dst):
                    problems.append("rerunning the pinned objcopy does not reproduce the derived kernel")

    sp, removed, kept = check(src, dst)
    problems += sp

    deriv = {
        "schema": SCHEMA,
        "source": {"sha256": sha(src), "bytes": len(src)},
        "derived": {"sha256": sha(dst), "bytes": len(dst)},
        "tool": {"name": "llvm-objcopy", "sha256": sha(tool), "flags": FLAGS},
        "gate_summary_sha256": sha(gate_raw),
        "reproduced_sha256": reproduced,
        "removed_sections": removed,
        "removed_bytes": sum(r["bytes"] for r in removed),
        "retained_sections": kept,
        "problems": problems,
        "status": "fail" if problems else "pass",
    }
    os.makedirs(o.out)
    with open(os.path.join(o.out, "derivation.json"), "w") as fh:
        json.dump(deriv, fh, indent=1, sort_keys=True)
        fh.write("\n")
    summary = {
        "derivation": {k: deriv[k] for k in ("schema", "status", "source", "derived", "gate_summary_sha256")},
        "report_files": report_files(o.out),
    }
    with open(os.path.join(o.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
        fh.write("\n")
    for p in problems:
        print(f"kderive: {p}", file=sys.stderr)
    print(f"kderive: {deriv['status']} {deriv['derived']['sha256']} ({len(dst)} B, -{deriv['removed_bytes']} B)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
