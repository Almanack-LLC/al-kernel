#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# What the kernel's image activator and a tarfs root care about in an ELF
# file, as JSON: class, OS ABI, machine, type, entry, interpreter (PT_INTERP),
# DT_NEEDED, the FreeBSD ABI tag (NT_FREEBSD_ABI_TAG) and feature-control
# note, and the SHA-256.
#
#   elfinfo.py FILE...                 (python3 -I)
#   elfinfo.py --needed ROOT PATH...    the interpreter and DT_NEEDED closure
#                                       of PATHs (absolute, inside ROOT), as
#                                       absolute paths, searched in /lib and
#                                       /usr/lib as ld-elf.so.1 does by default
import hashlib
import json
import struct
import sys

PT_INTERP, PT_DYNAMIC, PT_NOTE = 3, 2, 4
DT_NEEDED, DT_STRTAB = 1, 5


def info(path):
    with open(path, "rb") as f:
        b = f.read()
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return {"path": path, "error": "not a little-endian ELF64 file"}
    e_type, e_machine, _, e_entry, e_phoff = struct.unpack_from("<HHIQQ", b, 16)
    e_phentsize, e_phnum = struct.unpack_from("<HH", b, 54)
    phdrs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    r = {
        "path": path, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b),
        "osabi": {9: "FreeBSD", 0: "SYSV"}.get(b[7], b[7]),
        "machine": {183: "AArch64"}.get(e_machine, e_machine),
        "type": {2: "EXEC", 3: "DYN"}.get(e_type, e_type), "entry": hex(e_entry),
        "interp": None, "needed": [], "abi_tag": None, "feature_ctl": None,
    }

    def vaddr_to_off(va):
        for p_type, _, off, vaddr, _, filesz, _, _ in phdrs:
            if p_type == 1 and vaddr <= va < vaddr + filesz:
                return off + va - vaddr
        return None

    for p_type, _, off, vaddr, _, filesz, _, _ in phdrs:
        if p_type == PT_INTERP:
            r["interp"] = b[off:off + filesz].rstrip(b"\0").decode()
        elif p_type == PT_NOTE:
            p = off
            while p + 12 <= off + filesz:
                namesz, descsz, ntype = struct.unpack_from("<III", b, p)
                name = b[p + 12:p + 12 + namesz].rstrip(b"\0")
                dp = p + 12 + ((namesz + 3) & ~3)
                if name == b"FreeBSD" and descsz == 4:
                    v = struct.unpack_from("<I", b, dp)[0]
                    if ntype == 1:
                        r["abi_tag"] = v
                    elif ntype == 4:
                        r["feature_ctl"] = hex(v)
                p = dp + ((descsz + 3) & ~3)
        elif p_type == PT_DYNAMIC:
            dyn = [struct.unpack_from("<qQ", b, off + i * 16) for i in range(filesz // 16)]
            strtab = next((v for t, v in dyn if t == DT_STRTAB), None)
            so = vaddr_to_off(strtab) if strtab is not None else None
            for t, v in dyn:
                if t == DT_NEEDED and so is not None:
                    end = b.index(b"\0", so + v)
                    r["needed"].append(b[so + v:end].decode())
    r["static"] = r["interp"] is None and not r["needed"]
    return r


def needed_closure(root, paths):
    import os
    todo, seen = list(paths), set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        r = info(os.path.join(root, p.lstrip("/")))
        if "error" in r:
            raise SystemExit(f"{p}: {r['error']}")
        if r["interp"]:
            todo.append(r["interp"])
        for n in r["needed"]:
            hit = next((d + "/" + n for d in ("/lib", "/usr/lib") if os.path.exists(os.path.join(root, d[1:], n))), None)
            if hit is None:
                raise SystemExit(f"{p}: {n} not found in /lib or /usr/lib")
            todo.append(hit)
    return sorted(seen)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--needed"]:
        print("\n".join(needed_closure(sys.argv[2], sys.argv[3:])))
    else:
        print(json.dumps([info(p) for p in sys.argv[1:]], indent=2))
