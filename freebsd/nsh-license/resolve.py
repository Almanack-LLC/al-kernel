#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# DIAGNOSTIC ONLY: the release gate (nshclosure.py) takes the closure from
# cargo itself; this reimplementation was checked against `cargo tree` on
# 2026-12-21 (same 154 packages, same features) and decides nothing.
#
# The crates `nsh package --target web` links into nsh.wasm, from NSH's
# pinned source and Cargo.lock: Cargo's feature resolution (resolver 2/3)
# for
#
#   cargo build --profile web -p nsh-platform-web \
#       --no-default-features --features published-page \
#       --target wasm32-unknown-unknown
#
# with .cargo/config.toml's --cfg getrandom_backend="custom". Done here
# because cargo itself needs the whole workspace's index, which is not
# available offline. Reads the source tree and the local registry only.
#
#   python3 -I resolve.py --src NSH_SRC --registry ~/.cargo/registry --out OUT.tsv
#
# Output, one row per (package, kind): name, version, source, kind
# (target: linked into the wasm; host: build script or proc-macro, run at
# build time and not shipped), features, manifest path. A package whose
# manifest is not available locally is UNRESOLVED and the exit status is 1.
import argparse
import glob
import json
import os
import re
import sys
import tarfile
import tomllib

ap = argparse.ArgumentParser()
ap.add_argument("--src", required=True)
ap.add_argument("--registry", default=os.path.expanduser("~/.cargo/registry"))
ap.add_argument("--package", default="nsh-platform-web")
ap.add_argument("--features", default="published-page")
ap.add_argument("--no-default-features", action="store_true", default=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()

SRC = os.path.abspath(a.src)
lock = tomllib.load(open(os.path.join(SRC, "Cargo.lock"), "rb"))
LOCK = {}
for p in lock["package"]:
    LOCK[(p["name"], p["version"], p.get("source"))] = p
by_name = {}
for k in LOCK:
    by_name.setdefault(k[0], []).append(k)

root = tomllib.load(open(os.path.join(SRC, "Cargo.toml"), "rb"))
WS_DEPS = root["workspace"].get("dependencies", {})
WS_PKG = root["workspace"].get("package", {})
PATCH = root.get("patch", {}).get("crates-io", {})

# Target: wasm32-unknown-unknown (rustc --print cfg), plus the config's --cfg.
TARGET_CFG = {
    "target_arch": "wasm32", "target_os": "unknown", "target_family": "wasm",
    "target_env": "", "target_vendor": "unknown", "target_endian": "little",
    "target_pointer_width": "32", "panic": "abort", "target_abi": "",
    "getrandom_backend": "custom",
}
TARGET_FLAGS = set()          # no bare cfgs (unix, windows) on this target
HOST_CFG = {
    "target_arch": "aarch64", "target_os": "macos", "target_family": "unix",
    "target_env": "", "target_vendor": "apple", "target_endian": "little",
    "target_pointer_width": "64", "panic": "unwind", "target_abi": "",
}
HOST_FLAGS = {"unix"}


def cfg_eval(expr, cfg, flags):
    toks = re.findall(r'[A-Za-z_][A-Za-z0-9_]*|"[^"]*"|[(),=]', expr)
    pos = 0

    def parse():
        nonlocal pos
        t = toks[pos]; pos += 1
        if t in ("all", "any", "not") and pos < len(toks) and toks[pos] == "(":
            pos += 1
            args = []
            while toks[pos] != ")":
                args.append(parse())
                if toks[pos] == ",":
                    pos += 1
            pos += 1
            if t == "all":
                return all(args)
            if t == "any":
                return any(args)
            if len(args) != 1:
                raise ValueError(expr)
            return not args[0]
        if pos < len(toks) and toks[pos] == "=":
            pos += 1
            v = toks[pos].strip('"'); pos += 1
            if t == "target_feature":
                return v in ("mutable-globals", "sign-ext", "nontrapping-fptoint",
                             "bulk-memory", "multivalue", "reference-types")
            return cfg.get(t) == v
        return t in flags

    v = parse()
    if pos != len(toks):
        raise ValueError(expr)
    return v


def platform_ok(spec, host):
    cfg, flags = (HOST_CFG, HOST_FLAGS) if host else (TARGET_CFG, TARGET_FLAGS)
    if spec.startswith("cfg(") and spec.endswith(")"):
        return cfg_eval(spec[4:-1], cfg, flags)
    triple = "aarch64-apple-darwin" if host else "wasm32-unknown-unknown"
    return spec == triple


def registry_manifest(name, version):
    for d in glob.glob(os.path.join(a.registry, "src", "*", f"{name}-{version}")):
        m = os.path.join(d, "Cargo.toml")
        if os.path.exists(m):
            return m, open(m, "rb").read()
    for c in glob.glob(os.path.join(a.registry, "cache", "*", f"{name}-{version}.crate")):
        with tarfile.open(c) as t:
            f = t.extractfile(f"{name}-{version}/Cargo.toml")
            return c + "!Cargo.toml", f.read()
    return None, None


def index_manifest(name, version, checksum):
    """The registry index's record of name-version, as a manifest-shaped
    dict, when the crate itself is not in the local registry. Only for
    feature resolution: its files are still missing. The record must carry
    the lock's checksum."""
    n = name.lower()
    sub = {1: "1", 2: "2", 3: f"3/{n[0]}"}.get(len(n), f"{n[:2]}/{n[2:4]}")
    for c in glob.glob(os.path.join(a.registry, "index", "*", ".cache", sub, n)):
        for chunk in open(c, "rb").read().split(b"\0"):
            if not chunk.startswith(b"{"):
                continue
            r = json.loads(chunk)
            if r.get("vers") != version:
                continue
            if r.get("cksum") != checksum:
                raise SystemExit(f"{name} {version}: index checksum is not the lock's")
            t = {"package": {"name": name, "version": version},
                 "features": {**r.get("features", {}), **r.get("features2", {})}}
            for d in r.get("deps", []):
                if d["kind"] == "dev":
                    continue
                spec = {"version": d["req"], "features": d["features"], "optional": d["optional"],
                        "default-features": d["default_features"]}
                if d.get("package"):
                    spec["package"] = d["package"]
                kind = "dependencies" if d["kind"] == "normal" else "build-dependencies"
                tbl = t.setdefault("target", {}).setdefault(d["target"], {}) if d["target"] else t
                tbl.setdefault(kind, {})[d["name"]] = spec
            return c + f"!{version} (index only: no source)", t
    return None, None


PATHPKG = {}
for m in glob.glob(os.path.join(SRC, "**", "Cargo.toml"), recursive=True):
    if "/target/" in m:
        continue
    try:
        t = tomllib.load(open(m, "rb"))
    except Exception:
        continue
    if "package" in t:
        PATHPKG[t["package"]["name"]] = (m, t)

MANIFESTS = {}
INDEX_ONLY = []


def manifest(key):
    if key in MANIFESTS:
        return MANIFESTS[key]
    name, version, source = key
    if source is None:
        m, t = PATHPKG[name]
    else:
        m, raw = registry_manifest(name, version)
        t = tomllib.loads(raw.decode()) if raw else None
        if t is None:
            m, t = index_manifest(name, version, LOCK[key].get("checksum"))
            if t is not None:
                INDEX_ONLY.append(key)
    MANIFESTS[key] = (m, t)
    return m, t


def deps_of(key, t):
    """(dep name in code, package name, spec, kind) for normal and build deps."""
    out = []

    def add(table, kind, platform):
        for dname, spec in (table or {}).items():
            if isinstance(spec, str):
                spec = {"version": spec}
            spec = dict(spec)
            if spec.get("workspace"):
                w = WS_DEPS[dname]
                w = {"version": w} if isinstance(w, str) else dict(w)
                feats = list(w.get("features", [])) + list(spec.get("features", []))
                opt = spec.get("optional", False)
                dflt = w.get("default-features", w.get("default_features", True))
                w.update(features=feats, optional=opt)
                w["default-features"] = dflt
                spec = w
            out.append((dname, spec.get("package", dname), spec, kind, platform))

    add(t.get("dependencies"), "normal", None)
    add(t.get("build-dependencies"), "build", None)
    for plat, tt in (t.get("target") or {}).items():
        add(tt.get("dependencies"), "normal", plat)
        add(tt.get("build-dependencies"), "build", plat)
    return out


def lock_dep(key, pkgname):
    """The locked package that key's dependency on pkgname resolves to."""
    entries = LOCK[key].get("dependencies", [])
    cands = []
    for e in entries:
        parts = e.split(" ")
        if parts[0] != pkgname:
            continue
        cands.append(parts)
    if not cands:
        return None
    keys = by_name[pkgname]
    if len(cands) > 1:
        raise SystemExit(f"ambiguous lock dependency {pkgname} of {key}")
    c = cands[0]
    if len(c) >= 2:
        keys = [k for k in keys if k[1] == c[1]]
    if len(c) >= 3:
        keys = [k for k in keys if k[2] == c[2].strip("()")]
    if len(keys) != 1:
        raise SystemExit(f"cannot place {pkgname} of {key}: {keys}")
    return keys[0]


# Resolution: nodes are (lock key, host?); features unify per node.
features = {}
active_deps = {}
unresolved = []
work = []


def enable(node, feats, default):
    if node not in features:
        features[node] = set()
        active_deps[node] = set()
    m, t = manifest(node[0])
    if t is None:
        if node[0] not in unresolved:
            unresolved.append(node[0])
        return
    todo = list(feats) + (["default"] if default and "default" in t.get("features", {}) else [])
    changed = False
    for f in todo:
        if f not in features[node]:
            features[node].add(f)
            changed = True
    if changed or node not in seen:
        seen.add(node)
        work.append(node)


seen = set()


def process(node):
    key, host = node
    m, t = manifest(key)
    if t is None:
        return
    ftable = t.get("features", {})
    deps = deps_of(key, t)
    optional = {d[0] for d in deps if d[2].get("optional")}
    # Expand features to: active optional deps, and dep features.
    on = set()
    dep_feats = {}         # dname -> (feats, weak?)
    stack = list(features[node])
    while stack:
        f = stack.pop()
        if f in on:
            continue
        on.add(f)
        if f in ftable:
            for v in ftable[f]:
                if v.startswith("dep:"):
                    on.add("dep:" + v[4:])
                elif "/" in v:
                    d, sub = v.split("/", 1)
                    weak = d.endswith("?")
                    d = d.rstrip("?")
                    dep_feats.setdefault(d, []).append((sub, weak))
                    if not weak:
                        on.add("dep:" + d)
                        if d in ftable and d not in optional:
                            pass
                        elif d in ftable:
                            stack.append(d)
                else:
                    stack.append(v)
        elif f in optional:
            on.add("dep:" + f)
        elif f != "default":
            raise SystemExit(f"{key}: unknown feature {f}")
    features[node] = {f for f in on if not f.startswith("dep:")}
    for dname, pname, spec, kind, plat in deps:
        dhost = host or kind == "build"
        if plat and not platform_ok(plat, dhost):
            continue
        if spec.get("optional") and ("dep:" + dname) not in on:
            continue
        dk = lock_dep(key, pname)
        if dk is None:
            raise SystemExit(f"{key}: dependency {pname} not in the lock")
        dm, dt = manifest(dk)
        proc = bool(dt and (dt.get("lib", {}).get("proc-macro") or dt.get("lib", {}).get("proc_macro")))
        dnode = (dk, dhost or proc)
        active_deps[node].add((dnode, kind))
        feats = list(spec.get("features", []))
        feats += [s for s, w in dep_feats.get(dname, [])]
        enable(dnode, feats, spec.get("default-features", spec.get("default_features", True)))
    # Weak features of deps that are on anyway.
    return


start = next(k for k in LOCK if k[0] == a.package and k[2] is None)
enable((start, False), [f for f in a.features.split(",") if f], not a.no_default_features)
while work:
    n = work.pop()
    process(n)
# A second pass settles weak (`dep?/f`) features whose dep became active later.
for _ in range(3):
    for n in list(features):
        work.append(n)
    while work:
        process(work.pop())

reach = set()
stack = [(start, False)]
while stack:
    n = stack.pop()
    if n in reach:
        continue
    reach.add(n)
    for d, _ in active_deps.get(n, ()):
        stack.append(d)

with open(a.out, "w") as o:
    o.write("name\tversion\tsource\tkind\tfeatures\tmanifest\n")
    for (key, host) in sorted(reach, key=lambda n: (n[0][0], n[0][1], n[1])):
        m, t = manifest(key)
        src = key[2] or "path"
        o.write(f"{key[0]}\t{key[1]}\t{src}\t{'host' if host else 'target'}\t"
                f"{','.join(sorted(features.get((key, host), ())))}\t{m or 'UNRESOLVED'}\n")
tgt = {n[0] for n in reach if not n[1]}
hst = {n[0] for n in reach if n[1]}
print(f"{len(tgt)} target packages, {len(hst)} host packages; {len(unresolved)} unresolved")
for k in INDEX_ONLY:
    if any(n[0] == k for n in reach):
        print("NO SOURCE (features from the index)", *k)
for u in unresolved:
    print("UNRESOLVED", *u)
sys.exit(1 if unresolved else 0)
