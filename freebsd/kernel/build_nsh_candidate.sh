#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Build the source-built terminal-page NSH web candidate from the real
# freebsd/nsh/App.tsx (without modifying freebsd/nsh/) paired with
# freebsd/kernel/nsh_host.js:
#   1. Verifies pinned source-built NSH CLI, runtime (`nsh-browser.wasm`,
#      `nsh.js`, 30 browser loader files), patch (`0001-web-terminal-page.patch`),
#      `provenance.json`, and `LICENSE-APACHE` against `freebsd/kernel/PIN.json`.
#   2. Uses mktemp-owned staging directories (never rm -rf on arbitrary caller
#      env paths) and performs an atomic marked-directory update on OUT_DIR
#      (refusing any existing directory lacking our ownership marker).
#   3. Packages unmodified with `NSH_RUNTIME` bound to the verified source-built
#      `terminal-page` runtime: syntax, math, and zstd bundles are natively
#      absent (no HTML rewriting), so all 108 emitted files match the audited
#      `terminal-page/gate/files.tsv` byte-for-byte.
#   4. Audits EVERY deployable file (plain + decompressed .gz/.br siblings)
#      before publishing the output directory.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PIN="$HERE/PIN.json"
OUT_DIR="${FBSD_NSH_CANDIDATE_OUT:-$HERE/out/nsh-candidate}"
MANIFEST_OUT="${FBSD_NSH_CANDIDATE_MANIFEST:-$HERE/out/nsh_candidate_manifest.json}"
NSH_AUDIT_DIR="${FBSD_NSH_AUDIT_DIR:-$ROOT/vendor/nsh-audit/0.9.0-24aaed6/terminal-page}"
NSH_BUILD_DIR="${FBSD_NSH_BUILD_DIR:-$NSH_AUDIT_DIR/build-2026-12-23}"
NSH_GATE_DIR="${FBSD_NSH_GATE_DIR:-$NSH_AUDIT_DIR/gate-2026-12-24}"
NSH_BIN="${NSH_BIN:-$NSH_BUILD_DIR/bin/nsh}"
NSH_RUNTIME_DIR="${FBSD_NSH_RUNTIME_DIR:-$NSH_BUILD_DIR/runtime}"
MARKER_NAME=".fbsd-nsh-candidate-owned"
MARKER_VALUE="al-kernel:freebsd-nsh-candidate-v1"

die() { echo "build_nsh_candidate.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }
pin_get() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d = d[k]
print(d)' "$PIN" "$1"
}

# ---- Validate OUT_DIR safety (refuse unrelated existing directories or symlinks) ----
[ -n "$OUT_DIR" ] || die "OUT_DIR must not be empty"
case "$OUT_DIR" in
  /|"$HOME"|"$ROOT"|"$HERE") die "refusing dangerous OUT_DIR: $OUT_DIR" ;;
esac
[ ! -L "$OUT_DIR" ] || die "refusing symlink OUT_DIR: $OUT_DIR"
if [ -e "$OUT_DIR" ]; then
  [ -d "$OUT_DIR" ] || die "OUT_DIR exists and is not a directory: $OUT_DIR"
  if [ ! -f "$OUT_DIR/$MARKER_NAME" ] || [ "$(cat "$OUT_DIR/$MARKER_NAME" 2>/dev/null || true)" != "$MARKER_VALUE" ]; then
    die "refusing to overwrite existing directory without $MARKER_NAME marker: $OUT_DIR"
  fi
fi

OUT_PARENT="$(dirname "$OUT_DIR")"
mkdir -p "$OUT_PARENT" "$(dirname "$MANIFEST_OUT")"
OUT_PARENT_REAL="$(cd "$OUT_PARENT" && pwd -P)"
OUT_DIR_SAFE="$OUT_PARENT_REAL/$(basename "$OUT_DIR")"

# ---- Verify pinned source-built terminal-page NSH CLI, runtime, patch, provenance ----
check_pin_file() {
  local label=$1 path=$2 pin_key=$3
  [ -f "$path" ] || die "missing $label at $path"
  local want got
  want="$(pin_get "$pin_key")"
  got="$(sha "$path")"
  [ "$got" = "$want" ] || die "$label sha256=$got, expected $want ($path)"
}

PATCH_REL="$(pin_get nsh_web.patch_file)"
PATCH_PATH="$HERE/$PATCH_REL"
NSH_LICENSE_APACHE="$NSH_GATE_DIR/notices/nsh-base-0.9.0/LICENSE-APACHE"

[ -x "$NSH_BIN" ] || die "missing executable source-built nsh CLI at $NSH_BIN"
check_pin_file "nsh terminal-page patch" "$PATCH_PATH" "nsh_web.patch_sha256"
check_pin_file "nsh build provenance.json" "$NSH_BUILD_DIR/provenance.json" "nsh_web.build_provenance_sha256"
check_pin_file "source-built nsh CLI" "$NSH_BIN" "nsh_web.cli_sha256"
check_pin_file "source-built nsh-browser.wasm" "$NSH_RUNTIME_DIR/web/nsh-browser.wasm" "nsh_web.nsh_browser_wasm_sha256"
check_pin_file "source-built nsh.js" "$NSH_RUNTIME_DIR/web/nsh.js" "nsh_web.nsh_runtime_js_sha256"
check_pin_file "nsh LICENSE-APACHE" "$NSH_LICENSE_APACHE" "nsh_web.license_apache_sha256"
check_pin_file "nsh terminal-page gate summary.json" "$NSH_GATE_DIR/summary.json" "nsh_web.gate_summary_sha256"
check_pin_file "nsh terminal-page gate files.tsv" "$NSH_GATE_DIR/files.tsv" "nsh_web.gate_files_tsv_sha256"

python3 - "$NSH_BUILD_DIR/provenance.json" "$NSH_RUNTIME_DIR/web/browser" "$PIN" <<'PY'
import hashlib, json, os, sys
prov = json.load(open(sys.argv[1]))
browser_dir = sys.argv[2]
pin = json.load(open(sys.argv[3]))["nsh_web"]
if prov.get("schema") != "nsh-build-provenance/1":
    raise SystemExit(f"unexpected provenance schema: {prov.get('schema')}")
if prov.get("source", {}).get("archive") != pin["source_archive_sha256"]:
    raise SystemExit("provenance source.archive mismatch with PIN.json")
if prov.get("source", {}).get("cargo_lock") != pin["cargo_lock_sha256"]:
    raise SystemExit("provenance source.cargo_lock mismatch with PIN.json")
if prov.get("patches", {}).get("0001-web-terminal-page.patch") != pin["patch_sha256"]:
    raise SystemExit("provenance patch digest mismatch with PIN.json")
outs = prov.get("outputs", {})
if outs.get("bin/nsh") != pin["cli_sha256"]:
    raise SystemExit("provenance outputs['bin/nsh'] mismatch with PIN.json")
if outs.get("runtime/web/nsh-browser.wasm") != pin["nsh_browser_wasm_sha256"]:
    raise SystemExit("provenance outputs['runtime/web/nsh-browser.wasm'] mismatch with PIN.json")
if outs.get("runtime/web/nsh.js") != pin["nsh_runtime_js_sha256"]:
    raise SystemExit("provenance outputs['runtime/web/nsh.js'] mismatch with PIN.json")

if not os.path.isdir(browser_dir):
    raise SystemExit(f"missing browser loader dir: {browser_dir}")
entries = []
for root, _, files in os.walk(browser_dir):
    for f in sorted(files):
        p = os.path.join(root, f)
        if os.path.islink(p):
            raise SystemExit(f"forbidden symlink in NSH browser loader dir: {p}")
        rel = os.path.relpath(p, browser_dir).replace("\\", "/")
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        entries.append((rel, os.path.getsize(p), h))
entries.sort()
tree_sha = hashlib.sha256("".join(f"{r} {sz} {h}\n" for r, sz, h in entries).encode()).hexdigest()
if len(entries) != pin["browser_loader_file_count"] or tree_sha != pin["browser_loader_tree_sha256"]:
    raise SystemExit(f"browser loader tree mismatch: count={len(entries)} sha={tree_sha}")
PY

# Bind NSH_RUNTIME explicitly to the verified source-built runtime root so any
# caller-set NSH_RUNTIME environment variable cannot override what is packaged.
NSH_RUNTIME_VERIFIED="$(cd "$NSH_RUNTIME_DIR" && pwd -P)"
export NSH_RUNTIME="$NSH_RUNTIME_VERIFIED"

NSH_VER="$("$NSH_BIN" --version)"
echo "nsh pinned (source-built terminal-page): $NSH_VER (cli + provenance.json + patch + nsh-browser.wasm + nsh.js + 30 browser loader files + LICENSE-APACHE + gate summary/files verified; NSH_RUNTIME=$NSH_RUNTIME)"

# ---- mktemp-owned staging directories (never rm -rf arbitrary env dirs) ----
WORK="$(mktemp -d "${TMPDIR:-/private/tmp}/fbsd-nsh-candidate-build.XXXXXX")"
STAGE_OUT="$(mktemp -d "$OUT_PARENT_REAL/.nsh-candidate-stage.XXXXXX")"
BACKUP_OUT=""
cleanup() {
  [ -n "${WORK:-}" ] && [ -d "$WORK" ] && rm -rf "$WORK"
  [ -n "${STAGE_OUT:-}" ] && [ -d "$STAGE_OUT" ] && rm -rf "$STAGE_OUT"
  if [ -n "${BACKUP_OUT:-}" ] && [ -d "$BACKUP_OUT" ] && [ ! -e "$OUT_DIR_SAFE" ]; then
    mv "$BACKUP_OUT" "$OUT_DIR_SAFE" 2>/dev/null || true
  fi
}
trap cleanup EXIT

mkdir -p "$WORK/src" "$WORK/raw"

# Stage real App.tsx + config without modifying freebsd/nsh/.
cp "$ROOT/freebsd/nsh/App.tsx" "$WORK/src/App.tsx"
cp "$ROOT/freebsd/nsh/nsh.json" "$WORK/src/nsh.json"
cp "$ROOT/freebsd/nsh/tsconfig.json" "$WORK/src/tsconfig.json"
cp "$HERE/nsh_host.js" "$WORK/src/host.js"

echo "=== Packaging source-built terminal-page NSH web app in mktemp scratch dir (NSH_RUNTIME=$NSH_RUNTIME) ==="
(cd "$WORK/src" && env NSH_RUNTIME="$NSH_RUNTIME_VERIFIED" "$NSH_BIN" package --target web -o "$WORK/raw" .)

echo "=== Staging unmodified source-built terminal-page output (zero post-hoc HTML edits) ==="
cp -R "$WORK/raw/FreeBSD/." "$STAGE_OUT/"

echo "=== Auditing every deployable file (plain + decompressed .gz/.br + 1:1 files.tsv match) ==="
python3 - "$STAGE_OUT" "$NSH_GATE_DIR/files.tsv" "$WORK/manifest.json" "$NSH_VER" "$PIN" <<'PY'
import gzip, hashlib, json, os, re, subprocess, sys

stage_dir, gate_files_tsv, manifest_out, nsh_ver, pin_path = sys.argv[1:6]
nsh_pins = json.load(open(pin_path))["nsh_web"]
forbidden_names = ("nsh-syntaxes", "nsh-math", "zstd")
forbidden_refs = (
    b"nsh-syntaxes",
    b"nsh-math",
    b"freebsd/boot.json",
    b"/js/web.ts",
    b"unkernel.wasm",
    b"kwblk",
)

# Verify #nsh-app data block natively omits syntaxes and math without rewriting index.html.
html = open(os.path.join(stage_dir, "index.html"), "r", encoding="utf-8").read()
m = re.search(r'<script type="application/json" id="nsh-app">(.*?)</script>', html, re.S)
if not m:
    raise SystemExit("missing #nsh-app script tag in index.html")
app_cfg = json.loads(m.group(1))
data_obj = app_cfg.get("data")
if not isinstance(data_obj, dict) or "syntaxes" in data_obj or "math" in data_obj or len(data_obj) != 0:
    raise SystemExit(f"expected empty #nsh-app data block from terminal-page build, got: {data_obj!r}")

# Parse audited terminal-page gate files.tsv for exact 1:1 byte-for-byte check.
expected_tsv = {}
with open(gate_files_tsv, "r", encoding="utf-8") as fh:
    hdr = fh.readline()
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        cols = line.split("\t")
        if len(cols) >= 4:
            expected_tsv[cols[0]] = {"sha256": cols[1], "origin": cols[2], "license": cols[3]}

files = []
total_bytes = 0
for root, _, names in os.walk(stage_dir):
    for name in sorted(names):
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage_dir).replace("\\", "/")
        if os.path.islink(full):
            raise SystemExit(f"forbidden symlink in deployable NSH candidate: {rel}")
        low = name.lower()
        for bad in forbidden_names:
            if bad in low:
                raise SystemExit(f"forbidden asset present in terminal-page output: {rel}")
        raw = open(full, "rb").read()
        total_bytes += len(raw)
        sha = hashlib.sha256(raw).hexdigest()
        files.append({"path": rel, "bytes": len(raw), "sha256": sha})

        if rel.endswith(".gz"):
            body = gzip.decompress(raw)
        elif rel.endswith(".br"):
            body = subprocess.check_output(["brotli", "-dc", full])
        else:
            body = raw

        if rel.endswith(".wasm") or rel.endswith(".wasm.gz") or rel.endswith(".wasm.br"):
            wasm_forbidden = (b"freebsd/boot.json", b"unkernel.wasm", b"nsh-syntaxes.", b"nsh-math.")
            for pat in wasm_forbidden:
                if pat in body:
                    raise SystemExit(f"forbidden ref {pat!r} found in {rel}")
        else:
            for pat in forbidden_refs:
                if pat in body:
                    raise SystemExit(f"forbidden ref {pat!r} found in {rel}")

file_map = {f["path"]: f for f in files}

# Exact 1:1 check against audited terminal-page gate files.tsv.
if len(files) != nsh_pins["package_file_count"] or len(files) != len(expected_tsv):
    raise SystemExit(f"file count mismatch: got {len(files)}, expected {nsh_pins['package_file_count']} / tsv {len(expected_tsv)}")
for rel, spec in expected_tsv.items():
    got = file_map.get(rel)
    if not got:
        raise SystemExit(f"missing audited NSH file in output: {rel}")
    if got["sha256"] != spec["sha256"]:
        raise SystemExit(f"byte mismatch vs audited files.tsv for {rel}: got {got['sha256']}, expected {spec['sha256']}")

# Verify shipped wasm matches pinned shipped_nsh_wasm_sha256.
wasm_files = [f for f in files if f["path"].startswith("nsh.") and f["path"].endswith(".wasm")]
if len(wasm_files) != 1 or wasm_files[0]["sha256"] != nsh_pins["shipped_nsh_wasm_sha256"]:
    raise SystemExit(f"shipped nsh wasm mismatch: {wasm_files}")

for f in files:
    rel = f["path"]
    if rel.endswith(".gz") or rel.endswith(".br"):
        orig = rel[:-3]
        if orig not in file_map:
            raise SystemExit(f"orphan compressed sibling without original: {rel}")
        orig_bytes = open(os.path.join(stage_dir, orig), "rb").read()
        full = os.path.join(stage_dir, rel)
        decomp = gzip.decompress(open(full, "rb").read()) if rel.endswith(".gz") else subprocess.check_output(["brotli", "-dc", full])
        if decomp != orig_bytes:
            raise SystemExit(f"compressed sibling mismatch: {rel} != {orig}")

report = {
    "status": "source_built_terminal_page_nsh_candidate",
    "profile": nsh_pins["profile"],
    "release_compliance_gate": "nsh_terminal_page_gate_passed_aggregate_pending_bundle_check",
    "note": "Packaged unmodified with source-built terminal-page NSH 0.9.0 CLI and runtime (0001-web-terminal-page.patch). All 108 files match terminal-page/gate/files.tsv byte-for-byte with zero syntaxes, math, or zstd assets.",
    "nsh_tool": {
        "version": nsh_ver,
        "pins": nsh_pins,
    },
    "omitted_bundles_and_siblings": [],
    "natively_omitted_features": ["syntaxes", "math", "zstd"],
    "deployable_file_count": len(files),
    "deployable_total_bytes": total_bytes,
    "matched_audited_files_tsv_100pct": True,
    "zero_omitted_files_present": True,
    "zero_omitted_references_present": True,
    "compressed_siblings_verified": True,
    "files": files,
}
open(manifest_out, "w", encoding="utf-8").write(json.dumps(report, indent=2) + "\n")
print(f"AUDIT OK: {len(files)} deployable files ({total_bytes} B), 108/108 byte-identical to terminal-page/gate/files.tsv, 0 forbidden refs")
PY

# Mark ownership inside staged dir and atomically publish OUT_DIR.
printf '%s\n' "$MARKER_VALUE" > "$STAGE_OUT/$MARKER_NAME"

if [ -d "$OUT_DIR_SAFE" ]; then
  BACKUP_OUT="$(mktemp -u "$OUT_PARENT_REAL/.nsh-candidate-prev.XXXXXX")"
  mv "$OUT_DIR_SAFE" "$BACKUP_OUT"
fi
mv "$STAGE_OUT" "$OUT_DIR_SAFE"
STAGE_OUT=""
if [ -n "$BACKUP_OUT" ] && [ -d "$BACKUP_OUT" ]; then
  rm -rf "$BACKUP_OUT"
  BACKUP_OUT=""
fi

cp "$WORK/manifest.json" "$MANIFEST_OUT"
echo "PUBLISHED source-built terminal-page NSH candidate -> $OUT_DIR_SAFE"
