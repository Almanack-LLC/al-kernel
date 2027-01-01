#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Build the FreeBSD/Wasm bundles from pinned sources, audit them and test
# them. It runs the build and gate scripts of kernel/, root/ and nsh-license/
# with every input, report and output under one directory:
#
#   freebsd/release.sh STEP...      all = every step below but pin, evidence, system,
#                                   system-bundle and system-test, in this order
#
#   fetch        download the pinned inputs that are missing (see below)
#   kernel       kernel/build.sh: the kernel, which must be PIN.json's
#   kernel-gate  its license closure, and the derivation of the stripped kernel
#   root         root/build.sh: the roots, the package set and the data disk
#                template, which must be PIN.json's. The first run builds LLVM.
#   nsh          nsh-license/build_nsh.sh: the NSH runtime and CLI
#   app          package freebsd/nsh with kernel/nsh_host.js, and its gate
#   pin          write the hashes of the reports made here (and of the page's
#                gate) into PIN.json. Artifacts are never pinned by this script.
#   bundles      the minimal and the interactive bundle, each through release_gate.mjs
#   test         kernel/run_battery.sh on both
#   system       system/build.sh: the complete system, its disk, which must be
#                PIN.json's, and its inventory. Needs root, and Python 3.12.
#   system-bundle  the bundle of the complete system, through release_gate.mjs
#   system-test  kernel/run_battery.sh --system on it; it needs the Internet
#   evidence     copy the artifacts and reports of the two small bundles to
#                vendor/freebsd-release (or FBSD_EVIDENCE), where the tests look by
#                default. Those of the complete system stay in FBSD_RELEASE_WORK.
#
# The kernel, the roots, the package set and the template must come out byte for
# byte as PIN.json says. The reports name the directories they were made in, so
# a new FBSD_RELEASE_WORK needs `pin` between app and bundles (and after system),
# and `all` stops at bundles without it. In a new directory, in three steps:
#   release.sh fetch kernel kernel-gate root nsh app
#   release.sh pin			# then review the diff of PIN.json and the reports it names
#   release.sh bundles test
#
# Environment:
#   FBSD_RELEASE_WORK  everything goes there, on a local APFS or HFS+ volume
#                      [~/Library/Caches/al-kernel-freebsd]
#   FBSD_BUNDLES       the bundles, as release-candidate, release-candidate-interactive
#                      and release-candidate-system [$FBSD_RELEASE_WORK/bundles]
#   FBSD_NSH_ARCHIVE   the pinned NSH source archive, for fetch: it is not
#                      downloaded
#   FBSD_WASI_SDK      wasi-sdk 34 [mise's]
#   FBSD_NODE, NSH_PY  Node 24, and Python 3.11 or later [from PATH]
#
# Needs macOS on arm64, Xcode's command line tools, rustup, npm and about 40 GB.
# Only fetch uses the network, except that kernel and root clone their pinned
# source trees on the first run.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="$(dirname "$HERE")"
K="$HERE/kernel"
W="${FBSD_RELEASE_WORK:-$HOME/Library/Caches/al-kernel-freebsd}"
mkdir -p "$W"; W="$(cd "$W" && pwd -P)"
BUNDLES="${FBSD_BUNDLES:-$W/bundles}"
SDK="${FBSD_WASI_SDK:-$HOME/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34}"
NODE="${FBSD_NODE:-$(command -v node || true)}"
PY="${NSH_PY:-}"
R="$W/reports"
ROUT="$W/root/out/bootstrap"
INVENTORY="$W/root/system/inventory/summary.json"
UPSTREAM="$W/nsh/upstream"
TEMPLATES="$W/spdx-license-list-data-3.29.0/template"
export FBSD_SBOM_SCHEMA_DIR="$W/sbom-schemas" FBSD_SBOM_VALIDATOR_DIR="$W/sbom-validator"

die() { echo "release.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d = d[k]
print(d)' "$K/PIN.json" "$1"; }
is_pinned() { # what, file, pin key
  [ -f "$2" ] || die "no $1: $2"
  local got want; got="$(sha "$2")"; want="$(pin "$3")"
  [ "$got" = "$want" ] || die "$1 is $got, PIN.json $3 says $want ($2)"
  echo "$1: ${got:0:12}, as pinned"
}
download() { # url, file, sha256
  [ -f "$2" ] && [ "$(sha "$2")" = "$3" ] && return 0
  mkdir -p "$(dirname "$2")"
  curl -fsSL -o "$2.part" "$1"
  [ "$(sha "$2.part")" = "$3" ] || die "$1 is $(sha "$2.part"), not $3"
  mv "$2.part" "$2"
}
python311() {
  local c
  for c in "$PY" python3.13 python3.12 python3.11 python3; do
    [ -n "$c" ] && "$c" -c 'import tomllib' 2>/dev/null && { PY="$c"; return 0; }
  done
  die "no Python 3.11 or later (set NSH_PY)"
}

NSH_ARCHIVE_NAME=nsh-24aaed6cad66d4456cbaae5145694dd9c1aafae0
RUST_DIST=https://static.rust-lang.org/dist
CHANNEL_SHA=5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273
RUST_SRC_SHA=7fa2b6310c255785f6567c5745b38a7c75070703f777d0c8c53a867019b31128

fetch() {
  local nightly f n
  python311
  # The kernel's Rust.
  nightly="$(pin rust_wasm64.channel)"
  [ -x "$W/rustup/toolchains/$nightly-aarch64-apple-darwin/bin/rustc" ] ||
    RUSTUP_HOME="$W/rustup" CARGO_HOME="$W/cargo" rustup toolchain install "$nightly" --profile minimal --component rust-src --no-self-update
  # NSH: its archive, its crates and its Rust.
  f="$W/nsh/inputs/$NSH_ARCHIVE_NAME.tar.gz"
  if [ ! -f "$f" ]; then
    [ -n "${FBSD_NSH_ARCHIVE:-}" ] || die "set FBSD_NSH_ARCHIVE to the NSH source archive ($(pin nsh_web.source_archive_sha256))"
    mkdir -p "$W/nsh/inputs"; cp "$FBSD_NSH_ARCHIVE" "$f"
  fi
  [ "$(sha "$f")" = "$(pin nsh_web.source_archive_sha256)" ] || die "$f is not the pinned archive"
  download "$RUST_DIST/channel-rust-1.100.1.toml" "$W/nsh/rust-dist/channel-rust-1.100.1.toml" "$CHANNEL_SHA"
  "$PY" -I - "$W/nsh/rust-dist/channel-rust-1.100.1.toml" > "$W/nsh/rust-dist/urls.txt" <<'EOP'
import sys, tomllib
m = tomllib.load(open(sys.argv[1], "rb"))
for pkg, t in [("rustc", "aarch64-apple-darwin"), ("cargo", "aarch64-apple-darwin"), ("rust-std", "aarch64-apple-darwin"),
               ("rust-std", "wasm32-unknown-unknown"), ("rust-src", "*")]:
    x = m["pkg"][pkg]["target"][t]
    print(x["xz_url"], x["xz_hash"])
EOP
  while read -r f n; do download "$f" "$W/nsh/rust-dist/$(basename "$f")" "$n"; done < "$W/nsh/rust-dist/urls.txt"
  if [ ! -d "$W/nsh/cargo-home/registry/cache" ]; then
    rm -rf "$W/nsh/fetch-src"; mkdir -p "$W/nsh/fetch-src"
    tar -xzf "$W/nsh/inputs/$NSH_ARCHIVE_NAME.tar.gz" -C "$W/nsh/fetch-src"
    # The toolchain's own cargo: one started by mise would put the crates into ~/.cargo.
    f="$(rustup which cargo)"
    (cd "$W/nsh/fetch-src/$NSH_ARCHIVE_NAME" && CARGO_HOME="$W/nsh/cargo-home" "$f" fetch --locked)
  fi
  # License texts: the upstream repositories upstream.tsv names, and SPDX's templates.
  mkdir -p "$UPSTREAM"
  grep -v '^#' "$HERE/nsh-license/upstream.tsv" | cut -f 3-5 | sort -u | while IFS=$'\t' read -r url repo commit; do
    case "$url" in https://*) ;; *) continue ;; esac
    [ -d "$UPSTREAM/$repo.git" ] || git clone --quiet --bare --filter=blob:none "$url" "$UPSTREAM/$repo.git"
    git -C "$UPSTREAM/$repo.git" cat-file -e "$commit^{commit}" 2>/dev/null || git -C "$UPSTREAM/$repo.git" fetch --quiet origin "$commit"
    git -C "$UPSTREAM/$repo.git" ls-tree -r "$commit" > /dev/null
  done
  "$PY" -I - "$HERE/nsh-license/spdx-templates.tsv" > "$W/templates.txt" <<'EOP'
import sys
for l in open(sys.argv[1]):
    if l.strip() and not l.startswith("#"):
        c = l.rstrip("\n").split("\t")
        s = [x for x in c if len(x) == 64 and all(h in "0123456789abcdef" for h in x)]
        if s: print(c[0], s[0])
EOP
  while read -r n f; do
    download "https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/template/$n.template.txt" "$TEMPLATES/$n.template.txt" "$f"
  done < "$W/templates.txt"
  # The SBOM validator (npm ci of the lock) and schemas.
  bash "$K/tools/setup_sbom_validator.sh"
}

kernel() {
  env FBSD_CLEAN_OBJ=1 FBSD_KERNEL_WORK="$W/kernel" FBSD_OUT_DIR="$W/kernel-out" FBSD_WASI_SDK="$SDK" FBSD_RUSTUP_HOME="$W/rustup" \
    FBSD_CARGO_HOME="$W/cargo" FBSD_DL_CACHE="$W/dl" FBSD_REPO_CACHE="$W/kernel/repo" FBSD_NODE="$NODE" bash "$K/build.sh"
  is_pinned "kernel32.wasm (stripped)" "$W/kernel-out/kernel32.wasm" kernel_gate.derivation.derived_sha256
  is_pinned "kernel32 with DWARF" "$W/kernel-out/kernel32.unstripped.wasm" kernel_gate.kernel32_sha256
}

kernel-gate() {
  local obj="$W/kernel/obj/UNKERNEL_SLICE" tc arm
  tc="$W/rustup/toolchains/$(pin rust_wasm64.channel)-aarch64-apple-darwin"
  arm="armuser-$(pin armuser.commit).tar.gz"
  [ -f "$W/dl/$arm" ] && arm="$W/dl/$arm" || arm="$W/kernel/dl/$arm"
  rm -rf "$R/kernel-work" "$R/kernel" "$R/derivation"; mkdir -p "$R"
  python3 -I "$K/license/kclosure.py" --objdir "$obj" --lib "$W/kernel/armuser/libarmuser_kernel_shim.a" --sdk "$SDK" \
    --bmake "$W/kernel/host-tools/bin/bmake" --mk "$W/kernel/src-staged/share/mk" \
    --wasm-opt "$W/kernel/binaryen/binaryen-version_$(pin binaryen.version)/bin/wasm-opt" --kernel32 "$W/kernel-out/kernel32.unstripped.wasm" \
    --work "$R/kernel-work" --stage "$W/kernel/src-staged" --repo "$W/kernel/repo" --kdir "$K" \
    --rust-dep "$W/kernel/armuser/target/wasm64-unknown-unknown/release/libarmuser_kernel_shim.d" \
    --rustlib "$tc/lib/rustlib/src/rust/library" --armuser-tgz "$arm" --templates "$TEMPLATES" --out "$R/kernel"
  # kderive.py reads the gate's hash from PIN.json: the one just made.
  python3 -I - "$K/PIN.json" "$(sha "$R/kernel/summary.json")" "$R/PIN.json" <<'EOP'
import json, sys
d = json.load(open(sys.argv[1])); d["kernel_gate"]["gate_summary_sha256"] = sys.argv[2]
json.dump(d, open(sys.argv[3], "w"), indent=2)
EOP
  python3 -I "$K/license/kderive.py" --pin "$R/PIN.json" --gate "$R/kernel" --source "$W/kernel-out/kernel32.unstripped.wasm" \
    --derived "$W/kernel-out/kernel32.wasm" --objcopy "$SDK/bin/llvm-objcopy" --out "$R/derivation"
}

root() {
  local s
  export FREEBSD_ROOT_WORK="$W/root" FREEBSD_ROOT_WASI_SDK="$SDK" FREEBSD_ROOT_SPDX_TEMPLATES="$TEMPLATES"
  for s in all dev ttyd pkgset interactive datadisk; do
    echo "== root/build.sh $s"
    bash "$HERE/root/build.sh" "$s"
  done
  is_pinned "minimal root" "$ROUT/root-src.tar" root_gate.minimal.initrd_sha256
  is_pinned "interactive root" "$ROUT/interactive/root-interactive.tar" root_gate.interactive.initrd_sha256
  is_pinned "data disk template" "$ROUT/datadisk/kwdata-ufs.img.gz" data_disk.template_gz_sha256
}

nsh() {
  python311
  rm -rf "$W/nsh/build"
  NSH_PY="$PY" sh "$HERE/nsh-license/build_nsh.sh" "$W/nsh/inputs/$NSH_ARCHIVE_NAME.tar.gz" "$W/nsh/cargo-home" "$W/nsh/rust-dist" "$SDK" "$W/nsh/build"
}

app() {
  local n="$W/nsh" b="$W/nsh/build" p="$W/nsh/app/src" patch
  python311
  is_pinned "nsh-browser.wasm" "$b/runtime/web/nsh-browser.wasm" nsh_web.nsh_browser_wasm_sha256
  rm -rf "$n/app" "$n/gate-work" "$R/nsh"; mkdir -p "$p" "$n/app/raw" "$R"
  cp "$HERE/nsh/"{App.tsx,nsh.json,tsconfig.json} "$p/"
  cp "$K/nsh_host.js" "$p/host.js"
  (cd "$p" && NSH_RUNTIME="$b/runtime" "$b/bin/nsh" check && NSH_RUNTIME="$b/runtime" "$b/bin/nsh" package --target web -o "$n/app/raw" . > /dev/null)
  patch="$(basename "$(pin nsh_web.patch_file)")"
  (cd "$HERE/nsh-license" && "$PY" -I nshclosure.py --archive "$n/inputs/$NSH_ARCHIVE_NAME.tar.gz" --archive-sha "$(pin nsh_web.source_archive_sha256)" \
    --lock-sha "$(pin nsh_web.cargo_lock_sha256)" --rust-src "$n/rust-dist/rust-src-1.100.1.tar.xz" --rust-src-sha "$RUST_SRC_SHA" \
    --patch "patches/$patch=$(pin nsh_web.patch_sha256)" --features terminal-page --cargo "$b/rust/sysroot/bin/cargo" --cargo-home "$n/cargo-home" \
    --sdk "$SDK" --runtime "$b/runtime/web/nsh-browser.wasm" --build "$b" --app-file "App.tsx=$p/App.tsx" --app-file "nsh.json=$p/nsh.json" \
    --app-file "tsconfig.json=$p/tsconfig.json" --app-file "host.js=$p/host.js" --package "$n/app/raw/FreeBSD" --app "$p" \
    --allow ../root/spdx-allow.tsv --allow spdx-allow-nsh.tsv --upstream "$UPSTREAM" --work "$n/gate-work" --out "$R/nsh")
}

# What this script may write into PIN.json: the hashes of files that hold the
# build directory's name and are not shipped, the reports and NSH's own tool.
reports() {
  echo "nsh_web.cli_sha256 $W/nsh/build/bin/nsh"
  echo "kernel_gate.gate_summary_sha256 $R/kernel/summary.json"
  echo "kernel_gate.derivation.summary_sha256 $R/derivation/summary.json"
  echo "root_gate.minimal.gate_summary_sha256 $ROUT/closure/summary.json"
  echo "root_gate.interactive.gate_summary_sha256 $ROUT/interactive/closure/summary.json"
  echo "pkgset.gate_summary_sha256 $ROUT/pkgset/closure/summary.json"
  echo "nsh_web.build_provenance_sha256 $W/nsh/build/provenance.json"
  echo "nsh_web.gate_summary_sha256 $R/nsh/summary.json"
  echo "nsh_web.gate_files_tsv_sha256 $R/nsh/files.tsv"
  [ ! -f "$INVENTORY" ] || echo "system.inventory_summary_sha256 $INVENTORY"
}

pin-reports() {
  local key file old new
  reports | while read -r key file; do
    [ -f "$file" ] || die "no $file"
    old="$(pin "$key")"; new="$(sha "$file")"
    [ "$old" = "$new" ] && continue
    python3 -I - "$K/PIN.json" "$old" "$new" "$key" <<'EOP'
import sys
p, old, new, key = sys.argv[1:]
s = open(p).read()
line = f'"{key.split(".")[-1]}": "{old}"'
assert s.count(line) == 1, f"{key}: {s.count(line)} lines {line}"
open(p, "w").write(s.replace(line, line.replace(old, new)))
EOP
    echo "pinned $key ${old:0:12} -> ${new:0:12}"
  done
}

# PIN.json must name these reports. Then the page, and what every bundle is given.
bundle-inputs() {
  local key file stale=
  while read -r key file; do
    [ -f "$file" ] || die "no $file"
    [ "$(sha "$file")" = "$(pin "$key")" ] || { echo "$key is not $file's hash" >&2; stale=1; }
  done < <(reports)
  [ -z "$stale" ] || die "PIN.json does not name these reports: run the pin step, and read its diff"
  mkdir -p "$BUNDLES"
  env FBSD_NSH_CANDIDATE_OUT="$W/nsh/candidate" FBSD_NSH_CANDIDATE_MANIFEST="$W/nsh/candidate_manifest.json" FBSD_NSH_BUILD_DIR="$W/nsh/build" \
    FBSD_NSH_GATE_DIR="$R/nsh" bash "$K/build_nsh_candidate.sh" > /dev/null
  common=(--wasm "$W/kernel-out/kernel32.wasm" --nsh-dir "$W/nsh/candidate" --kernel-gate-dir "$R/kernel" --kernel-derivation-dir "$R/derivation" --nsh-gate-dir "$R/nsh")
  export FBSD_KERNEL_WORK="$W/kernel" FBSD_RUSTUP_HOME="$W/rustup"
}

approved() { # bundle...
  local b
  for b in "$@"; do
    python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if d["release_approved"] is True and not d["failed_gates"] else str(d["failed_gates"]))' "$BUNDLES/$b/gates/aggregate_gate_report.json" || die "$b is not approved"
    echo "$b: approved, distribution_allowlist.json $(sha "$BUNDLES/$b/distribution_allowlist.json" | cut -c1-12)"
  done
}

bundles() {
  local common
  bundle-inputs
  "$NODE" "$K/build_release_candidate.mjs" --manifest "$K/candidate_manifest_stock.json" --initrd "$ROUT/root-src.tar" --root-closure-dir "$ROUT/closure" \
    "${common[@]}" --out "$BUNDLES/release-candidate"
  "$NODE" "$K/build_release_candidate.mjs" --manifest "$K/candidate_manifest_interactive.json" --initrd "$ROUT/interactive/root-interactive.tar" \
    --root-closure-dir "$ROUT/interactive/closure" --pkgset-dir "$ROUT/pkgset" --data-disk-template "$ROUT/datadisk/kwdata-ufs.img.gz" \
    "${common[@]}" --out "$BUNDLES/release-candidate-interactive"
  approved release-candidate release-candidate-interactive
}

system-is-pinned() {
  python3 -I -c 'import json, sys; sys.exit("system" not in json.load(open(sys.argv[1])))' "$K/PIN.json" || die "PIN.json has no system: the complete system is not released yet"
  is_pinned "system disk" "$W/root/system/system.kwsparse" system.sparse_sha256
  is_pinned "system disk, whole" "$W/root/system/system.img" system.image_sha256
}

system() {
  local s
  python311
  for s in world install image inventory; do	# not compare: it needs the official base.txz
    echo "== system/build.sh $s"
    env FREEBSD_ROOT_WORK="$W/root" FREEBSD_ROOT_SPDX_TEMPLATES="$TEMPLATES" FREEBSD_SYSTEM_PYTHON="$PY" bash "$HERE/system/build.sh" "$s"
  done
  system-is-pinned
}

system-bundle() {
  local common
  system-is-pinned
  bundle-inputs
  "$NODE" "$K/build_release_candidate.mjs" --manifest "$K/candidate_manifest.json" --system "$W/root/system" "${common[@]}" --out "$BUNDLES/release-candidate-system"
  approved release-candidate-system
}

battery() {
  env FBSD_EVIDENCE="$W" FBSD_BUNDLES="$BUNDLES" FBSD_WASI_SDK="$SDK" FBSD_NODE="$NODE" bash "$K/run_battery.sh" "$W/battery"
}

system-test() {
  env FBSD_EVIDENCE="$W" FBSD_BUNDLES="$BUNDLES" FBSD_WASI_SDK="$SDK" FBSD_NODE="$NODE" bash "$K/run_battery.sh" --system "$W/battery-system"
}

# What evidence.mjs and run_battery.sh need, without sources and objects.
keep-evidence() {
  local d="${FBSD_EVIDENCE:-$ROOT/vendor/freebsd-release}" x
  [ ! -e "$d" ] || [ -f "$d/.freebsd-release-evidence" ] || die "$d exists and is not an evidence copy"
  mkdir -p "$d"; : > "$d/.freebsd-release-evidence"
  for x in kernel-out reports/kernel reports/kernel-work/relink reports/derivation reports/nsh nsh/candidate nsh/candidate_manifest.json nsh/build/provenance.json \
    root/out/bootstrap/{root-src.tar,root-src.list,manifest.txt,closure,interactive,pkgset,datadisk,ttyd} sbom-schemas sbom-validator; do
    mkdir -p "$d/$(dirname "$x")"
    if [ -d "$W/$x" ]; then rsync -a --delete "$W/$x/" "$d/$x/"; else cp -p "$W/$x" "$d/$x"; fi
  done
  (cd "$d" && find . -type f ! -name SHA256SUMS ! -path './sbom-validator/*' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256 > SHA256SUMS)
  echo "$d: $(wc -l < "$d/SHA256SUMS" | tr -d ' ') files"
}

[ "$(uname -sm)" = "Darwin arm64" ] || die "this builds on macOS on arm64"
[ -n "$NODE" ] && [ -x "$NODE" ] || die "no node (set FBSD_NODE)"
[ $# -gt 0 ] || { sed -n '5,38p' "$0" >&2; exit 2; }
[ "$*" = all ] && set -- fetch kernel kernel-gate root nsh app bundles test
for step in "$@"; do
  echo "=== $step"
  case "$step" in
    fetch|kernel|kernel-gate|root|nsh|app|bundles|system|system-bundle|system-test) "$step" ;;
    pin) pin-reports ;;
    test) battery ;;
    evidence) keep-evidence ;;
    *) die "no step $step" ;;
  esac
done
