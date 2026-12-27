#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Build the NSH web runtime and the nsh CLI that packages it from the pinned
# NSH source with this directory's patches (each pinned by its sha256), with
# one pinned toolchain, and record what went in:
#
#   build_nsh.sh ARCHIVE CARGO_HOME RUST_DIST WASI_SDK OUT
#
# ARCHIVE    the NSH 0.9.0 source archive (sha256 pinned below)
# CARGO_HOME holds the crates of its Cargo.lock (cargo fetch --locked);
#            cargo checks each against the lock's checksum
# RUST_DIST  channel-rust-1.100.1.toml and the four component tarballs it
#            names (rustc, cargo and rust-std for aarch64-apple-darwin,
#            rust-std for wasm32-unknown-unknown); each must have the hash
#            the manifest gives, and the manifest the hash pinned below
# WASI_SDK   wasi-sdk 34: its clang compiles the C crates for wasm32, its
#            llvm-ar archives them (both pinned below)
# OUT        a new directory. Gets rust/ (the toolchain), src/ (the
#            source), target/, bin/nsh, runtime/web/ (as nsh's own
#            distribution lays it out: xtask dist.rs web_runtimes, without
#            the syntaxes and the development runtime), logs/ (cargo -v:
#            every rustc and C compiler command) and provenance.json.
#
# Offline: nothing is fetched. Writes only OUT.
set -eu

ARCHIVE_SHA=b69a2a28c213bdaf12946b002c0247dc73d4c217cf8a483ee85072dfb8183c1f
LOCK_SHA=7727806ca4b7068fa8762efe2b30a6e4bde9986e142aee5b8ae6e138138eb031
CHANNEL_SHA=5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273
RUSTC_COMMIT=20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
CLANG_SHA=19b9ef777eec50d9a353060db546963f588fc10b13baff7839a54d0d97bf871c   # clang-23, wasi-sdk 34
AR_SHA=43dc42fff1a5e6519c4e460a4754a772d5d9611946a3f5e693c0abf905bd93ed
TOP=nsh-24aaed6cad66d4456cbaae5145694dd9c1aafae0
# The patches, applied in order with patch -p1, and the runtime's features.
PATCHES="0001-web-terminal-page.patch=bcfe24dbdda05e0771df2c2157b2b049566707edef330178e1c3cd767b8c756b"
FEATURES=terminal-page
HERE=$(cd "$(dirname "$0")" && pwd -P)

[ $# -eq 5 ] || { sed -n '5,24p' "$0" >&2; exit 2; }
ARCHIVE=$1 CARGO_HOME_IN=$2 DIST=$3 SDK=$4 OUT=$5
die() { echo "build_nsh.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
[ ! -e "$OUT" ] || die "$OUT exists"
# Python 3.11 or later (tomllib); NSH_PY names one.
PY=
for c in "${NSH_PY:-}" python3.12 python3.11 python3; do
  [ -n "$c" ] && "$c" -c 'import tomllib' 2>/dev/null && { PY=$c; break; }
done
[ -n "$PY" ] || die "no Python 3.11 or later (set NSH_PY)"

[ "$(sha "$ARCHIVE")" = $ARCHIVE_SHA ] || die "the archive is not the pinned one"
[ "$(sha "$DIST/channel-rust-1.100.1.toml")" = $CHANNEL_SHA ] || die "the channel manifest is not the pinned one"
CLANG=$(cd "$SDK/bin" && pwd -P)/$(readlink "$SDK/bin/clang" || echo clang)
[ "$(sha "$CLANG")" = $CLANG_SHA ] || die "$CLANG is not the pinned clang"
[ "$(sha "$SDK/bin/llvm-ar")" = $AR_SHA ] || die "llvm-ar is not the pinned one"
mkdir -p "$OUT/logs" "$OUT/src" "$OUT/rust/ex" "$OUT/bin" "$OUT/runtime/web/browser"
OUT=$(cd "$OUT" && pwd -P)

# The toolchain, each tarball against the manifest.
"$PY" -I - "$DIST" > "$OUT/logs/rust-components.txt" <<'EOF'
import hashlib, os, sys, tomllib
d = sys.argv[1]
m = tomllib.load(open(os.path.join(d, "channel-rust-1.100.1.toml"), "rb"))
for pkg, t in [("rustc", "aarch64-apple-darwin"), ("cargo", "aarch64-apple-darwin"),
               ("rust-std", "aarch64-apple-darwin"), ("rust-std", "wasm32-unknown-unknown")]:
    x = m["pkg"][pkg]["target"][t]
    f = os.path.join(d, os.path.basename(x["xz_url"]))
    if hashlib.sha256(open(f, "rb").read()).hexdigest() != x["xz_hash"]:
        raise SystemExit(f"{f} is not the manifest's {x['xz_hash']}")
    print(x["xz_hash"], os.path.basename(f))
EOF
while read -r _ f; do tar -xJf "$DIST/$f" -C "$OUT/rust/ex"; done < "$OUT/logs/rust-components.txt"
for d in "$OUT"/rust/ex/*/; do sh "$d/install.sh" --prefix="$OUT/rust/sysroot" --disable-ldconfig > /dev/null; done
R=$OUT/rust/sysroot
"$R/bin/rustc" -vV > "$OUT/logs/rustc-vV.txt"
grep -qx "commit-hash: $RUSTC_COMMIT" "$OUT/logs/rustc-vV.txt" || die "rustc is not $RUSTC_COMMIT"

# The source.
tar -xzf "$ARCHIVE" -C "$OUT/src"
S=$OUT/src/$TOP
[ "$(sha "$S/Cargo.lock")" = $LOCK_SHA ] || die "Cargo.lock is not the pinned one"
: > "$OUT/logs/patches.txt"
for pin in $PATCHES; do
  f=${pin%%=*} want=${pin#*=}
  [ "$(sha "$HERE/patches/$f")" = "$want" ] || die "patches/$f is not the pinned one"
  (cd "$S" && patch -p1 --forward < "$HERE/patches/$f") >> "$OUT/logs/patches.txt" || die "patches/$f does not apply"
  echo "$want  $f" >> "$OUT/logs/patches.sha256"
done

# Paths the runtime may embed (panic locations, file!()) do not depend on
# where OUT and CARGO_HOME are: cargo appends this to the source's
# target.wasm32-unknown-unknown.rustflags. Workspace sources are relative
# already; std's are /rustc/<commit>.
CARGO_HOME_IN=$(cd "$CARGO_HOME_IN" && pwd -P)
# rustc applies the last prefix that matches.
REMAP="[\"--remap-path-prefix=$OUT=/build\", \"--remap-path-prefix=$OUT/src/$TOP=/nsh\", \"--remap-path-prefix=$CARGO_HOME_IN=/cargo\"]"

# Only this toolchain: no rustup proxy, no caller's flags.
env -i HOME="$HOME" PATH="$R/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    CARGO_HOME="$CARGO_HOME_IN" CARGO_TARGET_DIR="$OUT/target" RUSTC="$R/bin/rustc" \
    CC_wasm32_unknown_unknown="$CLANG" AR_wasm32_unknown_unknown="$SDK/bin/llvm-ar" \
    sh -c 'cd "$1" && "$2/bin/cargo" build -v --locked --offline --profile web -p nsh-platform-web \
        --no-default-features --features "$3" --target wasm32-unknown-unknown \
        --config "target.wasm32-unknown-unknown.rustflags=$4"' _ "$S" "$R" "$FEATURES" "$REMAP" \
    > "$OUT/logs/runtime.log" 2>&1 || die "the runtime build failed: $OUT/logs/runtime.log"
env -i HOME="$HOME" PATH="$R/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    CARGO_HOME="$CARGO_HOME_IN" CARGO_TARGET_DIR="$OUT/target" RUSTC="$R/bin/rustc" \
    sh -c 'cd "$1" && "$2/bin/cargo" build -v --locked --offline --release -p nsh-cli' _ "$S" "$R" \
    > "$OUT/logs/cli.log" 2>&1 || die "the CLI build failed: $OUT/logs/cli.log"
[ "$(sha "$S/Cargo.lock")" = $LOCK_SHA ] || die "the build changed Cargo.lock"

# The runtime as nsh's distribution lays it out (xtask dist.rs, web_runtimes).
cp "$OUT/target/wasm32-unknown-unknown/web/nsh_platform_web.wasm" "$OUT/runtime/web/nsh-browser.wasm"
cp "$S/crates/nsh-platform-web/web/nsh.js" "$OUT/runtime/web/nsh.js"
for f in "$S"/crates/nsh-platform-web/web/browser/*.js "$S"/crates/nsh-platform-web/web/browser/*.txt; do
  cp "$f" "$OUT/runtime/web/browser/"
done
cp "$OUT/target/release/nsh" "$OUT/bin/nsh"

# Nothing of OUT or CARGO_HOME may be left in what ships.
for p in "$OUT" "$CARGO_HOME_IN"; do
  ! LC_ALL=C grep -aqF "$p" "$OUT/runtime/web/nsh-browser.wasm" || die "the runtime embeds $p"
done

"$PY" -I - "$OUT" "$ARCHIVE" "$CLANG" "$SDK/bin/llvm-ar" "$FEATURES" <<'EOF'
import hashlib, json, os, sys
out, archive, clang, ar, features = sys.argv[1:]
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
files = {}
for top in ("bin", "runtime"):
    for dp, dn, fn in os.walk(os.path.join(out, top)):
        for f in sorted(fn):
            p = os.path.join(dp, f)
            files[os.path.relpath(p, out)] = h(p)
rust = [l.split() for l in open(os.path.join(out, "logs", "rust-components.txt"))]
json.dump({
    "schema": "nsh-build-provenance/1",
    "source": {"archive": h(archive), "cargo_lock": h(os.path.join(out, "src", "nsh-24aaed6cad66d4456cbaae5145694dd9c1aafae0", "Cargo.lock"))},
    "rust": {"rustc": open(os.path.join(out, "logs", "rustc-vV.txt")).read().splitlines()[0],
             "components": {f: s for s, f in rust}},
    "patches": {l.split()[1]: l.split()[0] for l in open(os.path.join(out, "logs", "patches.sha256"))},
    "c": {"clang": h(clang), "llvm-ar": h(ar)},
    "env": "env -i: HOME, PATH (the toolchain, /usr/bin, /bin, /usr/sbin, /sbin), CARGO_HOME, CARGO_TARGET_DIR, "
           "RUSTC; the runtime also CC_ and AR_wasm32_unknown_unknown; rustflags: the source's .cargo/config.toml, "
           "and for the runtime remap_path_prefix",
    "remap_path_prefix": ["OUT=/build", "OUT/src/nsh-24aaed6cad66d4456cbaae5145694dd9c1aafae0=/nsh", "CARGO_HOME=/cargo"],
    "commands": {
        "runtime": "cargo build -v --locked --offline --profile web -p nsh-platform-web --no-default-features "
                   f"--features {features} --target wasm32-unknown-unknown "
                   "--config 'target.wasm32-unknown-unknown.rustflags=[\"--remap-path-prefix=OUT=/build\", "
                   "\"--remap-path-prefix=OUT/src/nsh-24aaed6cad66d4456cbaae5145694dd9c1aafae0=/nsh\", "
                   "\"--remap-path-prefix=CARGO_HOME=/cargo\"]'",
        "cli": "cargo build -v --locked --offline --release -p nsh-cli"},
    "dep_info": {"runtime": "target/wasm32-unknown-unknown/web/nsh_platform_web.d",
                 "cli": "target/release/nsh.d"},
    "outputs": files,
}, open(os.path.join(out, "provenance.json"), "w"), indent=1)
print(json.dumps(files, indent=1))
EOF
