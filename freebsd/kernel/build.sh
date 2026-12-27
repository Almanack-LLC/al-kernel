#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Local macOS build entry point for the GPL-free FreeBSD/Wasm First Runnable
# Slice kernel (freebsd/p0/port-provenance.md).
#
# Usage:
#   freebsd/kernel/build.sh            (run from any working directory)
#
# Environment overrides (defaults in brackets):
#   FBSD_KERNEL_WORK   working directory on local APFS [/private/tmp/freebsd-kernel-p0]
#   FBSD_WASI_SDK      wasi-sdk-34 (LLVM 23.1.0) path [~/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34]
#   FBSD_RUSTUP_HOME   isolated rustup home with nightly-2026-12-05 [/tmp/armuser-wasm64-p0/rustup]
#   FBSD_DL_CACHE      download cache for armuser/binaryen tarballs [/tmp/armuser-wasm64-p0/dl]
#   FBSD_CLEAN_OBJ=1   wipe kernel objdir before configuring/building
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
EL0_TEST_INJECT="${FBSD_EL0_TEST_INJECT:-0}"
if [ "$EL0_TEST_INJECT" = "1" ]; then
  OUT="${FBSD_OUT_DIR:-$HERE/out/el0-test}"
  WORK="${FBSD_KERNEL_WORK:-/private/tmp/freebsd-kernel-p0-el0-test}"
else
  OUT="${FBSD_OUT_DIR:-$HERE/out}"
  WORK="${FBSD_KERNEL_WORK:-/private/tmp/freebsd-kernel-p0}"
fi
PIN="$HERE/PIN.json"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd -P)"
WASI_SDK="${FBSD_WASI_SDK:-$HOME/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34}"
RUSTUP_DIR="${FBSD_RUSTUP_HOME:-/tmp/armuser-wasm64-p0/rustup}"
CARGO_DIR="${FBSD_CARGO_HOME:-/tmp/armuser-wasm64-p0/cargo}"
DL_CACHE="${FBSD_DL_CACHE:-/tmp/armuser-wasm64-p0/dl}"
REPO_CACHE="${FBSD_REPO_CACHE:-/private/tmp/freebsd-kernel-p0/repo}"
NODE="${FBSD_NODE:-$(command -v node || echo /opt/homebrew/bin/node)}"
JOBS="${FBSD_JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

die() { echo "build.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }
pin_get() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d = d[k]
print(d)' "$PIN" "$1"
}

[ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ] || die "this macOS build entry targets Darwin-arm64"
[ -x "$NODE" ] || die "node not found at $NODE"

# ---- Load pins from PIN.json (single source of truth) ----
FBSD_WASM_REPO="$(pin_get freebsd_wasm_bsd_base.repo)"
FBSD_WASM_COMMIT="$(pin_get freebsd_wasm_bsd_base.commit)"
ARMUSER_COMMIT="$(pin_get armuser.commit)"
ARMUSER_URL="$(pin_get armuser.url)"
ARMUSER_SHA256="$(pin_get armuser.tarball_sha256)"
ARMUSER_PATCH="$HERE/$(pin_get armuser.patch)"
ARMUSER_CFG="$(pin_get armuser.cfg)"
NIGHTLY="$(pin_get rust_wasm64.channel)"
NIGHTLY_COMMIT="$(pin_get rust_wasm64.rustc_commit)"
RUST_SRC_SHA="$(pin_get rust_wasm64.rust_src_sha256)"
BINARYEN_VER="$(pin_get binaryen.version)"
BINARYEN_TAR="$(pin_get binaryen.tarball)"
BINARYEN_URL="$(pin_get binaryen.url)"
BINARYEN_SHA="$(pin_get binaryen.sha256)"
SOURCE_DATE_EPOCH="$(pin_get reproducible.source_date_epoch)"
export TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH

# ---- Verify wasi-sdk-34 (LLVM 23.1.0) binaries against PIN.json ----
check_tool() {
  local name=$1 key=$2 path="$WASI_SDK/bin/$1"
  [ -x "$path" ] || die "missing $path"
  local want got
  want="$(pin_get "wasi_sdk_34.$key")"
  got="$(sha "$path")"
  [ "$got" = "$want" ] || die "$path sha256=$got, expected $want"
}
check_tool clang clang_sha256
check_tool wasm-ld wasm_ld_sha256
check_tool llvm-ar llvm_ar_sha256
check_tool llvm-nm llvm_nm_sha256
check_tool llvm-objcopy llvm_objcopy_sha256
check_tool llvm-size llvm_size_sha256

mkdir -p "$WORK/dl" "$WORK/host-tools/bin" "$OUT"

fetch_pinned() { # url filename sha256 -> path
  local url=$1 name=$2 want=$3
  local cached="$DL_CACHE/$name"
  local local_f="$WORK/dl/$name"
  if [ -f "$cached" ] && [ "$(sha "$cached")" = "$want" ]; then
    echo "$cached"
    return 0
  fi
  if [ ! -f "$local_f" ]; then
    echo "downloading $url" >&2
    curl -fsSL -o "$local_f.part" "$url"
    mv "$local_f.part" "$local_f"
  fi
  local got
  got="$(sha "$local_f")"
  [ "$got" = "$want" ] || die "$local_f sha256=$got, expected $want"
  echo "$local_f"
}

ARMUSER_TGZ="$(fetch_pinned "$ARMUSER_URL" "armuser-$ARMUSER_COMMIT.tar.gz" "$ARMUSER_SHA256")"
BINARYEN_TGZ="$(fetch_pinned "$BINARYEN_URL" "$BINARYEN_TAR" "$BINARYEN_SHA")"

# ---- Step 1: Sparse clean checkout of pinned FreeBSD/Wasm tree (zero GPL files) ----
if [ -d "$REPO_CACHE/.git" ] && [ "$(git -C "$REPO_CACHE" rev-parse HEAD 2>/dev/null || true)" = "$FBSD_WASM_COMMIT" ]; then
  REPO="$REPO_CACHE"
else
  REPO="$WORK/repo"
fi
if [ ! -d "$REPO/.git" ] || [ "$(git -C "$REPO" rev-parse HEAD 2>/dev/null || true)" != "$FBSD_WASM_COMMIT" ]; then
  rm -rf "$REPO"
  mkdir -p "$REPO"
  git -C "$REPO" init -q
  git -C "$REPO" remote add origin "$FBSD_WASM_REPO"
  git -C "$REPO" sparse-checkout init --no-cone
  cat <<'EOF' > "$REPO/.git/info/sparse-checkout"
/COPYRIGHT
/sys/
/share/mk/
/usr.sbin/config/
/contrib/bmake/
!/sys/wasm/include/kw_emu.h
!/sys/wasm/include/wasi.h
!/sys/wasm/wasm/wasi.c
!/sys/wasm/wasm/swtch.S
!/sys/wasm/wasm/trap.c
!/sys/wasm/wasm/park.c
!/sys/wasm/wasm/snapshot.c
!/sys/wasm/dev/
EOF
  git -C "$REPO" fetch --filter=blob:none --depth=80 origin "$FBSD_WASM_COMMIT"
  git -C "$REPO" checkout -q FETCH_HEAD
fi
[ "$(git -C "$REPO" rev-parse HEAD)" = "$FBSD_WASM_COMMIT" ] || die "repo HEAD mismatch"
for ex in sys/wasm/include/kw_emu.h sys/wasm/include/wasi.h sys/wasm/wasm/wasi.c sys/wasm/wasm/swtch.S sys/wasm/wasm/trap.c sys/wasm/wasm/park.c sys/wasm/wasm/snapshot.c sys/wasm/dev; do
  [ ! -e "$REPO/$ex" ] || die "excluded path present in $REPO: $ex"
done

# ---- Step 2: Host config(8) and bmake on macOS ----
CONFIG_BIN="$WORK/host-tools/bin/config"
if [ ! -x "$CONFIG_BIN" ]; then
  echo "=== Building host config(8) ==="
  rm -rf "$WORK/host-tools/config-build"
  mkdir -p "$WORK/host-tools/config-build"
  (
    cd "$WORK/host-tools/config-build"
    SRC="$REPO/usr.sbin/config"
    bison -y -d "$SRC/config.y"
    flex -o lang.c "$SRC/lang.l"
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); open("kernconf.c","w").write("char kernconfstr[] = {"+",".join(str(b) for b in d)+",0};\n")' "$SRC/kernconf.tmpl"
    /usr/bin/clang -O2 -I. -I"$SRC" -c y.tab.c -o y.tab.o
    /usr/bin/clang -O2 -I. -I"$SRC" -c lang.c -o lang.o
    /usr/bin/clang -O2 -I. -I"$SRC" -c "$SRC/mkheaders.c" -o mkheaders.o
    /usr/bin/clang -O2 -I. -I"$SRC" -c kernconf.c -o kernconf.o
    /usr/bin/clang++ -O2 -I. -I"$SRC" -c "$SRC/main.cc" -o main.o
    /usr/bin/clang++ -O2 -I. -I"$SRC" -c "$SRC/mkmakefile.cc" -o mkmakefile.o
    /usr/bin/clang++ -O2 -I. -I"$SRC" -c "$SRC/mkoptions.cc" -o mkoptions.o
    /usr/bin/clang++ -O2 y.tab.o lang.o mkheaders.o kernconf.o main.o mkmakefile.o mkoptions.o -o "$CONFIG_BIN"
  )
fi

BMAKE_BIN="$WORK/host-tools/bin/bmake"
if [ ! -x "$BMAKE_BIN" ]; then
  echo "=== Building host bmake ==="
  rm -rf "$WORK/host-tools/bmake-build"
  mkdir -p "$WORK/host-tools/bmake-build"
  (
    cd "$WORK/host-tools/bmake-build"
    "$REPO/contrib/bmake/configure" --prefix="$WORK/host-tools" --with-default-sys-path="$REPO/share/mk" >/dev/null
    sh ./make-bootstrap.sh >/dev/null
    cp ./bmake "$BMAKE_BIN"
  )
fi
echo "host tools: config=$("$CONFIG_BIN" -V) bmake=$("$BMAKE_BIN" -m "$REPO/share/mk" -V MAKE_VERSION)"

# ---- Step 3: Build pinned MIT armuser-core (wasm64, cfg(armuser_embedder_alloc)) ----
TC="$RUSTUP_DIR/toolchains/$NIGHTLY-aarch64-apple-darwin"
RUSTC="$TC/bin/rustc"
CARGO="$TC/bin/cargo"
[ -x "$RUSTC" ] && [ -d "$TC/lib/rustlib/src/rust/library" ] || die "pinned rust nightly $NIGHTLY not found at $TC"
grep -qx "commit-hash: $NIGHTLY_COMMIT" <<< "$("$RUSTC" -vV)" || die "rustc commit mismatch in $TC"
GOT_RUST_SRC_SHA="$(awk '/^\[pkg.rust-src.target."\*"\]/{f=1} f&&/^hash = /{gsub(/"/,"",$3); print $3; exit}' "$TC/lib/rustlib/multirust-channel-manifest.toml")"
[ "$GOT_RUST_SRC_SHA" = "$RUST_SRC_SHA" ] || die "rust-src sha mismatch: $GOT_RUST_SRC_SHA != $RUST_SRC_SHA"

ARMUSER_A="$WORK/armuser/libarmuser_kernel_shim.a"
ARMUSER_BUILD_STAMP="$WORK/armuser/build.stamp"
WANT_STAMP="${ARMUSER_SHA256}:$(sha "$ARMUSER_PATCH"):$(sha "$HERE/clean_src/armuser_shim/lib.rs"):${NIGHTLY_COMMIT}"
if [ ! -f "$ARMUSER_A" ] || [ "$(cat "$ARMUSER_BUILD_STAMP" 2>/dev/null || true)" != "$WANT_STAMP" ]; then
  echo "=== Building MIT armuser-core staticlib (wasm64, cfg($ARMUSER_CFG)) ==="
  rm -rf "$WORK/armuser"
  mkdir -p "$WORK/armuser/unpack" "$WORK/armuser/shim/src"
  tar -xzf "$ARMUSER_TGZ" -C "$WORK/armuser/unpack"
  ASRC="$WORK/armuser/unpack/armuser-$ARMUSER_COMMIT"
  patch -d "$ASRC" -p1 --forward --batch --quiet < "$ARMUSER_PATCH"
  cp "$HERE/clean_src/armuser_shim/lib.rs" "$WORK/armuser/shim/src/lib.rs"
  cat > "$WORK/armuser/shim/Cargo.toml" <<EOF
[package]
name = "armuser-kernel-shim"
version = "0.1.0"
edition = "2021"
license = "MIT"
[lib]
crate-type = ["staticlib"]
path = "src/lib.rs"
[dependencies]
armuser-core = { path = "$ASRC/crates/core" }
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
EOF
  RUSTUP_HOME="$RUSTUP_DIR" CARGO_HOME="$CARGO_DIR" RUSTC="$RUSTC" RUSTUP_TOOLCHAIN="$NIGHTLY" \
  PATH="$TC/bin:$PATH" \
  RUSTFLAGS="--cfg=$ARMUSER_CFG --remap-path-prefix=$WORK=/build --remap-path-prefix=$TC=/rust --remap-path-prefix=$CARGO_DIR=/cargo" \
  "$CARGO" build --manifest-path "$WORK/armuser/shim/Cargo.toml" --release --offline \
    --target wasm64-unknown-unknown -Z build-std=core \
    --config 'source.crates-io.replace-with="vendored-sources"' \
    --config "source.vendored-sources.directory=\"$TC/lib/rustlib/src/rust/library/vendor\"" \
    --config profile.release.package.compiler_builtins.codegen-units=10000 \
    --target-dir "$WORK/armuser/target"
  cp "$WORK/armuser/target/wasm64-unknown-unknown/release/libarmuser_kernel_shim.a" "$ARMUSER_A"
  sh "$ASRC/tools/drop_builtin_mem.sh" "$WASI_SDK/bin" "$ARMUSER_A"
  U_ALLOC="$("$WASI_SDK/bin/llvm-nm" -u "$ARMUSER_A" 2>/dev/null | awk '{print $NF}' | grep -E '^(calloc|free|malloc|realloc|armu_embedder_calloc|armu_embedder_free)$' | sort -u | tr '\n' ' ')"
  echo "armuser-core undefined allocator hooks: [$U_ALLOC]"
  [ "$U_ALLOC" = "armu_embedder_calloc armu_embedder_free " ] || die "unexpected armuser undefined allocator hooks: [$U_ALLOC]"
  echo "$WANT_STAMP" > "$ARMUSER_BUILD_STAMP"
fi

# ---- Step 4: Stage clean source tree (mode-specific so normal & el0-test never race) ----
if [ "$EL0_TEST_INJECT" = "1" ]; then
  STAGE="$WORK/src-staged-el0-test"
else
  STAGE="$WORK/src-staged"
fi
echo "=== Staging clean kernel source tree ($STAGE) ==="
mkdir -p "$STAGE"
rsync -a --delete --exclude='.git' "$REPO/" "$STAGE/"
for ex in sys/wasm/include/kw_emu.h sys/wasm/include/wasi.h sys/wasm/wasm/wasi.c sys/wasm/wasm/swtch.S sys/wasm/wasm/trap.c sys/wasm/wasm/park.c sys/wasm/wasm/snapshot.c sys/wasm/dev; do
  [ ! -e "$STAGE/$ex" ] || die "excluded path leaked into staged tree: $ex"
done

# Overlay clean-room files, pinned armuser headers, and First-Slice config
cp "$HERE/clean_src/wasi.c" "$STAGE/sys/wasm/wasm/wasi.c"
cp "$HERE/clean_src/wasm_blk.c" "$STAGE/sys/wasm/wasm/wasm_blk.c"
cp "$HERE/clean_src/wasm_net.c" "$STAGE/sys/wasm/wasm/wasm_net.c"
cp "$HERE/clean_src/wasm_sync.c" "$STAGE/sys/wasm/wasm/wasm_sync.c"
cp "$HERE/clean_src/swtch.S" "$STAGE/sys/wasm/wasm/swtch.S"
cp "$HERE/clean_src/armuser_glue.c" "$STAGE/sys/wasm/wasm/armuser_glue.c"
cp "$HERE/clean_src/kpark_noop.h" "$STAGE/sys/wasm/include/kpark.h"
cp "$HERE/conf/UNKERNEL_SLICE" "$STAGE/sys/wasm/conf/UNKERNEL_SLICE"
cp "$HERE/conf/options.wasm" "$STAGE/sys/conf/options.wasm"
cp "$HERE/conf/DEFAULTS" "$STAGE/sys/wasm/conf/DEFAULTS"
cp "$HERE/conf/UNKERNEL.hints" "$STAGE/sys/wasm/conf/UNKERNEL.hints"

# Stage pinned armuser/{cpu.h,mem.h,version.h} and minimal kernel stddef/stdint
# shims strictly scoped to armuser_glue.c via CFLAGS.armuser_glue.c in Makefile.wasm.
mkdir -p "$STAGE/sys/wasm/include/armuser_compat/armuser"
tar -xzf "$ARMUSER_TGZ" -O "armuser-$ARMUSER_COMMIT/include/armuser/cpu.h" \
  > "$STAGE/sys/wasm/include/armuser_compat/armuser/cpu.h"
tar -xzf "$ARMUSER_TGZ" -O "armuser-$ARMUSER_COMMIT/include/armuser/mem.h" \
  > "$STAGE/sys/wasm/include/armuser_compat/armuser/mem.h"
tar -xzf "$ARMUSER_TGZ" -O "armuser-$ARMUSER_COMMIT/include/armuser/version.h" \
  > "$STAGE/sys/wasm/include/armuser_compat/armuser/version.h"
printf '#include <sys/stddef.h>\n' > "$STAGE/sys/wasm/include/armuser_compat/stddef.h"
printf '#include <sys/stdint.h>\n' > "$STAGE/sys/wasm/include/armuser_compat/stdint.h"

# Apply auditable First-Slice patches in sorted name order (matches kclosure.py)
for p in "$HERE"/patches/*.patch; do
  [ -f "$p" ] || continue
  echo "Applying patch $(basename "$p")"
  patch -d "$STAGE" -p1 --forward --batch < "$p"
done

# ---- Step 5: Configure and compile kernel (config(8) + bmake + LLVM 23) ----
if [ "$EL0_TEST_INJECT" = "1" ]; then
  OBJ="$WORK/obj/UNKERNEL_SLICE_EL0_TEST"
  printf '\nCFLAGS.armuser_glue.c+=\t-DWASM_ARMUSER_TEST_INJECT\n' >> "$STAGE/sys/conf/Makefile.wasm"
  echo "=== EL0 test-inject mode enabled (WASM_ARMUSER_TEST_INJECT=1, separate obj/out) ==="
else
  OBJ="$WORK/obj/UNKERNEL_SLICE"
fi
if [ "${FBSD_CLEAN_OBJ:-0}" = "1" ]; then
  rm -rf "$OBJ"
fi
mkdir -p "$OBJ"

echo "=== Running config(8) for UNKERNEL_SLICE ==="
(cd "$STAGE/sys/wasm/conf" && "$CONFIG_BIN" -d "$OBJ" UNKERNEL_SLICE)

echo "=== Running bmake ($JOBS jobs, WITH_REPRODUCIBLE_BUILD=YES SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH) ==="
BMAKE_ARGS=(
  -m "$STAGE/share/mk" -C "$OBJ" -j "$JOBS"
  MACHINE=wasm MACHINE_ARCH=wasm64 MACHINE_CPUARCH=wasm
  COMPILER_TYPE=clang COMPILER_VERSION=230100
  WITH_REPRODUCIBLE_BUILD=YES
  WITH_REPRODUCIBLE_PATHS=YES
  MK_REPRODUCIBLE_BUILD=yes
  MK_REPRODUCIBLE_PATHS=yes
  SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH"
  CC="$WASI_SDK/bin/clang"
  CPP="$WASI_SDK/bin/clang -E"
  LD="$WASI_SDK/bin/ld.lld"
  WASM_LD="$WASI_SDK/bin/wasm-ld"
  NM="$WASI_SDK/bin/llvm-nm"
  AR="$WASI_SDK/bin/llvm-ar"
  OBJCOPY="$WASI_SDK/bin/llvm-objcopy"
  SIZE="$WASI_SDK/bin/llvm-size"
  MK_CTF=no
  ARMUSER_LIB="$ARMUSER_A"
)
"$BMAKE_BIN" "${BMAKE_ARGS[@]}" beforebuild
"$BMAKE_BIN" "${BMAKE_ARGS[@]}" kernel.full

# ---- Step 6: Development candidate object inventory (not release license gate) ----
echo "=== Recording development candidate object inventory ==="
python3 "$HERE/inventory.py" \
  "$BMAKE_BIN" "$STAGE/share/mk" "$OBJ" "$STAGE/sys" \
  "$ARMUSER_A" "$WASI_SDK/bin/llvm-ar" \
  "$OUT/object_inventory.json" "$OUT/object_inventory.tsv"

# ---- Step 7: Lower wasm64 kernel.full to wasm32 with pinned Binaryen 133 ----
BIN_DIR="$WORK/binaryen/binaryen-version_$BINARYEN_VER"
WASM_OPT="$BIN_DIR/bin/wasm-opt"
if [ ! -x "$WASM_OPT" ]; then
  mkdir -p "$WORK/binaryen"
  tar -xzf "$BINARYEN_TGZ" -C "$WORK/binaryen"
fi
[ -x "$WASM_OPT" ] || die "wasm-opt missing in $BIN_DIR"

echo "=== Lowering kernel.full (wasm64) -> kernel32.unstripped.wasm (Binaryen $BINARYEN_VER) ==="
"$WASM_OPT" --version
"$WASM_OPT" \
  --enable-memory64 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
  --enable-nontrapping-float-to-int --enable-multivalue --enable-reference-types \
  --memory64-lowering --table64-lowering -O2 \
  "$OBJ/kernel.full" -o "$WORK/kernel32.unstripped.wasm"

echo "=== Stripping DWARF .debug_* from kernel32.wasm (pinned llvm-objcopy --strip-debug) ==="
"$WASI_SDK/bin/llvm-objcopy" --strip-debug "$WORK/kernel32.unstripped.wasm" "$WORK/kernel32.wasm"

cp "$OBJ/kernel.full" "$OUT/kernel64.wasm"
cp "$WORK/kernel32.unstripped.wasm" "$OUT/kernel32.unstripped.wasm"
cp "$WORK/kernel32.wasm" "$OUT/kernel32.wasm"

# ---- Step 8: Symbol, import, export, and memory-index audit + build manifest ----
echo "=== Verifying symbols, imports, exports, and writing build_manifest.json ==="
"$NODE" --input-type=module - "$OUT" "$PIN" "$WASM_OPT" "$WASI_SDK" "$RUSTC" "$ARMUSER_A" "$CONFIG_BIN" "$BMAKE_BIN" "$STAGE/share/mk" "$EL0_TEST_INJECT" <<'EOF'
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const [out, pinPath, wasmOpt, wasiSdk, rustc, armuserA, configBin, bmakeBin, mkDir, el0TestInject] = process.argv.slice(2);
const pin = JSON.parse(readFileSync(pinPath, "utf8"));
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const ver = (bin, args) => execFileSync(bin, args, { encoding: "utf8" }).trim().split("\n")[0];

function parseWasmMetadata(buf) {
  let p = 8;
  const leb = () => {
    let r = 0n, s = 0n, b;
    do { b = buf[p++]; r |= BigInt(b & 0x7f) << s; s += 7n; } while (b & 0x80);
    return Number(r);
  };
  const str = () => { const n = leb(); const s = buf.subarray(p, p + n).toString("utf8"); p += n; return s; };
  let importedMemType = "none";
  const funcNames = [];
  while (p < buf.length) {
    const id = buf[p++], n = leb(), end = p + n;
    if (id === 2) { // import section
      const cnt = leb();
      for (let i = 0; i < cnt; i++) {
        str(); str();
        const kind = buf[p++];
        if (kind === 0) leb();
        else if (kind === 1) { p++; const f = buf[p++]; leb(); if (f & 1) leb(); }
        else if (kind === 2) {
          const f = buf[p++];
          importedMemType = (f & 0x04) ? "i64" : "i32";
          leb(); if (f & 1) leb();
        } else if (kind === 3) { p += 2; }
      }
    } else if (id === 0) { // custom section
      const name = str();
      if (name === "name") {
        while (p < end) {
          const sub = buf[p++], slen = leb(), send = p + slen;
          if (sub === 1) {
            const cnt = leb();
            for (let i = 0; i < cnt; i++) { leb(); funcNames.push(str()); }
          }
          p = send;
        }
      }
    }
    p = end;
  }
  return { importedMemType, funcNames };
}

const ALLOWED_IMPORTS = new Set([
  "env.memory",
  "unkernel.wasm_switch_to",
  "unkernel.wasm_driver_console_size",
  "unkernel.wasm_driver_block_info",
  "unkernel.wasm_driver_block_submit",
  "unkernel.wasm_driver_block_reap",
  "unkernel.wasm_driver_net_init",
  "unkernel.wasm_driver_net_send",
  "unkernel.wasm_driver_net_rx_len",
  "unkernel.wasm_driver_net_recv",
  "unkernel.wasm_sync_begin",
  "unkernel.wasm_sync_end",
  "wasi_snapshot_preview1.args_sizes_get",
  "wasi_snapshot_preview1.args_get",
  "wasi_snapshot_preview1.clock_time_get",
  "wasi_snapshot_preview1.random_get",
  "wasi_snapshot_preview1.fd_write",
  "wasi_snapshot_preview1.fd_read",
  "wasi_snapshot_preview1.fd_close",
  "wasi_snapshot_preview1.fd_filestat_get",
  "wasi_snapshot_preview1.fd_prestat_get",
  "wasi_snapshot_preview1.fd_prestat_dir_name",
  "wasi_snapshot_preview1.path_open",
  "wasi_snapshot_preview1.poll_oneoff",
  "wasi_snapshot_preview1.sched_yield",
  "wasi_snapshot_preview1.proc_exit",
]);

const REQUIRED_EXPORTS = [
  "_start",
  "ret_from_fork",
  "wasm_host_irqs",
  "__heap_base",
  "__indirect_function_table",
];

function inspect(file, wantMem) {
  const full = `${out}/${file}`;
  const buf = readFileSync(full);
  const mod = new WebAssembly.Module(buf);
  const imports = WebAssembly.Module.imports(mod).map((i) => ({ module: i.module, name: i.name, kind: i.kind }));
  const exports = WebAssembly.Module.exports(mod).map((e) => ({ name: e.name, kind: e.kind }));
  const meta = parseWasmMetadata(buf);

  if (meta.importedMemType !== wantMem) {
    throw new Error(`${file}: imported memory index type is ${meta.importedMemType}, expected ${wantMem}`);
  }
  const unexpectedImports = imports.map((i) => `${i.module}.${i.name}`).filter((k) => !ALLOWED_IMPORTS.has(k));
  if (unexpectedImports.length) {
    throw new Error(`${file}: unexpected imports: ${unexpectedImports.join(", ")}`);
  }
  const expNames = new Set(exports.map((e) => e.name));
  for (const req of REQUIRED_EXPORTS) {
    if (!expNames.has(req)) throw new Error(`${file}: missing required export ${req}`);
  }
  if (expNames.has("kw_resume")) {
    throw new Error(`${file}: forbidden export kw_resume present`);
  }
  const badNames = meta.funcNames.filter((n) => /(^|[^a-zA-Z0-9])kw_/.test(n) || n.includes("a64."));
  if (badNames.length) {
    throw new Error(`${file}: forbidden kw_/a64. symbols in name section: ${badNames.slice(0, 10).join(", ")}`);
  }
  if (el0TestInject !== "1") {
    for (const pat of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
      if (buf.includes(Buffer.from(pat))) {
        throw new Error(`${file}: test-only EL0 injection string ${pat} must be compiled out of candidate Wasm`);
      }
    }
  }
  const armuserNames = meta.funcNames.filter((n) => n.startsWith("armu_")).sort();
  return {
    file,
    bytes: buf.length,
    sha256: sha(full),
    imported_memory_index: meta.importedMemType,
    imports,
    exports,
    name_section_functions: meta.funcNames.length,
    forbidden_kw_or_a64_symbols: badNames.length,
    armuser_symbols_present: armuserNames.slice(0, 20),
  };
}

const k64 = inspect("kernel64.wasm", "i64");
const k32 = inspect("kernel32.wasm", "i32");
const inv = JSON.parse(readFileSync(`${out}/object_inventory.json`, "utf8"));

const manifest = {
  slice: "freebsd-wasm-first-runnable-slice",
  build_mode: el0TestInject === "1" ? "el0_test_inject" : "candidate",
  el0_test_inject: el0TestInject === "1",
  pins: pin,
  tools: {
    config_version: execFileSync(configBin, ["-V"], { encoding: "utf8" }).trim(),
    bmake_version: execFileSync(bmakeBin, ["-m", mkDir, "-V", "MAKE_VERSION"], { encoding: "utf8" }).trim(),
    clang: ver(`${wasiSdk}/bin/clang`, ["--version"]),
    wasm_ld: ver(`${wasiSdk}/bin/wasm-ld`, ["--version"]),
    rustc: ver(rustc, ["-V"]),
    wasm_opt: ver(wasmOpt, ["--version"]),
  },
  armuser_staticlib: {
    file: "libarmuser_kernel_shim.a",
    sha256: sha(armuserA),
  },
  inventory_summary: {
    status: inv.status,
    total_kernel_objects: inv.total_kernel_objects,
    total_archive_members: inv.total_archive_members,
    forbidden_count: inv.forbidden_count,
    unresolved_count: inv.unresolved_count,
    generated_needs_gate_trace_count: inv.generated_needs_gate_trace_count,
    license_summary: inv.license_summary,
    release_gate_remaining: inv.release_gate_remaining,
  },
  outputs: {
    kernel64: k64,
    kernel32: k32,
  },
};

writeFileSync(`${out}/build_manifest.json`, JSON.stringify(manifest, null, 2) + "\n");
console.log(`kernel64.wasm: ${k64.bytes} B sha256=${k64.sha256} imports=${k64.imports.length}`);
console.log(`kernel32.wasm: ${k32.bytes} B sha256=${k32.sha256} imports=${k32.imports.length}`);
console.log("imports:", k32.imports.map((i) => `${i.module}.${i.name}`).join(", "));
console.log("exports:", k32.exports.map((e) => e.name).join(", "));
EOF

echo "=== BUILD COMPLETE: $OUT/kernel32.wasm ==="
