#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Clean, cwd-independent P0 build for unmodified pinned armuser-core linked
# with the freestanding wasm32 C harness into single WebAssembly modules:
#   1. out/armuser_p0_zero_import.wasm (PRIMARY ZERO-IMPORT PATH: unmodified
#                                       upstream armuser-core via 8-line no_std
#                                       shim; calloc/free resolved internally in
#                                       harness.c -> 0 host imports)
#   2. out/armuser_p0_spike.wasm       (UNMODIFIED UPSTREAM TWO-IMPORT CONTROL:
#                                       direct --cfg=armuser_freestanding on
#                                       armuser-core -> imports ONLY env.calloc
#                                       and env.free)
#
# Single source of truth for upstream pin: UPSTREAM_PIN.json (read by both the
# shell build steps and the generated out/build_manifest.json).
# Every run verifies the pinned tarball SHA-256 and unpacks a fresh source tree
# into a new per-run directory (never reusing a previously extracted worktree).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PIN_FILE="$SCRIPT_DIR/UPSTREAM_PIN.json"
WORK_DIR="${ARMUSER_P0_WORK_DIR:-/tmp/armuser-p0}"
OUT_DIR="${ARMUSER_P0_OUT_DIR:-$SCRIPT_DIR/out}"

CLANG_BIN="${ARMUSER_P0_CLANG:-/usr/bin/clang}"
NODE_BIN="${ARMUSER_P0_NODE:-/opt/homebrew/bin/node}"

if [[ ! -f "$PIN_FILE" ]]; then
  echo "ERROR: pin manifest not found: $PIN_FILE" >&2
  exit 1
fi
if [[ ! -x "$NODE_BIN" ]]; then
  echo "ERROR: node binary not found or not executable: $NODE_BIN" >&2
  exit 1
fi

# Read upstream pin directly from UPSTREAM_PIN.json (single source of truth).
IFS=$'\t' read -r UPSTREAM_COMMIT UPSTREAM_TARBALL_URL UPSTREAM_TARBALL_SHA256 \
  PIN_LICENSE_REL PIN_LICENSE_SHA256 PIN_NOTICES_REL PIN_NOTICES_SHA256 PIN_RUST_CHANNEL < <(
  "$NODE_BIN" -e '
    const fs = require("node:fs");
    const pin = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const u = pin.upstream;
    const t = pin.toolchain || {};
    process.stdout.write([
      u.commit,
      u.tarball_url,
      u.tarball_sha256,
      u.license_file,
      u.license_sha256,
      u.third_party_notices_file,
      u.third_party_notices_sha256,
      t.rust_channel || "1.100.1",
    ].join("\t") + "\n");
  ' "$PIN_FILE"
)

# Resolve Rust toolchain (prefer isolated task-dedicated RUSTUP_HOME if present).
if [[ -n "${ARMUSER_P0_RUSTUP_HOME:-}" ]]; then
  ACTIVE_RUSTUP_HOME="$ARMUSER_P0_RUSTUP_HOME"
elif [[ -d "/tmp/armuser-p0-rustup-${PIN_RUST_CHANNEL}/toolchains/${PIN_RUST_CHANNEL}-aarch64-apple-darwin" ]]; then
  ACTIVE_RUSTUP_HOME="/tmp/armuser-p0-rustup-${PIN_RUST_CHANNEL}"
else
  ACTIVE_RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
fi

RUSTUP_TOOLCHAIN_NAME="${ARMUSER_P0_RUST_TOOLCHAIN:-${PIN_RUST_CHANNEL}-aarch64-apple-darwin}"
RUSTUP_TOOLCHAIN_DIR="${ACTIVE_RUSTUP_HOME}/toolchains/${RUSTUP_TOOLCHAIN_NAME}"
RUSTC_BIN="${RUSTUP_TOOLCHAIN_DIR}/bin/rustc"
CARGO_BIN="${RUSTUP_TOOLCHAIN_DIR}/bin/cargo"
LLVM_BIN="${RUSTUP_TOOLCHAIN_DIR}/lib/rustlib/aarch64-apple-darwin/bin"
WASM32_SYSROOT_LIB="${RUSTUP_TOOLCHAIN_DIR}/lib/rustlib/wasm32-unknown-unknown/lib"

for tool in "$CLANG_BIN" "$NODE_BIN" "$RUSTC_BIN" "$CARGO_BIN" "$LLVM_BIN/rust-lld" "$LLVM_BIN/llvm-ar" "$LLVM_BIN/llvm-nm"; do
  if [[ ! -x "$tool" ]]; then
    echo "ERROR: required tool not found or not executable: $tool" >&2
    exit 1
  fi
done

if [[ ! -d "$WASM32_SYSROOT_LIB" ]]; then
  echo "ERROR: prebuilt wasm32-unknown-unknown std not found at: $WASM32_SYSROOT_LIB" >&2
  echo "Provision an isolated RUSTUP_HOME with Rust ${PIN_RUST_CHANNEL} + wasm32-unknown-unknown + llvm-tools and pass ARMUSER_P0_RUSTUP_HOME." >&2
  exit 1
fi

mkdir -p "$WORK_DIR" "$OUT_DIR"

TARBALL="${ARMUSER_P0_TARBALL:-$WORK_DIR/armuser-${UPSTREAM_COMMIT}.tar.gz}"
if [[ ! -f "$TARBALL" ]]; then
  echo "Downloading pinned upstream tarball: $UPSTREAM_TARBALL_URL"
  curl -fsSL -o "$TARBALL" "$UPSTREAM_TARBALL_URL"
fi

ACTUAL_TARBALL_SHA="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
if [[ "$ACTUAL_TARBALL_SHA" != "$UPSTREAM_TARBALL_SHA256" ]]; then
  echo "ERROR: tarball SHA-256 mismatch!" >&2
  echo "  expected: $UPSTREAM_TARBALL_SHA256" >&2
  echo "  actual:   $ACTUAL_TARBALL_SHA" >&2
  exit 1
fi

# Verify pinned LICENSE and THIRD-PARTY-NOTICES digests before unpacking.
ACTUAL_LIC_SHA="$(shasum -a 256 "$SCRIPT_DIR/$PIN_LICENSE_REL" | awk '{print $1}')"
ACTUAL_NOT_SHA="$(shasum -a 256 "$SCRIPT_DIR/$PIN_NOTICES_REL" | awk '{print $1}')"
if [[ "$ACTUAL_LIC_SHA" != "$PIN_LICENSE_SHA256" || "$ACTUAL_NOT_SHA" != "$PIN_NOTICES_SHA256" ]]; then
  echo "ERROR: local pinned LICENSE or THIRD-PARTY-NOTICES digest mismatch against UPSTREAM_PIN.json" >&2
  exit 1
fi

# Always extract a fresh tree from the SHA-256-verified tarball into a new run dir.
RUN_DIR="$(mktemp -d "$WORK_DIR/build.XXXXXX")"
cleanup() {
  if [[ "${ARMUSER_P0_KEEP_WORK:-0}" != "1" ]]; then
    rm -rf "$RUN_DIR"
  else
    echo "Kept build work directory: $RUN_DIR"
  fi
}
trap cleanup EXIT

mkdir -p "$RUN_DIR/src"
tar -xzf "$TARBALL" -C "$RUN_DIR/src"
UPSTREAM_SRC="$RUN_DIR/src/armuser-${UPSTREAM_COMMIT}"

# Verify freshly unpacked upstream LICENSE and THIRD-PARTY-NOTICES match pinned copies verbatim.
cmp -s "$UPSTREAM_SRC/LICENSE" "$SCRIPT_DIR/$PIN_LICENSE_REL"
cmp -s "$UPSTREAM_SRC/THIRD-PARTY-NOTICES" "$SCRIPT_DIR/$PIN_NOTICES_REL"

ENCODED_REMAP_FLAGS="$(printf '%s\x1f%s\x1f%s' \
  "--remap-path-prefix=$RUN_DIR=/build" \
  "--remap-path-prefix=$SCRIPT_DIR=/src" \
  "--remap-path-prefix=$RUSTUP_TOOLCHAIN_DIR=/rustc-sysroot")"

echo "=== Using Rust toolchain: $("$RUSTC_BIN" --version) (RUSTUP_HOME=$ACTIVE_RUSTUP_HOME, prebuilt wasm32-unknown-unknown, no RUSTC_BOOTSTRAP / no build-std) ==="

echo "=== [1/4] Building PRIMARY ZERO-IMPORT path (unmodified upstream armuser-core + no_std shim) ==="
SHIM_DIR="$RUN_DIR/zero_import_shim"
mkdir -p "$SHIM_DIR/src"
cat > "$SHIM_DIR/Cargo.toml" << EOF
[package]
name = "armuser-p0-zero-import-shim"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["staticlib"]

[dependencies]
armuser-core = { path = "$UPSTREAM_SRC/crates/core" }

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
EOF
cp "$SCRIPT_DIR/zero_import_shim_lib.rs" "$SHIM_DIR/src/lib.rs"

env -u RUSTC_BOOTSTRAP \
  RUSTUP_HOME="$ACTIVE_RUSTUP_HOME" \
  RUSTC="$RUSTC_BIN" \
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_REMAP_FLAGS" \
  "$CARGO_BIN" build \
    --manifest-path "$SHIM_DIR/Cargo.toml" \
    --release \
    --offline \
    --target wasm32-unknown-unknown \
    --target-dir "$RUN_DIR/cargo-target-shim"

AR_ZERO_ORIG="$RUN_DIR/cargo-target-shim/wasm32-unknown-unknown/release/libarmuser_p0_zero_import_shim.a"
AR_ZERO_NOMEM="$RUN_DIR/libarmuser_core_zero_nomem.a"
cp "$AR_ZERO_ORIG" "$AR_ZERO_NOMEM"
sh "$UPSTREAM_SRC/tools/drop_builtin_mem.sh" "$LLVM_BIN" "$AR_ZERO_NOMEM"

SHIM_OBJ_DIR="$RUN_DIR/shim-obj-extract"
mkdir -p "$SHIM_OBJ_DIR"
SHIM_MEMBER="$("$LLVM_BIN/llvm-ar" t "$AR_ZERO_NOMEM" | grep '^armuser_p0_zero_import_shim-.*\.rcgu\.o$' | head -n 1)"
(cd "$SHIM_OBJ_DIR" && "$LLVM_BIN/llvm-ar" x "$AR_ZERO_NOMEM" "$SHIM_MEMBER")
SHIM_OBJ_PATH="$SHIM_OBJ_DIR/$SHIM_MEMBER"

"$CLANG_BIN" --target=wasm32-unknown-unknown -std=c11 -ffreestanding -fno-builtin -O2 \
  -Wall -Wextra -Werror \
  -fdebug-prefix-map="$SCRIPT_DIR=/src" -fdebug-prefix-map="$RUN_DIR=/build" \
  -I"$UPSTREAM_SRC/include" -I"$SCRIPT_DIR" \
  -c "$SCRIPT_DIR/pmap_proto.c" \
  -o "$RUN_DIR/pmap_proto.o"

"$CLANG_BIN" --target=wasm32-unknown-unknown -std=c11 -ffreestanding -fno-builtin -O2 \
  -Wall -Wextra -Werror \
  -fdebug-prefix-map="$SCRIPT_DIR=/src" -fdebug-prefix-map="$RUN_DIR=/build" \
  -DARMUSER_P0_DEFINE_C_ALLOC \
  -I"$UPSTREAM_SRC/include" -I"$SCRIPT_DIR" \
  -c "$SCRIPT_DIR/harness.c" \
  -o "$RUN_DIR/harness_zero.o"

# Link on local filesystem ($RUN_DIR) then copy to $OUT_DIR (VM shared mounts can zero lld mmap outputs).
"$LLVM_BIN/rust-lld" -flavor wasm --no-entry \
  --export=spike_armu_version \
  --export=spike_run_all \
  --export=spike_log_ptr \
  --export=spike_log_len \
  --export=spike_alloc_live_blocks \
  --export=spike_alloc_live_bytes \
  --export=spike_alloc_total_allocs \
  --export=spike_alloc_total_frees \
  "$RUN_DIR/harness_zero.o" "$RUN_DIR/pmap_proto.o" "$AR_ZERO_NOMEM" \
  -o "$RUN_DIR/armuser_p0_zero_import.wasm"
cp "$RUN_DIR/armuser_p0_zero_import.wasm" "$OUT_DIR/armuser_p0_zero_import.wasm"

echo "=== [2/4] Building UNMODIFIED UPSTREAM TWO-IMPORT CONTROL (--cfg=armuser_freestanding) ==="
env -u RUSTC_BOOTSTRAP \
  RUSTUP_HOME="$ACTIVE_RUSTUP_HOME" \
  RUSTC="$RUSTC_BIN" \
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_REMAP_FLAGS" \
  "$CARGO_BIN" rustc \
    --manifest-path "$UPSTREAM_SRC/Cargo.toml" \
    -p armuser-core \
    --crate-type staticlib \
    --release \
    --offline \
    --target wasm32-unknown-unknown \
    --target-dir "$RUN_DIR/cargo-target-unmodified" \
    -- --cfg=armuser_freestanding

AR_ORIG="$RUN_DIR/cargo-target-unmodified/wasm32-unknown-unknown/release/libarmuser_core.a"
AR_NOMEM="$RUN_DIR/libarmuser_core_nomem.a"
cp "$AR_ORIG" "$AR_NOMEM"
sh "$UPSTREAM_SRC/tools/drop_builtin_mem.sh" "$LLVM_BIN" "$AR_NOMEM"

CORE_OBJ_DIR="$RUN_DIR/core-obj-extract"
mkdir -p "$CORE_OBJ_DIR"
CORE_MEMBER="$("$LLVM_BIN/llvm-ar" t "$AR_NOMEM" | grep '^armuser_core-.*\.rcgu\.o$' | head -n 1)"
(cd "$CORE_OBJ_DIR" && "$LLVM_BIN/llvm-ar" x "$AR_NOMEM" "$CORE_MEMBER")
CORE_OBJ_PATH="$CORE_OBJ_DIR/$CORE_MEMBER"

echo "=== [3/4] Linking UNMODIFIED UPSTREAM TWO-IMPORT CONTROL (env.calloc + env.free only) ==="
"$CLANG_BIN" --target=wasm32-unknown-unknown -std=c11 -ffreestanding -fno-builtin -O2 \
  -Wall -Wextra -Werror \
  -fdebug-prefix-map="$SCRIPT_DIR=/src" -fdebug-prefix-map="$RUN_DIR=/build" \
  -I"$UPSTREAM_SRC/include" -I"$SCRIPT_DIR" \
  -c "$SCRIPT_DIR/harness.c" \
  -o "$RUN_DIR/harness.o"

"$LLVM_BIN/rust-lld" -flavor wasm --no-entry \
  --export=spike_armu_version \
  --export=spike_run_all \
  --export=spike_log_ptr \
  --export=spike_log_len \
  --export=spike_alloc_live_blocks \
  --export=spike_alloc_live_bytes \
  --export=spike_alloc_total_allocs \
  --export=spike_alloc_total_frees \
  --export=harness_calloc \
  --export=harness_free \
  "$RUN_DIR/harness.o" "$RUN_DIR/pmap_proto.o" "$AR_NOMEM" \
  -o "$RUN_DIR/armuser_p0_spike.wasm"
cp "$RUN_DIR/armuser_p0_spike.wasm" "$OUT_DIR/armuser_p0_spike.wasm"

echo "=== [4/4] Recording artifact hashes and WebAssembly imports/exports manifest ==="
"$NODE_BIN" -e '
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

function sha256(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}
function fileMeta(name, p) {
  return { name, bytes: fs.statSync(p).size, sha256: sha256(p) };
}
function wasmMeta(p) {
  const buf = fs.readFileSync(p);
  const mod = new WebAssembly.Module(buf);
  return {
    filename: path.basename(p),
    bytes: buf.length,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    imports: WebAssembly.Module.imports(mod),
    exports: WebAssembly.Module.exports(mod),
  };
}
function cmdLine(bin, args) {
  return execFileSync(bin, args, { encoding: "utf8" }).trim().split("\n")[0];
}

const [
  pinFile, outDir, runDir, coreObj, shimObj, llvmBin,
  clangBin, nodeBin, rustcBin, cargoBin, activeRustupHome,
] = process.argv.slice(1);

const pin = JSON.parse(fs.readFileSync(pinFile, "utf8"));

const manifest = {
  upstream: pin.upstream,
  toolchain_mode: {
    rustup_home: activeRustupHome,
    std_mode: "official-prebuilt-wasm32-unknown-unknown",
    rustc_bootstrap: false,
    ignore_rust_version: false,
    build_std: false,
  },
  host_tools: {
    clang: { path: clangBin, version: cmdLine(clangBin, ["--version"]), sha256: sha256(clangBin) },
    node: { path: nodeBin, version: cmdLine(nodeBin, ["-v"]), sha256: sha256(nodeBin) },
    rustc: { path: rustcBin, version: cmdLine(rustcBin, ["--version"]), sha256: sha256(rustcBin) },
    cargo: { path: cargoBin, version: cmdLine(cargoBin, ["--version"]), sha256: sha256(cargoBin) },
    rust_lld: { path: llvmBin + "/rust-lld", version: cmdLine(llvmBin + "/rust-lld", ["-flavor", "wasm", "--version"]), sha256: sha256(llvmBin + "/rust-lld") },
    llvm_ar: { path: llvmBin + "/llvm-ar", version: cmdLine(llvmBin + "/llvm-ar", ["--version"]), sha256: sha256(llvmBin + "/llvm-ar") },
    llvm_nm: { path: llvmBin + "/llvm-nm", version: cmdLine(llvmBin + "/llvm-nm", ["--version"]), sha256: sha256(llvmBin + "/llvm-nm") },
  },
  intermediates: {
    libarmuser_core_zero_nomem_a: fileMeta("libarmuser_core_zero_nomem.a", path.join(runDir, "libarmuser_core_zero_nomem.a")),
    shim_relocatable_o: fileMeta(path.basename(shimObj), shimObj),
    pmap_proto_o: fileMeta("pmap_proto.o", path.join(runDir, "pmap_proto.o")),
    harness_zero_o: fileMeta("harness_zero.o", path.join(runDir, "harness_zero.o")),
    libarmuser_core_nomem_a: fileMeta("libarmuser_core_nomem.a", path.join(runDir, "libarmuser_core_nomem.a")),
    armuser_core_relocatable_o: fileMeta(path.basename(coreObj), coreObj),
    harness_o: fileMeta("harness.o", path.join(runDir, "harness.o")),
  },
  outputs: {
    primary_shim_zero_import_wasm: wasmMeta(path.join(outDir, "armuser_p0_zero_import.wasm")),
    unmodified_two_import_control_wasm: wasmMeta(path.join(outDir, "armuser_p0_spike.wasm")),
  },
};

fs.writeFileSync(path.join(outDir, "build_manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log("Wrote " + path.join(outDir, "build_manifest.json"));
' "$PIN_FILE" "$OUT_DIR" "$RUN_DIR" "$CORE_OBJ_PATH" "$SHIM_OBJ_PATH" \
  "$LLVM_BIN" "$CLANG_BIN" "$NODE_BIN" "$RUSTC_BIN" "$CARGO_BIN" "$ACTIVE_RUSTUP_HOME"
