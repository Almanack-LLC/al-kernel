#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# wasm64 allocator-namespace PoC: links the armuser core, patched so that under
# cfg(armuser_embedder_alloc) it calls armu_embedder_calloc/armu_embedder_free,
# into one wasm64 module with a C harness that defines a two-argument free
# (as the FreeBSD kernel's free(9)), then lowers the module to wasm32 with a
# pinned Binaryen. Outputs, in out/:
#   poc64.wasm           the wasm64 module
#   poc32.wasm           poc64.wasm lowered (--memory64-lowering --table64-lowering)
#   build_manifest.json  pins, tool versions, hashes, symbol and link checks
# It also proves two things it does not ship: the patched core without the cfg
# has the upstream allocator symbols, and the unpatched core fails to link
# with the harness on the free(9) clash.
#
#   freebsd/p0/wasm64/build.sh        (any working directory)
# Environment (defaults in brackets):
#   WASM64_P0_WORK_DIR  downloads, the isolated toolchain and run directories
#                       [/tmp/armuser-wasm64-p0]
#   WASM64_P0_WASI_SDK  wasi-sdk with clang, wasm-ld, llvm-ar, llvm-nm of LLVM 23
#                       [~/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34]
#   WASM64_P0_RUSTUP    rustup binary used to install the nightly into the work
#                       directory, never into ~/.rustup [~/.cargo/bin/rustup]
#   WASM64_P0_NODE      node, for the manifest [node in PATH]
#   WASM64_P0_KEEP=1    keep the run directory
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"
WORK="${WASM64_P0_WORK_DIR:-/tmp/armuser-wasm64-p0}"
WASI_SDK="${WASM64_P0_WASI_SDK:-$HOME/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34}"
RUSTUP="${WASM64_P0_RUSTUP:-$HOME/.cargo/bin/rustup}"
NODE="${WASM64_P0_NODE:-$(command -v node || true)}"

ARMUSER_COMMIT=efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a
ARMUSER_TARBALL_SHA256=aa69333149dea9edccb8a46a10ef06c534601554b94fa40bde023179c7ad3846
ARMUSER_URL="https://github.com/ryo-rm/armuser/archive/$ARMUSER_COMMIT.tar.gz"
PATCH="$HERE/patches/0001-core-opt-in-embedder-allocator-names.patch"

# The nightly that armuser's CMakePresets.json names (ARMU_NIGHTLY) for its wasm64 builds.
NIGHTLY=nightly-2026-12-05
NIGHTLY_RUSTC_COMMIT=61893d56367670287cae0462cb6618d050a27b2f
NIGHTLY_RUST_SRC_SHA256=c813574323b0d99f221d40f3ab932b9129614458fa108cc4e440d56a3dfb721e

BINARYEN_VERSION=133
BINARYEN_TARBALL="binaryen-version_${BINARYEN_VERSION}-arm64-macos.tar.gz"
BINARYEN_SHA256=ad66da82ac13f163e424b1643f16c6dfcccc98b5966296b43e52d3cab04f84a8
BINARYEN_URL="https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/$BINARYEN_TARBALL"

die() { echo "build.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }
fetch() { # url file sha256
  [ -f "$2" ] || { echo "downloading $1"; curl -fsSL -o "$2.part" "$1"; mv "$2.part" "$2"; }
  [ "$(sha "$2")" = "$3" ] || die "$2: sha256 $(sha "$2"), expected $3"
}

[ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ] || die "the pinned Binaryen and nightly here are for arm64 macOS"
for t in clang wasm-ld llvm-ar llvm-nm; do [ -x "$WASI_SDK/bin/$t" ] || die "no $WASI_SDK/bin/$t"; done
case "$("$WASI_SDK/bin/clang" --version)" in *"clang version 23."*) ;; *) die "$WASI_SDK/bin/clang is not LLVM 23" ;; esac
[ -x "$RUSTUP" ] || die "no rustup at $RUSTUP"
[ -n "$NODE" ] && [ -x "$NODE" ] || die "no node"
mkdir -p "$WORK/dl" "$OUT"

# ---- Pinned inputs ----
fetch "$ARMUSER_URL" "$WORK/dl/armuser-$ARMUSER_COMMIT.tar.gz" "$ARMUSER_TARBALL_SHA256"
fetch "$BINARYEN_URL" "$WORK/dl/$BINARYEN_TARBALL" "$BINARYEN_SHA256"

# The nightly, installed by rustup into the work directory only (its own RUSTUP_HOME and CARGO_HOME).
export RUSTUP_HOME="$WORK/rustup" CARGO_HOME="$WORK/cargo"
TC="$RUSTUP_HOME/toolchains/$NIGHTLY-aarch64-apple-darwin"
if [ ! -x "$TC/bin/rustc" ] || [ ! -d "$TC/lib/rustlib/src/rust/library" ]; then
  "$RUSTUP" toolchain install "$NIGHTLY" --profile minimal --component rust-src --no-self-update
fi
RUSTC="$TC/bin/rustc" CARGO="$TC/bin/cargo"
# cargo must not reach a rustup proxy, which could pick another toolchain.
export RUSTC RUSTUP_TOOLCHAIN="$NIGHTLY" PATH="$TC/bin:$PATH"
RUSTC_VV="$("$RUSTC" -vV)"
grep -qx "commit-hash: $NIGHTLY_RUSTC_COMMIT" <<< "$RUSTC_VV" || die "$RUSTC is not rustc $NIGHTLY_RUSTC_COMMIT"
# rust-src as the channel manifest that rustup verified it against names it.
RUST_SRC_SHA="$(awk '/^\[pkg.rust-src.target."\*"\]/{f=1} f&&/^hash = /{gsub(/"/,"",$3); print $3; exit}' "$TC/lib/rustlib/multirust-channel-manifest.toml")"
[ "$RUST_SRC_SHA" = "$NIGHTLY_RUST_SRC_SHA256" ] || die "rust-src of $TC is $RUST_SRC_SHA, not $NIGHTLY_RUST_SRC_SHA256"
TARGETS="$("$RUSTC" --print target-list)"
grep -qx wasm64-unknown-unknown <<< "$TARGETS" || die "rustc does not know wasm64-unknown-unknown"

# ---- A fresh run directory: sources are unpacked from the hashed tarball every time ----
RUN="$(mktemp -d "$WORK/run.XXXXXX")"
trap '[ "${WASM64_P0_KEEP:-0}" = 1 ] && echo "kept $RUN" || rm -rf "$RUN"' EXIT
mkdir -p "$RUN/unpatched" "$RUN/patched" "$RUN/binaryen"
tar -xzf "$WORK/dl/armuser-$ARMUSER_COMMIT.tar.gz" -C "$RUN/unpatched"
tar -xzf "$WORK/dl/armuser-$ARMUSER_COMMIT.tar.gz" -C "$RUN/patched"
tar -xzf "$WORK/dl/$BINARYEN_TARBALL" -C "$RUN/binaryen"
SRC_U="$RUN/unpatched/armuser-$ARMUSER_COMMIT" SRC_P="$RUN/patched/armuser-$ARMUSER_COMMIT"
WASM_OPT="$RUN/binaryen/binaryen-version_$BINARYEN_VERSION/bin/wasm-opt"
[ -x "$WASM_OPT" ] || die "no wasm-opt in $BINARYEN_TARBALL"
cmp -s "$SRC_U/LICENSE" "$HERE/upstream/LICENSE" || die "upstream LICENSE differs from upstream/LICENSE"
cmp -s "$SRC_U/THIRD-PARTY-NOTICES" "$HERE/upstream/THIRD-PARTY-NOTICES" || die "upstream THIRD-PARTY-NOTICES differs"
patch -d "$SRC_P" -p1 --forward --batch --quiet < "$PATCH"

# ---- The core, through the no_std shim, as a wasm64 static library ----
# build_shim NAME SRC RUSTFLAGS -> $RUN/NAME.a (compiler_builtins' memory functions dropped, as upstream does)
build_shim() {
  local name=$1 src=$2 flags=$3 dir="$RUN/shim-$1"
  mkdir -p "$dir/src"
  cp "$HERE/shim/lib.rs" "$dir/src/lib.rs"
  cat > "$dir/Cargo.toml" <<EOF
[package]
name = "armuser-wasm64-shim"
version = "0.1.0"
edition = "2021"
license = "MIT"
[lib]
crate-type = ["staticlib"]
path = "src/lib.rs"
[dependencies]
armuser-core = { path = "$src/crates/core" }
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
EOF
  RUSTFLAGS="$flags --remap-path-prefix=$RUN=/build --remap-path-prefix=$TC=/rust" \
  "$CARGO" build --manifest-path "$dir/Cargo.toml" --release --offline \
    --target wasm64-unknown-unknown -Z build-std=core \
    --config 'source.crates-io.replace-with="vendored-sources"' \
    --config "source.vendored-sources.directory=\"$TC/lib/rustlib/src/rust/library/vendor\"" \
    --config profile.release.package.compiler_builtins.codegen-units=10000 \
    --target-dir "$dir/target"
  cp "$dir/target/wasm64-unknown-unknown/release/libarmuser_wasm64_shim.a" "$RUN/$name.a"
  sh "$SRC_U/tools/drop_builtin_mem.sh" "$WASI_SDK/bin" "$RUN/$name.a"
}
echo "=== core: patched, cfg(armuser_embedder_alloc) ==="
build_shim embedder "$SRC_P" "--cfg=armuser_embedder_alloc"
echo "=== core: patched, no cfg (upstream ABI) ==="
build_shim patched_nocfg "$SRC_P" ""
echo "=== core: unpatched (control) ==="
build_shim unpatched "$SRC_U" ""

# Allocator symbols each library leaves undefined, and the C API it defines.
undef_alloc() { "$WASI_SDK/bin/llvm-nm" -u "$1" 2>/dev/null | awk '{print $NF}' | grep -E '^(calloc|free|malloc|realloc|armu_embedder_calloc|armu_embedder_free)$' | sort -u | tr '\n' ' '; }
api() { "$WASI_SDK/bin/llvm-nm" --defined-only "$1" 2>/dev/null | awk '$2=="T"{print $3}' | grep '^armu_' | sort -u; }
U_EMB="$(undef_alloc "$RUN/embedder.a")" U_NOCFG="$(undef_alloc "$RUN/patched_nocfg.a")" U_UNP="$(undef_alloc "$RUN/unpatched.a")"
echo "undefined allocator symbols: embedder=[$U_EMB] patched_nocfg=[$U_NOCFG] unpatched=[$U_UNP]"
[ "$U_EMB" = "armu_embedder_calloc armu_embedder_free " ] || die "the cfg build does not call armu_embedder_*: [$U_EMB]"
[ "$U_NOCFG" = "calloc free " ] || die "the patched build without the cfg changed the allocator symbols: [$U_NOCFG]"
[ "$U_NOCFG" = "$U_UNP" ] || die "patched (no cfg) and unpatched differ in allocator symbols"
api "$RUN/patched_nocfg.a" > "$RUN/api_nocfg.txt"; api "$RUN/unpatched.a" > "$RUN/api_unpatched.txt"; api "$RUN/embedder.a" > "$RUN/api_embedder.txt"
cmp -s "$RUN/api_nocfg.txt" "$RUN/api_unpatched.txt" || die "the patched build without the cfg changed the exported C API"
cmp -s "$RUN/api_embedder.txt" "$RUN/api_unpatched.txt" || die "the cfg changed the exported C API"
API_COUNT=$(wc -l < "$RUN/api_unpatched.txt" | tr -d ' ')
# The shim's panic handler leaves armu_embedder_panic for the harness to define (no import).
for lib in embedder patched_nocfg unpatched; do
  U_ALL="$("$WASI_SDK/bin/llvm-nm" -u "$RUN/$lib.a" 2>/dev/null | awk '{print $NF}')"
  grep -qx armu_embedder_panic <<< "$U_ALL" || die "$lib.a does not reference armu_embedder_panic"
done

# ---- The harness and the wasm64 link ----
CFLAGS=(--target=wasm64-unknown-unknown -std=c11 -ffreestanding -fno-builtin -nostdlib -O2 -Wall -Wextra -Werror
        -I"$SRC_P/include" -ffile-prefix-map="$HERE=/src" -ffile-prefix-map="$RUN=/build")
"$WASI_SDK/bin/clang" "${CFLAGS[@]}" -c "$HERE/harness.c" -o "$RUN/harness.o"
EXPORTS=(--export=poc_run_all --export=poc_log_ptr --export=poc_log_len --export=poc_kernel_free_calls
         --export=poc_live_blocks --export=poc_allocs --export=poc_trigger_panic --export=poc_panic_calls
         --export=free --export=malloc)
link() { # out.wasm lib.a [extra args]
  local out=$1 lib=$2; shift 2
  "$WASI_SDK/bin/wasm-ld" -mwasm64 --no-entry --fatal-warnings -z stack-size=1048576 "${EXPORTS[@]}" \
    --trace-symbol=free --trace-symbol=calloc --trace-symbol=armu_embedder_calloc --trace-symbol=armu_embedder_free \
    --trace-symbol=armu_embedder_panic \
    "$@" "$RUN/harness.o" "$lib" -o "$out"
}
echo "=== link: harness + patched core with the cfg (must succeed, no warnings) ==="
link "$RUN/poc64.wasm" "$RUN/embedder.a" > "$RUN/link_embedder.log" 2>&1 || { cat "$RUN/link_embedder.log"; die "wasm64 link failed"; }
cat "$RUN/link_embedder.log"
# Only the harness may define or reference free; the core references armu_embedder_* only.
grep -E ': reference to (free|calloc)$' "$RUN/link_embedder.log" | grep -v 'harness\.o: ' && die "something besides the harness references free or calloc"
grep -qE ': reference to armu_embedder_free$' "$RUN/link_embedder.log" || die "nothing references armu_embedder_free"
grep -qE 'harness\.o: definition of free$' "$RUN/link_embedder.log" || die "the harness's free is not in the link"
grep -qE 'harness\.o: definition of armu_embedder_panic$' "$RUN/link_embedder.log" || die "the harness does not define armu_embedder_panic"
grep -qE 'embedder\.a\(.*\): reference to armu_embedder_panic$' "$RUN/link_embedder.log" || die "the shim's panic handler does not reference armu_embedder_panic"

echo "=== control link: harness + unpatched core (must fail on free(9)) ==="
if link "$RUN/control.wasm" "$RUN/unpatched.a" > "$RUN/link_control.log" 2>&1; then
  cat "$RUN/link_control.log"; die "the control link succeeded: the clash this PoC fixes is not reproduced"
fi
grep -E 'error|warning' "$RUN/link_control.log" | grep -v '^.*: (definition|reference) of ' | sed -E 's#^.*wasm-ld: #wasm-ld: #' | sort -u | tee "$RUN/control_errors.txt"
grep -q 'function signature mismatch: free' "$RUN/control_errors.txt" || die "the control link failed for another reason"

# ---- Lowering to 32-bit memory with the pinned Binaryen, as the kernel is lowered ----
echo "=== lower: wasm-opt $BINARYEN_VERSION --memory64-lowering --table64-lowering -O2 ==="
"$WASM_OPT" --version
"$WASM_OPT" --enable-memory64 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
  --enable-multivalue --enable-reference-types --memory64-lowering --table64-lowering -O2 "$RUN/poc64.wasm" -o "$RUN/poc32.wasm"
cp "$RUN/poc64.wasm" "$RUN/poc32.wasm" "$OUT/"
cp "$RUN/control_errors.txt" "$OUT/control_link_errors.txt"

# ---- Manifest ----
"$NODE" --input-type=module - "$OUT" "$RUN" "$WASM_OPT" "$RUSTC" "$CARGO" "$WASI_SDK" "$PATCH" "$API_COUNT" \
  "$U_EMB" "$U_NOCFG" "$U_UNP" <<'EOF'
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
const [out, run, wasmOpt, rustc, cargo, wasiSdk, patch, apiCount, uEmb, uNocfg, uUnp] = process.argv.slice(2);
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const ver = (bin, args) => execFileSync(bin, args, { encoding: "utf8" }).trim().split("\n")[0];
// Memory limits flags: bit 2 (0x04) marks a 64-bit memory.
function memoryIndexType(buf) {
  let p = 8;
  const leb = () => { let r = 0n, s = 0n, b; do { b = buf[p++]; r |= BigInt(b & 0x7f) << s; s += 7n; } while (b & 0x80); return Number(r); };
  while (p < buf.length) {
    const id = buf[p++], n = leb(), end = p + n;
    if (id === 5) { leb(); return buf[p] & 0x04 ? "i64" : "i32"; }
    p = end;
  }
  return "none";
}
function mod(file) {
  const buf = readFileSync(`${out}/${file}`), m = new WebAssembly.Module(buf);
  return { file, bytes: buf.length, sha256: sha(`${out}/${file}`), memory: memoryIndexType(buf),
    imports: WebAssembly.Module.imports(m), exports: WebAssembly.Module.exports(m).map((e) => e.name) };
}
const manifest = {
  armuser: { commit: "efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a", license: "MIT",
    tarball_sha256: "aa69333149dea9edccb8a46a10ef06c534601554b94fa40bde023179c7ad3846",
    patch: { file: "patches/0001-core-opt-in-embedder-allocator-names.patch", sha256: sha(patch), cfg: "armuser_embedder_alloc" } },
  toolchain: {
    rust: { channel: "nightly-2026-12-05", rustc: ver(rustc, ["-V"]), cargo: ver(cargo, ["-V"]),
      rustc_commit: "61893d56367670287cae0462cb6618d050a27b2f",
      rust_src_sha256: "c813574323b0d99f221d40f3ab932b9129614458fa108cc4e440d56a3dfb721e", target: "wasm64-unknown-unknown", build_std: "core" },
    wasi_sdk: { clang: ver(`${wasiSdk}/bin/clang`, ["--version"]), wasm_ld: ver(`${wasiSdk}/bin/wasm-ld`, ["--version"]) },
    binaryen: { version: 133, tarball: "binaryen-version_133-arm64-macos.tar.gz",
      sha256: "ad66da82ac13f163e424b1643f16c6dfcccc98b5966296b43e52d3cab04f84a8", wasm_opt: ver(wasmOpt, ["--version"]) },
  },
  checks: {
    undefined_allocator_symbols: { embedder_cfg: uEmb.trim(), patched_without_cfg: uNocfg.trim(), unpatched: uUnp.trim() },
    exported_c_api_symbols_equal: { count: Number(apiCount), patched_without_cfg: true, embedder_cfg: true },
    wasm64_link: "no warnings (--fatal-warnings); free defined by harness.o only; the core references armu_embedder_* only",
    panic: "the shim's panic handler calls armu_embedder_panic, defined by harness.o (__builtin_trap)",
    control_link_unpatched: readFileSync(`${out}/control_link_errors.txt`, "utf8").trim().split("\n"),
  },
  intermediates: Object.fromEntries(["embedder.a", "patched_nocfg.a", "unpatched.a", "harness.o"].map((f) => [f, sha(`${run}/${f}`)])),
  outputs: { poc64: mod("poc64.wasm"), poc32: mod("poc32.wasm") },
};
if (manifest.outputs.poc64.memory !== "i64" || manifest.outputs.poc32.memory !== "i32") throw new Error("memory index types are not i64 then i32");
for (const o of Object.values(manifest.outputs)) if (o.imports.length) throw new Error(`${o.file} has imports`);
writeFileSync(`${out}/build_manifest.json`, JSON.stringify(manifest, null, 2) + "\n");
console.log(`wrote ${out}/build_manifest.json`);
EOF
echo "ok: run node $HERE/run_node.mjs"
