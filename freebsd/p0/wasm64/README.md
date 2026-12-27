<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# wasm64 allocator-namespace PoC

The FreeBSD kernel defines `free(void *, struct malloc_type *)` (free(9)).
The armuser core calls the C `calloc` and `free` by name, so linking it into
the kernel's wasm64 module binds the core's `free` to free(9) and wasm-ld
refuses the link ("function signature mismatch: free"). This PoC adds an
opt-in name for the core's allocator and proves the fix in one wasm64
module, then after lowering to wasm32. It does not touch the FreeBSD tree.

## Files

| File | What it is | License |
| --- | --- | --- |
| `patches/0001-core-opt-in-embedder-allocator-names.patch` | Patch to armuser `efce9bbf…788a`: under `cfg(armuser_embedder_alloc)` the core calls `armu_embedder_calloc` and `armu_embedder_free` (`#[link_name]` on the two declarations in `crates/core/src/engine.rs`), and the cfg is declared in the workspace's `check-cfg` and documented in `crates/core/Cargo.toml`. Without the cfg nothing changes | MIT |
| `upstream/LICENSE`, `upstream/THIRD-PARTY-NOTICES` | Verbatim from the armuser tarball; `build.sh` checks them | MIT (Ryo Kishida), as upstream |
| `shim/lib.rs` | `no_std` crate that re-exports the core's C API as a wasm64 static library; its panic handler calls `armu_embedder_panic`, and `poc_shim_panic` is a test hook that panics | MIT |
| `harness.c` | Freestanding C: a free(9)-shaped two-argument `free` and a three-argument `malloc` (both exported), the `armu_embedder_*` allocator over a static arena, a `_Noreturn armu_embedder_panic` that traps (`__builtin_trap`), `mem*`, and four AArch64 cases | MIT |
| `build.sh` | Build | MIT |
| `poc_checks.mjs`, `panic_worker.mjs` | The checks, the same code in Node and in the page | MIT |
| `run_node.mjs`, `run_chromium.mjs` | Run in Node, and in headless Chrome | MIT |

The build links nothing else: `core` and `compiler_builtins` from the
nightly's rust-src (MIT, Apache-2.0 WITH LLVM-exception, or MIT OR
Apache-2.0), with compiler_builtins' memory functions dropped by upstream's
`tools/drop_builtin_mem.sh`. No libc, WASI, Emscripten, kwemu or GPL code.

## Build and run

```sh
freebsd/p0/wasm64/build.sh          # any working directory; arm64 macOS
node freebsd/p0/wasm64/run_node.mjs # exit 0 when both modules pass
node freebsd/p0/wasm64/run_chromium.mjs  # the same in headless Chrome
```

`run_chromium.mjs` needs no npm package and nothing from `web/test/`. It
serves the page and the modules on 127.0.0.1 and starts Chrome
(`$WASM64_P0_CHROME`, by default the one in `/Applications`) with a
temporary profile. It fails rather than hangs when Chrome cannot start,
exits before the result, or gives none within
`$WASM64_P0_CHROME_TIMEOUT_MS` (60000).

Pinned inputs. Downloads go to `$WASM64_P0_WORK_DIR`
(`/tmp/armuser-wasm64-p0`); each run unpacks fresh sources into a new
directory there and deletes it afterwards:

- armuser `efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a`,
  tarball SHA-256 `aa69333149dea9edccb8a46a10ef06c534601554b94fa40bde023179c7ad3846`.
- Rust `nightly-2026-12-05` (the `ARMU_NIGHTLY` of armuser's
  `CMakePresets.json`), installed by rustup into the work directory's own
  `RUSTUP_HOME` and `CARGO_HOME`, never `~/.rustup`. build.sh checks rustc
  commit `61893d56367670287cae0462cb6618d050a27b2f` and the rust-src hash in
  the channel manifest,
  `c813574323b0d99f221d40f3ab932b9129614458fa108cc4e440d56a3dfb721e`. The
  target is `wasm64-unknown-unknown` with `-Z build-std=core`, as rustup
  ships no wasm64 sysroot.
- Binaryen 133 (the release `kernel/build.sh` pins),
  `binaryen-version_133-arm64-macos.tar.gz`, SHA-256
  `ad66da82ac13f163e424b1643f16c6dfcccc98b5966296b43e52d3cab04f84a8`.
- The C compiler and linker of an existing wasi-sdk 34 (clang and LLD
  23.1.0), `$WASM64_P0_WASI_SDK`.

What build.sh checks, and stops on:

1. The patched core with the cfg leaves undefined only
   `armu_embedder_calloc` and `armu_embedder_free`. Without the cfg it
   leaves `calloc` and `free`, as the unpatched core does, and the 42 C API
   symbols it defines are the same in all three builds.
2. The wasm64 link of the harness and the cfg build passes
   `--fatal-warnings`. Its `--trace-symbol` output shows `free` defined by
   `harness.o` and referenced by nothing else, and `armu_embedder_*`
   referenced by the core.
3. The control link of the same harness with the unpatched core fails with
   "function signature mismatch: free" (`(i64) -> void` in the core,
   `(i64, i64) -> void` in the harness).
4. `wasm-opt --memory64-lowering --table64-lowering -O2` turns the module's
   memory from i64 to i32 index type. Neither module has an import.
5. Each shim library references `armu_embedder_panic`, and the link
   resolves it to `harness.o`.

Both runners instantiate both modules with no imports and run:

- T1: `movz`, `movk`, `add`, then `svc #0x42`: registers, imm16, and the pc
  after the svc.
- T2: `ldr`, `add`, `str` with code at guest 4 GiB and data at 512 GiB, in
  a page the harness owns (`armu_mem_host_ptr` returns it).
- T3: a store to a read-only page faults (write, permission) with the pc at
  the store; after `armu_mem_protect` the run resumes and stores.
- T4: a `subs` / `b.ne` loop, ten iterations, without `ARMU_RUN_EXACT`.

Each module must pass all four cases, return every allocation, and make no
call to the two-argument `free`.

Then, in a fresh instance in a worker, a Rust panic: `poc_trigger_panic`
calls the shim's `poc_shim_panic` (`panic!()`), whose handler calls
`armu_embedder_panic`, which counts the call and executes `unreachable`.
The call must throw a `WebAssembly.RuntimeError` ("unreachable") after
exactly one call to `armu_embedder_panic`. A worker with no answer within
`$WASM64_P0_PANIC_TIMEOUT_MS` (10000) is terminated and fails the run, so
a handler that spun would fail rather than hang the runner; a module whose
`poc_trigger_panic` is `loop br 0` was cut off that way in Node.

## Results (2026-12-20, macOS 27.2 arm64)

Node v26.15.0 and headless Chrome 159.0.8154.108 gave the same results:

| Module | SHA-256 | Memory | Cases | Allocations | Panic |
| --- | --- | --- | --- | --- | --- |
| `poc64.wasm` | `e4e8c20383862633ae261e4544d70800fb33fed4ae4d17ef52a6e14f58a010aa` | i64 | 4/4 | 34 taken, 34 returned (30 more frees of NULL), 0 two-argument `free` | `RuntimeError: unreachable`, 1 `armu_embedder_panic` |
| `poc32.wasm` | `5f7568b331accc0e12ccefbc0813ffafa88e2d8dba762378d14535b0a4110b29` | i32 | 4/4 | the same | the same |

Two full builds gave byte-identical modules. Lowering narrows the memory,
not the exported signatures: pointers stay i64 at the module boundary, as
in the lowered kernel. `out/build_manifest.json` has the tool versions and
the intermediate hashes.

Not done here: linking into the FreeBSD kernel, where
`armu_embedder_panic` would call panic(9); JIT or AOT features of the
core; offering the patch upstream; and engines other than V8.
