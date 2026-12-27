<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# P0 Spike Report: Freestanding `wasm32` `armuser-core` & Single-CPU `pmap` Adapter Verification

Date: 2026-12-20

## 1. Executive Summary

This P0 spike validates the MIT-licensed [`ryo-rm/armuser`](https://github.com/ryo-rm/armuser) `crates/core` AArch64 user-mode interpreter and a clean-room single-CPU FreeBSD `pmap` adapter prototype ([`PMAP_ADAPTER.md`](PMAP_ADAPTER.md), [`pmap_proto.h`](pmap_proto.h), [`pmap_proto.c`](pmap_proto.c)) as the GPL-free execution foundation for FreeBSD/Wasm (`freebsd/PLAN.md`, P0).

- **Zero upstream source edits.** `armuser-core` v1.5.0 is compiled unmodified from its SHA-256-verified source tarball into `wasm32-unknown-unknown` relocatable objects (`staticlib`) and linked with the freestanding C11 harness (`harness.c` + `pmap_proto.c`) into a single `.wasm` module via `rust-lld -flavor wasm` (without `--allow-undefined`).
- **Official upstream-supported Rust `1.100.1` + prebuilt `wasm32-unknown-unknown` verified.** Provisioned into an isolated task-dedicated `RUSTUP_HOME` (`/tmp/armuser-p0-rustup-1.100.1`, leaving `~/.rustup` untouched). Runs with **zero `RUSTC_BOOTSTRAP`, zero `--ignore-rust-version`, and zero `-Z build-std`**, using upstream `tools/drop_builtin_mem.sh` and system `/usr/bin/clang`.
- **Single source of truth for upstream pinning.** [`UPSTREAM_PIN.json`](UPSTREAM_PIN.json) drives both the shell build steps and the generated `out/build_manifest.json`.
- **Two converged, verified build outputs:**
  1. **Primary zero-import path (`out/armuser_p0_zero_import.wasm`, 446,388 bytes):** links unmodified `armuser-core` via an 8-line MIT `#![no_std]` shim (`zero_import_shim_lib.rs`) against the harness's built-in C `calloc`/`free`. **WebAssembly imports: `[]` (0 imports).**
  2. **Unmodified two-import control (`out/armuser_p0_spike.wasm`, 440,320 bytes):** compiles `armuser-core` directly with `--cfg=armuser_freestanding` (matching upstream `CMakeLists.txt`). **WebAssembly imports: `env.calloc` and `env.free` only (2 imports).**
- **No Emscripten JS, no WASI, no Linux layer, no libc.** Strict import assertions pass in both Node v26.15.0 and standalone headless Chromium 159.0.8154.108 (outside `web/test/`).
- **All 12 real AArch64 verification suites (`T1`–`T12`) pass** (`failMask = 0`, `liveBlocks = 0`, `liveBytes = 0`, `live_pv = 0`, `194 allocs / 194 frees`) on both modules in both runtimes, using `armu_mem_map` with page-level permissions and caller-owned zero-copy backing (not the uniform-RW frame region).
- **Bit-for-bit reproducible across two independent clean builds** run from different working directories (`cwd=/tmp` and `cwd=/`) with distinct fresh `mktemp -d` extractions from the verified tarball.

---

## 2. Pinned Upstream Source & Licensing Provenance

All upstream coordinates are read from [`UPSTREAM_PIN.json`](UPSTREAM_PIN.json):

| Item | Value |
| --- | --- |
| Repository | `https://github.com/ryo-rm/armuser` |
| Version | `1.5.0` (`ARMU_VERSION = 0x10500`) |
| Git commit (SHA-256 object format) | `efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a` |
| Download URL | `https://github.com/ryo-rm/armuser/archive/efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a.tar.gz` |
| Tarball SHA-256 | `aa69333149dea9edccb8a46a10ef06c534601554b94fa40bde023179c7ad3846` |
| License | MIT (`upstream/LICENSE`, SHA-256 `31fbd0a03010b881bf532fd96407ff1328c9b1457057845f740b3a38da917c4c`) |
| Third-party notices | `upstream/THIRD-PARTY-NOTICES` (SHA-256 `cae8145c3c467557ee1412c6bb1ca513c89f59b2d6f9f8aabef426bdb9a873b3`) |
| Third-party crate deps (`armuser-core`) | None (`Cargo.lock` confirms `armuser-core` has zero external crates; `#![no_std]`) |

Embedded third-party components carried into core-only `wasm32` artifacts (per `upstream/THIRD-PARTY-NOTICES`):
- `crates/core/src/generated/a64_encodings.rs`: generated from Arm AARCHMRS data (**BSD-3-Clause**).
- Rust `core` and `compiler_builtins` (from official prebuilt `rust-std-wasm32-unknown-unknown` 1.100.1): **MIT OR Apache-2.0**, with Unicode tables (**Unicode-3.0**) and `compiler_builtins` math routines (SunPro / MIT / BSD-2-Clause where referenced; upstream `tools/drop_builtin_mem.sh` removes weak `memcpy`/`memmove`/`memset`/`memcmp`/`bcmp` members so the embedder's C definitions link cleanly).
- Zero GPL/LGPL/AGPL components in `armuser-core`, the shim, `pmap_proto`, or the freestanding C harness.

---

## 3. Build Architecture & Root Cause of `env.calloc`/`env.free` Imports

In upstream `crates/core/src/engine.rs:40`:

```rust
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown", armuser_freestanding), link(wasm_import_module = "env"))]
extern "C" {
    fn calloc(n: usize, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}
```

When `armuser-core` is compiled directly for `wasm32-unknown-unknown` with `--cfg=armuser_freestanding`, `rustc` tags `calloc` and `free` with `WASM_SYMBOL_EXPLICIT_NAME` and `ImportModule: env` (`ImportName: calloc`/`free`), under mangled internal symbol names (`_RNvNt...6calloc`, `_RNvNt...4free`). Consequently, defining C `calloc`/`free` or passing `--wrap` to `lld` cannot resolve them internally when `armuser_freestanding` is active on `armuser-core`.

Because `#[cfg_attr(..., link(wasm_import_module = "env"))]` is gated on `armuser_freestanding`, wrapping **unmodified** `armuser-core` in an 8-line `#![no_std]` shim crate (`zero_import_shim_lib.rs`) that re-exports `armuser_core::ffi::*` and supplies `#[panic_handler]`—without setting `--cfg=armuser_freestanding` on `armuser-core`—leaves `calloc` and `free` as plain unmangled `extern "C"` undefined symbols. `rust-lld -flavor wasm` resolves them directly against the C `calloc`/`free` in `harness.c` inside the same WebAssembly module, achieving **0 WebAssembly host imports** with **zero patches to upstream `armuser`**.

---

## 4. Toolchain Inventory (Isolated Rust `1.100.1` + System Tools)

No global rustup toolchains, targets, or npm packages were modified or installed. Rust `1.100.1` (matching upstream `rust-toolchain.toml`) was provisioned into a task-dedicated `RUSTUP_HOME`:

```sh
RUSTUP_HOME=/tmp/armuser-p0-rustup-1.100.1 rustup toolchain install 1.100.1 \
  --profile minimal --target wasm32-unknown-unknown --component llvm-tools --no-self-update
```

Verified `~/.rustup/toolchains/` remained untouched (`1.99.1-aarch64-apple-darwin` and `wasix` only).

| Tool | Version | SHA-256 |
| --- | --- | --- |
| `/usr/bin/clang` | Apple clang version 21.0.0 (`clang-2100.3.34.2`) | `ed6f5284033aa2aae6a58427c25ba3ab119947b40365627b24e5d51a4b70a1cd` |
| `/opt/homebrew/bin/node` | `v26.15.0` | `d43ee9b814f9cfa96b87fb42325cedeecd7f16d4e3883f823dcf3f4073241cc9` |
| `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` | `Google Chrome 159.0.8154.108` | `af19de78c78f4b894f6588390d6a808f6c98966d95e74fceaf487f47ba6fb933` |
| `rustc` (isolated `1.100.1`) | `rustc 1.100.1 (20ddd0171 2026-11-25)` | `e0dcbc50f9763a8e66cc16316bf6d70193897fa7059573f6fbedc5d4fad47359` |
| `cargo` (isolated `1.100.1`) | `cargo 1.100.1 (3acc79c0c 2026-11-05)` | `432da83b271c72c79fcb29a09d71a29f1fc6e7ccb09253545b7b0e1175908808` |
| `rust-lld` (isolated `1.100.1`) | `LLD 23.1.5` | `46bde9e42657f742f3d7fae9f261057ad0bfd2b3055ba37ae02089a80c2200fc` |
| `llvm-ar` (isolated `1.100.1`) | LLVM 23.1.5 | `e25d62b5c5904f2a92b21f1eb4dd7885c6e93582d5a74fcc1592fad1d0288f71` |
| `llvm-nm` (isolated `1.100.1`) | LLVM 23.1.5 | `c7df5190be9a52f6ef54007d4d4ea4323978dcfba73fff50e6526dfe48fedac2` |

Note on host VM shared mount: linking directly onto `/Volumes/My Shared Files/...` via `rust-lld`'s mmap output buffer produced zero-filled files on this mount; `build.sh` links inside a local per-run directory (`mktemp -d` under `$ARMUSER_P0_WORK_DIR`, default `/tmp/armuser-p0`) and copies the finalized `.wasm` binaries into `out/`. Every run verifies the tarball SHA-256, unpacks a fresh tree into a new temporary directory, and removes it on exit.

---

## 5. Exact Commands, Exit Codes & Reproducibility Verification

### 5.1 Two Independent Clean Builds on Rust `1.100.1` (Bit-for-Bit Comparison)

Command (exit code `0`, `env -u RUSTC_BOOTSTRAP`, no `--ignore-rust-version`, no `-Z build-std`):

```sh
(cd /tmp && ARMUSER_P0_RUSTUP_HOME=/tmp/armuser-p0-rustup-1.100.1 \
  ARMUSER_P0_TARBALL=/tmp/armuser-p0/armuser-efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a.tar.gz \
  ARMUSER_P0_WORK_DIR=/tmp/armuser-p0-repro-pmap-1 ARMUSER_P0_OUT_DIR=/tmp/armuser-p0-repro-pmap-1/out \
  bash "/Volumes/My Shared Files/AI/al-kernel/freebsd/p0/armuser/build.sh")

(cd / && ARMUSER_P0_RUSTUP_HOME=/tmp/armuser-p0-rustup-1.100.1 \
  ARMUSER_P0_TARBALL=/tmp/armuser-p0/armuser-efce9bbfc6cf27b5442feafa60fd1947827fab80cc80fd20e3cd5ec7bd0c788a.tar.gz \
  ARMUSER_P0_WORK_DIR=/tmp/armuser-p0-repro-pmap-2 \
  bash "/Volumes/My Shared Files/AI/al-kernel/freebsd/p0/armuser/build.sh")
```

Observed SHA-256 digests across the two independent clean builds:

| Artifact | Bytes | Build 1 (`cwd=/tmp`, `build.763ARt`) | Build 2 (`cwd=/`, `build.WmQuQx`) | Match |
| --- | ---: | --- | --- | --- |
| `out/armuser_p0_zero_import.wasm` | 446,388 | `df238add9f887f2f60fbd91e6a92e7a71dacb73d100803623d036eb7ceb758aa` | `df238add9f887f2f60fbd91e6a92e7a71dacb73d100803623d036eb7ceb758aa` | **IDENTICAL** |
| `out/armuser_p0_spike.wasm` | 440,320 | `f20d5c0125e71a2990e0e6fe7da1dfdca4003f3326c45ba66477314417889a12` | `f20d5c0125e71a2990e0e6fe7da1dfdca4003f3326c45ba66477314417889a12` | **IDENTICAL** |

Recorded intermediate relocatable object hashes (from `out/build_manifest.json`):
- `libarmuser_core_zero_nomem.a` (5,018,978 bytes): `340660319abe0dcb87cfe394b03a28acddfb43f2c4df1eb4013e1dc097b7260d`
- `armuser_p0_zero_import_shim-...-cgu.0.rcgu.o` (438,026 bytes): `0d4b3dfb8ee635de0676f77513a0062e97890ce37ba5db668918a38656f17f27`
- `pmap_proto.o` (7,524 bytes): `b8b23a433b8ab21d6c50bf69f89c2af09c079333f2cb551703dfe04db52c83a5`
- `harness_zero.o` (8,584,967 bytes): `e4f8a07e4c9cad1324c5b7ad1efc7bccf534389da6b03cd983f9e018f5c2e513`
- `libarmuser_core_nomem.a` (5,011,992 bytes): `95a35eb99d3d935319a2c078fa9e6683b94d6b8bb9383b244290dee152e7d1d5`
- `armuser_core-...-cgu.0.rcgu.o` (431,069 bytes): `a17950d39df506e763ef57e3179c650a21386114ba31d15c040a4b6c2656452c`
- `harness.o` (8,584,636 bytes): `ce787d997781ae2979194148447c0a14b45bd37abd59286653ad1ebcf88f49c8`

### 5.2 Runtime & Negative Verification Commands & Exit Codes

| Check | Command | Exit Code | Result |
| --- | --- | ---: | --- |
| Node v26.15.0 | `/opt/homebrew/bin/node freebsd/p0/armuser/run_node.mjs` | `0` | Both modules: `failMask = 0`, `T1`–`T12` PASS, `0` alloc leaks, `0` PV leaks |
| Headless Chromium 159.0.8154.108 (standalone, not `web/test/`) | `/opt/homebrew/bin/node freebsd/p0/armuser/run_chromium.mjs` | `0` | Both modules: `ok = true`, `failMask = 0`, `T1`–`T12` PASS, `0` alloc leaks, `0` PV leaks |
| Chromium early-exit negative test | `ARMUSER_P0_CHROME=/tmp/armuser-p0-fake-chrome-exit.sh /opt/homebrew/bin/node freebsd/p0/armuser/run_chromium.mjs` (dummy exits `42`) | `1` | Failed fast in `0.784s` (no 20 s hang): `"browser exited before reporting result (code=42, signal=null)"` |

---

## 6. WebAssembly Imports & Exports Audit

### 6.1 Primary Zero-Import Module (`out/armuser_p0_zero_import.wasm`)

- **Imports:** `[]` (**zero host imports**; instantiates with `new WebAssembly.Instance(mod, {})`)
- **Exports:** `memory` (memory), `spike_alloc_live_blocks`, `spike_alloc_live_bytes`, `spike_alloc_total_allocs`, `spike_alloc_total_frees`, `spike_log_ptr`, `spike_log_len`, `spike_armu_version`, `spike_run_all` (functions)

### 6.2 Unmodified Two-Import Control (`out/armuser_p0_spike.wasm`)

- **Imports:**
  - `env.calloc` (`function`)
  - `env.free` (`function`)
- **Exports:** `memory` (memory), `harness_calloc`, `harness_free`, `spike_alloc_live_blocks`, `spike_alloc_live_bytes`, `spike_alloc_total_allocs`, `spike_alloc_total_frees`, `spike_log_ptr`, `spike_log_len`, `spike_armu_version`, `spike_run_all` (functions)

Both modules contain **zero** Emscripten, WASI (`wasi_snapshot_preview1`), `armuser_linux`, or ambient host imports.

---

## 7. Real AArch64 Functional Verification (`T1`–`T12`)

All AArch64 instruction words in `harness.c` were assembled and verified with `/usr/bin/clang -arch arm64` + `llvm-objdump -d`. All guest pages are mapped with `armu_mem_map` using caller-owned 4 KiB-aligned buffers (never `armu_mem_map_frames`). Both Node and headless Chromium produced byte-identical test transcripts:

| Case | Scenario | Observed Result (Node & Headless Chromium) | Status |
| --- | --- | --- | --- |
| **T1** | `SVC` `imm16` / post-SVC `PC` / register update / resume | Run 1: `kind=2 (SYSCALL)`, `imm=0x1337`, `pc=0x1000c`, `x0=0x123`, `x8=0x40`, `ran=3`. Host sets `x0=0x500`. Run 2: `imm=0x42`, `pc=0x10014`, `x1=0x510`, `ran=2`. | **PASS** |
| **T2** | Unmapped read fault & caller-backed recovery | Fault: `code=0x2 (READ)`, `addr=0x40008`, `size=8`, `pc=0x10000`, `x2` unmodified. After `armu_mem_map(PROT_R, host)`: `x2=0x1122334455667788`, `x3=0x1122334455667789`. | **PASS** |
| **T3** | Read protection fault (`PROT=0`) & recovery | Fault: `code=0x102 (READ\|PROT)`, `addr=0x41000`. After `armu_mem_protect(PROT_R)`: `x2=0xcafebabe00001234`. | **PASS** |
| **T4** | Write protection fault (`PROT=R`) & zero-copy recovery | Fault: `code=0x103 (WRITE\|PROT)`, host buffer untouched (`0xaaaa5555aaaa5555`). After `armu_mem_protect(PROT_R\|PROT_W)`: guest `x2` and direct C host buffer both equal `0x9988776655443322`. | **PASS** |
| **T5** | Execute protection fault (NX, `PROT=R\|W`) & unmapped fetch fault & recovery | T5a: `code=0x101 (FETCH\|PROT)` -> `protect(R\|X)` -> `x0=0x77`. T5b: `code=0x1 (FETCH)` -> `map(R\|X)` -> `x0=0x88`. | **PASS** |
| **T6** | Caller-owned same-page alias (`0x50000` RW & `0x60000` RO -> single host page) | `armu_mem_host_ptr` returns identical C pointer (`hp_match=1`). Store via `0x50020` immediately read via `0x60020` (`0x13579bdf2468ace0`). Direct host write visible at both VAs (`0xfedcba9876543210`). Store via RO alias faults with `0x103`. | **PASS** |
| **T7** | Cross-engine `fork()` COW downgrade, write fault, copy & replacing `armu_mem_map` | Parent downgraded to `PROT_R`, child shares same host page RO. Child write faults (`0x103`), host copies page and replaces child mapping atomically. Child resumes (`x3=0xdeadbeefcafe0001`, `x4=0x5555666677778888`); parent still reads `0x1111222233334444` and still faults (`0x103`) on write. | **PASS** |
| **T8** | Single-engine executable remap & code cache invalidation | **T8a:** `v1=0x111`, `cache_v1=32800` B -> replacing `armu_mem_map` drops cache to `0` B automatically -> `v2=0x222`. **T8b:** direct host write stays stale (`0x222`) until `armu_code_invalidate` (`cache=0`, `v3=0x333`). **T8c (W^X alias):** store via RW alias leaves RX stale (`0x444`); guest `ic ivau` updates to `0x555`, host `armu_code_invalidate` updates to `0x111`. | **PASS** |
| **T9** | **Cross-engine, cross-VA shared physical page RX/RW alias & PV reverse-lookup invalidation** | One physical page mapped at `pm_a` (`0x90000` RX + `0x91000` RW) and `pm_b` (`0xa0000` RX). After warming both caches (`0x111`), A writes `0x777` via RW alias: both A and B stay stale (`0x111`). A runs local `ic ivau` on `0x90000`: A sees `0x777`, **B still caches old `0x111`**. A writes `0x888`, then `pmap_sync_icache_page` walks PV list across A & B (`pv_inv=2`, `b_cache_after=0`): **both A and B execute `0x888`**. | **PASS** |
| **T10** | **`pmap` COW downgrade (`pmap_remove_write_all`), error-return rollback, remap/unmap backing lifecycle** | `pmap_remove_write_all` downgrades parent (`downgraded=1`, `refcount=2`). On child write fault, 3 error calls (`ARMU_ERR_ARG` unaligned VA, `ARMU_ERR_UNMAPPED` protect, `ARMU_ERR_ARG` invalid prot) leave `pg_orig.refcount=2`, `pg_priv1.refcount=0`, and child mapping intact (`errs=(1,1,1)`). COW replace keeps `pg_orig` alive (`refcount=1`), child resumes cleanly to `svc #23`. Remap to `pg_priv2` reclaims `pg_priv1` (`remap=0x5555666677778888`); unmap in child reclaims `pg_priv2` and faults `0x2` (`UNMAPPED`) while parent still reads `pg_orig` (`0xaaaa1111bbbb2222`); final parent unmap reclaims `pg_orig` (`reclaims=(1,1,1)`). | **PASS** |
| **T11** | **Interleaved syscall, demand-page fault, `mprotect`, COW fault, and clean resume** | Continuous guest stream: `svc #0x100` (enter `PROT=0`) -> `str` `WRITE\|PROT` fault -> `pmap_protect(R\|W)` -> resume (`x2=0x1020304050607080`) -> `svc #0x101` (`pmap_protect(R)`) -> `str` `WRITE\|PROT` COW fault -> `pmap_enter` replace (`dyn0_reclaimed=1`) -> resume (`x5=0x8877665544332211`) -> `svc #0x102` -> `pmap_destroy` (`dyn1_reclaimed=1`). | **PASS** |
| **T12** | **OOM preservation, OOM-safe `pmap_destroy`, and partial `pmap_remove_write_all` retry / fork abort** | Under injected total OOM (`calloc -> NULL`), `pmap_enter`, `pmap_protect`, and `pmap_remove` all return `ARMU_ERR_NOMEM` (`oom_errs=(1,1,1)`) while preserving the old RW mapping (verified by running guest load/store on the preserved mapping under OOM). `pmap_destroy` after `armu_cpu_free` succeeds under total OOM (`destroy_oom_ok=1`, zero leaks, zero PV leaks, no loop). Multi-mapping `pmap_remove_write_all` under budget `2` (`1` `armu_mem_protect` = `2` `calloc`s) downgrades 1/2 and returns `ARMU_ERR_NOMEM` (`partial=(1,1)`); incomplete fork child tears down cleanly under OOM; clearing OOM and retrying finishes the remaining mapping idempotently (`retry=(1,1,0)`). | **PASS** |
| **Alloc & PV** | Teardown leak check | `live_blocks=0`, `live_bytes=0`, `total_allocs=194`, `total_frees=194`, `live_pv=0` (control module additionally recorded `198` `env.calloc` calls including 4 OOM-injected `NULL` returns and `368` `env.free` calls including `free(NULL)` no-ops). | **PASS** |

See [`PMAP_ADAPTER.md`](PMAP_ADAPTER.md) for the complete single-CPU v1 integration constraints and required FreeBSD `pmap(9)` hook table.

---

## 8. Explicitly Untested / Deferred Scope

1. **Multi-threaded SMP & RCU quiesce waiting** (`cfg(armuser_shared_memory)`, `+atomics`, Web Workers over `SharedArrayBuffer`, concurrent `armu_mem_protect`/`armu_mem_unmap` quiesce, cross-thread exclusive/atomic contention).
2. **WebAssembly JIT / AOT backends** (`--features jit` / `aot`) — P0 starts with the interpreter only per `freebsd/PLAN.md`.
3. **Full FreeBSD kernel integration** (`sys/wasm` `pmap`, trapframe, signal delivery, alternate signal stack, `fork`/`exec`, UFS/tarfs boot — awaiting Claude's clean kernel build entry conclusions).
4. **Upstream prebuilt standalone `armuser_core.wasm` binary** (excluded as a delivery path per requirements; our control artifact is built from pinned upstream source).
