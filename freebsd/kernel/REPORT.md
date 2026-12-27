<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD/Wasm Candidate Kernel (MIT `armuser-core`) — Build, Verification & Candidate Host Report

Date: 2026-12-23

> **Status:** Both desktop candidate profiles (`647cf699…` debug-stripped kernel
> bound by `kernel-derivation/1` to gated `0ff6c1b2…`, re-frozen from exact
> `clean_src/armuser_glue.c` `c4389fe1…` with two-workdir byte-identity
> verified) are **independently accepted** (`REVIEW.md` section 17: `kderive`
> byte-identical, `run_all` 11/11, regression + injection pass, stress
> 40/44/48/56 MiB 10/10, guest accept 6/6, and loader-bounded minimum points
> minimal `40 MiB` / interactive `44 MiB` 20/20 each; **`256 MiB` stays
> shipped**). The overall goal remains **not complete** pending remaining P1/P2
> and physical mobile/IME acceptance; see [PLAN.md](../PLAN.md).

## Scope and Architecture

`freebsd/kernel/` builds and verifies a **candidate** FreeBSD 16.0-CURRENT Wasm
kernel (`UNKERNEL_SLICE`) linked into a single WebAssembly module with the
MIT-licensed `armuser-core` AArch64 CPU engine:

- **Reusable local macOS build (`build.sh`):** Builds FreeBSD `config(8)`
  (`600018`) and `bmake` (`20260704`) locally, links `armuser-core`
  (`wasm64-unknown-unknown`, `--cfg=armuser_embedder_alloc`) with `wasm-ld`
  (`--fatal-warnings`, directly including pinned upstream
  `armuser/{cpu.h,mem.h,version.h}`), and lowers to 32-bit linear memory via
  pinned Binaryen `133` (`--memory64-lowering --table64-lowering -O2`).
- **Clean-room permissive replacements (`clean_src/`):**
  - `clean_src/wasi.c` (`BSD-2-Clause`): WASI preview 1 wasm32 ABI (clocks,
    console I/O, `poll_oneoff`, `sched_yield`, `args_*`, `random_get` +
    `random_source_register`, `proc_exit`, and preopened WASI `initrd`
    enumeration/read).
  - `clean_src/swtch.S` (`BSD-2-Clause`): JSPI task switch (`wasm_arch_switch`
    and exported `ret_from_fork`).
  - `clean_src/kpark_noop.h` (`BSD-2-Clause`): No-op `KPARK_*` hooks.
  - `clean_src/armuser_shim/lib.rs` (`MIT`): Production `no_std` wrapper
    routing Rust panics to `armu_embedder_panic`.
  - `clean_src/armuser_glue.c` (`BSD-2-Clause`, retaining Andrew Turner's 2014
    BSD-2-Clause copyright/conditions/disclaimer for `cpu_fetch_syscall_args()`
    from official FreeBSD `sys/arm64/arm64/trap.c`):
    - Allocator bridge (`armu_embedder_calloc`/`free` -> FreeBSD
      `malloc(9)`/`free(9)`).
    - Zero-copy software TLB backed by FreeBSD's authoritative `pmap`
      (`wasm_pmap_lookup()` + DMAP identity-mapped RAM), with O(1)
      interrupt-disabled deferred TLB invalidation (`wasm_cpu_tlb_flush_range`,
      `wasm_cpu_tlb_flush_all`, `wasm_cpu_set_pgd`) drained under a dedicated
      `sx` lock (`wasm_armuser_sx`) inside `wasm_user_mode()`.
    - Real AArch64 EL0 execution loop (`wasm_user_mode()`), `svc #0` dispatch
      through FreeBSD `subr_syscall.c` (`syscallenter`/`syscallret`), full
      cross-page `[addr, addr + size)` interval fault resolution via
      `vm_fault_trap()`, memory-fault-only stuck-fault guard (illegal guest
      instructions deliver `SIGILL` cleanly), and `rebooting != 0` EL0
      quiescence.
- **Shutdown ordering (`patches/0001-wasm-first-slice-clean-wiring.patch`):**
  `wasm_panic_shutdown` runs at `SHUTDOWN_PRI_FIRST - 10` (exit code 253), and
  `wasm_poweroff` runs at `SHUTDOWN_PRI_FIRST - 2` (exit code 0, avoiding
  `EHE_DEAD_PRIORITY = -1`), immediately after `bufshutdown()` /
  `vfs_unmountall()` / `shutdown_post_sync` and ahead of `poweroff_wait`'s 5 s
  `DELAY` spin (no volatile native disk write caches exist in this profile).
- **Root-cause concurrency fix (eliminated dynamic-root hang):**
  Symbolized `kernel64.wasm` sampling (`node --perf-basic-prof` + `sample`)
  identified an intermittent 100%-CPU deadlock where `armuser_core::memory::edit`
  called `armu_embedder_calloc -> malloc(9) -> cache_alloc_item -> critical_exit_preempt -> mi_switch -> cpu_switch -> pmap_activate_sw -> wasm_cpu_set_pgd -> armu_mem_unmap -> armuser_core::memory::edit`
  on the same single CPU (self-deadlocking on `armuser`'s internal non-reentrant
  memory lock and invoking `free(9)` under `cpu_switch()`'s spinlock).
  Deferring all `pmap` TLB flushes into an O(1) interrupt-disabled queue and
  serializing all `armuser_core` calls under `wasm_armuser_sx` resolved the
  deadlock completely (5/5 consecutive passes on the official dynamic root).

## Pinned Inputs and Reproducible Build

All pins live in [PIN.json](PIN.json) (single source of truth):

| Component | Pin / Version | Digest / Commit |
| --- | --- | --- |
| FreeBSD upstream base | `freebsd/freebsd-src` | `a9067a537fb2f664ac96d33bcb1b6d424a7116ed` |
| FreeBSD/Wasm BSD subset | `stass/freebsd-src-wasm` (sparse checkout excluding 8 GPL/disputed/out-of-scope paths) | `6fb6d50001b9277b0c624280dc450146793fcc90` |
| `armuser-core` (MIT) | `ryo-rm/armuser` + `../p0/wasm64/patches/0001-core-opt-in-embedder-allocator-names.patch` | commit `efce9bbf…c788a`, tarball `aa693331…3846` |
| Rust (`wasm64-unknown-unknown`) | `nightly-2026-12-05` + `rust-src` (`-Z build-std=core`) | rustc `61893d56…27b2f`, rust-src `c8135743…721e` |
| LLVM 23 (`wasi-sdk-34`) | `clang 23.1.0-wasi-sdk`, `LLD 23.1.0` | clang `19b9ef77…871c`, wasm-ld `f3f36480…3377` |
| Host tools (macOS arm64) | FreeBSD `config(8)` `600018`, `bmake` `20260704` | built locally from pinned repo |
| Binaryen | `version_133` (`binaryen-version_133-arm64-macos.tar.gz`) | `ad66da82…a4a8` |
| Reproducibility | `WITH_REPRODUCIBLE_BUILD=YES`, `WITH_REPRODUCIBLE_PATHS=YES`, `TZ=UTC`, `LC_ALL=C`, Rust `--remap-path-prefix` | `SOURCE_DATE_EPOCH=1796357280` |

### Candidate Kernel Artifacts & Isolated Checkpoints

Adopted reviewed MIT configuration replacements
(`conf/{DEFAULTS,options.wasm,UNKERNEL.hints}` staged to
`sys/wasm/conf/DEFAULTS`, `sys/conf/options.wasm`,
`sys/wasm/conf/UNKERNEL.hints`) and
`patches/0002-wasm-restore-vm_machdep-notice.patch` (restoring Andrew Turner's
2014 BSD-2-Clause notice in `sys/wasm/wasm/vm_machdep.c`, applied in sorted
`patches/*.patch` order matching `license/kclosure.py`). Clean builds from
independent working directories (`freebsd/kernel/out` and
`/private/tmp/fbsd-repro-adopted-out`) produced **bit-for-bit identical**
non-injection candidate artifacts (`cmp -s` exit 0):

| Build Mode / Checkpoint | Artifact | Size (bytes) | SHA-256 | Injection Sysctls |
| --- | --- | ---: | --- | --- |
| **Clean candidate (current, memory-pressure re-entrant reclaim fix `armuser_glue.c` `c4389fe1…`, debug-stripped via pinned `llvm-objcopy --strip-debug`, bound by `kernel-derivation/1` summary `9d2c7eb3…` to gated `0ff6c1b2…`)** | `out/kernel32.wasm` | 3,371,307 | `647cf699d3f660456edad5463ee96167155c00f2a73f8f183dbbaa16530eee5d` | **Compiled out** (9 RO counters only) |
| **Unstripped gated control (current build-only debug artifact, kernel gate 421 inputs / 1,160 files / 0 vetoes / 993 notices, summary `82f678c1…`)** | `out/kernel32.unstripped.wasm` | 18,146,498 | `0ff6c1b299471786b5383f7d56b4029f7af1685afd8598959eb015f7c2d99ee0` | **Compiled out** (9 RO counters only) |
| **Clean candidate `kernel64` (current build-only debug artifact, two-workdir reproducible)** | `out/kernel64.wasm` | 23,012,828 | `81925023d92420680fdd835881bfcb81e7d02b463fe0c89e2ea5367416e493ad` | **Compiled out** (9 RO counters only) |
| **Preserved pre-fix stripped control (used as `BEFORE` in `test_p1_mem_pressure_regression.mjs`)** | `vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/control/kernel32.stripped.wasm` | 3,367,416 | `5ca4d2bce30c3dbc36905f19872c52dfc6214dadb0d751f0fa2f810c91667473` | Compiled out (3 RO counters only) |
| **Preserved pre-fix unstripped control** | `vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/control/kernel32.unstripped.wasm` | 18,137,020 | `73869b6d3caf0681f884d920b8809ff35c02c177f5a4dc8d7c1c115208eb692e` | Compiled out (3 RO counters only) |
| **Preserved prior control candidate** (pre-strict-WASI fix, `rights_base=0`; denied `ENOTCAPABLE=76` on strict WASI hosts) | `vendor/freebsd-kernel-audit/0b48ba39-74c2fc1f/control/kernel64.wasm` | 22,998,777 | `0b48ba39b7cd9d064efd5fd23e62002a868d51cb43caa3e9c6ffe0fb95c41dec` | Compiled out |
| **Preserved prior control candidate** | `vendor/freebsd-kernel-audit/0b48ba39-74c2fc1f/control/kernel32.wasm` | 18,137,017 | `74c2fc1fd16cdae8b09242d2adb79a9de122c44e8c3b8b5d651e61c083a02c72` | Compiled out |
| **Separate EL0 test-inject kernel** (`FBSD_EL0_TEST_INJECT=1`, isolated `WORK`/`STAGE`/`OBJ`/`OUT`) | `out/el0-test/kernel64.wasm` | 23,001,431 | `04388039ea05b492621ed26ca51e78876d54abaab06ec458cc61dcb94f3ac726` | Opt-in test-only (`WASM_ARMUSER_TEST_INJECT`) |
| **Separate EL0 test-inject kernel** | `out/el0-test/kernel32.wasm` | 18,139,304 | `88cbbeecf48204d32b3c01fe6d6e3ffd4d3a75d2a72b11bf30b8333c29ebd614` | Opt-in test-only (rejected by `serve_candidate.mjs`) |
| `armuser-core` staticlib | `libarmuser_kernel_shim.a` | — | `f56622d1b6aa19a8e6f8a5600444d4be48d7845233f474abd6ddec4784f70549` | — |

- **Memory-pressure re-entrant reclaim fix (`clean_src/armuser_glue.c` `3b274a6d…`, RCA `out/p1/p1_mem_pressure_rca.md` `a4d027de…`, diff `out/p1/p1_mem_pressure_fix.diff` `0976919d…`):**
  - Under memory pressure, `armu_cpu_run() -> armu_embedder_calloc(32824) -> malloc(9)` bypassed `M_NORECLAIM` in UMA `keg_alloc_slab()` and entered `kmem_flat_alloc() -> vm_page_reclaim_contig_domain() -> pmap_remove_all()`, reclaiming and zeroing live user pages while `armu_cpu_run()` still held active `Layout`/`Near` pointers (causing `SIGSEGV`/`SIGABRT` on `5ca4d2bc…`).
  - Fixed by routing multi-page (`> PAGE_SIZE`) allocations directly to `kmem_malloc(round_page(total + 16), M_NOWAIT | M_ZERO | (wasm_armuser_running ? M_NORECLAIM : 0))` with a packed 512-entry live-slab table (`WASM_ARMU_LIVE_MAX=512`), a bounded 256-slot slab cache (`WASM_ARMU_CACHE_MAX=256`) drained via a `vm_lowmem` eventhandler and OOM recovery, safe reclaim outside `armu_cpu_run()` with TLB queue drain before retry, keeping `<= PAGE_SIZE` directly in `malloc(9)` (zero header overhead), and a loud `panic()` guard in `wasm_cpu_tlb_flush_range()` / `wasm_cpu_tlb_flush_all()` if called while `wasm_armuser_running` is true.
  - Added six read-only `machdep.armuser_*` observability sysctls (`armuser_live_highwater`, `armuser_live_full`, `armuser_cache_hits`, `armuser_cache_evicts`, `armuser_reclaim_ok`, `armuser_lowmem_drains`).
  - Tracked 5-trial regression (`test_p1_mem_pressure_regression.mjs` `8b2e2339…`, receipt `out/p1/p1_mem_pressure_regression_result.json` `0ab553f4…`):
    - The bug was reproduced **only at 40 to 64 MiB under fragmentation**; at **256 MiB**, the provided tmpfs pressure workload did not reproduce it before the fix (`5/5` pass on `5ca4d2bc…` as well as `7a7775e0…`, providing regression coverage rather than proof that the 256 MiB default was affected).
    - `interactive_52mib_uname30`: `0/5` before → **`5/5`** after (`live_hw=128`, 0 sigs)
    - `interactive_64mib_vi_uname`: `0/5` before → **`5/5`** after (`live_hw=128`, 0 sigs)
    - `minimal_40mib_uname30`: `0/5` before → **`5/5`** after (`live_hw=107`, 0 sigs)
    - `minimal_48mib_basic_flood`: `0/5` before → **`5/5`** after (`live_hw=107`, 0 sigs)
    - `interactive_256mib_low_free_exec` (204 MiB tmpfs fill + 10× `sh`/`uname`/`vi -e`): `5/5` before (`29.96–30.24 s`) → **`5/5`** after (`30.16–30.29 s`, `live_hw=131`, `live_full=0`, `cache_hits=442,096`, `cache_evicts=0`, `reclaim_ok=0`, `lowmem_drains=0`).
  - Test-only path coverage (`test_p1_mem_pressure_inject.mjs` `58cf35ab…`, receipt `out/p1/p1_mem_pressure_inject_result.json` `322b2fca…`) using isolated `FBSD_EL0_TEST_INJECT=1` build `out/el0-test/kernel32.wasm` (`b18529d9…`, all 7 test-inject sysctls verified absent from frozen release `647cf699…`):
    - `(a)` In-run `> PAGE_SIZE` `NORECLAIM` failure injection → outside-reclaim → TLB drain → resume: **PASS** (`1,503 ms`, `reclaim_ok=4`, 0 panics, 0 sigs, `UNAME30_OK=30`, `VI_RC=0`).
    - `(b)` Forced `EVENTHANDLER_INVOKE(vm_lowmem, 0)` drain followed by `vi -e` + `uname x 30`: **PASS** (`1,428 ms`, `lowmem_drains=4`, 0 panics, 0 sigs).
    - `(c)` Small cache cap (`machdep.armuser_cache_cap=4`) eviction: **PASS** (`1,446 ms`, `cache_evicts=5,265`, 0 panics, 0 sigs).
    - `(d)` Combined `(a)+(b)+(c)` in one boot: **PASS** (`1,461 ms`, `reclaim_ok=4`, `lowmem_drains=3`, `cache_evicts=5,250`, 0 panics, 0 sigs).
  - **P1.3 memory-floor bisection on `647cf699…`** (`test_p1_memory_floor.mjs` `13076514…`, receipt `out/p1/p1_memory_floor_result_647cf699.json` `647873e4…`, independently verified in `REVIEW.md` section 17, Node `v24.24.0` + HeadlessChrome `159`, 5+5 boots per workload including padded `accept-root-d8fed4582e45.tar` sigaltstack/mmap/COW/pthread diagnostics):
    - Minimal (`00deff6c…`, 5.58 MB initrd): **`40 MiB` (loader-bounded minimum; guest passes 20/20**, `avail=31.1 MiB`), **margin `80 MiB`** (20/20 PASS). At `36 MiB`, the host loader (`js/core/kernel.ts`, an unkernel-derived rule requiring 32 MiB free below the initrd) refuses pre-boot (`need at least 40 MiB`) rather than hitting a guest failure boundary. Host RSS does not track guest `memory_mib` down (Node p50 `186.8` @ 40 MiB vs `193.0 MiB` @ 256 MiB; Chrome p50 `1,310.4` vs `1,325.4 MiB`).
    - Interactive (`d6f9bc3e…`, 11.06 MB initrd): **`44 MiB` (loader-bounded minimum; guest passes 20/20** including `vi` + 5 MB UTF-8 flood, `avail=29.9 MiB`), **margin `80 MiB`** (20/20 PASS). At `40 MiB`, the host loader refuses pre-boot (`need at least 45 MiB`; its message overstates the 32 MiB-free rule by ~1 MiB, hence `45` vs `44`) rather than hitting a guest failure boundary. Host RSS does not track guest `memory_mib` down (Node p50 `210.3` @ 44 MiB vs `215.5 MiB` @ 256 MiB; Chrome p50 `1,219.3` vs `1,425.8 MiB`).
    - **`256 MiB` remains the shipped default.**
  - **P1.1 startup phase breakdown on `647cf699…`** (`test_p1_phase_breakdown.mjs`, receipt `out/p1/p1_phase_breakdown_647cf699.json` `dee837de…`, 70/70 runs PASS using `host_contract.json` launch defaults):
    - Node cold launch→prompt p50/p95: **`157.0 / 159.0 ms`** minimal (`read 1.4`, `verify 2.9`, `compile 3.1`, `inst 0.9`, `sysinit→init 34.7`, `init→prompt 26.8`, `launch_overhead 14.5`, `+72.2 ms` ESM/TS module import of `kernel.ts`), **`163.4 / 164.4 ms`** interactive; `first_cmd_echo` `16.7 / 13.5 ms`; `shutdown` `2,326 / 2,331 ms`.
    - Chromium cold `br` nav→prompt p50/p95: **`577.8 / 629.5 ms`** minimal (`3,565,731 B` wire; `nav→fetch 452.9`, `fetch_br 27.2`, `verify 3.9`, `compile 4.0`, `inst 0.8`, `sysinit→init 47.7`, `init_wait 6.9`, `init→prompt 24.1`; phase-sum gap `0.28% / 0.41%` ≤5%), **`564.3 / 631.2 ms`** interactive (`4,430,137 B` wire; `fetch_br 36.6`, phase-sum gap `0.26% / 0.37%`); cold `identity` `fetch` `11.3 / 16.1 ms` (`14.79 / 20.27 MB` wire); warm-cache `br` nav→prompt **`311.4 / 312.4 ms`** minimal, **`323.4 / 323.4 ms`** interactive; `first_cmd_echo` `47.1 / 42.7 ms`; `shutdown` `2,358 / 2,357 ms`.
  - **P1.3 10-minute & 30-minute mixed soaks on `647cf699…`** (`test_p1_soak_10m.mjs`, frozen interactive bundle, `sh`/`uname`/`vi -e`/pipeline/tmpfs write+readback + 1 MiB UTF-8 flood every 60 s, sampled every 30 s; interactive root has no `sysctl`/`vmstat`, so slab counters are read from the kernel clean-shutdown line):
    - Initial 10-minute run (`out/p1/p1_soak_10m_result_647cf699.json` `998eeacb…`): `80 MiB` **PASS** (`601.3 s`, `14,865` iters, `9` floods, `0` errors/signals/panics/OOMs, `live_hw=149`, `29.99M` cache hits, RSS `354.5 → 368.8 MiB`, drift `+14.42 MiB` ≤ `32 MiB`); `256 MiB` **FAILED** the pre-stated `32 MiB` `t=60s` drift criterion (`601.4 s`, `14,836` iters, `9` floods, `0` errors/signals/panics/OOMs, `live_hw=152`, `27.57M` cache hits; RSS stepped `224.1 → 336.9 MiB` as FreeBSD demand-faulted its `256 MiB` linear memory, then plateaued at `339.8–340.1 MiB`; note `80 MiB` absolute RSS `355–369 MiB` sat higher than `256 MiB`'s `340 MiB`, confirming host RSS does not scale with `memory_mib`).
    - Settling 30-minute `256 MiB` run (`out/p1/p1_soak_30m_256mib_647cf699.json` `ae9a9173…`) with pre-stated plateau criterion (`< 8 MiB` growth over the final 10 minutes `t=1200..1800 s`): **PASS** (`1,801.3 s`, `44,532` iters, `29` floods, `0` content errors/signals/panics/OOMs, `live_hw=152`, `live_full=0`, `82,146,895` cache hits, `cache_evicts=0`; host RSS plateaued at `359.3 → 359.7 MiB` over the final 10 minutes, **`+0.4 MiB` < `8 MiB`**).

- **Strict WASI preview 1 initrd rights fix (`clean_src/wasi.c`, compiled into `ceceb2c1…` / `73869b6d…`):**
  - `wasi_open_initrd()` now requests ONLY the minimal read/stat rights defined in pinned WASI SDK 34 `wasip1.h` (`__WASI_RIGHTS_FD_READ = 1ULL << 1`, `__WASI_RIGHTS_FD_FILESTAT_GET = 1ULL << 21` -> `fs_rights_base = 0x200002` / `2097154`, `fs_rights_inheriting = 0`), resolving the native strict-WASI host `WASI_ENOTCAPABLE (76)` blocker without weakening `js/core/wasi.ts`.
  - Fresh kernel closure + relink + re-lowering + `kernel-notices/1` audit (`vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/report-notices`, `test_kclosure.py` 0 failures): `421` inputs, `1,160` files, `0` vetoes, `993` verbatim notices (`c84b08f4…`), `1,045` `report_files`, `0` problems. Independently rerun by Codex (`/var/folders/43/p31kd069491_b11vsq9x67300000gn/T/al-fbsd-kernel-final-8mg5_42t`) with byte-identical `summary.json` (`b3bce2158f285cd75849aab78ecf1268a123fe8dc6f9759222b67b4fa5f80141`).
- **EL0 fault & OOM hardening (compiled into clean candidate `73869b6d…`):**
  - `armu_cpu_run()` `ARMU_ERR_NOMEM` (recoverable per pinned `armuser/include/armuser/cpu.h`) evicts `armuser`'s soft TLB/decoded-code cache, yields, and retries up to 2 times; persistent `ARMU_ERR_NOMEM` delivers process-level `SIGKILL` (`machdep.armuser_oom_kills`) without panicking the guest kernel.
  - Repeated unresolved `FETCH`/`READ`/`WRITE` faults (32 occurrences at identical `(code, addr, pc)` with `ev.ran == 0`) deliver process-level `SIGKILL` (`machdep.armuser_stuck_fault_kills`) without panicking the guest kernel or disrupting PID 1.
  - All writable `machdep.armuser_*_inject*` sysctls, state, and branches are gated behind `#ifdef WASM_ARMUSER_TEST_INJECT` (default OFF; `build.sh` fails closed if injection strings appear in candidate Wasm; `serve_candidate.mjs` and `make_candidate_manifest.mjs` explicitly reject test-inject kernels and non-candidate `build_mode`).
  - `build.sh` isolates `FBSD_EL0_TEST_INJECT=1` into distinct default `WORK` (`/private/tmp/freebsd-kernel-p0-el0-test`), mode-specific `STAGE` (`$WORK/src-staged-el0-test`), `OBJ` (`UNKERNEL_SLICE_EL0_TEST`), and `OUT` (`out/el0-test/`), preventing concurrent normal and test builds from racing on staged sources.

- **Linker and symbol checks (`kernel64.wasm` name section: 7,070 functions):**
  - `wasm-ld --fatal-warnings`: 0 warnings, 0 signature-mismatch stubs.
  - Forbidden `kw_*` / `a64.` symbols: **0**.
  - Exact 17 WebAssembly imports: `env.memory`, `unkernel.wasm_driver_console_size`,
    `unkernel.wasm_switch_to`, and 14 `wasi_snapshot_preview1.*` functions
    (`clock_time_get`, `fd_write`, `fd_read`, `poll_oneoff`, `sched_yield`,
    `args_sizes_get`, `args_get`, `fd_filestat_get`, `fd_close`,
    `fd_prestat_get`, `fd_prestat_dir_name`, `path_open`, `random_get`,
    `proc_exit`).
  - Exact 5 WebAssembly exports: `_start`, `__indirect_function_table`,
    `wasm_host_irqs`, `__heap_base`, `ret_from_fork`.

## Verification Results

All runs below executed the identical lowered reproducible `out/kernel32.wasm`
(`e49a4d95097d002280c5be5131c37ea8ac5181afbafdd330c00a48266da3f159`, except the
preserved Step A pre-EL0 checkpoint) on Node `v26.15.0` and standalone Headless
Chrome `159.0.0.0` (independent of `web/test/`).

### 1. Kernel-Only Boot (`mountroot>`) and Chromium Runner Negative Tests

| Runner | Command | Exit | Elapsed | Switches | Exit Result | Checks |
| --- | --- | ---: | ---: | ---: | --- | --- |
| Node | `node freebsd/kernel/run_node.mjs` | `0` | 225 ms | 34 | `stopped` (`mountroot_verified`) | **11/11 PASS** |
| Headless Chrome | `node freebsd/kernel/run_chromium.mjs` | `0` | 257 ms | 30 | `stopped` (`mountroot_verified`) | **11/11 PASS** |
| Chrome neg (early exit) | `CHROME_BIN=/usr/bin/false node freebsd/kernel/run_chromium.mjs` | `1` | 228 ms | — | rejected immediately on exit | **PASS** |
| Chrome neg (timeout) | `CHROME_BIN=/private/tmp/fbsd-repro-out-a/fake_hang.sh FBSD_CHROME_TIMEOUT_MS=500 node freebsd/kernel/run_chromium.mjs` | `1` | 713 ms | — | rejected at 500 ms + killed child | **PASS** |

### 2. Root Mount Checkpoint (`tarfs:/dev/md0`, Step A Pre-EL0 Baseline)

Preserved Step A checkpoint (`kernel32.wasm` `5245b016…0af65` + `probe-root.tar`
`f34784da…fe36`) proving real `md0` preload, `tarfs:/dev/md0` root mount, and
`/sbin/init` ELF handoff before `wasm_user_mode` EL0 execution was enabled:

- Node (`out/node_tarfs-mount_result.json`): **11/11 PASS**, 67 ms, 27 switches, expected stop `panic` code `253`.
- Headless Chrome (`out/chromium_tarfs-mount_result.json`): **11/11 PASS**, 30 ms, 27 switches, expected stop `panic` code `253`.

### 3. AArch64 EL0 Static Syscall Probe (`probe-el0`)

PID 1 static FreeBSD/arm64 ELF invoking `openat`, `write`, `getpid`, and
`reboot(RB_POWEROFF)` via real `svc #0` -> `syscallenter`/`syscallret`:

| Runner | Root Image (`sha256`) | Exit | Elapsed | Switches | Exit Result | Checks |
| --- | --- | ---: | ---: | ---: | --- | --- |
| Node | `probe-root.tar` (`f34784da…fe36`) | `0` | 2,250 ms | 405 | `halt` (`code: 0`) | **12/12 PASS** |
| Headless Chrome | `probe-root.tar` (`f34784da…fe36`) | `0` | 2,370 ms | 375 | `halt` (`code: 0`) | **12/12 PASS** |
| Node (dev control) | `/tmp/freebsd-root-p0/out/apple/probe-root.tar` (`54d53eb1…fc26`) | `0` | 2,259 ms | 402 | `halt` (`code: 0`) | **12/12 PASS** |

### 4. End-to-End Cross-Page Fault Smoke (`test_xpage/run_xpage_smoke.mjs`)

Assembles an AArch64 EL0 binary (`test_xpage/xpage_smoke.S`) into a `tarfs`
root (`cb36986b9bf0…`) that maps 2 anonymous pages, touches page 1 only, issues
an 8-byte unaligned load/store straddling the page 1/2 boundary (lazy-mapping
page 2), then `mprotect(PROT_NONE)` on page 2 and forks a child that executes
the same cross-page load (verifying `SIGSEGV` delivery via `wait4`):

- Command: `node freebsd/kernel/test_xpage/run_xpage_smoke.mjs`
- Result (`out/node_xpage_smoke_result.json`): **5/5 PASS**, exit `0`, 2,281 ms, 413 switches, `pid 13 (init) exited on signal 11`, `xpage-smoke: lazy-map=ok denied-second-page=SIGSEGV`, clean `halt` code `0`.

### 5. Stock FreeBSD Single-User Shell (`init -> sh -> uname -s/-m -> halt -p`)

Booted with `--cmdline "-s"`, sending `\n` at `/sbin/init`'s shell prompt,
running `echo UNAME_S=$(/usr/bin/uname -s); echo UNAME_M=$(/usr/bin/uname -m); /sbin/halt -p`,
and strictly gating on `no_guest_udf_fault: true` (zero `armuser: guest fault`
lines) and `clean_poweroff_halt: true` (`exit.kind === "halt" && exit.code === 0`):

| Runner | Root Image (`sha256`) | Linkage | Exit | Elapsed | Switches | UDF Faults | Exit Result | Checks |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| Node | Bootstrap `root-src.tar` (`00deff6c…a6f1`) | Static | `0` | 9,463 ms | 2,883 | **0** | `halt` (`code: 0`) | **15/15 PASS** |
| Headless Chrome | Bootstrap `root-src.tar` (`00deff6c…a6f1`) | Static | `0` | 9,594 ms | 2,755 | **0** | `halt` (`code: 0`) | **15/15 PASS** |
| Node (dev control) | Official 15.2 `root-official.tar` (`3b2b584d…fc3b`) | Dynamic (`ld-elf.so.1` + `libc.so.7`) | `0` | 9,542 ms | 2,581 | **0** | `halt` (`code: 0`) | **15/15 PASS** |
| Headless Chrome (dev control) | Official 15.2 `root-official.tar` (`3b2b584d…fc3b`) | Dynamic (`ld-elf.so.1` + `libc.so.7`) | `0` | 9,661 ms | 2,461 | **0** | `halt` (`code: 0`) | **15/15 PASS** |

## Standard Candidate Entry Commands & Scope

Host/guest Wasm ABI is documented in [HOST_ABI.md](HOST_ABI.md). Shipped
manifests: [candidate_manifest.json](candidate_manifest.json) (kernel-only) and
[candidate_manifest_stock.json](candidate_manifest_stock.json) (clean candidate
`74c2fc1f…02c72` + verified bootstrap stock root `00deff6c…a6f1`, generated and
self-verified by [make_candidate_manifest.mjs](make_candidate_manifest.mjs),
which fails closed when `--root-manifest` is explicitly supplied unless the
file exists and contains exactly one exact filename/hash match; gated
`release_compliance_gate: "fail_closed_not_passed"` and
`root_closure_gate: "root_closure_and_final_elf_binding_passed_nsh_pending"`):

- **Build reproducible clean candidate kernel (`74c2fc1f…02c72`):**
  ```sh
  freebsd/kernel/build.sh
  ```
- **Build asset-minimal NSH Terminal candidate (verifies pinned NSH CLI + `components/web.json` + `nsh-browser.wasm` + `nsh.js` + 30-file `browser/` loader tree + `LICENSE-APACHE`, explicitly binds `NSH_RUNTIME="$NSH_HOME/runtime"`, uses `mktemp` staging and atomic marked-directory update):**
  ```sh
  freebsd/kernel/build_nsh_candidate.sh
  ```
- **Standard Node candidate entry** (audits exact-`MIT` 34-file closure and candidate manifest/provenance/denylist **before** dynamically importing `js/core/kernel.ts`; supports `--smoke` and `--interactive` with TTY resize propagation and `try/finally` raw-mode restoration):
  ```sh
  node freebsd/kernel/run_candidate_node.mjs --manifest freebsd/kernel/candidate_manifest_stock.json --initrd /tmp/freebsd-root-p0/out/bootstrap/root-src.tar [--smoke | --interactive]
  ```
- **Standard Browser candidate entry** (serves production asset-minimal NSH Terminal from `out/nsh-candidate/` by default, explicit `204` on `/favicon.ico`, manifest + exact-`MIT` 34-file `/js/core/` allowlist):
  ```sh
  node freebsd/kernel/serve_candidate.mjs --manifest freebsd/kernel/candidate_manifest_stock.json --initrd /tmp/freebsd-root-p0/out/bootstrap/root-src.tar [--port 8731]
  ```

## Candidate Host Serving Guard & Negative Policy Tests

To separate the candidate browser/Node runtime from legacy `pnpm build` (which
copies GPL Linux `js/unkernel.wasm`) and legacy `freebsd/serve.ts` +
`freebsd/boot.json` (confined to explicit dev control):

- [host_allowlist.mjs](host_allowlist.mjs) pins the exact 34-file static
  transitive import closure of `js/core/kernel.ts`, rejects symlinks
  (`lstatSync`), verifies `realpathSync` containment, and enforces an **exact
  full SPDX `MIT` expression** (`hasExactMitSpdxHeader()` — rejecting mixed
  expressions such as `MIT OR GPL-2.0-only`, `MIT AND BSD-2-Clause`,
  `MIT WITH ...`, `MIT-0`, or secondary SPDX tags).
- [candidate_manifest.json](candidate_manifest.json) and
  [serve_candidate.mjs](serve_candidate.mjs) enforce expected candidate kernel
  SHA-256 + byte length (`74c2fc1f…02c72`, `18,137,017` B), project provenance
  alignment against [PIN.json](PIN.json), compiled Wasm import/export policy
  (17 exact allowed imports, 5 required exports), and an unconditional denylist
  of known legacy/dev-control hashes (`freebsd/boot.json` hashes, live
  `js/unkernel.wasm` if present, `root-official.tar`, and `el0-test` kernels)
  even if renamed or referenced by a custom manifest.
- [run_chromium.mjs](run_chromium.mjs) and [serve_candidate.mjs](serve_candidate.mjs)
  serve `/js/` exclusively through `resolveAuditedJsFile()` (no broad `/js/`
  subtree, no symlink passthrough, no `pnpm` dist, no `/freebsd/boot.json`).
- Automated test (`node freebsd/kernel/test_host_packaging.mjs`,
  `out/host_packaging_test_result.json`): **18/18 PASS** — verified exact-`MIT`
  34-file closure, manifest + provenance + Wasm import/export enforcement, `200`
  on candidate routes, explicit `204` on `/favicon.ico`, `403`/`404` on all 12
  legacy/dev/traversal paths, symlink rejection, rejection of 6 mutated
  mixed/non-MIT SPDX expressions on `js/core/kernel.ts`, rejection of
  wrong/forged/renamed legacy kernel and dev root hashes, rejection of
  `out/el0-test/kernel32.wasm` (`88cbbeec…`, both manually passed and via
  forged manifest), undeclared `--initrd` rejection, wrong provenance
  rejection, forbidden import policy rejection, refusal of
  `build_nsh_candidate.sh` to overwrite an existing unmarked caller directory
  (`FBSD_NSH_CANDIDATE_OUT`) while leaving caller files intact, and fail-closed
  `make_candidate_manifest.mjs --root-manifest` checks (missing file, unmatched
  filename, duplicate entry, and digest mismatch).
- **Compliance boundary:** Matching the HTTP host allowlist and candidate
  manifest is a development/candidate serving guard only and **does NOT
  constitute release-grade zero-GPL compliance**. The release compliance gate
  remains fail-closed (`"release_compliance_gate": "fail_closed_not_passed"`;
  root-only closure has 0 vetoes across both toolchains, while root
  final-binding and full NSH/package closure remain pending).

## Source-Built `terminal-page` NSH Terminal, Ctrl-C / Split UTF-8, Resize / `vi` & Node Candidate Verification

All stock-root runs below executed on the adopted clean non-injection candidate
kernel `74c2fc1fd16cdae8b09242d2adb79a9de122c44e8c3b8b5d651e61c083a02c72` +
bootstrap static `root-src.tar` (`00deff6c…a6f1`, `-s`) + source-built
`terminal-page` NSH 0.9.0 runtime (`9fa21afb…43079`, `nsh.a305d06137.wasm`):

- **Source-built `terminal-page` NSH packaging (`build_nsh_candidate.sh`):**
  Verified pinned source-built `nsh 0.9.0 / 24aaed6` CLI (`65af304e…`),
  `0001-web-terminal-page.patch` (`bcfe24db…`), `build/provenance.json`
  (`eee4d7ae…`), `nsh-browser.wasm` (`9fa21afb…43079`), `nsh.js` (`a122fbd2…`),
  30-file `browser/` loader tree (`2c9cbe40…`), `LICENSE-APACHE` (`ec75427a…`),
  and `terminal-page/gate/{summary.json,files.tsv}`, explicitly bound
  `NSH_RUNTIME` to the verified source-built runtime, packaged unmodified with
  zero post-hoc HTML edits (`syntaxes`, `math`, and `zstd` natively absent;
  `#nsh-app` `"data": {}`), and verified **108/108** deployable files
  (`8,255,040 B` incl. `.gz`/`.br` siblings) byte-identical to
  `terminal-page/gate/files.tsv` (`5f04af02…`, `nsh_tree_sha256 = b2103c48c966ae7e10359eb3a67b035fa285742d86e66ee8426c1eea02f0887c`).
- **Standard Node candidate entry (`run_candidate_node.mjs --manifest freebsd/kernel/candidate_manifest_stock.json --initrd ...`):**
  **12/12 PASS** (`9,742 ms`, 2,930 switches, `out/node_candidate_smoke_result.json`) —
  anchored output-only lines for `sh trap+kill SIGUSR1`, forked pipeline,
  `uname -s/-m`, 0 UDF faults, clean `halt` code 0.
- **Headless Chromium source-built `terminal-page` NSH Terminal (`test_nsh_candidate.mjs`):**
  **18/18 PASS** (`10,427 ms`, `out/chromium_nsh_candidate_result.json`) —
  strict `zero_http_errors_during_boot` (all 51 requests `< 400`, `/favicon.ico` -> `204`),
  0 omitted syntax/math fetches, anchored `TRAP_USR1_OK`, `PIPE_OK=PIPE_A+PIPE_B`,
  `UNAME_S=FreeBSD`, `UNAME_M=arm64`, 0 UDF faults, NSH UI `exited: halt (code 0)`.
- **Headless Chromium NSH UI interactive batch — Ctrl-C + split UTF-8 (`test_nsh_ui_batch.mjs`):**
  - Positive (`out/chromium_nsh_ui_batch_result.json`): **12/12 PASS** (`11,852 ms`,
    5 raw non-ASCII WASI chunks spanning `123 ms`):
    - Blocked `read blocked_var` stayed blocked before Ctrl-C (sentinel built
      via `printf "%s_%s=%s\n" UNEXPECTED READ "$?"` so tty echo never matches
      `/^UNEXPECTED_READ=/m`); actual CDP `Control+KeyC` echoed `^C`,
      interrupted `read`, preserved the shell (`^SHELL_AFTER_CTRLC_OK$`).
    - Multi-byte UTF-8 (`中文` + `😀`) split across 5 separate non-ASCII WASI
      writes spaced beyond `OUTPUT_BATCH_MS = 4 ms` decoded intact in NSH's
      rendered DOM (`UTF8_SPLIT=中文 😀`, 0 `\uFFFD`).
    - Clean `/sbin/halt -p` -> NSH UI `exited: halt (code 0)`, 0 HTTP errors,
      0 omitted asset fetches, 0 page/console errors.
  - Negative (`node freebsd/kernel/test_nsh_ui_batch.mjs --omit-ctrl-c`,
    `out/chromium_nsh_ui_omit_ctrlc_neg_result.json`): **PASS** — omitting
    Ctrl-C leaves `read blocked_var` blocked for 1,000 ms without returning to
    `# ` or printing `UNEXPECTED_READ=`.
- **Headless Chromium NSH UI resize (`stty size`) + `vi` save/readback (`test_nsh_dev_ui.mjs`, separate dev-only `root-dev.tar` `e86f75fb…495b`):**
  - Result (`out/chromium_nsh_dev_ui_result.json`): **13/13 PASS** (`11,864 ms`,
    51 HTTP requests, 0 HTTP errors, 0 omitted syntax/math fetches, 0 UDF
    faults, NSH UI `exited: halt (code 0)`).
  - **Resize:** Initial viewport `1280x657` reported `/bin/stty size` = `34 160`.
    Real CDP viewport resize (`Emulation.setDeviceMetricsOverride` to `800x480`)
    fired NSH `<Terminal>` `onResize` -> `freebsd.resize` -> `Kernel.setConsoleSize()`
    -> guest `/bin/stty size` updated to `24 99`.
  - **`vi` save/readback & diagnosis of initial-character loss:** Raw WASI
    `fd_read` tracing proved NSH -> guest key delivery is lossless (`KeyI`
    delivered exact `0x69` `'i'`, `Input.insertText` delivered exact UTF-8,
    `Escape` delivered `0x1b`). Because dev-only `root-dev.tar` lacks
    `/var/tmp/vi.recover` and locale/iconv tables, FreeBSD `nvi` emitted two
    startup warnings (`Input encoding conversion not supported` and
    `Error: /var/tmp/vi.recover/: No such file or directory`) and paused at
    `Press any key to continue: `. Sending `i` directly without dismissing that
    prompt consumed `i` as the continue key and left `nvi` in Normal mode (so a
    subsequent `A` in `AlKernel vi line` acted as vi's `A` Append command,
    saving `lKernel vi line`). Explicitly dismissing `Press any key to continue:`
    with a real `Enter` key before `KeyI`, typing `AlKernel vi line`, `Escape`,
    `:wq`, `Enter` exited `0` (`^VI_EXIT=0$`) and read back exact anchored
    `^VI_READBACK=AlKernel vi line$`. Both `root-dev.tar` gaps are recorded in
    `vi_dev_root_gaps` and `root-dev.tar` remains strictly separate from stock
    candidate manifests.

## Separate Guest Acceptance Suite (`sigaltstack`, `mmap`/COW, `pthread`, EL0 OOM/Fault)

[test_guest_accept/run_guest_accept.mjs](test_guest_accept/run_guest_accept.mjs)
builds [guest_accept.c](test_guest_accept/guest_accept.c) (static FreeBSD 15.2
arm64 ELF linked against `libthr.a` + `libc.a`) into a fresh `mkdtemp`-owned
workspace (strictly separate from release candidate roots; preserves
hash-identified `init-<sha>.elf` and `accept-root-<sha>.tar` and writes
hash-tagged reports for independent revalidation) and runs on **both Node and
Headless Chromium**:

| Mode | Kernel (`sha256`) | Test Root (`sha256`) | Host | Elapsed | Switches | Checks |
| --- | --- | --- | --- | ---: | ---: | --- |
| `candidate` (T1–T3 + `ACCEPT_EL0_INJECT_COMPILED_OUT=PASS`) | Stripped `5ca4d2bc…7473` | `accept-root-d8fed4582e45.tar` (`d8fed458…`, `init-cdaf32bf70f2.elf` `cdaf32bf…`) | Node `v24.24.0` | 2,353 ms | 734 | **10/10 PASS** |
| `candidate` (T1–T3 + `ACCEPT_EL0_INJECT_COMPILED_OUT=PASS`) | Stripped `5ca4d2bc…7473` | `accept-root-d8fed4582e45.tar` (`d8fed458…`, `init-cdaf32bf70f2.elf` `cdaf32bf…`) | Headless Chrome `159` | 2,389 ms | 728 | **10/10 PASS** |
| `candidate` (prior control) | Clean `74c2fc1f…02c72` | `accept-root-e6fe947ae617.tar` (`e6fe947a…`) | Node `v26.15.0` | 2,319 ms | 746 | **10/10 PASS** |
| `candidate` (prior control) | Clean `74c2fc1f…02c72` | `accept-root-e6fe947ae617.tar` (`e6fe947a…`) | Headless Chrome `159` | 2,445 ms | 736 | **10/10 PASS** |
| `el0-test` (T1–T6 incl. recoverable OOM, OOM `SIGKILL`, 32x stuck-fault `SIGKILL`) | Separate `88cbbeec…d614` | `accept-root-dc426284665a.tar` (`dc426284…`) | Node `v26.15.0` | 2,330 ms | 752 | **12/12 PASS** |
| `el0-test` (T1–T6 incl. recoverable OOM, OOM `SIGKILL`, 32x stuck-fault `SIGKILL`) | Separate `88cbbeec…d614` | `accept-root-dc426284665a.tar` (`dc426284…`) | Headless Chrome `159` | 2,460 ms | 722 | **12/12 PASS** |

For the `5ca4d2bc…` runs, the scratch sysroot was extracted from pinned
`vendor/freebsd-root/15.2.0/base.txz` (`3728bedd87e5eb2d5c8c9c050603d4b1c1ba2407412f65c2a3334415f0a022c5`,
matching `vendor/freebsd-root/15.2.0/MANIFEST`), and `ELFCOMPRESS_ZLIB`
`.debug_*` sections were stripped from scratch `usr/lib/*.{o,a}` using pinned
`wasi-sdk-34/bin/llvm-objcopy --strip-debug` (`6c92fcd8…`) so `wasi-sdk-34/bin/ld.lld`
(built without zlib) links cleanly. Receipts:
`out/node_guest_accept_candidate_5ca4d2bce30c_d8fed4582e45.json` (`3bb68c64…`)
and `out/chromium_guest_accept_candidate_5ca4d2bce30c_d8fed4582e45.json`
(`64322bea…`); independently verified by booting `accept-root-d8fed4582e45.tar`
against the shipped bundle `js/core` + `kernel32.wasm` (`5ca4d2bc…`, all 6
`ACCEPT` markers pass, `halt/0`, zero guest faults; `REVIEW.md` section 12).

## Isolated Release-Candidate Package (`out/release-candidate/`)

[build_release_candidate.mjs](build_release_candidate.mjs) assembles a
self-contained minimal static quick-shell distribution bundle in
`freebsd/kernel/out/release-candidate/` using an explicit file allowlist (**2,318**
shipped files, zero symlinks, no `PLAN.md`, no GPL-headered `HOST_ABI.md`, no
legacy GPL source/docs, no `freebsd/boot.json` / `serve.ts` / `pnpm` dist /
`el0-test` / `root-dev.tar` / `root-official.tar`, no `node_modules` /
build-time SBOM validator tooling, no syntax/math/zstd assets), staged via
`mktemp` + `.fbsd-release-candidate-owned` + atomic swap:

- **Shipped runtime, artifacts & delivered MIT typed host contract:**
  `kernel32.wasm` (`73869b6d…692e`), `initrd.tar` (`00deff6c…a6f1`),
  self-contained `manifest.json` (`79e57ccc…`) + `PIN.json` (`95e02dcc…`,
  byte-identical to checked-in trusted source `freebsd/kernel/PIN.json`),
  versioned MIT typed host contract `host_contract.json` (`897a988f…`, schema
  `al-kernel.freebsd-wasm.host-contract.v1`, v1.0.0, profile
  `freebsd-wasm-up-quick-shell`) + `bin/host_contract.mjs` (`f4bbbf5b…`,
  decoding actual Wasm binary sections, declaring `cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0"`
  to eliminate the `vfs_mountroot_conf0` vs `g_md_init` boot-order race,
  distinguishing guest-visible `preopen_dir: "/"` with
  `host_os_root_mapped: false` and `backing_model: "isolated_readonly_dir_or_virtual_single_file_mount"`
  from host `initrd.tar`, declaring minimal WASI initrd rights
  `FD_READ|FD_FILESTAT_GET` (`0x200002`, `inheriting: 0x0`), advertising tested
  `256 MiB` profile separately from module minimum `16` pages without unmeasured
  bounds, specifying named `prev`/`next`/`is_new`/`prev_dead` + `resumed_from` +
  `prev_dead_disposal` + `proc_exit_prevents_resumption` lifecycle and generic
  stackful continuation vs JSPI adapter boundary, and executing a live JSPI +
  `i64` round-trip probe separately from host-service import verification),
  exact 34-file MIT `js/core/*.ts` closure, 108-file source-built `terminal-page`
  `nsh/` site (`nsh_tree_sha256 = b2103c48c966ae7e10359eb3a67b035fa285742d86e66ee8426c1eea02f0887c`,
  shipped `nsh/nsh.a305d06137.wasm` `a305d061…`, 108/108 byte-identical to
  `terminal-page/gate-2026-12-22/files.tsv`), and standalone
  `bin/{host_allowlist.mjs,host_contract.mjs,verify_bundle.mjs,run_node.mjs,serve_browser.mjs,smoke_browser.mjs}`
  with zero parent-repo references.
- **Bundled verbatim licenses & notices:**
  - 12 core verbatim files under `LICENSES/` (FreeBSD 16 & 15.2 `COPYRIGHT`,
    `armuser` `LICENSE` + `THIRD-PARTY-NOTICES`, ConcurrencyKit `LICENSE`, Rust
    `Apache-2.0`, `MIT`, `LLVM-exception`, `compiler-builtins/LICENSE.txt`,
    `COPYRIGHT-library.html`, NSH `LICENSE-APACHE` `ec75427a…`, and
    `ALMANACK-MIT.txt`)
  - **993 verbatim FreeBSD/Wasm kernel source, SPDX template, and shipped notices**
    under `LICENSES/kernel-notices/**` (`notices_tree_sha256 = c84b08f4f8aada07c823314c9b5eddf422e3e478da57dafb3c7976afb02f0667`,
    copied byte-for-byte from `kernel-notices/1`, explicitly including
    `LICENSES/kernel-notices/files/sys/kern/kern_ntptime.c` University of
    Delaware permission/disclaimer and `LICENSES/kernel-notices/files/sys/kern/subr_rman.c`
    Massachusetts Institute of Technology / M.I.T. warranty disclaimer)
  - **868 verbatim FreeBSD root source & license notices** under
    `LICENSES/root-notices/**` (`notices_tree_sha256 = 3e960284bfea1e059624d65c1d354981a30f6758b21cede759374d6a9126f908`,
    copied byte-for-byte from `root-notices/1`, explicitly including
    `LICENSES/root-notices/files/contrib/gdtoa/dtoa.c` carrying
    `Copyright (C) 1998, 1999 by Lucent Technologies` + permission/warranty)
  - **290 verbatim NSH transitive package notice files** across all 146 audited
    Rust/std/compile-time packages under `LICENSES/nsh-notices/**`
    (`notices_tree_sha256 = 2d7a9a18e8c99304488b9095a03dc56cd62fce3f37c059849af5fc4775804cc9`)
  - Consolidated `NOTICES.txt` (`49f1c321…`).
- **Official-schema-validated SBOMs:** `sbom/spdx-2.3.json` (`05b01031…`,
  SPDX 2.3.1 JSON, 2,318 file entries + 6 packages, valid against pinned
  official `spdx-2.3.schema.json` `4126dc29…` via checked-in
  `tools/sbom-validator/` Ajv + `spdx-expression-parse@4.0.0`, lockfile
  `38177f86…`) and `sbom/cyclonedx-1.5.json` (`67084f9e…`, CycloneDX 1.5 JSON,
  2,323 components, valid against pinned official `bom-1.5.schema.json`
  `067f7824…`), covering all 66 compressed `.gz`/`.br` assets plus
  `distribution_allowlist.json` (`d9a49106…`). All component and root-bundle
  SPDX expressions are **derived dynamically** from the bound gate reports
  (**zero `NOASSERTION`** on any package or file):
  - `freebsd-wasm-kernel`: `(Apache-2.0 OR MIT) AND Apache-2.0 WITH LLVM-exception AND BSD-2-Clause AND BSD-3-Clause AND BSD-4-Clause AND Beerware AND HPND AND ISC AND LicenseRef-public-domain AND MIT AND MIT-CMU AND RSA-MD`
  - `freebsd-15.2-stock-root`: `(Apache-2.0 WITH LLVM-exception OR MIT) AND 0BSD AND Apache-2.0 WITH LLVM-exception AND BSD-1-Clause AND BSD-2-Clause AND BSD-3-Clause AND BSD-4-Clause AND HPND AND ISC AND LicenseRef-BSD-4.3TAHOE AND LicenseRef-public-domain AND MIT AND MIT-CMU AND RSA-MD`
  - `nsh-web-minimal`: `Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND BSD-3-Clause AND MIT AND Unicode-3.0 AND Zlib`
  - `armuser-core` & `unkernel-js-core-host`: `MIT`
  - `freebsd-wasm-release-candidate` (root bundle): `(Apache-2.0 OR MIT) AND (Apache-2.0 WITH LLVM-exception OR MIT) AND 0BSD AND Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND BSD-1-Clause AND BSD-2-Clause AND BSD-3-Clause AND BSD-4-Clause AND Beerware AND HPND AND ISC AND LicenseRef-BSD-4.3TAHOE AND LicenseRef-public-domain AND MIT AND MIT-CMU AND RSA-MD AND Unicode-3.0 AND Zlib`
- **Fail-closed aggregate release gate ([release_gate.mjs](release_gate.mjs),
  `gates/aggregate_gate_report.json` `0f882199…`):** Anchored to the checked-in
  trusted source [PIN.json](PIN.json) (`95e02dcc…`, never deriving expected pins
  from `bundleDir/PIN.json` or arbitrary caller reports), enforces byte-identical
  `bundleDir/PIN.json == trusted PIN.json`, requires exact reviewed `summary.json`
  SHA-256 pins for kernel (`b3bce215…`), root (`minimal` `14ea3001…` /
  `interactive` `51b7e4fe…`), and NSH (`2b59166f…` + `files.tsv` `5f04af02…`),
  validates `summary.report_files` 1:1 on disk across all three component gates,
  verifies `LICENSES/kernel-notices/**` (993), `LICENSES/root-notices/**` (868),
  and `LICENSES/nsh-notices/**` (290) byte-for-byte, validates `host_contract.json`
  against actual `kernel32.wasm` binary sections and operational fields, blocks
  GPL-headered `HOST_ABI.md`, and enforces separate strict allowlists (NSH-only
  `Unicode-3.0`/`Zlib`/`CC0-1.0` rejected in kernel/root):
  - **PASS locally (7/7, `release_approved: true`, CLI exit `0` — awaiting
    independent reviewer sign-off on frozen bundle & trusted-source PIN fix):**
    1. `bundle_allowlist_and_hygiene` (2,318 allowlisted files, 0 symlinks/forbidden)
    2. `host_closure_and_wasm_policy` (34 exact-MIT files, `bundle_pin_matches_trusted_source: true`, verified MIT `host_contract.json` `897a988f…`)
    3. `bundled_licenses_and_notices` (12 core verbatim licenses + `NOTICES.txt`)
    4. `sbom_spdx_and_cyclonedx` (2,318 SPDX files, 2,323 CycloneDX components, 66 compressed assets, official Ajv schemas valid, 0 `NOASSERTION`)
    5. `independent_kernel_gate` (`vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/report-notices`, `summary.json` `b3bce215…`, `ceceb2c1…` -> `73869b6d…`, 421 inputs, 1,160 files, 0 vetoes, `kernel-notices/1`, `problems: []`, 993/993 notices, 1,045/1,045 `report_files`)
    6. `independent_root_gate` (`/tmp/freebsd-root-p0/out/bootstrap/closure`, `summary.json` `14ea3001…`, `pinned_profile: "minimal"`, `00deff6c…`, `root-notices/1`, `problems: []`, 868/868 notices, 878/878 `report_files`, typed `root-tar.files` SHA-256 verified, 0 vetoes, 0 unresolved inputs, 0 tar problems)
    7. `independent_nsh_gate` (`vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-22`, `summary.json` `2b59166f…`, `files.tsv` `5f04af02…`, `nsh-gate-report/1`, `terminal-page`, runtime `9fa21afb…43079`, 108/108 reproduced files, 146 packages, 290/290 notices, 0 vetoes).
- **Delivered MIT typed host contract & strict-WASI verification
  (`node freebsd/kernel/test_host_contract.mjs`, `out/host_contract_test_result.json`):**
  **21/21 PASS** on both **Node v24.24.0** and **Node v26.15.0** — validates all
  binary sections, operational contract fields, `preopen_dir` isolation
  (`host_os_root_mapped: false`, `backing_model`), and minimal WASI initrd rights
  (`0x200002` / `0x0`), runs a live 54-byte Wasm JSPI + `i64` round-trip probe
  (`jspi_roundtrip_ok: true`), strictly separates unverified host services from
  verified host services, rejects all binary/operational/rights/isolation
  negative mutations and stale `74c2fc1f…` kernel gate reuse, AND runs real
  strict-WASI preview 1 capability-enforcing boots:
  - Positive (`73869b6d…`): both `path_open("initrd")` calls request exact
    `0x200002`/`0x0`, `0` denials, `HC_UNAME=FreeBSD/arm64`, clean `halt` code `0`
    (`9,592 ms` Node 26; `~9.58 s` Node 24).
  - Negatives: preserved control kernel `74c2fc1f…` (`rights_base=0x0`) denied
    `fd_filestat_get` (`WASI_ENOTCAPABLE=76`) -> `mountroot>`; omitted all rights
    (`0n`) denied `fd_filestat_get` (`76`) -> `mountroot>`; omitted `FD_READ`
    (`1n<<21n`) denied `fd_read` (`76`) -> `mountroot>`; excess `FD_WRITE` and
    nonzero inheriting right immediately refused at `path_open` (`76`) -> `mountroot>`.
  - Boot-order race diagnosis preserved (`out/host_contract_test_result.2026-12-22-mountroot-race.json`):
    an earlier `cmdline: "-s"` Node 24 run opened initrd cleanly (`0x200002`, `0`
    denials) and created `md0` but timed out at `mountroot>` because
    `sys/kern/vfs_mountroot.c:1079` (`vfs_mountroot_conf0`) reads `rootdevnames[0]`
    before `vfs_mountroot_wait()`, racing GEOM's `g_event` thread
    (`sys/dev/md/md.c:2112` `g_md_init`). Setting `cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0"`
    populates `kenv` synchronously before `mi_startup` and eliminates the race
    without changing kernel bytes.
- **Automated package, trusted-PIN/coherent-omission/kernel-notices/root-notices/GPL/tar/SBOM
  negatives & standalone cold smokes (`node freebsd/kernel/test_release_candidate.mjs`,
  `out/release_candidate_test_result.json`):** **31/31 PASS** (`156.3 s`) —
  live 7/7 aggregate gate exit `0`, verbatim `University of Delaware`
  (`sys/kern/kern_ntptime.c`), `Massachusetts Institute of Technology` /
  `M.I.T. DISCLAIMS` (`sys/kern/subr_rman.c`), and `Lucent Technologies`
  (`contrib/gdtoa/dtoa.c`) notice checks, coherent kernel/root/NSH notice
  omission + repinned `bundleDir/PIN.json` attacks all rejected against checked-in
  trusted `PIN.json`, all 6 `kernel-notices/1` & `report_files` negatives
  rejected, all `root-notices/1` & `nsh-gate-report/1` & SPDX/SBOM/tar/GPL
  negatives rejected, plus truly isolated cold smokes after copying
  `out/release-candidate/` outside the repo:
  - Standalone Node (`bin/run_node.mjs --smoke`): **9/9 PASS** (`9,476 ms` Node 26; `10,012 ms` Node 24.24.0; `halt` code 0)
  - Standalone Headless Chromium NSH (`bin/smoke_browser.mjs`): **8/8 PASS** (`10,396 ms`, 51 HTTP requests, 0 errors, `exited: halt (code 0)`)
  - Tracked interactive UI (`node freebsd/kernel/test_nsh_dev_ui.mjs --profile interactive --report out/chromium_nsh_interactive_ui_result.json`, `73869b6d…` + licensed interactive root `d6f9bc3e…`): **15/15 PASS** (mounts `/tmp` + `/var/tmp`, asserts sticky `/var/tmp/vi.recover` `RECDIR=0`, explicitly discloses static iconv/C-locale & `user id 0 not found` warnings).

## Formal Cold Performance Baseline, 2026-12-22

Both independently approved profiles complete **20 Node + 20 Chromium runs**
with zero failures each: 80 fresh process/profile samples in total. The host is
an arm64 macOS VM with five CPUs and 12 GiB RAM; Node is 24.24.0 and Chromium
is 159. Both use one guest CPU, 256 MiB, interpreter mode, and the delivered
contract command line `-s vfs.root.mountfrom=tarfs:/dev/md0`.

| Metric (p50 / p95) | Minimal root | Interactive root |
| --- | --- | --- |
| Node process launch to usable prompt (ms) | 235.85 / 248.72 | 288.07 / 375.18 |
| Chromium navigation to usable prompt (ms) | 809.50 / 1,061.20 | 845.70 / 1,279.60 |
| Page/NSH startup before kernel fetch (ms) | 617.70 / 867.70 | 636.40 / 941.80 |
| Node kernel compile (ms) | 4.96 / 5.55 | 5.61 / 19.59 |
| Chromium kernel compile (ms) | 5.10 / 7.30 | 5.10 / 6.40 |
| Node OS peak RSS (MiB) | 222.50 / 224.27 | 241.00 / 242.80 |
| Chromium sampled process-group RSS (MiB) | 1,058.77 / 1,079.98 | 1,082.50 / 1,097.78 |
| Node input to guest echo (ms) | 0.21 / 19.55 | 0.39 / 19.83 |
| Chromium input to guest fd_write (ms) | 11.60 / 20.00 | 11.70 / 20.60 |
| Chromium input to DOM + rAF (ms) | 26.30 / 38.70 | 26.30 / 37.00 |

Browser wire bytes before the observed first prompt are 29,557,294 and 35,035,695,
respectively. Node records logical input size (kernel, root and audited SDK
sources once), not physical disk I/O or a network download counter.

Reproduction and interpretation:

- Run `bench_baseline.mjs --accepted-runtime --node-runs 20 --browser-runs 20`
  with `--bundle out/release-candidate` or `--bundle out/release-candidate-interactive`.
  Use Node 24 and a distinct `--out` for each profile.
- Raw samples and phase details are in `out/perf_baseline_minimal_accepted.json`
  and `out/perf_baseline_interactive_accepted.json`; both execution exits are zero.
  `out/independent_formal_perf_review.json` independently recomputes all reported
  quantiles, means and counts and verifies all recorded input identities.
- Both complete bundle trees and the PIN, gate, builder and benchmark source
  hashes are unchanged across the measurements. Kernel `73869b6d…`, roots
  `00deff6c…` / `d6f9bc3e…`, NSH tree `b2103c48…`, and shipped NSH Wasm
  `a305d061…` identify the tested runtime artifacts.
- Cold means fresh process/browser profile. This is localhost HTTP on a shared
  VM with a warm OS file cache, not a WAN, cold disk, iPhone or Android result.
  The two profiles run serially; this is a descriptive baseline, not a randomized
  experiment establishing causal root-size effects or parity with unkernel.
- The page/NSH interval includes all work before kernel fetch; it is not an
  isolated NSH compile time. Phase quantiles must not be added as a total.
- Browser RSS is sampled every 100 ms and summed across its process group;
  shared pages may be counted repeatedly. It is neither unique physical memory
  nor an OS high-water mark. JS heap values are snapshots. DOM/rAF is a render
  proxy, not a measurement of physical display latency.
- Candidate binding manifests retain `fail_closed_not_passed`; the independent
  aggregate gate is the approval authority and passes. This legacy metadata
  discrepancy must be resolved in final release promotion, before calling the
  final distribution complete. It does not change the measured runtime bytes.

The measured next questions were transport size, page startup and memory limits.
Wasm section analysis (`out/p1/p1_size_compression_analysis.json`, tracked
generator `p1_strip_debug.mjs`) revealed that **81.433% (`14,769,604` B)** of
`73869b6d…` was unstripped DWARF `.debug_*` custom sections.

## Formal Cold Performance — Debug-Stripped Kernel (`5ca4d2bc…`), 2026-12-22

Stripping `.debug_*` with pinned `wasi-sdk-34` `llvm-objcopy --strip-debug`
(`6c92fcd8…`) reduces `kernel32.wasm` from `18,137,020` B to **`3,367,416` B**
(`5ca4d2bc…`) with all 14 non-DWARF sections byte-identical, bound to gated
`73869b6d…` by `kernel-derivation/1` (`license/kderive.py`, 16/16 tests, summary
`35af1ef4…`, pinned in `PIN.json` `2ff99c1d…`). Input manifests and
`host_allowlist.mjs` now emit `release_compliance_gate: "not_evaluated_here_see_gates_aggregate_gate_report"`,
resolving the legacy metadata discrepancy while leaving
`gates/aggregate_gate_report.json` (`approved`) as the sole verdict.

Both stripped distributions pass 32/32 package checks (including 4 derivation
negatives), 7/7 aggregate gates, 21/21 host contract, 12/12 x2 NSH UI, 15/15 x2
interactive `vi`, and formal 20+20 runs on byte-identical copies of
`out/release-candidate` and `out/release-candidate-interactive` (80/80 runs,
0 failures; reports in `vendor/kernel-review/p1-2026-12-22/applied-results/perf-{min,int}.json`):

| Metric (p50 / p95) | Minimal (`73869b6d…` → `5ca4d2bc…`) | Interactive (`73869b6d…` → `5ca4d2bc…`) |
| --- | --- | --- |
| Browser bytes before first prompt | `29,557,294` → **`14,787,716` (−50.0%)** | `35,035,695` → **`20,266,117` (−42.2%)** |
| Chromium navigation to prompt (ms) | `809.5 / 1,061.2` → **`610.1 / 723.1`** (−25% / −32%) | `845.7 / 1,279.6` → **`601.2 / 683.6`** (−29% / −47%) |
| Node launch to prompt (ms) | `235.9 / 248.7` → **`219.9 / 229.7`** (−7% / −8%) | `288.1 / 375.2` → **`227.6 / 237.6`** (−21% / −37%) |
| Node OS peak RSS p50 (MiB) | `222.5` → **`194.2` (−12.7%)** | `241.0` → **`213.1` (−11.6%)** |
| Node input to echo p95 (ms) | `19.6` → `19.7` | `19.8` → `19.9` |
| Chromium input to DOM + rAF p95 (ms) | `38.7` → `40.3` | `37.0` → `43.4` |

- **P1 transport target (≥30% fewer bytes before first prompt):** **Met** on both
  profiles uncompressed (−50.0% / −42.2%). Offline deterministic `node:zlib`
  Brotli-11 yields **projected** 3-blob totals (`kernel32.stripped.wasm`
  `893 KiB` + `initrd.tar` + `nsh.wasm`) of `2.94 MB` (minimal) / `3.65 MB`
  (interactive) — projected offline sizes, not measured HTTP wire bytes.
- **Direct `5ca4d2bc…` guest diagnostic verification (`sigaltstack`, `mmap`/COW, threads):**
  Rebuilt the static arm64 diagnostic root (`init-cdaf32bf70f2.elf`
  `cdaf32bf70f25ac65de7a2a67fe58b415ffe8c2c6224c115f42eaeb67f2a80d5`,
  `accept-root-d8fed4582e45.tar`
  `d8fed4582e45aa24d9a916c69431de673f685bc8a01d731e41abcde193d59db8`) from a
  scratch sysroot extracted from pinned `vendor/freebsd-root/15.2.0/base.txz`
  (`3728bedd…`, matching `MANIFEST`) with `ELFCOMPRESS_ZLIB` `.debug_*`
  stripped from scratch `usr/lib/*.{o,a}` via pinned
  `wasi-sdk-34/bin/llvm-objcopy --strip-debug` (`6c92fcd8…`). Both Node
  `v24.24.0` (`2,353 ms`, `out/node_guest_accept_candidate_5ca4d2bce30c_d8fed4582e45.json`,
  `3bb68c64…`) and HeadlessChrome `159` (`2,389 ms`,
  `out/chromium_guest_accept_candidate_5ca4d2bce30c_d8fed4582e45.json`,
  `64322bea…`) pass **10/10** directly on `5ca4d2bc…` (`halt/0`, 0 UDF faults),
  independently verified against the shipped bundle `js/core` + `5ca4d2bc…`
  (`REVIEW.md` section 12).
- **Init-driven clean poweroff (`out/p1/p1_usr2_poweroff_verification.json`):**
  - Pre-switch empirical check discovered that in FreeBSD single-user mode
    (`-s`), bare `kill -USR2 1` transitions `sbin/init` directly from
    `single_user()` → `death_single()` → `reboot(RB_HALT | RB_POWEROFF)`
    without sending `SIGTERM` to background processes.
  - Packaged runners and UI/contract tests now use POSIX `/bin/sh` built-ins
    `trap "" TERM; kill -TERM -1; wait; kill -USR2 1`, delivering `SIGTERM`
    (verified on a background tmpfs holder), syncing buffers (`All buffers
    synced.` + `Uptime:` flushed cleanly), and cutting shutdown latency from
    **~9.3 s** (`/sbin/halt -p`) to **1.4–2.5 s** (Node smokes `2.50–2.58 s`
    total / `2.30–2.38 s` shutdown; Chromium smokes `3.44–3.63 s` total /
    `2.42–2.47 s` shutdown; interactive `vi` `1.38 s` shutdown).
  - *Caveat (non-blocking for current single-user roots):* `wait` only reaps
    direct children of the shell, so non-child processes receive `SIGTERM` with
    no grace period; add a bounded grace period or `rc.shutdown` before any
    root ships background daemons.
- **HTTP `br`/`gzip` transport compression (`bin/serve_browser.mjs`, `test_http_compression.mjs`, `out/p1/p1_http_compression_result.json`):**
  - `createBundleServer()` negotiates `br` / `gzip` / `identity` via
    `Accept-Encoding` (`Vary: Accept-Encoding`), serves audited `nsh/**/*.{br,gz}`
    siblings verbatim, and precompresses `/kernel32.wasm` and `/initrd.tar`
    (`br` q=6 / `gzip` l=6) before `listen()` (eliminating the ~170 ms
    first-request sync stall). Both `build_release_candidate.mjs` and
    `release_gate.mjs` decompress every `nsh/**/*.{br,gz}` sibling and require
    byte-exact equality with its raw sibling (`nsh_compressed_sibling_mismatch`
    on mismatch). Decoded-byte SHA-256 integrity remains enforced by the browser
    SDK after decoding.
  - Real Chromium wire bytes before first usable prompt drop from `14.79 MB` /
    `20.27 MB` (stripped identity) to **`3.56 MB`** minimal (**−75.9%** vs
    stripped identity, **−87.9%** vs `29.56 MB` P0 baseline) and **`4.43 MB`**
    interactive (**−78.2%** vs stripped identity, **−87.4%** vs `35.04 MB` P0
    baseline).
  - Under CDP `50 Mbps / 20 ms RTT` throttling (5 runs each), `br` improves
    Chromium nav-to-prompt p50/p95 from `3,164.7 / 3,207.9 ms` → **`1,504.3 /
    1,538.8 ms`** (**−52.5%**) on minimal and `3,993.4 / 3,993.9 ms` →
    **`1,615.2 / 1,694.0 ms`** (**−59.6%**) on interactive. On localhost
    loopback, `br` decoding adds ~45–80 ms (acceptable).
- **P1.4 worker-vs-inline NSH responsiveness (`test_p1_worker_vs_inline.mjs`, `out/p1/p1_worker_vs_inline_result.json`):**
  - Interleaved ABAB comparison (10 fresh Chromium profiles per workload × mode
    plus uninterrupted 5.12 MB multibyte UTF-8 flood = 42/42 profiles PASS on
    `5ca4d2bc…`/`d6f9bc3e…`; independently re-run 42/42 by Claude).
  - Gate 0 confirmed real JSPI (`WebAssembly.Suspending`/`promising`) works
    inside a Chrome 159 ES module `Worker`; the 5,000-line (`5,125,035` B)
    multibyte UTF-8 flood matched byte-for-byte (`stream_sha256_match: true`,
    `0` U+FFFD), and mid-flood CDP resize + Ctrl-C passed 10/10 in both modes.
  - Author / independent re-run (`inline` → `worker`): `nav_to_prompt` p50
    `663 → 620 ms` / `638 → 620 ms`; busy `input_to_dom_raf` p95 `37.2 → 36.8 ms` /
    `37.8 → 37.2 ms`; busy `keydown_queue` p95 `1.0 → 0.2 ms` / `1.2 → 0.2 ms`;
    mid-flood Ctrl-C p50/p95 `44/73 → 37/43 ms` / `41/51 → 38/48 ms`; 5 MB flood
    throughput (n=1) `2.10 → 2.58 MiB/s` / `2.14 → 2.59 MiB/s`; inline already
    recorded **0** main-thread long tasks across all runs.
  - **Decision:** Keep inline mode as the shipped default for now (the gains
    are small relative to adding a shipped worker file, modifying `nsh_host.js`,
    updating the allowlist, and re-auditing NSH). Retain
    `test_p1_worker_vs_inline.mjs` for future multi-terminal and `pkg` work.
- **P1.2 on-demand reads (deferred):** `clean_src/wasi.c` (`wasm_initrd_read`)
  copies the full preopened WASI `initrd` into RAM for `md0` (`tarfs:/dev/md0`);
  no `fd_pread`/block import or guest GEOM block driver exists. Defer until a
  larger optional root (e.g., `pkg`) is introduced.
- **P1.3 memory probes (`p1_memory_probe.mjs`, `out/p1/p1_memory_floor_probe.json`):**
  16/16 experimental non-release boots at `192 MiB` and `128 MiB` passed on
  Node 24 + Chrome NSH, but host RSS did not fall monotonically with guest RAM;
  `host_contract.json` remains at `tested_profile: 256 MiB`.
- **P2 Step 1 — Browser pre-fetch overlap & startup `js/core/*.ts` pre-strip (`nsh_host.js` `6f29216f…`, `build_release_candidate.mjs` `aac29f0c…`, `test_p2_prefetch.mjs` `66a44580…`):**
  - `nsh_host.js` starts a single-flight top-level preload (`kernelModulePromise`
    + `preloadPromise`) overlapping `/js/core/kernel.ts` import and
    `/candidate-boot.json` + `/kernel32.wasm` + `/initrd.tar` fetch, SHA-256
    verification, and `WebAssembly.compile()` with NSH Wasm compile/mount.
    `boot()` awaits `preloadPromise` directly (never re-fetches, no silent
    fallback), and SHA-256 + byte length remain verified strictly before
    `WebAssembly.compile()`.
  - `bin/serve_browser.mjs` pre-strips and pre-compresses (`br` q=6 / `gzip`
    l=6) all 34 allowlisted MIT `/js/core/*.ts` files before `listen()`,
    producing byte-identical output to on-the-fly `stripTypeScriptTypes()` while
    retaining `resolveAuditedJsFile` `lstat`/`realpath` checks at startup and
    per request.
  - Re-packaged `host.6f29216f3d.js` (+ `.br`/`.gz`) with source-built
    `terminal-page` NSH (`nsh-browser.wasm` `9fa21afb…` and `nsh.a305d06137.wasm`
    `a305d061…` unchanged), re-ran `nshclosure.py --build` (`gate-2026-12-23`,
    `summary.json` `49164e47…`, `files.tsv` `d387a3b6…`, 0 vetoes, 108/108
    reproduced files), re-pinned `nsh_web` in `PIN.json` (`44a92b41…`), and
    rebuilt both bundles (`nsh_tree_sha256` `2102a35f…`, kernel `647cf699…`
    unchanged) with 7/7 aggregate gates PASS.
  - **Independent acceptance & formal 20+20 (`REVIEW.md` section 23, `vendor/kernel-review/p1-2026-12-22/p2-prefetch-results/`, 80/80 pass; `run_all` 11/11, `test_p2_prefetch` 3/3 ×2):**
    - Minimal loopback `nav→prompt`: `619 / 681 ms` → **`577 / 660 ms`** (**p50 −28.7%**, **p95 −37.8%** vs P0 `809.5 / 1,061 ms`; `nav→kernel_fetch` p50 `455 → 307 ms`).
    - Interactive loopback `nav→prompt`: `612 / 714 ms` → **`600 / 636 ms`** (**p50 −29.0%**, **p95 −50.3%** vs P0 `845.7 / 1,280 ms`; `nav→kernel_fetch` p50 `470 → 319 ms`).
    - **Honest status:** Loopback p50 target (−30%) is **still not met** on either profile (the earlier scratch −30.8% interactive p50 did not reproduce in the independent formal run). Node cold `launch→prompt` and echo/DOM+rAF p95 are unchanged within noise.
    - Throttled `50 Mbps / 20 ms RTT` (`br`, 5 runs): minimal `1,466.5 / 1,498.9` → **`1,220.4 / 1,230.8 ms`** (−16.8% / −17.9%; adopted `test_http_compression`: `1,194.8 / 1,256.0 ms`, −56.3% vs identity), interactive `1,604.7 / 1,680.0` → **`1,162.6 / 1,212.5 ms`** (−27.6% / −27.8%; adopted `test_http_compression`: `1,166.9 / 1,168.4 ms`, −67.3% vs identity).
    - Full adoption battery (`out/p2/adopted-battery/*.json`): `rc` 32/32 ×2, `interactive_bundle` 9/9, `host_contract` 21/21 ×2, `http_compression` PASS, `nsh_ui_batch` 12/12 ×2, `nsh_dev_ui --profile interactive` 15/15, `test_p2_prefetch` 3/3 ×2 (34/34 pre-strip byte-identical, single-flight 1/1/1, tampered preload `compile=0`). Multi-user profile target remains pending.

## Remaining Items for Overall FreeBSD/Wasm Goal

Both stripped distributions (`5ca4d2bc…` + `00deff6c…` / `d6f9bc3e…`) pass
complete 32/32 full-package acceptance, all seven aggregate gates, 21/21 strict
host contract, 12/12 NSH Ctrl-C/UTF-8, 15/15 resize/ASCII `vi`, and formal 20+20
performance baselines. This is desktop candidate acceptance, not completion of
the full goal.

1. Evaluate **P1.3** memory-floor bisection across both profiles on the full
   interactive workload (keeping 256 MiB as the shipped default until data
   supports a change).
2. Independently compare an appropriately scoped unkernel development control
   on the same host before claiming performance parity.
3. Validate real IME and physical iOS/Android integration (`out/mobile_device_inventory_latest.json`
   sees no ready Android device and only simulated Apple devices; sibling mobile
   runtime remains Linux-specific).

## Development Candidate Inventory (Historical Pre-Gate Tool)

`inventory.py` recorded **480** FreeBSD kernel `.o` files and **398** inspected
archive members of `libarmuser_kernel_shim.a` (`llvm-ar t`) into
`out/object_inventory.json` and `out/object_inventory.tsv` (dev inventory only;
authoritative closure is enforced by `kclosure.py` + `closure.py --root-tar` +
`nshclosure.py` + `release_gate.mjs`). See [PROVENANCE.md](PROVENANCE.md).
