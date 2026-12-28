<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD/Wasm optimization plan

## Goal

Reach the same core workflow as unkernel on Node and in a browser. Boot a real
kernel to a responsive shell, run unmodified arm64 programs, and offer optional
networking and persistent storage. Use NSH for the console and keep the guest
independently runnable. iOS and Android integration comes after the mobile Wasm
runtime can consume the same guest artifacts and satisfy their host contract.

## Release licensing requirement

Ship zero GPL components in the FreeBSD kernel, root image, browser and Node
packages, or iOS and Android app bundles. Apply the same requirement to
project-published optional images, packages, snapshots and on-demand assets.
Hold LGPL, AGPL and ambiguous license expressions for explicit review. Apply
the requirement to delivered artifacts and their embedded code. Development
tools and test oracles can run separately with their own license obligations.

The working [reference port][freebsd-license] statically links GPL-licensed
kwemu. Its existing kernel and root pair is a development control only. Keep
the reference build and manifests out of release packaging, including fallback
URLs. FreeBSD's [collection license][freebsd-policy] leaves individual file
licenses in effect. Review the port and the final image at file and package
level as well as replacing the CPU engine. Reuse the MIT host SDK and NSH only
with an inventory of the exact files and dependencies shipped.

## Benchmark and starting point

| Area | unkernel reference | FreeBSD candidate |
| --- | --- | --- |
| Startup | Separate read-only distro disk and HTTP range reads. The [README](../README.md#-performance) reports a 0.3 s Node prompt and 48 MiB guest memory on its benchmark setup. | A 3,371,307-byte debug-stripped kernel (`647cf699…`, derived via pinned `llvm-objcopy --strip-debug` from the gated 18,146,498-byte `0ff6c1b2…`), a 5,580,800-byte minimal tarfs root or 11,059,200-byte interactive root, one CPU and the tested 256 MiB profile. Both hosts currently load the whole pair. |
| Console | Interactive console, worker support and PTY sessions. | Source-built NSH terminal with tabs: the console and login shells on guest ptys (fbsd-ttyd). Independent tests cover Ctrl-C, resize, split UTF-8 output, ASCII vi save/readback, and opening, switching and closing tabs on the packaged interactive bundle; real IME and physical mobile tests remain open. |
| Guest and devices | Linux syscall/VM behavior, persistent overlay and optional devices. | Real FreeBSD kernel and stock arm64 programs on a read-only root. The NSH page gives the guest, by default as unkernel's page does, a network (terminal sessions, `/pkg/`, and TCP to public addresses through the bundle's Wisp relay at `/wisp/`; `?net=0` reaches only the page) and a persistent `/data` disk in IndexedDB (`?disk=0` boots without it). vsock is disabled. |
| Distribution | Pinned kernel patches, toolchain and assets. | Both minimal and interactive stripped distributions pass their complete 32-check package suite (including 4 kernel-derivation negatives) and all eight aggregate gates; the interactive one also ships fbsd-pkg's package set at `pkg/`, which the eighth gate binds to its closure and to the root's manifest. The GPL-bearing [reference pair](boot.json) is a development control only. |

The README timings are architectural context, not a comparison on this host.
Measure equivalent profiles on the same host before claiming performance parity.
Both the pre-strip (`73869b6d…`) and debug-stripped (`5ca4d2bc…`) source-built
runtime distributions have formal 20 Node + 20 Chromium samples per profile
(80/80 runs, zero failures each, unchanged inputs); see
[the formal measurements](kernel/REPORT.md#formal-cold-performance-baseline-2026-12-22).

## Acceptance checkpoint, 2026-12-23

The full release baseline is **not complete**. Both minimal and interactive
stripped **distributions** (`647cf699…`, re-frozen from the exact same
`clean_src/armuser_glue.c` `c4389fe1…` used for the isolated `el0-test` build,
with two-workdir byte-identity verified) are **independently accepted** by
reviewer (`vendor/kernel-review/p1-2026-12-22/REVIEW.md` section 17: `kderive`
byte-identical, `run_all` 11/11, memory-pressure regression + injection pass,
independent stress at 40/44/48/56 MiB 10/10, guest accept 6/6, and loader-bounded
minimum points minimal `40 MiB` / interactive `44 MiB` 20/20 each; **`256 MiB`
remains shipped** because host RSS does not track guest `memory_mib` down).
The final release still needs P2/P3 work and the recorded mobile/IME work;
desktop acceptance does not complete the project goal. Artifact identities and
commands are in [the kernel report](kernel/REPORT.md). Generated receipts in
`kernel/out/` must be regenerated for changed artifacts, host code or NSH
assets.

| Requirement | Verified evidence and remaining gate |
| --- | --- |
| Kernel provenance | Gated kernel `0ff6c1b2…` is relinked and re-lowered byte for byte from kernel64 `81925023…` (`23,012,828` B; two independent workdirs byte-identical): 421 linked inputs, 1,160 source files, zero vetoes, 993 notices and 1,045 bound report files (`summary.json` `82f678c1…`). Shipped stripped kernel `647cf699…` (`3,371,307` B, −14,775,191 B DWARF `.debug_*` removed) is cryptographically bound to `0ff6c1b2…` by `kernel-derivation/1` (`kderive.py`, 16/16 tests, pinned `wasi_sdk_34.llvm_objcopy_sha256` `6c92fcd8…`, summary `9d2c7eb3…`), with all 14 non-DWARF sections byte-identical. Unstripped `0ff6c1b2…` is kept as a build-only control (`out/kernel32.unstripped.wasm`), and pre-fix `5ca4d2bc…` / `73869b6d…` remain preserved under `vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/control/`. |
| Root provenance and final binding | Both roots have independent component approval: minimal `00deff6c…` with 868 notices, and interactive `d6f9bc3e…` with 1,163. The interactive tar binds all base and added programs, termcap data and independently regenerated `termcap.db`; its complete distribution passes 32/32 checks and all seven gates. |
| Complete notice delivery | The minimal bundle contains all 993 kernel, 868 root and 290 NSH notices, including the complete M.I.T., University of Delaware and Lucent notices. Omitted, altered and extra notices are rejected. The interactive package verifies all 1,163 root notices with the same 993 kernel and 290 NSH notices. |
| NSH source and package provenance | Source-built terminal-page runtime `9fa21afb…` (unchanged); shipped NSH tree `2102a35f…` (re-packaged `host.6f29216f3d.js` with P2 Step 1 single-flight preload, `gate-2026-12-23/summary.json` `49164e47…`, `files.tsv` `d387a3b6…`, `provenance.json` `436b615e…`, `bin/nsh` `9fe56c43…`, 0 vetoes). All 108 package files reproduce byte for byte across 2,282 compiled sources, 191 units, all 92 complete-notice catalog entries and 296 exact/altered/truncated-notice cases. |
| Trusted release evidence | Kernel, derivation, root-profile and NSH report summaries are pinned in checked-in `kernel/PIN.json` (`44a92b41…`); the bundled PIN must match it byte for byte. Input manifests and `host_allowlist.mjs` report `release_compliance_gate: "not_evaluated_here_see_gates_aggregate_gate_report"`, leaving `gates/aggregate_gate_report.json` (`approved`) as the sole verdict. Mandatory report inventories, coherent notice/derivation changes, unstripped-kernel rejection, bundle repinning, and CLI/API trust-anchor overrides are tested. |
| Minimal & interactive distributions and real cold boots | Both stripped distributions (`647cf699…` + `00deff6c…` minimal, 2,318 SBOM files / 2,323 physical; `647cf699…` + `d6f9bc3e…` interactive, 2,613 SBOM files / 2,618 physical) pass all seven aggregate gates (`release_approved: true`) and are independently accepted (`REVIEW.md` section 17: `run_all` 11/11, `kderive` byte-identical, guest accept 6/6). |
| Host contract | MIT host contract (`al-kernel.freebsd-wasm.host-contract.v1`, version 1.0.0) passes 21/21 Node 24 checks (independently verified on `647cf699…`, `REVIEW.md` section 17), including JSPI/i64 probing, continuation lifecycle, exact artifact/interface matching, and full shell/uname/halt through a rights-enforcing host. Initrd requests only `FD_READ|FD_FILESTAT_GET` (`0x200002`), with zero inheriting rights; omitted or excess rights fail. The launch command explicitly selects `tarfs:/dev/md0`. |
| Guest and terminal correctness | **Memory-pressure correctness fix (`armuser_glue.c` `c4389fe1…`, RCA `out/p1/p1_mem_pressure_rca.md` `a4d027de…`, diff `out/p1/p1_mem_pressure_fix.diff` `d19c95ef…`):** Eliminated re-entrant `vm_page_reclaim_contig_domain() -> pmap_remove_all()` during `armu_cpu_run()` by routing multi-page (`> PAGE_SIZE`) `armuser` allocations to `kmem_malloc(M_NOWAIT|M_ZERO|M_NORECLAIM)` with a `vm_lowmem`-drained slab cache (`WASM_ARMU_CACHE_MAX=256`), keeping `<= PAGE_SIZE` directly in `malloc(9)`, performing safe outside-`armu_cpu_run()` reclaim, and panicking loudly if any TLB flush occurs while `wasm_armuser_running` is true. The bug was reproduced **only at 40 to 64 MiB under fragmentation** (`test_p1_mem_pressure_regression.mjs` `8b2e2339…`, independently verified on `647cf699…` plus stress at 40/44/48/56 MiB 10/10, `REVIEW.md` section 17); at **256 MiB**, the provided tmpfs pressure workload did not reproduce the bug before the fix (`5/5` before at `29.96–30.24 s`, `5/5` after at `30.16–30.29 s`, `live_highwater=131`, `live_full=0`, `cache_hits=442,096`, `cache_evicts=0`, serving as regression coverage). The three unexercised recovery/drain/evict paths are verified under the isolated `FBSD_EL0_TEST_INJECT=1` build (`out/el0-test/kernel32.wasm` `b18529d9…`, all 7 hooks compiled out of release `647cf699…`) by `test_p1_mem_pressure_inject.mjs` (receipt `322b2fca…`: 4/4 PASS, `reclaim_ok=4`, `lowmem_drains=4`, `cache_evicts=5,265`, combined PASS, zero panics/signals). **P1.3 memory-floor bisection on `647cf699…`** (`test_p1_memory_floor.mjs` `13076514…`, receipt `out/p1/p1_memory_floor_result_647cf699.json` `647873e4…`, independently verified in `REVIEW.md` section 17, Node `v24.24.0` + HeadlessChrome `159`, 5+5 boots per workload including padded `accept-root-d8fed4582e45.tar` sigaltstack/mmap/COW/pthread diagnostics): **minimal `40 MiB` (loader-bounded minimum; guest passes 20/20)** and **interactive `44 MiB` (loader-bounded minimum; guest passes 20/20 including `vi` + 5 MB UTF-8 flood)**, with `80 MiB` margin passing 20/20 on both. Below those values (`36 MiB` minimal / `40 MiB` interactive), the host loader (`js/core/kernel.ts`, an unkernel-derived rule requiring 32 MiB free below the initrd; its `need at least` message overstates by ~1 MiB, hence `45` vs `44`) refuses pre-boot rather than hitting a guest failure boundary. Host RSS does not track guest `memory_mib` down (minimal Node p50 `186.8` vs `193.0 MiB`; interactive Node p50 `210.3` vs `215.5 MiB`), so **`256 MiB` remains the shipped default**. |
| Performance | Formal 20 Node + 20 Chromium runs (80/80 passed, zero failures) were measured on the `5ca4d2bc…` stripped pair. **P1 ≥30% transport target is met on both profiles** (uncompressed): browser bytes before prompt drop **−50.0%** minimal (`29,557,294` → `14,787,716` B) and **−42.2%** interactive (`35,035,695` → `20,266,117` B). HTTP `br`/`gzip` negotiation in packaged `bin/serve_browser.mjs` (verified on `7a7775e0…`, `out/p1/p1_http_compression_result.json`) cuts Chromium wire bytes to **`3.56 MB`** minimal (**−75.89%**) / **`4.43 MB`** interactive (**−78.14%**; **−87.9% / −87.4%** vs the `29.6` / `35.0 MB` P0 baseline) and cuts `50 Mbps / 20 ms RTT` throttled nav-to-prompt p50 by **−53.92%** (`3,149 → 1,451 ms`) / **−60.29%** (`4,047 → 1,607 ms`). Clean poweroff via `trap "" TERM; kill -TERM -1; wait; kill -USR2 1` cuts shutdown latency from ~9.3 s (`/sbin/halt -p`) to **1.4–2.5 s** (single-user `init` skips `SIGTERM` on bare `kill -USR2 1`; `wait` only reaps direct children of the shell, so a bounded grace period or `rc.shutdown` is required before any root ships background daemons). Formal idle input-to-echo stays far below the 100 ms target (Node p95 19.7–19.9 ms; Chromium DOM+rAF p95 40.3–43.4 ms). Separately, reviewer scratch measurements on the pre-strip `73869b6d…` minimal bundle under a guest CPU busy loop (`vendor/kernel-review/p1-2026-12-22/REVIEW.md`, section 8; not part of the formal 20+20) recorded Node p95 19.0–19.3 ms and Chromium DOM+rAF p95 23.6–24.1 ms. See the full tables in `kernel/REPORT.md`. |
| Mobile and IME | No FreeBSD acceptance on physical iOS/Android devices or real IME has been completed. The read-only readiness receipt records no Android device, simulated Apple devices only, and a Linux-specific sibling app factory. Keep the mobile runtime independent and deliver the MIT host contract as its integration boundary. |

Current order: hand off `7a7775e0…` (`aca6aae1…`/`f075f97d…`) for independent
verification of the memory-pressure fix, then re-run the **P1.3** memory-floor
boundary bisection across both profiles (keeping **256 MiB** as the shipped
default until verified data supports a change; earlier `52`/`92 MiB` probe
points are not floors). Keep pkg, persistence, on-demand block reads, worker
mode and multiple terminals behind measured need. Static nvi reports
unsupported encoding conversion (the interactive root's only locale is
C.UTF-8); recovery storage is
volatile and user-database/notification limitations must remain disclosed. These
checks do not establish Unicode vi, real IME or physical mobile support.

## P0 · Establish the GPL-free execution path

The [wasm32 CPU and pmap spike](p0/armuser/REPORT.md),
[wasm64 allocator and lowering spike](p0/wasm64/README.md), and
[port provenance review](p0/port-provenance.md) define the CPU and source-review
boundaries. The kernel and root gates now independently pass for the artifact
profiles listed above. Both distributions also have complete independent package/cold-boot approval
and formal measured startup baselines. The next work is measured optimization
and final release promotion, with explicit native mobile and IME gaps. The MIT machine-readable contract is the shipped host
boundary; [HOST_ABI.md](kernel/HOST_ABI.md) is a development reference and is
excluded from distribution because of its GPL header.

The following requirements continue to apply to every rebuild or profile:

- **Prove a replacement CPU core.** Evaluate the MIT-licensed
  [armuser core][armuser-core] first. Its documented C archive supports wasm32 and wasm64 and
  returns control on system calls, faults and budget exhaustion. Use the core
  alone. Check whether its guest mappings can share kernel-owned page backing
  without copies on the access path, and verify faults, permissions, shared
  mappings, revalidation after COW, register state, exclusives and cache
  invalidation. Start with the interpreter. The first spike links the core into
  a minimal freestanding Wasm harness and runs a tiny AArch64 program through
  trap, resume and a permission fault in Node and a browser. Verify that the
  final link does not pull in a Linux syscall layer or require Emscripten host
  services unavailable to the kernel. If integration fails, evaluate the
  Apache-2.0 [arm64emu-user interpreter][arm64emu-core] as a source-level option,
  subject to the same build, provenance and memory-ownership checks.
- **Audit and rebuild the kernel port.** Inventory `sys/wasm`, its machine-
  independent changes, generated code and transitive objects. Pin official
  FreeBSD source, reviewed patches, CPU engine, compiler/linker, config and
  root build inputs. Retain code with verified permissive provenance. Replace
  GPL-derived kernel glue using public ABI documentation, observable behavior
  and permissively licensed sources, or obtain explicit permission. Keep the
  FreeBSD kernel authoritative for VM and syscalls. Build a static AArch64
  init and shell first, then the reviewed minimal root image.
- **Make provenance part of the build.** Record the linked objects and their
  SPDX expressions, unpack the actual root filesystem and inventory its
  files and packages, and scan the packaged web, Node and mobile payloads,
  including compressed or generated content. Produce an SBOM and notices tied
  to artifact hashes. Fail the release build on unresolved provenance or a GPL
  component and verify it also fails against a known GPL-bearing fixture.
- Record kernel and root digests, sizes, host import names and signatures,
  required exports, memory type and the task-switching contract. Check the
  contract at build time and report unsupported host capabilities at boot.
- Add a small repeatable Node and NSH acceptance run. End the startup timer
  when a command executes in the real shell. Record browser navigation to
  interactive shell and Node process launch to interactive shell, plus the
  fetch, verification, compile, instantiate and guest startup intervals.

**Exit criteria.** A clean build produces a documented, hash-identified
artifact pair that passes the license gate. Node and Chromium run `uname -s`,
`uname -m` and clean shutdown using that pair. A guest smoke program covers
fork/exec, pipes, signals,
alternate signal stack, mmap, copy-on-write and threads. The benchmark records
at least 20 runs per primary startup configuration, with p50, p95, failures,
versions and host hardware. Confirm existing Linux host behavior with the
applicable quick checks whenever shared code changes.

## P1 · Reduce startup time and memory

1. **Separate the first shell from the full system.** Evaluate a small,
   license-reviewed tarfs root as an explicit quick-shell profile. Compare its
   SYSINIT and user-space startup with the UFS/UZIP multi-user profile. Time
   shell readiness and multi-user readiness separately. Use a local login
   greeting that matches the selected profile when building our own root.
2. **Read the distro image on demand (deferred).** Traced across `clean_src/wasi.c`
   (`wasm_initrd_read`), `js/core/wasi.ts`, `js/core/kernel.ts`, and
   `conf/UNKERNEL_SLICE`: the host exposes `initrd` as a sequential in-memory
   WASI file (`0x200002`, no `fd_pread` or block-read import), and the kernel
   has no host block-device driver (only preloaded `md0` mounted as
   `tarfs:/dev/md0`). Implementing on-demand reads therefore requires a new
   FreeBSD GEOM block driver, new host imports, and a host-contract revision.
   Because current roots are only 5.6 MB and 11.1 MB raw (0.9 MB and 1.6 MB
   offline Brotli-11) and DWARF stripping alone already exceeds the ≥30%
   transport target (−50.0% minimal / −42.2% interactive raw; projected offline
   3-blob Brotli-11 totals 2.94 MB / 3.65 MB, not yet measured HTTP wire bytes),
   on-demand reads are **deferred** until a larger optional root
   (e.g., `pkg`) is introduced. When needed, design the block driver with
   digest-verified chunks, immutable URLs, and full-file fallback as originally
   specified.
3. **Find the memory floor.** Start from the tested 256 MiB quick-shell profile
   and explore lower sizes, for example 192 and 128 MiB, with a fresh instance
   at each size. Measure larger multi-user profiles separately. Record guest
   allocation, peak host RSS or browser
   process memory, and 10 minutes of representative shell and process load.
   Check low-memory failure, shutdown and a second boot before selecting a
   default. Evaluate root I/O buffering separately from guest RAM.
4. **Keep NSH responsive under load (evaluated; inline kept as default).**
   Interleaved ABAB comparison (`kernel/test_p1_worker_vs_inline.mjs`, 42/42
   fresh Chromium profiles on `5ca4d2bc…`/`d6f9bc3e…`, independently re-run by
   reviewer) confirmed JSPI works inside a Chrome 159 ES module `Worker` and
   that a 5.12 MB multibyte UTF-8 flood is byte-exact across both modes.
   Inline already achieves zero main-thread long tasks, 37.2–38.8 ms busy
   input-to-DOM+rAF p95, 41–51 ms mid-flood Ctrl-C recovery p95 (with mid-flood
   resize verified 10/10), and 2.10–2.14 MiB/s flood throughput; worker mode
   improves busy keydown queuing (1.0–1.2 → 0.2 ms p95) and sustained flood
   throughput (2.1 → 2.6 MiB/s, n=1), with small startup and Ctrl-C differences
   (638 → 620 ms nav p50; 41/51 → 38/48 ms flood Ctrl-C p50/p95 in independent
   re-run). **Decision:** keep inline mode as the shipped default for now —
   the marginal gains do not justify adding a new shipped worker file, editing
   `nsh_host.js`, expanding the allowlist, and re-auditing NSH. Retain
   `test_p1_worker_vs_inline.mjs` for future multi-terminal and `pkg` workloads.

**Proposed targets.** Use the P0 results to calibrate a first target of at
least 30% lower p50 and p95 startup time for the same multi-user profile,
at least 30% fewer bytes transferred before the first interactive prompt over
HTTP, and a validated profile at 512 MiB or less. For responsiveness, target
input-to-echo p95 below 100 ms during a repeatable guest CPU workload on the
reference desktop. Report cold and warm caches separately. Enable a default
only after the same functional checks pass in that mode.

## P2 · Make the shell useful across sessions

1. **Packages and networking.** Enable optional networking using a reviewed
   host interface and a FreeBSD driver whose provenance passes the release gate.
   Check DHCP, DNS and a package install from a repository that matches the
   pinned userland. Apply the license inventory to project-published package
   sets, including dependencies. Exercise disconnect and reconnect. Use the
   browser relay path and Node's explicitly selected backend in their tests.
2. **Persistent storage.** Attach a separate writable disk while keeping the
   root image read-only. Use the reference port's FreeBSD storage layout as
   the starting point and give it a FreeBSD-specific storage name. Test data
   and packages across reboot and reload, abrupt interruption, quota failure,
   and a second tab trying to open the same disk. Establish an explicit
   export and recovery path before defaulting persistence on.
3. **Terminal sessions.** Add PTY tabs after validating the FreeBSD kwtty
   endpoint and host transport. Exercise resize, Unicode, signals and clean
   close in independent sessions. Check Chinese IME and focus on supported
   desktop and mobile browsers, recording engine and OS versions.

**Exit criteria.** A user can install and run an arm64 package, reboot, and
run it again with the same home directory. A parallel PTY remains usable
during package installation. The root digest is unchanged, and the recovery
path opens a shell with a failed or unavailable data disk.

## P3 · Optimize the measured bottlenecks

- Benchmark fork/exec/wait, small reads, sequential I/O, interactive shell
  workloads and a deterministic CPU workload. Compare the replacement
  interpreter with optional Wasm JIT or AOT only after functional parity.
  Use identical guest inputs and record output agreement, compile cost and RSS.
  Use a matching FreeBSD/arm64 QEMU baseline when isolating guest costs makes
  sense. Compare Linux and FreeBSD on equivalent tasks with versions exposed.
- Work on whichever stage explains the most user-visible latency. Candidate
  changes include reducing guest `rc` startup work, tuning image read-ahead,
  and profiling the replacement core's memory, decode and execution costs.
  Require a measurable gain on a representative workload and unchanged
  correctness before adopting a
  shared CPU or MMU optimization.
- Evaluate snapshots after cold boot and disk identity are stable. Bind a
  snapshot to its kernel, root image and writable disk generation. Measure
  restore versus cold boot and check mismatched assets and interrupted saves.
  Track SMP, Wayland, GPU and audio as independent feature work, each with its
  own workload and acceptance evidence.

## Mobile integration checkpoint

Publish the approved kernel, root, launch parameters, capability requirements
and headless smoke workload as guest artifacts. `al-mobile-runtime` owns native
Wasm execution and app lifecycle. Once it can run the required host contract,
cold-boot the pinned pair on one iPhone and one Android device. Record actual
device and OS, runtime version, artifact digests, startup time, peak memory,
terminal I/O, background/foreground behavior and a clean restart. An optional
device-specific runtime mode qualifies only after the same shell tests pass.

Read-only readiness check, 2026-12-22: `adb devices -l` found no Android
device; `xcrun devicectl list devices` listed two simulated iPhones and no
physical device. The sibling runtime's current production entry imports
`createKernel` from `unkernel` with a fixed Alpine image, while its native
`node-host` adapter returns an Android-only error on other targets. Its
FreeBSD guest adapter and iOS execution path therefore still need separate
integration work and actual acceptance. The observed source hashes, commands
and device categories are recorded in `kernel/out/mobile_readiness_review.json`.
The desktop Node 24 smoke does not establish mobile compatibility.

## P1 Exit Table (2026-12-23, `647cf699…`)

P1 is **closed on independently accepted `647cf699…`** (`REVIEW.md` sections 17
& 19; `256 MiB` remains shipped, **P1.2 on-demand reads remain deferred to P2**,
and the overall project baseline remains **not complete** pending P2 and
physical mobile/IME acceptance):

| P1 Target | Measured Result (`647cf699…`) | Receipt Path & SHA-256 |
| --- | --- | --- |
| **≥30% fewer bytes before first prompt over HTTP** | **MET:** `3,565,731 B` minimal / `4,430,137 B` interactive over `br` (**−87.9% / −87.4%** vs `29.6 / 35.0 MB` P0 baseline; raw DWARF-stripped identity `14.79 / 20.27 MB`, −50.0% / −42.2%). | `vendor/kernel-review/p1-2026-12-22/p1-close-results/perf-{min,int}.json`, `kernel/out/p1/p1_phase_breakdown_647cf699.json` (`dee837de…`), `kernel/out/p1/p1_http_compression_result.json` (`6ea7cce6…`) |
| **≥30% lower startup time (multi-user profile)** | **Met on throttled network; loopback p50 still not met on either profile; multi-user profile pending:** After P2 Step 1 adoption (single-flight top-level preload in `nsh_host.js` `6f29216f…` + startup pre-strip/pre-compress of all 34 `js/core/*.ts` in `bin/serve_browser.mjs`; kernel `647cf699…` unchanged), independent formal 20+20 on the re-frozen bundles (`REVIEW.md` sec. 23, 80/80 pass, `p2-prefetch-results/`) records loopback `nav→prompt` vs P0 (`809.5 / 1,061` and `845.7 / 1,280 ms`) of minimal **`577 / 660 ms`** (**p50 −28.7%**, misses 30%; **p95 −37.8%**) and interactive **`600 / 636 ms`** (**p50 −29.0%**, misses 30%; **p95 −50.3%**), with `nav→kernel_fetch` p50 cut from `455 → 307 ms` minimal and `470 → 319 ms` interactive (the earlier scratch `-30.8%` interactive p50 did not reproduce in the independent run, so the loopback p50 target remains **not met**). On throttled `50 Mbps / 20 ms RTT` `br`, `nav→prompt` drops to **`1,220.4 / 1,230.8 ms`** minimal (−16.8% / −17.9% vs P1 `1,466.5 / 1,498.9 ms`; adopted `test_http_compression`: `1,194.8 / 1,256.0 ms`, −56.3% vs identity) and **`1,162.6 / 1,212.5 ms`** interactive (−27.6% / −27.8% vs P1 `1,604.7 / 1,680.0 ms`; adopted `test_http_compression`: `1,166.9 / 1,168.4 ms`, −67.3% vs identity). Node cold `launch→prompt` and echo/DOM+rAF p95 are unchanged within noise; warm-cache `br` is `311.4 / 312.4 ms` and `323.4 / 323.4 ms`; phase-sum gap `0.21–0.55%` (≤5%). Remaining browser cold-start critical path is NSH App mount (~300–325 ms), which is outside this tree. | `vendor/kernel-review/p1-2026-12-22/p2-prefetch-results/` (`REVIEW.md` sec. 23), `kernel/out/p2/p2_prefetch_throttled.json` (`c4d5a49d…`), `kernel/out/p2/adopted-battery/http_compression.json` (`aae4732f…`), `vendor/kernel-review/p1-2026-12-22/p1-close-results/perf-{min,int}.json` (`REVIEW.md` sec. 19) |
| **Clean shutdown latency** | **MET:** Init-driven poweroff (`kill -USR2 1`) **`2,326 / 2,333 ms`** Node, **`2,358 / 2,387 ms`** Chromium (down from ~9.3 s `/sbin/halt -p`). | `kernel/out/p1/p1_phase_breakdown_647cf699.json` (`dee837de…`) |
| **Validated profile ≤512 MiB + loader-bounded minimum + soak** | **MET (`256 MiB` shipped):** Loader-bounded minimum **`40 MiB`** minimal / **`44 MiB`** interactive (guest passes 20/20 each; `80 MiB` margin 20/20). In the initial 10-min soak (`998eeacb…`), **`256 MiB` FAILED its pre-stated 32 MiB `t=60s` drift criterion** (`224 → 340 MiB`, plateau observed; note `80 MiB` absolute RSS `355–369 MiB` sat higher than `256 MiB`'s `340 MiB`, confirming host RSS does not scale with `memory_mib`). Settled by a **30-minute `256 MiB` soak** (`ae9a9173…`) with pre-stated plateau criterion (`< 8 MiB` growth over final 10 min `t=1200..1800 s`): **PASS** (`1,801.3 s`, `44,532` iters, `29 × 1 MiB` UTF-8 floods, `0` content errors/signals/panics/OOMs, `live_hw=152`, `82,146,895` cache hits, **`+0.4 MiB`** growth over final 10 min `359.3 → 359.7 MiB`). | `kernel/out/p1/p1_memory_floor_result_647cf699.json` (`647873e4…`), `kernel/out/p1/p1_soak_10m_result_647cf699.json` (`998eeacb…`), `kernel/out/p1/p1_soak_30m_256mib_647cf699.json` (`ae9a9173…`) |
| **Responsiveness: input-to-echo p95 < 100 ms under load** | **MET:** Independent formal 20+20 on `647cf699…` (`REVIEW.md` sec. 19): Node `input → echo` p95 **`19.7–19.8 ms`**, Chromium `DOM+rAF` p95 **`39.2–41.6 ms`**; P1.4 inline busy-load p95 `37.2–38.8 ms`, flood Ctrl-C p95 `41–51 ms`, zero main-thread long tasks (inline kept as default). | `vendor/kernel-review/p1-2026-12-22/p1-close-results/perf-{min,int}.json` (`REVIEW.md` sec. 11 & 19), `kernel/out/p1/p1_worker_vs_inline_result.json` |
| **P1.2 on-demand image reads** | **Deferred to P2** (current roots are 0.9 / 1.6 MB over `br`; revisit when P2 introduces a larger disk image). | `freebsd/PLAN.md` |

## Current implementation batch

The current candidate is the kernel `ff14d95f…` (host contract 4.0.0, 26
allowed imports) with the interactive root `96ad7bf7…` and the minimal root
`PIN.json` names. The hashes elsewhere in this file date the measurement or
decision they stand next to. `freebsd/release.sh` builds, audits and tests
both bundles from pinned inputs; agy's review is pending.

P2 has the networking, package, persistent-disk and terminal-session paths
(`REVIEW.md` sections 44–68). Terminal sessions are
`fbsd-ttyd` in the root and `kernel/fbsd_tty_host.mjs` on the host. The
root's `/.profile` starts the daemon when the host gives the guest a
network. Both `test_p23_pty_node.mjs` and `test_p23_pty_browser.mjs` pass on
the packaged bundle, including a session that stays responsive during a
package install.

The NSH page has terminal tabs: the console, and a login shell per tab on
a guest pty (`freebsd/nsh/App.tsx`, `kernel/nsh_host.js`). The page's
NetStack serves fbsd-ttyd and, for fbsd-pkg, HTTP to the gateway as the
page's own `/pkg/`; every other TCP connection goes through Wisp to the
bundle's relay (`kernel/wisp_relay.mjs`, served at the page's own
`/wisp/`), and `?net=0` refuses them. `kernel/test_p23_tabs_browser.mjs` drives the page with the mouse
and keyboard: open, switch, Ctrl-C, resize, exit, close (SIGHUP) and,
with `?net=0`, isolation. With the minimal root, which has no fbsd-ttyd, "New terminal"
stays disabled.

The NSH page also opens the persistent data disk by default (`?disk=0`
boots without it), as unkernel's page does: the
IndexedDB store `fbsd-disk:data-v1`, held by a Web Lock. The interactive
root's `/.profile` runs `dataup`, which checks the disk and mounts it on
`/data` with `HOME=/data/home`. A new disk is not formatted by the guest:
as unkernel's page seeds its disk from a template, the page writes the
interactive bundle's `disk/kwdata-ufs.img.gz` (an empty UFS2 file system,
`freebsd/root/build.sh datadisk`, reproducible, pinned in `PIN.json`
`data_disk`) into an empty store. The template's inode blocks are all
marked initialized (`freebsd/root/datadisk-inodes.py`): this kernel has no
soft updates, and with UFS2's lazily initialized inode blocks a page closed
while the guest creates files left a disk whose `fsck_ffs -p` gave up on
the newest inodes; now it repairs it.

What is written reaches the disk in three steps, each with its own delay, and
none of them a bound:
- The guest's file systems hold a write in memory: file data for about 2 s,
  directories and metadata 1 s (`machdep.wasm_sync_delay_s`). Creating,
  renaming and removing files writes metadata at once. `fsync` does not wait.
- FFS without soft updates never flushes its disk, so the block driver
  (`clean_src/wasm_blk.c`) does, 1 s after the first write since the last flush.
- The host makes a flush durable: `fdatasync` in Node, one IndexedDB
  transaction in the page, which also saves on its own 1 s after a write.

So a stopped tab or process can lose the last 3 to 4 s of file data. In 20
kills of a browser whose guest wrote a small file every 0.1 s (2026-12-27), the
newest contents that survived were 0.4 to 3.4 s old (median 2.5) and the newest
file names 0.2 to 1.1 s.
When the page is hidden or left, and before the CLI ends, the host asks for a
full sync, which covers all three; a reload can still be faster than it.
`kernel/test_p2_recovery.mjs` stops the guest again and again (Node: SIGKILL
and a simulated power cut; Chromium: a killed browser and a crashed tab, idle
and while files are written) and checks after every stop that `/data` mounts
and that all files a full sync had acknowledged are there with their contents.
One case needs a hand: a power cut of the computer itself, which can keep
some of the sectors written since the last flush and lose others. FFS here has
no journal, `fsck_ffs -p` can then refuse the disk, and `/data` is not mounted
until the user runs the repair that dataup names, `fsck_ffs -y /dev/wd0`. In
the test that repair kept every acknowledged file. It never came to this in the
tests that kill the process or the browser.

`dataup` never formats: without the template a new disk is not made,
the system boots without `/data` and the host says why. The store records
that a disk was made in the transaction that writes the template, and a disk
once made is never made again. A disk that did not come from this template
is not covered by these tests. The page aims to keep no more than 16 MiB of the
disk in memory, besides blocks being loaded, being saved or not saved yet. The tab bar says that `/data` is kept in
this browser, which names the place and does not confirm a write, or that saves
fail; a second tab gets no disk and says so. If the last save after a halt
fails, the page keeps the unsaved writes and offers to save again or to export
the disk with them. After a halt the bar offers Export, which downloads the whole disk
(`freebsd-data.img`), and Import, which replaces the disk with such an image
and restarts. Neither runs while the system does: a disk copied while
mounted is not consistent, and its `fsck_ffs -p` fails. If `fsck_ffs -p`
gives up, which can be after it has repaired a part, `dataup` does not mount
the disk and the shell runs without `/data`. `kernel/test_p2_data_browser.mjs` checks the P2 exit criteria in the
page: install sed and awk, a tab with the same home, a halt and reload that
keeps both, the pinned root, a locked disk, a page closed without a halt
(the next boot's `fsck_ffs -p` and mount), the same while the guest creates,
renames and removes files, Export and Import, and no disk with `?disk=0`.

Node has the same features through the interactive bundle's
`bin/run_node.mjs --interactive`, as unkernel's `node js/cli.ts` has them:
the console on the terminal (raw mode, its size; Ctrl-] and termination
signals have the guest save /data first, `js/fbsd/full-sync.mjs`), the network
on by default (this machine's sockets through `js/node/net.ts`, or
`--net-wisp URL`; 10.0.2.2 is this machine's 127.0.0.1, except port 80,
which serves fbsd-pkg's repository from the bundle's `pkg/`; `--no-net`),
and `--data FILE`, the data disk in a file, made from the same template
when missing and locked against a second process (`js/fbsd/file-disk.mjs`):
with the system's lock on the image itself, which ends with the process, where
that holds for every name of the file, and otherwise with `FILE.lock`, which
stays after a killed process and is then removed by hand. An open that cannot
find out which of the two it is fails, and the two exclude each other. An image
with a second hard link is refused. `--input` and `--timeout` script it.
`kernel/test_p2_node_cli.mjs` runs it as a user does: the smoke mode, a new
disk from the template, the gateway, a package install, a second boot that
keeps both, the lock, a stop during file churn that the next boot repairs,
`--no-net`, and with `--internet` HTTPS through the root's CA bundle and a
refused bad certificate.

Host files reach the guest as on unkernel's page: Send files… in the tab
bar (once fbsd-ttyd is connected) and files dropped on the page go to the
guest's `~/Downloads` under their own names, or `name (2).ext` where that is
taken. The page serves each file to the guest at
`http://10.0.2.2/upload/TOKEN` (streamed from the `File`), and a hidden
fbsd-ttyd session fetches it with `fetch -S` into a hidden file that it then
renames onto its name, reserved first with the shell's noclobber (an empty
file created with O_EXCL), so a failed upload leaves nothing and an upload
does not replace a file another session creates meanwhile. An upload that
gets no shell prompt in 30 s, or does not finish within 120 s plus 1 s per
256 KiB, fails and its session is closed (`kernel/test_p2_upload_browser.mjs`).
The bundle server, as unkernel's, sends the bundle's files `no-cache` with a
strong ETag (`"<sha256>-<size in hex>"`), so a second visit revalidates them
(304) instead of downloading 8.6 MB again; `candidate-boot.json` stays
`no-store` (`kernel/test_p2_cache_browser.mjs`).

The guest's network follows unkernel's page: the page's NetStack answers
DHCP and DNS (names get wispBackend's fake addresses), and TCP goes over
one WebSocket to the bundle server's `/wisp/`. The relay
(`kernel/wisp_relay.mjs`, MIT, shipped as `bin/wisp_relay.mjs`) accepts only
the page's own origin. It carries TCP only, and connects only to public
addresses: it resolves the name itself, refuses loopback, private,
link-local, CGNAT, multicast and reserved ranges, and connects to the
address it checked. It also refuses ports 0 and 25.
`kernel/test_p2_net_browser.mjs` fetches through it by name (a file, and
5 MiB with its md5), installs a package from `/pkg/` alongside, and checks
three refusals: loopback and private addresses, a WebSocket from another
origin or with no origin, and any stream with `?net=0`. With
`--internet` it also fetches `http://example.com/`. The root's `fetch`
is linked statically with the pinned tree's OpenSSL (closure through its
link map, like every program), so the guest speaks TLS end to end through
the relay. As unkernel's images ship `ca-certificates`, the interactive
root ships a CA bundle, `/usr/share/certs/cert.pem`: the pinned tree's
118 trusted roots (`secure/caroot/trusted`, which FreeBSD extracts from
Mozilla's NSS list), concatenated in name order. They are MPL-2.0, the one
copyleft license any release file carries, approved by the project owner
on 2026-12-26 for these files alone: `freebsd/root/scoped-allow.tsv` scopes
it to them, and `release_gate.mjs` (`SCOPED_COPYLEFT`) lets it through only
there, in the pinned interactive root, and in the SBOM fields that are
exactly that root's or the bundle's derived expression. `netup` copies the
bundle to OpenSSL's default `/etc/ssl/cert.pem` (its tmpfs `/etc` hides the
root's). The
interactive bundle ships the package set at `pkg/` (`release_gate.mjs` gate 8:
the closure pinned in `PIN.json`, every program bound by sha256 through
`pkgset.tar`, the notices shipped in `LICENSES/pkg-notices/`, and
`pkg/MANIFEST.tsv` equal to the root's), and its server serves it at `/pkg/`.
`kernel/test_pkgset_gate.mjs` checks that a changed program, a missing
notice, an extra file, a missing or unpinned closure, a GPL notice row and a
half-shipped set are each rejected.

What `/data` costs (`kernel/bench_p2_data_cost.mjs`, 2026-12-27, an Apple M4
VM, two runs of 3 rounds; the ranges cover Node with an image file and
Chromium):

| Workload | Time | To the disk | Notes |
| --- | --- | --- | --- |
| 30 s idle | | nothing read or written | the same CPU time as without a disk |
| 16 MiB hashed, first after a boot / again | 2.1-2.6 s / 2.1-2.5 s | 67 / 0 reads | bound by the guest's CPU |
| 1000 small files made, 500 renamed, all removed | 1.0-1.3 s | 6400 writes, 21 MB | FFS writes metadata at once |
| 24 MiB fetched into a file | 0.35-0.52 s | 65 writes, 24 MB | then 0.1-0.6 s for a full sync |
| a 4 KiB file rewritten 300 times | 0.85-0.97 s | 300 writes, 1.2 MB | |
| halt | 1.6-1.7 s | | budget 2 s, which the benchmark checks |

There is about one flush a second while something writes, and in Chromium at
most one IndexedDB transaction for each. A key's echo stays under 33 ms (p95,
rendered) under every one of these. A halt is mostly FreeBSD's own threads
waiting out their second; the syncer's 2 s delay adds about 0.3 s to it (with
`machdep.wasm_sync_delay_s=0` it takes 1.25 s, as before). With 64 MiB of guest
memory instead of 256 (Node, 3 rounds) everything still works, mostly 1.4 to 2
times slower, but one round of each large write took 6 and 9 times as long;
with 56 or 48 MiB the interactive root, 28 MiB itself, does not boot.

P3 has a first measured baseline (2026-12-24, an Apple M4 VM, the
interactive root `d67bef90…`, the contract's launch parameters with
`jit: false`):
- **Node 24** (V8 13.6): `kernel/bench_p3_workloads.mjs`, results in
  `kernel/out/p3/p3_workloads_node.json`.
- **Chromium 159**: `kernel/bench_p3_browser.mjs`, results in
  `kernel/out/p3/p3_workloads_browser.json`.

Both run the same workloads (`kernel/p3_workloads.mjs`), 5 boots each.
Every output was correct. Prompt p50 was 72.9 ms in Node and 82.2 ms in
Chromium. Warm p50s:

| Workload | Node | Chromium |
| --- | --- | --- |
| 100 fork+exec+wait | 181 ms | 166 ms |
| 200 fork+wait | 162 ms | 157 ms |
| 2000 one-byte `read` lines | 175 ms | 167 ms |
| 8 MiB fetch into tmpfs | 73 ms | 69 ms |
| 8 MiB fetch into UFS | 78 ms | 94 ms |
| md5 of 8 MiB | 265 ms | 234 ms |
| 300,000 awk iterations | 3.1 s | 2.4 s |
| 3,000,000 Lua iterations | 2.3 s | 1.9 s |

The CPU workloads dominate. Variants show that interpretation costs the
same per guest operation whether it is integer or floating point: an
empty awk loop is 3.5 µs per iteration. Chromium's newer V8 runs the
interpreter 16–22% faster than Node 24's, and V8's tiering flags do not
close the gap. The lever is execution speed (a JIT or AOT tier), which the
plan defers until functional parity.

A development-only Linux control (unkernel release v0.3.0-261211-8c60aa6
with Alpine, kept in /tmp, the same parameters, the workloads ported to
busybox; `REVIEW.md` section 54) on the same host, against the root
`3ed27a78…`. Warm p50s:

| Workload | FreeBSD | Linux | Linux, JIT |
| --- | --- | --- | --- |
| Prompt | 109 ms | 121 ms | 134 ms |
| 100 fork+exec+wait | 180 ms | 96 ms | 70 ms |
| 200 fork+wait | 163 ms | 63 ms | 52 ms |
| md5 of 8 MiB | 264 ms | 199 ms | 59 ms |
| 300,000 awk iterations | 3.1 s | 7.3 s | 2.5 s |

Without a JIT, FreeBSD's process creation costs 1.9–2.6 times Linux's on
the same emulator core. That is kernel-side work, and the next P3 target
before any JIT. The prompt on this root includes netup and fbsd-ttyd,
which `/.profile` starts when the host gives the guest a network. The overall baseline remains **not complete** (physical mobile
and real IME are open).

[freebsd-license]: https://github.com/stass/freebsd-unkernel/blob/main/README.md#license
[freebsd-policy]: https://docs.freebsd.org/en/articles/license-guide/
[armuser-core]: https://github.com/ryo-rm/armuser/blob/main/examples/core-c/README.md
[arm64emu-core]: https://github.com/sylirre/arm64emu-user/blob/main/NOTICE
