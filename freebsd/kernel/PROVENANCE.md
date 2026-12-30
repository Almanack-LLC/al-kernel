<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD/Wasm Candidate Kernel — Provenance, Notices & Release Gate Status

Date: 2026-12-22

> **Status:** The isolated minimal static quick-shell candidate bundle
> (`freebsd/kernel/out/release-candidate/`, 1,325 files) now integrates Claude's
> `root-notices/1` output (868 verbatim root source & license notices under
> `LICENSES/root-notices/**`, including `contrib/gdtoa/dtoa.c` Lucent
> Technologies notice), 290 verbatim NSH notices under `LICENSES/nsh-notices/**`,
> and the hardened MIT typed host contract (`host_contract.json` `397951c8…`),
> passing all aggregate release gates locally (now eight: gate 8 is the package set's) (`release_approved: true`,
> pending independent Codex re-review to supersede `out/independent_release_review.json`).
> The overall FreeBSD/Wasm goal remains open for independent review, interactive
> `vi` root integration/acceptance, final formal 20+20 performance baseline on
> the accepted source-built NSH runtime, and IME/physical mobile acceptance.

## Clean-Room Exclusions

When fetching `stass/freebsd-src-wasm` at pin
`6fb6d50001b9277b0c624280dc450146793fcc90`, `build.sh` configures git
sparse-checkout (`--no-cone`) to **exclude** all GPL-licensed, disputed,
snapshot/park, and out-of-scope host driver files so they are never checked out
into the working tree or staged into the build:

- `sys/wasm/include/kw_emu.h` (GPL-2.0-or-later — excluded)
- `sys/wasm/include/wasi.h` (GPL-2.0-only — excluded)
- `sys/wasm/wasm/wasi.c` (GPL-2.0-only — excluded)
- `sys/wasm/wasm/swtch.S` (GPL-2.0-only — excluded)
- `sys/wasm/wasm/trap.c` (disputed notice / kwemu loop — excluded)
- `sys/wasm/wasm/park.c` (snapshots/parking out of P0 scope — excluded)
- `sys/wasm/wasm/snapshot.c` (snapshots out of P0 scope — excluded)
- `sys/wasm/dev/` (host device drivers out of P0 scope — excluded)

`build.sh` asserts that none of these paths exist in the fetched repository or
in the staged source tree prior to running `config(8)` and `bmake`.

## Authored & Derived Permissive Files in `freebsd/kernel/`

All files under `freebsd/kernel/` carry explicit permissive SPDX headers
(`BSD-2-Clause` for kernel-integrated C/assembly/config/patch files, `MIT` for
the Rust shim, build/inventory scripts, candidate host allowlist/server, and
verification runners) without reading any of the excluded GPL/disputed files or
`unkernel`'s GPL Linux patches:

| File | License | Provenance / Notices |
| --- | --- | --- |
| `clean_src/wasi.c` | `BSD-2-Clause` | Clean-room implementation from WASI preview 1 specification, MIT `js/core/wasi.ts`, BSD `sys/wasm/include/wasm.h`, and official FreeBSD `sys/dev/random/randomdev.h` / `sys/sys/random.h` |
| `clean_src/swtch.S` | `BSD-2-Clause` | Clean-room implementation from MIT `js/core/kernel.ts` (`unkernel.wasm_switch_to` and `ret_from_fork` contract) and BSD `sys/wasm/wasm/{machdep,vm_machdep,genassym}.c` |
| `clean_src/armuser_glue.c` | `BSD-2-Clause` | Clean-room `armuser-core` glue, deferred TLB queue, `wasm_armuser_sx` serialization, and EL0 loop written against pinned MIT `armuser/{cpu.h,mem.h,version.h}` and BSD `sys/wasm/wasm/{pmap,machdep}.c`. **`cpu_fetch_syscall_args()` is derived from official FreeBSD `sys/arm64/arm64/trap.c` (pinned upstream commit `a9067a537fb2f664ac96d33bcb1b6d424a7116ed`); the original `Copyright (c) 2014 Andrew Turner` notice, two BSD-2-Clause conditions, and disclaimer are retained verbatim in the file header and must be preserved in source and binary distributions.** |
| `clean_src/wasm_sync.c` | `BSD-2-Clause` | Syncer delays and the host's full sync, written from scratch against MIT `js/core/kernel.ts` (`WASM_IRQ_SYNC`, `wasm_sync_begin`, `wasm_sync_end`) and FreeBSD's kernel sources |
| `clean_src/kpark_noop.h` | `BSD-2-Clause` | Clean-room no-op `KPARK_*` macros matching BSD `sys/sys/kpark.h` |
| `clean_src/armuser_shim/lib.rs` | `MIT` | Production `no_std` shim wrapping pinned MIT `ryo-rm/armuser` (`efce9bbf…c788a`) + MIT opt-in patch `../p0/wasm64/patches/0001-core-opt-in-embedder-allocator-names.patch` |
| `conf/UNKERNEL_SLICE` | `BSD-2-Clause` | Official FreeBSD kernel configuration enabling `MD_ROOT`, `MD_ROOT_MEM`, `MD_ROOT_FSTYPE="tarfs"`, `TARFS`, `TMPFS`, `FFS`, `COMPAT_FREEBSD15`, `INET`, `CC_CUBIC`, `md`; excludes `ZSTDIO`, `GEOM_UZIP`, `xz`, and all `kw*` devices |
| `conf/DEFAULTS`, `conf/options.wasm`, `conf/UNKERNEL.hints` | `MIT` | Clean-room MIT replacements (adopted from `license/proposed/conf/`) replacing the port's three unlicensed configuration files (`sys/wasm/conf/DEFAULTS`, `sys/conf/options.wasm`, `sys/wasm/conf/UNKERNEL.hints`) |
| `patches/0001-wasm-first-slice-clean-wiring.patch` | `BSD-2-Clause` | Wires `Makefile.wasm` (`--fatal-warnings`, `ARMUSER_LIB`, drops `--export=kw_resume`), `files.wasm`, `md_var.h`, `machdep.c` (including `wasm_poweroff` at `SHUTDOWN_PRI_FIRST - 2`), `pmap.c` (adding `wasm_pmap_lookup()`), `vm_machdep.c`, and `exec_machdep.c` |
| `patches/0002-wasm-restore-vm_machdep-notice.patch` | `BSD-2-Clause` | Adopted from `license/proposed/restore-vm_machdep-notice.patch`; restores Andrew Turner's 2014 BSD-2-Clause copyright, conditions, and disclaimer in `sys/wasm/wasm/vm_machdep.c` |
| `patches/0005-wasm-console-irq-input.patch` | `BSD-2-Clause` | `sys/wasm/wasm/console.c` takes input on `WASM_IRQ_CONSOLE`: the IRQ filter enqueues a task on `taskqueue_fast`, which runs the poll body (`kwcons_poll()`); the 50 Hz callout stays as the fallback |
| `patches/0006-wasm-sched-quantum.patch` | `BSD-2-Clause` | `sys/wasm/wasm/clock.c` sets ULE's timeshare quantum (`kern.sched.ule.quantum`) to 24 ms at boot, after `sched_initticks()`, so an interactive shell woken by a key does not wait the default ~94 ms slice behind a CPU-bound process; the tunable `machdep.wasm_sched_quantum_us` overrides it, and 0 keeps ULE's default |
| `patches/0007-vfs-syncer-delays.patch` | `BSD-2-Clause` | `sys/kern/vfs_subr.c` and `sys/sys/mount.h`: `vfs_syncer_set_delays()` and `vfs_syncer_get_delays()`, and the read-only sysctl `kern.syncdelay` |
| `patches/0008-wasm-host-sync.patch` | `BSD-2-Clause` | Wires `wasm_sync.c` into `files.wasm`, and declares `wasm_blk_sync()` in `sys/wasm/include/wasm.h` |
| `patches/0009-vm-kmem-wait-flag.patch` | `BSD-2-Clause` | `sys/vm/vm_kern.c`: the kernel memory allocator without mappings (`VM_KVA_FLAT`) read the caller's `M_WAITOK` from a field that only a `NUMA` kernel fills in; a stray bit made an allocation that must not wait sleep |
| `candidate_manifest.json`, `candidate_manifest_stock.json`, `make_candidate_manifest.mjs`, `host_allowlist.mjs`, `host_contract.mjs`, `test_host_contract.mjs`, `serve_candidate.mjs`, `run_candidate_node.mjs`, `nsh_host.js`, `build_nsh_candidate.sh`, `build_release_candidate.mjs`, `wisp_relay.mjs`, `release_gate.mjs`, `test_release_candidate.mjs`, `test_root_build_fixes.mjs`, `test_host_packaging.mjs`, `test_nsh_candidate.mjs`, `evidence.mjs`, `nsh_page_driver.mjs`, `run_battery.sh`, `test_p2_recovery.mjs`, `test_p2_ctrlc_flood.mjs`, `test_p2_raw_utf8.mjs`, `test_wisp_relay_unit.mjs`, `test_tty_host_unit.mjs`, `test_server_requests.mjs`, `bench_p2_data_cost.mjs`, `test_nsh_ui_batch.mjs`, `test_nsh_dev_ui.mjs`, `run_node.mjs`, `run_chromium.mjs`, `test_xpage/*`, `test_guest_accept/*`, `build.sh`, `inventory.py` | `MIT` | Clean-room candidate build (mode-isolated `candidate` vs `el0_test_inject`), pinned candidate manifests/generator (fail-closed `--root-manifest`), exact-`MIT` 41-file host allowlist, versioned MIT typed host contract (`host_contract.mjs` -> `host_contract.json` with direct Wasm binary section verification & JSPI capability pre-flight), standard Node/browser candidate entry points, source-built `terminal-page` NSH candidate builder/verifiers, isolated release-candidate packager (explicit allowlist, dynamically derived exact-grant SPDX 2.3.1 + CycloneDX 1.5 SBOMs, bundled verbatim `LICENSES/` + `NOTICES.txt`, full ustar tar audit, mandatory per-file/ELF hash & root-notice fail-closed aggregate release gate), root `build.sh` quoting/propagation regressions, and separate guest acceptance tooling; strictly separated from legacy `freebsd/boot.json`, `freebsd/serve.ts`, GPL-headered `HOST_ABI.md`, and `pnpm` dist |

## Host Serving Guard & Packaging Scope

- The Node and browser candidate runtime depends solely on the **44 regular
  files** forming the static transitive import closure of
  `js/core/kernel.ts`, `js/core/net.ts`, `js/core/net-fetch.ts`,
  `js/core/net-wisp.ts`, `js/node/net.ts`, `fbsd_tty_host.mjs`,
  `fbsd_idb_disk.mjs`, `fbsd_file_disk.mjs` and `fbsd_full_sync.mjs` (the
  last four served as `/js/fbsd/tty-host.mjs`, `idb-disk.mjs`, `file-disk.mjs`
  and `full-sync.mjs`), all verified by `host_allowlist.mjs` and
  `test_host_packaging.mjs` to carry an **exact full `SPDX-License-Identifier: MIT`**
  expression (mixed expressions such as `MIT OR GPL-2.0-only` or `MIT AND ...`
  are rejected).
- `serve_candidate.mjs` validates artifacts against `candidate_manifest.json`
  and `PIN.json` (expected SHA-256, byte size, project provenance commits,
  compiled Wasm import/export policy, and unconditional blocking of known
  legacy/dev-control hashes even when renamed).
- Legacy `pnpm build` (which copies GPL Linux `js/unkernel.wasm`) and
  `freebsd/boot.json` / `freebsd/serve.ts` remain confined to explicit
  development control and are never referenced or served by the candidate path.
- **Source-built `terminal-page` NSH 0.9.0 site:** `build_nsh_candidate.sh`
  verifies the pinned source-built NSH 0.9.0 CLI (`65af304e…`), runtime
  (`nsh-browser.wasm` `9fa21afb…43079`, `nsh.js` `a122fbd2…`, 30-file `browser/`
  loader tree `2c9cbe40…`), `0001-web-terminal-page.patch` (`bcfe24db…`),
  `build/provenance.json` (`eee4d7ae…`), and `LICENSE-APACHE` (`ec75427a…`),
  binds `NSH_RUNTIME` to the verified source-built runtime, packages real
  `freebsd/nsh/App.tsx` + `nsh_host.js` unmodified (zero post-hoc HTML edits;
  `syntaxes`, `math`, and `zstd` are natively omitted), and asserts 108/108
  byte-for-byte identity with `terminal-page/gate/files.tsv` (`5f04af02…`).
- **Component & aggregate compliance boundary:** Matching the HTTP host
  allowlist and candidate manifest is a serving guard only. Authoritative
  zero-GPL compliance for the minimal static quick-shell bundle is enforced
  fail-closed by `release_gate.mjs` across all 7 independent gates (requiring
  real `kclosure.py`, `closure.py --root-tar`, and `nsh-gate-report/1`
  directories with hash-bound reports, official Ajv SPDX 2.3.1 / CycloneDX 1.5
  schema validation, and 1:1 verbatim notice verification).

## Development Candidate Object Inventory (NOT a Release License Gate)

`inventory.py` inspects `config(8)`'s generated `Makefile`, `bmake`'s
`SYSTEM_OBJS + vers.o`, and the actual archive members of
`libarmuser_kernel_shim.a` via `llvm-ar t`, producing
`out/object_inventory.json` and `out/object_inventory.tsv`:

- **480** FreeBSD kernel `.o` files mapped from `SYSTEM_OBJS + vers.o`
- **398** archive members inspected on disk in `libarmuser_kernel_shim.a`
  (`1` MIT `armuser_core` + `armuser_kernel_shim` LTO object, `397`
  `MIT OR Apache-2.0` Rust `core`/`compiler_builtins` members with
  `drop_builtin_mem.sh` applied)
- **0** `ZSTDIO` objects selected (no dual-licensed zstd files)
- **0** `kwemu` / `kw_*` / `a64.` symbols in `kernel64.wasm`'s 7,070-function
  name section
- **5** objdir-generated objects explicitly flagged as
  `GENERATED_NEEDS_GATE_TRACE` (`vers.o`, `config.o`, `env.o`, `hints.o`,
  `vnode_if.o`)

### Remaining Requirements Before Release License Gate Closes (Fail-Closed)

`out/object_inventory.json` records
`"status": "dev_candidate_inventory_not_release_gate"`. It **cannot** be cited
as a release-grade zero-GPL proof until all of the following are implemented
and passed:

1. **Linker map + archive member closure:** Pass `--Map=...` to `wasm-ld` and
   derive the exact linked object and archive-member closure from the linker
   map rather than assuming `SYSTEM_OBJS` + archive listing equals the linked
   closure.
2. **Header (`.depend`) and generator provenance:** Walk every `.depend.*.o`
   file to audit every included header and trace the exact generator script and
   input file for every objdir-generated C/header file (`GENERATED_NEEDS_GATE_TRACE`,
   `*_if.c` / `*_if.h`, `sched_ule_ns.h`).
3. **Fail-closed SPDX allowlist:** Replace heuristic header classification with
   a strict SPDX allowlist rejecting any non-allowlisted expression (LGPL,
   AGPL, `LicenseRef-*`, unreviewed dual licenses, unknown header text).
4. **Upstream BSD notice review & binary notice bundle:** Settle the permissive
   notice review for the 15 added `sys/wasm` files listed in
   [freebsd/p0/port-provenance.md](../p0/port-provenance.md) ("Notices to
   review"), and assemble the required binary-distribution copyright/disclaimer
   notice bundle (including FreeBSD, Regents of the University of California,
   Andrew Turner 2014 BSD-2-Clause, `ryo-rm/armuser` MIT, and Rust `core`
   MIT/Apache-2.0 notices).
5. **Negative fixture test:** Add a failing license-gate fixture (e.g., linking
   a forbidden `kw_*` symbol or GPL-tagged source) proving the gate rejects it.
6. **Full-package minimal quick-shell closure & remaining project gates:**
   - **Kernel closure + `kernel-notices/1` (`kclosure.py` + `knotices.py`):**
     PASS (`ceceb2c1…bbe8` -> `73869b6d…692e`, strict WASI minimal initrd
     rights `FD_READ|FD_FILESTAT_GET = 0x200002`, `inheriting = 0`; 421 inputs,
     1,160 files, 0 vetoes, 993 verbatim notices bundled under
     `LICENSES/kernel-notices/**` incl. `sys/kern/kern_ntptime.c` University of
     Delaware & `sys/kern/subr_rman.c` M.I.T. disclaimers, 1,045 `report_files`,
     0 problems; independently rerun by Codex with byte-identical `summary.json`
     `b3bce2158f285cd75849aab78ecf1268a123fe8dc6f9759222b67b4fa5f80141`, pinned
     in trusted source `PIN.json`).
   - **Root closure + final ELF binding + `root-notices/1` (`freebsd/root/closure.py` + `notices.py`):**
     PASS (independently verified by Codex in `out/independent_root_review.json`
     for both minimal `00deff6c…a6f1` / `summary.json` `14ea3001…` with 868
     verbatim notices incl. Lucent Technologies `contrib/gdtoa/dtoa.c`, and
     interactive `d6f9bc3e…af75` / `summary.json` `51b7e4fe…` with 1,163
     notices + byte-identical `cap_mkdb` DB `c1a7dbb7…`; both profiles pinned in
     trusted source `PIN.json`).
   - **Source-built `terminal-page` NSH 0.9.0 closure (`nshclosure.py`,
     schema `nsh-gate-report/1`):** PASS (`vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate-2026-12-22`,
     `summary.json` `2b59166f…` & `files.tsv` `5f04af02…` pinned in trusted
     source `PIN.json`, mandatory `summary.report_files` verified 1:1 on disk,
     0 vetoes, 108/108 reproduced files, 2,282 compiled sources, 191 units,
     146 audited packages, 290 verbatim notice files bundled under
     `LICENSES/nsh-notices/`).
   - **Trusted-source `PIN.json` anchoring (`release_gate.mjs`):**
     `evaluateReleaseGate` anchors expected kernel/root/NSH summary pins to
     checked-in `freebsd/kernel/PIN.json` (`95e02dcc…`), requires byte-identical
     `bundleDir/PIN.json == trusted PIN.json`, and rejects coherent notice
     omission and repinned-bundle attacks (`test_release_candidate.mjs` 31/31).
   - **Delivered MIT typed host contract (`host_contract.mjs` -> `host_contract.json` `897a988f…`):**
     PASS (21/21 in `test_host_contract.mjs` on Node v24.24.0 & v26.15.0). Bound
     to `kernel32.wasm` (`73869b6d…`) and `initrd.tar` (`00deff6c…`), verifying
     all 16 typed function imports (and 4 suspending flags), 5 typed exports,
     `memory32` non-shared limits, tested `256 MiB` profile without unmeasured
     min/max, race-free `cmdline: "-s vfs.root.mountfrom=tarfs:/dev/md0"`,
     isolated `preopen_dir: "/"` (`host_os_root_mapped: false`,
     `backing_model: "isolated_readonly_dir_or_virtual_single_file_mount"`),
     minimal WASI initrd rights `0x200002` / `0x0`, named continuation lifecycle,
     live JSPI + `i64` probe, strict-WASI positive/negative boots, and explicit
     exclusion of GPL-headered `HOST_ABI.md`.
   - **Still open for the overall FreeBSD/Wasm goal:**
     - Independent final Codex/Claude review & sign-off of the frozen 2,318-file
       bundle and trusted-source `PIN.json` gate fix (`out/independent_release_review.json`).
     - Final formal 20+20 cold performance baseline (`bench_baseline.mjs --accepted-runtime`)
       after independent review of the frozen bundle.
     - Optional separate release-bundle packaging of the interactive `vi` root
       (`d6f9bc3e…`).
     - Real browser IME and physical iOS/Android mobile acceptance (`out/mobile_readiness_review.json`
       confirms no Android device, Apple entries simulated only, sibling mobile
       app factory currently Linux-specific).
