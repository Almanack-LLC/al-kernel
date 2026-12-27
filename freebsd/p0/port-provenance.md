<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Almanack LLC -->

# P0 · Provenance of the FreeBSD/Wasm reference port

Audit of 2026-12-20 for [PLAN.md](../PLAN.md), P0 "Audit and rebuild the
kernel port". It records where the demo's kernel and root image come from,
what cannot ship under the release licensing requirement, what can be kept,
and what closes the gate. Findings are traced to file headers, upstream
files, build scripts and the built artifacts. None rests on a repository's
top-level license or on a keyword search alone.

## Pins examined

| Input | Pin | Checked |
| --- | --- | --- |
| Kernel source | `stass/freebsd-src-wasm` `6fb6d50001b9277b0c624280dc450146793fcc90` | 70 commits on top of the base below, all by Stanislav Sedov: 189 files, 124 added and 65 modified (+25041/−192) |
| Upstream base | `a9067a537fb2f664ac96d33bcb1b6d424a7116ed` | Fetched by hash from `freebsd/freebsd-src` |
| Host and CPU engine | `stass/unkernel` `a9cca32ff088987c996c231603108bc7d6dbad4d` | `LICENSE` is GPL-2.0, and its README says the project is GPL-2.0-or-later unless a file says otherwise. `kernel/patches/linux` and `include/kw_emu.h` were compared |
| Build and image scripts | `stass/freebsd-unkernel` `6b2a2a6fb05d29d4363bdcb5d67cdf34ef8c3828` | `scripts/kbuild.sh`, `docs/build.md`, `scripts/mkdistro.sh`, `scripts/mkworld.sh`, `scripts/mkroot.sh`, `guest/kwtty`, and the License section of `README.md` |
| Wayland relay | `stass/wland` `79c8cbb6c9cc572af3ea88583afc9edfe99e05d4` | `LICENSE` |
| Kernel artifact | `kernel-47269b8784341b76.wasm`, SHA-256 `47269b87…ae32d7` | Imports, exports and the name section |
| Root artifact | `minimal-960d15ddef7d8a66.uzip`, SHA-256 `960d15dd…b033f3` | Decompressed (2972 zstd blocks, 214708224 bytes of UFS) and directory entries read |

## Method

The scripts and their outputs are in `/private/tmp/al-kernel-p0-provenance/`
(`SHA256SUMS` lists them). Nothing there ships, and nothing was built. All
fetches are partial clones (`--filter=blob:none`) of public repositories
at the pins above. Python runs with `-I`.

1. `scan.sh REPO BASE HEAD` lists every changed file with its line counts,
   its SPDX expression, its copyright lines, and comments that name a source
   (`From unkernel`, `adapted`, `Linux`, ...). Output: `out/scan.tsv`.
2. `bsdorigin.py` compares each file added under `sys/wasm` with every
   file of the same name in the base's `sys/{arm64,riscv,amd64,arm,powerpc,x86}`
   (`difflib` line ratio). Output: `out/bsdorigin.tsv`. For the files that
   score 0.95 or more, git blob hashes then decide whether a file is
   byte-identical to its upstream file.
3. `overlap.py` and `shared.py` measure normalized line overlap of each
   changed file with the files that unkernel's GPL Linux patches add
   (`kernel/patches/linux` at `a9cca32`), and print the shared lines.
   Output: `out/overlap.tsv`.

Ratios, overlaps and counts of matching lines are leads to check by
reading the files, not findings. A line counts as matching after its
whitespace is collapsed, so short or idiomatic lines also match by
coincidence. This report calls a file identical only when its blob hash
equals the upstream file's, and calls a file GPL only when its own header
says so or a reviewer traced the code by reading it.
4. `cfgsel.py` approximates config(8). It evaluates `sys/conf/files` and
   `sys/conf/files.wasm` for `DEFAULTS` plus `UNKERNEL` and selects 610
   sources (`out/selected.txt`). Of these, 606 were checked out and
   classified (`out/sel-lic.tsv`); the other 4 are generated headers,
   covered below. The evaluator does not handle every config(8) rule, so
   use it as an inventory aid. It is not the list of linked objects (see
   gate condition 3).
5. `uzip.mjs` decompresses the root image block by block, read only. A
   probe then reads UFS2 directory entries for the components named in
   the image scripts.

## Result

### First dependency that cannot be reused: the kwemu CPU engine

The kernel is designed around **kwemu**, unkernel's AArch64 user-mode
emulator, which is GPL-2.0-or-later.

- **Source.** `sys/wasm/include/kw_emu.h` says it is GPL-2.0-or-later and
  describes itself as the contract between the wasm Linux kernel and kwemu.
  Its normalized lines overlap 0.99 with unkernel's
  `arch/wasm/include/asm/kw_emu.h`, which agrees with that header. Commit
  `03db85f` ("wasm: port the riscv pmap") added it, which makes it the
  first GPL file in the series. The skeleton commit `33225e8` already
  defines a user thread's trap frame as kwemu's register file.
- **Link input.** `sys/conf/Makefile.wasm` links `${KWEMU_LIB}`, a wasm64
  `libkwemu.a`. `scripts/kbuild.sh` and `docs/build.md` take it from a
  local path (`/Volumes/Optaine/fbsd-unkernel/kwemu/libkwemu.a`). That
  file is copied out of a container's `zig-out/lib` and is pinned by
  neither hash nor commit. **Its provenance is therefore unresolved even
  apart from its license.**
- **Artifact.** The demo kernel's name section has kwemu's entry points:
  `kw_run`, `kw_cpu_init`, `kw_set_isa`, `kw_abi_version`, `kw_host_reset`,
  `kw_clear_reservation`, `kw_flush_tlb_range` and `kw_flush_tlb_all`. It
  also has the Zig symbol `a64.jit.emit`, from kwemu's JIT.
- **Upstream statement.** The `freebsd-unkernel` README says that code
  derived from unkernel keeps its GPL-2.0 notice, and that the kernel links
  kwemu, so a built kernel is distributed under the GPL.

### GPL code in the kernel port

| File | Label | Traced to | Evidence | Disposition |
| --- | --- | --- | --- | --- |
| `sys/wasm/include/kw_emu.h` | GPL-2.0-or-later | unkernel `include/kw_emu.h` | Its own header; overlap 0.99 | Replace with the new CPU core's interface |
| `sys/wasm/wasm/wasi.c` | GPL-2.0-only | unkernel `arch/wasm/kernel/wasi.c` (the Linux arch patch, GPL-2.0-only) | Header says "From unkernel"; 0.26 overlap | Rewrite clean from the WASI preview 1 specification and the MIT host (`js/core/wasi.ts`) |
| `sys/wasm/include/wasi.h` | GPL-2.0-only | unkernel `arch/wasm/include/asm/wasi.h` | Header says "From unkernel"; 0.35 overlap | Rewrite as for `wasi.c` |
| `sys/wasm/wasm/swtch.S` | GPL-2.0-only | unkernel `arch/wasm/kernel/entry.S` | Header says "From unkernel"; 0.55 overlap | Rewrite from the host contract that `js/core/kernel.ts` (MIT) documents |
| `sys/wasm/wasm/trap.c` | BSD-2-Clause, Sedov only | Lead: its user-mode loop may derive from unkernel's GPL `arch/wasm/kernel/traps.c`; not confirmed by reading | 19 matching lines, among them `KW_SLICE 200000ULL`, `KW_ENTRY_COST 1000ULL`, the ABI version check and the kwemu event cases | Replace with the new core's loop, which removes the question; until then do not rely on its BSD label |

The 610 selected sources contain no other GPL-only file. In the selected
official code, the 22 zstd files (`ZSTDIO`) are offered under BSD or
GPLv2, which is a choice to record.

### GPL and copyleft code in the root image

The image scripts name these components, and their files are present in
the decompressed image. The image carries no GPL or MPL license text.

| Component | In the image | Source and license | Disposition |
| --- | --- | --- | --- |
| `kwtty`, the host agent | File entries `kwtty` (binary and rc.d) | `freebsd-unkernel` `guest/kwtty/kwtty.c`: GPL-2.0-or-later, which says it is unkernel's `guest/src/kwtty.c` ported | Exclude, or reimplement clean on a reviewed transport (P2) |
| `libvulkan_kw.so`, the Vulkan ICD | File entries `libvulkan_kw.so`, `kw_icd.json` | unkernel `vk/icd/*.c` at the checked-out commit: GPL-2.0-or-later | Exclude |
| `wlandr`, the Wayland relay | File entries `wlandr` (binary and rc.d) | `stass/wland`: Zig sources and their binaries MPL-2.0, the rest MIT | Hold for review (weak copyleft), and out of the P0 image |
| `kwbox`, `csh`, `ee` and the FreeBSD sets | File entries present | FreeBSD world built from the same tree as pkgbase packages | Not inventoried here: see gate condition 5 |

### Notices to review (permissive)

These 15 added files are labelled BSD-2-Clause with only Sedov's copyright,
and each has matching lines with an official FreeBSD file that has other
copyright holders. A match is a lead. A reviewer decides, file by file and
by reading, whether upstream code was copied. Where it was, the upstream
notice must be kept (BSD licenses require it): restore it, or rewrite the
code. This is not a GPL question either way. `vm_machdep.c` says itself
that it is "Adapted from arm64's vm_machdep.c", so it is the first to
review.

| File | Closest upstream | Matching lines (lead) | Upstream holders |
| --- | --- | --- | --- |
| `wasm/vm_machdep.c` | `arm64/arm64/vm_machdep.c` | 42 | Andrew Turner |
| `wasm/machdep.c` | `riscv/riscv/machdep.c` | 30 | Andrew Turner, Ruslan Bukin |
| `wasm/trap.c` | `riscv/riscv/trap.c` | 23 | Ruslan Bukin (also GPL-derived; see above) |
| `include/cpu.h`, `include/pcpu.h` | `riscv/include/` | 13 each | Ruslan Bukin; Luoqi Chen |
| `include/md_var.h` | `arm64/include/md_var.h` | 11 | Bruce D. Evans |
| `include/cpufunc.h`, `include/pmc_mdep.h` | `riscv/include/` | 10 each | Ruslan Bukin; Rui Paulo |
| `include/frame.h`, `include/pcb.h`, `wasm/autoconf.c` | arm64, riscv | 6 each | Andrew Turner and The FreeBSD Foundation; Ruslan Bukin |
| `include/proc.h`, `wasm/clock.c`, `wasm/genassym.c` | riscv, powerpc, arm64 | 3–5 | Regents of the University of California; Wolfgang Solfrank, TooLs GmbH, Benno Rice; Olivier Houchard, Andrew Turner |
| `include/ifunc.h` | `arm/include/ifunc.h` | 0 (0.34 structural) | Michal Meloun; check before keeping |

### Code that implements the host interface

The drivers `kwblk`, `kwnet`, `kwsnd`, `kwvirtio` and `kwvsock`, together
with `wasm.h`, `snapshot.c` and `machdep.c`, are BSD-2-Clause, Sedov's.
Their overlap with unkernel's GPL drivers is 0 to 8%. Every shared line
printed by `shared.py` belongs to the host interface: import names and
signatures such as `wasm_driver_block_submit`, request structure names and
operation constants. This measure found no shared driver logic, but it
does not exclude a rewrite of it; the files still need a reading. The same interface is documented in
the MIT SDK (`js/core/block.ts`, `net.ts`, `sound.ts`, `virtio.ts`,
`vsock.ts`, `kernel.ts`). Keep them as candidates once their structure
layouts are re-derived from those MIT files and recorded. `kwgpu` brings
`virtgpu_drm.h` (MIT; Precision Insight, VA Linux, Red Hat), whose notice
must ship with it.

### Machine-independent changes

Of the 65 modified files, none changes a license header. Their added
lines barely overlap unkernel's patches: the highest is 0.14, on
`#ifdef __wasm__`. The changes live in files under BSD-2, BSD-3, BSD-4 and
MIT-CMU expressions (`kern`, `vm`, `fs`, `geom`, `netinet`, `sys`, `conf`,
`share/mk`). Contributions to those files take the file's license. The park
and snapshot points (`kpark.h`, the park commits) carry over the design of
unkernel's Linux parking; the overlap check found no shared code. Snapshots are out of
scope until P3, so leave them out of the first audited build rather than
review them now. `sys/sys/vm_sockets.h` keeps only Linux's ABI names (three
CID constants and the structure name) and has its own BSD layout: keep it.
`rescue/kwbox/Makefile` is BSD-2-Clause.

### Selected official FreeBSD code

The classification of the 606 checked-out sources: 228 BSD-2-Clause,
193 BSD-3-Clause, 85 with BSD license text but no SPDX, 16 BSD-4-Clause,
13 public domain, 11 other permissive notices, 3 Beerware, and 15
combinations of BSD, MIT-CMU and Beerware. The GPL-only files are the two
listed above (`wasi.c`, `swtch.S`). For the remaining sources:

- **zstd** (`sys/contrib/zstd`, 22 files): BSD-3-Clause OR GPL-2.0.
  Record the BSD-3-Clause election, with zstd's LICENSE, in the SBOM.
- **zlib** (10 files): Zlib license, stated in `zlib.h`.
- **ck** (11 files) and **libnv**: BSD-2-Clause.
- **xz-embedded**: public domain. Its `linux/` directory name is upstream
  layout only.
- **Files without a header**: `dev/fb/fb_if.m`, `kern/stack_protector.c`
  and `libkern/bcd.c` ("cannot be copyrighted") are covered by FreeBSD's
  collection license (`COPYRIGHT`). `kern/init_sysent.c` and
  `kern/syscalls.c` are generated from `syscalls.master`. Record each one.
- **Generated headers**: `feeder_eq_gen.h`, `feeder_rate_gen.h`,
  `snd_fxdiv_gen.h` and `sched_ule_ns.h` come from BSD-2-Clause awk
  scripts in `sys/tools` (`sched_impl_ns.awk`: The FreeBSD Foundation).

### Kept components

| Component | Keep | Condition |
| --- | --- | --- |
| Official FreeBSD at `a9067a5` | Yes | Re-pin to a published release or branch point, and record the zstd election and the files without headers |
| Machine headers taken from arm64 and riscv: 56 byte-identical to their upstream files (equal blob hashes); `bus_dma_impl.h`, `counter.h`, `dump.h` and `kdb.h` change 1 or 2 code lines | Yes | Their notices are unchanged |
| Sedov's BSD-2 port code (`pmap.c` adapted from riscv's BSD-4 file, `busdma`, `exec`, `elf`, `ptrace`, `sigtramp`, `sys_machdep`, `uaccess.c`, `console.c`, `link_wasm.c`, `stubs.c`, `nexus.c`) | Yes, after review | Settle the notices listed above. Re-derive whatever touches the trap frame from the new core's register layout |
| MI patches for VM_KVA_FLAT, tarfs, geom_uzip, unmapped I/O, typed SYSINIT and method calls, ffs and the CPU_POLL_HINT hook | Yes | Carry them as reviewed patches over the pinned base |
| Host-interface drivers `kwblk` (P0), and `kwnet`, `kwvsock`, `kwsnd`, `kwvirtio`/`kwgpu` (P2 or later) | Candidates | Re-derive the layouts from the MIT SDK, and leave the later drivers out of the first audited config |
| Park, snapshot and VM-generation changes | Not for P0 | Re-review if snapshots return in P3 |
| `kw_emu.h`, `wasi.c`, `wasi.h`, `swtch.S`, the kwemu part of `trap.c`, and `libkwemu.a` | No | Replace (see above) |
| Root components `kwtty`, `libvulkan_kw.so`, `wlandr` | No (`wlandr` held for review) | Build the P0 root without them |

## Gate conditions

The P0 port gate closes when all of the following hold. The demo pair
(`47269b87…`, `960d15dd…`) and `freebsd/boot.json` stay development
controls, kept out of any release, its manifests and its fallback URLs.

1. **No kwemu.** No kwemu source or object is in the build: no
   `kw_emu.h` and no `KWEMU_LIB`, and no `kw_*` entry point or `a64.`
   symbol in the kernel's name section. The CPU core is pinned by commit
   and hash, and its link closure is inventoried.
2. **No GPL host glue.** Clean replacements of `wasi.c`, `wasi.h`,
   `swtch.S` and the kwemu loop of `trap.c` are written from the WASI
   specification and the MIT SDK. Record who wrote them and which sources
   they used, without reference to the GPL files.
3. **The linked inventory.** It comes from the real build: the object
   list of `make` and config(8)'s own output, not `cfgsel.py`. Every object
   maps to a source with a recorded SPDX expression, or to a documented
   generator. No object is GPL-only, unresolved or without a notice. The
   zstd choice is recorded as BSD-3-Clause.
4. **Settled notices.** A reviewer has read each of the 15 files above
   against its upstream file. Copied code carries its upstream notice, or
   has been rewritten.
5. **The root image inventory.** The root is built from pinned inputs
   and unpacked file by file: every file maps to a package and its license
   expression. It contains no `kwtty`, `libvulkan_kw.so` or `wlandr`, and
   any GPL-licensed base content (pkgbase sets included) is either absent
   or held for review. Its notices are shipped.
6. **Pinned toolchain.** The compiler, linker, Binaryen and the CPU
   core's toolchain are pinned with hashes. These are tools and do not
   ship, but rebuilding needs them.
7. **A failing fixture.** The license gate fails on a fixture that links
   kwemu or carries `kwtty`, and passes on the audited pair.

## Not verified

- The linked object list. `cfgsel.py` approximates config(8) and was
  not checked against a real `config UNKERNEL`.
- The FreeBSD world and package contents of the demo root, beyond the
  named components. A full file-by-file inventory belongs to gate
  condition 5.
- The `libkwemu.a` that was actually linked. It is not published, so its
  unkernel commit is unknown; the conclusion holds for any kwemu.
- Snapshot and VM-generation MI changes, beyond the overlap check.
- That the drivers re-derive cleanly from the MIT SDK. This is expected,
  but only the overlap was measured.

## Independent review of the armuser freestanding harness

Reviewed on 2026-12-20, final form (`freebsd/p0/armuser/`, build.sh
without an upstream patch). The user rebuilt it independently and got the
same two SHA-256 values.

| Output | SHA-256 | Imports |
| --- | --- | --- |
| `armuser_p0_zero_import.wasm` (primary: unmodified core, 8-line `no_std` shim, allocator in `harness.c`) | `471c60ce4ac0e73fe3e5bb73c76d52a8da9041841094dd251df166e5a25b156f` | none |
| `armuser_p0_spike.wasm` (control: unmodified core, `--cfg=armuser_freestanding`) | `bcbe918823ff9ce0ee97c0df5cd68ffc73381cad11cd12bdb90c8828d6fd7aad` | `env.calloc`, `env.free` |

Confirmed:

- **Pins.** armuser `efce9bbf…788a` is `main` and `HEAD` upstream
  (`git ls-remote`). build.sh checks the tarball's SHA-256
  (`aa693331…3846`), unpacks it into a new `mktemp` directory on every
  run and deletes it afterwards. An unpacked copy compared file by file
  with a fresh extraction showed no difference. `LICENSE` (MIT, Ryo
  Kishida) and `THIRD-PARTY-NOTICES` match upstream byte for byte, and a
  mismatch stops the build (`set -e`).
- **License closure.** armuser-core has no crate dependencies. The link
  adds only `core` and `compiler_builtins` 0.1.160 from rust-src (MIT,
  Apache-2.0 WITH LLVM-exception, or MIT OR Apache-2.0), with its memory
  builtins dropped by upstream's `tools/drop_builtin_mem.sh`. The harness,
  shim and scripts are MIT (Almanack LLC).
- **No Linux layer, Emscripten, WASI or kwemu.** The imports are as
  above; neither module contains a `kw_`, `armu_linux`, `emscripten` or
  `wasi_` string.
- **Runs.** `node run_node.mjs` started from `/` (cwd-independent):
  exit 0, 8 of 8 cases passed in each module, no live allocations at the
  end. `run_chromium.mjs` (Chrome 159.0.8154.108, headless): exit 0, the
  same result.

Fixes still needed (they do not change the result above):

1. `run_chromium.mjs` hangs when Chrome exits before the report arrives:
   after the 20 s timeout it kills the child and waits for an `exit`
   event that has already fired. Reproduced with
   `ARMUSER_P0_CHROME=/usr/bin/true`: no output, killed by `timeout 45`
   (exit 124). Fix: wait for `exit` only while `child.exitCode` and
   `child.signalCode` are both null, and report an early exit as a
   failure.
2. Both runners pass when `failMask` is 0, even with allocations still
   live. Fail when `liveBlocks` or `liveBytes` is not 0.
3. In the control module, `importFreeCalls` (192) exceeds `totalFrees`
   (104), which suggests `free(NULL)` calls; record that, or count them
   apart.
4. This proves wasm32 only. The kernel is wasm64 and is lowered to 32-bit
   memory afterwards ("Kernel build path" below): the wasm32 harness does
   not stand in for that step.

### Integration constraint: stale decoded code across engines and addresses

The armuser headers at the pin (`mem.h`, `cpu.h`) make decoded code a
property of one engine, indexed by guest virtual address. A guest store
invalidates code decoded at the stored address in the same engine, and only
through the page map (`armu_mem_map`): stores into a direct or frame region
invalidate nothing. A guest `ic ivau` drops the code at its address in its
own engine, and the host learns nothing of it. `armu_mem_write`, a replacing
map, an unmap and `armu_code_invalidate` drop code in one engine for one
range. Test T8c of the harness shows the consequence in one engine: after a
store through a read-write alias, the read-execute alias runs the old
instruction until an `ic ivau` at the execute address. Nothing invalidates
across engines.

On the hardware FreeBSD/arm64 targets, cache maintenance names a virtual
address but acts on the memory behind it, so one physical page with several
mappings stays coherent once the writer issues `ic ivau` (CTR_EL0 reports
DIC = 0, so a correct guest always does). Legal programs rely on this: a JIT
that maps one page read-write at one address and read-execute at another,
a `MAP_SHARED` object written by one process and executed by another, and
the kernel writing a page that a process has mapped executable. A
production pmap must therefore deliver that coherence. It must not make
"no page is writable and executable at once" a rule of the system: such a
rule would refuse programs that FreeBSD/arm64 runs.

What each mechanism needs:

| Mechanism | What armuser provides | What the pmap must add | Needed for |
| --- | --- | --- | --- |
| Explicit invalidation by the host | `armu_code_invalidate(e, va, size)`, cheap where no code was decoded; also implied by `armu_mem_write`, replacing maps and unmaps | A call for every (engine, address) mapping executable a physical page that the kernel writes through its own pointer (`copyout`, `uiomove` into a mapped page, page copy and zeroing of a page still mapped), and for every frame-region pointer change | Every profile |
| Tracking of shared physical pages | Nothing: no reverse map, no physical address | A reverse map from each physical page to its (engine, address, protection) mappings, covering unmanaged mappings too; FreeBSD's pv lists are the natural place. It gives the targets of an invalidation, not its moment | Any profile in which a page is executable in more than one place, or executable in one and writable in another |
| A hook on the guest's `ic ivau` | Only `ARMU_RUN_TRAP_SYSREG`, which stops the run at every `mrs`, `msr` and `sys` instruction (`dc`, `ic`), the pc left at it; the JIT keeps running with it (`crates/core/src/jit/mod.rs`) | Emulate each trapped instruction: for `ic ivau`, translate the address (its top byte ignored), invalidate every executable mapping of that physical page through the reverse map, and step the pc; for the rest, `armu_sysreg_read` or `armu_sysreg_write` and step. Cost not measured: every TLS read of `tpidr_el0` and every FPCR access becomes a run exit. A hook on `ic ivau` alone would need an upstream API change | Architected coherence for writable shared code, together with the reverse map |

Without the hook, a pmap can still be correct by hiding protection changes
from the guest: while a page has a writable mapping, its other executable
mappings lose execute in armuser; a fetch fault there invalidates and swaps
the roles, and a write fault swaps them back. The guest still sees the
protections it asked for. This is an implementation technique, not a
semantic rule, and its cost for a JIT that alternates writing and running
is a fault per switch; it is an option to measure, not a decision.

**Smallest first profile.** Phase 1 may restrict itself to programs that
never meet the problem, provided the pmap enforces the restriction loudly
instead of running stale code:

1. One CPU, as in the current boot profile.
2. User memory only through the page map, never a direct or frame region.
3. A physical page may be executable at any number of (engine, address)
   only while no mapping of it is writable; shared read-only text and
   copy-on-write after `fork` (shared read-only, then a private copy
   through a replacing map) satisfy this.
4. A page that is writable is executable, if at all, only at that same
   address in that same engine, where guest stores and `ic ivau`
   invalidate.
5. A mapping that would break 3 or 4 (a writable alias of executable
   memory, a writable `MAP_SHARED` mapping executed elsewhere) fails with
   a logged and counted error. Upstream's own Linux layer makes the same
   cut: it stops the run on a writable shared file mapping and on `fork`
   of a process with a writable shared mapping (`linux.h`).
6. Kernel writes through a host pointer call `armu_code_invalidate` on
   the one executable mapping that rule 4 allows; writes to shared text
   go through copy-on-write first, as `proc_rwmem` does.

Tests before phase 1 closes: in raw armuser, two engines map one page
read-write and read-execute and the executing engine runs the old code
(the stale case exists); the phase-1 pmap refuses that mapping with its
error; a kernel write through a host pointer is followed by the new code.
Leaving phase 1 needs the reverse map, and either the hook or the hidden
protection swap, each measured.

## Kernel build path

Checked on 2026-12-20 on macOS 27.2 (arm64), without installing tools or
starting a VM, at fork pin `6fb6d50`. Scratch work only; nothing here is
in the repository.

**What the fork itself uses.** `scripts/kbuild.sh` (freebsd-unkernel
`6b2a2a6`) does not use `make.py` or `buildkernel`. It copies `sys/` and
`share/mk` to a FreeBSD amd64 build host over ssh and rsync, runs that
host's `config -d … UNKERNEL` in `sys/wasm/conf`, then runs the host's
`make -m share/mk` with `MACHINE=wasm MACHINE_ARCH=wasm64
MACHINE_CPUARCH=wasm`, LLVM 23 from `/usr/local/llvm23`
(`COMPILER_VERSION=230103`) and `KWEMU_LIB`. The output is a **wasm64**
`kernel.full`. `scripts/kboot.sh` lowers it to 32-bit memory with
Binaryen (`wasm-opt --memory64-lowering --table64-lowering -O2`); the
lowered module is the one that is shipped and tested.

**The official `tools/build/make.py` on macOS cannot build this target.**

- Without a cross toolchain it stops at once: "Could not infer value for
  $XCC". No Homebrew LLVM is installed.
- With a scratch `--cross-bindir` (links to Apple clang 21 and to
  `rust-lld` named `ld.lld`), it bootstraps bmake from `contrib/bmake`,
  then stops in `Makefile.inc1:163` with "Unknown target wasm64:wasm":
  the fork adds no `wasm64/wasm` to `KNOWN_ARCHES`. `buildkernel`,
  `kernel-toolchain` and `buildworld` therefore cannot be used for wasm
  without changing `Makefile.inc1`. A user-level wasi-sdk-34 (clang 23,
  `clang-cpp`, `ld.lld`, `wasm-ld`) already installed under mise is a
  better `--cross-bindir` for the parts that do work.

**The fork's own steps work on macOS.**

1. `config(8)`: built from `usr.sbin/config` with the host's clang,
   clang++, bison and flex and no compatibility headers (generate
   `kernconf.c` from `kernconf.tmpl` in place of `file2c`). `config -d
   OBJ UNKERNEL`, run in `sys/wasm/conf`, succeeds. The Makefile it writes
   lists 606 objects, the number this report derived independently.
2. The objects: the bmake that `make.py` bootstrapped, run as kbuild.sh
   runs make, with `CC=/usr/bin/clang` (Apple clang 21, which targets
   wasm64), `CPP="/usr/bin/clang -E"`, and the rust toolchain's
   `llvm-nm`, `llvm-objcopy`, `llvm-size` and `rust-lld`. All 614
   objects compile. `CPP` must be set: the default `cpp` breaks token
   pasting in `sched_ule_ns.h`, the only failure before it was set.
3. The link fails only on kwemu. With an empty archive as `KWEMU_LIB`,
   ten symbols are undefined: `kw_flush_tlb_range`, `kw_set_pgd`,
   `kw_flush_tlb_all` (pmap.c), `kw_abi_version`, `kw_set_isa`, `kw_run`,
   `kw_isa_supported`, `kw_host_reset`, `kw_cpu_init` and
   `kw_clear_reservation` (trap.c). This is the whole interface that the
   new core and its glue must take over.

The compile used Apple clang 21, not the LLVM 23 that kbuild.sh uses; the
objects were compiled but never run. A FreeBSD host is not needed for the
kernel. It is needed for the arm64 world and its pkgbase packages
(`scripts/mkworld.sh`: `make TARGET=arm64 TARGET_ARCH=aarch64 …
buildworld`, then `stage-packages-world` and `create-packages-world`).
The tools are those of kbuild.sh: FreeBSD amd64 with its base `config`
and `make`, LLVM 23 in `/usr/local/llvm23`, rsync and ssh. Its first
command, with `KB_HOST` set, is `scripts/kbuild.sh`, which runs `config
-d ~/fbsd-unkernel/main/obj/UNKERNEL UNKERNEL` on the host. Cross-building
the arm64 world with `make.py` on macOS is the upstream-supported
alternative, and was not tried.

### Hard dependency: armuser-core for wasm64

The kernel module is wasm64 until Binaryen lowers it, so the core must be
built for `wasm64-unknown-unknown`, linked into that same module, and
lowered with it. rustup ships no prebuilt wasm64 sysroot, so `core` comes
from rust-src with `-Z build-std=core`.

- Tried with the installed stable 1.99.1 (`58cf8f9c3`, LLVM 23.1.1),
  `RUSTC_BOOTSTRAP=1` and its rust-src: armuser-core (unmodified, from the
  hashed tarball, `--cfg=armuser_freestanding`) builds as a wasm64
  staticlib in 24 s. The production build should pin a dated nightly
  together with its rust-src, and record the rustc commit and the
  rust-src hash. `RUSTC_BOOTSTRAP` on stable works, but it is an escape
  hatch, not a supported channel. No nightly was installed for this check.
- **The same-module link finds a symbol clash.** Linking the kernel's
  objects, a stub for the ten `kw_` symbols and that staticlib, with
  `armu_version` and `armu_engine_new` referenced so the core is pulled
  in, gives "function signature mismatch: free" and "undefined symbol:
  calloc". armuser calls the C `calloc` and `free` by name (`cpu.h`,
  "Allocator"; `crates/core/src/engine.rs`). The kernel's `free` is
  `free(9)`, which takes two arguments, so wasm-ld binds the core's calls
  to a stub that traps. `llvm-objcopy` cannot rename symbols in wasm
  objects, and `wasm-ld --wrap` would catch the kernel's own calls too.
  `--cfg armuser_code_allocator` renames only the allocator for decoded
  code. Options: an allocator-naming option upstream (asked of the
  maintainer, not patched here), or renaming at bitcode level in the
  build (`--emit=llvm-bc`, then link and rename before code generation).
  The build cannot be called reproducible until this is decided.
- **Lowering not checked.** Binaryen is not installed here (kboot.sh uses
  Homebrew's). The slice must pin a Binaryen version, lower the module
  that contains the core, and run the core inside the lowered kernel.

## First runnable slice

Goal: a kernel built from clean sources that starts at `_start`, runs
`initwasm()` and `mi_startup()`, switches between kernel threads, and
reaches the root mount (it stops at the `mountroot>` prompt, or exits with
a known code), on the unchanged SDK. No user mode, devices or snapshots.
This is the smallest slice that tests the task-switch design, because
`mi_startup` sleeps and creates kernel threads before the root mount, and
every sleep is a switch.

**What `mi_startup` needs from the machine-dependent side** (the names are
those of the BSD-labelled `machdep.c`, which stays; GPL files are rewritten
from this interface, not from their text):

| Interface | Used by | In the slice |
| --- | --- | --- |
| Host clocks: `wasm_monotonic_ns`, `wasm_realtime_ns` over WASI `clock_time_get` | timecounter and event timer (`clock.c`), `DELAY`, RTC | Yes |
| Console output: `wasm_write`, `wasm_panic` over WASI `fd_write`, `proc_exit` | `cninit()` early in `initwasm()`, `printf`, panics | Yes |
| Exit: `wasm_halt` over `proc_exit` | `cpu_halt`, `cpu_reset`, poweroff | Yes |
| Idle and wakeups: `wasm_idle(timeout)`, `wasm_yield` over `poll_oneoff` and `sched_yield` | `cpu_idle`, where the boot waits on callouts | Yes |
| Command line: `wasm_cmdline` over `args_sizes_get` and `args_get` | `init_kenv()`: boot flags and `vfs.root.mountfrom` | Yes |
| Entropy: `wasm_random` over `random_get` | random(4) seeding, so the boot does not wait for entropy | Yes |
| Task switch: `wasm_arch_switch(prev, next, is_new, prev_dead)` over the suspending import `unkernel.wasm_switch_to`, the export `ret_from_fork(prev, next)` and `wasm_thread_start`; `__stack_pointer` saved and restored around each switch and set from `td_frame` for a new thread | `cpu_switch`, `cpu_throw`, every kernel thread | Yes: the core of the slice |
| Interrupt word `wasm_host_irqs` and `wasm_poll_irqs` | devices; timers are polled | Export kept, no handlers |
| Console input: `wasm_console_read` (`fd_read`, `poll_oneoff`) | the `mountroot>` prompt | Optional |
| Console size: `unkernel.wasm_driver_console_size` | `console.c` imports it as it stands | Keep, or drop from `console.c` |
| Core glue in place of the ten `kw_` symbols: no-op TLB flushes and page-table switch with no user pmap; `wasm_kwemu_init` creates one armuser engine and prints `armu_version()`; `wasm_user_mode` panics | `pmap.c`, `trap.c`, `initwasm()` | Yes: it proves the wasm64 link and the lowering |
| Exports `_start` (JSPI `promising`), `__heap_base`, `__indirect_function_table`; imported `env.memory` | the SDK, `init_physmem()` | Yes |
| Initrd (`path_open`, `fd_prestat_get`, `fd_filestat_get`, `fd_close`), block, net, sound, virtio, vsock, `wasm_snapshot_point`, `kw_resume`, `kw_host_jit_*` | later slices | No |

**Files.** It rewrites `swtch.S` and `wasi.c`/`wasi.h` (GPL), drops
`kw_emu.h` (GPL), and reduces `trap.c` to the stub above (its notice is
still open). It keeps `machdep.c`, `clock.c`, `console.c`, `pmap.c`
(kernel pmap only), `locore.c`, `stubs.c`, `autoconf.c` and `nexus.c`,
subject to the notice review above. Whoever writes the replacements works
from this table, the WASI preview 1 specification and the host contract of
the MIT SDK (`js/core/kernel.ts`, `js/core/cpu.ts`), not from the GPL
files.

**Done when:**

1. The module is built as above (wasm64, armuser-core from rust-src),
   lowered with a pinned Binaryen, and contains no `kw_` symbol and no
   GPL file.
2. Its imports are exactly the "Yes" rows.
3. It boots on the unchanged SDK in Node and in Chromium. Its log shows
   the banner, the timecounter, the armuser version line and kernel
   threads switching, and it ends at the root mount.

Not verified: whether the SDK requires any export besides those listed,
and whether the boot reaches the root mount without random(4) input.
