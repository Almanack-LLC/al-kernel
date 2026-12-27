<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# Kernel release license gate

`kclosure.py` decides whether a built FreeBSD/Wasm kernel may ship. It
fails closed: anything it cannot trace to a pinned source with an
allowlisted license vetoes, and so does a map it cannot fully account for.
It reuses the root gate's SPDX grammar and notice classifier
(`../../root/closure.py`).

Scope: the kernel (`kernel.full` and its lowered kernel32) only. A pass
here says nothing about the root image (`freebsd/root/`, its own gate) or
the NSH web package (`freebsd/p0/nsh-web-inventory.md`); each is decided
separately.

| File | What it is |
| --- | --- |
| `kclosure.py` | the gate |
| `relink-map.sh` | relinks `kernel.full` with `--Map` into a new directory and checks the bytes; `kclosure.py` runs it itself |
| `test_kclosure.py` | negative tests: blank, truncated and tampered maps against the real kernel; GPL, LGPL, dual-GPL, unknown, Beerware, `LicenseRef` and malformed-SPDX fixtures |
| `kernel-allow.tsv` | the allowlist: the root's list, unchanged so far |
| `scoped-allow.tsv` | licenses allowed for named files alone (Beerware, for eight upstream FreeBSD files), each with its exact SPDX expression and required notice |
| `licenses.tsv` | rules for unlabelled files (armuser components, FreeBSD's `COPYRIGHT`, build.sh's shims) |
| `generators.tsv` | how each object-directory file was generated, and from what |
| `port-notices.tsv` | the review of every file the port adds and the kernel links, keyed by git blob |
| `evidence/` | third-party license evidence kept verbatim (ck's `LICENSE` and `tools/feature.sh`), with `SOURCES.tsv` pinning each file's blob and the blobs it covers |
| `proposed/` | the configuration files and notice patch this review wrote; the kernel build adopted them (`freebsd/kernel/conf/`, `patches/0002-…`) |

## What it checks

1. **The map is this kernel's.** The gate relinks the objdir's objects
   (`SYSTEM_OBJS`, `vers.o`, the armuser archive) with Makefile.wasm's
   `WASM_LDFLAGS` plus `--Map`. It uses the map only if the relinked kernel
   is byte-identical to `kernel.full`. The map must also parse completely:
   - its header is wasm-ld's, and every line is a section, a data segment,
     an input or a symbol;
   - its sections are the kernel's, with the same offsets and sizes;
   - it has one CODE record per function body;
   - every contributing input is an object of `SYSTEM_OBJS` or `vers.o`, or
     a member of the given archive;
   - `locore.o`, `vers.o` and an armuser member contribute, and `_start`,
     `ret_from_fork` and `wasm_host_irqs` are in CODE;
   - no input is a kwemu object, and no symbol is `kw_*`, `kwemu` or `a64.`.

   An empty closure vetoes.
2. **kernel32 is the audited kernel lowered.** The gate re-runs
   Binaryen's `wasm-opt` on `kernel.full` with build.sh's flags, and
   `--kernel32` must match the result byte for byte.
   `release-binding.json` records the kernel64 and kernel32 hashes, the map,
   the `wasm-opt` binary and its flags, and `files.tsv`.
3. **Every input's closure.**
   - A C or assembly object: every path in its `.depend` file.
   - A generated file (`opt_*.h`, `*_if.[ch]`, `vnode_if*`, `assym.inc`,
     `offset.inc`, `config.c`, `env.c`, `hints.c`, `vers.c`,
     `sched_ule_ns.h`): the generator and inputs `generators.tsv` names. For
     `assym.inc` and `offset.inc` these include the `.depend` closure of
     `genassym.o`, `genoffset.o` and `genoffset_test.o`.
   - The Rust LTO member: cargo's dep-info sources, plus the crates `core`
     and `compiler_builtins`.
4. **Origin.** Every staged file must be one of these:
   - the port HEAD's blob;
   - that blob with every `freebsd/kernel/patches/*.patch` applied in name
     order (checked by applying them);
   - a byte copy of `clean_src/` or `conf/` (`conf/` includes the three
     configuration files written here to replace the port's);
   - one of build.sh's two `printf` shims;
   - armuser's pinned tarball with its patch.

   A port HEAD file is then classified as upstream FreeBSD `a9067a5`,
   modified by the port (its license header must not change), a byte copy of
   an upstream file, or added by the port. An added file needs a `keep` row
   in `port-notices.tsv` for its exact blob.
5. **License.**
   - The license comes from the file's SPDX line (the whole line, so
     `BSD-2-Clause or GPL-2.0` and `MIT OR` are read as written), else its
     notice, else a rule.
   - The expression must parse under the SPDX grammar, and every operand
     must be on `kernel-allow.tsv`, or on the file's own `scoped-allow.tsv`
     row. A scoped row passes only its path, only with the exact expression
     reviewed, and only if the file holds the required notice verbatim. The
     gate then copies that notice into `notices.txt`.
   - A rule citing `lic:` evidence applies only if the evidence file's blob
     and the covered file's blob are the ones in `evidence/SOURCES.tsv`.
   - A port file whose review is `restore-notice` passes only if its
     staged copy holds the closest upstream file's notice block: every
     copyright line and the license text, in order.
   - `notices.txt` lists the license files to ship and every copyright line
     in the closure.
   - The complete notices (`knotices.py`, schema `kernel-notices/1`): for
     each closure file, at the sha256 `files.tsv` records, its verbatim
     leading notice block, or the whole file when the block does not carry
     all of its notice (as `../../root/notices.py`); the full text of each
     SPDX license it names, from the pinned templates
     (`../../nsh-license/spdx-templates.tsv`); and each `ship` file of
     `notices.txt` whole. Outputs `notices/` (`files/`, `licenses/`,
     `ship/`), `notices.tsv` (notice, sha256, kind, source, source_sha256,
     license) and `NOTICES.txt`; `summary.json` gets `notices` (schema,
     `files` {path: sha256}, `by_kind`, `closure_files`, `problems`) and
     `report_files` (every file of the report but `summary.json`, by
     sha256). A problem is a veto. `test_knotices.py` holds its negative
     fixtures.
   - The debug-stripped kernel (`kderive.py`, schema `kernel-derivation/1`)
     binds a shipped `kernel32.wasm` without DWARF to its gated original.
     The original's gate summary must match `PIN.json`
     `kernel_gate.gate_summary_sha256` and pass. The source must be the
     pinned kernel32, and `llvm-objcopy` must be the pinned binary.
     Rerunning `llvm-objcopy --strip-debug` must reproduce the derived
     module byte for byte. Every section except the `.debug_*` custom
     sections must stay byte-identical, in order. The closure and notices of
     the original apply unchanged, because kclosure inventories linked
     inputs, not DWARF. Outputs `derivation.json` and `summary.json`
     (`derivation`, `report_files`); any problem exits 1. `test_kderive.py`
     holds its fixtures.

## Run

```sh
python3 -I kclosure.py --objdir OBJ --lib libarmuser_kernel_shim.a \
  --sdk WASI_SDK --bmake HOST_TOOLS/bin/bmake --mk SRC_STAGED/share/mk \
  --wasm-opt BINARYEN/bin/wasm-opt --kernel32 out/kernel32.wasm \
  --work NEW_DIR --stage SRC_STAGED --repo REPO --kdir freebsd/kernel \
  --rust-dep .../release/libarmuser_kernel_shim.d \
  --rustlib TOOLCHAIN/lib/rustlib/src/rust/library \
  --armuser-tgz armuser-<commit>.tar.gz --out OUT
python3 -I test_kclosure.py --map NEW_DIR/relink/kernel.map --kernel OBJ/kernel.full \
  --kernel32 out/kernel32.wasm --objdir OBJ --lib libarmuser_kernel_shim.a \
  --system-objs NEW_DIR/relink/system_objs.txt
```

The paths are those of `build.sh`. `--work` must not exist, and nothing
outside it and `--out` is written.

## Result, 2026-12-21: PASS

Kernel `kernel.full` `0b48ba39b7cd…41dec`, kernel32 `74c2fc1fd16c…02c72`
(`freebsd/kernel/out/kernel32.wasm`). The relink and the re-lowering both
match byte for byte. The map is `25dcf4cf…`, armuser's archive `f56622d1…`.
Evidence: `vendor/freebsd-kernel-audit/0b48ba39-74c2fc1f/` (the report and
the relink's map, flags and object list).

- **Map:** 421 inputs, 1160 files. All map and binding checks pass, and
  `test_kclosure.py` has 0 failures.
- **0 vetoes.** `notices.txt` lists the license files to ship and every
  copyright line in the closure, plus the Beerware notice verbatim.
- **Notices** (2026-12-22, kernel32 73869b6d): 993 notices (961 headers,
  19 whole files, 4 license texts, 9 shipped files), 0 problems, among them
  the University of Delaware notice of `sys/kern/kern_ntptime.c` and the
  M.I.T. notice of `sys/kern/subr_rman.c` in full; `report_files` binds
  1045 files.

This pass covers this kernel only, with these hashes. It is not the
distribution's verdict: the root image, the NSH web package and the
aggregate distribution gate decide the rest. Any rebuild needs a new run.

Closed in this review:

- **The port's three unlicensed configuration files**
  (`sys/conf/options.wasm`, `sys/wasm/conf/DEFAULTS`,
  `sys/wasm/conf/UNKERNEL.hints`): replaced by the MIT files written here
  (`proposed/conf/`, now `freebsd/kernel/conf/`, staged by build.sh). Each
  directive is derived in `proposed/README.md`.
- **`wasm/wasm/vm_machdep.c`**, "Adapted from arm64's vm_machdep.c": arm64's
  notice (Andrew Turner, 2014) restored by
  `freebsd/kernel/patches/0002-wasm-restore-vm_machdep-notice.patch`. The
  gate checks that every line of arm64's notice block is in the staged
  file, in order.
- **Beerware** (`dev/md/md.c`, `dev/led/led.c`, `kern/kern_tc.c`,
  `kern/subr_disk.c`, `sys/disk.h`, `sys/smp.h`, `sys/timepps.h`,
  `sys/timetc.h`): allowed for these eight files by `scoped-allow.tsv`, with
  the Revision 42 notice verbatim (approved 2026-12-21). `kernel-allow.tsv`
  does not list it.
- **`contrib/ck/include/gcc/ck_f_pr.h`.** Its blob `0ef0d108` is identical
  in four places:
  - FreeBSD `a9067a5`;
  - every `vendor/ck` import, from `85bd1e2` (ck `566bb28`, 2016) to
    `ce929fe` (ck `2265c78`, 2021);
  - ck itself at both of those commits.

  ck distributes it under its `LICENSE` (BSD-2-Clause, Samy Al Bahra and
  AppNexus). The generator `tools/feature.sh` only lists `CK_F_PR_*` names.
  Both files have the same blobs at both ck commits and in FreeBSD's first
  import. FreeBSD's `FREEBSD-Xlist` drops `*/LICENSE` and `*/tools`, so they
  are kept here (`evidence/ck/`), and `LICENSE` ships with the kernel.
- **`wasm/include/atomic.h`: kept.** Its overlap with arm64 is the
  atomic(9) alias names for LP64, in a different order (longest common run
  of aliases: 1 line), plus macro signatures. That is interface, not
  arm64's expression.

The restored notice in `vm_machdep.c` changes comments only. Compiled with
the build's own command, the original object is reproduced byte for byte
(`5998d839…`). With the restored header, kernel64 and kernel32 keep
identical CODE, DATA and every other section except `.debug_info`,
`.debug_line` and `build_id`.

Port review method (`port-notices.tsv`): every normalized line of
upstream `sys/` was indexed. For each added file, its matches were counted,
including the distinctive ones (found in at most two upstream files). The
closest upstream file was compared line by line, then for runs and order,
and the leads were read. 14 files derive from upstream and kept every
upstream notice. 26 share only interface or idiom lines, or none. One
(`vm_machdep.c`) adapted code without its notice. 3 have no license at
all. Both cases are closed above. `kpark.h` shares no 6-word run with
unkernel's GPL park-point patches.
