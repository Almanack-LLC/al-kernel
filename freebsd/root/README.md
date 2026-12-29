<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# P0 root: FreeBSD/arm64 user space for tarfs

The smallest root the FreeBSD kernel can hand PID 1 to: static `/sbin/init`,
`/bin/sh`, `/usr/bin/uname` and `/sbin/reboot` (with its hard link
`/sbin/halt`, for a clean shutdown) from the official FreeBSD source, and a
`/dev` directory, in a ustar archive that tarfs(5) mounts as the root. Two
controls that never ship come with it: a raw system-call probe as
`/sbin/init`, and the same programs taken from the official release.

This directory holds code, scripts and this note only. Sources, objects,
downloads and every binary go to `$FREEBSD_ROOT_WORK` (`/tmp/freebsd-root-p0`).

| File | What it is | License |
| --- | --- | --- |
| `build.sh` | Fetches the pinned source, builds with the official `tools/build/make.py`, makes the roots, the closure and the manifest | MIT |
| `src.conf` | src.conf(5): official knobs only; drops the world the three programs do not need; `WITHOUT_DYNAMICROOT` links `/bin` and `/sbin` statically | MIT |
| `mkroot.py` | Deterministic ustar writer: explicit entries, sorted, root:wheel, one mtime, no pax or GNU headers, no setuid; hard links last, after their targets | MIT |
| `elfinfo.py` | ELF facts the image activator cares about; `--needed` resolves the interpreter and `DT_NEEDED` closure | MIT |
| `closure.py`, `licenses.tsv` | License closure from the link maps; the reviewed rules for files without a notice of their own | MIT |
| `spdx-allow.tsv`, `test_gate.py` | The release gate's allowlist, and its tests | MIT |
| `scoped-allow.tsv`, `test_scoped.py` | Licenses the gate allows for named files only (each with its reviewed notice verbatim), and their tests | MIT |
| `test_bind.py` | Negative tests of the closure's binding of maps, objects, archive members, the embedded reroot_seed and the root to the real build | MIT |
| `probe/probe.S` | Raw FreeBSD/arm64 system-call probe, no libc | MIT |
| `libedit/config.h`, `libedit/historyn.c`, `libedit/tokenizern.c` | Written here to replace the three libedit files that carry no license notice (Vetoes, below) | MIT |
| `pkg/fbsd-pkg` | The interactive root's package installer (`build.sh pkgset` makes the set it installs) | MIT |
| `pkg/netup` | The interactive root's network bring-up for the host NetStack's fixed addresses | MIT |
| `pkg/dataup` | The interactive root's data disk mount: `fsck_ffs -p`, then `/data` with `noatime`; it never formats | MIT |
| `caroot/MPL-2.0.txt`, `caroot/SOURCES.tsv` | The Mozilla Public License 2.0, verbatim (its URL and sha256 in SOURCES.tsv, which build.sh checks): the full text the notices carry for the CA bundle's certificates | MPL-2.0 (the text); MIT (SOURCES.tsv) |
| `datadisk.spec` | The data disk template's tree (`build.sh datadisk`: makefs, an empty UFS2 with `/home`, which the page and `run_node.mjs --data` write into a new disk) | MIT |
| `datadisk-inodes.py` | Marks every inode block of the template initialized (`cg_initediblk = cg_niblk`), so `fsck_ffs -p` repairs a disk a host stop left | MIT |
| `pkg/profile` | The interactive root's `/.profile`: `LANG=C.UTF-8`; with a data disk, dataup, `HOME=/data/home` and the packages' `PATH`; with a network, netup and fbsd-ttyd | MIT |
| `ttyd/fbsd-ttyd.c`, `ttyd/Makefile` | The interactive root's terminal-session daemon: a login shell on a new pty per host session (`build.sh ttyd`; host side `freebsd/kernel/fbsd_tty_host.mjs`) | MIT |
| `gdtoa/gdtoa_fltrnds.h` | Written here to replace gdtoa's fragment that carries no license notice (Vetoes, below) | MIT |

## Pin

FreeBSD 15.2-RELEASE: tag `release/15.2.0`, commit
`188a89823921121b43c933fdee8060a1775d8dab`, tree
`40b4104b1afbd28bb7cbf93fb0d3dc3f70788b1c`. The official arm64 release
build names the same commit (`REVISION` 188a89823921, `GITBRANCH`
releng/15.2, `BUILDDATE` 20261211), and its `base.txz` is SHA-256
`3728bedd87e5eb2d5c8c9c050603d4b1c1ba2407412f65c2a3334415f0a022c5`, as its
`MANIFEST` says.

Why a release and not the kernel fork's base (`a9067a5`, main at
`__FreeBSD_version` 1600032): a release has official binaries to compare
with, and a published source tarball. The fork's kernel config has
`COMPAT_FREEBSD15`, which is what a 15.2 user space on a 16-CURRENT kernel
needs. If the kernel side re-pins to 15.2 too, the two match exactly.

## Build

```sh
freebsd/root/build.sh                          # bootstrap toolchain: the release-candidate path
FREEBSD_ROOT_TOOLCHAIN=apple freebsd/root/build.sh   # Xcode clang: development builds
```

The steps are separate (`fetch toolchain libedit gdtoa programs probe
replay official roots closure manifest`, and `dev`, `pkgset`, `ttyd` and
`interactive`); `all` runs them in that order, without the last four. What build.sh runs, on arm64
macOS 27.2 with Python 3 and Xcode, nothing installed:

1. `git clone --depth 1 --branch release/15.2.0`, then the commit, tree
   and a clean status are checked.
2. Stage 1, the libraries:
   `MAKEOBJDIRPREFIX=$OBJ python3 -I tools/build/make.py <toolchain> --no-clean TARGET=arm64 TARGET_ARCH=aarch64 -jN SRCCONF=freebsd/root/src.conf toolchain`
   where `<toolchain>` is `--bootstrap-toolchain -DWITH_CLANG_BOOTSTRAP
   -DWITH_LLD_BOOTSTRAP`, or for apple
   `--cross-bindir=$XBIN --host-bindir=$XBIN --host-compiler-type=clang`.
3. libedit again, from a copy of `contrib/libedit` with this directory's
   `libedit/config.h`, `libedit/historyn.c` and `libedit/tokenizern.c`:
   `make.py ... -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=lib/libedit EDITDIR=$WORK/ovl/contrib/libedit "CFLAGS.<file>.c=-ffile-prefix-map=$WORK/ovl=/usr/src"... buildworld`.
   The prefix map gives the `assert` paths sh embeds the same
   `/usr/src/contrib/libedit/...` text as the pinned tree. The step fails
   unless the result is byte-identical to the sysroot's `libedit.a`, which
   sh links (it is, with both toolchains: all 25 objects).
4. libc's `gdtoa_strtof` objects again, with this directory's
   `gdtoa/gdtoa_fltrnds.h` copied to `$WORK/ovl-gdtoa/contrib/gdtoa`:
   `make.py ... -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=lib/libc "CFLAGS.gdtoa_strtof.c=-iquote $WORK/ovl-gdtoa/contrib/gdtoa" buildworld`.
   libc compiles gdtoa through symlinks in its object directory, and a
   quoted include is looked up in the symlink's directory, then `-iquote`,
   then `-I contrib/gdtoa`; only `strtof.c` includes the file. The step
   fails unless the three dependency files name the copy and none names
   `contrib/gdtoa/gdtoa_fltrnds.h`, and unless `libc.a` is byte-identical
   to the sysroot's (it is, with both toolchains).
5. Stage 2, each program on its own:
   `make.py ... -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=<dir> "LDFLAGS.<prog>=-Wl,-Map=<prog>.map -Wl,--why-extract=<prog>.why" buildworld`
   for `sbin/reroot_seed`, `sbin/init`, `bin/sh`, `sbin/reboot`, and `usr.bin/uname` with
   `NO_SHARED=YES`. `LDFLAGS.<target>` is bsd.sys.mk's own per-target hook.
   Relinking with it gave the same bytes as without it.

`$XBIN` (apple only) holds links to Xcode's clang as `clang`, `clang++`
and `clang-cpp`, and to wasi-sdk 34's `ld.lld` and `llvm-*`, which are
target independent. wasi-sdk's clang has only the WebAssembly back end;
Xcode's clang emits aarch64 FreeBSD ELF.

### Blockers met, in order

1. `make.py buildworld SUBDIR_OVERRIDE=...` on a fresh object tree stops in
   `_cleanobj_fast_depend_hack`: `tools/build/depend-cleanup.sh: line 201:
   awk: command not found`. With an override, Makefile.inc1 leaves out
   `_bootstrap-tools`; on a non-FreeBSD host awk and sed are built there and
   are not among the host tools `_worldtmp` links in. Fix: build the
   libraries with the official `toolchain` target first, then the programs
   with `-DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=...`.
2. `sbin/init` failed: `reroot_seed.embed.s:3:10: error: Could not find
   incbin file 'reroot_seed'`. init embeds the static `reroot_seed`
   program, and a parallel override build started init first. Fix: one
   directory per invocation, `reroot_seed` first.

No FreeBSD host was needed for these targets.

## Official prebuilt and source-built

| | Development control | Release candidate |
| --- | --- | --- |
| Root | `root-official.tar` | `root-src.tar` (bootstrap toolchain) |
| Binaries | `base.txz` of 15.2-RELEASE, unmodified | built here from the pinned tree |
| Linking | dynamic: init, sh, uname and reboot with `/libexec/ld-elf.so.1`, `libc.so.7`, `libsys.so.7`, `libutil.so.10`, `libcrypt.so.5`, `libmd.so.7`, `libedit.so.8`, `libtinfow.so.9` (resolved by `elfinfo.py --needed`) | static |
| Rebuildable from source | no: FreeBSD's binaries, trusted by its signature and hashes | yes, with the closure below |
| Use | to tell a kernel bug from a user-space bug | to ship |

`/rescue` was not used as the control: it has `sh` and `init` but no
`uname`. The apple build is source-built but not a release candidate: its
compiler is Xcode's (`Apple clang version 21.0.0 (clang-2100.3.34.2)`,
written into `.comment`), a binary distribution that cannot be pinned by
source, and three of its resource headers enter init (below).

## License closure

`closure.py` starts from each lld link map, so it covers exactly the
objects in the binary, never a directory listing, and it binds the map to
the binary before using it:

- **The map is the program's.** Every line must parse, and the map's
  output sections must be the ELF's own (name, address, size, order). Each
  section's inputs must lie inside it, leave no hole wider than the next
  input's alignment, and end where the section does. The only exceptions
  are lld's 4-byte `.eh_frame` terminator and its `.relro_padding`, in
  their exact shapes. An empty, truncated, foreign or edited map is
  rejected, and so is a program that is not the link's output.
- **Every input is the object the linker read.** An archive member is read
  from the archive the map names, and an object from its path. Its bytes
  must be those of an object the build made with a dependency file
  (`.depend.<object>`). That is either in the object's own directory, or
  in another one for a copy (`auxv.o` and `interposing_table.o` in
  `libc.a` are libsys's), or one level up for `cpu_model/aarch64.o`
  (`.depend.cpu_model_aarch64.o`).
- **Objects built without `-MD`** have no dependency file: the csu start
  files, compiler-rt's `outline_atomic_*.o` (symlinks to `lse.S`
  compiled by the suffix rule), and libc's 11 iconv entry points
  (`iconv.o`, `iconv_open.o` and the rest: `STATICOBJS` from
  `lib/libc_nonshared/Makefile.iconv`, which `libc.a` holds; `bsd.dep.mk`
  gives `-MD` only to the objects of `SRCS`). `build.sh replay` takes the build's own
  commands for them (`make -n` in an empty object directory, in the build
  environment). It runs them again with `-MD` in `$OUT/replay/`, outside
  the object tree, and stops unless all 6 csu objects, `crt1.o`, `crti.o`
  all 125 atomics and all 11 iconv objects come out byte-identical (the
  iconv ones are also the bytes of `libc.a`'s members). The closure then uses those
  `.d` files, so the csu headers (`csu_common.h`, `notes.h`, `cdefs.h` and
  the rest) and compiler-rt's `assembly.h` are in it. `crt1.o` and
  `crti.o` must be the `ld -r` composites of `commands.sh`, and take every
  part's dependencies.
- **`reroot_seed.embed.o`** must hold, as one of its sections, the exact
  bytes of this run's `reroot_seed`, whose closure is reported under its
  own name.
- **The root** (`--root-tar`, `bind_root_tar`): every entry of the root
  is bound. A regular file is one of these programs, byte for byte; or a
  data file declared with `--root-data PATH=SRCREL`, whose git blob id must
  be the one the pinned commit has at SRCREL (`git ls-tree`); or one
  declared with `--root-generated PATH@FILE`, byte-identical to FILE, which
  build.sh regenerated. A hard link must point inside the root. Every
  program of the closure is shipped, or embedded in one that is
  (reroot_seed in init), and every declared data file is there. The
  summary's `root-tar.files` maps each tar member name to its kind and
  sha256.

Anything else is unresolved and fails the closure. `test_bind.py` checks
all of this against the real build, and build.sh's closure step runs it
first:
- it accepts the five real maps and the real build;
- it rejects empty, blank, header-only, truncated (10 lines, half, last
  line cut, last section) and edited maps: a garbage line, GNU ld's header,
  a section resized, another program's map, an input outside its section,
  a moved `.eh_frame` end, a `.relro_padding` with an object's record, a
  symbol before any section, and input records with no section or in
  another form;
- it rejects maps missing records: the last input of `.text`, one in the
  middle, every record of one object;
- it rejects a run without the replay, init without reroot_seed's map, and
  a reroot_seed changed by one byte;
- it rejects a `libc.a` member with one byte changed, and a member the
  archive does not have;
- it rejects a root with an extra file, or with `sh` changed.

`test_rootbind.py`, also run first, checks the binding and the notices on
small fixtures of their own (a git tree, fake programs, tars made with
`mkroot.py`): it rejects a program changed by a byte or missing, an
undeclared file, a data file altered, missing or not in the commit, the
regenerated `termcap.db` altered or missing, a program in a data file's
place, and reroot_seed neither shipped nor embedded; and for the notices,
source bytes other than the closure's, a missing source, a GPL-family
file, an SPDX license with no pinned text, a license with no pinned
template and no body in the file, a template other than the pinned one,
and a data file without a notice.

### Notices

`notices.py` writes, into a closure's directory, the notices its root must
carry, from the closure's actual inputs (each file's bytes checked against
`closure.tsv` again):
- a file licensed by its own notice gives its leading comment block,
  verbatim, if that block classifies as the whole file does and holds every
  line of the file's first 16 KiB that says "copyright"; otherwise the
  whole file. For each license its SPDX line names, the full text is added
  from SPDX license-list-data 3.29.0's template (pinned by
  `freebsd/nsh-license/spdx-templates.tsv`), with the template's original
  text. A license with no pinned template (BSD-1-Clause, BSD-4-Clause,
  BSD-4.3TAHOE, MIT-CMU, RSA-MD) must have its body in the file's block;
- a file licensed by a rule of `licenses.tsv` gives the rule's evidence
  whole (`COPYRIGHT`, a component's `LICENSE`), or for a generated file
  its generators' notices, licensed as the closure licensed them; and its
  own leading block if that has a copyright line;
- a data file the root ships (`--data`) gives its own notice.

Outputs: `notices/` (`files/<source path>`, `licenses/<id>.txt`),
`notices.tsv` (notice, sha256, kind, source, source sha256, license,
programs), `NOTICES.txt` (all of them in that order), and in `summary.json`
`notices` (schema `root-notices/1`: `files` by sha256, counts, `problems`)
and `report_files` (every file of the directory but `summary.json`, by
sha256). Any problem fails the step. For `root-src.tar` (2026-12-22): 868
notices from 1,257 closure files (845 leading blocks, 11 whole files, 5
evidence files, 7 license texts), 0 problems; among them gdtoa's
`dtoa.c` with Lucent's copyright, permission and disclaimer.

libedit's dependency files name the overlay copy (`--overlay`): a file of
the copy that is byte-identical to the pinned tree's is that source file;
the others must be byte-identical to `libedit/` here and are reported
as kind `repo`, with origin `replaces contrib/libedit/...`.

Each source, installed header (matched by SHA-256 to its source or to the
file the build generated) and generated file is licensed by its
`SPDX-License-Identifier`, else by the notice it carries, else by a rule of
`licenses.tsv`. Rules are reported apart (column `basis`), each with its
evidence files and their hashes (`evidence.tsv`), so a reviewer can reject
one rule alone. A generated file that names its generator
(`@generated by ...`) only matches a rule whose evidence includes that
generator. Anything else is `UNREVIEWED` and vetoes the closure, as does a
GPL-family notice or an installed header that matches nothing.

**Release gate.** Every file's license expression must then parse as an
SPDX expression (`OR` of `AND` chains of operands; an operand is a
parenthesized expression or one license with at most one `WITH`
exception; upper-case operators; every token used) whose tokens are all in
`spdx-allow.tsv`. Nothing is allowed by default: an SPDX line in a source
file naming anything else, or a malformed one, vetoes the file as `NOT
ALLOWLISTED`. The allowlist names SPDX licenses and the one exception
(`LLVM-exception`) apart from the text-derived classes (`...(no SPDX)`),
each with what shipping it asks for. `test_gate.py` (run by the closure
step) checks 11 expressions that must pass and 67 that must not: malformed
ones (empty, `AND`, `()`, `MIT OR`, `MIT MIT`, `MIT WITH`, a doubled
`WITH`...), GPL-family and other copyleft identifiers in any position, and
unknown or look-alike ones. A public-domain class is given only to a file
that dedicates itself ("Public domain." alone on a line, or "this file is
in the public domain"); a mention of public-domain origins is not one
(jemalloc's `hash.h` goes to jemalloc's rule).

Results, bootstrap toolchain, 2026-12-21, root `00deff6c…` (files counted
per program, with overlap; every input bound, none unresolved; the root's
four files are the four programs):

| Program | Link inputs | Files | Notice | Component rule | Generated rule | FreeBSD default rule | Vetoes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| init | 489 | 1080 | 753 | 177 | 126 | 24 | 0 |
| reroot_seed (in init) | 322 | 757 | 477 | 177 | 82 | 21 | 0 |
| sh | 602 | 1288 | 956 | 177 | 132 | 23 | 0 |
| uname | 324 | 746 | 468 | 177 | 81 | 20 | 0 |
| reboot (and halt) | 429 | 959 | 648 | 177 | 113 | 21 | 0 |

Each program has 5 files more than the sources-only attribution gave (the
csu and atomics headers it left out): `lib/csu/common/csu_common.h`,
`lib/csu/common/notes.h`, `sys/arm64/include/asm.h`,
`sys/sys/elf_common.h` and compiler-rt's `builtins/assembly.h`. All pass
the gate (licenses in `closure.tsv`).

The apple build gives 483/316/596/318/423 inputs and no veto either. sh's
1283 files include 12 system headers more than before the gdtoa step
(`float.h`, `sched.h`, `sys/cpuset.h`, `libsys.h` and others): the rebuilt
`gdtoa_strtof.o`'s dependency file lists them, and the one it replaced
(bootstrap only) did not. All are upstream FreeBSD headers with notices.

No file in any closure carries a GPL-family notice. The licenses are
BSD-2/3/4-Clause, ISC, MIT, MIT-CMU, HPND-style (gdtoa, msgcat),
0BSD, BSD-1-Clause, public domain (tzcode, byacc), ncurses' MIT-style
license (sh), RSA-MD (init, via libmd), Apache-2.0 WITH
LLVM-exception or MIT OR Apache-2.0 WITH LLVM-exception (compiler-rt
and arm-optimized-routines), Apache-2.0 (OpenSSL, in fetch), Unicode-3.0
(the inputs of C.UTF-8's LC_CTYPE, scoped), and MPL-2.0 (Mozilla's root
certificates, `secure/caroot/trusted/*.pem`, in the interactive root's CA
bundle: the only copyleft license, approved by the project owner on
2026-12-26 for these files alone and scoped to them in scoped-allow.tsv).
The BSD-4-Clause files carry the
advertising clause, which binary distribution has to honour.

**Vetoes cleared by replacement** (the files are no longer in the build):

- `contrib/libedit/config.h` (31 lines of `HAVE_*` macros and `#include
  "sys.h"`). FreeBSD took it unchanged from NetBSD (vendor import
  `5a36c8261410`, 2023-02-06; byte-identical to NetBSD's
  `lib/libedit/config.h`). In NetBSD it started as autoconf output in 2002
  (`aa65790aa7bb`), was regenerated, and was last trimmed in 2023
  (`3e3e9162efe1`, "from des@freebsd"). No notice, and no component
  license file covers it, so no license could be established.
- `contrib/libedit/historyn.c` (3 lines). Also from NetBSD unchanged
  (vendor `3150625201d9`). Its origin is exact: it is the text that NetBSD
  makelist 1.27's `-n` mode printed for `history.c` (BSD-3-Clause, the
  Regents), checked in as a file when that mode was removed (NetBSD
  `d03736a29b60`, 2016-04-18); the pinned makelist 1.29 no longer has the
  mode. That generator lives outside the pinned tree.
- `contrib/libedit/tokenizern.c` (3 lines), the same for `tokenizer.c`.
  sh does not link it; flua (package set) does.
- `contrib/gdtoa/gdtoa_fltrnds.h` (18 lines: the rounding direction, and
  an `FPI` for it). It reaches sh only through libc's `gdtoa_strtof.o`,
  which `vfscanf.o` pulls in for `strtof_l`. Provenance is clear and the
  license is not: FreeBSD's vendor import of gdtoa 20081205
  (`9ea4d2a87415`, merged in `4848dd085838`) added it byte-identical to
  what 15.2 ships (SHA-256 `370f7621...`), and Netlib's current `gdtoa.tgz`
  (fetched 2026-12-21, SHA-256 `d3221a8e...`) still holds the same bytes,
  by dmg, dated 2008-09-10. gdtoa's other files carry Lucent's notice;
  neither this file, Netlib's README nor its changes file grants anything
  for it.

`libedit/config.h` here sets each macro from what the pinned libedit
sources test and what the pinned FreeBSD headers provide (stated per
macro); `libedit/historyn.c` and `libedit/tokenizern.c` are the
narrow-character wrappers. With them,
libedit and so sh are byte-identical: the root's hashes did not change.
`gdtoa/gdtoa_fltrnds.h` is written from gdtoa's interface (`gdtoa.h`'s
`FPI` and its rounding constants, `gdtoaimp.h`'s `Flt_Rounds`) for the one
case FreeBSD builds (`Trust_FLT_ROUNDS`; it stops the build otherwise).
`libc.a`, and so sh, are byte-identical with it.

**Rules that need a reviewer's assent** (`licenses.tsv`): jemalloc's files
under its `COPYING`; compiler-rt's unlabelled `cpu_model` `.inc`
fragments under its `LICENSE.TXT`; tzcode under its `LICENSE`; byacc under its `LICENSE` ("Berkeley Yacc is in
the public domain", "Programs generated by Berkeley Yacc may be distributed
freely"), which `nsparser.[ch]` inherit; generated files under
their generators (system-call stubs, string-routine wrappers, sh's
`builtins`/`nodes`/`syntax`/`token`, libedit's headers, ncurses' generated
files, `nslexer.c` with flex's skeleton, `nsparser.[ch]` with byacc's (the
shipped notice's `#line` directives name `/usr/src`, not the build directory),
`osreldate.h`); and the weakest, FreeBSD's top-level `COPYRIGHT` for its
own unlabelled files outside `contrib/` (about 20 per program).

**Toolchain files**: none in the bootstrap build, where the three clang
resource headers init uses are matched to the files the pinned tree's
clang-tblgen wrote (`tmp/obj-tools/lib/clang/headers`). In the apple build
init's closure holds Xcode's
`lib/clang/21/include/arm_neon.h`, `arm_bf16.h` and `arm_vector_types.h`,
reached through libmd's `sha256c_arm64.o` and `sha512c_arm64.o`. Two
questions are separate here: whether Xcode's clang may be used as a build
tool (its terms, and that it cannot be pinned by source), and the license of
what enters the binary. For the second, these three headers are what
enters: `arm_bf16.h` and `arm_vector_types.h` say Apache-2.0 WITH
LLVM-exception; `arm_neon.h` has no SPDX line and carries the MIT
permission notice (clang's generated header). None is GPL. The bootstrap build takes them from the pinned tree's
clang instead.

## PID 1 handoff

What the kernel has to give these binaries, from the 15.2 sources:

- **Image activation**: static `ET_EXEC` AArch64 ELF64, `EI_OSABI`
  FreeBSD, `NT_FREEBSD_ABI_TAG` 1502000, no `PT_INTERP`, no feature-control
  note. The fork's `elf_machdep.c` registers exactly this brand
  (`ELFOSABI_FREEBSD`, `EM_AARCH64`). The kernel must accept a 15.2
  binary: `COMPAT_FREEBSD15` on a 16-CURRENT kernel.
- **Root**: the archive as the host's initrd, mounted by `MD_ROOT`,
  `MD_ROOT_MEM`, `MD_ROOT_FSTYPE="tarfs"`, `MD_ROOT_READONLY` and `TARFS`
  (all in the fork's `UNKERNEL`). Uncompressed ustar, a multiple of 10240
  bytes; tarfs also takes zstd with `ZSTDIO`.
  With `MD_ROOT` and no `ROOTDEVNAME`, md0 made from the preloaded image
  sets the root to `tarfs:/dev/md0` (`md.c`); if the kernel stops at
  `mountroot>`, type `tarfs:/dev/md0` there, or pass
  `vfs.root.mountfrom=tarfs:/dev/md0` on the command line
  (`boot_parse_cmdline` makes each `name=value` a kenv variable). In the
  fork's `wasi.c` the initrd is the file `initrd` in the first preopened
  directory.
- **/dev**: the root has an empty `/dev` directory; `vfs_mountroot.c` moves
  the boot devfs onto it and prints "unable to remount devfs under /dev"
  without one. init then opens `/dev/console` (`revoke`, `open(O_RDWR |
  O_NONBLOCK)`, `login_tty`), so the console driver must create the
  `console` cdev. Without it init writes to `/dev/null` and the session is
  invisible.
- **Path and arguments**: `start_init` tries `kern.init_path`
  (`/sbin/init:/sbin/oinit:/sbin/init.bak:/rescue/init`; the kenv
  `init_path` overrides it) and passes `-s` when `RB_SINGLE` is set
  (`-s` on the kernel command line, through `boot_parse_cmdline`).
- **First boot should be single user** (`-s`): multi-user runs `/bin/sh
  /etc/rc` and then gettys from `/etc/ttys`, and this root has neither.
  Single user forks, opens the console and, since init is built with
  `DEBUGSHELL`, prints `Enter full pathname of shell or RETURN for
  /bin/sh: ` and reads a line from the console. The host must send a
  newline. With no `/etc/ttys` and no password database there is no
  password prompt (`SECURE` only asks when the console is marked
  insecure and root has a password). init then `execv("/bin/sh", "-sh")`;
  `uname -a` there is the first user-space result.
- **System calls**: `closure/syscalls-<program>.txt` lists the stubs each
  program links (init 118, sh 104, uname 74, reboot 106, reroot_seed 76): an upper
  bound of what it can call, not what one boot calls. The handwritten
  `vfork` is included; `freebsd14_setgroups` is linked into init but only
  reached through the `FBSD_1.0` compatibility symbol of `initgroups`.
  init's first calls include `getpid`, `kenv` (`init_exec`,
  `init_script`, `init_chroot`, `init_shell`), `setsid`, `setlogin`,
  `sigaction`/`sigprocmask`, `revoke`, `open`, `ioctl` (`TIOCSCTTY`),
  `fork`, `execve` and `wait4`. libc's start-up also needs the auxiliary
  vector, and `clock_gettime`/`gettimeofday` read the shared page's vDSO
  data when the kernel provides it (`__vdso_gettc`).
- **CPU features**: every program has `R_AARCH64_IRELATIVE` relocations
  (memcpy, memmove, memset; in init also libmd's SHA-256 and SHA-512
  transforms), resolved at start-up from `AT_HWCAP`/`AT_HWCAP2`, and the
  bootstrap build's outline atomics and compiler-rt's `__init_cpu_features`
  read `AT_HWCAP` too. A bit the kernel advertises selects code that uses
  that extension (LSE atomics, SHA2, MOPS...), so the kernel must advertise
  no more than the CPU core executes. With all bits zero the programs use
  the base ISA with LDXR/STXR exclusives. No program has a GNU property
  note (no BTI or PAC marking); each has PT_TLS, so libc needs `AT_PHDR`
  and `AT_PHNUM`.
- **Shutdown**: `halt -p` (or `reboot -p`) from the single-user shell is
  stock reboot(8): SIGTSTP to init, SIGTERM then SIGKILL to the other
  processes with `sync` and at least 5 s of sleeps (`vm.stats.vm.v_swappgsin`
  decides whether to wait longer), then `reboot(RB_HALT | RB_POWEROFF)`.
  `halt -q -p` calls `reboot` at once. It logs with `LOG_CONS`, so with no
  syslogd its message goes to `/dev/console`; `pututxline` fails quietly on
  the read-only root.
- **Probe first**: `probe-root.tar` has `probe/probe.S` as `/sbin/init`.
  It opens `/dev/console` with `openat`, writes one line, and as PID 1
  calls `reboot(RB_HALT | RB_POWEROFF)`. If a step fails it exits, and the
  kernel's "init died (signal 0, exit N)" names the step: 2 openat, 3
  write, 4 reboot. It needs no libc, no auxv and no `/dev/console` setup
  beyond the cdev.

## Outputs

| Output | Size | SHA-256 |
| --- | --- | --- |
| bootstrap `root-src.tar` (release candidate) | 5580800 | `00deff6cdbd0e6622aa3261f8cdef31daaea62b808eb7f5381c46909c405a6f1` |
| bootstrap `bin/reboot` (also `/sbin/halt`) | 1031536 | `66d32c29bc710aa9f989d49356702dc38a4726e22b4d24038481052bd7e1db92` |
| bootstrap `bin/init` | 2017920 | `d418fd6f1706f7a092a504ee6685d2bb41d92324b15355b76dfc9141e014e7ca` |
| bootstrap `bin/sh` | 1655432 | `0d40b3f896124c8c69d906e4dcd6bec8d1456eaf859ed32cf880daa403f76b87` |
| bootstrap `bin/uname` | 867616 | `20a08cb8e47b92b38d4a4eec33f6f03fc35f763e9175ab8c8506fc962320ebdb` |
| apple `root-src.tar` (development) | 5662720 | `8f4cd6a7a14960ce8a4f57a54a910816fff94f30b298aa383ae2cc67040a9529` |
| `probe-root.tar` | 10240 | `54d53eb13646f0f1aa89afc17ee333832be2142ba9e48c9f37755fc6aefefc26` |
| `root-official.tar` | 4014080 | `3b2b584d5ea615bb9857dee7f9d28661630c1774c76d8301fadca265c666fc3b` |

The root without reboot (init, sh, uname, `/dev`) was `c697da68...` (4556800
bytes); its four binaries are unchanged above.

(2026-12-21, macOS 27.2 arm64.) The bootstrap compiler and linker are
FreeBSD clang and LLD 21.1.8 (`llvmorg-21.1.8-0-g2078da43e25a`) from the
pinned tree; the host's Xcode clang built them and the host tools only.
Stage 1 took about 27 minutes with the bootstrap toolchain (LLVM included) and 4
with the apple one. The tar files' mtime is the release commit's committer
time. Relinking the programs from scratch gave the same bytes, and the
same roots.

## What the roots ran, and their limits

The roots run on the kernel (freebsd/kernel): `root-src.tar` ran the stock
shell, `uname` and a clean halt on Node and Chromium (kernel `faa0c226...`,
2026-12-21, HANDOFF.md), and the browser candidate's acceptance on kernel
`74c2fc1f...`; `root-interactive.tar` ran stty, a resize, tmpfs and vi on
Node and Chromium (HANDOFF.md, Interactive root profile). The interactive
root also ships `newfs(8)` and `fsck_ffs(8)` and a `/data` mount point for
the persistent data disk (`1b9e306c...`, 2026-12-23; the other programs and
`termcap.db` rebuilt byte-identical to `d6f9bc3e...`'s). On the P2.2 scratch
kernel with a Node file disk it made, mounted, wrote and remounted read-only
a UFS2 file system, and after `halt` (no `umount(8)`: gaps.txt) the next boot's
`fsck_ffs -p` found it clean and read the data back.
For P2.1a (networking) it also ships `ifconfig(8)`, `route(8)`, `fetch(1)`
(now linked statically with the pinned tree's OpenSSL, `libssl.a` and
`libcrypto.a`; OpenSSL 3 is Apache-2.0, and its files with no SPDX line
carry "Licensed under the Apache License 2.0", the notice class
`Apache-2.0(no SPDX)`), the CA bundle `/usr/share/certs/cert.pem` (MPL-2.0,
scoped; see the license list), and an empty `/etc` mount
point (`a77c20f5...`, 2026-12-23). On kernel `ed0a0eab...` with no network
they configured `lo0` and a default route, a tmpfs `/etc` held a
`resolv.conf` written by the shell, and fetch copied a `file://` URL whole
(4857 lines). `lib/libfetch/ftp.c` (BSD-3-Clause AND Beerware) passes through
`scoped-allow.tsv`. There is no `dhclient(8)`: the kernel has no `bpf(4)`,
and dhclient needs `/etc/pwd.db`. `pkg/netup` (MIT, `/sbin/netup`) sets the
NetStack's fixed addresses instead.
For P2.1b (packages) it also ships `md5(1)` (built with RESCUE defined, so
without Casper; `/sbin/sha256` is a link to it), `mkdir`, `chmod`, `mv`,
`rm`, `pkg/fbsd-pkg` (this repository's MIT script, bound as a `repo`
file) and the package set's `MANIFEST.tsv` (a `generated` file of
`build.sh pkgset`; `89d76a98...`, 2026-12-23). `build.sh pkgset` closes
awk, sed and flua like a root (0 vetoes; Lua is MIT by `lua.h`, Skein public
domain, libmd's generated `*hl.c` Beerware through `scoped-allow.tsv`,
`libedit/tokenizern.c` replaces upstream's notice-less file like
`historyn.c`) and writes them, their notices and the manifest. The
programs' files also go into `pkgset.tar`, which the closure binds as a
root (`--root-tar`), so its summary records each file's sha256 (the release
gate's gate 8 checks the bundle's `pkg/` against it). On kernel
`d6a452d3...` with packages served from the host, a file whose sha256
differed from the manifest's was not installed, and sed, awk and flua
installed into a tmpfs `/data` ran. Three of their files pass the gate through
`scoped-allow.tsv` only: `sys/sys/disk.h` (Beerware), `sys/libkern/gsb_crc32.c`
(Gary S. Brown's unrestricted grant) and `sbin/fsck_ffs/fsck.h` (an SPDX line
with a lower-case "and").
For P2.3 (terminal sessions) it also ships `/usr/sbin/fbsd-ttyd`
(`ttyd/fbsd-ttyd.c`, MIT, built by `build.sh ttyd` with the pinned tree's
`bsd.prog.mk` from a copy that `closure.py --overlay` attributes to
`ttyd/`; `3ed27a78...`, 2026-12-24). It opens a pty (`posix_openpt(2)`)
with a login shell per session the host asks for, over connections it
makes to 192.0.2.1, which the host's NetStack serves in the page
(`freebsd/kernel/fbsd_tty_host.mjs`). It links no library beyond libc.
`/.profile` starts it, after `netup`, when the host gives the guest a
network (`wn0`); it retries every second until the host answers. Each
session's shell starts with every signal at its default and none blocked:
sh ignores SIGINT and SIGQUIT in the asynchronous command that starts the
daemon, and Ctrl-C would not reach a session's programs otherwise.
For the data disk it also ships `pkg/dataup` (MIT, `/sbin/dataup`;
in the interactive root `96ad7bf7...`), which `/.profile` runs when the host gives the
guest a disk (`wd0`): `fsck_ffs -p` and a `noatime` mount on `/data`. It
never formats. After a repair it checks once more in full, since one pass can
leave a link count wrong. If `fsck_ffs -p` cannot repair the disk, or it holds no file
system, it is not mounted, the shell runs without `/data`, and dataup names
the repair that may drop damaged files (`fsck_ffs -y`), which is left to the
user. A new disk comes from the host's template. With
`/data`, `HOME` is `/data/home` and `/data/usr/local/bin` leads `PATH`.
What is not
checked here is the binaries' behaviour beyond those runs, which is
FreeBSD's: this directory checks their ELF form, their link closure, the
roots' bytes against tarfs's header rules (`tarfs_vfsops.c`) and their
notices. The official binaries are compared by form, not by bytes: a
different compiler gives different bytes.
