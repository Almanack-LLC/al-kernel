<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# Root handoff to the kernel, and review of the EL0 slice

Date: 2026-12-21. README.md has the build, the closure and the PID 1
requirements; this note is what the kernel side needs to run the roots, the
tests to run, and the review of `freebsd/kernel/` as of 03:45.

## Artifacts

Built by `freebsd/root/build.sh` (bootstrap toolchain unless marked) in
`/tmp/freebsd-root-p0/out/<toolchain>/`, and kept in the gitignored
`vendor/freebsd-root/15.2.0/` so a rebuild or a cleaned `/tmp` loses
nothing. Uncompressed ustar, root:wheel, no setuid, sizes a multiple of
10240; all pass tarfs's header checks (`tarfs_vfsops.c`: `ustar\0` +
`00`, checksum, octal fields, a hard link after its target).

| Root | SHA-256 | Holds | Use |
| --- | --- | --- | --- |
| `apple/probe-root.tar` | `54d53eb13646f0f1aa89afc17ee333832be2142ba9e48c9f37755fc6aefefc26` | `/dev`, `/sbin/init` = `probe/probe.S` (928 bytes, `640373a4...`) | control, never ships |
| `bootstrap/root-src.tar` | `00deff6cdbd0e6622aa3261f8cdef31daaea62b808eb7f5381c46909c405a6f1` | `/dev`, `/sbin/init`, `/bin/sh`, `/usr/bin/uname`, `/sbin/reboot`, `/sbin/halt` (hard link) | release candidate; closure without vetoes (both toolchains); passed stock shell, uname and halt on Node and Chromium with kernel `faa0c226...` (reported 2026-12-21) |
| `bootstrap-c697/root-src.tar` | `c697da68cd6dbbd60a624b875452fd2c1e11e13818350e3de13225fc7e1f18a2` | the same without reboot/halt | earlier handoff |
| `bootstrap/root-official.tar` | `3b2b584d5ea615bb9857dee7f9d28661630c1774c76d8301fadca265c666fc3b` | 15.2-RELEASE's dynamic init, sh, uname, reboot/halt with ld-elf.so.1 and their libraries | control: a kernel bug or a user-space bug |

Binaries in `root-src.tar`: init `d418fd6f...`, sh `0d40b3f8...`, uname
`20a08cb8...`, reboot `66d32c29...`; each is static `ET_EXEC`, FreeBSD
ABI note 1502000, PT_TLS, no GNU property note, and has
`R_AARCH64_IRELATIVE` relocations whose resolvers read `AT_HWCAP` and
`AT_HWCAP2` (README, PID 1 handoff, CPU features).

Boot parameters: initrd = the root file; command line `-s` for the shell
root (single user), empty for the probe. `vfs.root.mountfrom=tarfs:/dev/md0`
is not needed with `MD_ROOT` (md.c sets it), but is harmless.

## Tests to run

Each test records the kernel's and the initrd's SHA-256 and checks the
initrd's against the table above.

1. **Probe, with the recorded artifact.** `node freebsd/kernel/run_node.mjs
   --initrd vendor/freebsd-root/15.2.0/apple/probe-root.tar --mode
   probe-el0`, and the same with `run_chromium.mjs`. Expect
   `probe: openat, write and getpid work on FreeBSD/arm64` on the console
   and a power-off exit (`proc_exit(0)`). A failure ends with "init died
   (signal 0, exit N)": 2 openat, 3 write, 4 reboot.
2. **Shell and clean shutdown.** initrd `bootstrap/root-src.tar`, command
   line `-s`. Wait for `Enter full pathname of shell or RETURN for
   /bin/sh:`, send `\n`; wait for the `# ` prompt; send
   `uname -s; uname -m; uname -p; echo rc=$?\n` and expect `FreeBSD`,
   `arm64`, `aarch64`, `rc=0` (the kernel's `hw.machine` and
   `hw.machine_arch`; `uname -r` prints the kernel's 16.0-CURRENT, `uname
   -U` the binary's 1502000); send `halt -p\n` and expect a power-off exit
   within 30 s (reboot(8) sleeps at least 5 s and signals every other
   process). Then the same with `halt -q -p` (no signals, immediate).
3. **Same script on `bootstrap/root-official.tar`.** Exercises
   `ld-elf.so.1`, shared libraries and mmap of files from tarfs. A failure
   here and not in 2 points at the dynamic path.
4. **Negative, cheap.** The root with one header byte flipped (the checksum
   fails: tarfs returns EINVAL and the kernel should stop at `mountroot>`
   without a panic); a root without `/dev` ("unable to remount devfs under
   /dev", then init cannot open the console).

## Development acceptance root (not for release)

`build.sh dev` builds stock `stty`, `vi` (nvi), `mount` and the termcap
database through the same make.py path, with link maps. It runs the same
closure gate into `dev/closure`, and writes `dev/root-dev.tar`
(`e86f75fb0b8164fa6023040794f24177d6868e4663bcf47777305ad0233b495b`,
bootstrap toolchain). That root holds the release root's files unchanged,
plus:

| Path | SHA-256 | Closure |
| --- | --- | --- |
| `/bin/stty` | `046059ac...` | 335 inputs, 768 files, no veto |
| `/usr/bin/vi` | `242a02bf...` | 722 inputs, 1485 files, no veto; libc.a's `iconv.o`, `iconv_open.o` and `iconv_close.o` (`STATICOBJS`, built without a dependency file) were unresolved in `dev/closure` and are now resolved by `build.sh replay` (Interactive root profile, below) |
| `/sbin/mount` | `1b89a15d...` | 440 inputs, 1007 files, no veto (libxo under its `Copyright` file) |
| `/usr/share/misc/termcap`, `termcap.db` | `8c021cbb...`, `c1a7dbb7...` | data, not linked: the file's own notice, BSD-4-Clause (the Regents; advertising clause); the database is `cap_mkdb`'s output from it |
| `/tmp` | mode 1777 | for a tmpfs: nvi needs a writable temporary directory, and tarfs is read-only |

`dev/omitted.txt` lists what is left out: vi's message catalogs, its
`ex`/`view` links, `/var/tmp/vi.recover`, `/etc/fstab`, `/etc/termcap`,
terminfo (FreeBSD's ncurses reads termcap), and every other `mount_*`
helper. The release root does not change.

Acceptance script, after the shell prompt:
`mount -t tmpfs tmpfs /tmp; TERM=xterm; export TERM; stty size`, then
resize the terminal and run `stty size` again; then `vi /tmp/x`, type
text, `:wq`, and read the file back with sh alone (the root has no
`cat`): `read l < /tmp/x; echo "$l"`.

## Interactive root profile (separate from the minimal root)

`build.sh interactive` writes `interactive/root-interactive.tar`
(`d6f9bc3e88545a40309f4560ad6ec414a55460a846ff2cc73f47ce8c1bfdaf75`,
bootstrap toolchain; kept in `vendor/freebsd-root/15.2.0/bootstrap-interactive/`
with its closure, the iconv replay and the acceptance results). It takes
the programs `dev` built, unchanged (each compared with the build's), and
differs from `root-dev.tar` in these ways:
- one closure (`interactive/closure`) covers every program it ships and
  reroot_seed, which init embeds: init, sh, uname, reboot, stty, vi and
  mount, 0 vetoes and 0 unresolved inputs (vi: 722 inputs, 8 of them
  replayed with `-MD`, among them the three iconv objects);
- that closure binds every entry of the tar (`--root-tar`): the seven
  programs; `/usr/share/misc/termcap` as the pinned commit's git blob of
  `share/termcap/termcap`; `/usr/share/misc/termcap.db` as the file
  build.sh regenerates by `share/termcap/Makefile`'s own command
  (`cap_mkdb -l -f termcap .../share/termcap/termcap`, from `make -n` in
  the build environment; `interactive/termcap-db/` keeps the command, the
  `cap_mkdb` used and its sha256), which must equal the build's
  `termcap.db` byte for byte; 9 files, 0 problems;
- its notices (`notices.py`, README.md, Notices): 1,163 notices from
  1,578 closure files and the termcap data, 0 problems;
- Codex verified both roots independently on 2026-12-22 from the real
  inputs into fresh outputs: `root-src.tar` (868 notices) and this one
  (1,163), each closure and notice step exiting 0, 0 tar problems, every
  `report_files` digest matching, gdtoa's Lucent notice in full, and
  `termcap.db` regenerated by the pinned build's `cap_mkdb` in a new
  directory to the same bytes (`c1a7dbb7...`);
- it has `/var` and `/var/tmp` (mode 1777) as a mount point. With a tmpfs
  on `/var/tmp`, nvi creates `/var/tmp/vi.recover` itself (mode 1777) and
  keeps recovery files there.

`root-src.tar` stays `00deff6c...`, and its closure still passes.
`interactive/gaps.txt` lists what the profile does not do. The one that
shows at run time is encoding conversion: nvi (stock, `USE_ICONV`) opens
iconv descriptors at startup. libc's citrus iconv loads every converter,
`iconv_none` included, as a shared module from `/usr/lib/i18n` through
`dlopen`, and a static program's `dlopen` is `libc.a`'s stub
(`gen/dlfcn.c`, in nvi's link map), which always fails. So no
`/usr/share/i18n` or `/usr/lib/i18n` data can supply a converter: nvi
prints "Input encoding conversion not supported" once and edits in the
locale's own encoding. With a module present, `citrus_module.c` would
also `printf` the `dlerror` text onto the terminal. Removing that message
would need a different nvi (built without `USE_ICONV`) or a dynamic root;
neither is done.

Acceptance script, after the shell prompt:
`mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /var/tmp; TERM=xterm; export TERM`,
then as for the development root.

Results, 2026-12-22, kernel `74c2fc1f...`, root `d6f9bc3e...`:
- Node (`accept/node_stty_vi.mjs`, through freebsd/kernel's verification
  modules with a temporary manifest): 9 of 9 checks pass. `stty size` gives
  34 160, then 24 99 after `setConsoleSize`; both tmpfs mount; vi exits 0;
  the file reads back exactly; `/var/tmp/vi.recover` exists with the sticky
  bit; the halt is clean.
- Chromium through the NSH candidate (`out/nsh-candidate`, the gated
  package): 14 of 14 checks pass, the same checks plus the browser's.
- In both, nvi's startup shows only the encoding message; the
  `vi.recover` error and the "Press any key to continue" prompt no longer
  show.

### Encoding: the smallest path without changing nvi (feasibility, 2026-12-22)

A control, never shipped: roots that keep this profile's static init, sh,
stty, mount and termcap, and take vi from 15.2-RELEASE's base.txz,
dynamic and unmodified (`/usr/bin/ex`), with `/libexec/ld-elf.so.1` and its
libraries (libc.so.7, libsys.so.7, libncursesw.so.9, libtinfow.so.9,
libutil.so.10; the i18n modules need only libc and libsys). On kernel
`74c2fc1f...`, with the Node acceptance script (`accept/node_stty_vi.mjs`):

| Root | i18n | nvi's startup |
| --- | --- | --- |
| A | none | passes; warns |
| B | the 23 modules (`/usr/lib/i18n`, 220 KB) and all of `esdb` | passes; warns |
| C | modules, `esdb` and `csmapper` (29 MB in all) | passes; no warning |
| D | modules and 12 data files (below) | passes; no warning (three runs) |
| this profile (static) | none | passes; warns |

Every run was in the C locale. Runs with `LANG=C.UTF-8` gave the same
results, but they were the C locale too: libc reads C.UTF-8's character
type from `/usr/share/locale/C.UTF-8/LC_CTYPE` (`setrunelocale.c`), which
no root has, so `setlocale` falls back. UTF-8 editing in any of them is
untested and would need that file as well.

So dynamic linking works on the kernel as it is, and nvi's descriptors
need, beyond the modules: `esdb/esdb.alias(.db)`, `esdb/esdb.dir(.db)`,
`esdb/ISO646/ISO646-US.esdb`, `esdb/UTF/UTF-16BE.esdb`,
`esdb/UTF/UTF-8.esdb`, `csmapper/charset.pivot(.pvdb)`,
`csmapper/mapper.dir(.db)` and `csmapper/ISO646/ISO646-US%UCS.646`
(US-ASCII maps through `mapper_646` to UCS, and UTF-16BE is UCS). Other
encodings need their own esdb and mapper files.

What a source-built path would take, none of it done:
- Build: the same make.py tree builds them. `usr.bin/vi` without
  `NO_SHARED`; `libexec/rtld-elf`; the five shared libraries (libc.so and
  libsys.so are in the sysroot from stage 1; ncursesw, tinfow and util
  shared objects to check); `lib/libiconv_modules` (only the modules the
  data above names: iconv_std, iconv_none, mapper_646, mapper_none,
  mapper_std, UTF1632, UTF8 and the stdenc for ISO646, to be confirmed by
  removing the rest); `share/i18n` with the build's own `mkesdb` and
  `mkcsmapper` for the 12 data files, regenerated and compared like
  termcap.db.
- Gate: closure.py closes static links only. It would need each shared
  object's link map (`-Wl,-Map` for rtld, each library and each module),
  the dynamic program's map, the modules as dlopen'd members of the closure
  (they are in no DT_NEEDED, so declared, not discovered), and
  `--root-generated` entries for the 12 data files, each with its notice
  (`share/i18n` sources carry their own BSD notices; to be read). The
  `root-tar` binding as it is already rejects anything undeclared.
- Locale: done for the static profile, see below.
- Kernel: nothing seen to change; dynamic ELF and `ld-elf.so.1` ran.
- Licenses: rtld-elf, libc and the citrus modules are BSD-licensed FreeBSD
  sources; ncurses is MIT-style (already in the closure through libedit).
  No GPL is expected; the closure would decide.

Static vi stays the licensed profile; its limit is the one in
`interactive/gaps.txt`: no conversion, editing in the locale's own
encoding.

The interactive root ships `/usr/share/locale/C.UTF-8/LC_CTYPE`. `build.sh`
(`regen_ctype`) runs `share/ctypedef/Makefile`'s own `localedef` command
again and compares the result with 15.2-RELEASE's `base.txz` byte for
byte. `/.profile` (`pkg/profile`) sets `LANG=C.UTF-8` for init's login
shell. With it, sh's line editor takes UTF-8 input. The LC_CTYPE's inputs
are licensed by rows of `scoped-allow.tsv` for those files alone:
`map.UTF-8` and `C.UTF-8.src` as Unicode-3.0, and `widths.txt` as MIT AND
Unicode-3.0. The notices carry CLDR 48.2's and utf8proc 2.11.3's license
texts (`locale/`, pinned in `locale/SOURCES.tsv`).

## Review of the EL0 slice (snapshot 03:45, kernel32.wasm `a8800984...`)

Read: `clean_src/armuser_glue.c` (581 lines), `clean_src/wasi.c` (455),
`patches/0001-wasm-first-slice-clean-wiring.patch` (271),
`conf/UNKERNEL_SLICE`, and the result files. The cross-page fault retry and
the BSD notice retention were already sent to agy and are not repeated.

Findings, most important first:

1. **The probe-el0 pass did not use the handed-off probe root.** Its
   initrd is `/private/tmp/al-kernel-tarfs-probe.qSGTdj/probe-root.tar`
   (`f34784da...`, dated 2026-12-20 22:52), whose `/sbin/init` is 1504
   bytes (`a8fe1321...`). It is an unstripped build of `probe/probe.S`:
   `llvm-strip` makes it byte-identical to `640373a4...`. So the source is
   known, but the result names an unrecorded file: rerun test 1 with
   `54d53eb1...`.
2. **A guest can panic the kernel.** `wasm_user_mode` panics after 16
   identical faults with no progress, and `wasm_handle_mem_fault` goes on
   silently when `vm_fault_trap` succeeds but `wasm_pmap_lookup` still
   finds no usable entry. That leads straight to the panic. Both should end
   in a signal to the thread (SIGSEGV, or SIGBUS for the access), keeping
   panics for `armu_cpu_run` errors, which are the kernel's own.
3. **`svc` with a non-zero immediate gets SIGILL.** FreeBSD/arm64's
   `svc_handler` ignores the immediate and makes any `svc` a system call.
   libc uses `svc #0`, so the roots are not affected, but the ABI differs
   from arm64's.
4. **Stale TBI comment.** `elf_machdep.c` says the CPU has no TBI and
   reports a zero address mask; armuser applies TBI0 to data accesses
   (cpu.h), and the fault handler strips the tag to match. The behaviour is
   consistent; the comment and the address-mask regset are not.
5. **Keep `elf_hwcap*` at zero** until each bit is mapped to an armuser
   feature: the programs' ifunc resolvers and outline atomics choose code
   from them (README, CPU features).
6. **wasi.c initrd reader: correct for the SDK's host.** The struct
   layouts are static-asserted (filestat: filetype at 16, size at 32), the
   reads are sequential like `js/core/wasi.ts`, and short reads loop. Minor:
   the directory name is read and not used, and `wasi_ptr` drops the high
   32 bits, which is only right in the lowered `kernel32.wasm`.

Checked and correct: write access goes into armuser only for a dirty PTE,
with PTE_A and PTE_D set as `pmap_fault` does; COW and `pmap_protect` reach
armuser through the invalidation hooks, and a page-directory switch drops
all mappings and the exclusive monitor; ERESTART's `elr -= 4` matches
armuser's pc after `svc`; NZCV, including the carry FreeBSD sets on error,
survives the state copies; `UNKERNEL_SLICE` has `MD_ROOT`, `MD_ROOT_MEM`,
`MD_ROOT_FSTYPE="tarfs"`, `MD_ROOT_READONLY`, `TARFS` and no `ZSTDIO`
(tarfs builds without it).
