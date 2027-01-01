#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# P0 root for FreeBSD/arm64 user space, built from the official FreeBSD
# source at a release tag with the official tools/build/make.py on macOS:
# static /sbin/init, /bin/sh, /usr/bin/uname and /sbin/reboot (with its link
# /sbin/halt, for a clean shutdown) in a ustar archive for tarfs,
# with the license closure of what was linked. Also, as controls that never
# ship: a raw system-call probe as /sbin/init, and the same three programs
# taken from the official release's base.txz.
#
#   freebsd/root/build.sh [all|fetch|toolchain|libedit|gdtoa|programs|probe|replay|closure|official|roots|manifest|dev|pkgset|ttyd|interactive|datadisk]
#
# Two toolchains (FREEBSD_ROOT_TOOLCHAIN):
#   bootstrap  make.py --bootstrap-toolchain: the clang and lld of the pinned
#              FreeBSD tree, built first by the host compiler. Everything in
#              the target binaries then comes from the pinned source: the
#              release-candidate path.
#   apple      Xcode's clang as the cross compiler and wasi-sdk's lld and
#              llvm-* (target independent). Minutes instead of an LLVM
#              build, but the compiler is a binary distribution that cannot
#              be rebuilt or pinned by source: development builds only.
#
# Outputs, in $FREEBSD_ROOT_WORK/out/<toolchain> (nothing goes into the repository):
#   root-src.tar          the three programs built here, and /dev
#   probe-root.tar        control: probe/probe.S as /sbin/init, and /dev
#   root-official.tar     development control: the programs from base.txz,
#                         with ld-elf.so.1 and the libraries they need
#   *.list                each root's entries: type, mode, size, sha256, path
#   bin/                  the binaries, their link maps (.map) and lld's
#                         archive-extraction records (.why)
#   closure/              closure.py's output, with syscalls-<program>.txt
#   elf.json, manifest.txt
#
# Environment (defaults in brackets):
#   FREEBSD_ROOT_TOOLCHAIN bootstrap or apple [bootstrap]
#   FREEBSD_ROOT_WORK     source, objects, downloads, outputs [/tmp/freebsd-root-p0]
#   FREEBSD_ROOT_JOBS     make -j [hw.ncpu]
#   FREEBSD_ROOT_WASI_SDK a wasi-sdk 34, for the apple toolchain and the probe
#                         [~/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${FREEBSD_ROOT_WORK:-/tmp/freebsd-root-p0}"
JOBS="${FREEBSD_ROOT_JOBS:-$(sysctl -n hw.ncpu)}"
WASI_SDK="${FREEBSD_ROOT_WASI_SDK:-$HOME/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34}"

# The pin: FreeBSD 15.2-RELEASE. The official arm64 release build names the
# same commit (REVISION 188a89823921, GITBRANCH releng/15.2).
FREEBSD_URL=https://github.com/freebsd/freebsd-src.git
FREEBSD_TAG=release/15.2.0
FREEBSD_COMMIT=188a89823921121b43c933fdee8060a1775d8dab
FREEBSD_TREE=40b4104b1afbd28bb7cbf93fb0d3dc3f70788b1c
FREEBSD_VERSION=1502000
RELEASE_URL=https://download.freebsd.org/releases/arm64/aarch64/15.2-RELEASE
BASE_TXZ_SHA256=3728bedd87e5eb2d5c8c9c050603d4b1c1ba2407412f65c2a3334415f0a022c5
# The trusted roots of secure/caroot in the pinned tree (NSS_3_131_1_RTM), /usr/share/certs/cert.pem.
CAROOT_COUNT=118

TC="${FREEBSD_ROOT_TOOLCHAIN:-bootstrap}"
case "$TC" in bootstrap|apple) ;; *) echo "build.sh: FREEBSD_ROOT_TOOLCHAIN is bootstrap or apple" >&2; exit 1 ;; esac
SRC="$WORK/src-15.2.0"
OBJ="$WORK/$([ "$TC" = bootstrap ] && echo obj-bt || echo obj)"
XBIN="$WORK/xbin"
OUT="$WORK/out/$TC"
DL="$WORK/dl"
TARGET_FLAGS=(TARGET=arm64 TARGET_ARCH=aarch64)
OBJTOP=   # $OBJ + the real path of $SRC + /arm64.aarch64, set after fetch
PROGRAMS=(sbin/reroot_seed sbin/init bin/sh sbin/reboot)   # reroot_seed is embedded in init

die() { echo "build.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }

check_host() {
  [ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ] || die "written for arm64 macOS"
  CLANG="$(xcrun --find clang)" || die "no Xcode clang"
  case "$("$CLANG" --version)" in *"Apple clang version"*) ;; *) die "$CLANG is not Apple clang" ;; esac
  for t in ld.lld llvm-ar llvm-nm llvm-objcopy llvm-ranlib llvm-strip llvm-size llvm-strings; do
    [ -x "$WASI_SDK/bin/$t" ] || die "no $WASI_SDK/bin/$t"
  done
  command -v python3 >/dev/null || die "no python3"
}

# ---- Source at the pin ----
fetch() {
  if [ ! -d "$SRC/.git" ]; then
    git clone --quiet --depth 1 --branch "$FREEBSD_TAG" "$FREEBSD_URL" "$SRC"
  fi
  [ "$(git -C "$SRC" rev-parse HEAD)" = "$FREEBSD_COMMIT" ] || die "$SRC is not at $FREEBSD_COMMIT"
  [ "$(git -C "$SRC" rev-parse 'HEAD^{tree}')" = "$FREEBSD_TREE" ] || die "$SRC tree is not $FREEBSD_TREE"
  [ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ] || die "$SRC has local changes"
}

# ---- The cross bindir make.py takes: Apple clang (it emits aarch64 FreeBSD
# ELF), and the target-independent LLD and binutils of wasi-sdk.
xbin() {
  rm -rf "$XBIN"; mkdir -p "$XBIN"
  for n in clang clang++ clang-cpp; do ln -s "$CLANG" "$XBIN/$n"; done
  for n in ld.lld llvm-ar llvm-nm llvm-objcopy llvm-ranlib llvm-strip llvm-size llvm-strings; do
    ln -s "$WASI_SDK/bin/$n" "$XBIN/$n"
  done
}

makepy() {
  local tc
  if [ "$TC" = bootstrap ]; then
    # The host compiler (Xcode's clang, as cc) builds only host tools and the
    # cross clang and lld; it compiles nothing that goes into the target.
    tc=(--bootstrap-toolchain -DWITH_CLANG_BOOTSTRAP -DWITH_LLD_BOOTSTRAP)
  else
    tc=(--cross-bindir="$XBIN" --host-bindir="$XBIN" --host-compiler-type=clang)
  fi
  # buildenv refuses -j (Makefile.inc1).
  local j=(-j"$JOBS"); [ "$1" = buildenv ] && j=()
  mkdir -p "$OBJ"
  # Xcode's clang finds the SDK by SDKROOT, which only /usr/bin/python3 sets by itself.
  ( cd "$SRC" && SDKROOT="$(xcrun --show-sdk-path)" MAKEOBJDIRPREFIX="$OBJ" python3 -I tools/build/make.py "${tc[@]}" --no-clean \
      "${TARGET_FLAGS[@]}" ${j[@]+"${j[@]}"} SRCCONF="$HERE/src.conf" "$@" )
}

# ---- Stage 1: bootstrap tools, cross tools, includes and libraries. ----
# buildworld with SUBDIR_OVERRIDE skips _bootstrap-tools, which on a non-FreeBSD
# host is where awk and sed come from, so the libraries are built first by
# the official toolchain target, without an override.
toolchain() { makepy toolchain; }

# ---- libedit from this repository's config.h, historyn.c and tokenizern.c. ----
# contrib/libedit/config.h, historyn.c and tokenizern.c carry no license notice (README.md,
# Vetoes). libedit/ holds replacements written here; lib/libedit is rebuilt
# from a copy of contrib/libedit with them (EDITDIR), mapped to the same
# /usr/src paths as the rest of the tree, and must give the same libedit.a
# as the pinned files, which sh then links from the sysroot. The objects'
# dependency files name the copy (closure.py --overlay).
OVL=   # $WORK/ovl, set below
libedit() {
  local o="$OBJTOP/lib/libedit" c f=()
  rm -rf "${OVL:?}"; mkdir -p "$OVL/contrib"
  cp -Rp "$SRC/contrib/libedit" "$OVL/contrib/"
  cp "$HERE/libedit/config.h" "$HERE/libedit/historyn.c" "$HERE/libedit/tokenizern.c" "$OVL/contrib/libedit/"
  [ -f "$OBJTOP/tmp/usr/lib/libedit.a" ] || die "no libedit.a in the sysroot; run: $0 toolchain"
  find "${o:?}" -maxdepth 1 \( -name '*.o' -o -name '*.pico' -o -name '*.a' -o -name '*.so*' \
    -o -name '.depend.*' -o -name '*.h' \) -delete
  for c in "$OVL"/contrib/libedit/*.c; do
    f+=("CFLAGS.$(basename "$c")=-ffile-prefix-map=$OVL=/usr/src")
  done
  makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=lib/libedit EDITDIR="$OVL/contrib/libedit" "${f[@]}" buildworld
  [ "$(grep -l "$OVL/contrib/libedit/config.h" "$o"/.depend.*.o | wc -l)" -gt 0 ] || die "lib/libedit did not use $OVL"
  cmp "$o/libedit.a" "$OBJTOP/tmp/usr/lib/libedit.a" \
    || die "libedit.a from this repository's config.h, historyn.c and tokenizern.c differs from the pinned files'"
}

# gdtoa/gdtoa_fltrnds.h, written here, replaces contrib/gdtoa's (README.md,
# Vetoes). Of the gdtoa files libc builds only strtof.c includes it, through
# the symlink gdtoa_strtof.c in libc's object directory; -iquote puts the
# replacement before -I contrib/gdtoa. libc.a must come out byte-identical to
# the sysroot's, which the programs link, and the dependency file must name
# the replacement (closure.py --overlay).
GOVL=   # $WORK/ovl-gdtoa, set below
gdtoa() {
  local o="$OBJTOP/lib/libc" d
  d="$GOVL/contrib/gdtoa"
  [ -f "$OBJTOP/tmp/usr/lib/libc.a" ] || die "no libc.a in the sysroot; run: $0 toolchain"
  rm -rf "${GOVL:?}"; mkdir -p "$d"
  cp "$HERE/gdtoa/gdtoa_fltrnds.h" "$d/"
  find "${o:?}" -maxdepth 1 \( -name 'gdtoa_strtof.*' ! -name 'gdtoa_strtof.c' -o -name '.depend.gdtoa_strtof.*' \) -delete
  makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=lib/libc "CFLAGS.gdtoa_strtof.c=-iquote $d" buildworld
  grep -q "$d/gdtoa_fltrnds.h" "$o/.depend.gdtoa_strtof.o" || die "lib/libc did not use $d"
  ! grep -q "$SRC/contrib/gdtoa/gdtoa_fltrnds.h\|/src-15.2.0/contrib/gdtoa/gdtoa_fltrnds.h" "$o"/.depend.gdtoa_strtof.* \
    || die "lib/libc still reads contrib/gdtoa/gdtoa_fltrnds.h"
  cmp "$o/libc.a" "$OBJTOP/tmp/usr/lib/libc.a" \
    || die "libc.a from this repository's gdtoa_fltrnds.h differs from the pinned file's"
}

# ---- Stage 2: the programs, on that tree (WORLDFAST, NO_LIBS). ----
programs() {
  # One directory at a time: init embeds reroot_seed's binary (.incbin), and a
  # parallel SUBDIR_OVERRIDE build may start init first.
  # The link map and archive-extraction record come from bsd.sys.mk's
  # per-target hook, LDFLAGS.<target>; they do not change the output.
  local d n
  for d in "${PROGRAMS[@]}" usr.bin/uname; do
    n="$(basename "$d")"
    # uname is under /usr/bin, which WITHOUT_DYNAMICROOT leaves dynamic.
    makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE="$d" \
      "LDFLAGS.$n=-Wl,-Map=$n.map -Wl,--why-extract=$n.why" \
      $([ "$d" = usr.bin/uname ] && echo NO_SHARED=YES) buildworld
  done
  mkdir -p "$OUT/bin"
  for p in sbin/reroot_seed/reroot_seed sbin/init/init bin/sh/sh sbin/reboot/reboot usr.bin/uname/uname; do
    local b; b="$(basename "$p")"
    [ -f "$OBJTOP/$p" ] || die "no $OBJTOP/$p"
    [ -f "$OBJTOP/$p.map" ] || die "no link map for $p"
    cp "$OBJTOP/$p" "$OUT/bin/$b"
    cp "$OBJTOP/$p.map" "$OUT/bin/$b.map"
    cp "$OBJTOP/$p.why" "$OUT/bin/$b.why"
  done
}

# ---- Control: the raw system-call probe (probe/probe.S), with Xcode's clang
# and wasi-sdk's lld whatever the toolchain: it is a control, not a release input.
probe() {
  mkdir -p "$OUT/bin"
  "$XBIN/clang" --target=aarch64-unknown-freebsd15.2 -D__FreeBSD_version_value=$FREEBSD_VERSION \
    -ffile-prefix-map="$HERE=/src" -c "$HERE/probe/probe.S" -o "$WORK/probe.o"
  "$XBIN/ld.lld" -static -e _start --build-id=none -o "$OUT/bin/probe" "$WORK/probe.o"
  "$WASI_SDK/bin/llvm-strip" --strip-all --remove-section=.comment "$OUT/bin/probe"
}

# ---- Dependency files for objects built without -MD ----
# Three kinds of linked object have no dependency file: the csu start files
# (lib/csu/Makefile.inc compiles them with rules of its own, then crt1.o and
# crti.o with ld -r), libcompiler_rt's out-of-line LSE atomics (STATICOBJS
# from symlinks to lse.S, compiled by the suffix rule), and libc's iconv
# entry points (STATICOBJS from lib/libc_nonshared/Makefile.iconv, which
# libc.a holds; bsd.dep.mk gives -MD only to SRCS' objects). replay runs the
# build's own commands for them again (make -n in an empty object directory,
# in the build environment) with -MD, in $OUT/replay/<dir>, outside the
# object tree. It dies unless every object comes out byte-identical to the
# build's, so the .d files are those of the objects the programs link.
CSU_PARTS=(crt1_c.o crt1_s.o crtbrand.o feature_note.o ignore_init_note.o crti_s.o)
LIBC_ICONV=(__iconv.o __iconv_free_list.o __iconv_get_list.o iconv.o iconv_canonicalize.o iconv_close.o
  iconv_open.o iconv_open_into.o iconv_set_relocation_prefix.o iconvctl.o iconvlist.o)
replay_dir() {   # name, source directory, targets...
  local name=$1 sub=$2; shift 2
  local d="$OUT/replay/$name" t n
  rm -rf "${d:?}"; mkdir -p "$d/dry" "$d/obj"
  # Pass paths via exported env vars and feed /bin/sh on stdin so neither BSD
  # make's ${BUILDENV_SHELL} expansion nor shell splitting can mangle spaces or
  # metacharacters in FREEBSD_ROOT_WORK.
  _REPLAY_SUB="$sub" _REPLAY_DRY="$d/dry" _REPLAY_TARGETS="$*" \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/make-n.txt" <<'EOF_REPLAY_DRY'
set -eu
cd "$_REPLAY_SUB"
# shellcheck disable=SC2086
exec env -u MAKEOBJDIRPREFIX MAKEOBJDIR="$_REPLAY_DRY" make -n $_REPLAY_TARGETS
EOF_REPLAY_DRY
  grep -E '^(cc|ld|ln) ' "$d/make-n.txt" \
    | sed -E 's/^(cc .* -o ([A-Za-z0-9_]+)\.o)$/\1 -MD -MF \2.d/' > "$d/commands.sh"
  n="$(grep -c '^cc .* -MD -MF ' "$d/commands.sh" || true)"
  [ "$n" -gt 0 ] && [ "$n" = "$(grep -c '^cc ' "$d/commands.sh")" ] || die "replay $name: compile commands not understood: $d/commands.sh"
  _REPLAY_OBJ="$d/obj" _REPLAY_CMDS="$d/commands.sh" \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/build.log" 2>&1 <<'EOF_REPLAY_RUN' \
    || die "replay $name: the commands failed: $d/build.log"
set -eu
cd "$_REPLAY_OBJ"
exec sh -ex "$_REPLAY_CMDS"
EOF_REPLAY_RUN
  for t in "$@"; do
    cmp "$d/obj/$t" "$OBJTOP/$sub/$t" || die "replay $name: $t differs from the build's"
  done
}
replay() {
  local t atomics=()
  replay_dir csu lib/csu/aarch64 "${CSU_PARTS[@]}" crt1.o crti.o
  for t in "${CSU_PARTS[@]}"; do
    [ -s "$OUT/replay/csu/obj/${t%.o}.d" ] || die "replay csu: no dependency file for $t"
  done
  for t in crt1.o crti.o; do
    cmp "$OUT/replay/csu/obj/$t" "$OBJTOP/tmp/usr/lib/$t" || die "replay csu: $t differs from the sysroot's"
  done
  for t in "$OBJTOP"/lib/libcompiler_rt/outline_atomic_*.o; do atomics+=("$(basename "$t")"); done
  [ "${#atomics[@]}" -gt 0 ] || die "replay: no outline atomics in $OBJTOP/lib/libcompiler_rt"
  replay_dir compiler_rt lib/libcompiler_rt "${atomics[@]}"
  replay_dir libc_iconv lib/libc "${LIBC_ICONV[@]}"
  for t in "${LIBC_ICONV[@]}"; do
    [ -s "$OUT/replay/libc_iconv/obj/${t%.o}.d" ] || die "replay libc_iconv: no dependency file for $t"
  done
}

# ---- License closure of the four static links ----
closure() {
  python3 -I "$HERE/test_gate.py" || die "the release gate fails its tests"
  python3 -I "$HERE/test_rootbind.py" || die "the root binding or the notices fail their tests"
  [ -d "$OUT/replay/csu/obj" ] && [ -d "$OUT/replay/compiler_rt/obj" ] && [ -d "$OUT/replay/libc_iconv/obj" ] || replay
  python3 -I "$HERE/test_bind.py" --src "$SRC" --objtop "$OBJTOP" --out "$OUT" --ovl "$OVL" --govl "$GOVL" \
    || die "the map and object binding fails its tests"
  rm -rf "${OUT:?}/closure"
  python3 -I "$HERE/closure.py" --src "$SRC" --objtop "$OBJTOP" --sysroot "$OBJTOP/tmp" --rules "$HERE/licenses.tsv" --allow "$HERE/spdx-allow.tsv" --out "$OUT/closure" \
    --replay "$OUT/replay/csu/obj" --replay "$OUT/replay/compiler_rt/obj" --replay "$OUT/replay/libc_iconv/obj" --root-tar "$OUT/root-src.tar" \
    --overlay "$OVL=$HERE/libedit" --overlay "$GOVL=$HERE/gdtoa" \
    "$OUT/bin/init.map@$OBJTOP/sbin/init" "$OUT/bin/reroot_seed.map@$OBJTOP/sbin/reroot_seed" \
    "$OUT/bin/sh.map@$OBJTOP/bin/sh" "$OUT/bin/uname.map@$OBJTOP/usr.bin/uname" "$OUT/bin/reboot.map@$OBJTOP/sbin/reboot" \
    || die "the closure has vetoes or unresolved inputs: $OUT/closure/summary.json"
  notices "$OUT/closure"
}

# ---- The notices of a closure (notices.py), into its directory ----
# Full license texts come from SPDX license-list-data's templates, pinned by
# freebsd/nsh-license/spdx-templates.tsv (FREEBSD_ROOT_SPDX_TEMPLATES).
SPDX_TEMPLATES="${FREEBSD_ROOT_SPDX_TEMPLATES:-$HERE/../../vendor/nsh-audit/spdx-license-list-data-3.29.0/template}"
notices() {   # closure dir, data files (source-relative)...
  local d=$1 e a=(); shift
  for e in "$@"; do a+=(--data "$e"); done
  python3 -I "$HERE/notices.py" --closure "$d" --src "$SRC" --objtop "$OBJTOP" --rules "$HERE/licenses.tsv" \
    --templates "$SPDX_TEMPLATES" --template-pins "$HERE/../nsh-license/spdx-templates.tsv" ${a[@]+"${a[@]}"} ${NOTICES_SCOPED:+--scoped "$NOTICES_SCOPED"} $(for f in ${NOTICES_REPO:-}; do printf ' --repo %s' "$f"; done) \
    || die "the notices of $d are incomplete: $d/summary.json"
}

# ---- fbsd-ttyd (ttyd/), this repository's terminal-session daemon ----
# Built in the build environment by the pinned tree's bsd.prog.mk, from a
# copy at $TOVL/usr.sbin/fbsd-ttyd (closure.py --overlay attributes it to
# ttyd/), into $OBJTOP/usr.sbin/fbsd-ttyd (the tree has no such directory),
# where closure.py finds its object; static, like the root's other
# programs. In $OUT/ttyd: fbsd-ttyd, its link map and archive-extraction
# record.
TOVL=   # $WORK/ovl-ttyd, set below
ttyd() {
  local d="$TOVL/usr.sbin/fbsd-ttyd" o="$OBJTOP/usr.sbin/fbsd-ttyd"
  [ ! -e "$SRC/usr.sbin/fbsd-ttyd" ] || die "ttyd: the source tree has usr.sbin/fbsd-ttyd"
  rm -rf "${TOVL:?}" "${o:?}"; mkdir -p "$d" "$o"
  cp "$HERE/ttyd/fbsd-ttyd.c" "$HERE/ttyd/Makefile" "$d/"
  _TTYD_DIR="$d" _TTYD_OBJ="$o" \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$TOVL/build.log" 2>&1 <<'EOF_TTYD' \
    || die "ttyd: the build failed: $TOVL/build.log"
set -eu
cd "$_TTYD_DIR"
exec env -u MAKEOBJDIRPREFIX MAKEOBJDIR="$_TTYD_OBJ" make \
  "CFLAGS.fbsd-ttyd.c=-ffile-prefix-map=$_TTYD_DIR=/usr/src/usr.sbin/fbsd-ttyd" \
  "LDFLAGS.fbsd-ttyd=-Wl,-Map=fbsd-ttyd.map -Wl,--why-extract=fbsd-ttyd.why" all
EOF_TTYD
  [ -f "$o/.depend.fbsd-ttyd.o" ] || die "ttyd: no dependency file"
  grep -q "$d/fbsd-ttyd.c" "$o/.depend.fbsd-ttyd.o" || die "ttyd: did not compile $d"
  mkdir -p "$OUT/ttyd"
  cp "$o/fbsd-ttyd" "$o/fbsd-ttyd.map" "$o/fbsd-ttyd.why" "$OUT/ttyd/"
}

# ---- Development control: the same programs from the official base.txz ----
official() {
  mkdir -p "$DL"
  [ -f "$DL/base.txz" ] || { curl -fsSL -o "$DL/base.txz.part" "$RELEASE_URL/base.txz"; mv "$DL/base.txz.part" "$DL/base.txz"; }
  [ "$(sha "$DL/base.txz")" = "$BASE_TXZ_SHA256" ] || die "base.txz: sha256 $(sha "$DL/base.txz")"
  rm -rf "$WORK/official"; mkdir -p "$WORK/official"
  tar -xf "$DL/base.txz" -C "$WORK/official" ./sbin/init ./bin/sh ./usr/bin/uname ./sbin/fastboot ./sbin/reboot ./libexec/ld-elf.so.1 ./lib ./usr/lib
}

# ---- The roots (ustar, for tarfs) ----
roots() {
  local mtime; mtime="$(git -C "$SRC" log -1 --format=%ct)"
  python3 -I "$HERE/mkroot.py" "$OUT/root-src.tar" --mtime "$mtime" --dir /dev:0555 \
    --file /sbin/init:0555:"$OUT/bin/init" --file /bin/sh:0555:"$OUT/bin/sh" \
    --file /usr/bin/uname:0555:"$OUT/bin/uname" --file /sbin/reboot:0555:"$OUT/bin/reboot" \
    --link /sbin/halt:/sbin/reboot > "$OUT/root-src.list"
  python3 -I "$HERE/mkroot.py" "$OUT/probe-root.tar" --mtime "$mtime" --dir /dev:0555 \
    --file /sbin/init:0555:"$OUT/bin/probe" > "$OUT/probe-root.list"
  local args=() f
  while read -r f; do
    case "$f" in /lib/*|/usr/lib/*) args+=(--file "$f:0444:$WORK/official$f") ;; *) args+=(--file "$f:0555:$WORK/official$f") ;; esac
  done < <(python3 -I "$HERE/elfinfo.py" --needed "$WORK/official" /sbin/init /bin/sh /usr/bin/uname /sbin/reboot)
  python3 -I "$HERE/mkroot.py" "$OUT/root-official.tar" --mtime "$mtime" --dir /dev:0555 "${args[@]}" \
    --link /sbin/halt:/sbin/reboot \
    > "$OUT/root-official.list"
}

manifest() {
  python3 -I "$HERE/elfinfo.py" "$OUT/bin/init" "$OUT/bin/sh" "$OUT/bin/uname" "$OUT/bin/reboot" "$OUT/bin/reroot_seed" "$OUT/bin/probe" \
    "$WORK/official/sbin/init" "$WORK/official/bin/sh" "$WORK/official/usr/bin/uname" > "$OUT/elf.json"
  {
    echo "freebsd $FREEBSD_TAG $FREEBSD_COMMIT tree $FREEBSD_TREE"
    echo "base.txz $BASE_TXZ_SHA256 ($RELEASE_URL)"
    echo "toolchain $TC"
    if [ "$TC" = bootstrap ]; then
      echo "cc $("$OBJTOP/tmp/usr/bin/cc" --version | head -1)"
      echo "ld $("$OBJTOP/tmp/usr/bin/ld" --version | head -1)"
      echo "host cc $("$CLANG" --version | head -1)"
    else
      echo "cc $("$CLANG" --version | head -1)"
      echo "ld $("$WASI_SDK/bin/ld.lld" --version)"
    fi
    echo "make.py host $(sw_vers -productVersion) $(uname -m), python $(python3 -I -c 'import sys; print(sys.version.split()[0])')"
    (cd "$OUT" && shasum -a 256 root-src.tar probe-root.tar root-official.tar bin/init bin/sh bin/uname bin/reboot bin/reroot_seed bin/probe)
  } > "$OUT/manifest.txt"
  cat "$OUT/manifest.txt"
}

# ---- Development acceptance root (not a release input; `all` skips it) ----
# The candidate UI's resize and editor checks need stock stty(1), vi(1) with
# a terminal description, and, because nvi edits through temporary files and
# tarfs is read-only, a tmpfs on /tmp, which mount(8) can make (it calls
# nmount(2) itself for tmpfs). Built and closed like the release programs,
# in $OUT/dev, into root-dev.tar: the release root's files plus these.
# What is left out is listed in $OUT/dev/omitted.txt.
DEV_PROGRAMS=(bin/stty:stty usr.bin/vi:nvi sbin/mount:mount sbin/newfs:newfs sbin/fsck_ffs:fsck_ffs sbin/ifconfig:ifconfig sbin/route:route
  bin/mkdir:mkdir bin/chmod:chmod bin/mv:mv bin/rm:rm usr.bin/awk:awk usr.bin/sed:sed usr.bin/grep:grep libexec/flua:flua)
dev() {
  local e d n
  for e in "${DEV_PROGRAMS[@]}"; do
    d="${e%%:*}" n="${e##*:}"
    makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE="$d" \
      "LDFLAGS.$n=-Wl,-Map=$n.map -Wl,--why-extract=$n.why" \
      $( { [ "${d%%/*}" = usr.bin ] || [ "${d%%/*}" = libexec ]; } && echo NO_SHARED=YES) buildworld
  done
  # fetch(1) with TLS: libfetch again with the default knobs (OpenSSL), in
  # its object directory, then fetch linked statically against it and the
  # sysroot's libssl.a and libcrypto.a (the pinned tree's OpenSSL, from the
  # library stage). Objects of an earlier build with other knobs are not
  # rebuilt for a changed knob: remove them first.
  find "${OBJTOP:?}/lib/libfetch" -maxdepth 1 \( -name '*.o' -o -name '*.pico' -o -name '*.pieo' -o -name '*.a' -o -name '.depend*' \) -delete
  makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=lib/libfetch buildworld
  grep -q -a SSL_read "$OBJTOP/lib/libfetch/libfetch.a" || die "libfetch.a was built without OpenSSL"
  rm -f "$OBJTOP/usr.bin/fetch/fetch" "$OBJTOP/usr.bin/fetch/fetch.o" "$OBJTOP/usr.bin/fetch/.depend.fetch.o"
  makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=usr.bin/fetch \
    "LDFLAGS.fetch=-L$OBJTOP/lib/libfetch -Wl,-Map=fetch.map -Wl,--why-extract=fetch.why" NO_SHARED=YES buildworld
  grep -q 'libssl\.a' "$OBJTOP/usr.bin/fetch/fetch.map" && grep -q 'libcrypto\.a' "$OBJTOP/usr.bin/fetch/fetch.map" \
    || die "fetch did not link OpenSSL"
  # md5(1) (sha256 is its link) without Casper and Capsicum, which a static
  # program cannot link (CASPER is a required option, so the knob is no
  # use): sbin/md5/Makefile leaves both out when RESCUE is defined, as for
  # rescue(8); md5 then needs only libmd.
  rm -f "$OBJTOP/sbin/md5/md5" "$OBJTOP/sbin/md5/md5.o" "$OBJTOP/sbin/md5/.depend.md5.o"
  makepy -DWORLDFAST -DNO_LIBS -DRESCUE SUBDIR_OVERRIDE=sbin/md5 \
    "LDFLAGS.md5=-Wl,-Map=md5.map -Wl,--why-extract=md5.why" buildworld
  # termcap.db, with the build's own cap_mkdb (share/termcap/Makefile).
  makepy -DWORLDFAST -DNO_LIBS SUBDIR_OVERRIDE=share/termcap buildworld
  mkdir -p "$OUT/dev/bin"
  for e in "${DEV_PROGRAMS[@]}"; do
    d="${e%%:*}" n="${e##*:}"
    [ -f "$OBJTOP/$d/$n.map" ] || die "no link map for $d/$n"
    cp "$OBJTOP/$d/$n" "$OBJTOP/$d/$n.map" "$OBJTOP/$d/$n.why" "$OUT/dev/bin/"
  done
  cp "$OBJTOP/usr.bin/fetch/fetch" "$OBJTOP/usr.bin/fetch/fetch.map" "$OBJTOP/usr.bin/fetch/fetch.why" "$OUT/dev/bin/"
  cp "$OBJTOP/sbin/md5/md5" "$OBJTOP/sbin/md5/md5.map" "$OBJTOP/sbin/md5/md5.why" "$OUT/dev/bin/"
  cp "$OBJTOP/share/termcap/termcap.db" "$OUT/dev/"
  cp "$SRC/share/termcap/termcap" "$OUT/dev/"
  python3 -I "$HERE/closure.py" --src "$SRC" --objtop "$OBJTOP" --sysroot "$OBJTOP/tmp" --rules "$HERE/licenses.tsv" \
    --allow "$HERE/spdx-allow.tsv" --scoped "$HERE/scoped-allow.tsv" --out "$OUT/dev/closure" \
    --replay "$OUT/replay/csu/obj" --replay "$OUT/replay/compiler_rt/obj" --replay "$OUT/replay/libc_iconv/obj" \
    "$OUT/dev/bin/stty.map@$OBJTOP/bin/stty" "$OUT/dev/bin/nvi.map@$OBJTOP/usr.bin/vi" "$OUT/dev/bin/mount.map@$OBJTOP/sbin/mount" \
    "$OUT/dev/bin/newfs.map@$OBJTOP/sbin/newfs" "$OUT/dev/bin/fsck_ffs.map@$OBJTOP/sbin/fsck_ffs" \
    || echo "build.sh: the dev closure has vetoes or unresolved inputs: $OUT/dev/closure/summary.json" >&2
  # The termcap data is not linked: its own notice decides it.
  python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import closure as c; l = c.notice(sys.argv[2]); g = c.gate(l, c.load_allow(sys.argv[3])); print("share/termcap/termcap", l, "VETO " + "; ".join(g) if g else "ok", sep="\t")' \
    "$HERE" "$SRC/share/termcap/termcap" "$HERE/spdx-allow.tsv" > "$OUT/dev/data-licenses.tsv"
  cat > "$OUT/dev/omitted.txt" <<'EOF2'
Left out of root-dev.tar, on purpose:
- vi's message catalogs (/usr/share/vi/catalog): nvi falls back to its built-in English messages.
- vi's links ex, view, nex, nview, nvi: only /usr/bin/vi.
- /var/tmp/vi.recover: recovery files are not kept (nvi warns once).
- /etc/fstab, /etc/termcap: mount takes its arguments on the command line; TERMPATH reaches /usr/share/misc/termcap.
- terminfo: FreeBSD's ncurses reads termcap (USE_GETCAP); there is no /usr/share/terminfo to ship.
- every other mount_* helper: only tmpfs, which mount(8) makes itself.
Use: mount -t tmpfs tmpfs /tmp; TERM=xterm; export TERM
EOF2
  local mtime; mtime="$(git -C "$SRC" log -1 --format=%ct)"
  python3 -I "$HERE/mkroot.py" "$OUT/dev/root-dev.tar" --mtime "$mtime" --dir /dev:0555 --dir /tmp:01777 \
    --file /sbin/init:0555:"$OUT/bin/init" --file /bin/sh:0555:"$OUT/bin/sh" \
    --file /usr/bin/uname:0555:"$OUT/bin/uname" --file /sbin/reboot:0555:"$OUT/bin/reboot" \
    --file /bin/stty:0555:"$OUT/dev/bin/stty" --file /usr/bin/vi:0555:"$OUT/dev/bin/nvi" \
    --file /sbin/mount:0555:"$OUT/dev/bin/mount" \
    --file /sbin/newfs:0555:"$OUT/dev/bin/newfs" --file /sbin/fsck_ffs:0555:"$OUT/dev/bin/fsck_ffs" \
    --file /usr/share/misc/termcap:0444:"$OUT/dev/termcap" \
    --file /usr/share/misc/termcap.db:0444:"$OUT/dev/termcap.db" \
    --link /sbin/halt:/sbin/reboot > "$OUT/dev/root-dev.list"
  (cd "$OUT/dev" && shasum -a 256 root-dev.tar bin/stty bin/nvi bin/mount bin/newfs bin/fsck_ffs termcap termcap.db) | tee "$OUT/dev/manifest.txt"
}

# ---- Interactive root profile (separate from the minimal root; `all` skips it) ----
# root-dev.tar's programs, closed without vetoes and without unresolved
# inputs (fail closed, unlike `dev`), plus /var/tmp as a mount point: nvi
# keeps recovery files in /var/tmp/vi.recover/ and creates that directory
# itself when /var/tmp is writable, so a tmpfs on /var/tmp is the recovery
# directory. Takes the programs `dev` built and fbsd-ttyd (`ttyd`),
# unchanged. In $OUT/interactive:
# root-interactive.tar, its list, closure/, data-licenses.tsv, gaps.txt and
# manifest.txt.
# ---- The package set: programs installed onto /data by fbsd-pkg ----
# Static programs `dev` built, not in any root, each one file. One closure
# and its notices cover the set (0 vetoes, as for a root); MANIFEST.tsv
# names each file, its sha256 and its licenses, and the interactive root
# ships it, so the set is pinned with the root. pkgset.tar holds the
# programs' files, so that the closure binds each one by its sha256 (its
# summary's root-tar), as a root's programs are. In $OUT/pkgset: files/,
# closure/, pkgset.tar, MANIFEST.tsv and manifest.txt.
PKG_PROGRAMS=(usr.bin/awk:awk usr.bin/sed:sed libexec/flua:flua)
PKG_VERSION=15.2.0
pkgset() {
  local p="$OUT/pkgset" e d n f maps=()
  for e in "${PKG_PROGRAMS[@]}"; do
    d="${e%%:*}" n="${e##*:}"
    cmp "$OUT/dev/bin/$n" "$OBJTOP/$d/$n" || die "$OUT/dev/bin/$n is not the build's; run: $0 dev"
    maps+=("$OUT/dev/bin/$n.map@$OBJTOP/$d")
  done
  rm -rf "${p:?}"; mkdir -p "$p/files"
  local tarargs=() mtime; mtime="$(git -C "$SRC" log -1 --format=%ct)"
  for e in "${PKG_PROGRAMS[@]}"; do n="${e##*:}"; tarargs+=(--file "/$n-$PKG_VERSION:0444:$OUT/dev/bin/$n"); done
  python3 -I "$HERE/mkroot.py" "$p/pkgset.tar" --mtime "$mtime" "${tarargs[@]}" > /dev/null || die "cannot write $p/pkgset.tar"
  python3 -I "$HERE/closure.py" --src "$SRC" --objtop "$OBJTOP" --sysroot "$OBJTOP/tmp" --rules "$HERE/licenses.tsv" \
    --allow "$HERE/spdx-allow.tsv" --scoped "$HERE/scoped-allow.tsv" --out "$p/closure" \
    --replay "$OUT/replay/csu/obj" --replay "$OUT/replay/compiler_rt/obj" --replay "$OUT/replay/libc_iconv/obj" \
    --overlay "$OVL=$HERE/libedit" --overlay "$GOVL=$HERE/gdtoa" --root-tar "$p/pkgset.tar" "${maps[@]}" \
    || die "the package set's closure has vetoes or unresolved inputs: $p/closure/summary.json"
  NOTICES_SCOPED="$HERE/scoped-allow.tsv" notices "$p/closure"
  for e in "${PKG_PROGRAMS[@]}"; do
    n="${e##*:}"; cp "$OUT/dev/bin/$n" "$p/files/$n-$PKG_VERSION"; chmod 0444 "$p/files/$n-$PKG_VERSION"
  done
  cp "$p/closure/NOTICES.txt" "$p/files/NOTICES-$PKG_VERSION.txt"
  { printf '# SPDX-License-Identifier: MIT\n# Copyright (C) 2026 Almanack LLC\n'
    printf '# The package set of this root (freebsd/root/build.sh pkgset), for fbsd-pkg(1).\n'
    printf '# name\tversion\tfile\tsha256\tbytes\tlicenses\n'
    for e in "${PKG_PROGRAMS[@]}" NOTICES; do
      n="${e##*:}"
      if [ "$n" = NOTICES ]; then f="NOTICES-$PKG_VERSION.txt"; l=-
      else f="$n-$PKG_VERSION"
        l="$(python3 -I -c 'import json,sys; print("; ".join(sorted(json.load(open(sys.argv[1]))[sys.argv[2]]["licenses"])))' "$p/closure/summary.json" "$n")"
      fi
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$PKG_VERSION" "$f" "$(sha "$p/files/$f")" "$(wc -c < "$p/files/$f" | tr -d ' ')" "$l"
    done; } > "$p/MANIFEST.tsv"
  (cd "$p" && shasum -a 256 MANIFEST.tsv files/* pkgset.tar closure/summary.json) | tee "$p/manifest.txt"
}

interactive() {
  local i="$OUT/interactive" e d n l t
  for e in "${DEV_PROGRAMS[@]}"; do
    d="${e%%:*}" n="${e##*:}"
    cmp "$OUT/dev/bin/$n" "$OBJTOP/$d/$n" || die "$OUT/dev/bin/$n is not the build's; run: $0 dev"
  done
  for t in sbin/init/init sbin/reroot_seed/reroot_seed bin/sh/sh usr.bin/uname/uname sbin/reboot/reboot; do
    cmp "$OUT/bin/$(basename "$t")" "$OBJTOP/$t" || die "$OUT/bin/$(basename "$t") is not the build's; run: $0 programs"
  done
  [ -f "$OUT/pkgset/MANIFEST.tsv" ] || die "no package set; run: $0 pkgset"
  cmp "$OUT/ttyd/fbsd-ttyd" "$OBJTOP/usr.sbin/fbsd-ttyd/fbsd-ttyd" || die "$OUT/ttyd/fbsd-ttyd is not the build's; run: $0 ttyd"
  cmp "$HERE/ttyd/fbsd-ttyd.c" "$TOVL/usr.sbin/fbsd-ttyd/fbsd-ttyd.c" || die "ttyd/fbsd-ttyd.c changed since the build; run: $0 ttyd"
  rm -rf "${i:?}"; mkdir -p "$i"
  # termcap.db again, by the build's own command for it (make -n in an empty
  # object directory, in the build environment), from the pinned termcap.
  regen_termcap "$i/termcap-db"
  # C.UTF-8's LC_CTYPE, by share/ctypedef/Makefile's rule, compared with the
  # release's; its inputs' license texts are checked-in copies (locale/).
  regen_ctype "$i/ctype"
  # The CA bundle, as unkernel's images ship their CA certificates: the
  # pinned tree's trusted roots (secure/caroot/trusted, extracted by FreeBSD
  # from Mozilla's certdata.txt, MPL-2.0; scoped-allow.tsv allows MPL-2.0 for
  # these files alone), in name order, as one PEM bundle at
  # /usr/share/certs/cert.pem, which netup copies to OpenSSL's default
  # /etc/ssl/cert.pem (/etc is netup's tmpfs, which hides the root's /etc).
  local -a CAROOT
  CAROOT=($(cd "$SRC" && git ls-files 'secure/caroot/trusted/*.pem' | LC_ALL=C sort))
  [ "${#CAROOT[@]}" -eq "$CAROOT_COUNT" ] || die "the pinned tree has ${#CAROOT[@]} trusted roots, not $CAROOT_COUNT"
  mkdir -p "$i/cacerts"
  (cd "$SRC" && cat "${CAROOT[@]}") > "$i/cacerts/cert.pem"
  [ "$(grep -c -- '-----BEGIN CERTIFICATE-----' "$i/cacerts/cert.pem")" -eq "$CAROOT_COUNT" ] || die "cert.pem does not hold $CAROOT_COUNT certificates"
  local f u h
  while IFS=$'\t' read -r f u h; do
    case "$f" in '#'*|'') continue ;; esac
    [ "$(sha "$HERE/locale/$f")" = "$h" ] || die "locale/$f is not the copy SOURCES.tsv pins"
  done < "$HERE/locale/SOURCES.tsv"
  while IFS=$'\t' read -r f u h; do
    case "$f" in '#'*|'') continue ;; esac
    [ "$(sha "$HERE/caroot/$f")" = "$h" ] || die "caroot/$f is not the copy SOURCES.tsv pins"
  done < "$HERE/caroot/SOURCES.tsv"
  cat > "$i/gaps.txt" <<'EOF2'
What root-interactive.tar does not do, and why (not waived: each shows at run time):
- Encoding conversion. nvi (built with USE_ICONV, as stock) opens iconv
  descriptors for its input encoding at startup. libc's citrus iconv loads
  every converter, iconv_none included, as a shared module
  (/usr/lib/i18n/lib<name>.so.4) through dlopen(3), and in a static program
  dlopen is libc.a's stub (gen/dlfcn.c), which always fails. No data file
  can supply a converter: nvi reports "Input encoding conversion not
  supported" once. It then edits in the locale's own encoding through
  libc's multibyte functions. Shipping /usr/share/i18n or /usr/lib/i18n
  would not help (with a module present, citrus_module.c printf()s the
  dlerror text onto the terminal).
- Locales: only C.UTF-8 (/usr/share/locale/C.UTF-8/LC_CTYPE, the
  character classes and widths; no collation, messages, monetary, numeric
  or time data). /.profile sets LANG=C.UTF-8 for the login shell.
- Message catalogs (/usr/share/vi/catalog): nvi uses its built-in English.
- ex, view, nex, nview, nvi links: only /usr/bin/vi.
- /etc/fstab, /etc/termcap: mount takes its arguments on the command line;
  TERMPATH reaches /usr/share/misc/termcap.
- Every mount_* helper: mount(8) mounts tmpfs and ufs itself (nmount(2)).
- newfs and fsck_ffs are the UFS tools only (/data is the data disk's
  mount point): no growfs, tunefs, dumpfs or fsdb. The kernel's MAXBSIZE
  is 4096 (VM_KVA_FLAT), so a data disk is made with newfs -b 4096 -f 512;
  a file system with larger blocks does not mount. With a data disk (wd0),
  /.profile runs dataup: fsck_ffs -p and a noatime mount on /data, never
  newfs; HOME is /data/home and /data/usr/local/bin leads PATH.
- umount(8): it links libc's Sun RPC client and rpcgen output for NFS
  (unreviewed licenses). halt and reboot unmount every file system
  (vfs_unmountall), which marks UFS clean; mount -u -o ro /data makes it
  read-only while running.
- Network configuration files and DHCP: /etc is an empty mount point. With a
  network (wn0), run netup: it mounts a tmpfs on /etc, writes resolv.conf
  (DNS 10.0.2.3) and a services(5) for ftp, http and https, and sets 10.0.2.15/24 and the default route 10.0.2.2, the
  host NetStack's fixed addresses. No dhclient(8): the kernel has no bpf(4),
  and dhclient needs /etc/pwd.db for its _dhcp user.
- HTTPS: fetch(1) is linked statically with the pinned tree's OpenSSL. The
  CA bundle is the pinned tree's trusted roots (secure/caroot/trusted,
  Mozilla's, MPL-2.0: scoped to these files), /usr/share/certs/cert.pem;
  netup copies it to OpenSSL's default /etc/ssl/cert.pem. There is no
  certctl(8) and no /etc/ssl/certs hash directory.
- Packages: fbsd-pkg(1) installs the package set this root pins
  (/usr/share/fbsd-pkg/MANIFEST.tsv: awk, sed, flua) from
  $FBSD_PKG_REPO (default http://10.0.2.2/pkg) into /data/usr/local/bin,
  each checked by sha256 against the manifest; no signatures, no
  dependencies, no removal. Other programs (grep, tar, ls, ...) are not in
  the set: grep and tar link zlib or OpenSSL headers outside the allowlist.
- Terminal sessions (/usr/sbin/fbsd-ttyd) need the network device: the
  daemon reaches the host through wn0, at 192.0.2.1 (TEST-NET-1), which
  the host's NetStack serves in the page. /.profile starts it, after
  netup, when the host gave the guest a network (wn0); it retries every
  second until the host answers. Sessions are root login shells with
  TERM=xterm; there is no login(1), utmp or wtmp, and no tty(1).
Use: mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /var/tmp; TERM=xterm; export TERM
EOF2
  local mtime; mtime="$(git -C "$SRC" log -1 --format=%ct)"
  python3 -I "$HERE/mkroot.py" "$i/root-interactive.tar" --mtime "$mtime" --dir /dev:0555 --dir /tmp:01777 \
    --dir /var:0755 --dir /var/tmp:01777 --dir /data:0755 --dir /etc:0755 \
    --file /sbin/init:0555:"$OUT/bin/init" --file /bin/sh:0555:"$OUT/bin/sh" \
    --file /usr/bin/uname:0555:"$OUT/bin/uname" --file /sbin/reboot:0555:"$OUT/bin/reboot" \
    --file /bin/stty:0555:"$OUT/dev/bin/stty" --file /usr/bin/vi:0555:"$OUT/dev/bin/nvi" \
    --file /sbin/mount:0555:"$OUT/dev/bin/mount" \
    --file /sbin/newfs:0555:"$OUT/dev/bin/newfs" --file /sbin/fsck_ffs:0555:"$OUT/dev/bin/fsck_ffs" \
    --file /sbin/ifconfig:0555:"$OUT/dev/bin/ifconfig" --file /sbin/route:0555:"$OUT/dev/bin/route" \
    --file /usr/bin/fetch:0555:"$OUT/dev/bin/fetch" \
    --file /sbin/md5:0555:"$OUT/dev/bin/md5" --link /sbin/sha256:/sbin/md5 \
    --file /bin/mkdir:0555:"$OUT/dev/bin/mkdir" --file /bin/chmod:0555:"$OUT/dev/bin/chmod" \
    --file /bin/mv:0555:"$OUT/dev/bin/mv" --file /bin/rm:0555:"$OUT/dev/bin/rm" \
    --file /usr/bin/fbsd-pkg:0555:"$HERE/pkg/fbsd-pkg" --file /sbin/netup:0555:"$HERE/pkg/netup" --file /sbin/dataup:0555:"$HERE/pkg/dataup" \
    --file /usr/sbin/fbsd-ttyd:0555:"$OUT/ttyd/fbsd-ttyd" \
    --file /usr/share/fbsd-pkg/MANIFEST.tsv:0444:"$OUT/pkgset/MANIFEST.tsv" \
    --file /usr/share/misc/termcap:0444:"$SRC/share/termcap/termcap" \
    --file /usr/share/misc/termcap.db:0444:"$i/termcap-db/obj/termcap.db" \
    --file /usr/share/locale/C.UTF-8/LC_CTYPE:0444:"$i/ctype/obj/C.UTF-8.LC_CTYPE" \
    --file /usr/share/certs/cert.pem:0444:"$i/cacerts/cert.pem" \
    --file /.profile:0444:"$HERE/pkg/profile" \
    --link /sbin/halt:/sbin/reboot > "$i/root-interactive.list"
  # One closure of every program the root ships (and reroot_seed, which
  # init embeds), bound to the root's every entry; then its notices.
  python3 -I "$HERE/closure.py" --src "$SRC" --objtop "$OBJTOP" --sysroot "$OBJTOP/tmp" --rules "$HERE/licenses.tsv" \
    --allow "$HERE/spdx-allow.tsv" --scoped "$HERE/scoped-allow.tsv" --out "$i/closure" \
    --replay "$OUT/replay/csu/obj" --replay "$OUT/replay/compiler_rt/obj" --replay "$OUT/replay/libc_iconv/obj" \
    --overlay "$OVL=$HERE/libedit" --overlay "$GOVL=$HERE/gdtoa" --overlay "$TOVL=$HERE/ttyd" \
    --root-tar "$i/root-interactive.tar" \
    --root-data usr/share/misc/termcap=share/termcap/termcap \
    --root-generated "usr/share/misc/termcap.db@$i/termcap-db/obj/termcap.db" \
    --root-generated "usr/share/locale/C.UTF-8/LC_CTYPE@$i/ctype/obj/C.UTF-8.LC_CTYPE" \
    --root-generated "usr/share/certs/cert.pem@$i/cacerts/cert.pem" \
    --root-generated "usr/share/fbsd-pkg/MANIFEST.tsv@$OUT/pkgset/MANIFEST.tsv" \
    --root-repo usr/bin/fbsd-pkg=freebsd/root/pkg/fbsd-pkg --root-repo sbin/netup=freebsd/root/pkg/netup --root-repo sbin/dataup=freebsd/root/pkg/dataup \
    --root-repo .profile=freebsd/root/pkg/profile \
    "$OUT/bin/init.map@$OBJTOP/sbin/init" "$OUT/bin/reroot_seed.map@$OBJTOP/sbin/reroot_seed" \
    "$OUT/bin/sh.map@$OBJTOP/bin/sh" "$OUT/bin/uname.map@$OBJTOP/usr.bin/uname" "$OUT/bin/reboot.map@$OBJTOP/sbin/reboot" \
    "$OUT/dev/bin/stty.map@$OBJTOP/bin/stty" "$OUT/dev/bin/nvi.map@$OBJTOP/usr.bin/vi" "$OUT/dev/bin/mount.map@$OBJTOP/sbin/mount" \
    "$OUT/dev/bin/newfs.map@$OBJTOP/sbin/newfs" "$OUT/dev/bin/fsck_ffs.map@$OBJTOP/sbin/fsck_ffs" \
    "$OUT/dev/bin/ifconfig.map@$OBJTOP/sbin/ifconfig" "$OUT/dev/bin/route.map@$OBJTOP/sbin/route" \
    "$OUT/dev/bin/fetch.map@$OBJTOP/usr.bin/fetch" "$OUT/dev/bin/md5.map@$OBJTOP/sbin/md5" \
    "$OUT/dev/bin/mkdir.map@$OBJTOP/bin/mkdir" "$OUT/dev/bin/chmod.map@$OBJTOP/bin/chmod" \
    "$OUT/dev/bin/mv.map@$OBJTOP/bin/mv" "$OUT/dev/bin/rm.map@$OBJTOP/bin/rm" \
    "$OUT/ttyd/fbsd-ttyd.map@$OBJTOP/usr.sbin/fbsd-ttyd" \
    || die "the interactive root is not bound or its closure has vetoes or unresolved inputs: $i/closure/summary.json"
  # Each data file the root ships or makes a file from: its own notice, or
  # its scoped-allow.tsv row (that file alone), against the allowlist.
  python3 -I - "$HERE" "$SRC" share/termcap/termcap share/ctypedef/C.UTF-8.src \
    tools/tools/locale/etc/final-maps/map.UTF-8 tools/tools/locale/etc/final-maps/widths.txt "${CAROOT[@]}" \
    > "$i/data-licenses.tsv" <<'EOF_DL'
import os, sys
sys.path.insert(0, sys.argv[1]); import closure as c
allow, scoped = c.load_allow(os.path.join(sys.argv[1], "spdx-allow.tsv")), c.load_scoped(os.path.join(sys.argv[1], "scoped-allow.tsv"))
for rel in sys.argv[3:]:
    p = os.path.join(sys.argv[2], rel)
    lic, basis = c.Licenser(sys.argv[2], [], scoped).of("src", rel, p)
    fa = dict(allow, **{scoped[rel]["token"]: "license"}) if basis == "scoped:" + rel else allow
    g = ["UNREVIEWED"] if lic in ("UNREVIEWED", "MISSING") else c.gate(lic, fa)
    print(rel, lic, "VETO " + "; ".join(g) if g else "ok", sep="\t")
EOF_DL
  while IFS=$'\t' read -r _ _ l; do [ "$l" = ok ] || die "a data file of the interactive root is vetoed: $i/data-licenses.tsv"; done < "$i/data-licenses.tsv"
  NOTICES_SCOPED="$HERE/scoped-allow.tsv" \
    NOTICES_REPO="freebsd/root/pkg/fbsd-pkg freebsd/root/pkg/netup freebsd/root/pkg/dataup freebsd/root/pkg/profile freebsd/root/locale/cldr-48.2-LICENSE freebsd/root/locale/utf8proc-2.11.3-LICENSE.md freebsd/root/caroot/MPL-2.0.txt" \
    notices "$i/closure" share/termcap/termcap share/ctypedef/C.UTF-8.src \
    tools/tools/locale/etc/final-maps/map.UTF-8 tools/tools/locale/etc/final-maps/widths.txt "${CAROOT[@]}"
  { echo "profile interactive (not the minimal root; root-src.tar is unchanged)"
    (cd "$OUT" && shasum -a 256 interactive/root-interactive.tar root-src.tar bin/init bin/reroot_seed bin/sh bin/uname bin/reboot \
      dev/bin/stty dev/bin/nvi dev/bin/mount dev/bin/newfs dev/bin/fsck_ffs dev/bin/ifconfig dev/bin/route dev/bin/fetch dev/bin/md5 dev/bin/mkdir dev/bin/chmod dev/bin/mv dev/bin/rm \
      ttyd/fbsd-ttyd pkgset/MANIFEST.tsv interactive/termcap-db/obj/termcap.db interactive/ctype/obj/C.UTF-8.LC_CTYPE interactive/cacerts/cert.pem interactive/closure/summary.json)
    (cd "$SRC" && shasum -a 256 share/termcap/termcap share/ctypedef/C.UTF-8.src tools/tools/locale/etc/final-maps/map.UTF-8 tools/tools/locale/etc/final-maps/widths.txt)
    (cd "$HERE/.." && shasum -a 256 root/pkg/profile root/locale/cldr-48.2-LICENSE root/locale/utf8proc-2.11.3-LICENSE.md root/caroot/MPL-2.0.txt \
      root/ttyd/fbsd-ttyd.c root/ttyd/Makefile)
  } | tee "$i/manifest.txt"
}

# ---- The data disk template (datadisk.spec), as unkernel's page has one ----
# A new data disk is this image, which the page writes into an empty store:
# the guest never formats one. makefs(8) of the pinned tree, as a bootstrap tool
# (WITH_DISK_IMAGE_TOOLS_BOOTSTRAP), with the kernel's parameters (UFS2,
# 4096/512: the kernel's MAXBSIZE) and the source commit's time (-T), made
# twice and compared, then gzip -9n. DATADISK_MIB matches the page's
# DATA_DISK_BYTES. makefs is built under its own object prefix ($WORK/obj-makefs):
# _bootstrap-tools rebuilds tmp/obj-tools, whose generated clang headers the
# root's closure matches the sysroot's against, so it must not run in $OBJ.
DATADISK_MIB=64
datadisk() {
  local d="$OUT/datadisk" mo="$WORK/obj-makefs" mk mtime i
  mk="$mo$(cd "$SRC" && pwd -P)/arm64.aarch64/tmp/legacy/bin/makefs"
  # One make each: in one parallel make the tools could link before _legacy made libegacy.
  [ -x "$mk" ] || for i in _worldtmp _legacy _bootstrap-tools; do (OBJ="$mo" makepy -DWITH_DISK_IMAGE_TOOLS_BOOTSTRAP "$i"); done
  [ -x "$mk" ] || die "no makefs at $mk"
  rm -rf "${d:?}"; mkdir -p "$d/tree"
  mtime="$(git -C "$SRC" log -1 --format=%ct)"
  for i in 1 2; do
    "$mk" -t ffs -o version=2,bsize=4096,fsize=512 -s "${DATADISK_MIB}m" -T "$mtime" \
      -F "$HERE/datadisk.spec" "$d/try$i.img" "$d/tree" > "$d/makefs$i.log" || die "makefs failed: $d/makefs$i.log"
    # Every inode block initialized: what a host stop leaves, fsck_ffs -p repairs (datadisk-inodes.py).
    python3 -I "$HERE/datadisk-inodes.py" "$d/try$i.img" >> "$d/makefs$i.log" || die "datadisk-inodes.py failed: $d/makefs$i.log"
  done
  cmp "$d/try1.img" "$d/try2.img" || die "makefs is not reproducible"
  [ "$(stat -f %z "$d/try1.img")" = $((DATADISK_MIB * 1024 * 1024)) ] || die "the template is not ${DATADISK_MIB} MiB"
  gzip -9n -c "$d/try1.img" > "$d/kwdata-ufs.img.gz"
  python3 -I "$HERE/test_datadisk_inodes.py" "$d/kwdata-ufs.img.gz" > "$d/test-inodes.log" || die "test_datadisk_inodes.py failed: $d/test-inodes.log"
  { echo "data disk template: ${DATADISK_MIB} MiB UFS2, makefs -T $mtime"
    shasum -a 256 "$d/try1.img" "$d/kwdata-ufs.img.gz" "$HERE/datadisk.spec" "$HERE/datadisk-inodes.py" "$mk" | sed "s|$OUT/||; s|$HERE/|freebsd/root/|"
  } | tee "$d/manifest.txt"
  rm -f "$d/try2.img"
}

# termcap.db by share/termcap/Makefile's own rule, run again in DIR/obj.
regen_termcap() {
  local d=$1
  mkdir -p "$d/dry" "$d/obj"
  _REPLAY_SUB=share/termcap _REPLAY_DRY="$d/dry" _REPLAY_TARGETS=termcap.db \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/make-n.txt" <<'EOF_TC_DRY'
set -eu
cd "$_REPLAY_SUB"
# shellcheck disable=SC2086
exec env -u MAKEOBJDIRPREFIX MAKEOBJDIR="$_REPLAY_DRY" make -n $_REPLAY_TARGETS
EOF_TC_DRY
  grep -E '(^|/)cap_mkdb ' "$d/make-n.txt" > "$d/command.sh" || die "regen termcap: no cap_mkdb command: $d/make-n.txt"
  [ "$(wc -l < "$d/command.sh")" -eq 1 ] || die "regen termcap: not one cap_mkdb command: $d/command.sh"
  _REPLAY_OBJ="$d/obj" _REPLAY_CMDS="$d/command.sh" \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/build.log" 2>&1 <<'EOF_TC_RUN' \
    || die "regen termcap: the command failed: $d/build.log"
set -eu
cd "$_REPLAY_OBJ"
echo "cap_mkdb: $(command -v cap_mkdb)"
/usr/bin/shasum -a 256 "$(command -v cap_mkdb)"
exec sh -ex "$_REPLAY_CMDS"
EOF_TC_RUN
  cmp "$d/obj/termcap.db" "$OBJTOP/share/termcap/termcap.db" || die "regen termcap: termcap.db differs from the build's"
  [ ! -f "$OUT/dev/termcap.db" ] || cmp "$d/obj/termcap.db" "$OUT/dev/termcap.db" || die "regen termcap: termcap.db differs from root-dev.tar's"
}

# C.UTF-8's LC_CTYPE by share/ctypedef/Makefile's own rule (localedef from
# the pinned source and maps), run again in DIR/obj, and compared byte for
# byte with the official release's /usr/share/locale/C.UTF-8/LC_CTYPE.
regen_ctype() {
  local d=$1 x
  mkdir -p "$d/dry" "$d/obj"
  _REPLAY_SUB=share/ctypedef _REPLAY_DRY="$d/dry" _REPLAY_TARGETS=C.UTF-8.LC_CTYPE \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/make-n.txt" <<'EOF_CT_DRY'
set -eu
cd "$_REPLAY_SUB"
# shellcheck disable=SC2086
exec env -u MAKEOBJDIRPREFIX MAKEOBJDIR="$_REPLAY_DRY" make -n $_REPLAY_TARGETS
EOF_CT_DRY
  grep -E '(^|/)localedef ' "$d/make-n.txt" > "$d/command.sh" || die "regen ctype: no localedef command: $d/make-n.txt"
  [ "$(wc -l < "$d/command.sh")" -eq 1 ] || die "regen ctype: not one localedef command: $d/command.sh"
  sed -i '' "s#$d/dry#$d/obj#g" "$d/command.sh"
  _REPLAY_OBJ="$d/obj" _REPLAY_CMDS="$d/command.sh" \
    BUILDENV_SHELL="/bin/sh" makepy buildenv > "$d/build.log" 2>&1 <<'EOF_CT_RUN' \
    || die "regen ctype: the command failed: $d/build.log"
set -eu
cd "$_REPLAY_OBJ"
echo "localedef: $(command -v localedef)"
/usr/bin/shasum -a 256 "$(command -v localedef)"
exec sh -ex "$_REPLAY_CMDS"
EOF_CT_RUN
  [ -f "$d/obj/C.UTF-8.LC_CTYPE" ] || die "regen ctype: no C.UTF-8.LC_CTYPE: $d/build.log"
  x="$d/official"; rm -rf "$x"; mkdir -p "$x"
  [ "$(sha "$DL/base.txz")" = "$BASE_TXZ_SHA256" ] || die "regen ctype: base.txz is not the pinned one"
  tar -xf "$DL/base.txz" -C "$x" ./usr/share/locale/C.UTF-8/LC_CTYPE || die "regen ctype: base.txz has no C.UTF-8 LC_CTYPE"
  cmp "$d/obj/C.UTF-8.LC_CTYPE" "$x/usr/share/locale/C.UTF-8/LC_CTYPE" || die "regen ctype: C.UTF-8 LC_CTYPE differs from the release's"
}

check_host
STEP="${1:-all}"
case "$STEP" in fetch|all) fetch ;; esac
[ -d "$SRC/.git" ] || die "no source; run: $0 fetch"
OBJTOP="$OBJ$(cd "$SRC" && pwd -P)/arm64.aarch64"
OVL="$(cd "$WORK" && pwd -P)/ovl"
GOVL="$(cd "$WORK" && pwd -P)/ovl-gdtoa"
TOVL="$(cd "$WORK" && pwd -P)/ovl-ttyd"
xbin
case "$STEP" in
  all) toolchain; libedit; gdtoa; programs; probe; replay; official; roots; closure; manifest ;;
  fetch) ;;
  toolchain|libedit|gdtoa|programs|probe|replay|closure|official|roots|manifest|dev|pkgset|ttyd|interactive|datadisk) "$STEP" ;;
  ctype) regen_ctype "$OUT/ctype" ;;
  *) die "unknown step $STEP" ;;
esac
