#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Build the complete FreeBSD system from the pinned source, make its disk
# image, and say what is in it. ../root/build.sh has the source, the cross
# compiler and makefs; run its steps toolchain and datadisk first.
#
#   freebsd/system/build.sh [all|world|install|image|inventory|compare]
#
#   world      buildworld with src.conf, from nothing; the source is a work tree
#              of the pinned one with the changes of source/
#   install    installworld and distribution into dest/ (METALOG has the owners),
#              and fbsd-ttyd (../root/ttyd) in the same object tree
#   image      mkimage.py with layer/, without leave-out.tsv: system.img
#   inventory  inventory.py: the origin and license of everything in the image
#   compare    compare.py: every difference to the official base.txz with its
#              reason (development control: only its list of names is read)
#
# In $FREEBSD_ROOT_WORK/system: src/, volume.sparseimage, mounted at mnt/ (the
# object tree and dest/), system.img, inventory/, differences.tsv, *.log.
# The volume is case-sensitive, because the system has names that differ
# only in case.
#
# Environment: FREEBSD_ROOT_WORK, FREEBSD_ROOT_JOBS and FREEBSD_ROOT_SPDX_TEMPLATES
#   as in ../root/build.sh,
#   FREEBSD_SYSTEM_PYTHON  a Python 3.12 or newer [python3]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../root"
WORK="$(cd "${FREEBSD_ROOT_WORK:-/tmp/freebsd-root-p0}" && pwd -P)"
JOBS="${FREEBSD_ROOT_JOBS:-$(sysctl -n hw.ncpu)}"
PY="${FREEBSD_SYSTEM_PYTHON:-python3}"
TEMPLATES="${FREEBSD_ROOT_SPDX_TEMPLATES:-$HERE/../../vendor/nsh-audit/spdx-license-list-data-3.29.0/template}"
PIN="$WORK/src-15.2.0"
W="$WORK/system"
SRC="$W/src"	# a work tree of it, with source/
MNT="$W/mnt"
OBJ="$MNT/obj"
DEST="$MNT/dest"
OBJTOP="$OBJ$SRC/arm64.aarch64"
TOOLS="$WORK/obj-bt$PIN/arm64.aarch64/tmp"	# ../root/build.sh toolchain
MAKEFS="$WORK/obj-makefs$PIN/arm64.aarch64/tmp/legacy/bin/makefs"	# ../root/build.sh datadisk

die() { echo "build.sh: $*" >&2; exit 1; }
pin() { sed -n "s/^$1=//p" "$ROOT/build.sh"; }

# The pinned tree with source/ in it, as git names it.
tree() {
  local f GIT_INDEX_FILE="$W/source.index"; export GIT_INDEX_FILE
  rm -f "$GIT_INDEX_FILE"
  ( cd "$PIN"
    git read-tree "$(pin FREEBSD_COMMIT)"
    for f in "$HERE"/source/*.patch; do git apply --cached "$f"; done
    ( cd "$HERE/source/files" && find . -type f ) | while read -r f; do
      git update-index --cacheinfo "100644,$(git hash-object -w --no-filters "$HERE/source/files/$f"),${f#./}"
    done
    git rm -q --cached include/gssapi/gssapi.h
    git write-tree )
}

# SRC is that tree and nothing else, by the bytes of its files (tree.py).
clean() {
  local other; other="$("$PY" -I "$HERE/tree.py" check "$SRC" "$(tree)")" || die "$SRC is not the pin with source/ ($(head -3 <<< "$other" | tr '\n' ' ')); run: $0 world"
}

source_tree() {
  local t; t="$(tree)"
  [ -e "$SRC/.git" ] || git -C "$PIN" worktree add -q --force --detach "$SRC" "$(pin FREEBSD_COMMIT)"
  git -C "$SRC" checkout -q --detach -f "$(pin FREEBSD_COMMIT)"
  git -C "$SRC" clean -fdqx
  git -C "$SRC" read-tree -u --reset "$t"
}

check() {
  [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "written for arm64 macOS"
  case "$W" in *[[:space:]]*) die "make takes no path with spaces: $W" ;; esac
  "$PY" -I -c 'import sys; sys.exit(sys.version_info < (3, 12))' || die "FREEBSD_SYSTEM_PYTHON is not a Python 3.12"
  [ "$(git -C "$PIN" rev-parse HEAD)" = "$(pin FREEBSD_COMMIT)" ] || die "$PIN is not at the pin"
  [ -x "$TOOLS/usr/bin/clang" ] || die "no cross compiler; run: freebsd/root/build.sh toolchain"
  [ -x "$MAKEFS" ] || die "no makefs; run: freebsd/root/build.sh datadisk"
}

volume() {
  mkdir -p "$MNT"
  if ! mount | grep -qF " on $MNT ("; then
    [ -f "$W/volume.sparseimage" ] || hdiutil create -quiet -size 40g -type SPARSE -fs "Case-sensitive APFS" -volname fbsd-system "$W/volume"
    hdiutil attach -quiet -nobrowse -mountpoint "$MNT" "$W/volume.sparseimage"
  fi
}

# make.py with the cross compiler of the pinned source and Xcode's for the build's own tools.
# Xcode's clang finds the SDK by SDKROOT, which only /usr/bin/python3 sets by itself.
makepy() {
  local j=(-j"$JOBS"); [ "$1" = buildenv ] && j=()
  ( cd "$SRC" && SDKROOT="$(xcrun --show-sdk-path)" MAKEOBJDIRPREFIX="$OBJ" python3 -I tools/build/make.py --cross-bindir="$W/xbin" --host-bindir="$W/hbin" \
      --cross-compiler-type=clang --host-compiler-type=clang --no-clean TARGET=arm64 TARGET_ARCH=aarch64 \
      ${j[@]+"${j[@]}"} SRCCONF="$W/src.conf" "$@" )
}

tools() {
  local n d; d="$(dirname "$(xcrun --find clang)")"
  rm -rf "$W/xbin" "$W/hbin"; mkdir -p "$W/xbin" "$W/hbin"
  ln -s "$TOOLS"/usr/bin/* "$W/xbin/"
  for n in ar ld nm ranlib size strings strip; do ln -s "$d/$n" "$W/hbin/$n"; done
  for n in cc c++ clang clang++ clang-cpp; do ln -s "$d/clang" "$W/hbin/$n"; done
  cp "$HERE/src.conf" "$W/src.conf"	# make takes no path with spaces
}

world() {
  rm -rf "${OBJ:?}" "${DEST:?}"; mkdir -p "$OBJ"
  source_tree
  clean
  tools
  local page=lib/libpam/modules/pam_krb5/pam_krb5.8 ok=
  makepy buildworld > "$W/buildworld.log" 2>&1 && ok=1
  # With a new object tree make first runs cleandir in the source tree, and
  # with WITHOUT_MANCOMPRESS that takes a page which is in git, too. The page
  # is built from pam-krb5.8 beside it.
  git -C "$SRC" checkout -q -- "$page"
  [ -n "$ok" ] || die "buildworld failed: $W/buildworld.log"
  clean
  # What inventory.py takes for the record of this build.
  "$PY" -I "$HERE/tree.py" seal "$OBJTOP" > "$W/made.tsv"
}

# The makefiles leave out links that differ only in case (Mail and mail) when
# make runs on macOS, whatever the disk can do. So the install uses the same
# bmake, built to name another system.
install_bmake() {
  local d="$W/bmake" p="$OBJ/bmake-install"
  rm -rf "$d"; mkdir -p "$d"
  ( cd "$d" && CC=/usr/bin/cc CFLAGS='-O2 -DFORCE_MAKE_OS=\"Linux\"' sh "$SRC/contrib/bmake/boot-strap" \
      --with-default-sys-path=".../share/mk:$p/share/mk" --with-machine=amd64 --without-filemon --prefix="$p" op=build ) > "$W/bmake.log" 2>&1 || true	# its self-test compares the system's name
  find "$d" -name bmake -type f -perm +111 | head -1
}

install() {
  local b="$OBJ/bmake-install/bin/bmake" n t
  tools
  [ -x "$b" ] || die "no build; run: $0 world"
  n="$(install_bmake)"
  [ -n "$n" ] && [ "$("$n" -r -f /dev/null -V .MAKE.OS)" = Linux ] || die "the install's bmake failed: $W/bmake.log"
  [ "$("$b" -r -f /dev/null -V .MAKE.OS)" = Darwin ] && cp -f "$b" "$W/bmake.darwin"
  rm -rf "${DEST:?}"; mkdir -p "$DEST"
  cp -f "$n" "$b"
  for t in installworld distribution; do
    makepy -DNO_ROOT DESTDIR="$DEST" "$t" > "$W/$t.log" 2>&1 || { cp -f "$W/bmake.darwin" "$b"; die "$t failed: $W/$t.log"; }
  done
  cp -f "$W/bmake.darwin" "$b"
  [ -f "$DEST/usr/bin/Mail" ] && [ -f "$DEST/usr/bin/mail" ] || die "a name that differs only in case is missing"
  ttyd
}

# As ../root/build.sh ttyd, in this object tree.
ttyd() {
  local d="$W/overlay/usr.sbin/fbsd-ttyd" o="$OBJTOP/usr.sbin/fbsd-ttyd"
  rm -rf "$W/overlay" "${o:?}"; mkdir -p "$d" "$o"
  cp "$ROOT/ttyd/fbsd-ttyd.c" "$ROOT/ttyd/Makefile" "$d/"
  _TTYD_DIR="$d" _TTYD_OBJ="$o" BUILDENV_SHELL=/bin/sh makepy buildenv > "$W/ttyd.log" 2>&1 <<'EOF_TTYD' \
    || die "ttyd failed: $W/ttyd.log"
set -eu
cd "$_TTYD_DIR"
exec env -u MAKEOBJDIRPREFIX MAKEOBJDIR="$_TTYD_OBJ" make "CFLAGS.fbsd-ttyd.c=-ffile-prefix-map=$_TTYD_DIR=/usr/src/usr.sbin/fbsd-ttyd" all
EOF_TTYD
  "$PY" -I "$HERE/tree.py" seal "$OBJTOP" usr.sbin/fbsd-ttyd > "$W/made-ttyd.tsv"
}

# A directory where names that differ only in case are two.
scratch() { mkdir -p "$MNT/scratch"; echo "$MNT/scratch"; }

image() {
  rm -rf "$W/image"
  "$PY" -I "$HERE/mkimage.py" --tree "$DEST" --time "$(git -C "$SRC" log -1 --format=%ct)" --makefs "$MAKEFS" --work "$W/image" \
    --out "$W/system.img" --layer "$HERE/layer" --tools "$OBJTOP/tmp/legacy/bin" --ttyd "$OBJTOP/usr.sbin/fbsd-ttyd/fbsd-ttyd" \
    --leave-out "$HERE/leave-out.tsv" --scratch "$(scratch)"
  # As it is shipped: without the blocks that are all zeros.
  node "$HERE/../../kernel/tools/kwsparse.mjs" encode "$W/system.img" -o "$W/system.kwsparse"
  shasum -a 256 "$W/system.kwsparse"
}

inventory() {
  "$PY" -I "$HERE/inventory.py" --src "$SRC" --objtop "$OBJTOP" --manifest "$W/image/manifest.mtree" --image "$W/system.img" --sparse "$W/system.kwsparse" --strip "$W/xbin/strip" \
    --tools "$OBJTOP/tmp/legacy/bin" --scratch "$(scratch)" \
    --rules "$ROOT/licenses.tsv" --rules "$HERE/licenses.tsv" --allow "$ROOT/spdx-allow.tsv" --allow "$HERE/spdx-allow.tsv" \
    --seal "$W/made.tsv" --seal "$W/made-ttyd.tsv" --changes "$HERE/source" --notices "$HERE/notices.tsv" --dual "$HERE/dual.tsv" --scoped "$ROOT/scoped-allow.tsv" \
    --repo "$HERE/layer" --overlay "$W/overlay=$ROOT/ttyd" --templates "$TEMPLATES" --template-pins "$HERE/../nsh-license/spdx-templates.tsv" --out "$W/inventory"
}

compare() {
  [ "$(shasum -a 256 "$WORK/dl/base.txz" | cut -d' ' -f1)" = "$(pin BASE_TXZ_SHA256)" ] || die "$WORK/dl/base.txz is not the pinned one"
  "$PY" -I "$HERE/compare.py" --base "$WORK/dl/base.txz" --manifest "$W/image/manifest.mtree" --src "$SRC" --conf "$HERE/src.conf" \
    --leave-out "$HERE/leave-out.tsv" --reasons "$HERE/differences.tsv" --out "$W/differences.tsv"
}

STEP="${1:-all}"
case "$STEP" in
  all|world|install|image|inventory|compare) ;;
  *) die "unknown step $STEP" ;;
esac
check
mkdir -p "$W"
volume
[ "$STEP" = all ] || [ "$STEP" = world ] || clean
if [ "$STEP" = all ]; then world; install; image; inventory; compare; else "$STEP"; fi
