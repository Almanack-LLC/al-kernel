#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Relink a built kernel.full with wasm-ld --Map, in a new directory, from
# the objects of the kernel's object directory, and check that the relinked
# kernel is byte-identical to the original: only then is the map the map of
# that kernel. Reads the objdir; writes only DEST, which must not exist.
#
#   sh relink-map.sh OBJDIR ARMUSER_LIB WASI_SDK BMAKE MK_DIR DEST
#
# The flags are Makefile.wasm's WASM_LDFLAGS, printed by bmake -V so they
# stay those of the build; SYSTEM_OBJS likewise. The output must be named
# kernel.full: wasm-ld writes the output's file name into the name section.
set -eu
OBJ=$1 LIB=$2 SDK=$3 BMAKE=$4 MK=$5 DEST=$6
[ ! -e "$DEST" ] || { echo "relink-map.sh: $DEST exists" >&2; exit 2; }
mkdir -p "$DEST"
V() {
	"$BMAKE" -m "$MK" -C "$OBJ" MACHINE=wasm MACHINE_ARCH=wasm64 MACHINE_CPUARCH=wasm \
	    COMPILER_TYPE=clang COMPILER_VERSION=230100 MK_CTF=no \
	    WASM_LD="$SDK/bin/wasm-ld" ARMUSER_LIB="$LIB" -V "$1"
}
V WASM_LDFLAGS > "$DEST/ldflags.txt"
V SYSTEM_OBJS > "$DEST/system_objs.txt"
(cd "$OBJ" && "$SDK/bin/wasm-ld" $(cat "$DEST/ldflags.txt") --Map="$DEST/kernel.map" \
    -o "$DEST/kernel.full" $(cat "$DEST/system_objs.txt") vers.o "$LIB")
a=$(shasum -a 256 "$OBJ/kernel.full" | cut -d' ' -f1)
b=$(shasum -a 256 "$DEST/kernel.full" | cut -d' ' -f1)
echo "original $a"
echo "relinked $b"
[ "$a" = "$b" ] || { echo "relink-map.sh: the relinked kernel differs: the map is not this kernel's" >&2; exit 1; }
