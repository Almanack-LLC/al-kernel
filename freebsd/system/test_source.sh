#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# build.sh's clean() must see every change of the source, whatever git's own
# index says of it. Works on a small repository made here.
#
#   test_source.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
git init -q "$T/src"
mkdir -p "$T/src/lib" "$T/work"
echo 'int a;' > "$T/src/lib/a.c"; echo '*.o' > "$T/src/.gitignore"
git -C "$T/src" add -A; git -C "$T/src" -c user.name=test -c user.email=test@localhost commit -q -m test
cp -R "$T/src" "$T/good"

eval "$(sed -n '/^clean() {/,/^}/p' "$HERE/build.sh")"
W="$T/work" SRC="$T/src" want="$(git -C "$T/src" write-tree)" failed=0
PY="${FREEBSD_SYSTEM_PYTHON:-python3}"
tree() { echo "$want"; }
die() { exit 1; }
try() { # name, pass|refuse, command
  rm -rf "$SRC"; cp -R "$T/good" "$SRC"
  ( cd "$SRC"; eval "$3" )
  local got=refuse; ( clean ) > /dev/null && got=pass
  if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: $got"; failed=1; fi
}
try "as it should be" pass :
try "a changed file" refuse 'echo x > lib/a.c'
try "a changed file, assume-unchanged" refuse 'git update-index --assume-unchanged lib/a.c; echo x > lib/a.c'
try "a changed file, skip-worktree" refuse 'git update-index --skip-worktree lib/a.c; echo x > lib/a.c'
try "a file gone, skip-worktree" refuse 'git update-index --skip-worktree lib/a.c; rm lib/a.c'
try "a changed file, committed" refuse 'echo x > lib/a.c; git -c user.name=test -c user.email=test@localhost commit -qam x'
try "a changed file under a clean filter" refuse 'git config filter.f.clean "sed /MARK/d"; echo "a.c filter=f" > .git/info/attributes; echo "int b; // MARK" >> lib/a.c'
try "other line ends" refuse 'echo "*.c text eol=lf" > .git/info/attributes; printf "int a;\r\n" > lib/a.c'
try "another mode" refuse 'git config core.fileMode false; chmod +x lib/a.c'
try "a link in its place" refuse 'mv lib/a.c .git/a.c; ln -s ../.git/a.c lib/a.c'
try "a repository inside" refuse 'git init -q lib/more; echo x > lib/more/a.c'
try "a FIFO more" refuse 'mkfifo lib/b.h'
try "a FIFO in its place" refuse 'rm lib/a.c; mkfifo lib/a.c'
try "a socket more" refuse '"$PY" -c "import socket; socket.socket(socket.AF_UNIX).bind(\"lib/s\")"'
try "a new file" refuse 'echo x > lib/b.c'
try "a new file git ignores" refuse 'echo x > lib/b.o'
[ "$failed" = 0 ] && echo PASS
exit "$failed"
