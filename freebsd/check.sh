#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# The FreeBSD checks that need nothing but a clone, Node 24, Python 3 and a C
# compiler (about 2 minutes, no network):
#
#   freebsd/check.sh [NAME-PATTERN]
#
# They cover the syntax of the shell, JavaScript and Python files (not the NSH
# app's TSX), the record of the accepted run, the license gates' own rules, the
# disk, sync, relay and terminal code of the hosts, and the block driver, compiled for this
# machine. They do not boot a kernel and are no acceptance run: that is kernel/run_battery.sh, which needs
# the built bundles. On Linux the disk test covers the lock file only, on macOS
# also the system's own locks.
set -uo pipefail
cd "$(dirname "$0")"
N="${FBSD_NODE:-$(command -v node)}" ONLY="${1:-.}" FAILED=0 RAN=0
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; export TMPDIR="$T"

check() { # name, command...
  local name=$1 t=$SECONDS; shift
  grep -qE "$ONLY" <<< "$name" || return 0
  RAN=$((RAN + 1))
  if "$@" > "$T/$name.log" 2>&1; then echo "$name pass $((SECONDS - t))s"
  else echo "$name FAIL $((SECONDS - t))s"; tail -40 "$T/$name.log"; FAILED=1; fi
}

syntax() {
  local f rc=0
  while IFS= read -r -d '' f; do
    case "$f" in
    *.sh) bash -n "$f" ;;
    *.mjs | *.js) "$N" --check "$f" ;;
    *.py) python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1])' "$f" ;;
    esac || { echo "$f"; rc=1; }
  done < <(git ls-files -z --cached --others --exclude-standard -- '*.sh' '*.mjs' '*.js' '*.py')
  return $rc
}

check syntax syntax
check record python3 -I acceptance/check_record.py
check record-negatives python3 -I acceptance/test_check_record.py
check license-kderive python3 -I kernel/license/test_kderive.py
check license-knotices python3 -I kernel/license/test_knotices.py
check license-gate python3 -I root/test_gate.py
check license-scoped python3 -I root/test_scoped.py
check license-rootbind python3 -I root/test_rootbind.py
check wasm-blk-unit "$N" kernel/test_wasm_blk_unit.mjs
check idb-disk-unit "$N" kernel/test_idb_disk_unit.mjs --out "$T/idb.json"
check full-sync-unit "$N" --test kernel/test_full_sync_unit.mjs
check wisp-relay-unit "$N" kernel/test_wisp_relay_unit.mjs --out "$T/relay.json"
check tty-host-unit "$N" kernel/test_tty_host_unit.mjs --out "$T/tty.json"
check file-disk-unit "$N" kernel/test_file_disk_unit.mjs --out "$T/file.json"
[ $RAN -gt 0 ] || { echo "no check matches $ONLY" >&2; exit 2; }
exit $FAILED
