#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Every test of the two bundles, one after another, in Node and headless
# Chrome (about an hour):
#
#   freebsd/kernel/run_battery.sh OUT [NAME-PATTERN]
#
# OUT gets run.out (a line per step: name, pass, FAIL or skip, seconds),
# logs/ (each step's output and JSON report) and state.txt (what was tested:
# commit, worktree, artifacts and their hashes). NAME-PATTERN (grep -E) picks
# steps. Exits 1 if a step failed. A step is stopped, and has failed, after 20
# minutes (FBSD_STEP_LIMIT, in seconds). evidence.mjs says where the artifacts
# and reports come from: FBSD_EVIDENCE (vendor/freebsd-release) and
# FBSD_BUNDLES (freebsd/kernel/out). `freebsd/release.sh test` runs this on
# what it built. The last line says if it was not a complete run: a release
# needs one.
#
# A step whose name starts with "refuse-" gives the release gate a bundle or a
# report with a forbidden license, and passes only if the gate refuses it for
# that reason.
set -uo pipefail

K="$(cd "$(dirname "$0")" && pwd -P)"; REPO="$(cd "$K/../.." && pwd -P)"
[ $# -ge 1 ] || { sed -n '5,21p' "$0" >&2; exit 2; }
mkdir -p "$1"; OUT="$(cd "$1" && pwd -P)"; ONLY="${2:-.}"
L="$OUT/logs"; T="$OUT/tmp"; mkdir -p "$L" "$T"
N="${FBSD_NODE:-$(command -v node)}"
SDK="${FBSD_WASI_SDK:-$HOME/.local/share/mise/installs/github-web-assembly-wasi-sdk/wasi-sdk-34}"
export FBSD_EVIDENCE="${FBSD_EVIDENCE:-$REPO/vendor/freebsd-release}" FBSD_BUNDLES="${FBSD_BUNDLES:-$K/out}" TMPDIR="$T"
E="$FBSD_EVIDENCE"; KG="$E/reports/kernel"; DER="$E/reports/derivation"; NG="$E/reports/nsh"; KO="$E/kernel-out"
B="$E/root/out/bootstrap"; MIN="$FBSD_BUNDLES/release-candidate"; INT="$FBSD_BUNDLES/release-candidate-interactive"
FAILED=0 LIMIT="${FBSD_STEP_LIMIT:-1200}"
cd "$K"
: > "$OUT/run.out"
skip() { ! grep -qE "$ONLY" <<< "$1" || say "$1 skip ($2)"; }
say() { echo "$*" | tee -a "$OUT/run.out"; }
step() { # name, command...
  local name=$1 t=$SECONDS rc pid; shift
  grep -qE "$ONLY" <<< "$name" || return 0
  "$@" > "$L/$name.log" 2>&1 & pid=$!
  while kill -0 $pid 2> /dev/null && [ $((SECONDS - t)) -lt $LIMIT ]; do sleep 0.2; done
  if kill -0 $pid 2> /dev/null; then	# with the browser it started, whose profile is in $T
    pkill -P $pid; kill $pid; pkill -f -- "--user-data-dir=$T/"
    wait $pid 2> /dev/null; rc=timeout
  else
    wait $pid; rc=$?
  fi
  if [ $rc = 0 ]; then say "$name pass $((SECONDS - t))s"; else say "$name FAIL exit=$rc $((SECONDS - t))s"; FAILED=1; fi
}
times() { local n i; n=$1; shift; for ((i = 1; i <= n; i++)); do step "$1-$i" "${@:2}" --out "$L/$1-$i.json"; done; }
gate() { "$N" release_gate.mjs --bundle "$1" --kernel-gate-dir "$KG" --root-closure-dir "$2" --nsh-gate-dir "$NG" --kernel-derivation-dir "$DER" "${@:3}"; }
state() {
  echo "commit $(git -C "$REPO" rev-parse HEAD)"
  git -C "$REPO" status --porcelain -- freebsd js | sed 's/^/changed /'
  (cd "$REPO" && { git diff HEAD -- freebsd js; git ls-files -z --others --exclude-standard -- freebsd js | xargs -0 shasum -a 256; } | shasum -a 256 | sed 's/ .*/ the changes/')
  shasum -a 256 "$MIN/distribution_allowlist.json" "$INT/distribution_allowlist.json" "$KO/kernel32.wasm" "$B/root-src.tar" "$B/interactive/root-interactive.tar" "$K/PIN.json"
  "$N" --version; sw_vers -productVersion
  "${CHROME_BIN:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}" --version
}
state > "$OUT/state.txt"

# --- licenses and packaging ---
step kderive env KDERIVE_SOURCE="$KO/kernel32.unstripped.wasm" KDERIVE_DERIVED="$KO/kernel32.wasm" KDERIVE_GATE="$KG" \
  KDERIVE_OBJCOPY="$SDK/bin/llvm-objcopy" KDERIVE_PIN="$K/PIN.json" python3 -I license/test_kderive.py
if [ -d "$E/kernel/obj/UNKERNEL_SLICE" ]; then
  step kclosure python3 -I license/test_kclosure.py --map "$E/reports/kernel-work/relink/kernel.map" --kernel "$E/kernel/obj/UNKERNEL_SLICE/kernel.full" \
    --kernel32 "$KO/kernel32.unstripped.wasm" --objdir "$E/kernel/obj/UNKERNEL_SLICE" --lib "$E/kernel/armuser/libarmuser_kernel_shim.a" \
    --system-objs "$E/reports/kernel-work/relink/system_objs.txt"
else
  skip kclosure "needs the kernel's object directory"
fi
step gate-min gate "$MIN" "$B/closure"
step gate-int gate "$INT" "$B/interactive/closure" --pkgset-closure-dir "$B/pkgset/closure"
step pkgset-gate "$N" test_pkgset_gate.mjs --out "$L/pkgset-gate.json"
step host-packaging "$N" test_host_packaging.mjs --out "$L/host-packaging.json"
for b in "$MIN" "$INT"; do
  n="${b##*release-candidate}"; n="${n#-}"; n="${n:-minimal}"
  step "release-candidate-$n" env FBSD_ORIGINAL_KERNEL32="$KO/kernel32.unstripped.wasm" "$N" test_release_candidate.mjs --bundle "$b" --report "$L/release-candidate-$n.json"
  step "host-contract-$n" "$N" test_host_contract.mjs "$b"
done
step interactive-bundle "$N" test_interactive_bundle.mjs

# What the gate must refuse: a copied report or bundle with one forbidden license.
refuse() { # name, reason (grep), file to change relative to the copy, "report" or "bundle", Python that changes it
  local name="refuse-$1" d="$T/refuse-$1"
  grep -qE "$ONLY" <<< "$name" || return 0
  rm -rf "$d"; mkdir -p "$d"; cp -R "$INT" "$d/bundle"; cp -R "$B/interactive/closure" "$d/report"
  python3 -I -c "$5" "$d/$4/$3" || { say "$name FAIL (could not change $3)"; FAILED=1; return; }
  step "$name" bash -c '! "${@:5}" > "$1" 2>&1 && grep -qE "$2" "$1"' _ "$L/$name.out" "$2" _ _ \
    "$N" release_gate.mjs --bundle "$d/bundle" --kernel-gate-dir "$KG" --root-closure-dir "$d/report" --nsh-gate-dir "$NG" --kernel-derivation-dir "$DER" --pkgset-closure-dir "$B/pkgset/closure"
  rm -rf "$d"
}
NOTICE='import sys
p = sys.argv[1]; L = open(p).read().split("\n")
i = next(n for n, l in enumerate(L) if "\tinclude/locale.h\t" in l)
c = L[i].split("\t"); c[5] = "LICENSE"; L[i] = "\t".join(c); open(p, "w").write("\n".join(L))'
refuse gpl-program 'fbsd-pkg.*GPL-2.0-only|GPL-2.0-only.*fbsd-pkg' summary.json report 'import json, sys
p = sys.argv[1]; d = json.load(open(p)); r = d["root-tar"]["files"]["usr/bin/fbsd-pkg"]; assert r["kind"] == "repo"
r["license"] = "GPL-2.0-only"; json.dump(d, open(p, "w"), indent=1)'
refuse unicode-elsewhere 'Unicode-3.0' notices.tsv report "${NOTICE/LICENSE/Unicode-3.0}"
refuse mpl-elsewhere 'include/locale.h.*forbidden GPL/copyleft' notices.tsv report "${NOTICE/LICENSE/MPL-2.0}"
refuse mpl-sbom 'kernel32.wasm declares forbidden GPL/copyleft license' sbom/spdx-2.3.json bundle 'import json, sys
p = sys.argv[1]; d = json.load(open(p)); f = next(f for f in d["files"] if f["fileName"].endswith("kernel32.wasm"))
f["licenseConcluded"] += " AND MPL-2.0"; json.dump(d, open(p, "w"), indent=2)'
refuse mpl-host-file 'file-disk.mjs declares forbidden GPL/copyleft license' sbom/spdx-2.3.json bundle 'import json, sys
p = sys.argv[1]; d = json.load(open(p)); of = lambda e: next(f for f in d["files"] if f["fileName"].endswith(e))
f = of("js/fbsd/file-disk.mjs"); f["licenseConcluded"] = of("initrd.tar")["licenseConcluded"]; f["licenseInfoInFiles"] = [f["licenseConcluded"]]
json.dump(d, open(p, "w"), indent=2)'

# --- the disk: driver, hosts ---
step wasm-blk-unit "$N" test_wasm_blk_unit.mjs
step datadisk-inodes-unit python3 -I "$REPO/freebsd/root/test_datadisk_inodes.py" "$INT/disk/kwdata-ufs.img.gz"
step idb-disk-unit "$N" test_idb_disk_unit.mjs --out "$L/idb-disk-unit.json"
step full-sync-unit "$N" --test test_full_sync_unit.mjs
step wisp-relay-unit "$N" test_wisp_relay_unit.mjs --out "$L/wisp-relay-unit.json"
step tty-host-unit "$N" test_tty_host_unit.mjs --out "$L/tty-host-unit.json"
mkdir -p "$K/out/tmp"	# a second file system, where the checkout is on one
times 3 file-disk-unit "$N" test_file_disk_unit.mjs --dir "$K/out/tmp"
rmdir "$K/out/tmp" 2> /dev/null
step wasm-sync-node "$N" test_wasm_sync_node.mjs --wasm "$KO/kernel32.wasm" --initrd "$B/interactive/root-interactive.tar" --disk "$INT/disk/kwdata-ufs.img.gz"
for s in 1 2 3 4 5; do step "recovery-node-$s" "$N" test_p2_recovery.mjs --bundle "$INT" --seed "$s" --out "$L/recovery-node-$s.json"; done
step recovery-hang bash -c '! "$@" > "$0" && grep -q "^1 power_busy FAILED.*still running after 25 s" "$0"' "$L/recovery-hang.out" \
  "$N" test_p2_recovery.mjs --bundle "$INT" --cycles 2 --hang 1 --watchdog 25	# a child that hangs is no power cut
for s in 1 2; do step "recovery-chromium-$s" "$N" test_p2_recovery.mjs --bundle "$INT" --browser --seed "$s" --out "$L/recovery-chromium-$s.json"; done

# --- the guest, in Node and Chromium ---
SYSROOT="${FBSD_TEST_SYSROOT:-$(find "$E/root/obj-bt" -type d -path '*/arm64.aarch64/tmp' -prune 2> /dev/null | head -1)}"
if [ -n "$SYSROOT" ]; then
  step guest-accept env FBSD_TEST_SYSROOT="$SYSROOT" "$N" test_guest_accept/run_guest_accept.mjs --wasm "$KO/kernel32.wasm" --out-dir "$L/guest-accept"
else
  skip guest-accept "needs the root build's sysroot, or FBSD_TEST_SYSROOT"
fi
step ui "$N" test_nsh_ui_batch.mjs --bundle "$INT" --report "$L/ui.json"
step vi "$N" test_nsh_dev_ui.mjs --bundle "$INT" --profile interactive --report "$L/vi.json"
step prefetch "$N" test_p2_prefetch.mjs --bundle "$INT"
step ctrlc-flood "$N" test_p2_ctrlc_flood.mjs --bundle "$INT"
step raw-utf8 "$N" test_p2_raw_utf8.mjs --bundle "$INT"
step p21-net "$N" test_p21_net.mjs --bundle "$INT" --out "$L/p21-net.json"
step p21-browser "$N" test_p21_browser.mjs --bundle "$INT" --out "$L/p21-browser.json"
step p21b-node "$N" test_p21b_node.mjs --bundle "$INT" --pkgset "$B/pkgset" --out "$L/p21b-node.json"
times 3 p21b-browser "$N" test_p21b_browser.mjs --bundle "$INT" --pkg-files "$B/pkgset/files"
P22="$REPO/vendor/freebsd-root/15.2.0/bootstrap-interactive-p22/root-interactive.tar"	# newfs and no dataup
if [ -f "$P22" ]; then step p22-browser "$N" test_p22_browser_idb.mjs --root "$P22" --report "$L/p22-browser.json"; else skip p22-browser "needs an old root kept in vendor/ only"; fi
times 3 ime-browser "$N" test_p23_ime_browser.mjs --bundle "$INT"
times 3 pty-node "$N" test_p23_pty_node.mjs --bundle "$INT" --pkg-files "$B/pkgset/files"
times 3 pty-browser "$N" test_p23_pty_browser.mjs --bundle "$INT" --pkg-files "$B/pkgset/files"
times 3 tabs-browser "$N" test_p23_tabs_browser.mjs --bundle "$INT"
step tabs-browser-minimal "$N" test_p23_tabs_browser.mjs --bundle "$MIN" --no-tabs --out "$L/tabs-browser-minimal.json"
times 3 data-browser "$N" test_p2_data_browser.mjs --bundle "$INT"
step data-browser-noautosave "$N" test_p2_data_browser.mjs --bundle "$INT" --no-autosave --out "$L/data-browser-noautosave.json"
step server-requests "$N" test_server_requests.mjs --bundle "$INT" --out "$L/server-requests.json"
times 3 net-browser "$N" test_p2_net_browser.mjs --bundle "$INT"
times 3 cache-browser "$N" test_p2_cache_browser.mjs --bundle "$INT"
times 3 upload-browser "$N" test_p2_upload_browser.mjs --bundle "$INT"
times 3 node-cli "$N" test_p2_node_cli.mjs --bundle "$INT"
times 3 node-quit python3 -I test_p2_node_quit.py --node "$N" --bundle "$INT"
step node-cli-internet "$N" test_p2_node_cli.mjs --bundle "$INT" --internet --out "$L/node-cli-internet.json"
step net-browser-internet "$N" test_p2_net_browser.mjs --bundle "$INT" --internet --out "$L/net-browser-internet.json"

state | diff "$OUT/state.txt" - > "$OUT/state.diff" || { say "state FAIL (what was tested changed meanwhile: state.diff)"; FAILED=1; }
rm -rf "$T"
SKIPPED=$(grep -c ' skip ' "$OUT/run.out"); PART=""
if [ "$ONLY" != . ] || [ "$SKIPPED" != 0 ]; then PART=": not a complete run"; fi
say "$(grep -c ' pass ' "$OUT/run.out") passed, $(grep -c ' FAIL' "$OUT/run.out") failed, $SKIPPED skipped$PART"
exit $FAILED
