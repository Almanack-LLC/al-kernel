#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Reproducible build-time setup for the pinned SBOM JSON Schema & SPDX grammar
# validator (`ajv@8.17.1`, `ajv-formats@3.0.1`, `ajv-formats-draft2019@1.6.1`,
# `spdx-expression-parse@4.0.0`) and official version-pinned SPDX 2.3.1 &
# CycloneDX 1.5 JSON Schemas.
#
# Installs strictly into scratch ($FBSD_SBOM_VALIDATOR_DIR / $FBSD_SBOM_SCHEMA_DIR);
# never places `node_modules/` inside the repository or release-candidate bundles.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
KDIR="$(cd "$HERE/.." && pwd)"
PIN="$KDIR/PIN.json"
SRC_LOCK_DIR="$HERE/sbom-validator"

VALIDATOR_DIR="${FBSD_SBOM_VALIDATOR_DIR:-/private/tmp/freebsd-kernel-p0/tools/sbom-validator}"
SCHEMA_DIR="${FBSD_SBOM_SCHEMA_DIR:-/private/tmp/freebsd-kernel-p0/dl/schemas}"

die() { echo "setup_sbom_validator.sh: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }
pin_get() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d = d[k]
print(d)' "$PIN" "$1"
}

[ -f "$SRC_LOCK_DIR/package.json" ] || die "missing $SRC_LOCK_DIR/package.json"
[ -f "$SRC_LOCK_DIR/package-lock.json" ] || die "missing $SRC_LOCK_DIR/package-lock.json"

WANT_LOCK_SHA="$(pin_get sbom_schemas.validator.package_lock_sha256)"
GOT_SRC_LOCK_SHA="$(sha "$SRC_LOCK_DIR/package-lock.json")"
[ "$GOT_SRC_LOCK_SHA" = "$WANT_LOCK_SHA" ] || die "checked-in package-lock.json sha256=$GOT_SRC_LOCK_SHA != PIN $WANT_LOCK_SHA"

# 1. Reconstruct build-time validator via `npm ci --ignore-scripts` in scratch dir.
mkdir -p "$VALIDATOR_DIR"
cp "$SRC_LOCK_DIR/package.json" "$VALIDATOR_DIR/package.json"
cp "$SRC_LOCK_DIR/package-lock.json" "$VALIDATOR_DIR/package-lock.json"
if [ ! -d "$VALIDATOR_DIR/node_modules/ajv" ] || [ ! -d "$VALIDATOR_DIR/node_modules/spdx-expression-parse" ] || [ "${FBSD_FORCE_NPM_CI:-0}" = "1" ]; then
  echo "=== Installing pinned SBOM validator via npm ci --ignore-scripts into $VALIDATOR_DIR ==="
  (cd "$VALIDATOR_DIR" && npm ci --ignore-scripts --no-audit --no-fund)
fi
[ "$(sha "$VALIDATOR_DIR/package-lock.json")" = "$WANT_LOCK_SHA" ] || die "installed package-lock.json drifted from PIN"

# 2. Fetch (if absent) and verify all 4 official pinned SBOM JSON schemas.
mkdir -p "$SCHEMA_DIR"
for key in spdx_2_3 cyclonedx_1_5 cyclonedx_spdx cyclonedx_jsf; do
  file="$(pin_get "sbom_schemas.$key.file")"
  url="$(pin_get "sbom_schemas.$key.url")"
  want="$(pin_get "sbom_schemas.$key.sha256")"
  dst="$SCHEMA_DIR/$file"
  if [ ! -f "$dst" ] || [ "$(sha "$dst")" != "$want" ]; then
    echo "=== Fetching pinned official schema $file ==="
    curl -fsSL -o "$dst.part" "$url"
    mv "$dst.part" "$dst"
  fi
  got="$(sha "$dst")"
  [ "$got" = "$want" ] || die "$dst sha256=$got != PIN $want"
done

echo "setup_sbom_validator.sh: OK (validator=$VALIDATOR_DIR schemas=$SCHEMA_DIR lock_sha256=$WANT_LOCK_SHA)"
