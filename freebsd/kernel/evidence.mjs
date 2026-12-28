// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Where the build and gate tests find the kernel, the roots and their audit
// reports: a directory laid out as freebsd/release.sh leaves its
// FBSD_RELEASE_WORK. FBSD_EVIDENCE names it; the default is the copy that
// `freebsd/release.sh evidence` keeps in vendor/freebsd-release.

import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const EVIDENCE = path.resolve(process.env.FBSD_EVIDENCE || path.join(REPO, "vendor/freebsd-release"));
const at = (...p) => path.join(EVIDENCE, ...p);
const root = (...p) => at("root/out/bootstrap", ...p);

export const KERNEL = at("kernel-out/kernel32.wasm");
export const KERNEL_UNSTRIPPED = at("kernel-out/kernel32.unstripped.wasm");
export const KERNEL_GATE = at("reports/kernel");
export const KERNEL_DERIVATION = at("reports/derivation");
export const NSH_GATE = at("reports/nsh");
export const NSH_CANDIDATE = at("nsh/candidate");
export const MINIMAL_ROOT = root("root-src.tar");
export const MINIMAL_CLOSURE = root("closure");
export const INTERACTIVE_ROOT = root("interactive/root-interactive.tar");
export const INTERACTIVE_CLOSURE = root("interactive/closure");
export const PKGSET = root("pkgset");
export const PKGSET_CLOSURE = root("pkgset/closure");
export const DATA_DISK_TEMPLATE = root("datadisk/kwdata-ufs.img.gz");

/** Bundles: FBSD_BUNDLES, or freebsd/kernel/out. */
export const BUNDLES = path.resolve(process.env.FBSD_BUNDLES || path.join(REPO, "freebsd/kernel/out"));

/**
 * Reports and a kernel from before the current gates, which must be refused.
 * They are kept in vendor/ only: a test without them says "skipped".
 */
export const OLD = {
	kernelGateNoNotices: path.join(REPO, "vendor/freebsd-kernel-audit/ceceb2c1-73869b6d/report"),
	kernelGate: path.join(REPO, "vendor/freebsd-kernel-audit/0b48ba39-74c2fc1f/report"),
	kernel: path.join(REPO, "vendor/freebsd-kernel-audit/0b48ba39-74c2fc1f/control/kernel32.wasm"),
	nshGateVetoed: path.join(REPO, "vendor/nsh-audit/0.9.0-24aaed6/gate"),
	nshGateUnbound: path.join(REPO, "vendor/nsh-audit/0.9.0-24aaed6/terminal-page/gate"),
};
