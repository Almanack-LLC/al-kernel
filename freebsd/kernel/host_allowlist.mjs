// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Explicit audited allowlist for the MIT host runtime closure (js/core/kernel.ts,
// js/core/net.ts, js/core/net-fetch.ts, js/core/net-wisp.ts, and this project's terminal-session
// host, IndexedDB and file data disks, served as js/fbsd/tty-host.mjs,
// js/fbsd/idb-disk.mjs and js/fbsd/file-disk.mjs, and the SDK's Node socket
// backend js/node/net.ts) used by the GPL-free FreeBSD/Wasm candidate Node and
// browser runners.
// Rejects broad /js/ passthrough, symlinks, path traversal, pnpm dist blobs,
// and any file lacking an exact full `SPDX-License-Identifier: MIT` expression.
//
// Note: Passing this host allowlist is a development/candidate serving guard
// only and does NOT constitute release-grade zero-GPL compliance.

import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";

/**
 * Complete static transitive import closure of HOST_ENTRY_POINTS, served
 * under /js/. Every file must carry an exact full `SPDX-License-Identifier: MIT`
 * header.
 */
export const AUDITED_JS_CORE_FILES = Object.freeze([
	"core/9p.ts",
	"core/block.ts",
	"core/bluetooth.ts",
	"core/camera-chunks.ts",
	"core/camera-h264.ts",
	"core/camera-pixels.ts",
	"core/camera.ts",
	"core/console-ring.ts",
	"core/cpu.ts",
	"core/display.ts",
	"core/fs.ts",
	"core/input.ts",
	"core/jit.ts",
	"core/kernel.ts",
	"core/kpatch.ts",
	"core/kremap.ts",
	"core/kwsparse.ts",
	"core/memfs.ts",
	"core/mounts.ts",
	"core/net-checksum.ts",
	"core/net-fetch.ts",
	"core/net-wisp.ts",
	"core/net-tunnel.ts",
	"core/net.ts",
	"core/output.ts",
	"core/profile.ts",
	"core/serial.ts",
	"core/shm.ts",
	"core/simd.ts",
	"core/snapshot.ts",
	"core/sound-in-ring.ts",
	"core/sound.ts",
	"core/tty.ts",
	"core/usb.ts",
	"core/virtio-gpu.ts",
	"core/virtio.ts",
	"core/vsock.ts",
	"core/wasi.ts",
	"core/zero-scan.ts",
	"fbsd/file-disk.mjs",
	"fbsd/full-sync.mjs",
	"fbsd/idb-disk.mjs",
	"fbsd/tty-host.mjs",
	"node/net.ts",
]);

/** What the page and the Node runners import; the closure is theirs. */
export const HOST_ENTRY_POINTS = Object.freeze(["core/kernel.ts", "core/net.ts", "core/net-fetch.ts", "core/net-wisp.ts", "fbsd/tty-host.mjs", "fbsd/idb-disk.mjs", "fbsd/file-disk.mjs", "fbsd/full-sync.mjs", "node/net.ts"]);

/** The two bundles with a root in initrd.tar have these. */
export const SMALL_HOST = Object.freeze({ entries: HOST_ENTRY_POINTS, files: AUDITED_JS_CORE_FILES });

/** The bundle of the complete system (freebsd/system) also has what opens its disk. */
export const SYSTEM_HOST = Object.freeze({
	entries: Object.freeze([...HOST_ENTRY_POINTS, "fbsd/root-disk.mjs", "node/disk.ts", "web/memory.ts"]),
	files: Object.freeze([
		...AUDITED_JS_CORE_FILES,
		"core/devices.ts",
		"core/distro.ts",
		"core/load.ts",
		"core/opfs-disk.ts",
		"core/tailscale/bytes.ts",
		"core/tailscale/client.ts",
		"core/tailscale/control-hpack.ts",
		"core/tailscale/control-netmap.ts",
		"core/tailscale/control-noise.ts",
		"core/tailscale/control-types.ts",
		"core/tailscale/control.ts",
		"core/tailscale/crypto.ts",
		"core/tailscale/derp.ts",
		"core/tailscale/disco.ts",
		"core/tailscale/filter.ts",
		"core/tailscale/guest.ts",
		"core/tailscale/h2.ts",
		"core/tailscale/peers.ts",
		"core/tailscale/wireguard.ts",
		"fbsd/root-disk.mjs",
		"fbsd/sparse-base.mjs",
		"node/disk.ts",
		"node/fd-read.ts",
		"web/disk.ts",
		"web/memory.ts",
		"web/opfs.ts",
	]),
});

/** The host files of the bundle at `root`. */
export const bundleHost = (root) => (existsSync(path.join(root, "system")) ? SYSTEM_HOST : SMALL_HOST);

/**
 * Host files of this project, outside the SDK: a bundle has them under js/
 * as served; a checkout has them at these repository paths.
 */
const REPO_SOURCES = Object.freeze({
	"fbsd/tty-host.mjs": "freebsd/kernel/fbsd_tty_host.mjs",
	"fbsd/idb-disk.mjs": "freebsd/kernel/fbsd_idb_disk.mjs",
	"fbsd/file-disk.mjs": "freebsd/kernel/fbsd_file_disk.mjs",
	"fbsd/full-sync.mjs": "freebsd/kernel/fbsd_full_sync.mjs",
	"fbsd/root-disk.mjs": "freebsd/system/root_disk.mjs",
	"fbsd/sparse-base.mjs": "freebsd/system/sparse_base.mjs",
});

/** Where `rel` is under `root` (a bundle or a checkout), and the directory it must stay in. */
function hostFileLocation(root, rel) {
	const inJs = path.join(root, "js", rel);
	const src = REPO_SOURCES[rel];
	if (src && !existsSync(inJs)) return { candidate: path.join(root, src), base: path.join(root, path.dirname(src)) };
	return { candidate: inJs, base: path.join(root, "js") };
}

/**
 * Enforce an exact full SPDX expression of `MIT`:
 *   - At least one `SPDX-License-Identifier:` tag must appear in the file
 *     header (first 15 lines).
 *   - Every `SPDX-License-Identifier:` line anywhere in the file must declare
 *     the exact single token `MIT` (rejecting `MIT OR GPL-2.0-only`,
 *     `MIT AND ...`, `MIT WITH ...`, `MIT-0`, `MIT-CMU`, extra tokens, etc.).
 */
export function hasExactMitSpdxHeader(source) {
	if (typeof source !== "string") return false;
	const lines = source.split(/\r?\n/);
	let headerMitFound = false;
	let totalSpdxLines = 0;

	for (let i = 0; i < lines.length; i++) {
		const line = lines[i];
		const idx = line.indexOf("SPDX-License-Identifier:");
		if (idx === -1) continue;

		totalSpdxLines++;
		// Extract everything after `SPDX-License-Identifier:` on this line,
		// stripping optional trailing block-comment closer `*/` and whitespace.
		let expr = line.slice(idx + "SPDX-License-Identifier:".length).trim();
		if (expr.endsWith("*/")) {
			expr = expr.slice(0, -2).trim();
		}
		// Must be the exact full SPDX expression "MIT" — no OR/AND/WITH/trailing text.
		if (expr !== "MIT") {
			return false;
		}
		if (i < 15) {
			headerMitFound = true;
		}
	}

	return headerMitFound && totalSpdxLines >= 1;
}

/**
 * Resolve an HTTP URL path under `/js/` strictly against the files of `host`.
 * Rejects any symlink, traversal, non-allowlisted file, or non-exact-MIT file.
 */
export function resolveAuditedJsFile(repoRoot, urlPath, host = SMALL_HOST) {
	if (typeof urlPath !== "string" || !urlPath.startsWith("/js/")) return null;
	const rel = urlPath.slice(4);
	// Exact lexical match against the frozen allowlist (rejects .., //, backslashes, extra files).
	if (!host.files.includes(rel)) return null;

	const { candidate, base } = hostFileLocation(repoRoot, rel);
	let realJsRoot;
	try {
		realJsRoot = realpathSync(base);
	} catch {
		return null;
	}

	let lst;
	try {
		lst = lstatSync(candidate);
	} catch {
		return null;
	}
	// Never follow symlinks (prevents symlink passthrough to GPL blobs).
	if (lst.isSymbolicLink() || !lst.isFile()) return null;

	let realCandidate;
	try {
		realCandidate = realpathSync(candidate);
	} catch {
		return null;
	}
	if (!realCandidate.startsWith(realJsRoot + path.sep)) return null;

	const source = readFileSync(realCandidate, "utf8");
	if (!hasExactMitSpdxHeader(source)) return null;

	return { path: realCandidate, rel, source };
}

/**
 * Audit the complete static transitive closure of the entries of `host`.
 * Fails closed if any file is missing, symlinked, non-exact-MIT, or imports a
 * file outside its files.
 */
export function auditNodeHostClosure(repoRoot, host = SMALL_HOST) {
	const visited = new Set();
	const queue = [...host.entries];
	const audited = [];

	while (queue.length > 0) {
		const rel = queue.shift();
		if (visited.has(rel)) continue;
		visited.add(rel);

		const resolved = resolveAuditedJsFile(repoRoot, `/js/${rel}`, host);
		if (!resolved) {
			throw new Error(`Host closure audit failed (blocked/non-exact-MIT/symlink/unlisted): js/${rel}`);
		}
		audited.push(rel);

		for (const m of resolved.source.matchAll(/(?:from|import)\s+["'](\.[^"']+)["']/g)) {
			const next = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1]));
			if (!host.files.includes(next)) {
				throw new Error(`Host closure audit failed: js/${rel} imports non-allowlisted js/${next}`);
			}
			if (!visited.has(next)) queue.push(next);
		}
	}

	if (visited.size !== host.files.length) {
		const extra = host.files.filter((f) => !visited.has(f));
		throw new Error(`Host closure audit drift: allowlist has unused entries: ${extra.join(", ")}`);
	}

	return {
		entry: "js/core/kernel.ts",
		entries: host.entries.map((e) => `js/${e}`),
		file_count: audited.length,
		files: audited.sort(),
		exact_mit_spdx_only: true,
		symlinks_rejected: true,
		uses_pnpm_dist: false,
		release_compliance_gate: "not_evaluated_here_see_gates_aggregate_gate_report",
	};
}
