// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// For tests that run on every bundle: what differs between the guest of the
// interactive bundle with the small root (root's shell in single-user mode, a
// data disk on /data) and the complete system (the session of `user`, its own
// disk). test_p2_node_quit.py has the same in Python.
//
//   const g = guestOf(bundle);
//   wait for g.ready on the console, type g.start and Enter: the prompt is "# "
//   type g.halt and Enter: the guest halts

import { closeSync, existsSync, openSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const SMALL = {
	system: false,
	ready: /Enter full pathname of shell or RETURN/,
	start: "",
	/** The prompt of a terminal tab, its trailing space trimmed. */
	tabPrompt: "#",
	home: "/data/home",
	halt: "kill -USR2 1",
	/** How long a start and a halt may take. */
	bootMs: 60000, haltMs: 60000,
	/** `cmd` (without a single quote) as root. */
	root: (cmd) => cmd,
	/** What the page's server sends besides the kernel. */
	rootFile: () => "/initrd.tar",
};
const SYSTEM = {
	system: true,
	ready: /(?:^|\n)user@freebsd:~ \$ ?$/,
	start: "PS1='# '",
	tabPrompt: "user@freebsd:~ $",
	home: "/home/user",
	halt: "su root -c 'shutdown -p now'",
	bootMs: 180000, haltMs: 120000,
	root: (cmd) => `su root -c '${cmd}'`,
	rootFile: (bundle) => `/${manifest(bundle).system.file}`,
};
const manifest = (bundle) => JSON.parse(readFileSync(path.join(bundle, "manifest.json"), "utf8"));

export const guestOf = (bundle) => existsSync(path.join(bundle, "system")) ? SYSTEM : SMALL;

/** The SHA-256 of the files the guest runs from, as the bundle's manifest has them. */
export function testedOf(bundle) {
	const { kernel, initrd, system } = manifest(bundle);
	return { kernel_sha256: kernel.sha256, ...(system ? { system_sha256: system.sha256 } : { initrd_sha256: initrd.sha256 }) };
}

/**
 * The Kernel options that start the bundle's guest in Node, by its host
 * contract. The complete system's disk is `disk`, or the shipped one with the
 * changes in memory.
 */
export async function launchOf(bundle, disk = null) {
	const lp = JSON.parse(readFileSync(path.join(bundle, "host_contract.json"), "utf8")).launch_parameters;
	const o = { module: new WebAssembly.Module(readFileSync(path.join(bundle, "kernel32.wasm"))), memoryMiB: lp.memory_mib.tested_profile, cmdline: lp.cmdline, cpus: lp.cpus, jit: lp.jit };
	if (!guestOf(bundle).system) return { ...o, initrd: new Uint8Array(readFileSync(path.join(bundle, "initrd.tar"))), ...(disk ? { disks: [disk] } : {}) };
	if (!disk) {
		const js = (f) => import(pathToFileURL(path.join(bundle, "js", f)).href);
		const [{ CowDisk }, { openSparseBase }, { readAt }] = await Promise.all(["core/block.ts", "fbsd/sparse-base.mjs", "node/disk.ts"].map(js));
		const { system } = manifest(bundle), fd = openSync(path.join(bundle, system.file), "r");
		process.once("exit", () => closeSync(fd));
		disk = new CowDisk(await openSparseBase({ size: system.bytes, read(off, len) { const b = new Uint8Array(len); if (readAt(fd, b, off) !== len) throw new Error("the disk is cut off"); return b; } }));
	}
	return { ...o, disks: [disk] };
}
