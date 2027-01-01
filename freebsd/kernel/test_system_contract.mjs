#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The host contract (host_contract.json, 4.1.0) of the complete system's bundle:
//
//   matches   it is what the bundle's kernel, disk and PIN.json say
//   refused   a changed one is refused, whichever field it is
//   boots     a guest started from nothing but the contract gets every host
//             service that it asks for, comes up on the contract's disk, with
//             its memory, is told that there is no initrd, and halts
//
// test_host_contract.mjs is the small bundles' test, whose contract has an initrd.
//
//   test_system_contract.mjs --bundle DIR [--out FILE]

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";

import { guestOf, launchOf } from "./guest_profile.mjs";
import { checkHostRuntimeCapabilities, verifyHostContractAgainstArtifacts } from "./host_contract.mjs";

const { values: o } = parseArgs({ options: { bundle: { type: "string" }, out: { type: "string" } } });
const bundle = path.resolve(o.bundle), GUEST = guestOf(bundle), json = (f) => JSON.parse(readFileSync(path.join(bundle, f), "utf8"));
const contract = json("host_contract.json"), wasmBytes = readFileSync(path.join(bundle, "kernel32.wasm"));
const verify = (c) => verifyHostContractAgainstArtifacts({ contract: c, wasmBytes, rootDisk: contract.artifacts.root_disk, pin: json("PIN.json") });
const checks = {}, got = {};

const live = verify(contract), disk = contract.artifacts.root_disk;
got.matches = { errors: live.errors, version: contract.contract_version, root_disk: disk };
checks.matches = live.valid && contract.contract_version === "4.1.0" && isDeepStrictEqual(disk, json("manifest.json").system);

const fn = (c, name) => c.function_imports.find((f) => f.name === name);
const CHANGES = {
	version: (c) => { c.contract_version = "4.0.0"; },
	profile: (c) => { c.profile = "wrong"; },
	license: (c) => { c.license = "GPL-2.0-only"; },
	kernel: (c) => { c.artifacts.kernel.sha256 = "0".repeat(64); },
	disk: (c) => { c.artifacts.root_disk.sha256 = "0".repeat(64); },
	initrd: (c) => { c.artifacts.initrd = {}; },
	cmdline: (c) => { c.launch_parameters.cmdline = "vfs.root.mountfrom=ufs:/dev/wd1"; },
	memory: (c) => { c.launch_parameters.memory_mib.tested_profile = 256; },
	cpus: (c) => { c.launch_parameters.cpus = 64; },
	switch_type: (c) => { fn(c, "wasm_switch_to").params[0] = "i32"; },
	switch_suspends: (c) => { fn(c, "wasm_switch_to").may_suspend = false; },
	missing_import: (c) => { c.function_imports = c.function_imports.filter((f) => f.name !== "sched_yield"); },
	extra_import: (c) => { c.function_imports.push({ module: "env", name: "extra", params: [], results: [], may_suspend: false, reference_js_jspi_suspending: false }); },
	export: (c) => { c.exports.find((e) => e.name === "wasm_host_irqs").mutable = true; },
	shared_memory: (c) => { c.memory_model.shared = true; },
	block_errno: (c) => { c.block_devices.linux_errno_convention.EOPNOTSUPP = 45; },
	block_layout: (c) => { c.block_devices.struct_layouts.wasm_blk_req_header.fields[5].offset = 30; },
	network_irq: (c) => { c.network.irq_bit = 9; },
	sync_irq: (c) => { c.full_sync.irq_bit = 5; },
};
got.accepted = [];
for (const [name, change] of Object.entries(CHANGES)) {
	const c = structuredClone(contract);
	change(c);
	if (verify(c).valid) got.accepted.push(name);
}
checks.refused = got.accepted.length === 0;

let services = null, text = "";
const opens = [], real = WebAssembly.instantiate;
WebAssembly.instantiate = async function (m, imports) {
	const w = imports?.wasi_snapshot_preview1;
	if (w && imports.unkernel) {
		services = await checkHostRuntimeCapabilities(contract, { hostImports: imports });
		const open = w.path_open;
		w.path_open = function (fd, flags, at, len, ...rest) { const errno = open.call(this, fd, flags, at, len, ...rest); opens.push({ path: new TextDecoder().decode(new Uint8Array(imports.env.memory.buffer, at, len).slice()), errno }); return errno; };
	}
	return real.apply(this, arguments);
};
const { Kernel } = await import(pathToFileURL(path.join(bundle, "js/core/kernel.ts")).href);
const dec = new TextDecoder();
let typed = false;
const options = await launchOf(bundle);
const kernel = new Kernel({ ...options, log: () => {}, write: (b) => {
	text += dec.decode(b, { stream: true }).replace(/\r/g, "");
	if (typed || !GUEST.ready.test(text)) return;
	typed = true;
	setTimeout(() => kernel.sendInput(new TextEncoder().encode(`echo "GOT=$(uname -sm)/$(mount | head -1)/$(sysctl -n hw.physmem)"; ${GUEST.halt}\n`)), 100);
} });
const timer = setTimeout(() => kernel.stop({ reason: "timeout" }), 180000);
const exit = await kernel.boot();
clearTimeout(timer);
const said = text.match(/^GOT=(.*)\/(\/dev\/wd0 on \/ \(ufs.*)\/(\d+)$/m);
got.boots = { uname: said?.[1], root: said?.[2], physmem: Number(said?.[3]), opens, exit: { kind: exit.kind, code: exit.code }, services: services?.all_requirements_verified, tail: said ? undefined : text.slice(-1000) };
checks.boots = said?.[1] === "FreeBSD arm64" && got.boots.physmem > 0.9 * options.memoryMiB * 2 ** 20 && got.boots.physmem <= options.memoryMiB * 2 ** 20 &&
	services?.all_requirements_verified === true && opens.every((f) => f.path === "initrd" && f.errno === 44) && exit.kind === "halt" && exit.code === 0;

const report = { test: "system-contract", bundle, checks, got, passed: Object.values(checks).every(Boolean) };
if (o.out) writeFileSync(o.out, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
process.exit(report.passed ? 0 : 1);
