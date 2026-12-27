#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Steven Ng
// Boot FreeBSD/Wasm under Node through the unkernel CLI (js/cli.ts) with the
// parameters of freebsd/boot.json. Usage:
//   node freebsd/node.ts KERNEL.wasm ROOT.uzip [more js/cli.ts options]

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const boot = JSON.parse(readFileSync(new URL("./boot.json", import.meta.url), "utf8"));
const [kernel, root, ...rest] = process.argv.slice(2);
if (!kernel || !root) {
	process.stderr.write("usage: node freebsd/node.ts KERNEL.wasm ROOT.uzip [js/cli.ts options]\n");
	process.exit(1);
}
for (const [path, want] of [[kernel, boot.kernel], [root, boot.root]]) {
	const got = createHash("sha256").update(readFileSync(path)).digest("hex");
	if (got !== want.sha256) {
		process.stderr.write(`[freebsd] ${path}: sha256 ${got}, expected ${want.sha256} (${want.file})\n`);
		process.exit(1);
	}
}

const args = [
	fileURLToPath(new URL("../js/cli.ts", import.meta.url)), kernel,
	"--initrd", "none",
	"--append", boot.cmdline,
	"--disk", `${root}${boot.root.readOnly ? ":ro" : ""}`,
	"--mem", String(boot.memoryMiB),
	"--cpus", String(boot.cpus),
	...(boot.net ? [] : ["--no-net"]),
	...(boot.vsock ? [] : ["--no-vsock"]),
	...rest,
];
const child = spawn(process.execPath, args, { stdio: "inherit" });
child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
