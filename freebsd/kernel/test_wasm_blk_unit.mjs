// SPDX-License-Identifier: BSD-2-Clause
// Copyright (C) 2026 Almanack LLC
//
// Builds clean_src/wasm_blk.c and clean_src/wasm_sync.c with their unit tests
// (test_wasm_blk_unit.c, test_wasm_sync_unit.c) for this machine and runs them:
// node test_wasm_blk_unit.mjs [stress seeds]. Needs a C compiler (cc).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "wasm-blk-unit-"));
try {
	for (const name of ["wasm_blk", "wasm_sync"]) {
		const src = readFileSync(process.env[`${name.toUpperCase()}_SRC`] ?? join(here, `clean_src/${name}.c`), "utf8");
		writeFileSync(join(dir, `${name}_stripped.c`), src.replace(/^#include .*$/gm, ""));
		const bin = join(dir, name);
		execFileSync("cc", ["-std=gnu11", "-g", "-O1", "-Wall", "-Wno-unknown-attributes", "-Wno-ignored-attributes",
			"-fsanitize=address,undefined", "-fno-sanitize=alignment", "-fno-sanitize-recover=all",
			"-I", dir, join(here, `test_${name}_unit.c`), "-o", bin], { stdio: "inherit" });
		// The tests never free their requests, which Linux's sanitizer reports by default and macOS's does not.
		const env = { ...process.env, ASAN_OPTIONS: "detect_leaks=0" };
		execFileSync(bin, process.argv.slice(2), { stdio: "inherit", timeout: 600_000, env });
	}
} catch (e) {
	console.error(`FAILED: ${e.message}`);
	process.exitCode = 1;
} finally {
	rmSync(dir, { recursive: true, force: true });
}
