#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Focused regression tests for freebsd/root/build.sh fixes:
//   1. Failing closure.py (exit 1) MUST propagate non-zero exit from
//      `build.sh closure` (and therefore `build.sh all`) — cannot leave
//      build.sh returning 0.
//   2. `FREEBSD_ROOT_WORK` containing spaces, single quotes, and shell
//      metacharacters (`;`) MUST work cleanly through `replay_dir()`'s
//      `BUILDENV_SHELL=/bin/sh` stdin handoff without word-splitting or
//      command injection.

import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT_BUILD_SH = path.resolve(HERE, "../root/build.sh");
const OUT = path.join(HERE, "out");
const outJson = path.join(OUT, "root_build_fixes_test_result.json");

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-root-build-reg-"));

try {
	// Helper: set up a minimal fake WASI_SDK + fake script dir containing a verbatim
	// copy of freebsd/root/build.sh alongside controlled stubs (never touching /tmp/freebsd-root-p0).
	const fakeSdk = path.join(tmpDir, "wasi-sdk");
	mkdirSync(path.join(fakeSdk, "bin"), { recursive: true });
	for (const tool of ["ld.lld", "llvm-ar", "llvm-nm", "llvm-objcopy", "llvm-ranlib", "llvm-strip", "llvm-size", "llvm-strings"]) {
		const p = path.join(fakeSdk, "bin", tool);
		writeFileSync(p, "#!/bin/sh\nexit 0\n");
		chmodSync(p, 0o755);
	}

	const scriptDir = path.join(tmpDir, "scripts");
	mkdirSync(scriptDir, { recursive: true });
	copyFileSync(ROOT_BUILD_SH, path.join(scriptDir, "build.sh"));
	chmodSync(path.join(scriptDir, "build.sh"), 0o755);
	writeFileSync(path.join(scriptDir, "test_gate.py"), "import sys; sys.exit(0)\n");
	writeFileSync(path.join(scriptDir, "test_bind.py"), "import sys; sys.exit(0)\n");
	writeFileSync(path.join(scriptDir, "closure.py"), "import sys; print('simulated veto', file=sys.stderr); sys.exit(1)\n");
	writeFileSync(path.join(scriptDir, "licenses.tsv"), "");
	writeFileSync(path.join(scriptDir, "spdx-allow.tsv"), "");
	writeFileSync(path.join(scriptDir, "src.conf"), "");

	// ---- Test 1: Failing closure.py must propagate non-zero exit ----
	const work1 = path.join(tmpDir, "work-fail-closure");
	const src1 = path.join(work1, "src-15.2.0");
	mkdirSync(path.join(src1, ".git"), { recursive: true });
	mkdirSync(path.join(work1, "out", "bootstrap", "replay", "csu", "obj"), { recursive: true });
	mkdirSync(path.join(work1, "out", "bootstrap", "replay", "compiler_rt", "obj"), { recursive: true });

	const r1 = spawnSync(path.join(scriptDir, "build.sh"), ["closure"], {
		env: {
			...process.env,
			FREEBSD_ROOT_WORK: work1,
			FREEBSD_ROOT_WASI_SDK: fakeSdk,
			FREEBSD_ROOT_TOOLCHAIN: "bootstrap",
		},
		encoding: "utf8",
	});
	const failingClosurePropagatesNonzero = r1.status !== 0 &&
		/the closure has vetoes or unresolved inputs/.test(r1.stderr || "");

	// Also verify `build.sh` has no `|| echo` fail-open swallow in `closure()`.
	const buildShText = readFileSync(ROOT_BUILD_SH, "utf8");
	const closureBlockMatch = buildShText.match(/closure\(\)\s*\{[\s\S]*?\n\}/);
	const closureHasNoEchoSwallow = Boolean(closureBlockMatch) && !/\|\|\s*echo\b/.test(closureBlockMatch[0]);

	// ---- Test 2: Spaces, single quotes, and `;` in FREEBSD_ROOT_WORK replay dry-run ----
	const injectSentinel = path.join(tmpDir, "INJECTED_COMMAND_RAN");
	const trickyWork = path.join(tmpDir, `work with spaces 'q;touch ${injectSentinel};' end`);
	const src2 = path.join(trickyWork, "src-15.2.0");
	mkdirSync(path.join(src2, ".git"), { recursive: true });
	mkdirSync(path.join(src2, "tools", "build"), { recursive: true });
	mkdirSync(path.join(src2, "lib", "csu", "aarch64"), { recursive: true });
	mkdirSync(path.join(src2, "lib", "libcompiler_rt"), { recursive: true });

	// Create fake target objects in OBJTOP matching what our fake buildenv `cc` will emit.
	const realSrc2 = realpathSync(src2);
	const objtop2 = path.join(trickyWork, "obj-bt") + realSrc2 + "/arm64.aarch64";
	const csuObjDir = path.join(objtop2, "lib", "csu", "aarch64");
	const sysLibDir = path.join(objtop2, "tmp", "usr", "lib");
	const rtObjDir = path.join(objtop2, "lib", "libcompiler_rt");
	mkdirSync(csuObjDir, { recursive: true });
	mkdirSync(sysLibDir, { recursive: true });
	mkdirSync(rtObjDir, { recursive: true });

	const csuParts = ["crt1_c.o", "crt1_s.o", "crtbrand.o", "feature_note.o", "ignore_init_note.o", "crti_s.o"];
	for (const f of [...csuParts, "crt1.o", "crti.o"]) {
		writeFileSync(path.join(csuObjDir, f), `OBJ:${f}\n`);
	}
	for (const f of ["crt1.o", "crti.o"]) {
		writeFileSync(path.join(sysLibDir, f), `OBJ:${f}\n`);
	}
	writeFileSync(path.join(rtObjDir, "outline_atomic_cas8_1.o"), "OBJ:outline_atomic_cas8_1.o\n");

	// Fake bin dir prepended inside fake make.py buildenv providing `make`, `cc`, `ld`.
	const fakeBuildBin = path.join(tmpDir, "fake-build-bin");
	mkdirSync(fakeBuildBin, { recursive: true });
	writeFileSync(path.join(fakeBuildBin, "make"), `#!/bin/sh
# Emits deterministic cc / ld lines for -n dry-run on requested targets.
shift # -n
for t in "$@"; do
  case "$t" in
    crt1.o) echo "ld -r -o crt1.o crt1_c.o crt1_s.o" ;;
    crti.o) echo "ld -r -o crti.o crti_s.o" ;;
    *.o) echo "cc -c src.c -o $t" ;;
  esac
done
`);
	writeFileSync(path.join(fakeBuildBin, "cc"), `#!/bin/sh
out=""
mf=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -MF) mf="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'OBJ:%s\n' "$out" > "$out"
if [ -n "$mf" ]; then
  printf '%s: src.c\n' "$out" > "$mf"
fi
`);
	writeFileSync(path.join(fakeBuildBin, "ld"), `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'OBJ:%s\n' "$out" > "$out"
`);
	for (const b of ["make", "cc", "ld"]) chmodSync(path.join(fakeBuildBin, b), 0o755);

	// Fake tools/build/make.py emulating Makefile.inc1's buildenv shell invocation (`sh -c "BUILDENV=1 ${BUILDENV_SHELL}"`).
	writeFileSync(path.join(src2, "tools", "build", "make.py"), `import os, subprocess, sys
env = os.environ.copy()
env["PATH"] = ${JSON.stringify(fakeBuildBin)} + ":" + env.get("PATH", "")
env["BUILDENV"] = "1"
shell_cmd = env.get("BUILDENV_SHELL", "/bin/sh")
r = subprocess.run(["/bin/sh", "-c", shell_cmd], env=env)
sys.exit(r.returncode)
`);

	const r2 = spawnSync(path.join(scriptDir, "build.sh"), ["replay"], {
		env: {
			...process.env,
			FREEBSD_ROOT_WORK: trickyWork,
			FREEBSD_ROOT_WASI_SDK: fakeSdk,
			FREEBSD_ROOT_TOOLCHAIN: "bootstrap",
		},
		encoding: "utf8",
	});

	const replayWithSpacesAndMetacharsPass = r2.status === 0 &&
		!existsSync(injectSentinel) &&
		existsSync(path.join(trickyWork, "out", "bootstrap", "replay", "csu", "obj", "crt1_c.d")) &&
		existsSync(path.join(trickyWork, "out", "bootstrap", "replay", "compiler_rt", "obj", "outline_atomic_cas8_1.d"));

	const checks = {
		failing_closure_propagates_nonzero: failingClosurePropagatesNonzero,
		closure_has_no_echo_swallow: closureHasNoEchoSwallow,
		replay_with_spaces_quotes_semicolon_pass: replayWithSpacesAndMetacharsPass,
		no_shell_injection_occurred: !existsSync(injectSentinel),
	};
	const passed = Object.values(checks).every(Boolean);
	const report = {
		runner: "root-build-sh-regression",
		failing_closure_exit_code: r1.status,
		tricky_work_replay_exit_code: r2.status,
		tricky_work_stderr: (r2.stderr || "").trim(),
		checks,
		passed,
	};
	writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
	console.log(JSON.stringify(report, null, 2));
	if (!passed) process.exit(1);
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}
