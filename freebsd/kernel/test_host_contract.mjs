#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Focused verification of the delivered MIT-authored typed host contract
// (`host_contract.json` + `host_contract.mjs`) against:
//   1. Actual compiled `kernel32.wasm` binary sections, `initrd.tar`, `PIN.json`,
//      and all operational fields (version, profile, launch/preopen alias
//      distinction `initrd` vs `initrd.tar`, tested 256 MiB profile without
//      unmeasured min/max bounds, suspending flags, and canonical continuation
//      lifecycle semantics).
//   2. Live JSPI + i64 suspend/resume round-trip probe and strict separation
//      between engine capability verification and host service verification
//      (never falsely claiming unchecked WASI/host imports are verified).
//   3. Comprehensive fail-closed negative mutations (incl. every review case).
//   4. An actual FreeBSD/arm64 boot driven directly from `host_contract.json`
//      launch & preopen parameters, verifying the real `Kernel` host imports
//      satisfy `checkHostRuntimeCapabilities` (`all_requirements_verified: true`)
//      and observing the guest kernel actually open `"initrd"` via WASI
//      `path_open` before printing `uname -s`/`-m` and halting cleanly.

import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as evidence from "./evidence.mjs";
import {
	checkHostRuntimeCapabilities,
	HOST_CONTRACT_GUEST_INITRD_PATH,
	HOST_CONTRACT_INITRD_RIGHTS_BASE_DECIMAL,
	HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK,
	HOST_CONTRACT_INITRD_RIGHTS_BASE_NAMES,
	HOST_CONTRACT_INITRD_RIGHTS_INHERITING_DECIMAL,
	HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK,
	HOST_CONTRACT_PROFILE,
	HOST_CONTRACT_SCHEMA,
	HOST_CONTRACT_TESTED_MEMORY_MIB,
	HOST_CONTRACT_VERSION,
	inspectWasmBinaryInterface,
	verifyHostContractAgainstArtifacts,
} from "./host_contract.mjs";
import { evaluateReleaseGate } from "./release_gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const OUT = path.join(HERE, "out");
const bundleDir = path.resolve(process.argv[2] ?? path.join(OUT, "release-candidate"));
const outJson = path.join(OUT, "host_contract_test_result.json");
mkdirSync(OUT, { recursive: true });	// a new clone has none

const contractPath = path.join(bundleDir, "host_contract.json");
const wasmPath = path.join(bundleDir, "kernel32.wasm");
const initrdPath = path.join(bundleDir, "initrd.tar");
const pinPath = path.join(bundleDir, "PIN.json");

const contract = JSON.parse(readFileSync(contractPath, "utf8"));
const wasmBytes = readFileSync(wasmPath);
const initrdBytes = readFileSync(initrdPath);
const pin = JSON.parse(readFileSync(pinPath, "utf8"));

const clone = (o) => JSON.parse(JSON.stringify(o));

// 1. Positive verification on actual delivered bundle artifacts.
const liveCheck = verifyHostContractAgainstArtifacts({ contract, wasmBytes, initrdBytes, pin });
const binIface = inspectWasmBinaryInterface(wasmBytes);

// 2. Capability checks: engine-only (unverified host services) vs incomplete host vs JSPI-less engine.
const engineOnlyCaps = await checkHostRuntimeCapabilities(contract);
const noJspiCaps = await checkHostRuntimeCapabilities(contract, {
	runtime: {
		BigInt,
		WebAssembly: { Module: WebAssembly.Module, Instance: WebAssembly.Instance, Memory: WebAssembly.Memory },
	},
});
const incompleteHostImports = {
	env: { memory: new WebAssembly.Memory({ initial: 16 }) },
	unkernel: {
		wasm_driver_console_size: () => 0,
		wasm_switch_to: new WebAssembly.Suspending(async () => 0n),
	},
	wasi_snapshot_preview1: {
		// Deliberately omit path_open and supply non-Suspending poll_oneoff!
		poll_oneoff: () => 0,
	},
};
const incompleteHostCaps = await checkHostRuntimeCapabilities(contract, { hostImports: incompleteHostImports });

// 3. Fail-closed negative mutations (every binary AND operational contract field).
const badSwitchParam = clone(contract);
badSwitchParam.function_imports.find((f) => f.name === "wasm_switch_to").params[0] = "i32";
const negSwitchParam = verifyHostContractAgainstArtifacts({ contract: badSwitchParam, wasmBytes, initrdBytes, pin });

const badSwitchSuspending = clone(contract);
badSwitchSuspending.function_imports.find((f) => f.name === "wasm_switch_to").reference_js_jspi_suspending = false;
const negSwitchSuspending = verifyHostContractAgainstArtifacts({ contract: badSwitchSuspending, wasmBytes, initrdBytes, pin });

const badSwitchMaySuspend = clone(contract);
badSwitchMaySuspend.function_imports.find((f) => f.name === "wasm_switch_to").may_suspend = false;
const negSwitchMaySuspend = verifyHostContractAgainstArtifacts({ contract: badSwitchMaySuspend, wasmBytes, initrdBytes, pin });

const badStartPromising = clone(contract);
badStartPromising.continuation_semantics.reference_js_adapter.start_promising = false;
const negStartPromising = verifyHostContractAgainstArtifacts({ contract: badStartPromising, wasmBytes, initrdBytes, pin });

const badVersion = clone(contract);
badVersion.contract_version = "999.0.0";
const negVersion = verifyHostContractAgainstArtifacts({ contract: badVersion, wasmBytes, initrdBytes, pin });

const badProfile = clone(contract);
badProfile.profile = "wrong-profile";
const negProfile = verifyHostContractAgainstArtifacts({ contract: badProfile, wasmBytes, initrdBytes, pin });

const badCpus = clone(contract);
badCpus.launch_parameters.cpus = 64;
const negCpus = verifyHostContractAgainstArtifacts({ contract: badCpus, wasmBytes, initrdBytes, pin });

const badGuestOpenPath = clone(contract);
badGuestOpenPath.launch_parameters.initrd_preopen.guest_open_path = "wrong";
const negGuestOpenPath = verifyHostContractAgainstArtifacts({ contract: badGuestOpenPath, wasmBytes, initrdBytes, pin });

const badHostInitrdFile = clone(contract);
badHostInitrdFile.launch_parameters.initrd_preopen.host_artifact_file = "wrong.tar";
const negHostInitrdFile = verifyHostContractAgainstArtifacts({ contract: badHostInitrdFile, wasmBytes, initrdBytes, pin });

const badWasiRightsZero = clone(contract);
badWasiRightsZero.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_mask = "0x0";
badWasiRightsZero.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_decimal = 0;
const negWasiRightsZero = verifyHostContractAgainstArtifacts({ contract: badWasiRightsZero, wasmBytes, initrdBytes, pin });

const badWasiRightsInheriting = clone(contract);
badWasiRightsInheriting.launch_parameters.initrd_preopen.wasi_rights.fs_rights_inheriting_mask = "0x2";
badWasiRightsInheriting.launch_parameters.initrd_preopen.wasi_rights.fs_rights_inheriting_decimal = 2;
const negWasiRightsInheriting = verifyHostContractAgainstArtifacts({ contract: badWasiRightsInheriting, wasmBytes, initrdBytes, pin });

const badWasiRightsNames = clone(contract);
badWasiRightsNames.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_names = ["FD_READ"];
const negWasiRightsNames = verifyHostContractAgainstArtifacts({ contract: badWasiRightsNames, wasmBytes, initrdBytes, pin });

const badHostRootMapped = clone(contract);
badHostRootMapped.launch_parameters.initrd_preopen.host_os_root_mapped = true;
const negHostRootMapped = verifyHostContractAgainstArtifacts({ contract: badHostRootMapped, wasmBytes, initrdBytes, pin });

const badBackingModel = clone(contract);
badBackingModel.launch_parameters.initrd_preopen.backing_model = "host_os_root";
const negBackingModel = verifyHostContractAgainstArtifacts({ contract: badBackingModel, wasmBytes, initrdBytes, pin });

const badUnmeasuredBounds = clone(contract);
badUnmeasuredBounds.launch_parameters.memory_mib.min = 128;
const negUnmeasuredBounds = verifyHostContractAgainstArtifacts({ contract: badUnmeasuredBounds, wasmBytes, initrdBytes, pin });

const badPrevDead = clone(contract);
badPrevDead.continuation_semantics.prev_dead_disposal = false;
const negPrevDead = verifyHostContractAgainstArtifacts({ contract: badPrevDead, wasmBytes, initrdBytes, pin });

const badProcExitResume = clone(contract);
badProcExitResume.continuation_semantics.proc_exit_prevents_resumption = false;
const negProcExitResume = verifyHostContractAgainstArtifacts({ contract: badProcExitResume, wasmBytes, initrdBytes, pin });

const badNamedSwitchParam = clone(contract);
badNamedSwitchParam.continuation_semantics.switch_parameters[3].name = "wrong_flag";
const negNamedSwitchParam = verifyHostContractAgainstArtifacts({ contract: badNamedSwitchParam, wasmBytes, initrdBytes, pin });

const badExportGlobal = clone(contract);
badExportGlobal.exports.find((e) => e.name === "wasm_host_irqs").mutable = true;
const negExportGlobal = verifyHostContractAgainstArtifacts({ contract: badExportGlobal, wasmBytes, initrdBytes, pin });

const badMem64 = clone(contract);
badMem64.memory_model.address_type = "memory64";
badMem64.memory_model.memory64 = true;
const negMem64 = verifyHostContractAgainstArtifacts({ contract: badMem64, wasmBytes, initrdBytes, pin });

const badShared = clone(contract);
badShared.memory_model.shared = true;
const negShared = verifyHostContractAgainstArtifacts({ contract: badShared, wasmBytes, initrdBytes, pin });

const extraImport = clone(contract);
extraImport.function_imports.push({ module: "env", name: "extra_fn", params: [], results: [], may_suspend: false, reference_js_jspi_suspending: false });
const negExtraImport = verifyHostContractAgainstArtifacts({ contract: extraImport, wasmBytes, initrdBytes, pin });

const missingImport = clone(contract);
missingImport.function_imports = missingImport.function_imports.filter((f) => f.name !== "sched_yield");
const negMissingImport = verifyHostContractAgainstArtifacts({ contract: missingImport, wasmBytes, initrdBytes, pin });

const badKernelDigest = clone(contract);
badKernelDigest.artifacts.kernel.sha256 = "0".repeat(64);
const negKernelDigest = verifyHostContractAgainstArtifacts({ contract: badKernelDigest, wasmBytes, initrdBytes, pin });

const badInitrdDigest = clone(contract);
badInitrdDigest.artifacts.initrd.sha256 = "1".repeat(64);
const negInitrdDigest = verifyHostContractAgainstArtifacts({ contract: badInitrdDigest, wasmBytes, initrdBytes, pin });

const badLicense = clone(contract);
badLicense.license = "GPL-2.0-only";
const negLicense = verifyHostContractAgainstArtifacts({ contract: badLicense, wasmBytes, initrdBytes, pin });

// Host Contract v2 block_devices negatives (errno, block.ts pin, storage isolation, persistence_default, struct offset).
const badBlkErrno = clone(contract);
badBlkErrno.block_devices.linux_errno_convention.EOPNOTSUPP = 45;
const negBlkErrno = verifyHostContractAgainstArtifacts({ contract: badBlkErrno, wasmBytes, initrdBytes, pin });

const badBlkPin = clone(contract);
badBlkPin.block_devices.reference_host_implementation.sha256 = "0".repeat(64);
const negBlkPin = verifyHostContractAgainstArtifacts({ contract: badBlkPin, wasmBytes, initrdBytes, pin });

const badBlkStore = clone(contract);
badBlkStore.block_devices.storage_isolation.browser_idb_store = "kwdisk:kwdata-v1";
const negBlkStore = verifyHostContractAgainstArtifacts({ contract: badBlkStore, wasmBytes, initrdBytes, pin });

const badBlkDefault = clone(contract);
badBlkDefault.block_devices.persistence_default = true;
const negBlkDefault = verifyHostContractAgainstArtifacts({ contract: badBlkDefault, wasmBytes, initrdBytes, pin });

const badBlkOffset = clone(contract);
badBlkOffset.block_devices.struct_layouts.wasm_blk_req_header.fields[5].offset = 30;
const negBlkOffset = verifyHostContractAgainstArtifacts({ contract: badBlkOffset, wasmBytes, initrdBytes, pin });

// Host Contract v4 full-sync negatives (wrong irq_bit, a report that may suspend).
const badSyncIrq = clone(contract);
badSyncIrq.full_sync.irq_bit = 5;
const negSyncIrq = verifyHostContractAgainstArtifacts({ contract: badSyncIrq, wasmBytes, initrdBytes, pin });
const badSyncSuspend = clone(contract);
badSyncSuspend.function_imports.find((f) => f.name === "wasm_sync_end").may_suspend = true;
const negSyncSuspend = verifyHostContractAgainstArtifacts({ contract: badSyncSuspend, wasmBytes, initrdBytes, pin });

// Host Contract v3 network negatives (network_default=true, wrong irq_bit).
const badNetDefault = clone(contract);
badNetDefault.network.network_default = true;
const negNetDefault = verifyHostContractAgainstArtifacts({ contract: badNetDefault, wasmBytes, initrdBytes, pin });

const badNetIrq = clone(contract);
badNetIrq.network.irq_bit = 9;
const negNetIrq = verifyHostContractAgainstArtifacts({ contract: badNetIrq, wasmBytes, initrdBytes, pin });

// 4. Bundle gate negatives: injecting GPL-headered HOST_ABI.md, tampering host_contract.json,
//    OR attempting to reuse the prior 74c2fc1f kernel gate report for the new 73869b6d kernel MUST fail closed!
const tmpDir = mkdtempSync(path.join(os.tmpdir(), "fbsd-hc-test-"));
/** The old kernel and its report, kept in vendor/ only. */
const OLD_KERNEL = existsSync(evidence.OLD.kernel) && existsSync(evidence.OLD.kernelGate);
let negHostAbiDocRejected = false;
let negBundleContractTamperRejected = false;
let negStaleKernelGateRejected = false;
try {
	const kernelGateDir = evidence.KERNEL_GATE;
	const priorControlKernelGateDir = evidence.OLD.kernelGate;
	const rootClosureDir = evidence.MINIMAL_CLOSURE;
	const nshGateDir = evidence.NSH_GATE;

	const gplDocBundle = path.join(tmpDir, "bundle_host_abi_md");
	cpSync(bundleDir, gplDocBundle, { recursive: true });
	writeFileSync(path.join(gplDocBundle, "HOST_ABI.md"), "# forbidden gpl doc\n");
	const gplDocGate = evaluateReleaseGate({ bundleDir: gplDocBundle, kernelGateDir, rootClosureDir, nshGateDir });
	negHostAbiDocRejected = gplDocGate.gates.bundle_allowlist_and_hygiene.status === "rejected" &&
		gplDocGate.gates.bundle_allowlist_and_hygiene.errors.some((e) => e.includes("HOST_ABI.md"));

	const tamperBundle = path.join(tmpDir, "bundle_tamper_hc");
	cpSync(bundleDir, tamperBundle, { recursive: true });
	writeFileSync(path.join(tamperBundle, "host_contract.json"), JSON.stringify(badSwitchSuspending, null, 2) + "\n");
	const tamperGate = evaluateReleaseGate({ bundleDir: tamperBundle, kernelGateDir, rootClosureDir, nshGateDir });
	negBundleContractTamperRejected = tamperGate.gates.host_closure_and_wasm_policy.status === "rejected" &&
		tamperGate.gates.host_closure_and_wasm_policy.errors.some((e) => e.includes("wasm_switch_to"));

	const staleKernelGate = OLD_KERNEL && evaluateReleaseGate({ bundleDir, kernelGateDir: priorControlKernelGateDir, rootClosureDir, nshGateDir });
	negStaleKernelGateRejected = !OLD_KERNEL || staleKernelGate.gates.independent_kernel_gate.status === "rejected" &&
		staleKernelGate.release_approved === false;
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}

// 5. Actual end-to-end strict WASI preview 1 rights-enforcing boots driven directly
//    from delivered `host_contract.json`:
//    - Enforces WASI_ENOTCAPABLE (76) on fd_filestat_get (bit 21) and fd_read (bit 1),
//      AND enforces minimal rights ONLY (rejects inheriting != 0 or any extra rights bits
//      beyond 0x200002).
//    - Positive: new candidate `73869b6d...` requests exact `0x200002`/`0x0`, passes
//      capability verification, prints `HC_UNAME=FreeBSD/arm64`, and halts cleanly.
//    - Negative 1: preserved control kernel `74c2fc1f...` (which passed rights_base=0)
//      is denied `fd_filestat_get` with `ENOTCAPABLE (76)` and drops to `mountroot>`.
//    - Negative 2: simulated omitted-rights (`0n`) on `73869b6d...` is denied
//      `fd_filestat_get` (76) and drops to `mountroot>`.
//    - Negative 3: simulated stat-only (`1n << 21n`, missing `FD_READ`) on `73869b6d...`
//      passes `fd_filestat_get` then is denied `fd_read` (76) and drops to `mountroot>`.
const { Kernel } = await import(path.join(bundleDir, "js", "core", "kernel.ts"));
const lp = contract.launch_parameters;
const contractKernelBytes = readFileSync(path.join(bundleDir, contract.artifacts.kernel.file));
const contractInitrdBytes = readFileSync(path.join(bundleDir, lp.initrd_preopen.host_artifact_file));
const priorControlKernelPath = evidence.OLD.kernel;
const priorControlKernelBytes = OLD_KERNEL && readFileSync(priorControlKernelPath);

const WASI_ENOTCAPABLE = 76;
const WASI_RIGHT_FD_READ = 1n << 1n;
const WASI_RIGHT_FD_WRITE = 1n << 6n;
const WASI_RIGHT_FD_FILESTAT_GET = 1n << 21n;
const WASI_RIGHTS_MINIMAL_INITRD = WASI_RIGHT_FD_READ | WASI_RIGHT_FD_FILESTAT_GET;

async function runStrictWasiBoot({
	wasmBuf,
	initrdBuf,
	checkCapabilities = false,
	forceGrantedRights = null,
	injectRequestedBaseRights = null,
	injectRequestedInheritingRights = null,
	stopOnMountroot = false,
	timeoutMs = 30000,
}) {
	let hostCapCheck = null;
	const observedOpens = [];
	const deniedOps = [];
	const fdRights = new Map();

	const origInstantiate = WebAssembly.instantiate;
	WebAssembly.instantiate = async function (modOrBytes, imports) {
		if (imports?.wasi_snapshot_preview1 && imports?.unkernel && imports?.env?.memory) {
			if (checkCapabilities) {
				hostCapCheck = await checkHostRuntimeCapabilities(contract, { hostImports: imports });
			}
			const mem = imports.env.memory;
			const wasi = imports.wasi_snapshot_preview1;
			const origPathOpen = wasi.path_open;
			const origFdFilestatGet = wasi.fd_filestat_get;
			const origFdRead = wasi.fd_read;
			const origFdClose = wasi.fd_close;

			wasi.path_open = function (dirfd, dirflags, pathPtr, pathLen, oflags, rightsBase, rightsInheriting, fdflags, openedFdPtr) {
				const guestPath = new TextDecoder().decode(new Uint8Array(mem.buffer, pathPtr, pathLen));
				const rb = injectRequestedBaseRights !== null ? injectRequestedBaseRights : BigInt(rightsBase);
				const ri = injectRequestedInheritingRights !== null ? injectRequestedInheritingRights : BigInt(rightsInheriting);
				const rec = {
					path: guestPath,
					rights_base_hex: `0x${rb.toString(16)}`,
					rights_base_decimal: Number(rb),
					rights_inheriting_hex: `0x${ri.toString(16)}`,
					rights_inheriting_decimal: Number(ri),
					fd: null,
					errno: null,
				};
				if (guestPath === HOST_CONTRACT_GUEST_INITRD_PATH && (ri !== 0n || (rb & ~WASI_RIGHTS_MINIMAL_INITRD) !== 0n)) {
					rec.errno = WASI_ENOTCAPABLE;
					observedOpens.push(rec);
					deniedOps.push({ op: "path_open", path: guestPath, errno: WASI_ENOTCAPABLE, reason: "excess_or_inheriting_rights" });
					return WASI_ENOTCAPABLE;
				}
				const rc = origPathOpen.call(this, dirfd, dirflags, pathPtr, pathLen, oflags, rightsBase, rightsInheriting, fdflags, openedFdPtr);
				rec.errno = rc;
				if (rc === 0) {
					const fd = new DataView(mem.buffer).getUint32(openedFdPtr, true);
					rec.fd = fd;
					if (guestPath === HOST_CONTRACT_GUEST_INITRD_PATH) {
						fdRights.set(fd, forceGrantedRights !== null ? forceGrantedRights : (rb & WASI_RIGHTS_MINIMAL_INITRD));
					}
				}
				observedOpens.push(rec);
				return rc;
			};

			wasi.fd_filestat_get = function (fd, bufPtr) {
				if (fdRights.has(fd) && (fdRights.get(fd) & WASI_RIGHT_FD_FILESTAT_GET) === 0n) {
					deniedOps.push({ op: "fd_filestat_get", fd, errno: WASI_ENOTCAPABLE, missing_right: "FD_FILESTAT_GET" });
					return WASI_ENOTCAPABLE;
				}
				return origFdFilestatGet.call(this, fd, bufPtr);
			};

			wasi.fd_read = function (fd, iovsPtr, iovsLen, nreadPtr) {
				if (fdRights.has(fd) && (fdRights.get(fd) & WASI_RIGHT_FD_READ) === 0n) {
					deniedOps.push({ op: "fd_read", fd, errno: WASI_ENOTCAPABLE, missing_right: "FD_READ" });
					return WASI_ENOTCAPABLE;
				}
				return origFdRead.call(this, fd, iovsPtr, iovsLen, nreadPtr);
			};

			wasi.fd_close = function (fd) {
				fdRights.delete(fd);
				return origFdClose.call(this, fd);
			};
		}
		return origInstantiate.call(this, modOrBytes, imports);
	};

	let out = "";
	let sentNl = false;
	let sentCmd = false;
	let hitMountroot = false;
	let exitInfo = null;
	const dec = new TextDecoder();
	const enc = new TextEncoder();
	const t0 = performance.now();
	try {
		const k = new Kernel({
			module: new WebAssembly.Module(wasmBuf),
			memoryMiB: lp.memory_mib.tested_profile,
			cmdline: lp.cmdline,
			initrd: new Uint8Array(initrdBuf),
			cpus: lp.cpus,
			jit: lp.jit,
			write: (chunk) => {
				out += dec.decode(chunk, { stream: true });
				if (stopOnMountroot && !hitMountroot && /mountroot>/.test(out)) {
					hitMountroot = true;
					setTimeout(() => k.stop({ reason: "mountroot_expected_denial" }), 20);
					return;
				}
				if (!stopOnMountroot && !sentNl && /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out)) {
					sentNl = true;
					setTimeout(() => k.sendInput(enc.encode("\n")), 50);
				} else if (!stopOnMountroot && sentNl && !sentCmd && /(?:^|\n)# (?=$|\r|\n|\[)/.test(out)) {
					sentCmd = true;
					setTimeout(() => k.sendInput(enc.encode('printf "HC_UNAME=%s/%s\\n" "$(/usr/bin/uname -s)" "$(/usr/bin/uname -m)"; trap "" TERM; kill -TERM -1; wait; kill -USR2 1\n')), 50);
				}
			},
			log: () => {},
		});
		const timer = setTimeout(() => k.stop({ reason: "timeout" }), timeoutMs);
		exitInfo = await k.boot();
		clearTimeout(timer);
	} finally {
		WebAssembly.instantiate = origInstantiate;
	}
	return {
		elapsed_ms: Math.round(performance.now() - t0),
		exit: exitInfo ? { kind: exitInfo.kind, code: exitInfo.code, reason: exitInfo.reason } : null,
		host_capabilities: hostCapCheck,
		observed_opens: observedOpens,
		denied_ops: deniedOps,
		sent_nl: sentNl,
		sent_cmd: sentCmd,
		hit_mountroot: /mountroot>/.test(out),
		reached_shell_prompt: /Enter full pathname of shell or RETURN for \/bin\/sh:/.test(out),
		has_uname: /^HC_UNAME=FreeBSD\/arm64\r?$/m.test(out),
		console_tail: out.slice(-800),
	};
}

const strictPosBoot = await runStrictWasiBoot({
	wasmBuf: contractKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: true,
	stopOnMountroot: false,
	timeoutMs: 30000,
});
const strictNegControlKernel = OLD_KERNEL && await runStrictWasiBoot({
	wasmBuf: priorControlKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: false,
	stopOnMountroot: true,
	timeoutMs: 20000,
});
const strictNegOmittedAllRights = await runStrictWasiBoot({
	wasmBuf: contractKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: false,
	forceGrantedRights: 0n,
	stopOnMountroot: true,
	timeoutMs: 20000,
});
const strictNegOmittedReadRight = await runStrictWasiBoot({
	wasmBuf: contractKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: false,
	forceGrantedRights: WASI_RIGHT_FD_FILESTAT_GET,
	stopOnMountroot: true,
	timeoutMs: 20000,
});
const strictNegExcessWriteRight = await runStrictWasiBoot({
	wasmBuf: contractKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: false,
	injectRequestedBaseRights: WASI_RIGHTS_MINIMAL_INITRD | WASI_RIGHT_FD_WRITE,
	stopOnMountroot: true,
	timeoutMs: 20000,
});
const strictNegNonzeroInheritingRight = await runStrictWasiBoot({
	wasmBuf: contractKernelBytes,
	initrdBuf: contractInitrdBytes,
	checkCapabilities: false,
	injectRequestedInheritingRights: WASI_RIGHT_FD_READ,
	stopOnMountroot: true,
	timeoutMs: 20000,
});

const liveHostServicesCapCheck = strictPosBoot.host_capabilities;
const observedGuestOpenPaths = strictPosBoot.observed_opens.map((o) => o.path);
const bootElapsedMs = strictPosBoot.elapsed_ms;
const bootExit = strictPosBoot.exit;
const strictInitrdOpens = strictPosBoot.observed_opens.filter((o) => o.path === HOST_CONTRACT_GUEST_INITRD_PATH);

const checks = {
	schema_version_profile_and_mit_valid: contract.schema === HOST_CONTRACT_SCHEMA && contract.contract_version === HOST_CONTRACT_VERSION && contract.profile === HOST_CONTRACT_PROFILE && contract.license === "MIT",
	actual_wasm_binary_matches_contract: liveCheck.valid === true && liveCheck.function_import_count === 25 && liveCheck.export_count === 5,
	v2_block_contract_negatives_rejected: !negBlkErrno.valid && !negBlkPin.valid && !negBlkStore.valid && !negBlkDefault.valid && !negBlkOffset.valid,
	memory32_non_shared_and_tested_256_profile_only: binIface.memories.length === 1 && binIface.memories[0].address_type === "memory32" && binIface.memories[0].shared === false && contract.launch_parameters.memory_mib.tested_profile === HOST_CONTRACT_TESTED_MEMORY_MIB && !("min" in contract.launch_parameters.memory_mib) && !("max" in contract.launch_parameters.memory_mib),
	initrd_guest_alias_vs_host_file_and_minimal_wasi_rights_explicit:
		contract.launch_parameters.initrd_preopen.preopen_dir === "/" &&
		contract.launch_parameters.initrd_preopen.host_os_root_mapped === false &&
		contract.launch_parameters.initrd_preopen.backing_model === "isolated_readonly_dir_or_virtual_single_file_mount" &&
		contract.launch_parameters.initrd_preopen.guest_open_path === HOST_CONTRACT_GUEST_INITRD_PATH &&
		contract.launch_parameters.initrd_preopen.host_artifact_file === "initrd.tar" &&
		JSON.stringify(contract.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_names) === JSON.stringify(HOST_CONTRACT_INITRD_RIGHTS_BASE_NAMES) &&
		contract.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_mask === HOST_CONTRACT_INITRD_RIGHTS_BASE_MASK &&
		contract.launch_parameters.initrd_preopen.wasi_rights.fs_rights_base_decimal === HOST_CONTRACT_INITRD_RIGHTS_BASE_DECIMAL &&
		contract.launch_parameters.initrd_preopen.wasi_rights.fs_rights_inheriting_mask === HOST_CONTRACT_INITRD_RIGHTS_INHERITING_MASK &&
		contract.launch_parameters.initrd_preopen.wasi_rights.fs_rights_inheriting_decimal === HOST_CONTRACT_INITRD_RIGHTS_INHERITING_DECIMAL &&
		contract.launch_parameters.initrd_preopen.wasi_rights.enforces_minimal_rights_only === true,
	continuation_lifecycle_and_generic_vs_js_adapter_explicit: contract.continuation_semantics.mechanism === "stackful_suspend_resume_or_jspi" && contract.continuation_semantics.prev_dead_disposal === true && contract.continuation_semantics.proc_exit_prevents_resumption === true && contract.continuation_semantics.suspending_imports.length === 4,
	engine_only_probe_distinguishes_unverified_host_services: engineOnlyCaps.engine_supported === true && engineOnlyCaps.jspi_roundtrip_ok === true && engineOnlyCaps.host_services_status === "unverified_not_supplied" && engineOnlyCaps.all_requirements_verified === false && engineOnlyCaps.unverified_capabilities.includes("wasi_preview1_subset"),
	neg_incomplete_host_imports_rejected: incompleteHostCaps.host_services_status === "failed" && incompleteHostCaps.host_services_verified === false && incompleteHostCaps.all_requirements_verified === false && incompleteHostCaps.host_services_missing.some((m) => m.includes("path_open")) && incompleteHostCaps.host_services_missing.some((m) => m.includes("poll_oneoff")),
	neg_jspi_less_engine_rejected: noJspiCaps.engine_supported === false && noJspiCaps.jspi_roundtrip_ok === false && noJspiCaps.engine_missing.some((m) => m.includes("jspi_roundtrip")),
	neg_switch_param_and_suspending_flags_rejected: !negSwitchParam.valid && !negSwitchSuspending.valid && !negSwitchMaySuspend.valid,
	neg_start_promising_and_lifecycle_mutations_rejected: !negStartPromising.valid && !negPrevDead.valid && !negProcExitResume.valid && !negNamedSwitchParam.valid,
	neg_unsupported_version_profile_and_cpus_rejected: !negVersion.valid && !negProfile.valid && !negCpus.valid,
	neg_wrong_preopen_paths_wasi_rights_and_unmeasured_bounds_rejected: !negGuestOpenPath.valid && !negHostInitrdFile.valid && !negUnmeasuredBounds.valid && !negWasiRightsZero.valid && !negWasiRightsInheriting.valid && !negWasiRightsNames.valid && !negHostRootMapped.valid && !negBackingModel.valid,
	neg_export_global_memory64_and_shared_rejected: !negExportGlobal.valid && !negMem64.valid && !negShared.valid,
	neg_extra_missing_imports_digests_and_gpl_license_rejected: !negExtraImport.valid && !negMissingImport.valid && !negKernelDigest.valid && !negInitrdDigest.valid && !negLicense.valid,
	neg_gpl_host_abi_md_tampered_contract_and_stale_kernel_gate_rejected: negHostAbiDocRejected && negBundleContractTamperRejected && negStaleKernelGateRejected,
	strict_wasi_positive_boot_minimal_rights_pass:
		liveHostServicesCapCheck?.all_requirements_verified === true &&
		strictInitrdOpens.length >= 2 &&
		strictInitrdOpens.every((o) => o.rights_base_hex === "0x200002" && o.rights_inheriting_hex === "0x0" && o.errno === 0) &&
		strictPosBoot.denied_ops.length === 0 &&
		strictPosBoot.has_uname === true &&
		strictPosBoot.exit?.kind === "halt" &&
		strictPosBoot.exit?.code === 0,
	strict_wasi_neg_prior_control_74c2_denied_enotcapable: !OLD_KERNEL ||
		strictNegControlKernel.observed_opens.some((o) => o.path === HOST_CONTRACT_GUEST_INITRD_PATH && o.rights_base_hex === "0x0") &&
		strictNegControlKernel.denied_ops.some((d) => d.op === "fd_filestat_get" && d.errno === WASI_ENOTCAPABLE) &&
		strictNegControlKernel.hit_mountroot === true &&
		strictNegControlKernel.reached_shell_prompt === false,
	strict_wasi_neg_omitted_all_rights_refused:
		strictNegOmittedAllRights.denied_ops.some((d) => d.op === "fd_filestat_get" && d.errno === WASI_ENOTCAPABLE) &&
		strictNegOmittedAllRights.hit_mountroot === true &&
		strictNegOmittedAllRights.reached_shell_prompt === false,
	strict_wasi_neg_omitted_read_right_refused:
		!strictNegOmittedReadRight.denied_ops.some((d) => d.op === "fd_filestat_get") &&
		strictNegOmittedReadRight.denied_ops.some((d) => d.op === "fd_read" && d.errno === WASI_ENOTCAPABLE) &&
		strictNegOmittedReadRight.hit_mountroot === true &&
		strictNegOmittedReadRight.reached_shell_prompt === false,
	strict_wasi_neg_excess_write_right_refused_at_path_open:
		strictNegExcessWriteRight.denied_ops.some((d) => d.op === "path_open" && d.errno === WASI_ENOTCAPABLE && d.reason === "excess_or_inheriting_rights") &&
		strictNegExcessWriteRight.hit_mountroot === true &&
		strictNegExcessWriteRight.reached_shell_prompt === false,
	strict_wasi_neg_nonzero_inheriting_refused_at_path_open:
		strictNegNonzeroInheritingRight.denied_ops.some((d) => d.op === "path_open" && d.errno === WASI_ENOTCAPABLE && d.reason === "excess_or_inheriting_rights") &&
		strictNegNonzeroInheritingRight.hit_mountroot === true &&
		strictNegNonzeroInheritingRight.reached_shell_prompt === false,
	neg_v4_full_sync_irq_and_suspend_rejected: !negSyncIrq.valid && !negSyncSuspend.valid,
	neg_v3_network_default_and_irq_rejected:
		!negNetDefault.valid && !negNetIrq.valid &&
		negNetDefault.errors.some((e) => e.includes("network contract differs")) &&
		negNetIrq.errors.some((e) => e.includes("network contract differs")),
};
const passed = Object.values(checks).every(Boolean);

const report = {
	runner: "delivered-mit-host-contract-verification",
	node_version: process.version,
	bundle_dir: bundleDir,
	contract_schema: contract.schema,
	contract_version: contract.contract_version,
	contract_profile: contract.profile,
	contract_license: contract.license,
	kernel32_sha256: contract.artifacts.kernel.sha256,
	initrd_sha256: contract.artifacts.initrd.sha256,
	function_import_count: liveCheck.function_import_count,
	export_count: liveCheck.export_count,
	memory_model: liveCheck.memory_model,
	engine_only_capabilities: engineOnlyCaps,
	live_boot_host_capabilities: liveHostServicesCapCheck,
	observed_guest_open_paths: observedGuestOpenPaths,
	strict_wasi_positive: {
		elapsed_ms: bootElapsedMs,
		exit: bootExit,
		cmdline: lp.cmdline,
		sent_nl: strictPosBoot.sent_nl,
		sent_cmd: strictPosBoot.sent_cmd,
		hit_mountroot: strictPosBoot.hit_mountroot,
		reached_shell_prompt: strictPosBoot.reached_shell_prompt,
		observed_opens: strictPosBoot.observed_opens,
		denied_ops: strictPosBoot.denied_ops,
		has_uname: strictPosBoot.has_uname,
		console_tail: strictPosBoot.has_uname ? undefined : strictPosBoot.console_tail,
	},
	strict_wasi_neg_prior_control_74c2: !OLD_KERNEL ? "skipped: the old kernel is not here" : {
		control_kernel32: priorControlKernelPath,
		elapsed_ms: strictNegControlKernel.elapsed_ms,
		exit: strictNegControlKernel.exit,
		observed_opens: strictNegControlKernel.observed_opens,
		denied_ops: strictNegControlKernel.denied_ops,
		hit_mountroot: strictNegControlKernel.hit_mountroot,
		reached_shell_prompt: strictNegControlKernel.reached_shell_prompt,
	},
	strict_wasi_neg_omitted_all_rights: {
		elapsed_ms: strictNegOmittedAllRights.elapsed_ms,
		exit: strictNegOmittedAllRights.exit,
		denied_ops: strictNegOmittedAllRights.denied_ops,
		hit_mountroot: strictNegOmittedAllRights.hit_mountroot,
		reached_shell_prompt: strictNegOmittedAllRights.reached_shell_prompt,
	},
	strict_wasi_neg_omitted_read_right: {
		elapsed_ms: strictNegOmittedReadRight.elapsed_ms,
		exit: strictNegOmittedReadRight.exit,
		denied_ops: strictNegOmittedReadRight.denied_ops,
		hit_mountroot: strictNegOmittedReadRight.hit_mountroot,
		reached_shell_prompt: strictNegOmittedReadRight.reached_shell_prompt,
	},
	strict_wasi_neg_excess_write_right: {
		elapsed_ms: strictNegExcessWriteRight.elapsed_ms,
		exit: strictNegExcessWriteRight.exit,
		denied_ops: strictNegExcessWriteRight.denied_ops,
		hit_mountroot: strictNegExcessWriteRight.hit_mountroot,
		reached_shell_prompt: strictNegExcessWriteRight.reached_shell_prompt,
	},
	strict_wasi_neg_nonzero_inheriting_right: {
		elapsed_ms: strictNegNonzeroInheritingRight.elapsed_ms,
		exit: strictNegNonzeroInheritingRight.exit,
		denied_ops: strictNegNonzeroInheritingRight.denied_ops,
		hit_mountroot: strictNegNonzeroInheritingRight.hit_mountroot,
		reached_shell_prompt: strictNegNonzeroInheritingRight.reached_shell_prompt,
	},
	checks,
	passed,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
if (!passed) process.exit(1);
