// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// The checks run_node.mjs and run_chromium.mjs share: the same code runs in
// Node and in the page, so both runtimes are held to the same conditions.

const num = (v) => (typeof v === "bigint" ? Number(v) : v);

export async function sha256Hex(bytes) {
	const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
	return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

// The index type of the module's memory: bit 2 of its limits flags marks a 64-bit memory.
export function memoryIndexType(bytes) {
	const buf = new Uint8Array(bytes);
	let p = 8;
	const leb = () => {
		let r = 0, s = 0, b;
		do { b = buf[p++]; r += (b & 0x7f) * 2 ** s; s += 7; } while (b & 0x80);
		return r;
	};
	while (p < buf.length) {
		const id = buf[p++], n = leb(), end = p + n;
		if (id === 5) { leb(); return buf[p] & 0x04 ? "i64" : "i32"; }
		p = end;
	}
	return "none";
}

async function instantiate(bytes, file) {
	const mod = await WebAssembly.compile(bytes);
	const imports = WebAssembly.Module.imports(mod);
	if (imports.length) throw new Error(`${file}: unexpected imports ${JSON.stringify(imports)}`);
	if (!WebAssembly.Module.exports(mod).some((e) => e.kind === "memory")) throw new Error(`${file}: no exported memory`);
	return (await WebAssembly.instantiate(mod, {})).exports;
}

// The four AArch64 cases: every allocation returned, no call to the two-argument free.
export async function runCases(bytes, file, wantMemory) {
	const ex = await instantiate(bytes, file);
	const failMask = num(ex.poc_run_all()) >>> 0;
	const log = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, num(ex.poc_log_ptr()), num(ex.poc_log_len())));
	const r = {
		file,
		sha256: await sha256Hex(bytes),
		memoryIndexType: memoryIndexType(bytes),
		// Lowering narrows the memory, not the exported signatures: pointers stay i64 at the boundary.
		pointerType: typeof ex.poc_log_ptr() === "bigint" ? "i64" : "i32",
		failMask: "0x" + failMask.toString(16),
		allocs: num(ex.poc_allocs()),
		liveBlocks: num(ex.poc_live_blocks()),
		kernelFreeCalls: num(ex.poc_kernel_free_calls()),
		passed: (log.match(/^PASS /gm) || []).length,
		log: log.trimEnd().split("\n"),
	};
	r.ok = failMask === 0 && r.liveBlocks === 0 && r.kernelFreeCalls === 0 && r.allocs > 0 && r.passed === 4 &&
		r.memoryIndexType === wantMemory;
	return r;
}

// A Rust panic in a fresh instance: poc_trigger_panic -> the shim's panic!() ->
// its panic handler -> armu_embedder_panic (C, _Noreturn) -> __builtin_trap.
// Run it in a worker: if the handler spun instead, only the worker would hang.
export async function panicProbe(bytes, file) {
	const ex = await instantiate(bytes, file);
	const before = num(ex.poc_panic_calls());
	const t0 = Date.now();
	try {
		ex.poc_trigger_panic();
		return { file, threw: false };
	} catch (e) {
		return {
			file, threw: true, ms: Date.now() - t0,
			runtimeError: e instanceof WebAssembly.RuntimeError,
			error: `${e?.name}: ${e?.message}`,
			panicCallsBefore: before, panicCalls: num(ex.poc_panic_calls()),
		};
	}
}

// The trap must be wasm's unreachable, reached once through armu_embedder_panic.
export function panicOk(r) {
	return r.threw === true && r.runtimeError === true && /unreachable/.test(r.error) &&
		r.panicCallsBefore === 0 && r.panicCalls === 1;
}
