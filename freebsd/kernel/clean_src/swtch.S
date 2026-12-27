/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room WebAssembly task-switch glue for FreeBSD/Wasm (First Runnable
 * Slice). Written directly from the MIT host contract (js/core/kernel.ts:
 * unkernel.wasm_switch_to and exported ret_from_fork) and the BSD kernel
 * interface (sys/wasm/wasm/machdep.c and sys/wasm/wasm/genassym.c).
 *
 * Each thread owns a JSPI-suspended WebAssembly value stack held by the host
 * and a FreeBSD linear-memory kernel stack. Around each call to
 * unkernel.wasm_switch_to, the linear __stack_pointer global is saved in a
 * WebAssembly local (which JSPI preserves per suspended stack) and restored
 * upon resumption. A brand-new thread enters at ret_from_fork(prev, next) on
 * a fresh JSPI stack, initializes __stack_pointer from next->td_frame (the
 * 16-byte-aligned top of its allocated kernel stack below its trapframe),
 * and transfers control to wasm_thread_start(prev, next).
 */

#include "assym.inc"

	.globaltype __stack_pointer, i64

	.import_module wasm_switch_to, unkernel
	.import_name wasm_switch_to, wasm_switch_to
	.functype wasm_switch_to (i64, i64, i32, i32) -> (i64)

	.functype wasm_thread_start (i64, i64) -> ()

	.section .text.wasm_arch_switch,"",@
	.globl wasm_arch_switch
	.type wasm_arch_switch,@function
wasm_arch_switch:
	.functype wasm_arch_switch (i64, i64, i32, i32) -> (i64)
	.local i64, i64
	global.get __stack_pointer
	local.set 4
	local.get 0
	local.get 1
	local.get 2
	local.get 3
	call wasm_switch_to
	local.set 5
	local.get 4
	global.set __stack_pointer
	local.get 5
	end_function

	.section .text.ret_from_fork,"",@
	.globl ret_from_fork
	.type ret_from_fork,@function
ret_from_fork:
	.functype ret_from_fork (i64, i64) -> ()
	local.get 1
	i64.load TD_FRAME
	global.set __stack_pointer
	local.get 0
	local.get 1
	call wasm_thread_start
	unreachable
	end_function
