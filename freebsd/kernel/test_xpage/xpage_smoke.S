/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Tiny FreeBSD/arm64 static EL0 cross-page fault smoke test (no libc).
 * Exercises the Codex-reviewed armuser cross-page fault case end-to-end on
 * the real FreeBSD/Wasm kernel:
 *   1. mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)
 *   2. Touch ONLY page 0 (base + 0) so page 0 is mapped in pmap + armuser
 *      while page 1 (base + 4096) is still unmapped/lazy.
 *   3. Perform an unaligned 8-byte store & load at base + 4092 (crossing
 *      from mapped page 0 into unmapped page 1). Verifies lazy map succeeds
 *      and reads back exact 0x1122334455667788 without looping.
 *   4. mprotect(base + 4096, 4096, PROT_NONE) so page 0 stays RW while
 *      page 1 is denied.
 *   5. fork() a child that performs an unaligned 8-byte load at base + 4092
 *      crossing into PROT_NONE page 1. Verifies wait4() observes SIGSEGV (11)
 *      without infinite fault loop.
 *   6. Prints "xpage-smoke: lazy-map=ok denied-second-page=SIGSEGV\n" to
 *      /dev/console and calls reboot(RB_HALT | RB_POWEROFF).
 */

#define SYS_exit	1
#define SYS_fork	2
#define SYS_write	4
#define SYS_wait4	7
#define SYS_reboot	55
#define SYS_mprotect	74
#define SYS_mmap	477
#define SYS_openat	499

#define AT_FDCWD	-100
#define O_WRONLY	0x0001
#define PROT_NONE	0x0
#define PROT_RW		0x3
#define MAP_PRIV_ANON	0x1002
#define SIGSEGV		11
#define RB_HALT		0x0008
#define RB_POWEROFF	0x4000

	.section .note.tag, "a"
	.p2align 2
	.long	8, 4, 1
	.asciz	"FreeBSD"
	.long	1502000

	.section .rodata
console: .asciz "/dev/console"
ok_msg:	.ascii	"xpage-smoke: lazy-map=ok denied-second-page=SIGSEGV\n"
ok_end:

	.text
	.globl	_start
	.type	_start, %function
_start:
	/* Open /dev/console */
	mov	x0, #AT_FDCWD
	adrp	x1, console
	add	x1, x1, :lo12:console
	mov	x2, #O_WRONLY
	mov	x3, #0
	mov	x8, #SYS_openat
	svc	#0
	b.cs	fail_open
	mov	x19, x0			/* x19 = console fd */

	/* mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0) */
	mov	x0, #0
	mov	x1, #8192
	mov	x2, #PROT_RW
	mov	x3, #MAP_PRIV_ANON
	mov	x4, #-1
	mov	x5, #0
	mov	x8, #SYS_mmap
	svc	#0
	b.cs	fail_mmap
	mov	x20, x0			/* x20 = base of 2-page mapping */

	/* Touch ONLY page 0 so page 0 is in pmap + armuser, page 1 is lazy. */
	mov	x9, #0x42
	str	x9, [x20]

	/* Build 64-bit magic 0x1122334455667788 in x10. */
	movz	x10, #0x7788
	movk	x10, #0x5566, lsl #16
	movk	x10, #0x3344, lsl #32
	movk	x10, #0x1122, lsl #48

	/* Unaligned 8-byte cross-page store + load at [base + 4092]. */
	add	x21, x20, #4092
	str	x10, [x21]
	ldr	x11, [x21]
	cmp	x10, x11
	b.ne	fail_xval

	/* Protect page 1 as PROT_NONE; page 0 stays RW. */
	add	x0, x20, #4096
	mov	x1, #4096
	mov	x2, #PROT_NONE
	mov	x8, #SYS_mprotect
	svc	#0
	b.cs	fail_mprot

	/* Re-touch page 0 to ensure page 0 is present in armuser soft TLB. */
	ldr	x9, [x20]

	/* fork() child to exercise cross-page read into denied page 1. */
	mov	x8, #SYS_fork
	svc	#0
	b.cs	fail_fork
	cbz	x0, child_run
	mov	x22, x0			/* x22 = child pid */

	/* Parent: wait4(child_pid, &status_on_stack, 0, NULL) */
	sub	sp, sp, #16
	str	xzr, [sp]
	mov	x0, x22
	mov	x1, sp
	mov	x2, #0
	mov	x3, #0
	mov	x8, #SYS_wait4
	svc	#0
	b.cs	fail_wait
	ldr	w12, [sp]
	and	w12, w12, #0x7f
	cmp	w12, #SIGSEGV
	b.ne	fail_sig

	/* Write pass banner to /dev/console. */
	mov	x0, x19
	adrp	x1, ok_msg
	add	x1, x1, :lo12:ok_msg
	mov	x2, #(ok_end - ok_msg)
	mov	x8, #SYS_write
	svc	#0
	b.cs	fail_write

	/* Clean poweroff. */
	mov	x0, #(RB_HALT | RB_POWEROFF)
	mov	x8, #SYS_reboot
	svc	#0
	mov	x0, #9
	b	do_exit

child_run:
	/* Ensure page 0 is mapped in child, then cross-page load into PROT_NONE page 1. */
	ldr	x9, [x20]
	ldr	x12, [x21]
	/* Must NOT reach here! */
	mov	x0, #88
	b	do_exit

fail_open:	mov	x0, #2; b do_exit
fail_mmap:	mov	x0, #3; b do_exit
fail_xval:	mov	x0, #4; b do_exit
fail_mprot:	mov	x0, #5; b do_exit
fail_fork:	mov	x0, #6; b do_exit
fail_wait:	mov	x0, #7; b do_exit
fail_sig:	mov	x0, #8; b do_exit
fail_write:	mov	x0, #10; b do_exit

do_exit:
	mov	x8, #SYS_exit
	svc	#0
	brk	#0
	.size	_start, . - _start
