/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Raw FreeBSD/arm64 system-call probe: no libc, no dynamic linker. It is a
 * control for the PID 1 handoff, run as init (kenv init_path=/probe) before
 * the real /sbin/init is trusted:
 *
 *   openat(AT_FDCWD, "/dev/console", O_WRONLY)   PID 1 starts with no fds
 *   write(fd, "probe: ...\n")
 *   getpid(); if 1: reboot(RB_HALT | RB_POWEROFF)
 *   exit(status)
 *
 * The exit status names the step that failed, so "init died (signal 0,
 * exit N)" in the kernel's panic is a diagnosis: 2 openat, 3 write, 4 reboot.
 * Run as any other PID it only prints and exits 0.
 *
 * Calling convention (sys/arm64): number in x8, arguments in x0-x5, svc #0;
 * the C flag is set on error and x0 then holds the errno.
 */
#define SYS_exit	1
#define SYS_write	4
#define SYS_getpid	20
#define SYS_reboot	55
#define SYS_openat	499
#define AT_FDCWD	-100
#define O_WRONLY	0x0001
#define RB_HALT		0x0008
#define RB_POWEROFF	0x4000

	.section .note.tag, "a"		/* the FreeBSD ABI tag, as crt1's */
	.p2align 2
	.long	8, 4, 1			/* namesz, descsz, NT_FREEBSD_ABI_TAG */
	.asciz	"FreeBSD"
	.long	__FreeBSD_version_value

	.section .rodata
console: .asciz "/dev/console"
msg:	.ascii	"probe: openat, write and getpid work on FreeBSD/arm64\n"
msg_end:

	.text
	.globl	_start
	.type	_start, %function
_start:
	mov	x0, #AT_FDCWD
	adrp	x1, console
	add	x1, x1, :lo12:console
	mov	x2, #O_WRONLY
	mov	x3, #0
	mov	x8, #SYS_openat
	svc	#0
	b.cs	1f
	mov	x19, x0			/* the console fd */

	mov	x0, x19
	adrp	x1, msg
	add	x1, x1, :lo12:msg
	mov	x2, #(msg_end - msg)
	mov	x8, #SYS_write
	svc	#0
	b.cs	2f

	mov	x8, #SYS_getpid
	svc	#0
	cmp	x0, #1
	b.ne	0f
	mov	x0, #(RB_HALT | RB_POWEROFF)
	mov	x8, #SYS_reboot
	svc	#0
	mov	x0, #4			/* reboot returned */
	b	exit
0:	mov	x0, #0
	b	exit
1:	mov	x0, #2
	b	exit
2:	mov	x0, #3
exit:	mov	x8, #SYS_exit
	svc	#0
	brk	#0			/* exit does not return */
	.size	_start, . - _start
