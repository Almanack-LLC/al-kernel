/*-
 * SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * Separate EL0 guest acceptance suite for FreeBSD/Wasm on armuser-core:
 *   T1: sigaltstack (SA_ONSTACK for SIGUSR1 + recoverable SIGSEGV repair)
 *   T2: mmap + fork COW isolation + mprotect RO fault + munmap
 *   T3: pthread (libthr pthread_create, mutex, condvar, join, TPIDR_EL0 TLS)
 *   T4: recoverable armu_cpu_run() ARMU_ERR_NOMEM (evict + retry -> exit 0)
 *   T5: persistent armu_cpu_run() ARMU_ERR_NOMEM -> child SIGKILL, PID1 intact
 *   T6: repeated unresolved EL0 memory fault (32x) -> child SIGKILL, PID1 intact
 *
 * Built into an isolated test-only tarfs root (never mixed into release roots).
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
die(const char *msg)
{
	fprintf(stderr, "ACCEPT_FAIL: %s (errno=%d)\n", msg, errno);
	fflush(stderr);
	reboot(RB_POWEROFF);
	_exit(1);
}

static uintptr_t
read_sp(void)
{
	uintptr_t sp;
	__asm__ volatile("mov %0, sp" : "=r"(sp));
	return (sp);
}

static uint64_t
read_tpidr_el0(void)
{
	uint64_t v;
	__asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
	return (v);
}

/* ---- T1: sigaltstack (SIGUSR1 + synchronous SIGSEGV repair on altstack) ---- */

static void *g_alt_base;
static size_t g_alt_size;
static volatile sig_atomic_t g_usr1_seen;
static volatile uintptr_t g_usr1_sp;
static void *g_segv_page;
static volatile sig_atomic_t g_segv_seen;
static volatile uintptr_t g_segv_sp;

static void
on_usr1(int sig __unused)
{
	g_usr1_sp = read_sp();
	g_usr1_seen = 1;
}

static void
on_segv(int sig __unused, siginfo_t *si __unused, void *uctx __unused)
{
	g_segv_sp = read_sp();
	if (mprotect(g_segv_page, 4096, PROT_READ | PROT_WRITE) != 0)
		_exit(99);
	g_segv_seen = 1;
}

static void
test_sigaltstack(void)
{
	stack_t ss, oldss;
	struct sigaction sa;
	uintptr_t main_sp = read_sp();
	uintptr_t lo, hi;

	g_alt_size = 65536;
	g_alt_base = mmap(NULL, g_alt_size, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (g_alt_base == MAP_FAILED)
		die("sigaltstack mmap");

	memset(&ss, 0, sizeof(ss));
	ss.ss_sp = g_alt_base;
	ss.ss_size = g_alt_size;
	ss.ss_flags = 0;
	if (sigaltstack(&ss, &oldss) != 0)
		die("sigaltstack(2)");

	lo = (uintptr_t)g_alt_base;
	hi = lo + g_alt_size;
	if (main_sp >= lo && main_sp < hi)
		die("main sp unexpectedly inside altstack");

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_usr1;
	sa.sa_flags = SA_ONSTACK;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		die("sigaction SIGUSR1");

	if (kill(getpid(), SIGUSR1) != 0)
		die("kill SIGUSR1");
	if (!g_usr1_seen || g_usr1_sp < lo || g_usr1_sp >= hi)
		die("SIGUSR1 handler did not run on altstack");

	/* Synchronous SIGSEGV handled on altstack with mprotect repair + return. */
	g_segv_page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (g_segv_page == MAP_FAILED)
		die("segv page mmap");
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = on_segv;
	sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSEGV, &sa, NULL) != 0)
		die("sigaction SIGSEGV");

	*(volatile uint64_t *)g_segv_page = 0x1122334455667788ULL;
	if (!g_segv_seen || g_segv_sp < lo || g_segv_sp >= hi ||
	    *(volatile uint64_t *)g_segv_page != 0x1122334455667788ULL)
		die("SIGSEGV altstack repair failed");

	/* Restore default SIGSEGV and disable altstack. */
	signal(SIGSEGV, SIG_DFL);
	ss.ss_flags = SS_DISABLE;
	sigaltstack(&ss, NULL);
	munmap(g_segv_page, 4096);
	munmap(g_alt_base, g_alt_size);

	printf("ACCEPT_SIGALTSTACK=PASS\n");
	fflush(stdout);
}

/* ---- T2: mmap + fork COW + mprotect + munmap ---- */

static void
test_mmap_cow(void)
{
	const size_t npages = 4;
	const size_t len = npages * 4096;
	uint64_t *buf;
	pid_t pid;
	int st = 0;

	buf = mmap(NULL, len, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (buf == MAP_FAILED)
		die("cow mmap");

	for (size_t p = 0; p < npages; p++)
		buf[p * 512] = 0xCAFE000000000000ULL | (uint64_t)p;

	pid = fork();
	if (pid < 0)
		die("cow fork 1");
	if (pid == 0) {
		/* Verify shared COW read before write. */
		for (size_t p = 0; p < npages; p++) {
			if (buf[p * 512] != (0xCAFE000000000000ULL | (uint64_t)p))
				_exit(10 + (int)p);
		}
		/* Trigger COW breaks on pages 0 and 2. */
		buf[0 * 512] = 0xBEEF000000000000ULL;
		buf[2 * 512] = 0xBEEF000000000002ULL;
		if (buf[0 * 512] != 0xBEEF000000000000ULL ||
		    buf[1 * 512] != 0xCAFE000000000001ULL ||
		    buf[2 * 512] != 0xBEEF000000000002ULL ||
		    buf[3 * 512] != 0xCAFE000000000003ULL)
			_exit(20);
		_exit(0);
	}
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		die("cow child 1 failed");

	/* Parent pages must remain untouched after child's COW writes. */
	for (size_t p = 0; p < npages; p++) {
		if (buf[p * 512] != (0xCAFE000000000000ULL | (uint64_t)p))
			die("parent page corrupted after child COW");
	}

	/* Verify mprotect(PROT_READ) rejects writes in child with SIGSEGV. */
	if (mprotect((char *)buf + 4096, 4096, PROT_READ) != 0)
		die("mprotect PROT_READ");
	pid = fork();
	if (pid < 0)
		die("cow fork 2");
	if (pid == 0) {
		*(volatile uint64_t *)((char *)buf + 4096) = 0xDEADULL;
		_exit(0);
	}
	if (waitpid(pid, &st, 0) != pid || !WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV)
		die("mprotect PROT_READ write did not SIGSEGV");

	if (mprotect((char *)buf + 4096, 4096, PROT_READ | PROT_WRITE) != 0)
		die("mprotect PROT_RW restore");
	buf[1 * 512] = 0x123456789ABCDEF0ULL;
	if (buf[1 * 512] != 0x123456789ABCDEF0ULL)
		die("mprotect RW write verify");

	if (munmap(buf, len) != 0)
		die("cow munmap");

	printf("ACCEPT_MMAP_COW=PASS\n");
	fflush(stdout);
}

/* ---- T3: pthread (libthr threads, mutex, condvar, join, TPIDR_EL0 TLS) ---- */

#define	NTHREADS	4

static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_ready_count;
static int g_go;
static long g_shared_sum;
static uint64_t g_tpidrs[NTHREADS];
static __thread int g_tls_id;

static void *
worker_main(void *arg)
{
	int id = (int)(intptr_t)arg;

	g_tls_id = 1000 + id;
	g_tpidrs[id] = read_tpidr_el0();

	pthread_mutex_lock(&g_mtx);
	g_ready_count++;
	pthread_cond_broadcast(&g_cv);
	while (!g_go)
		pthread_cond_wait(&g_cv, &g_mtx);
	for (int i = 0; i < 250; i++)
		g_shared_sum += (id + 1);
	pthread_mutex_unlock(&g_mtx);

	if (g_tls_id != 1000 + id)
		return ((void *)(intptr_t)-1);
	return ((void *)(intptr_t)(id * 10 + 7));
}

static void
test_pthread(void)
{
	pthread_t th[NTHREADS];
	uint64_t main_tpidr = read_tpidr_el0();

	g_tls_id = 99;
	for (int i = 0; i < NTHREADS; i++) {
		if (pthread_create(&th[i], NULL, worker_main,
		    (void *)(intptr_t)i) != 0)
			die("pthread_create");
	}

	pthread_mutex_lock(&g_mtx);
	while (g_ready_count < NTHREADS)
		pthread_cond_wait(&g_cv, &g_mtx);
	g_go = 1;
	pthread_cond_broadcast(&g_cv);
	pthread_mutex_unlock(&g_mtx);

	for (int i = 0; i < NTHREADS; i++) {
		void *ret = NULL;
		if (pthread_join(th[i], &ret) != 0)
			die("pthread_join");
		if ((intptr_t)ret != (i * 10 + 7))
			die("pthread return mismatch");
	}

	/* Expected sum: 250 * (1 + 2 + 3 + 4) = 2500. */
	if (g_shared_sum != 2500 || g_tls_id != 99)
		die("pthread shared sum or main TLS corrupted");

	/* Every thread + main must have a distinct non-zero TPIDR_EL0. */
	for (int i = 0; i < NTHREADS; i++) {
		if (g_tpidrs[i] == 0 || g_tpidrs[i] == main_tpidr)
			die("pthread TPIDR_EL0 collided with main/zero");
		for (int j = i + 1; j < NTHREADS; j++) {
			if (g_tpidrs[i] == g_tpidrs[j])
				die("pthread TPIDR_EL0 collided across workers");
		}
	}

	printf("ACCEPT_PTHREAD=PASS\n");
	fflush(stdout);
}

/* ---- T4/T5/T6: EL0 recoverable OOM, fatal OOM SIGKILL, repeated fault SIGKILL ---- */

static int
sysctl_set_int(const char *name, int val)
{
	return (sysctlbyname(name, NULL, NULL, &val, sizeof(val)));
}

static int
sysctl_set_ulong(const char *name, unsigned long val)
{
	return (sysctlbyname(name, NULL, NULL, &val, sizeof(val)));
}

static unsigned long
sysctl_get_ulong(const char *name)
{
	unsigned long val = 0;
	size_t sz = sizeof(val);
	if (sysctlbyname(name, &val, &sz, NULL, 0) != 0)
		die(name);
	return (val);
}

static void *
alloc_rx_ret42_page(void)
{
	uint32_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (code == MAP_FAILED)
		die("rx code mmap");
	/* AArch64: mov w0, #42 (0x52800540); ret (0xd65f03c0) */
	code[0] = 0x52800540U;
	code[1] = 0xd65f03c0U;
	if (mprotect(code, 4096, PROT_READ | PROT_EXEC) != 0)
		die("rx code mprotect");
	return (code);
}

static void
test_el0_oom_and_stuck_fault(void)
{
	unsigned long rec_before, rec_after, kills_before, kills_after;
	unsigned long stuck_before, stuck_after;
	int probe_val = 0;
	size_t probe_sz = sizeof(probe_val);
	pid_t pid;
	int st = 0;

	/* Verify the 3 read-only counters always exist in both candidate and test kernels. */
	rec_before = sysctl_get_ulong("machdep.armuser_oom_recoveries");
	kills_before = sysctl_get_ulong("machdep.armuser_oom_kills");
	stuck_before = sysctl_get_ulong("machdep.armuser_stuck_fault_kills");

	/* Detect whether test-only injection sysctls are compiled in. */
	if (sysctlbyname("machdep.armuser_oom_inject_pid", &probe_val,
	    &probe_sz, NULL, 0) != 0) {
		if (errno != ENOENT)
			die("unexpected error probing armuser_oom_inject_pid");
		probe_sz = sizeof(probe_val);
		if (sysctlbyname("machdep.armuser_stuck_fault_inject_pid",
		    &probe_val, &probe_sz, NULL, 0) == 0 || errno != ENOENT)
			die("armuser_stuck_fault_inject_pid unexpectedly present");
		printf("ACCEPT_EL0_INJECT_COMPILED_OUT=PASS\n");
		fflush(stdout);
		return;
	}

	/* T4: Recoverable ARMU_ERR_NOMEM (1 transient failure -> evict + retry -> exit 0). */
	pid = fork();
	if (pid < 0)
		die("oom recover fork");
	if (pid == 0) {
		int (*fn)(void) = (int (*)(void))alloc_rx_ret42_page();
		int me = (int)getpid();
		if (sysctl_set_int("machdep.armuser_oom_inject_count", 1) != 0 ||
		    sysctl_set_int("machdep.armuser_oom_inject_pid", me) != 0)
			_exit(70);
		int v = fn();
		(void)sysctl_set_int("machdep.armuser_oom_inject_pid", 0);
		_exit(v == 42 ? 0 : 71);
	}
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		die("T4 recoverable ARMU_ERR_NOMEM child failed");
	(void)sysctl_set_int("machdep.armuser_oom_inject_pid", 0);
	(void)sysctl_set_int("machdep.armuser_oom_inject_count", 0);
	rec_after = sysctl_get_ulong("machdep.armuser_oom_recoveries");
	if (rec_after <= rec_before)
		die("T4 armuser_oom_recoveries did not increment");
	printf("ACCEPT_EL0_OOM_RECOVER=PASS\n");
	fflush(stdout);

	/* T5: Persistent ARMU_ERR_NOMEM -> process-level SIGKILL without kernel panic. */
	pid = fork();
	if (pid < 0)
		die("oom kill fork");
	if (pid == 0) {
		int (*fn)(void) = (int (*)(void))alloc_rx_ret42_page();
		int me = (int)getpid();
		if (sysctl_set_int("machdep.armuser_oom_inject_count", -1) != 0 ||
		    sysctl_set_int("machdep.armuser_oom_inject_pid", me) != 0)
			_exit(72);
		(void)fn();
		_exit(73);
	}
	if (waitpid(pid, &st, 0) != pid || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL)
		die("T5 persistent ARMU_ERR_NOMEM child did not die with SIGKILL");
	(void)sysctl_set_int("machdep.armuser_oom_inject_pid", 0);
	(void)sysctl_set_int("machdep.armuser_oom_inject_count", 0);
	kills_after = sysctl_get_ulong("machdep.armuser_oom_kills");
	if (kills_after <= kills_before)
		die("T5 armuser_oom_kills did not increment");
	printf("ACCEPT_EL0_OOM_SIGKILL=PASS\n");
	fflush(stdout);

	/* T6: Repeated unresolved memory fault (32x) -> process-level SIGKILL, PID1 intact. */
	pid = fork();
	if (pid < 0)
		die("stuck fault fork");
	if (pid == 0) {
		volatile uint64_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANON, -1, 0);
		int me = (int)getpid();
		if (p == MAP_FAILED)
			_exit(74);
		if (sysctl_set_ulong("machdep.armuser_stuck_fault_inject_va",
		    (unsigned long)(uintptr_t)p) != 0 ||
		    sysctl_set_int("machdep.armuser_stuck_fault_inject_pid", me) != 0)
			_exit(75);
		uint64_t v = *p;
		_exit(v == 0 ? 76 : 77);
	}
	if (waitpid(pid, &st, 0) != pid || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL)
		die("T6 repeated unresolved mem fault child did not die with SIGKILL");
	(void)sysctl_set_int("machdep.armuser_stuck_fault_inject_pid", 0);
	(void)sysctl_set_ulong("machdep.armuser_stuck_fault_inject_va", 0);
	stuck_after = sysctl_get_ulong("machdep.armuser_stuck_fault_kills");
	if (stuck_after <= stuck_before)
		die("T6 armuser_stuck_fault_kills did not increment");
	printf("ACCEPT_EL0_STUCK_FAULT_SIGKILL=PASS\n");
	fflush(stdout);
}

int
main(void)
{
	int fd = open("/dev/console", O_RDWR);
	if (fd >= 0) {
		dup2(fd, 0);
		dup2(fd, 1);
		dup2(fd, 2);
		if (fd > 2)
			close(fd);
	}

	printf("ACCEPT_START pid=%d\n", (int)getpid());
	fflush(stdout);

	test_sigaltstack();
	test_mmap_cow();
	test_pthread();
	test_el0_oom_and_stuck_fault();

	printf("ACCEPT_ALL=PASS\n");
	fflush(stdout);
	reboot(RB_POWEROFF);
	return (0);
}
