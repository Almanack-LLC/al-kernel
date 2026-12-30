/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 * Copyright (c) 2014 Andrew Turner
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * Clean-room armuser-core kernel glue and AArch64 EL0 execution loop for
 * FreeBSD/Wasm. cpu_fetch_syscall_args() is derived from official FreeBSD
 * sys/arm64/arm64/trap.c (Andrew Turner, BSD-2-Clause, notice retained above).
 *
 * Replaces kwemu/trap.c and all kw_* hooks:
 *   - Includes pinned upstream armuser/{cpu.h,mem.h,version.h} directly so C
 *     prototypes and struct layouts are statically verified under
 *     wasm-ld --fatal-warnings.
 *   - Routes armuser-core's cfg(armuser_embedder_alloc) allocator hooks
 *     (armu_embedder_calloc / armu_embedder_free) to FreeBSD malloc(9)/free(9)
 *     without colliding with free(9)'s two-argument signature.
 *   - Routes armuser-core's panic hook (armu_embedder_panic) to FreeBSD panic(9).
 *   - Synchronizes armuser's caller-owned page map (armu_mem_map/unmap) as a
 *     zero-copy software TLB backed directly by FreeBSD's authoritative pmap
 *     (DMAP identity-mapped physical RAM) with full invalidation on pmap
 *     range/all flushes and address-space switches.
 *   - Executes AArch64 EL0 user threads in wasm_user_mode(), dispatching
 *     svc #0 system calls via FreeBSD's standard subr_syscall.c and handling
 *     single- and cross-page translation/permission faults via
 *     wasm_pmap_lookup() + vm_fault_trap().
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/signalvar.h>
#include <sys/sx.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/uio.h>
#include <sys/vmmeter.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>

#include <machine/armreg.h>
#include <machine/cpu.h>
#include <machine/frame.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/wasm.h>

#include <armuser/cpu.h>
#include <armuser/mem.h>

/* Embedder allocator and panic symbols required by armuser-core shim. */
void *armu_embedder_calloc(size_t n, size_t size);
void armu_embedder_free(void *p);
void armu_embedder_panic(void) __dead2;

/* Mask of PSTATE / FPCR / FPSR bits accepted by armuser (cpu.h). */
#define	ARMU_PSTATE_NZCV_MASK	0xf0000000U
#define	ARMU_FPCR_MASK		0x07c80000U
#define	ARMU_FPSR_MASK		0x0800009fU

/* Guest instruction slice before polling host timers/IRQs and ASTs. */
#define	WASM_USER_SLICE_BUDGET	100000ULL

static MALLOC_DEFINE(M_ARMUSER, "armuser", "armuser AArch64 CPU core");

static armu_engine *wasm_armuser_engine;
static armu_cpu *wasm_armuser_cpu;
static struct sx wasm_armuser_sx;
static vm_paddr_t wasm_armuser_pgd;
static struct thread *wasm_last_user_td;
static u_long wasm_armuser_allocs;
static u_long wasm_armuser_frees;
static u_long wasm_armuser_oom_recoveries;
static u_long wasm_armuser_oom_kills;
static u_long wasm_armuser_stuck_fault_kills;
static u_long wasm_armuser_live_highwater;
static u_long wasm_armuser_live_full;
static u_long wasm_armuser_cache_hits;
static u_long wasm_armuser_cache_evicts;
static u_long wasm_armuser_reclaim_ok;
static u_long wasm_armuser_lowmem_drains;

SYSCTL_ULONG(_machdep, OID_AUTO, armuser_oom_recoveries, CTLFLAG_RD,
    &wasm_armuser_oom_recoveries, 0,
    "Recoverable armuser armu_cpu_run ARMU_ERR_NOMEM recoveries");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_oom_kills, CTLFLAG_RD,
    &wasm_armuser_oom_kills, 0,
    "Processes terminated with SIGKILL after persistent armu_cpu_run ARMU_ERR_NOMEM");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_stuck_fault_kills, CTLFLAG_RD,
    &wasm_armuser_stuck_fault_kills, 0,
    "Processes terminated with SIGKILL after repeated unresolved EL0 memory faults");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_live_highwater, CTLFLAG_RD,
    &wasm_armuser_live_highwater, 0,
    "Peak live multi-page (> PAGE_SIZE) armuser slab count");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_live_full, CTLFLAG_RD,
    &wasm_armuser_live_full, 0,
    "Rejections due to full multi-page armuser live-slab tracking table");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_cache_hits, CTLFLAG_RD,
    &wasm_armuser_cache_hits, 0,
    "Multi-page armuser slab cache hits");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_cache_evicts, CTLFLAG_RD,
    &wasm_armuser_cache_evicts, 0,
    "Multi-page armuser slab cache evictions/overflows returned to kmem_free");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_reclaim_ok, CTLFLAG_RD,
    &wasm_armuser_reclaim_ok, 0,
    "Successful outside-armu_cpu_run kmem_malloc reclaim allocations");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_lowmem_drains, CTLFLAG_RD,
    &wasm_armuser_lowmem_drains, 0,
    "vm_lowmem eventhandler drains of the multi-page armuser slab cache");

#ifdef WASM_ARMUSER_TEST_INJECT
static int wasm_armuser_oom_inject_pid;
static int wasm_armuser_oom_inject_count;
static int wasm_armuser_stuck_fault_inject_pid;
static u_long wasm_armuser_stuck_fault_inject_va;
static int wasm_armuser_reclaim_inject_pid;
static int wasm_armuser_reclaim_inject_count;
static int wasm_armuser_lowmem_inject_every;
static int wasm_armuser_lowmem_inject_count;
static int wasm_armuser_cache_cap;

SYSCTL_INT(_machdep, OID_AUTO, armuser_oom_inject_pid, CTLFLAG_RW,
    &wasm_armuser_oom_inject_pid, 0,
    "Test-only non-PID1 PID for armu_cpu_run ARMU_ERR_NOMEM injection (0=disabled)");
SYSCTL_INT(_machdep, OID_AUTO, armuser_oom_inject_count, CTLFLAG_RW,
    &wasm_armuser_oom_inject_count, 0,
    "Test-only injected ARMU_ERR_NOMEM count (>0 finite recovery, <0 persistent, 0=off)");
SYSCTL_INT(_machdep, OID_AUTO, armuser_stuck_fault_inject_pid, CTLFLAG_RW,
    &wasm_armuser_stuck_fault_inject_pid, 0,
    "Test-only non-PID1 PID for repeated unresolved memory fault injection (0=disabled)");
SYSCTL_ULONG(_machdep, OID_AUTO, armuser_stuck_fault_inject_va, CTLFLAG_RW,
    &wasm_armuser_stuck_fault_inject_va, 0,
    "Test-only page VA for repeated unresolved memory fault injection");
SYSCTL_INT(_machdep, OID_AUTO, armuser_reclaim_inject_pid, CTLFLAG_RWTUN,
    &wasm_armuser_reclaim_inject_pid, 0,
    "Test-only PID for in-run >PAGE_SIZE NORECLAIM failure injection (-1=any non-PID1, >1=pid, 0=off)");
SYSCTL_INT(_machdep, OID_AUTO, armuser_reclaim_inject_count, CTLFLAG_RWTUN,
    &wasm_armuser_reclaim_inject_count, 0,
    "Test-only count of injected in-run >PAGE_SIZE NORECLAIM failures");
SYSCTL_INT(_machdep, OID_AUTO, armuser_lowmem_inject_every, CTLFLAG_RWTUN,
    &wasm_armuser_lowmem_inject_every, 0,
    "Test-only syscall interval to invoke EVENTHANDLER_INVOKE(vm_lowmem, 0) (0=off)");
SYSCTL_INT(_machdep, OID_AUTO, armuser_lowmem_inject_count, CTLFLAG_RWTUN,
    &wasm_armuser_lowmem_inject_count, 0,
    "Test-only remaining forced vm_lowmem invocations");
SYSCTL_INT(_machdep, OID_AUTO, armuser_cache_cap, CTLFLAG_RWTUN,
    &wasm_armuser_cache_cap, 0,
    "Test-only override cap on multi-page slab cache (0=default WASM_ARMU_CACHE_MAX)");
#endif

/*
 * Deferred software-TLB invalidation queue.
 *
 * pmap_activate_sw() runs inside cpu_switch() (spinlock held) and
 * pmap_remove/pmap_protect run under PMAP_LOCK (MTX_DEF). Calling
 * armuser_core directly from those contexts can both violate FreeBSD lock
 * order (malloc(9)/free(9) under spinlock) and self-deadlock on armuser's
 * non-reentrant internal memory lock if a thread was preempted inside
 * armu_embedder_calloc() -> malloc(9) -> critical_exit_preempt().
 *
 * Instead, pmap hooks record invalidations in O(1) with interrupts disabled,
 * and wasm_armuser_drain_tlb() applies them under wasm_armuser_sx before any
 * EL0 guest execution or TLB refill.
 */
#define	WASM_TLB_QUEUE_MAX	16

struct wasm_tlb_range {
	vm_offset_t	sva;
	vm_offset_t	eva;
};

static bool wasm_tlb_flush_all_pending;
static u_int wasm_tlb_range_count;
static struct wasm_tlb_range wasm_tlb_ranges[WASM_TLB_QUEUE_MAX];

/*
 * Multi-page (> PAGE_SIZE) armuser-core allocations (e.g. 32,824 B decoded-code
 * slabs) bypass UMA and use kmem_malloc() directly so M_NORECLAIM is honored
 * while armu_cpu_run() holds active Layout/Near pointers. Single-page and
 * sub-page (<= PAGE_SIZE) allocations go directly to malloc(9) with no header
 * overhead, so 4096-byte armuser page-table nodes stay in UMA malloc-4096
 * instead of rounding up to 2-page contiguous kmem_malloc(8192) allocations.
 *
 * Active multi-page blocks are tracked in a packed array scanned linearly on
 * free only when ((uintptr_t)p & PAGE_MASK) == sizeof(*h). A large program
 * fills it with decoded code; the full unmap that then evicts the code needs
 * a few blocks itself (the new page map), so the last WASM_ARMU_LIVE_RESERVE
 * entries are for wasm_armuser_unmap_all_locked() alone. Freed
 * multi-page slabs are recycled in a bounded cache (up to WASM_ARMU_CACHE_MAX)
 * to avoid fragmenting FreeBSD's contiguous buddy allocator, and drained on
 * vm_lowmem or armuser OOM so other kernel consumers can reclaim them.
 */
#define	WASM_ARMU_HDR_MAGIC	0x41524d5548445231ULL
#define	WASM_ARMU_CACHE_MAX	256
#define	WASM_ARMU_LIVE_MAX	1024
#define	WASM_ARMU_LIVE_RESERVE	16

struct wasm_armu_hdr {
	uint64_t	magic;
	size_t		size;	/* kmem_malloc size (> PAGE_SIZE, page-multiple) */
};
_Static_assert(sizeof(struct wasm_armu_hdr) == 16, "16-byte calloc alignment");

static bool wasm_armuser_running;
static bool wasm_armuser_unmapping_all;	/* under wasm_armuser_sx */
static size_t wasm_armuser_nomem_need;
static struct wasm_armu_hdr *wasm_armu_cache[WASM_ARMU_CACHE_MAX];
static u_int wasm_armu_cache_count;
static struct wasm_armu_hdr *wasm_armu_live[WASM_ARMU_LIVE_MAX];
static u_int wasm_armu_live_count;

static bool
wasm_armu_live_insert(struct wasm_armu_hdr *h)
{
	register_t s;
	u_int max = WASM_ARMU_LIVE_MAX;
	bool ok = false;

	if (!wasm_armuser_unmapping_all)
		max -= WASM_ARMU_LIVE_RESERVE;
	s = intr_disable();
	if (wasm_armu_live_count < max) {
		wasm_armu_live[wasm_armu_live_count++] = h;
		if (wasm_armu_live_count > wasm_armuser_live_highwater)
			wasm_armuser_live_highwater = wasm_armu_live_count;
		ok = true;
	} else {
		wasm_armuser_live_full++;
	}
	intr_restore(s);
	return (ok);
}

static struct wasm_armu_hdr *
wasm_armu_live_remove(void *p)
{
	struct wasm_armu_hdr *target = ((struct wasm_armu_hdr *)p) - 1;
	struct wasm_armu_hdr *found = NULL;
	register_t s;
	u_int i;

	s = intr_disable();
	for (i = 0; i < wasm_armu_live_count; i++) {
		if (wasm_armu_live[i] == target) {
			found = target;
			wasm_armu_live[i] = wasm_armu_live[--wasm_armu_live_count];
			break;
		}
	}
	intr_restore(s);
	return (found);
}

static void
wasm_armu_cache_drain(void)
{
	struct wasm_armu_hdr *local[16];
	register_t s;
	u_int n, i;

	for (;;) {
		s = intr_disable();
		n = wasm_armu_cache_count;
		if (n > nitems(local))
			n = nitems(local);
		for (i = 0; i < n; i++)
			local[i] = wasm_armu_cache[--wasm_armu_cache_count];
		intr_restore(s);
		if (n == 0)
			break;
		for (i = 0; i < n; i++)
			kmem_free(local[i], local[i]->size);
	}
}

static struct wasm_armu_hdr *
wasm_armu_cache_pop(size_t ksize)
{
	struct wasm_armu_hdr *h = NULL;
	register_t s;
	u_int i;

	s = intr_disable();
	for (i = 0; i < wasm_armu_cache_count; i++) {
		if (wasm_armu_cache[i]->size == ksize) {
			h = wasm_armu_cache[i];
			wasm_armu_cache[i] = wasm_armu_cache[--wasm_armu_cache_count];
			wasm_armuser_cache_hits++;
			break;
		}
	}
	intr_restore(s);
	return (h);
}

static void
wasm_armu_cache_push_or_evict(struct wasm_armu_hdr *h, bool force)
{
	struct wasm_armu_hdr *evict = NULL;
	register_t s;
#ifdef WASM_ARMUSER_TEST_INJECT
	u_int cap = (wasm_armuser_cache_cap > 0 &&
	    (u_int)wasm_armuser_cache_cap < WASM_ARMU_CACHE_MAX) ?
	    (u_int)wasm_armuser_cache_cap : WASM_ARMU_CACHE_MAX;
#endif

	s = intr_disable();
#ifdef WASM_ARMUSER_TEST_INJECT
	if (wasm_armu_cache_count < cap) {
#else
	if (wasm_armu_cache_count < WASM_ARMU_CACHE_MAX) {
#endif
		wasm_armu_cache[wasm_armu_cache_count++] = h;
	} else if (force && wasm_armu_cache_count > 0) {
		evict = wasm_armu_cache[0];
		wasm_armu_cache[0] = h;
	} else {
		evict = h;
	}
	intr_restore(s);
	if (evict != NULL) {
		wasm_armuser_cache_evicts++;
		kmem_free(evict, evict->size);
	}
}

static void
wasm_armu_lowmem(void *arg __unused, int howto __unused)
{
	wasm_armuser_lowmem_drains++;
	wasm_armu_cache_drain();
}

void *
armu_embedder_calloc(size_t n, size_t size)
{
	size_t total, ksize;
	struct wasm_armu_hdr *h;
	void *p;
	int mflags;

	if (n != 0 && size > SIZE_MAX / n)
		return (NULL);
#ifdef WASM_ARMUSER_TEST_INJECT
	if (__predict_false(wasm_armuser_running &&
	    wasm_armuser_oom_inject_pid > 1 &&
	    wasm_armuser_oom_inject_count != 0 &&
	    curproc != NULL && curproc->p_pid == wasm_armuser_oom_inject_pid)) {
		if (wasm_armuser_oom_inject_count > 0)
			wasm_armuser_oom_inject_count--;
		return (NULL);
	}
#endif
	total = n * size;
	if (total < 8)
		total = 8;
	if (total > PAGE_SIZE) {
		if (total > SIZE_MAX - sizeof(*h) - PAGE_SIZE)
			return (NULL);
		ksize = round_page(total + sizeof(*h));
#ifdef WASM_ARMUSER_TEST_INJECT
		if (__predict_false(wasm_armuser_running &&
		    wasm_armuser_reclaim_inject_count > 0 &&
		    curproc != NULL &&
		    ((wasm_armuser_reclaim_inject_pid == -1 &&
		    curproc->p_pid > 1) ||
		    (wasm_armuser_reclaim_inject_pid > 1 &&
		    curproc->p_pid == wasm_armuser_reclaim_inject_pid)))) {
			wasm_armuser_reclaim_inject_count--;
			wasm_armuser_nomem_need = ksize;
			return (NULL);
		}
#endif
		h = wasm_armu_cache_pop(ksize);
		if (h != NULL) {
			memset(h + 1, 0, total);
		} else {
			mflags = M_NOWAIT | M_ZERO;
			if (wasm_armuser_running)
				mflags |= M_NORECLAIM;
			h = kmem_malloc(ksize, mflags);
			if (h == NULL) {
				if (wasm_armuser_running)
					wasm_armuser_nomem_need = ksize;
				return (NULL);
			}
			h->magic = WASM_ARMU_HDR_MAGIC;
			h->size = ksize;
		}
		if (!wasm_armu_live_insert(h)) {
			wasm_armu_cache_push_or_evict(h, false);
			return (NULL);
		}
		wasm_armuser_allocs++;
		return (h + 1);
	}
	p = malloc(total, M_ARMUSER, M_NOWAIT | M_ZERO);
	if (p != NULL)
		wasm_armuser_allocs++;
	return (p);
}

void
armu_embedder_free(void *p)
{
	struct wasm_armu_hdr *h;

	if (p == NULL)
		return;
	wasm_armuser_frees++;
	if (__predict_false(((uintptr_t)p & PAGE_MASK) == sizeof(*h))) {
		h = wasm_armu_live_remove(p);
		if (h != NULL) {
			KASSERT(h->magic == WASM_ARMU_HDR_MAGIC,
			    ("armu_embedder_free: bad magic 0x%jx",
			    (uintmax_t)h->magic));
			wasm_armu_cache_push_or_evict(h, false);
			return;
		}
	}
	free(p, M_ARMUSER);
}

void
armu_embedder_panic(void)
{
	panic("armuser-core: internal panic");
}

static void
wasm_armuser_unmap_all_locked(void)
{
	int32_t rc;

	if (wasm_armuser_engine == NULL)
		return;
	wasm_armuser_unmapping_all = true;
	rc = armu_mem_unmap(wasm_armuser_engine, 0, VM_MAXUSER_ADDRESS);
	if (rc == ARMU_ERR_NOMEM) {
		wasm_armu_cache_drain();
		rc = armu_mem_unmap(wasm_armuser_engine, 0, VM_MAXUSER_ADDRESS);
	}
	wasm_armuser_unmapping_all = false;
	if (rc != ARMU_OK)
		panic("armuser: full unmap failed: %d (%s)",
		    rc, armu_strerror(rc));
}

static void
wasm_armuser_drain_tlb_locked(void)
{
	struct wasm_tlb_range local[WASM_TLB_QUEUE_MAX];
	register_t s;
	bool flush_all;
	u_int count, i;
	int32_t rc;

	sx_assert(&wasm_armuser_sx, SA_XLOCKED);
	if (wasm_armuser_engine == NULL)
		return;

	for (;;) {
		s = intr_disable();
		flush_all = wasm_tlb_flush_all_pending;
		count = wasm_tlb_range_count;
		if (!flush_all && count > 0)
			memcpy(local, wasm_tlb_ranges,
			    count * sizeof(local[0]));
		wasm_tlb_flush_all_pending = false;
		wasm_tlb_range_count = 0;
		intr_restore(s);

		if (!flush_all && count == 0)
			break;

		if (flush_all) {
			wasm_armuser_unmap_all_locked();
			if (wasm_armuser_cpu != NULL)
				armu_cpu_clear_exclusive(wasm_armuser_cpu);
			continue;
		}

		for (i = 0; i < count; i++) {
			rc = armu_mem_unmap(wasm_armuser_engine,
			    local[i].sva, local[i].eva - local[i].sva);
			if (rc == ARMU_ERR_NOMEM) {
				wasm_armuser_unmap_all_locked();
				break;
			} else if (rc != ARMU_OK) {
				panic("armuser: range unmap [0x%lx, 0x%lx) failed: %d (%s)",
				    (u_long)local[i].sva, (u_long)local[i].eva,
				    rc, armu_strerror(rc));
			}
		}
	}
}

void
wasm_cpu_tlb_flush_range(vm_offset_t sva, vm_offset_t eva)
{
	register_t s;

	if (__predict_false(wasm_armuser_running))
		panic("armuser: re-entrant TLB range flush [0x%lx, 0x%lx) during armu_cpu_run",
		    (u_long)sva, (u_long)eva);

	sva = trunc_page(sva);
	eva = round_page(eva);
	if (sva >= VM_MAXUSER_ADDRESS)
		return;
	if (eva > VM_MAXUSER_ADDRESS)
		eva = VM_MAXUSER_ADDRESS;
	if (eva <= sva)
		return;

	s = intr_disable();
	if (!wasm_tlb_flush_all_pending) {
		if (wasm_tlb_range_count < WASM_TLB_QUEUE_MAX) {
			wasm_tlb_ranges[wasm_tlb_range_count].sva = sva;
			wasm_tlb_ranges[wasm_tlb_range_count].eva = eva;
			wasm_tlb_range_count++;
		} else {
			wasm_tlb_flush_all_pending = true;
			wasm_tlb_range_count = 0;
		}
	}
	intr_restore(s);
}

void
wasm_cpu_tlb_flush_all(void)
{
	register_t s;

	if (__predict_false(wasm_armuser_running))
		panic("armuser: re-entrant TLB full flush during armu_cpu_run");

	s = intr_disable();
	wasm_tlb_flush_all_pending = true;
	wasm_tlb_range_count = 0;
	intr_restore(s);
}

void
wasm_cpu_set_pgd(vm_paddr_t pgd)
{
	register_t s;

	/*
	 * pmap_activate_sw() already skips identical pmap switches; a newly
	 * allocated pmap can recycle the same physical pm_top address as a
	 * recently freed one, so always request a full soft-TLB flush here.
	 */
	s = intr_disable();
	wasm_armuser_pgd = pgd;
	wasm_tlb_flush_all_pending = true;
	wasm_tlb_range_count = 0;
	wasm_last_user_td = NULL;
	intr_restore(s);
}

void
wasm_armuser_init(void)
{
	uint32_t ver;

	ver = armu_version();
	if (ver != ARMU_VERSION)
		panic("armuser: version mismatch (lib=0x%x hdr=0x%x)",
		    ver, (uint32_t)ARMU_VERSION);
	printf("armuser: core version 0x%x (major=%u minor=%u patch=%u)\n",
	    ver, (ver >> 16) & 0xff, (ver >> 8) & 0xff, ver & 0xff);
}

static void
wasm_panic_shutdown(void *arg __unused, int howto __unused)
{
	if (panicstr != NULL)
		wasm_panic(panicstr);
	printf("armuser: slabs live_hw=%lu live_full=%lu cache_hits=%lu cache_evicts=%lu reclaim_ok=%lu lowmem_drains=%lu\n",
	    wasm_armuser_live_highwater, wasm_armuser_live_full,
	    wasm_armuser_cache_hits, wasm_armuser_cache_evicts,
	    wasm_armuser_reclaim_ok, wasm_armuser_lowmem_drains);
}

static void
armuser_engine_sysinit(void *dummy __unused)
{
	armu_config cfg = ARMU_CONFIG_INIT;
	armu_engine *probe = NULL;
	int32_t rc;

	sx_init(&wasm_armuser_sx, "armuser");

	EVENTHANDLER_REGISTER(shutdown_final, wasm_panic_shutdown, NULL,
	    SHUTDOWN_PRI_FIRST - 10);
	EVENTHANDLER_REGISTER(vm_lowmem, wasm_armu_lowmem, NULL,
	    EVENTHANDLER_PRI_ANY);

	/*
	 * Smoke-test both armu_embedder_calloc (malloc(9)) and
	 * armu_embedder_free (free(9)), then retain the boot engine and CPU.
	 */
	rc = armu_engine_new(&cfg, &probe);
	if (rc != ARMU_OK || probe == NULL)
		panic("armuser: failed to allocate probe engine: %d (%s)",
		    rc, armu_strerror(rc));
	armu_engine_free(probe);

	rc = armu_engine_new(&cfg, &wasm_armuser_engine);
	if (rc != ARMU_OK || wasm_armuser_engine == NULL)
		panic("armuser: failed to allocate boot engine: %d (%s)",
		    rc, armu_strerror(rc));

	rc = armu_cpu_new(wasm_armuser_engine, &wasm_armuser_cpu);
	if (rc != ARMU_OK || wasm_armuser_cpu == NULL)
		panic("armuser: failed to allocate boot cpu: %d (%s)",
		    rc, armu_strerror(rc));

	printf("armuser: engine ready at %p (version=0x%x, malloc9_allocs=%lu, free9_frees=%lu)\n",
	    wasm_armuser_engine, armu_version(),
	    wasm_armuser_allocs, wasm_armuser_frees);
}
SYSINIT(armuser_engine, SI_SUB_CONFIGURE, SI_ORDER_FIRST,
    armuser_engine_sysinit, NULL);

/*
 * Fetch FreeBSD/arm64 syscall number (x8) and arguments (x0..x7).
 * Derived from official FreeBSD sys/arm64/arm64/trap.c (Andrew Turner).
 */
int
cpu_fetch_syscall_args(struct thread *td)
{
	struct proc *p;
	syscallarg_t *ap, *dst_ap;
	struct syscall_args *sa;

	p = td->td_proc;
	sa = &td->td_sa;
	ap = td->td_frame->tf_x;
	dst_ap = &sa->args[0];

	sa->code = td->td_frame->tf_x[8];
	sa->original_code = sa->code;

	if (__predict_false(sa->code == SYS_syscall ||
	    sa->code == SYS___syscall)) {
		sa->code = *ap++;
	} else {
		*dst_ap++ = *ap++;
	}

	if (__predict_false(sa->code >= p->p_sysent->sv_size))
		sa->callp = &nosys_sysent;
	else
		sa->callp = &p->p_sysent->sv_table[sa->code];

	KASSERT(sa->callp->sy_narg <= nitems(sa->args),
	    ("Syscall %d takes too many arguments", sa->code));

	memcpy(dst_ap, ap, (nitems(sa->args) - 1) * sizeof(*dst_ap));

	td->td_retval[0] = 0;
	td->td_retval[1] = 0;
	return (0);
}

#include "../../kern/subr_syscall.c"

static void
wasm_deliver_signal(struct thread *td, int sig, int code, uint64_t addr,
    int trapno)
{
	ksiginfo_t ksi;

	ksiginfo_init_trap(&ksi);
	ksi.ksi_signo = sig;
	ksi.ksi_code = code;
	ksi.ksi_addr = (void *)(uintptr_t)addr;
	ksi.ksi_trapno = trapno;
	trapsignal(td, &ksi);
}

static void
tf_to_armu(const struct trapframe *tf, armu_cpu_state *st)
{
	memset(st, 0, sizeof(*st));
	memcpy(st->x, tf->tf_x, sizeof(st->x));
	st->sp = tf->tf_sp;
	st->pc = tf->tf_elr;
	st->tpidr_el0 = tf->tf_tpidr;
	st->pstate = tf->tf_spsr & ARMU_PSTATE_NZCV_MASK;
	st->fpcr = tf->tf_fpcr & ARMU_FPCR_MASK;
	st->fpsr = tf->tf_fpsr & ARMU_FPSR_MASK;
	memcpy(st->v, tf->tf_v, sizeof(st->v));
}

static void
armu_to_tf(const armu_cpu_state *st, struct trapframe *tf)
{
	memcpy(tf->tf_x, st->x, sizeof(tf->tf_x));
	tf->tf_sp = st->sp;
	tf->tf_elr = st->pc;
	tf->tf_tpidr = st->tpidr_el0;
	tf->tf_spsr = st->pstate & ARMU_PSTATE_NZCV_MASK;
	tf->tf_fpcr = st->fpcr & ARMU_FPCR_MASK;
	tf->tf_fpsr = st->fpsr & ARMU_FPSR_MASK;
	memcpy(tf->tf_v, st->v, sizeof(tf->tf_v));
}

static int
wasm_armuser_install_page_locked(vm_offset_t va, vm_paddr_t pa,
    uint32_t vm_prot)
{
	uint32_t aprot = 0;
	int32_t rc;

	sx_assert(&wasm_armuser_sx, SA_XLOCKED);
	if ((vm_prot & VM_PROT_READ) != 0)
		aprot |= ARMU_PROT_R;
	if ((vm_prot & VM_PROT_WRITE) != 0)
		aprot |= ARMU_PROT_W;
	if ((vm_prot & VM_PROT_EXECUTE) != 0)
		aprot |= ARMU_PROT_X;

	rc = armu_mem_map(wasm_armuser_engine, va, PAGE_SIZE, aprot,
	    PHYS_TO_DMAP(pa));
	if (rc == ARMU_ERR_NOMEM) {
		/* Evict soft TLB entries and retry once under pressure. */
		wasm_armuser_unmap_all_locked();
		rc = armu_mem_map(wasm_armuser_engine, va, PAGE_SIZE, aprot,
		    PHYS_TO_DMAP(pa));
	}
	return (rc == ARMU_OK ? 0 : ENOMEM);
}

/*
 * Drain pending TLB invalidations, consult the authoritative FreeBSD pmap,
 * and install the resulting page into armuser under wasm_armuser_sx.
 * Returns 0 if installed, ENOENT if vm_fault_trap() is needed, or ENOMEM.
 */
static int
wasm_armuser_try_refill_page(pmap_t pmap, vm_offset_t va, vm_prot_t ftype)
{
	vm_paddr_t pa;
	uint32_t prot;
	int rc;

	sx_xlock(&wasm_armuser_sx);
	wasm_armuser_drain_tlb_locked();
#ifdef WASM_ARMUSER_TEST_INJECT
	if (__predict_false(wasm_armuser_stuck_fault_inject_pid > 1 &&
	    curproc != NULL &&
	    curproc->p_pid == wasm_armuser_stuck_fault_inject_pid &&
	    va == trunc_page((vm_offset_t)wasm_armuser_stuck_fault_inject_va))) {
		sx_xunlock(&wasm_armuser_sx);
		return (0);
	}
#endif
	if (!wasm_pmap_lookup(pmap, va, ftype, &pa, &prot)) {
		sx_xunlock(&wasm_armuser_sx);
		return (ENOENT);
	}
	rc = wasm_armuser_install_page_locked(va, pa, prot);
	sx_xunlock(&wasm_armuser_sx);
	return (rc);
}

/*
 * Resolve every 4 KiB page touched by [addr, addr + size) for a guest
 * fetch/read/write fault. armuser reports the original access start and size
 * even when a page-crossing access fails on a subsequent page (cpu.h).
 */
static void
wasm_handle_mem_fault(struct thread *td, struct trapframe *tf,
    const armu_event *ev, uint32_t fault_kind)
{
	pmap_t pmap;
	vm_map_t map;
	vm_offset_t first_va, last_va, va;
	vm_prot_t ftype;
	uint32_t span;
	uint64_t addr, end_addr;
	int error, rc, sig, ucode;

	addr = ev->addr;
	span = ev->size;
	if (fault_kind == ARMU_FAULT_FETCH) {
		ftype = VM_PROT_EXECUTE;
		if (span == 0) {
			/* Misaligned PC (not 4-byte aligned). */
			wasm_deliver_signal(td, SIGBUS, BUS_ADRALN, addr,
			    (int)ev->code);
			userret(td, tf);
			return;
		}
	} else {
		/* AArch64 TBI0: ignore top byte when bit 55 is clear. */
		if ((addr & (1ULL << 55)) == 0)
			addr &= 0x00ffffffffffffffULL;
		ftype = (fault_kind == ARMU_FAULT_WRITE) ?
		    VM_PROT_WRITE : VM_PROT_READ;
		if (span == 0)
			span = 1;
	}

	if (addr >= VM_MAXUSER_ADDRESS ||
	    (uint64_t)(span - 1) > UINT64_MAX - addr) {
		wasm_deliver_signal(td, SIGSEGV, SEGV_MAPERR, ev->addr,
		    (int)ev->code);
		userret(td, tf);
		return;
	}
	end_addr = addr + (uint64_t)(span - 1);
	if (end_addr >= VM_MAXUSER_ADDRESS) {
		/* Report the first out-of-range page accurately. */
		uint64_t bad = (addr >= VM_MAXUSER_ADDRESS) ?
		    addr : VM_MAXUSER_ADDRESS;
		wasm_deliver_signal(td, SIGSEGV, SEGV_MAPERR, bad,
		    (int)ev->code);
		userret(td, tf);
		return;
	}

	first_va = trunc_page((vm_offset_t)addr);
	last_va = trunc_page((vm_offset_t)end_addr);
	map = &td->td_proc->p_vmspace->vm_map;
	pmap = map->pmap;

	for (va = first_va; ; va += PAGE_SIZE) {
		/* Fast path: page is already valid & permitted in FreeBSD pmap. */
		rc = wasm_armuser_try_refill_page(pmap, va, ftype);
		if (rc == ENOMEM) {
			wasm_deliver_signal(td, SIGKILL, 0,
			    va == first_va ? ev->addr : (uint64_t)va,
			    (int)ev->code);
			userret(td, tf);
			return;
		} else if (rc == ENOENT) {
			/* Slow path: ask FreeBSD VM to demand-page or break COW. */
			sig = 0;
			ucode = 0;
			error = vm_fault_trap(map, va, ftype, VM_FAULT_NORMAL,
			    &sig, &ucode);
			if (error != KERN_SUCCESS) {
				wasm_deliver_signal(td, sig, ucode,
				    va == first_va ? ev->addr : (uint64_t)va,
				    (int)ev->code);
				userret(td, tf);
				return;
			}
			rc = wasm_armuser_try_refill_page(pmap, va, ftype);
			if (rc == ENOMEM) {
				wasm_deliver_signal(td, SIGKILL, 0,
				    va == first_va ? ev->addr : (uint64_t)va,
				    (int)ev->code);
				userret(td, tf);
				return;
			}
		}
		if (va == last_va)
			break;
	}
}

void
wasm_user_mode(struct thread *td)
{
	struct trapframe *tf;
	armu_cpu_state *st;
	armu_event ev;
	uint64_t prev_pc = 0, prev_addr = 0;
	uint32_t prev_kind = 0, prev_code = 0, repeat_cnt = 0;
	u_int iter = 0, nomem_retries = 0, reclaim_retries = 0;
	int32_t rc;

	if (wasm_armuser_engine == NULL || wasm_armuser_cpu == NULL)
		panic("wasm_user_mode: armuser engine not initialized");

	for (;;) {
		/*
		 * Once kern_reboot() begins (rebooting != 0), vfs_unmountall()
		 * tears down vnode-backed user text pages before shutdown_final
		 * halts. Never resume EL0 on a doomed address space.
		 */
		while (__predict_false(rebooting != 0))
			pause("reboot", hz);

		tf = td->td_frame;

		/* Service pending ASTs (signals, preemption, exit) before EL0. */
		if (td->td_ast != 0)
			ast(tf);

		/* Ensure this thread's user pmap is active on the CPU. */
		pmap_activate(td);

		sx_xlock(&wasm_armuser_sx);
		wasm_armuser_drain_tlb_locked();
		if (wasm_last_user_td != td) {
			armu_cpu_clear_exclusive(wasm_armuser_cpu);
			wasm_last_user_td = td;
		}

		st = armu_cpu_state_ptr(wasm_armuser_cpu);
		tf_to_armu(tf, st);

		memset(&ev, 0, sizeof(ev));
		wasm_armuser_nomem_need = 0;
		wasm_armuser_running = true;
		rc = armu_cpu_run(wasm_armuser_cpu, WASM_USER_SLICE_BUDGET, 0,
		    &ev);
		wasm_armuser_running = false;
		armu_to_tf(st, tf);
		if (__predict_false(rc == ARMU_ERR_NOMEM)) {
			size_t need = wasm_armuser_nomem_need;
			wasm_armuser_nomem_need = 0;
			if (need > PAGE_SIZE && ++reclaim_retries <= 4) {
				/*
				 * M_NORECLAIM failed inside armu_cpu_run():
				 * allocate with reclaim safely OUTSIDE
				 * armu_cpu_run(); any pmap_remove_all() TLB
				 * invalidations will be drained before retry.
				 */
				sx_xunlock(&wasm_armuser_sx);
				struct wasm_armu_hdr *h = kmem_malloc(need,
				    M_NOWAIT | M_ZERO);
				if (h != NULL) {
					h->magic = WASM_ARMU_HDR_MAGIC;
					h->size = need;
					wasm_armuser_reclaim_ok++;
					wasm_armu_cache_push_or_evict(h, true);
					continue;
				}
				sx_xlock(&wasm_armuser_sx);
			}
			reclaim_retries = 0;
			if (++nomem_retries <= 2) {
				/*
				 * ARMU_ERR_NOMEM from armu_cpu_run() is
				 * recoverable (cpu.h): evict soft TLB and
				 * decoded code cache, yield, and retry.
				 */
				wasm_armuser_unmap_all_locked();
				sx_xunlock(&wasm_armuser_sx);
				if (nomem_retries > 1)
					wasm_armu_cache_drain();
				wasm_poll_irqs();
				wasm_yield();
				continue;
			}
			sx_xunlock(&wasm_armuser_sx);
			wasm_armuser_oom_kills++;
			printf("armuser: cpu_run OOM pid=%d comm=%s pc=0x%lx retries=%u -> SIGKILL\n",
			    td->td_proc->p_pid, td->td_proc->p_comm,
			    (u_long)tf->tf_elr, nomem_retries);
			nomem_retries = 0;
			wasm_deliver_signal(td, SIGKILL, 0, tf->tf_elr,
			    (int)rc);
			userret(td, tf);
			wasm_poll_irqs();
			continue;
		}
		if (__predict_false(rc != ARMU_OK)) {
			sx_xunlock(&wasm_armuser_sx);
			panic("armuser: armu_cpu_run failed: %d (%s)",
			    rc, armu_strerror(rc));
		}
		if (__predict_false(nomem_retries > 0 &&
		    (ev.ran > 0 || ev.kind == ARMU_EV_SYSCALL ||
		    ev.kind == ARMU_EV_YIELD))) {
			wasm_armuser_oom_recoveries++;
			nomem_retries = 0;
		}
		reclaim_retries = 0;
		sx_xunlock(&wasm_armuser_sx);
		tf->tf_esr = ev.kind;
		tf->tf_far = ev.addr;
		tf->tf_flags |= TF_USER;

		/*
		 * Guard ONLY against repeated unresolved memory faults (fetch/
		 * read/write), surfacing a process-level SIGKILL without
		 * panicking the guest kernel or disrupting PID 1. Intentional
		 * illegal guest instructions (UDF/SYSREG/BRK/ALIGN) signal the
		 * process cleanly below.
		 */
		if (ev.kind == ARMU_EV_FAULT && ev.ran == 0 &&
		    ((ev.code & ARMU_FAULT_KIND_MASK) == ARMU_FAULT_FETCH ||
		    (ev.code & ARMU_FAULT_KIND_MASK) == ARMU_FAULT_READ ||
		    (ev.code & ARMU_FAULT_KIND_MASK) == ARMU_FAULT_WRITE) &&
		    ev.kind == prev_kind && ev.code == prev_code &&
		    ev.addr == prev_addr && tf->tf_elr == prev_pc) {
			if (++repeat_cnt >= 32) {
				char txt[128];
				sx_xlock(&wasm_armuser_sx);
				armu_event_text(wasm_armuser_cpu, txt,
				    sizeof(txt));
				sx_xunlock(&wasm_armuser_sx);
				wasm_armuser_stuck_fault_kills++;
				printf("armuser: repeated unresolved mem fault pid=%d comm=%s code=0x%x addr=0x%lx size=%u pc=0x%lx text=%s -> SIGKILL\n",
				    td->td_proc->p_pid, td->td_proc->p_comm,
				    ev.code, (u_long)ev.addr, ev.size,
				    (u_long)tf->tf_elr, txt);
				repeat_cnt = 0;
				wasm_deliver_signal(td, SIGKILL, 0, ev.addr,
				    (int)ev.code);
				userret(td, tf);
				wasm_poll_irqs();
				continue;
			}
		} else {
			prev_kind = ev.kind;
			prev_code = ev.code;
			prev_addr = ev.addr;
			prev_pc = tf->tf_elr;
			repeat_cnt = 0;
		}

		switch (ev.kind) {
		case ARMU_EV_SYSCALL:
			if (ev.code == 0) {
				syscallenter(td);
				syscallret(td);
			} else {
				wasm_deliver_signal(td, SIGILL, ILL_ILLOPN,
				    tf->tf_elr, (int)ev.code);
				userret(td, tf);
			}
#ifdef WASM_ARMUSER_TEST_INJECT
			if (__predict_false(wasm_armuser_lowmem_inject_every > 0 &&
			    wasm_armuser_lowmem_inject_count > 0 &&
			    td->td_proc != NULL && td->td_proc->p_pid > 1 &&
			    ((iter + 1) % (u_int)wasm_armuser_lowmem_inject_every) == 0)) {
				wasm_armuser_lowmem_inject_count--;
				EVENTHANDLER_INVOKE(vm_lowmem, 0);
			}
#endif
			wasm_poll_irqs();
			if ((++iter & 0x3f) == 0)
				wasm_yield();
			break;

		case ARMU_EV_FAULT: {
			uint32_t kind = ev.code & ARMU_FAULT_KIND_MASK;
			switch (kind) {
			case ARMU_FAULT_FETCH:
			case ARMU_FAULT_READ:
			case ARMU_FAULT_WRITE:
				wasm_handle_mem_fault(td, tf, &ev, kind);
				break;
			case ARMU_FAULT_ALIGN:
				wasm_deliver_signal(td, SIGBUS, BUS_ADRALN,
				    ev.addr, (int)ev.code);
				userret(td, tf);
				break;
			case ARMU_FAULT_BRK:
				wasm_deliver_signal(td, SIGTRAP, TRAP_BRKPT,
				    tf->tf_elr, (int)ev.code);
				userret(td, tf);
				break;
			case ARMU_FAULT_UNDEFINED:
			case ARMU_FAULT_SYSREG:
			default: {
				static u_int udf_logs;
				if (udf_logs < 8) {
					pmap_t pmap = vmspace_pmap(td->td_proc->p_vmspace);
					vm_paddr_t pa = 0;
					uint32_t prot = 0, dmap_w = 0, armu_w = 0;
					bool ok = wasm_pmap_lookup(pmap,
					    trunc_page(tf->tf_elr),
					    VM_PROT_EXECUTE, &pa, &prot);
					if (ok)
						dmap_w = *(const uint32_t *)
						    ((const char *)PHYS_TO_DMAP(pa) +
						    (tf->tf_elr & PAGE_MASK));
					sx_xlock(&wasm_armuser_sx);
					wasm_armuser_drain_tlb_locked();
					(void)armu_mem_read(wasm_armuser_engine,
					    tf->tf_elr, &armu_w, sizeof(armu_w));
					char txt[96];
					armu_event_text(wasm_armuser_cpu, txt,
					    sizeof(txt));
					sx_xunlock(&wasm_armuser_sx);
					printf("armuser: guest fault pid=%d comm=%s code=0x%x pc=0x%lx ev_insn=0x%08x dmap=0x%08x armu=0x%08x pmap=%p curpmap=%p pa=0x%lx prot=0x%x text=%s\n",
					    td->td_proc->p_pid, td->td_proc->p_comm,
					    ev.code, (u_long)tf->tf_elr,
					    ev.insn, dmap_w, armu_w,
					    pmap, PCPU_GET(curpmap),
					    (u_long)pa, prot, txt);
					udf_logs++;
				}
				wasm_deliver_signal(td, SIGILL, ILL_ILLOPC,
				    tf->tf_elr, (int)ev.code);
				userret(td, tf);
				break;
			}
			}
			wasm_poll_irqs();
			if ((++iter & 0x3f) == 0)
				wasm_yield();
			break;
		}

		case ARMU_EV_YIELD:
			wasm_poll_irqs();
			wasm_yield();
			userret(td, tf);
			break;

		default:
			panic("wasm_user_mode: unexpected armuser event %u (code=%u pc=0x%lx)",
			    ev.kind, ev.code, (u_long)tf->tf_elr);
		}
	}
}
