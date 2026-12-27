/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * How soon the guest's writes reach the host's disk: the syncer's delays, and
 * the full sync that the host asks for.
 *
 * Provenance: written from scratch against the MIT host interface
 * (js/core/kernel.ts: WASM_IRQ_SYNC, wasm_sync_begin, wasm_sync_end) and
 * FreeBSD's kernel sources. No code comes from a GPL implementation of the
 * interface.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/priority.h>
#include <sys/proc.h>
#include <sys/vnode.h>

#include <machine/wasm.h>

/*
 * The syncer's delays. FreeBSD writes back file data after 30 seconds,
 * directories after 29 and other metadata after 28, and syncs each file system
 * lazily every 30. A browser tab or a process can go away at any time, so
 * use 2 seconds for data and the lazy sync, and 1 for the rest.
 *
 * The tunable machdep.wasm_sync_delay_s sets the 2 (directories and metadata
 * get half of it). 0 keeps FreeBSD's delays. 1 is refused: speedup_syncer()
 * grants half the lazy sync's delay in extra work, which would be none.
 * More than 16 is refused, as the syncer's wheel has 32 slots.
 */
#define	WASM_SYNC_DELAY		2
#define	WASM_SYNC_DELAY_MIN	2
#define	WASM_SYNC_DELAY_MAX	16

static void
wasm_sync_delays(void *arg __unused)
{
	struct vfs_syncer_delays d;
	char *end, *s;
	long v;

	v = WASM_SYNC_DELAY;
	s = kern_getenv("machdep.wasm_sync_delay_s");
	if (s != NULL) {
		v = strtol(s, &end, 10);
		if (end == s || *end != '\0' || (v != 0 &&
		    (v < WASM_SYNC_DELAY_MIN || v > WASM_SYNC_DELAY_MAX))) {
			printf("wasm: machdep.wasm_sync_delay_s=\"%s\" is not "
			    "0 or %d to %d, using %d\n", s,
			    WASM_SYNC_DELAY_MIN, WASM_SYNC_DELAY_MAX,
			    WASM_SYNC_DELAY);
			v = WASM_SYNC_DELAY;
		}
		freeenv(s);
	}
	if (v != 0) {
		d.lazy = d.file = v;
		d.dir = d.meta = v / 2;
		vfs_syncer_set_delays(&d);
	}
	vfs_syncer_get_delays(&d);
	printf("wasm: syncer delays: lazy %d, file %d, dir %d, meta %d s\n",
	    d.lazy, d.file, d.dir, d.meta);
}
/* Before the syncer's lists (SI_SUB_VFS) and thread (SI_SUB_KTHREAD_UPDATE). */
SYSINIT(wasm_sync_delays, SI_SUB_DRIVERS, SI_ORDER_FIRST, wasm_sync_delays,
    NULL);

/*
 * The full sync. The host sets WASM_IRQ_SYNC when it wants all that the guest
 * has written to be on its disk, for example before it stops the guest.
 * The interrupt only records the request; a thread writes back every writable
 * file system, waits for that, and flushes the disks.
 *
 * The host numbers a run when it begins, and an end completes the requests
 * made before that run began. So a run calls wasm_sync_end() only if all of
 * it succeeded; after a failed one, the host waits for a later run or gives
 * up. Requests that come before a run begins share it. One that comes later
 * is recorded again and gets a run of its own.
 */
#define	WASM_SYNC_IMPORT(name)						\
	__attribute__((import_module("unkernel"), import_name(#name)))

WASM_SYNC_IMPORT(wasm_sync_begin)
extern void wasm_sync_begin(void);

WASM_SYNC_IMPORT(wasm_sync_end)
extern void wasm_sync_end(void);

static struct mtx wasm_sync_lock;
static bool wasm_sync_pending;
static bool wasm_sync_stopping;
static struct proc *wasm_sync_proc;

/* In a critical section with interrupts disabled (wasm_poll_irqs()). */
static void
wasm_sync_intr(void *arg __unused)
{
	mtx_lock_spin(&wasm_sync_lock);
	wasm_sync_pending = true;
	wakeup(&wasm_sync_pending);
	mtx_unlock_spin(&wasm_sync_lock);
}

/*
 * Write back every writable file system and flush the disks.
 *
 * Do not wait for a file system that is being unmounted or is suspended: that
 * has no limit, and a shutdown must not depend on it. Fail the run instead.
 * After an error go on all the same, to save what can be saved.
 */
static int
wasm_sync_run(void)
{
	struct mount *mp, *next, *wmp;
	int err, error, save;

	error = 0;
	mtx_lock(&mountlist_mtx);
	for (mp = TAILQ_FIRST(&mountlist); mp != NULL; mp = next) {
		/* Success drops mountlist_mtx, failure keeps it. */
		if (vfs_busy(mp, MBF_NOWAIT | MBF_MNTLSTLOCK) != 0) {
			printf("wasm: host sync: %s is being unmounted\n",
			    mp->mnt_stat.f_mntonname);
			error = EBUSY;
			next = TAILQ_NEXT(mp, mnt_list);
			continue;
		}
		if ((mp->mnt_flag & MNT_RDONLY) == 0) {
			wmp = mp;
			err = vn_start_write(NULL, &wmp, V_NOWAIT);
			if (err == 0) {
				save = curthread_pflags_set(TDP_SYNCIO);
				vfs_periodic(mp, MNT_WAIT);
				err = VFS_SYNC(mp, MNT_WAIT);
				curthread_pflags_restore(save);
				vn_finished_write(mp);
			}
			if (err != 0) {
				printf("wasm: host sync: %s: error %d\n",
				    mp->mnt_stat.f_mntonname, err);
				error = err;
			}
		}
		/* mp is busy, so it is still in the list. */
		mtx_lock(&mountlist_mtx);
		next = TAILQ_NEXT(mp, mnt_list);
		vfs_unbusy(mp);
	}
	mtx_unlock(&mountlist_mtx);

	err = wasm_blk_sync();
	if (err != 0) {
		printf("wasm: host sync: disk error %d\n", err);
		error = err;
	}
	return (error);
}

static void
wasm_sync_thread(void *arg __unused)
{
	int error;

	for (;;) {
		mtx_lock_spin(&wasm_sync_lock);
		while (!wasm_sync_pending || wasm_sync_stopping)
			msleep_spin(&wasm_sync_pending, &wasm_sync_lock,
			    "hostsync", 0);
		wasm_sync_pending = false;
		mtx_unlock_spin(&wasm_sync_lock);

		wasm_sync_begin();
		error = wasm_sync_run();
		/*
		 * Under the lock, so that no end follows the start of shutdown.
		 * The host only counts it: the call neither blocks nor
		 * suspends this thread.
		 */
		mtx_lock_spin(&wasm_sync_lock);
		if (error == 0 && !wasm_sync_stopping)
			wasm_sync_end();
		mtx_unlock_spin(&wasm_sync_lock);
	}
}

/*
 * Shutdown writes back and flushes everything itself. Start no more runs, and
 * do not wait for one: it holds no more than a user's sync(2) does.
 */
static void
wasm_sync_shutdown(void *arg __unused, int howto __unused)
{
	mtx_lock_spin(&wasm_sync_lock);
	wasm_sync_stopping = true;
	mtx_unlock_spin(&wasm_sync_lock);
}

static void
wasm_sync_init(void *arg __unused)
{
	int error;

	mtx_init(&wasm_sync_lock, "wasm_sync", NULL, MTX_SPIN);
	EVENTHANDLER_REGISTER(shutdown_pre_sync, wasm_sync_shutdown, NULL,
	    SHUTDOWN_PRI_FIRST);
	error = kproc_create(wasm_sync_thread, NULL, &wasm_sync_proc, 0, 0,
	    "hostsync");
	if (error == 0)
		error = wasm_intr_establish(WASM_IRQ_SYNC, wasm_sync_intr,
		    NULL);
	if (error != 0)
		printf("wasm: no host sync: error %d\n", error);
}
SYSINIT(wasm_sync, SI_SUB_KTHREAD_UPDATE, SI_ORDER_ANY, wasm_sync_init, NULL);
