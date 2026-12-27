/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (C) 2026 Almanack LLC */
/*
 * Unit tests of clean_src/wasm_sync.c on the build machine, run by
 * test_wasm_blk_unit.mjs, which strips its #include lines. They cover what a
 * test of the whole kernel cannot place exactly: shutdown at each point where a
 * run can be preempted, and the mount list's locks and references on every path.
 */
#include <sys/queue.h>
#include <errno.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef __unused
#define	__unused	__attribute__((unused))
#define	CHECK(x) do { if (!(x)) { fprintf(stderr,			\
	"FAILED %s:%d: %s\n", __func__, __LINE__, #x); exit(1); } } while (0)

struct mtx { bool held; };
#define	MTX_SPIN	0
static int unlocks, shutdown_at;	/* shut down at this release */
static void unlocked(void);
#define	mtx_init(m, n, t, f)	((m)->held = false)
#define	mtx_lock(m)	do { CHECK(!(m)->held); (m)->held = true; } while (0)
#define	mtx_unlock(m)	do { CHECK((m)->held); (m)->held = false;	\
	unlocked(); } while (0)
#define	mtx_lock_spin(m)	mtx_lock(m)
#define	mtx_unlock_spin(m)	mtx_unlock(m)

struct mount {
	TAILQ_ENTRY(mount) mnt_list;
	unsigned long mnt_flag;
	struct { char f_mntonname[16]; } mnt_stat;
	int busy, writers;
	int busy_error, write_error, sync_error;
	int syncs;
};
static TAILQ_HEAD(, mount) mountlist = TAILQ_HEAD_INITIALIZER(mountlist);
static struct mtx mountlist_mtx;
#define	MNT_RDONLY	1
#define	MNT_WAIT	1
#define	MBF_NOWAIT	1
#define	MBF_MNTLSTLOCK	2
#define	V_NOWAIT	2
#define	TDP_SYNCIO	1
static int pflags;

static int
vfs_busy(struct mount *mp, int flags)
{
	CHECK(flags == (MBF_NOWAIT | MBF_MNTLSTLOCK) && mountlist_mtx.held);
	if (mp->busy_error != 0)
		return (mp->busy_error);
	mp->busy++;
	mountlist_mtx.held = false;
	unlocked();
	return (0);
}
static void
vfs_unbusy(struct mount *mp)
{
	CHECK(mp->busy == 1);
	mp->busy--;
}
static int
vn_start_write(void *vp, struct mount **mpp, int flags)
{
	CHECK(vp == NULL && flags == V_NOWAIT && (*mpp)->busy == 1 &&
	    !mountlist_mtx.held);
	if ((*mpp)->write_error != 0)
		return ((*mpp)->write_error);
	(*mpp)->writers++;
	return (0);
}
static void
vn_finished_write(struct mount *mp)
{
	CHECK(mp->writers == 1);
	mp->writers--;
}
static int
curthread_pflags_set(int f)
{
	int save = pflags;

	pflags |= f;
	return (save);
}
#define	curthread_pflags_restore(s)	(pflags = (s))
#define	vfs_periodic(mp, w)	CHECK((mp)->writers == 1)
static int
VFS_SYNC(struct mount *mp, int waitfor)
{
	CHECK(waitfor == MNT_WAIT && mp->busy == 1 && mp->writers == 1 &&
	    pflags == TDP_SYNCIO && !mountlist_mtx.held);
	mp->syncs++;
	unlocked();
	return (mp->sync_error);
}

/* The syncer's delays and the environment. */
struct vfs_syncer_delays { int lazy, file, dir, meta; };
static struct vfs_syncer_delays delays;
#define	vfs_syncer_set_delays(d)	(delays = *(d))
#define	vfs_syncer_get_delays(d)	(*(d) = delays)
#define	kern_getenv(n)	((char *)NULL)
#define	freeenv(s)	((void)(s))

struct proc;
#define	SYSINIT(n, s, o, f, a)	struct swallow_##n
#define	EVENTHANDLER_REGISTER(ev, fn, a, p)	((void)(fn))
#define	kproc_create(fn, a, p, f, k, n)	((void)(p), 0)
#define	wasm_intr_establish(n, f, a)	((void)(f), 0)
#define	wakeup(c)	((void)(c))
static jmp_buf idle;
#define	msleep_spin(c, m, w, t)	do { CHECK((m)->held && (t) == 0);	\
	(m)->held = false; longjmp(idle, 1); } while (0)
static int blk_error, blk_syncs;
static int
wasm_blk_sync(void)
{
	CHECK(!mountlist_mtx.held);
	blk_syncs++;
	unlocked();
	return (blk_error);
}
#define	printf(...)	((void)snprintf(NULL, 0, __VA_ARGS__))
#include "wasm_sync_stripped.c"
#undef printf

static int begins, ends;
void wasm_sync_begin(void) { begins++; }
void
wasm_sync_end(void)
{
	CHECK(!wasm_sync_stopping);	/* none once shutdown has begun */
	ends++;
}
static void
unlocked(void)
{
	/* From the shutdown thread; its own release is not a new point. */
	if (++unlocks == shutdown_at) {
		wasm_sync_shutdown(NULL, 0);
		CHECK(wasm_sync_stopping);
	}
}
/* Run the thread until it sleeps. */
static void
run(void)
{
	if (setjmp(idle) == 0)
		wasm_sync_thread(NULL);
}

static struct mount m[4];
static void
reset(void)
{
	int i;

	memset(m, 0, sizeof(m));
	TAILQ_INIT(&mountlist);
	for (i = 0; i < 4; i++)
		TAILQ_INSERT_TAIL(&mountlist, &m[i], mnt_list);
	m[0].mnt_flag = MNT_RDONLY;
	begins = ends = blk_error = blk_syncs = unlocks = shutdown_at = 0;
	wasm_sync_pending = wasm_sync_stopping = false;
}
static void
settled(void)
{
	int i;

	for (i = 0; i < 4; i++)
		CHECK(m[i].busy == 0 && m[i].writers == 0);
	CHECK(!mountlist_mtx.held && !wasm_sync_lock.held && pflags == 0);
}

int
main(void)
{
	static const int errors[] = { EBUSY, EIO, ENXIO };
	unsigned e;
	int i, kind, last;

	wasm_sync_delays(NULL);
	wasm_sync_init(NULL);
	reset();
	run();
	CHECK(begins == 0);
	wasm_sync_intr(NULL);
	wasm_sync_intr(NULL);
	run();
	settled();
	CHECK(begins == 1 && ends == 1 && blk_syncs == 1 && m[0].syncs == 0 &&
	    m[1].syncs == 1 && m[3].syncs == 1);
	puts("ok sync: one run, all writable file systems");

	/* Each failure, on each mount: no end, and the others are saved. */
	for (kind = 0; kind < 4; kind++) {
		for (i = 1; i < 4; i++) {
			for (e = 0; e < 3; e++) {
				reset();
				if (kind == 0)
					m[i].busy_error = errors[e];
				else if (kind == 1)
					m[i].write_error = errors[e];
				else if (kind == 2)
					m[i].sync_error = errors[e];
				else
					blk_error = errors[e];
				wasm_sync_intr(NULL);
				run();
				settled();
				CHECK(begins == 1 && ends == 0 &&
				    blk_syncs == 1);
				CHECK(m[1].syncs + m[2].syncs + m[3].syncs ==
				    (kind < 2 ? 2 : 3));
				/* The next run can succeed. */
				m[i].busy_error = m[i].write_error =
				    m[i].sync_error = blk_error = 0;
				wasm_sync_intr(NULL);
				run();
				CHECK(begins == 2 && ends == 1);
			}
		}
	}
	puts("ok sync: failures");

	/* Shutdown at every release of a lock during a run. */
	reset();
	wasm_sync_intr(NULL);
	run();
	last = unlocks;
	CHECK(last == 12);
	for (i = 1; i <= last; i++) {
		reset();
		shutdown_at = i;
		wasm_sync_intr(NULL);
		run();
		settled();
		/* Only the release after the end leaves an end. */
		CHECK(ends == (i == last));
		wasm_sync_intr(NULL);
		run();
		CHECK(begins <= 1);	/* and no new run */
	}
	printf("ok sync: shutdown at each of %d points\n", last);
	return (0);
}
