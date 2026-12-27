/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room GEOM block disk driver for FreeBSD/Wasm (wd0, wd1, ...).
 *
 * Provenance: written from scratch solely against the audited MIT host
 * block interface (js/core/block.ts, wasm_driver_block_{info,submit,reap}
 * + WASM_IRQ_BLOCK = 3) and BSD-licensed FreeBSD kernel headers
 * (<geom/geom_disk.h>, <sys/bio.h>, <sys/taskqueue.h>, <machine/wasm.h>).
 * No GPL block driver source (including Linux kwblk.c) was read or used.
 *
 * Filesystem note: under sys/wasm VM_KVA_FLAT, MAXBSIZE is PAGE_SIZE (4096).
 * UFS2 volumes on /dev/wdN must therefore be formatted with 4096-byte blocks
 * (e.g. `newfs -O 2 -b 4096 -f 512`); default 32 KiB UFS2 blocks are refused
 * by mount(2) with EINVAL ("at most 4096 supported").
 *
 * Flushes. The host runs requests independently, so a flush it is given may
 * finish before a write it was given earlier. The driver orders them. Every
 * write and discard gets a generation when the driver accepts it, and every
 * flush is a BIO_FLUSH that takes the newest generation G and waits for the
 * mutations up to G that are still running; only then does the host get the
 * flush. Mutations after G are not held back. All flushes take this path:
 * GEOM's, the last close's, shutdown's, wasm_blk_sync()'s and the periodic
 * one.
 *
 * The periodic flush: FFS without soft updates never flushes its disk, so
 * the driver queues a flush of a writable device WASM_BLK_FLUSH_DELAY seconds
 * after the first mutation that completed since the last flush. It takes as
 * long as the mutations before it and the host take. That makes completed
 * device writes durable. It is not a file system commit: what is
 * dirty in the guest's buffer cache is not in it.
 *
 * Errors. A failed flush leaves the device dirty and is retried. A failed
 * mutation is remembered until the kernel exits (write_error): the buffer
 * cache usually writes the buffer again, but not always, so no later flush
 * shows that nothing was lost, and wasm_blk_sync() fails from then on.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/callout.h>
#include <sys/errno.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/priority.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <geom/geom.h>
#include <geom/geom_disk.h>

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/pmap.h>

#include <machine/wasm.h>

#define	WASM_BLK_IMPORT(name)						\
	__attribute__((import_module("unkernel"), import_name(#name)))

/* Host ABI constants frozen from MIT js/core/block.ts. */
#define	WASM_BLK_MAX_DEVS	16
#define	WASM_BLK_SECTOR_SIZE	512U
#define	WASM_BLK_MAX_IO		(512U * 1024U)
#define	WASM_BLK_MAX_SEGS	130U
#define	WASM_BLK_SLOTS		32U
/* One more per device for its flush, so that writers cannot starve it. */
#define	WASM_BLK_NSLOTS		(WASM_BLK_SLOTS + WASM_BLK_MAX_DEVS)

/* Seconds: the periodic flush, and the longest wait to retry a failed one. */
#define	WASM_BLK_FLUSH_DELAY	1
#define	WASM_BLK_FLUSH_RETRY	30

#define	WASM_BLK_OP_READ		0U
#define	WASM_BLK_OP_WRITE		1U
#define	WASM_BLK_OP_FLUSH		2U
#define	WASM_BLK_OP_DISCARD		3U
#define	WASM_BLK_OP_WRITE_ZEROES	4U

#define	WASM_BLK_F_RO			1U
#define	WASM_BLK_F_FLUSH		2U
#define	WASM_BLK_F_DISCARD		4U
#define	WASM_BLK_F_WRITE_ZEROES		8U
#define	WASM_BLK_F_ANY_CPU		16U

#define	WASM_BLK_SUBMIT_SYNC_OK		0
#define	WASM_BLK_SUBMIT_ASYNC		1

/* Host Linux-style negative errno values returned by js/core/block.ts. */
#define	WASM_BLK_HOST_EIO		5
#define	WASM_BLK_HOST_ENODEV		19
#define	WASM_BLK_HOST_EROFS		30
#define	WASM_BLK_HOST_EOPNOTSUPP	95

/* Packed 16-byte device info written by wasm_driver_block_info(). */
struct wasm_blk_info {
	uint64_t	size;
	uint32_t	flags;
	uint32_t	block_size;
} __packed;
_Static_assert(sizeof(struct wasm_blk_info) == 16, "wasm_blk_info size");
_Static_assert(__offsetof(struct wasm_blk_info, size) == 0, "info.size");
_Static_assert(__offsetof(struct wasm_blk_info, flags) == 8, "info.flags");
_Static_assert(__offsetof(struct wasm_blk_info, block_size) == 12,
    "info.block_size");

/* Packed 16-byte scatter/gather segment. */
struct wasm_blk_seg {
	uint64_t	addr;
	uint64_t	len;
} __packed;
_Static_assert(sizeof(struct wasm_blk_seg) == 16, "wasm_blk_seg size");

/* Packed request descriptor read by wasm_driver_block_submit(). */
struct wasm_blk_req {
	uint32_t		dev;
	uint32_t		op;
	uint64_t		sector;
	uint64_t		bytes;
	uint32_t		nr_segs;
	int32_t			status;
	struct wasm_blk_seg	segs[WASM_BLK_MAX_SEGS];
} __packed;
_Static_assert(__offsetof(struct wasm_blk_req, dev) == 0, "req.dev");
_Static_assert(__offsetof(struct wasm_blk_req, op) == 4, "req.op");
_Static_assert(__offsetof(struct wasm_blk_req, sector) == 8, "req.sector");
_Static_assert(__offsetof(struct wasm_blk_req, bytes) == 16, "req.bytes");
_Static_assert(__offsetof(struct wasm_blk_req, nr_segs) == 24, "req.nr_segs");
_Static_assert(__offsetof(struct wasm_blk_req, status) == 28, "req.status");
_Static_assert(__offsetof(struct wasm_blk_req, segs) == 32, "req.segs");

WASM_BLK_IMPORT(wasm_driver_block_info)
extern int32_t wasm_driver_block_info(uint32_t dev, uint64_t info_ptr);

WASM_BLK_IMPORT(wasm_driver_block_submit)
extern int32_t wasm_driver_block_submit(uint64_t req_ptr);

WASM_BLK_IMPORT(wasm_driver_block_reap)
extern uint64_t wasm_driver_block_reap(void);

struct wasm_blk_dev {
	uint32_t	unit;
	uint64_t	size;
	uint32_t	flags;
	uint32_t	block_size;
	struct disk	*disk;

	/* The rest is protected by wasm_blk_spin. */
	uint64_t	gen_accepted;	/* newest mutation accepted */
	uint64_t	gen_done;	/* newest mutation completed */
	uint64_t	gen_flushed;	/* a flush covered these */
	uint32_t	outstanding;	/* accepted, not completed */
	uint32_t	running;	/* of these, not in heldq */
	bool		ordered_busy;	/* a BIO_ORDERED one is running */
	bool		releasing;	/* a thread submits from heldq */
	struct bio_queue_head heldq;	/* mutations behind an ordered one */

	struct bio_queue_head flushq;	/* flushes waiting for mutations */
	struct bio_queue_head flushing;	/* flushes the host is running */
	uint64_t	flushing_gen;	/* what they cover */
	bool		flush_failed;	/* the last flush failed */
	int		flush_retry;	/* seconds to the next try */
	int		write_error;	/* first failed mutation, for good */

	struct callout	periodic;
	struct bio	periodic_bio;
	bool		periodic_armed;	/* the callout is pending */
	bool		periodic_busy;	/* periodic_bio is in use */
	bool		periodic_late;	/* the callout found it in use */
};

/* A mutation's or a flush's generation; what a flush still waits for. */
#define	BIO_GEN(bp)	(*(uint64_t *)&(bp)->bio_driver1)
#define	BIO_WAITS(bp)	(*(uint64_t *)&(bp)->bio_driver2)
_Static_assert(sizeof(void *) == sizeof(uint64_t), "BIO_GEN");

#define	SLOT_FREE	0
#define	SLOT_INFLIGHT	1
#define	SLOT_DONE	2

struct wasm_blk_slot {
	struct wasm_blk_req	req;	/* MUST be first field */
	struct bio		*bp;
	uint8_t			state;
};

static struct wasm_blk_dev wasm_blk_devs[WASM_BLK_MAX_DEVS];
static uint32_t wasm_blk_ndevs;

static struct wasm_blk_slot wasm_blk_slots[WASM_BLK_NSLOTS];
static struct mtx wasm_blk_spin;
static struct bio_queue_head wasm_blk_pending;
static bool wasm_blk_draining;	/* a thread starts pending requests */
static bool wasm_blk_stopping;	/* shutdown: no more periodic flushes */
static uint32_t wasm_blk_done_ring[WASM_BLK_NSLOTS];
static uint32_t wasm_blk_done_head;
static uint32_t wasm_blk_done_tail;
static struct task wasm_blk_reap_task;

/* Read-only observability counters. */
static uint64_t wasm_blk_stat_reads;
static uint64_t wasm_blk_stat_writes;
static uint64_t wasm_blk_stat_flushes;
static uint64_t wasm_blk_stat_discards;
static uint64_t wasm_blk_stat_async;
static uint64_t wasm_blk_stat_errors;

static SYSCTL_NODE(_dev, OID_AUTO, wasm_blk, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Clean-room Wasm GEOM block driver");
SYSCTL_U32(_dev_wasm_blk, OID_AUTO, devices, CTLFLAG_RD,
    &wasm_blk_ndevs, 0, "Number of attached host block devices");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, reads, CTLFLAG_RD,
    &wasm_blk_stat_reads, 0, "Total BIO_READ requests submitted");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, writes, CTLFLAG_RD,
    &wasm_blk_stat_writes, 0, "Total BIO_WRITE requests submitted");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, flushes, CTLFLAG_RD,
    &wasm_blk_stat_flushes, 0, "Total host flushes submitted");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, discards, CTLFLAG_RD,
    &wasm_blk_stat_discards, 0, "Total BIO_DELETE requests submitted");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, async_completions, CTLFLAG_RD,
    &wasm_blk_stat_async, 0, "Total async IRQ-reaped completions");
SYSCTL_U64(_dev_wasm_blk, OID_AUTO, errors, CTLFLAG_RD,
    &wasm_blk_stat_errors, 0, "Total host I/O errors");

static int
wasm_blk_map_errno(int32_t status)
{
	if (status >= 0)
		return (0);
	switch (-status) {
	case WASM_BLK_HOST_EIO:
		return (EIO);
	case WASM_BLK_HOST_ENODEV:
		return (ENODEV);
	case WASM_BLK_HOST_EROFS:
		return (EROFS);
	case WASM_BLK_HOST_EOPNOTSUPP:
		return (EOPNOTSUPP);
	default:
		return (EIO);
	}
}

static void wasm_blk_periodic(void *arg);
static void wasm_blk_submit_bio(struct bio *bp);
static void wasm_blk_drain_pending(void);
static void wasm_blk_flush_advance(struct wasm_blk_dev *sc);

static __inline bool
wasm_blk_is_mutation(const struct bio *bp)
{
	return (bp->bio_cmd == BIO_WRITE || bp->bio_cmd == BIO_DELETE);
}

/* The slot of a device's flush. */
static __inline struct wasm_blk_slot *
wasm_blk_flush_slot(const struct wasm_blk_dev *sc)
{
	return (&wasm_blk_slots[WASM_BLK_SLOTS + sc->unit]);
}

/*
 * Whether a completed mutation still needs a flush that nothing has asked
 * for yet. A flush that waits in flushq will cover every mutation up to its
 * generation; one the host already runs will not cover a newer one.
 */
static bool
wasm_blk_needs_flush(struct wasm_blk_dev *sc)
{
	struct bio *last;

	mtx_assert(&wasm_blk_spin, MA_OWNED);
	if ((sc->flags & (WASM_BLK_F_FLUSH | WASM_BLK_F_RO)) !=
	    WASM_BLK_F_FLUSH || wasm_blk_stopping ||
	    sc->gen_done <= sc->gen_flushed)
		return (false);
	if (!TAILQ_EMPTY(&sc->flushing.queue) &&
	    sc->gen_done <= sc->flushing_gen)
		return (false);
	last = TAILQ_LAST(&sc->flushq.queue, bio_queue);
	return (last == NULL || sc->gen_done > BIO_GEN(last));
}

/*
 * Claim the callout if a flush is needed: the seconds until it, or 0 if there
 * is nothing to do. The caller then starts it.
 */
static int
wasm_blk_periodic_claim(struct wasm_blk_dev *sc)
{
	mtx_assert(&wasm_blk_spin, MA_OWNED);
	if (sc->periodic_armed || !wasm_blk_needs_flush(sc))
		return (0);
	sc->periodic_armed = true;
	return (sc->flush_failed ? sc->flush_retry : WASM_BLK_FLUSH_DELAY);
}

static void
wasm_blk_periodic_done(struct bio *bp)
{
	struct wasm_blk_dev *sc = bp->bio_disk->d_drv1;
	int secs;

	mtx_lock_spin(&wasm_blk_spin);
	sc->periodic_busy = false;
	secs = 0;
	if (sc->periodic_late)
		secs = wasm_blk_periodic_claim(sc);
	sc->periodic_late = false;
	/* A mutation completed during a slow flush, and its time is up. */
	if (secs == WASM_BLK_FLUSH_DELAY && !sc->flush_failed)
		secs = -1;
	mtx_unlock_spin(&wasm_blk_spin);
	if (secs != 0)
		callout_reset(&sc->periodic, secs < 0 ? 1 : secs * hz,
		    wasm_blk_periodic, sc);
}

/*
 * The periodic flush, from the callout. It only queues the BIO_FLUSH, which
 * goes to the host once the mutations before it are done.
 */
static void
wasm_blk_periodic(void *arg)
{
	struct wasm_blk_dev *sc = arg;
	struct bio *bp = &sc->periodic_bio;

	mtx_lock_spin(&wasm_blk_spin);
	sc->periodic_armed = false;
	if (!wasm_blk_needs_flush(sc) || sc->periodic_busy) {
		sc->periodic_late = sc->periodic_busy;
		mtx_unlock_spin(&wasm_blk_spin);
		return;
	}
	sc->periodic_busy = true;
	mtx_unlock_spin(&wasm_blk_spin);

	memset(bp, 0, sizeof(*bp));
	bp->bio_cmd = BIO_FLUSH;
	bp->bio_disk = sc->disk;
	bp->bio_done = wasm_blk_periodic_done;
	sc->disk->d_strategy(bp);
}

/*
 * A mutation has completed: count it, tell the flushes that wait for it,
 * and let the mutations behind an ordered one go.
 */
static void
wasm_blk_mutation_done(struct wasm_blk_dev *sc, struct bio *bp, int err)
{
	struct bio *fbp, *next;
	uint64_t gen;
	int secs;
	bool first;

	gen = BIO_GEN(bp);
	first = false;
	mtx_lock_spin(&wasm_blk_spin);
	KASSERT(sc->running > 0 && sc->outstanding >= sc->running,
	    ("wd%u: %u of %u mutations running", sc->unit, sc->running,
	    sc->outstanding));
	sc->outstanding--;
	sc->running--;
	if ((bp->bio_flags & BIO_ORDERED) != 0)
		sc->ordered_busy = false;
	if (gen > sc->gen_done)
		sc->gen_done = gen;
	TAILQ_FOREACH(fbp, &sc->flushq.queue, bio_queue) {
		if (BIO_GEN(fbp) >= gen)
			BIO_WAITS(fbp)--;
	}
	/* A discard the host does not support has changed nothing. */
	if (err != 0 && sc->write_error == 0 &&
	    !(bp->bio_cmd == BIO_DELETE && err == EOPNOTSUPP)) {
		sc->write_error = err;
		first = true;
	}
	secs = wasm_blk_periodic_claim(sc);
	mtx_unlock_spin(&wasm_blk_spin);

	if (first)
		printf("wd%u: %s error %d at %jd: data may be lost, and a "
		    "host sync will fail until the kernel restarts\n",
		    sc->unit, bp->bio_cmd == BIO_WRITE ? "write" : "discard",
		    err, (intmax_t)bp->bio_offset);
	if (secs != 0)
		callout_reset(&sc->periodic, secs * hz, wasm_blk_periodic,
		    sc);

	/* One caller at a time: a request may complete within its submit. */
	for (;;) {
		mtx_lock_spin(&wasm_blk_spin);
		if (sc->releasing) {
			mtx_unlock_spin(&wasm_blk_spin);
			break;
		}
		next = TAILQ_FIRST(&sc->heldq.queue);
		if (next == NULL || sc->ordered_busy ||
		    ((next->bio_flags & BIO_ORDERED) != 0 &&
		    sc->running > 0)) {
			mtx_unlock_spin(&wasm_blk_spin);
			break;
		}
		sc->releasing = true;
		bioq_remove(&sc->heldq, next);
		sc->running++;
		if ((next->bio_flags & BIO_ORDERED) != 0)
			sc->ordered_busy = true;
		mtx_unlock_spin(&wasm_blk_spin);
		wasm_blk_submit_bio(next);
		mtx_lock_spin(&wasm_blk_spin);
		sc->releasing = false;
		mtx_unlock_spin(&wasm_blk_spin);
	}
	wasm_blk_flush_advance(sc);
}

/* Complete a read, write or discard that the driver has accepted. */
static void
wasm_blk_complete_bio(struct bio *bp, int32_t status)
{
	int err;

	err = wasm_blk_map_errno(status);
	if (err != 0)
		atomic_add_64(&wasm_blk_stat_errors, 1);
	if (wasm_blk_is_mutation(bp))
		wasm_blk_mutation_done(bp->bio_disk->d_drv1, bp, err);
	if (err != 0) {
		biofinish(bp, NULL, err);
		return;
	}
	bp->bio_resid = 0;
	biodone(bp);
}

/* The host has finished a device's flush: complete the ones it covers. */
static void
wasm_blk_flush_done(struct wasm_blk_dev *sc, int32_t status)
{
	struct bio_queue_head done;
	struct bio *bp;
	int err, secs;
	bool failed, recovered;

	err = wasm_blk_map_errno(status);
	bioq_init(&done);
	mtx_lock_spin(&wasm_blk_spin);
	wasm_blk_flush_slot(sc)->state = SLOT_FREE;
	while ((bp = bioq_takefirst(&sc->flushing)) != NULL)
		bioq_insert_tail(&done, bp);
	failed = recovered = false;
	if (err == 0) {
		if (sc->flushing_gen > sc->gen_flushed)
			sc->gen_flushed = sc->flushing_gen;
		recovered = sc->flush_failed;
		sc->flush_failed = false;
		sc->flush_retry = 0;
	} else {
		failed = !sc->flush_failed;
		sc->flush_failed = true;
		sc->flush_retry = sc->flush_retry == 0 ? WASM_BLK_FLUSH_DELAY :
		    MIN(sc->flush_retry * 2, WASM_BLK_FLUSH_RETRY);
	}
	/* wasm_blk_periodic_done() does what the callout missed at once. */
	secs = 0;
	if (err != 0 || !sc->periodic_late)
		secs = wasm_blk_periodic_claim(sc);
	mtx_unlock_spin(&wasm_blk_spin);

	if (secs != 0)
		callout_reset(&sc->periodic, secs * hz, wasm_blk_periodic,
		    sc);
	if (failed)
		printf("wd%u: flush error %d\n", sc->unit, err);
	if (recovered)
		printf("wd%u: flushes work again\n", sc->unit);
	if (err != 0)
		atomic_add_64(&wasm_blk_stat_errors, 1);

	while ((bp = bioq_takefirst(&done)) != NULL) {
		if (err != 0)
			biofinish(bp, NULL, err);
		else {
			bp->bio_resid = 0;
			biodone(bp);
		}
	}
}

/*
 * Give the host the device's next flush if the mutations before it are done
 * and no other is running. One host flush serves every flush at the head of
 * the queue that waits for nothing.
 */
static void
wasm_blk_flush_advance(struct wasm_blk_dev *sc)
{
	struct wasm_blk_slot *slot = wasm_blk_flush_slot(sc);
	struct wasm_blk_req *req = &slot->req;
	struct bio *bp;
	int32_t rc;

	for (;;) {
		mtx_lock_spin(&wasm_blk_spin);
		bp = TAILQ_FIRST(&sc->flushq.queue);
		if (slot->state != SLOT_FREE || bp == NULL ||
		    BIO_WAITS(bp) != 0) {
			mtx_unlock_spin(&wasm_blk_spin);
			return;
		}
		slot->state = SLOT_INFLIGHT;
		do {
			sc->flushing_gen = BIO_GEN(bp);
			bioq_remove(&sc->flushq, bp);
			bioq_insert_tail(&sc->flushing, bp);
			bp = TAILQ_FIRST(&sc->flushq.queue);
		} while (bp != NULL && BIO_WAITS(bp) == 0);
		mtx_unlock_spin(&wasm_blk_spin);

		req->dev = sc->unit;
		req->op = WASM_BLK_OP_FLUSH;
		req->sector = 0;
		req->bytes = 0;
		req->nr_segs = 0;
		req->status = 0;
		atomic_add_64(&wasm_blk_stat_flushes, 1);
		rc = wasm_driver_block_submit((uint64_t)(uintptr_t)req);
		if (rc == WASM_BLK_SUBMIT_ASYNC)
			return;

		wasm_blk_flush_done(sc, rc);
	}
}

/* A free slot for bp, or NULL. */
static struct wasm_blk_slot *
wasm_blk_take_slot(struct bio *bp)
{
	uint32_t i;

	mtx_assert(&wasm_blk_spin, MA_OWNED);
	for (i = 0; i < WASM_BLK_SLOTS; i++) {
		if (wasm_blk_slots[i].state == SLOT_FREE) {
			wasm_blk_slots[i].state = SLOT_INFLIGHT;
			wasm_blk_slots[i].bp = bp;
			return (&wasm_blk_slots[i]);
		}
	}
	return (NULL);
}

static void
wasm_blk_free_slot(struct wasm_blk_slot *slot)
{
	mtx_lock_spin(&wasm_blk_spin);
	slot->bp = NULL;
	slot->state = SLOT_FREE;
	mtx_unlock_spin(&wasm_blk_spin);
}

static void wasm_blk_start(struct wasm_blk_slot *slot);

/*
 * Start the requests that wait for a slot, oldest first, while there are
 * slots. One caller at a time: a request may complete within its submit.
 */
static void
wasm_blk_drain_pending(void)
{
	struct wasm_blk_slot *slot;
	struct bio *bp;

	for (;;) {
		mtx_lock_spin(&wasm_blk_spin);
		slot = NULL;
		bp = TAILQ_FIRST(&wasm_blk_pending.queue);
		if (!wasm_blk_draining && bp != NULL)
			slot = wasm_blk_take_slot(bp);
		if (slot == NULL) {
			mtx_unlock_spin(&wasm_blk_spin);
			return;
		}
		bioq_remove(&wasm_blk_pending, bp);
		wasm_blk_draining = true;
		mtx_unlock_spin(&wasm_blk_spin);

		wasm_blk_start(slot);

		mtx_lock_spin(&wasm_blk_spin);
		wasm_blk_draining = false;
		mtx_unlock_spin(&wasm_blk_spin);
	}
}

/* Start an accepted read, write or discard, or queue it for a slot. */
static void
wasm_blk_submit_bio(struct bio *bp)
{
	struct wasm_blk_slot *slot;

	mtx_lock_spin(&wasm_blk_spin);
	slot = NULL;
	if (TAILQ_EMPTY(&wasm_blk_pending.queue))
		slot = wasm_blk_take_slot(bp);
	if (slot == NULL)
		bioq_insert_tail(&wasm_blk_pending, bp);
	mtx_unlock_spin(&wasm_blk_spin);
	if (slot != NULL)
		wasm_blk_start(slot);
	wasm_blk_drain_pending();
}

/* Give the host the request in a slot. */
static void
wasm_blk_start(struct wasm_blk_slot *slot)
{
	struct bio *bp = slot->bp;
	struct wasm_blk_dev *sc = bp->bio_disk->d_drv1;
	struct wasm_blk_req *req;
	int32_t rc;
	uint32_t op;

	op = bp->bio_cmd == BIO_READ ? WASM_BLK_OP_READ :
	    bp->bio_cmd == BIO_WRITE ? WASM_BLK_OP_WRITE :
	    WASM_BLK_OP_DISCARD;

	req = &slot->req;
	req->dev = sc->unit;
	req->op = op;
	req->sector = (uint64_t)bp->bio_offset / WASM_BLK_SECTOR_SIZE;
	req->bytes = (uint64_t)bp->bio_bcount;
	req->status = 0;

	if (op == WASM_BLK_OP_READ || op == WASM_BLK_OP_WRITE) {
		if ((bp->bio_flags & BIO_UNMAPPED) != 0) {
			uint64_t rem = (uint64_t)bp->bio_bcount;
			uint32_t nseg = 0;
			int i;

			for (i = 0; i < bp->bio_ma_n && rem > 0; i++) {
				uint64_t pgoff = (i == 0) ?
				    (uint64_t)bp->bio_ma_offset : 0;
				uint64_t chunk = MIN(rem,
				    (uint64_t)PAGE_SIZE - pgoff);
				uint64_t addr = (uint64_t)PHYS_TO_DMAP(
				    VM_PAGE_TO_PHYS(bp->bio_ma[i])) + pgoff;

				if (nseg > 0 &&
				    req->segs[nseg - 1].addr +
				    req->segs[nseg - 1].len == addr) {
					req->segs[nseg - 1].len += chunk;
				} else {
					if (nseg >= WASM_BLK_MAX_SEGS) {
						wasm_blk_free_slot(slot);
						wasm_blk_complete_bio(bp,
						    -WASM_BLK_HOST_EIO);
						return;
					}
					req->segs[nseg].addr = addr;
					req->segs[nseg].len = chunk;
					nseg++;
				}
				rem -= chunk;
			}
			if (rem != 0 || nseg == 0) {
				wasm_blk_free_slot(slot);
				wasm_blk_complete_bio(bp, -WASM_BLK_HOST_EIO);
				return;
			}
			req->nr_segs = nseg;
		} else {
			req->nr_segs = 1;
			req->segs[0].addr = (uint64_t)(uintptr_t)bp->bio_data;
			req->segs[0].len = (uint64_t)bp->bio_bcount;
		}
	} else {
		req->nr_segs = 0;
	}

	switch (op) {
	case WASM_BLK_OP_READ:
		atomic_add_64(&wasm_blk_stat_reads, 1);
		break;
	case WASM_BLK_OP_WRITE:
		atomic_add_64(&wasm_blk_stat_writes, 1);
		break;
	case WASM_BLK_OP_DISCARD:
		atomic_add_64(&wasm_blk_stat_discards, 1);
		break;
	}

	rc = wasm_driver_block_submit((uint64_t)(uintptr_t)req);
	if (rc == WASM_BLK_SUBMIT_ASYNC)
		return;

	wasm_blk_free_slot(slot);
	wasm_blk_complete_bio(bp, rc);
}

/* Queue a BIO_FLUSH behind the mutations accepted so far. */
static void
wasm_blk_queue_flush(struct wasm_blk_dev *sc, struct bio *bp)
{
	mtx_lock_spin(&wasm_blk_spin);
	BIO_GEN(bp) = sc->gen_accepted;
	BIO_WAITS(bp) = sc->outstanding;
	bioq_insert_tail(&sc->flushq, bp);
	mtx_unlock_spin(&wasm_blk_spin);
	wasm_blk_flush_advance(sc);
}

/*
 * Accept a write or a discard: from here on flushes wait for it. A
 * BIO_ORDERED one waits for the mutations before it, and those after it wait
 * for it. (BIO_ORDERED on a flush does not hold back later mutations.)
 */
static void
wasm_blk_accept(struct wasm_blk_dev *sc, struct bio *bp)
{
	bool hold, ordered;

	ordered = (bp->bio_flags & BIO_ORDERED) != 0;
	mtx_lock_spin(&wasm_blk_spin);
	BIO_GEN(bp) = ++sc->gen_accepted;
	sc->outstanding++;
	hold = sc->ordered_busy || !TAILQ_EMPTY(&sc->heldq.queue) ||
	    (ordered && sc->running > 0);
	if (hold)
		bioq_insert_tail(&sc->heldq, bp);
	else {
		sc->running++;
		sc->ordered_busy = ordered;
	}
	mtx_unlock_spin(&wasm_blk_spin);
	if (!hold)
		wasm_blk_submit_bio(bp);
}

static void
wasm_blk_strategy(struct bio *bp)
{
	struct wasm_blk_dev *sc;

	sc = bp->bio_disk->d_drv1;
	if (sc == NULL) {
		biofinish(bp, NULL, ENODEV);
		return;
	}

	switch (bp->bio_cmd) {
	case BIO_READ:
		break;
	case BIO_WRITE:
	case BIO_DELETE:
		if ((sc->flags & WASM_BLK_F_RO) != 0) {
			biofinish(bp, NULL, EROFS);
			return;
		}
		if (bp->bio_cmd == BIO_DELETE &&
		    (sc->flags & WASM_BLK_F_DISCARD) == 0) {
			biofinish(bp, NULL, EOPNOTSUPP);
			return;
		}
		break;
	case BIO_FLUSH:
		if ((sc->flags & WASM_BLK_F_FLUSH) == 0) {
			bp->bio_resid = 0;
			biodone(bp);
			return;
		}
		wasm_blk_queue_flush(sc, bp);
		return;
	default:
		biofinish(bp, NULL, EOPNOTSUPP);
		return;
	}

	if ((bp->bio_offset % WASM_BLK_SECTOR_SIZE) != 0 ||
	    (bp->bio_bcount % WASM_BLK_SECTOR_SIZE) != 0 ||
	    bp->bio_offset < 0 ||
	    (uint64_t)bp->bio_offset + (uint64_t)bp->bio_bcount > sc->size) {
		biofinish(bp, NULL, EIO);
		return;
	}

	if (wasm_blk_is_mutation(bp))
		wasm_blk_accept(sc, bp);
	else
		wasm_blk_submit_bio(bp);
}

static int
wasm_blk_open(struct disk *dp __unused)
{
	return (0);
}

static void wasm_blk_reap_fn(void *ctx, int pending);

/*
 * Flush a device and wait for it by polling, for the last close and shutdown:
 * it completes requests itself, so it does not depend on taskqueue_fast. It
 * sleeps between two looks, as another thread may be in the middle of
 * submitting or completing a request and must be able to go on, whatever its
 * priority. After a panic nothing else runs; then it only polls.
 */
static int
wasm_blk_flush_poll(struct wasm_blk_dev *sc)
{
	struct bio bio;

	if (sc == NULL || (sc->flags & WASM_BLK_F_FLUSH) == 0 ||
	    (sc->flags & WASM_BLK_F_RO) != 0)
		return (0);

	memset(&bio, 0, sizeof(bio));
	bio.bio_cmd = BIO_FLUSH;
	bio.bio_disk = sc->disk;
	wasm_blk_strategy(&bio);
	while ((atomic_load_acq_16(&bio.bio_flags) & BIO_DONE) == 0) {
		wasm_poll_irqs();
		wasm_blk_reap_fn(NULL, 0);
		if ((atomic_load_acq_16(&bio.bio_flags) & BIO_DONE) != 0)
			break;
		/* biodone() wakes &bio; a wakeup missed costs one tick. */
		if (cold || SCHEDULER_STOPPED())
			wasm_idle(1000000);
		else
			(void)tsleep(&bio, PRIBIO, "wdflush", 1);
	}
	return (bio.bio_error);
}

/*
 * Flush every writable disk, for wasm_sync.c: 0 once all that the disks had
 * completed before the call is durable. It sleeps. It fails for a disk that
 * cannot flush but has been written, and for one that has lost a write.
 */
int
wasm_blk_sync(void)
{
	struct wasm_blk_dev *sc;
	struct bio *bp;
	uint64_t gen;
	uint32_t dev;
	int err, error;

	error = 0;
	for (dev = 0; dev < WASM_BLK_MAX_DEVS; dev++) {
		sc = &wasm_blk_devs[dev];
		if (sc->disk == NULL || (sc->flags & WASM_BLK_F_RO) != 0)
			continue;
		err = 0;
		if ((sc->flags & WASM_BLK_F_FLUSH) != 0) {
			bp = g_alloc_bio();
			bp->bio_cmd = BIO_FLUSH;
			bp->bio_disk = sc->disk;
			wasm_blk_strategy(bp);
			err = biowait(bp, "wdsync");
			g_destroy_bio(bp);
		}
		mtx_lock_spin(&wasm_blk_spin);
		gen = sc->gen_accepted;
		if (err == 0)
			err = sc->write_error;
		mtx_unlock_spin(&wasm_blk_spin);
		if (err == 0 && (sc->flags & WASM_BLK_F_FLUSH) == 0 &&
		    gen != 0)
			err = EOPNOTSUPP;
		if (error == 0)
			error = err;
	}
	return (error);
}

static int
wasm_blk_close(struct disk *dp)
{
	(void)wasm_blk_flush_poll(dp->d_drv1);
	return (0);
}

/* Shutdown writes back the file systems next, and flushes after that. */
static void
wasm_blk_shutdown_pre(void *arg __unused, int howto __unused)
{
	mtx_lock_spin(&wasm_blk_spin);
	wasm_blk_stopping = true;
	mtx_unlock_spin(&wasm_blk_spin);
}

static void
wasm_blk_shutdown(void *arg __unused, int howto __unused)
{
	uint32_t dev;
	int err;

	for (dev = 0; dev < WASM_BLK_MAX_DEVS; dev++) {
		if (wasm_blk_devs[dev].disk != NULL) {
			err = wasm_blk_flush_poll(&wasm_blk_devs[dev]);
			if (err != 0)
				printf("wd%u: flush error %d at shutdown\n",
				    dev, err);
		}
	}
}

/*
 * Fast-interrupt handler invoked by wasm_poll_irqs() on WASM_IRQ_BLOCK (3).
 * Never calls biodone() here (runs under critical_enter / intr_disable);
 * reaps completed request pointers into the lock-protected ring and schedules
 * taskqueue_fast to deliver GEOM completions in thread context.
 */
static void
wasm_blk_intr(void *arg __unused)
{
	uint64_t ptr;
	uintptr_t base, off;
	uint32_t idx;
	bool woke;

	base = (uintptr_t)&wasm_blk_slots[0];
	woke = false;

	while ((ptr = wasm_driver_block_reap()) != 0) {
		if (ptr < base)
			continue;
		off = (uintptr_t)ptr - base;
		if ((off % sizeof(struct wasm_blk_slot)) != 0)
			continue;
		idx = (uint32_t)(off / sizeof(struct wasm_blk_slot));
		if (idx >= WASM_BLK_NSLOTS)
			continue;

		mtx_lock_spin(&wasm_blk_spin);
		if (wasm_blk_slots[idx].state == SLOT_INFLIGHT) {
			wasm_blk_slots[idx].state = SLOT_DONE;
			wasm_blk_done_ring[wasm_blk_done_tail %
			    WASM_BLK_NSLOTS] = idx;
			wasm_blk_done_tail++;
			woke = true;
		}
		mtx_unlock_spin(&wasm_blk_spin);
	}

	if (woke)
		taskqueue_enqueue(taskqueue_fast, &wasm_blk_reap_task);
}

static void
wasm_blk_reap_fn(void *ctx __unused, int pending __unused)
{
	struct wasm_blk_dev *sc;
	struct wasm_blk_slot *slot;
	struct bio *bp;
	int32_t status;
	uint32_t idx;

	for (;;) {
		mtx_lock_spin(&wasm_blk_spin);
		if (wasm_blk_done_head == wasm_blk_done_tail) {
			mtx_unlock_spin(&wasm_blk_spin);
			break;
		}
		idx = wasm_blk_done_ring[wasm_blk_done_head % WASM_BLK_NSLOTS];
		wasm_blk_done_head++;
		slot = &wasm_blk_slots[idx];
		bp = slot->bp;
		status = slot->req.status;
		if (idx < WASM_BLK_SLOTS) {
			slot->bp = NULL;
			slot->state = SLOT_FREE;
		}
		mtx_unlock_spin(&wasm_blk_spin);

		atomic_add_64(&wasm_blk_stat_async, 1);
		if (idx < WASM_BLK_SLOTS)
			wasm_blk_complete_bio(bp, status);
		else {
			sc = &wasm_blk_devs[idx - WASM_BLK_SLOTS];
			wasm_blk_flush_done(sc, status);
			wasm_blk_flush_advance(sc);
		}
	}

	wasm_blk_drain_pending();
}

/* dev.wasm_blk.wdN: what is durable, and what went wrong. */
static void
wasm_blk_add_sysctls(struct wasm_blk_dev *sc)
{
	struct sysctl_oid_list *list;
	struct sysctl_oid *node;
	char name[8];

	snprintf(name, sizeof(name), "wd%u", sc->unit);
	node = SYSCTL_ADD_NODE(NULL, SYSCTL_STATIC_CHILDREN(_dev_wasm_blk),
	    OID_AUTO, name, CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, "Disk");
	list = SYSCTL_CHILDREN(node);
	SYSCTL_ADD_U64(NULL, list, OID_AUTO, "accepted", CTLFLAG_RD,
	    &sc->gen_accepted, 0, "Newest write or discard accepted");
	SYSCTL_ADD_U64(NULL, list, OID_AUTO, "completed", CTLFLAG_RD,
	    &sc->gen_done, 0, "Newest write or discard completed");
	SYSCTL_ADD_U64(NULL, list, OID_AUTO, "flushed", CTLFLAG_RD,
	    &sc->gen_flushed, 0, "Newest write or discard flushed");
	SYSCTL_ADD_INT(NULL, list, OID_AUTO, "write_error", CTLFLAG_RD,
	    &sc->write_error, 0, "Error of the first failed write or discard");
	SYSCTL_ADD_BOOL(NULL, list, OID_AUTO, "flush_failed", CTLFLAG_RD,
	    &sc->flush_failed, 0, "The last flush failed");
}

static void
wasm_blk_init(void *dummy __unused)
{
	struct wasm_blk_info info;
	struct wasm_blk_dev *sc;
	struct disk *dp;
	uint32_t dev;

	mtx_init(&wasm_blk_spin, "wasm_blk", NULL, MTX_SPIN);
	bioq_init(&wasm_blk_pending);
	TASK_INIT(&wasm_blk_reap_task, 0, wasm_blk_reap_fn, NULL);
	wasm_intr_establish(WASM_IRQ_BLOCK, wasm_blk_intr, NULL);
	EVENTHANDLER_REGISTER(shutdown_pre_sync, wasm_blk_shutdown_pre, NULL,
	    SHUTDOWN_PRI_FIRST);
	EVENTHANDLER_REGISTER(shutdown_post_sync, wasm_blk_shutdown, NULL,
	    SHUTDOWN_PRI_LAST);

	for (dev = 0; dev < WASM_BLK_MAX_DEVS; dev++) {
		memset(&info, 0, sizeof(info));
		if (wasm_driver_block_info(dev, (uint64_t)(uintptr_t)&info) != 0)
			break;
		if (info.size == 0 || (info.size % WASM_BLK_SECTOR_SIZE) != 0)
			continue;

		sc = &wasm_blk_devs[dev];
		sc->unit = dev;
		sc->size = info.size;
		sc->flags = info.flags;
		sc->block_size = (info.block_size >= WASM_BLK_SECTOR_SIZE) ?
		    info.block_size : WASM_BLK_SECTOR_SIZE;
		bioq_init(&sc->heldq);
		bioq_init(&sc->flushq);
		bioq_init(&sc->flushing);
		callout_init(&sc->periodic, 1);

		dp = disk_alloc();
		dp->d_open = wasm_blk_open;
		dp->d_close = wasm_blk_close;
		dp->d_strategy = wasm_blk_strategy;
		dp->d_name = "wd";
		dp->d_unit = dev;
		dp->d_sectorsize = sc->block_size;
		dp->d_mediasize = sc->size;
		dp->d_maxsize = WASM_BLK_MAX_IO;
		dp->d_flags = DISKFLAG_UNMAPPED_BIO;
		if ((sc->flags & WASM_BLK_F_FLUSH) != 0)
			dp->d_flags |= DISKFLAG_CANFLUSHCACHE;
		if ((sc->flags & WASM_BLK_F_DISCARD) != 0)
			dp->d_flags |= DISKFLAG_CANDELETE;
		dp->d_drv1 = sc;
		sc->disk = dp;

		wasm_blk_add_sysctls(sc);
		disk_create(dp, DISK_VERSION);
		wasm_blk_ndevs++;
		printf("wd%u: <wasm-blk> %ju MiB (%ju bytes, %uB sectors%s%s%s)\n",
		    dev, (uintmax_t)(sc->size >> 20), (uintmax_t)sc->size,
		    sc->block_size,
		    (sc->flags & WASM_BLK_F_RO) ? ", RO" : "",
		    (sc->flags & WASM_BLK_F_FLUSH) ? ", FLUSH" : "",
		    (sc->flags & WASM_BLK_F_DISCARD) ? ", DISCARD" : "");
	}
}

SYSINIT(wasm_blk, SI_SUB_DRIVERS, SI_ORDER_ANY, wasm_blk_init, NULL);
