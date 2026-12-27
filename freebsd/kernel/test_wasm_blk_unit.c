/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (C) 2026 Almanack LLC */
/*
 * Unit tests of clean_src/wasm_blk.c on the build machine, run by
 * test_wasm_blk_unit.mjs, which strips the driver's #include lines. The host,
 * the clock and the scheduler are models here. Wherever the driver could be
 * preempted (each release of its spin lock, each host call), t_stress may run
 * another thread's work to its end, and the t_threads tests switch between
 * threads (coroutines on pthreads, of which one runs at a time).
 */
#include <sys/types.h>
#include <sys/queue.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef MIN
#define	MIN(a, b)	((a) < (b) ? (a) : (b))
#undef __unused
#define	__unused	__attribute__((unused))
#undef __packed
#define	__packed	__attribute__((packed))
#undef __offsetof
#define	__offsetof(t, f)	__builtin_offsetof(t, f)
#define	CHECK(x) do { if (!(x)) { fprintf(stderr,			\
	"FAILED %s:%d: %s (seed %u)\n", __func__, __LINE__, #x, seed);	\
	exit(1); } } while (0)
#define	KASSERT(x, msg)	CHECK(x)

static unsigned seed;
static char console[1 << 16];
static size_t conslen;

static int
kprintf(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(console + conslen, sizeof(console) - conslen, fmt, ap);
	va_end(ap);
	conslen = MIN(conslen + n, sizeof(console) / 2);
	return (n);
}

/*
 * Threads of the guest: step() runs one until it reaches a point where
 * the scheduler may switch, or ends.
 */
struct co {
	pthread_t t;
	pthread_cond_t cv;
	void (*fn)(void *);
	void *arg;
	bool run, done;
	bool no_preempt;	/* switch only where it sleeps */
};
static pthread_mutex_t co_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t co_main = PTHREAD_COND_INITIALIZER;
static struct co *cur;

static void *
co_start(void *arg)
{
	struct co *c = arg;

	pthread_mutex_lock(&co_mtx);
	while (!c->run)
		pthread_cond_wait(&c->cv, &co_mtx);
	c->fn(c->arg);
	c->done = true;
	cur = NULL;
	pthread_cond_signal(&co_main);
	pthread_mutex_unlock(&co_mtx);
	return (NULL);
}
static struct co *
co_new(void (*fn)(void *), void *arg)
{
	struct co *c = calloc(1, sizeof(*c));

	c->fn = fn;
	c->arg = arg;
	pthread_cond_init(&c->cv, NULL);
	CHECK(pthread_create(&c->t, NULL, co_start, c) == 0);
	return (c);
}
static void
step(struct co *c)
{
	CHECK(cur == NULL && !c->done);
	pthread_mutex_lock(&co_mtx);
	cur = c;
	c->run = true;
	pthread_cond_signal(&c->cv);
	while (cur != NULL)
		pthread_cond_wait(&co_main, &co_mtx);
	pthread_mutex_unlock(&co_mtx);
}
static void
co_switch(void)		/* with co_mtx held, as all of a thread runs */
{
	struct co *c = cur;

	c->run = false;
	cur = NULL;
	pthread_cond_signal(&co_main);
	while (!c->run)
		pthread_cond_wait(&c->cv, &co_mtx);
}
static void
co_free(struct co *c)
{
	CHECK(c->done);
	pthread_join(c->t, NULL);
	pthread_cond_destroy(&c->cv);
	free(c);
}

/* Locks. One CPU: a contended spin lock is a bug. */
struct mtx { bool held; };
#define	MTX_SPIN	0
#define	MA_OWNED	0
static int nlocks, in_intr;
static void preempt(void);
#define	mtx_init(m, n, t, f)	((m)->held = false)
#define	mtx_assert(m, w)	CHECK((m)->held)
#define	mtx_lock_spin(m) do { CHECK(!(m)->held); (m)->held = true;	\
	nlocks++; } while (0)
#define	mtx_unlock_spin(m) do { CHECK((m)->held); (m)->held = false;	\
	nlocks--; preempt(); } while (0)

/* bio */
#define	BIO_READ	1
#define	BIO_WRITE	2
#define	BIO_DELETE	3
#define	BIO_FLUSH	5
#define	BIO_ERROR	0x01
#define	BIO_DONE	0x02
#define	BIO_ORDERED	0x08
#define	BIO_UNMAPPED	0x10
typedef struct { uint64_t pa; } *vm_page_t;
struct disk;
struct bio {
	uint16_t bio_cmd, bio_flags;
	struct disk *bio_disk;
	off_t bio_offset;
	long bio_bcount, bio_resid;
	char *bio_data;
	vm_page_t *bio_ma;
	int bio_ma_offset, bio_ma_n, bio_error;
	void (*bio_done)(struct bio *);
	void *bio_driver1, *bio_driver2;
	TAILQ_ENTRY(bio) bio_queue;
	/* the test's */
	int id;
	uint64_t need;	/* the host's clock when all it covers was done */
};
struct bio_queue_head { TAILQ_HEAD(bio_queue, bio) queue; };
#define	bioq_init(h)	TAILQ_INIT(&(h)->queue)
#define	bioq_remove(h, b)	TAILQ_REMOVE(&(h)->queue, b, bio_queue)
#define	bioq_insert_tail(h, b)	TAILQ_INSERT_TAIL(&(h)->queue, b, bio_queue)
static struct bio *
bioq_takefirst(struct bio_queue_head *h)
{
	struct bio *b = TAILQ_FIRST(&h->queue);

	if (b != NULL)
		bioq_remove(h, b);
	return (b);
}
static void
biodone(struct bio *b)
{
	CHECK(nlocks == 0 && !in_intr && (b->bio_flags & BIO_DONE) == 0);
	if (b->bio_done != NULL)
		b->bio_done(b);
	else
		b->bio_flags |= BIO_DONE;
}
static void
biofinish(struct bio *b, void *stat __unused, int error)
{
	b->bio_error = error;
	b->bio_flags |= BIO_ERROR;
	biodone(b);
}
#define	g_alloc_bio()	((struct bio *)calloc(1, sizeof(struct bio)))
#define	g_destroy_bio(b)	free(b)

struct disk {
	int (*d_open)(struct disk *), (*d_close)(struct disk *);
	void (*d_strategy)(struct bio *);
	const char *d_name;
	unsigned d_unit, d_sectorsize, d_flags;
	uint64_t d_mediasize, d_maxsize;
	void *d_drv1;
};
#define	DISKFLAG_UNMAPPED_BIO	1
#define	DISKFLAG_CANFLUSHCACHE	2
#define	DISKFLAG_CANDELETE	4
#define	DISK_VERSION	0
#define	disk_alloc()	((struct disk *)calloc(1, sizeof(struct disk)))
#define	disk_create(d, v)	((void)(d))

/* Time in ticks of 10 ms; one callout per device. */
#define	hz	100
struct callout { void (*c_func)(void *); void *arg; bool pending; int64_t at; };
static int64_t now;
#define	callout_init(c, m)	memset(c, 0, sizeof(*(c)))
static void
callout_reset(struct callout *c, int t, void (*fn)(void *), void *arg)
{
	/* The driver never moves a deadline it has set. */
	CHECK(!c->pending && nlocks == 0 && t > 0);
	*c = (struct callout){ fn, arg, true, now + t };
}

struct task { void (*fn)(void *, int); bool pending; };
#define	TASK_INIT(t, p, f, c)	(*(t) = (struct task){ f, false })
#define	taskqueue_fast	0
#define	taskqueue_enqueue(q, t)	((t)->pending = true)
#define	EVENTHANDLER_REGISTER(ev, fn, a, p)	((void)(fn))
#define	SYSINIT(n, s, o, f, a)	struct swallow_##n
#define	SYSCTL_NODE(...)	int sysctl_node __unused
#define	SYSCTL_U32(a, b, name, ...)	struct swallow_u32_##name
#define	SYSCTL_U64(a, b, name, ...)	struct swallow_u64_##name
struct sysctl_oid_list; struct sysctl_oid;
#define	SYSCTL_ADD_NODE(...)	NULL
#define	SYSCTL_CHILDREN(n)	((void)(n), NULL)
#define	SYSCTL_ADD_U64(c, l, ...)	((void)(l))
#define	SYSCTL_ADD_INT(c, l, ...)	((void)(l))
#define	SYSCTL_ADD_BOOL(c, l, ...)	((void)(l))
#define	atomic_add_64(p, v)	(*(p) += (v))
#define	atomic_load_acq_16(p)	(*(p))
#define	PAGE_SIZE	4096
#define	VM_PAGE_TO_PHYS(m)	((m)->pa)
#define	PHYS_TO_DMAP(a)	(a)
#define	WASM_IRQ_BLOCK	3
#define	PRIBIO	0
static int tsleep(const void *ch, int pri, const char *msg, int t);
static int cold;
#define	SCHEDULER_STOPPED()	false
static void (*irq_handler)(void *);
#define	wasm_intr_establish(n, f, a)	(irq_handler = (f))
static void wasm_poll_irqs(void);
static void wasm_idle(int64_t ns);
static int biowait(struct bio *b, const char *w);
#define	printf	kprintf
#include "wasm_blk_stripped.c"
#undef printf

/* The host: requests finish when the test says so, in any order. */
struct hreq {
	struct wasm_blk_req *r;
	struct bio *bp;
	bool done;
	uint64_t submitted;
};
static struct hreq hq[WASM_BLK_NSLOTS * 2];
static int nhq;
static uint64_t hclock;			/* counts host events */
static uint32_t dev_flags[WASM_BLK_MAX_DEVS];
static int ndevs, fail_write, fail_flush, fail_discard;
static bool host_sync;			/* finish within the submit */
static bool host_auto;			/* wasm_idle() finishes everything */
static int nflush[WASM_BLK_MAX_DEVS], nsubmit;
static uint64_t good_flush[WASM_BLK_MAX_DEVS];	/* submit time of the newest */

/* The oracle: every mutation, in the order in which the driver took it. */
struct mut { int dev; bool ordered, started, finished; uint64_t done_at; };
static struct mut muts[1 << 16];
static int nmuts;

int32_t
wasm_driver_block_info(uint32_t dev, uint64_t p)
{
	struct wasm_blk_info i = { 1 << 30, 0, 512 };

	if ((int)dev >= ndevs)
		return (-19);
	i.flags = dev_flags[dev];
	memcpy((void *)p, &i, sizeof(i));
	return (0);
}

static int32_t
host_finish(struct wasm_blk_req *r, struct bio *bp, uint64_t submitted)
{
	hclock++;
	if (r->op == WASM_BLK_OP_FLUSH) {
		if (fail_flush)
			return (fail_flush);
		if (submitted > good_flush[r->dev])
			good_flush[r->dev] = submitted;
		return (0);
	}
	if (r->op == WASM_BLK_OP_READ)
		return (0);
	muts[bp->id].finished = true;
	muts[bp->id].done_at = hclock;
	return (r->op == WASM_BLK_OP_WRITE ? fail_write : fail_discard);
}

int32_t
wasm_driver_block_submit(uint64_t p)
{
	struct wasm_blk_req *r = (void *)p;
	struct wasm_blk_slot *s = (void *)p;
	struct bio *bp = r->op == WASM_BLK_OP_FLUSH ? NULL : s->bp;
	uint64_t at;
	int32_t rc;
	int i;

	CHECK(nlocks == 0 && !in_intr);
	at = ++hclock;
	nsubmit++;
	if (r->op == WASM_BLK_OP_FLUSH) {
		nflush[r->dev]++;
		for (i = 0; i < nhq; i++)	/* one at a time */
			CHECK(hq[i].r != r);
	} else if (r->op != WASM_BLK_OP_READ) {
		CHECK(!muts[bp->id].started);
		muts[bp->id].started = true;
		for (i = 0; i < nmuts; i++) {
			if (i == bp->id || muts[i].dev != (int)r->dev)
				continue;
			if (i < bp->id && (muts[i].ordered ||
			    muts[bp->id].ordered))
				CHECK(muts[i].finished);
			if (i > bp->id && (muts[i].ordered ||
			    muts[bp->id].ordered))
				CHECK(!muts[i].started);
		}
	}
	preempt();
	if (host_sync) {
		rc = host_finish(r, bp, at);
		preempt();
		return (rc);
	}
	CHECK(nhq < (int)(sizeof(hq) / sizeof(hq[0])));
	hq[nhq++] = (struct hreq){ r, bp, false, at };
	return (WASM_BLK_SUBMIT_ASYNC);
}

uint64_t
wasm_driver_block_reap(void)
{
	uint64_t p;
	int i;

	for (i = 0; i < nhq; i++) {
		if (hq[i].done) {
			p = (uint64_t)hq[i].r;
			hq[i] = hq[--nhq];
			return (p);
		}
	}
	return (0);
}

/* Finish the i-th request the host has. */
static void
finish(int i)
{
	CHECK(i < nhq);
	if (hq[i].done)
		return;
	hq[i].r->status = host_finish(hq[i].r, hq[i].bp, hq[i].submitted);
	hq[i].done = true;
}

static void
wasm_poll_irqs(void)
{
	CHECK(nlocks == 0);
	in_intr++;
	irq_handler(NULL);
	in_intr--;
}

static void
run_task(void)
{
	if (wasm_blk_reap_task.pending) {
		wasm_blk_reap_task.pending = false;
		wasm_blk_reap_task.fn(NULL, 0);
	}
}

static void
irq(void)
{
	wasm_poll_irqs();
	run_task();
}

/* Finish the first request with this operation, and deliver it. */
static void
finish_op(uint32_t op)
{
	int i;

	for (i = 0; i < nhq && hq[i].r->op != op; i++)
		;
	finish(i);
	irq();
}

static int
count(uint32_t op)
{
	int i, n;

	for (i = n = 0; i < nhq; i++)
		n += hq[i].r->op == op;
	return (n);
}

static void
settle(void)
{
	while (nhq > 0 || wasm_blk_reap_task.pending) {
		while (nhq > 0) {
			finish(nhq - 1);
			wasm_poll_irqs();
		}
		run_task();
	}
}

static void
wasm_idle(int64_t ns __unused)
{
	static int spins;

	/* A thread that idles here keeps the others from running. */
	spins = cur != NULL ? spins + 1 : 0;
	CHECK(spins < 1000);
	if (host_auto && nhq > 0)
		finish(0);
}

static int
tsleep(const void *ch __unused, int pri __unused, const char *msg __unused,
    int t)
{
	CHECK(nlocks == 0 && !in_intr && t > 0);
	if (cur != NULL)
		co_switch();
	else
		wasm_idle(0);
	return (0);
}

static int
biowait(struct bio *b, const char *w __unused)
{
	int n;

	while (cur != NULL && (b->bio_flags & BIO_DONE) == 0)
		co_switch();
	for (n = 0; (b->bio_flags & BIO_DONE) == 0; n++) {
		CHECK(n < 100000 && host_auto);
		wasm_idle(0);
		irq();
	}
	return (b->bio_error);
}

static void
callouts(void)
{
	struct callout *c;
	int i;

	for (i = 0; i < ndevs; i++) {
		c = &wasm_blk_devs[i].periodic;
		if (c->pending && c->at <= now) {
			c->pending = false;
			c->c_func(c->arg);
		}
	}
}

/* Let time pass; `finishing`: the host works meanwhile. */
static void
pass(int ticks, bool finishing)
{
	while (ticks-- > 0) {
		now++;
		callouts();
		if (finishing)
			settle();
	}
}

#define	DONE(b)	(((b)->bio_flags & BIO_DONE) != 0)
static int live;			/* the test's bios not yet done */

static void
bio_check(struct bio *b)
{
	int dev = b->bio_disk->d_unit;

	CHECK(!DONE(b));		/* only once */
	live--;
	if (b->bio_cmd == BIO_FLUSH && b->bio_error == 0 &&
	    (dev_flags[dev] & WASM_BLK_F_FLUSH) != 0) {
		int i;

		/* A good flush began after the last mutation it covers. */
		for (i = 0; i < b->id; i++) {
			if (muts[i].dev == dev)
				CHECK(muts[i].finished &&
				    good_flush[dev] > muts[i].done_at);
		}
	}
	b->bio_flags |= BIO_DONE;
}

static struct bio *
io(int dev, int cmd, int flags)
{
	static char data[512];
	struct bio *b = calloc(1, sizeof(*b));

	b->bio_cmd = cmd;
	b->bio_flags = flags;
	b->bio_disk = wasm_blk_devs[dev].disk;
	b->bio_done = bio_check;
	live++;
	b->id = nmuts;
	if (cmd != BIO_FLUSH) {
		b->bio_bcount = 512;
		b->bio_data = data;
	}
	if (cmd == BIO_WRITE || cmd == BIO_DELETE) {
		CHECK(nmuts < (int)(sizeof(muts) / sizeof(muts[0])));
		/* The driver refuses a discard here: nothing to track. */
		bool refused = cmd == BIO_DELETE &&
		    (dev_flags[dev] & WASM_BLK_F_DISCARD) == 0;
		muts[nmuts++] = (struct mut){ .dev = refused ? -1 : dev,
		    .ordered = (flags & BIO_ORDERED) != 0 };
	}
	b->bio_disk->d_strategy(b);
	return (b);
}

static int stress;			/* chance in 100 to preempt */
static int depth;

static void
preempt(void)
{
	if (cur != NULL) {
		if (nlocks == 0 && !in_intr && !cur->no_preempt)
			co_switch();
		return;
	}
	if (stress == 0 || nlocks != 0 || in_intr || depth >= 6 ||
	    rand() % 100 >= stress)
		return;
	depth++;
	/* Above 2000 mutations only finish work: each preemption adds some. */
	switch (rand() % (nmuts < 2000 ? 8 : 5)) {
	case 0: case 1:
		if (nhq > 0)
			finish(rand() % nhq);
		break;
	case 2:
		wasm_poll_irqs();
		break;
	case 3:
		/* taskqueue_fast has one thread. */
		break;
	case 4:
		now += rand() % 60;
		callouts();
		break;
	case 5:
		io(rand() % ndevs, BIO_WRITE, rand() % 6 ? 0 : BIO_ORDERED);
		break;
	case 6:
		io(rand() % ndevs, rand() % 2 ? BIO_READ : BIO_DELETE, 0);
		break;
	case 7:
		io(rand() % ndevs, BIO_FLUSH, 0);
		break;
	}
	depth--;
}

#define	RW	(WASM_BLK_F_FLUSH | WASM_BLK_F_DISCARD)
static void
reset(int n, uint32_t f0, uint32_t f1)
{
	memset(wasm_blk_devs, 0, sizeof(wasm_blk_devs));
	memset(wasm_blk_slots, 0, sizeof(wasm_blk_slots));
	memset(nflush, 0, sizeof(nflush));
	memset(good_flush, 0, sizeof(good_flush));
	memset(console, 0, sizeof(console));
	wasm_blk_done_head = wasm_blk_done_tail = 0;
	wasm_blk_draining = wasm_blk_stopping = false;
	wasm_blk_ndevs = 0;
	conslen = nhq = nmuts = nsubmit = live = 0;
	fail_write = fail_flush = fail_discard = 0;
	host_sync = host_auto = false;
	ndevs = n;
	dev_flags[0] = f0;
	dev_flags[1] = f1;
	wasm_blk_init(NULL);
	conslen = 0;
	memset(console, 0, sizeof(console));
}
#define	DEV0	(&wasm_blk_devs[0])
#define	OK(b)	(DONE(b) && (b)->bio_error == 0)

static void
t_flush_waits_for_earlier_only(void)
{
	struct bio *f, *f2, *w1, *w2, *w3;

	reset(1, RW, 0);
	w1 = io(0, BIO_WRITE, 0);
	w2 = io(0, BIO_WRITE, 0);
	f = io(0, BIO_FLUSH, 0);
	CHECK(count(WASM_BLK_OP_FLUSH) == 0);
	w3 = io(0, BIO_WRITE, 0);
	CHECK(count(WASM_BLK_OP_WRITE) == 3);	/* not held back */
	finish(1);				/* w2 first */
	irq();
	CHECK(OK(w2) && count(WASM_BLK_OP_FLUSH) == 0);
	finish(0);
	irq();
	/* hq[0] was w3 after the reaping moved it, or w1: settle both. */
	while (count(WASM_BLK_OP_FLUSH) == 0)
		finish_op(WASM_BLK_OP_WRITE);
	CHECK(OK(w1) && !DONE(f));
	/* A second flush behind the running one is a new host flush. */
	f2 = io(0, BIO_FLUSH, 0);
	CHECK(count(WASM_BLK_OP_FLUSH) == 1);
	finish_op(WASM_BLK_OP_FLUSH);
	CHECK(OK(f) && !DONE(f2));
	settle();
	CHECK(OK(f2) && OK(w3) && nflush[0] == 2 && live == 0);
}

static void
t_coalesce(void)
{
	struct bio *f[5];
	int i;

	reset(1, RW, 0);
	io(0, BIO_WRITE, 0);
	for (i = 0; i < 5; i++)
		f[i] = io(0, BIO_FLUSH, 0);
	settle();
	for (i = 0; i < 5; i++)
		CHECK(OK(f[i]));
	CHECK(nflush[0] == 1);
	pass(1000, true);
	CHECK(nflush[0] == 1);		/* covered: nothing periodic */
}

static void
t_periodic(void)
{
	reset(2, RW, RW);
	pass(1000, true);
	CHECK(nflush[0] == 0);
	io(0, BIO_READ, 0);
	settle();
	pass(1000, true);
	CHECK(nflush[0] == 0);
	io(0, BIO_WRITE, 0);
	settle();
	pass(99, true);
	CHECK(nflush[0] == 0);
	pass(1, true);
	CHECK(nflush[0] == 1 && DEV0->gen_flushed == 1);
	pass(1000, true);
	CHECK(nflush[0] == 1 && nflush[1] == 0);
	io(0, BIO_DELETE, 0);		/* a discard alone */
	settle();
	pass(100, true);
	CHECK(nflush[0] == 2 && DEV0->gen_flushed == 2);
}

static void
t_periodic_under_load(void)
{
	int i;

	/* Writes without a pause do not put it off. */
	reset(1, RW, 0);
	for (i = 0; i < 1000; i++) {
		io(0, BIO_WRITE, 0);
		io(0, BIO_WRITE, 0);
		finish(rand() % nhq);
		irq();
		pass(1, false);
		if (count(WASM_BLK_OP_FLUSH) != 0)
			finish_op(WASM_BLK_OP_FLUSH);
	}
	CHECK(nflush[0] >= 1);
	settle();
	pass(200, true);
	CHECK(DEV0->gen_flushed == DEV0->gen_accepted);
}

static void
t_write_during_flush(void)
{
	reset(1, RW, 0);
	io(0, BIO_WRITE, 0);
	settle();
	pass(100, false);
	CHECK(count(WASM_BLK_OP_FLUSH) == 1);
	io(0, BIO_WRITE, 0);
	finish_op(WASM_BLK_OP_WRITE);
	pass(250, false);		/* a slow flush: no second one */
	CHECK(count(WASM_BLK_OP_FLUSH) == 1 && nflush[0] == 1);
	finish_op(WASM_BLK_OP_FLUSH);
	CHECK(DEV0->gen_flushed == 1);
	pass(1, true);			/* its second was over long ago */
	CHECK(nflush[0] == 2 && DEV0->gen_flushed == 2);
}

static void
t_flush_with_all_slots_busy(void)
{
	struct bio *f, *r[40];
	int i;

	reset(2, RW, RW);
	io(1, BIO_WRITE, 0);
	settle();
	for (i = 0; i < 40; i++)
		r[i] = io(0, BIO_READ, 0);
	CHECK(count(WASM_BLK_OP_READ) == 32);
	f = io(1, BIO_FLUSH, 0);
	CHECK(count(WASM_BLK_OP_FLUSH) == 1);
	finish_op(WASM_BLK_OP_FLUSH);
	CHECK(OK(f) && !DONE(r[0]));
	/* A write queued for a slot is accepted: a flush waits for it. */
	io(1, BIO_WRITE, 0);
	f = io(1, BIO_FLUSH, 0);
	CHECK(count(WASM_BLK_OP_WRITE) == 0 && count(WASM_BLK_OP_FLUSH) == 0);
	settle();
	CHECK(OK(f) && live == 0);
}

static void
t_no_flush_needed(void)
{
	struct bio *b;

	reset(2, WASM_BLK_F_RO | WASM_BLK_F_FLUSH, 0);
	b = io(0, BIO_WRITE, 0);
	CHECK(DONE(b) && b->bio_error == EROFS);
	b = io(0, BIO_DELETE, 0);
	CHECK(DONE(b) && b->bio_error == EROFS);
	b = io(1, BIO_DELETE, 0);
	CHECK(DONE(b) && b->bio_error == EOPNOTSUPP);
	CHECK(OK(io(1, BIO_FLUSH, 0)));
	host_auto = true;
	CHECK(wasm_blk_sync() == 0);	/* read-only, and never written */
	io(1, BIO_WRITE, 0);
	settle();
	pass(1000, true);
	CHECK(nflush[0] == 0 && nflush[1] == 0);
	CHECK(wasm_blk_sync() == EOPNOTSUPP);
}

static void
t_write_error_latch(void)
{
	struct bio *b;

	reset(2, RW, RW);
	host_auto = true;
	fail_discard = -WASM_BLK_HOST_EOPNOTSUPP;
	b = io(0, BIO_DELETE, 0);
	settle();
	CHECK(b->bio_error == EOPNOTSUPP && wasm_blk_sync() == 0);
	fail_write = -WASM_BLK_HOST_EIO;
	b = io(0, BIO_WRITE, 0);
	settle();
	CHECK(b->bio_error == EIO && DEV0->write_error == EIO);
	CHECK(strstr(console, "wd0: write error 5") != NULL);
	fail_write = 0;
	b = io(0, BIO_WRITE, 0);	/* written again, and good */
	io(1, BIO_WRITE, 0);
	settle();
	CHECK(OK(b));
	CHECK(OK((b = io(0, BIO_FLUSH, 0), settle(), b)));
	CHECK(wasm_blk_sync() == EIO && wasm_blk_sync() == EIO);
	/* All the same, both disks were flushed. */
	CHECK(DEV0->gen_flushed == DEV0->gen_accepted &&
	    wasm_blk_devs[1].gen_flushed == wasm_blk_devs[1].gen_accepted);
	CHECK(wasm_blk_devs[1].write_error == 0);
}

static void
t_flush_backoff(void)
{
	static const int waits[] = { 1, 2, 4, 8, 16, 30, 30, 30 };
	struct bio *b;
	unsigned i;

	reset(1, RW, 0);
	host_auto = true;
	fail_flush = -WASM_BLK_HOST_EIO;
	io(0, BIO_WRITE, 0);
	settle();
	pass(100, true);
	CHECK(nflush[0] == 1 && DEV0->gen_flushed == 0);
	for (i = 0; i < sizeof(waits) / sizeof(waits[0]); i++) {
		pass(waits[i] * hz - 1, true);
		CHECK(nflush[0] == (int)i + 1);
		pass(1, true);
		CHECK(nflush[0] == (int)i + 2);
	}
	CHECK(strstr(strstr(console, "flush error") + 1, "flush error") ==
	    NULL);
	b = io(0, BIO_FLUSH, 0);
	settle();
	CHECK(b->bio_error == EIO && wasm_blk_sync() == EIO);
	fail_flush = 0;
	CHECK(wasm_blk_sync() == 0);	/* a flush error is not for good */
	CHECK(strstr(console, "flushes work again") != NULL);
	CHECK(DEV0->gen_flushed == 1);
	i = nflush[0];
	pass(5000, true);
	CHECK(nflush[0] == (int)i);
	io(0, BIO_WRITE, 0);
	settle();
	pass(100, true);
	CHECK(nflush[0] == (int)i + 1);
}

static void
t_ordered(void)
{
	struct bio *b, *o;

	reset(1, RW, 0);
	io(0, BIO_WRITE, 0);
	o = io(0, BIO_WRITE, BIO_ORDERED);
	b = io(0, BIO_WRITE, 0);
	io(0, BIO_WRITE, 0);
	CHECK(count(WASM_BLK_OP_WRITE) == 1);
	finish_op(WASM_BLK_OP_WRITE);
	CHECK(count(WASM_BLK_OP_WRITE) == 1 && !DONE(o));
	finish_op(WASM_BLK_OP_WRITE);
	CHECK(OK(o) && !DONE(b) && count(WASM_BLK_OP_WRITE) == 2);
	settle();
	CHECK(live == 0);
}

static void
t_shutdown(void)
{
	int n;

	reset(2, RW, RW);
	host_auto = true;
	io(0, BIO_WRITE, 0);
	settle();
	wasm_blk_shutdown_pre(NULL, 0);
	pass(1000, true);		/* the armed callout does nothing */
	io(0, BIO_WRITE, 0);
	settle();
	pass(1000, true);
	CHECK(nflush[0] == 0);
	io(0, BIO_WRITE, 0);		/* still running */
	n = nsubmit;
	wasm_blk_shutdown(NULL, 0);	/* by polling, without the task */
	CHECK(nsubmit == n + 2 && DEV0->gen_flushed == 3);
	fail_flush = -WASM_BLK_HOST_EIO;
	wasm_blk_shutdown(NULL, 0);
	CHECK(strstr(console, "wd0: flush error 5 at shutdown") != NULL);
	CHECK(wasm_blk_close(DEV0->disk) == 0);
}

static void
t_stress(unsigned s)
{
	unsigned i;

	seed = s;
	srand(s);
	reset(2, RW, s % 3 ? RW : 0);
	host_sync = s % 4 == 0;
	stress = 5 + rand() % 40;
	for (i = 0; i < 400; i++) {
		if (rand() % 40 == 0)
			fail_flush = fail_flush ? 0 : -WASM_BLK_HOST_EIO;
		switch (rand() % 6) {
		case 0:
			irq();
			break;
		case 1:
			now += rand() % 50;
			callouts();
			break;
		case 2:
			io(rand() % 2, BIO_FLUSH, 0);
			break;
		case 3:
			if (nhq > 0)
				finish(rand() % nhq);
			break;
		default:
			io(rand() % 2, BIO_WRITE, rand() % 8 ? 0 :
			    BIO_ORDERED);
			break;
		}
	}
	stress = 0;
	fail_flush = 0;
	settle();
	CHECK(live == 0);
	pass(3200, true);		/* the longest back-off, and more */
	for (i = 0; i < WASM_BLK_NSLOTS; i++)
		CHECK(wasm_blk_slots[i].state == SLOT_FREE);
	for (i = 0; i < 2; i++) {
		CHECK(wasm_blk_devs[i].outstanding == 0 &&
		    wasm_blk_devs[i].running == 0);
		if (dev_flags[i] & WASM_BLK_F_FLUSH)
			CHECK(wasm_blk_devs[i].gen_flushed ==
			    wasm_blk_devs[i].gen_accepted);
	}
	seed = 0;
}

/* Those of the first `n` mutations that went to dev are durable. */
static void
covered(int dev, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		if (muts[i].dev == dev)
			CHECK(muts[i].finished &&
			    good_flush[dev] > muts[i].done_at);
	}
}

static void
th_close(void *arg)
{
	int n = nmuts, dev = *(int *)arg;

	CHECK(wasm_blk_flush_poll(&wasm_blk_devs[dev]) == 0);
	covered(dev, n);
}
static void
th_sync(void *arg)
{
	int n = nmuts;

	*(int *)arg = wasm_blk_sync();
	covered(0, n);
}
static void
th_task(void *arg __unused)
{
	run_task();
}
static void
th_irq(void *arg __unused)
{
	irq();
}
static void
th_write(void *arg)
{
	io(0, BIO_WRITE, *(int *)arg);
}
static void
th_writer(void *arg)
{
	int i, n = *(int *)arg;

	for (i = 0; i < n; i++)
		io(rand() % 4 == 0, rand() % 8 ? BIO_WRITE : rand() % 2 ?
		    BIO_FLUSH : BIO_READ, rand() % 8 ? 0 : BIO_ORDERED);
}

/* Step a thread to its end; it may wait for nobody that is not running. */
static void
finish_co(struct co *c)
{
	int n;

	for (n = 0; !c->done; n++) {
		CHECK(n < 10000);
		if (nhq > 0)
			finish(0);
		step(c);
	}
	co_free(c);
}

/* The last close, while another thread is stopped as it submits. */
static void
t_threads_close_during_submit(void)
{
	static int dev0 = 0, plain = 0, ordered = BIO_ORDERED;
	struct co *a, *b;
	int i, n, which;

	for (which = 0; which < 2; which++) {
		reset(1, RW, 0);
		if (which == 0) {
			/* a releases a held write: `releasing`. */
			io(0, BIO_WRITE, 0);
			io(0, BIO_WRITE, BIO_ORDERED);
			finish(0);
			a = co_new(th_irq, NULL);
			for (n = 0; !DEV0->releasing; n++) {
				CHECK(n < 100);
				step(a);
			}
		} else {
			/* a takes a write from the full queue: `draining`. */
			for (i = 0; i < 33; i++)
				io(0, BIO_WRITE, 0);
			finish(0);
			a = co_new(th_irq, NULL);
			for (n = 0; !wasm_blk_draining; n++) {
				CHECK(n < 100);
				step(a);
			}
		}
		/* More work, which only a's turn can start. */
		b = co_new(th_write, which == 0 ? &ordered : &plain);
		finish_co(b);
		b = co_new(th_close, &dev0);
		b->no_preempt = true;
		for (n = 0; n < 50; n++) {
			while (nhq > 0) {
				finish(0);
				wasm_poll_irqs();
			}
			CHECK(!b->done);	/* it must wait for a */
			step(b);
		}
		for (n = 0; !a->done || !b->done; n++) {
			CHECK(n < 1000);
			if (nhq > 0)
				finish(0);
			if (!a->done)
				step(a);
			if (!b->done)
				step(b);
		}
		co_free(a);
		co_free(b);
		settle();
		CHECK(live == 0 && DEV0->outstanding == 0);
	}
}

/* The last close, while taskqueue_fast is stopped at each point in turn. */
static void
t_threads_two_reapers(void)
{
	static int dev0 = 0;
	struct co *a, *b;
	int at, n;
	bool more;

	for (at = 0, more = true; more; at++) {
		reset(1, RW, 0);
		io(0, BIO_WRITE, 0);
		io(0, BIO_WRITE, BIO_ORDERED);
		io(0, BIO_WRITE, 0);
		io(0, BIO_FLUSH, 0);
		finish(0);
		wasm_poll_irqs();
		a = co_new(th_task, NULL);
		for (n = 0; n < at && !a->done; n++)
			step(a);
		more = !a->done;
		b = co_new(th_close, &dev0);
		for (n = 0; n < 200 && !b->done; n++) {
			if (nhq > 0)
				finish(nhq - 1);
			step(b);
		}
		for (n = 0; !a->done || !b->done; n++) {
			CHECK(n < 1000);
			if (nhq > 0)
				finish(0);
			if (!a->done)
				step(a);
			if (!b->done)
				step(b);
		}
		co_free(a);
		co_free(b);
		settle();
		CHECK(live == 0 && DEV0->outstanding == 0 &&
		    DEV0->gen_flushed == 3);
	}
	CHECK(at > 5);
}

/* Any interleaving of writers, closes, syncs, the task and the callouts. */
static void
th_taskqueue(void *arg)
{
	while (!*(bool *)arg) {
		run_task();
		co_switch();
	}
}
static void
th_softclock(void *arg)
{
	while (!*(bool *)arg) {
		callouts();
		co_switch();
	}
}
static void
t_threads_random(unsigned s)
{
	enum { NT = 8 };
	static int dev[2] = { 0, 1 };
	struct co *c[NT];
	int count[2], i, left, n, r[2] = { 0, 0 };
	bool stop = false;

	seed = s;
	srand(s);
	reset(2, RW, RW);
	host_sync = s % 5 == 0;
	count[0] = 10 + rand() % 60;
	count[1] = 10 + rand() % 60;
	c[0] = co_new(th_taskqueue, &stop);
	c[1] = co_new(th_softclock, &stop);
	c[2] = co_new(th_writer, &count[0]);
	c[3] = co_new(th_writer, &count[1]);
	c[4] = co_new(th_close, &dev[0]);
	c[5] = co_new(th_close, &dev[1]);
	c[6] = co_new(th_sync, &r[0]);
	c[7] = co_new(th_sync, &r[1]);
	for (n = 0, left = NT; left > 0; n++) {
		CHECK(n < 1000000);
		switch (rand() % 6) {
		case 0:
			if (nhq > 0)
				finish(rand() % nhq);
			break;
		case 1:
			wasm_poll_irqs();	/* an interrupt, anywhere */
			break;
		case 2:
			now += rand() % 30;
			break;
		default:
			/* The late ones start in the middle. */
			i = rand() % NT;
			if (c[i]->done || (i >= 4 && n < 40 * i && !stop))
				break;
			step(c[i]);
			if (c[i]->done)
				left--;
			break;
		}
		if (left == 2)
			stop = true;
	}
	for (i = 0; i < NT; i++)
		co_free(c[i]);
	settle();
	CHECK(live == 0 && r[0] == 0 && r[1] == 0);
	pass(200, true);
	for (i = 0; i < 2; i++)
		CHECK(wasm_blk_devs[i].outstanding == 0 &&
		    wasm_blk_devs[i].gen_flushed ==
		    wasm_blk_devs[i].gen_accepted);
	for (i = 0; i < (int)WASM_BLK_NSLOTS; i++)
		CHECK(wasm_blk_slots[i].state == SLOT_FREE);
	seed = 0;
}

int
main(int argc, char **argv)
{
	unsigned i, n = argc > 1 ? atoi(argv[1]) : 2000;

#define	RUN(t)	do { t(); printf("ok %s\n", #t); } while (0)
	RUN(t_flush_waits_for_earlier_only);
	RUN(t_coalesce);
	RUN(t_periodic);
	RUN(t_periodic_under_load);
	RUN(t_write_during_flush);
	RUN(t_flush_with_all_slots_busy);
	RUN(t_no_flush_needed);
	RUN(t_write_error_latch);
	RUN(t_flush_backoff);
	RUN(t_ordered);
	RUN(t_shutdown);
	for (i = 1; i <= n; i++)
		t_stress(i);
	printf("ok t_stress (%u seeds)\n", n);
	RUN(t_threads_close_during_submit);
	RUN(t_threads_two_reapers);
	n = (n + 9) / 10;
	for (i = 1; i <= n; i++)
		t_threads_random(i);
	printf("ok t_threads_random (%u seeds)\n", n);
	return (0);
}
