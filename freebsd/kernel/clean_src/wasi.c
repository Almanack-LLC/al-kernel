/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room WASI preview 1 host services for FreeBSD/Wasm (First Runnable
 * Slice). Written directly from the WASI preview 1 specification, the MIT
 * host contract (js/core/wasi.ts), and the BSD machine interface
 * (sys/wasm/include/wasm.h).
 *
 * Note on memory64 lowering: js/core/wasi.ts implements the wasm32 WASI
 * preview 1 ABI (32-bit pointers, 32-bit sizes, 64-bit timestamps), while
 * this kernel is compiled as wasm64 and lowered with Binaryen
 * --memory64-lowering. All imported WASI pointer/size parameters and struct
 * fields therefore use explicit 32-bit integers matching WASI preview 1.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/random.h>

#include <dev/random/randomdev.h>

#include <machine/wasm.h>

#define	WASI_IMPORT(name)						\
	__attribute__((import_module("wasi_snapshot_preview1"),		\
	    import_name(#name)))

/* WASI preview 1 constants (spec + js/core/wasi.ts). */
#define	WASI_ESUCCESS		0
#define	WASI_EAGAIN		6

#define	WASI_CLOCK_REALTIME	0
#define	WASI_CLOCK_MONOTONIC	1

#define	WASI_EVENTTYPE_CLOCK	0
#define	WASI_EVENTTYPE_FD_READ	1

#define	WASI_EXIT_PANIC		253

/* 8-byte WASI iovec / ciovec (wasm32 layout). */
struct wasi_iovec {
	uint32_t	buf;
	uint32_t	buf_len;
};
_Static_assert(sizeof(struct wasi_iovec) == 8, "WASI iovec size");

/* 48-byte WASI subscription (wasm32 layout). */
struct wasi_subscription {
	uint64_t	userdata;
	uint8_t		tag;
	uint8_t		pad0[7];
	union {
		struct {
			uint32_t	clock_id;
			uint32_t	pad1;
			uint64_t	timeout;
			uint64_t	precision;
			uint16_t	flags;
			uint8_t		pad2[6];
		} clock;
		struct {
			uint32_t	fd;
			uint8_t		pad1[28];
		} fd_read;
	} u;
};
_Static_assert(sizeof(struct wasi_subscription) == 48, "WASI subscription size");
_Static_assert(__offsetof(struct wasi_subscription, tag) == 8, "WASI sub tag");
_Static_assert(__offsetof(struct wasi_subscription, u.clock.clock_id) == 16,
    "WASI sub clock_id");
_Static_assert(__offsetof(struct wasi_subscription, u.clock.timeout) == 24,
    "WASI sub timeout");
_Static_assert(__offsetof(struct wasi_subscription, u.clock.flags) == 40,
    "WASI sub flags");
_Static_assert(__offsetof(struct wasi_subscription, u.fd_read.fd) == 16,
    "WASI sub fd");

/* 32-byte WASI event (wasm32 layout). */
struct wasi_event {
	uint64_t	userdata;
	uint16_t	error;
	uint8_t		type;
	uint8_t		pad0[5];
	uint64_t	fd_nbytes;
	uint16_t	fd_flags;
	uint8_t		pad1[6];
};
_Static_assert(sizeof(struct wasi_event) == 32, "WASI event size");

/* 8-byte WASI prestat (wasm32 layout). */
struct wasi_prestat {
	uint32_t	tag;
	uint32_t	pr_name_len;
};
_Static_assert(sizeof(struct wasi_prestat) == 8, "WASI prestat size");

/* 64-byte WASI filestat (wasm32 layout). */
struct wasi_filestat {
	uint64_t	dev;
	uint64_t	ino;
	uint8_t		filetype;
	uint8_t		pad0[7];
	uint64_t	nlink;
	uint64_t	size;
	uint64_t	atim;
	uint64_t	mtim;
	uint64_t	ctim;
};
_Static_assert(sizeof(struct wasi_filestat) == 64, "WASI filestat size");
_Static_assert(__offsetof(struct wasi_filestat, filetype) == 16,
    "WASI filestat filetype");
_Static_assert(__offsetof(struct wasi_filestat, size) == 32,
    "WASI filestat size field");

/* WASI preview 1 imports (wasm32 ABI). */
WASI_IMPORT(args_sizes_get)
extern uint32_t wasi_args_sizes_get(uint32_t argc_ptr, uint32_t buf_size_ptr);

WASI_IMPORT(args_get)
extern uint32_t wasi_args_get(uint32_t argv_ptr, uint32_t argv_buf_ptr);

WASI_IMPORT(clock_time_get)
extern uint32_t wasi_clock_time_get(uint32_t clock_id, uint64_t precision,
    uint32_t time_ptr);

WASI_IMPORT(random_get)
extern uint32_t wasi_random_get(uint32_t buf_ptr, uint32_t buf_len);

WASI_IMPORT(fd_write)
extern uint32_t wasi_fd_write(uint32_t fd, uint32_t iovs_ptr,
    uint32_t iovs_len, uint32_t nwritten_ptr);

WASI_IMPORT(fd_read)
extern uint32_t wasi_fd_read(uint32_t fd, uint32_t iovs_ptr,
    uint32_t iovs_len, uint32_t nread_ptr);

WASI_IMPORT(fd_close)
extern uint32_t wasi_fd_close(uint32_t fd);

WASI_IMPORT(fd_filestat_get)
extern uint32_t wasi_fd_filestat_get(uint32_t fd, uint32_t buf_ptr);

WASI_IMPORT(fd_prestat_get)
extern uint32_t wasi_fd_prestat_get(uint32_t fd, uint32_t buf_ptr);

WASI_IMPORT(fd_prestat_dir_name)
extern uint32_t wasi_fd_prestat_dir_name(uint32_t fd, uint32_t path_ptr,
    uint32_t path_len);

WASI_IMPORT(path_open)
extern uint32_t wasi_path_open(uint32_t dirfd, uint32_t dirflags,
    uint32_t path_ptr, uint32_t path_len, uint32_t oflags,
    uint64_t rights_base, uint64_t rights_inheriting, uint32_t fdflags,
    uint32_t opened_fd_ptr);

WASI_IMPORT(poll_oneoff)
extern uint32_t wasi_poll_oneoff(uint32_t in_ptr, uint32_t out_ptr,
    uint32_t nsubscriptions, uint32_t nevents_ptr);

WASI_IMPORT(sched_yield)
extern uint32_t wasi_sched_yield(void);

WASI_IMPORT(proc_exit)
extern void wasi_proc_exit(uint32_t code) __dead2;

static inline uint32_t
wasi_ptr(const void *p)
{
	return ((uint32_t)(uintptr_t)p);
}

uint64_t
wasm_monotonic_ns(void)
{
	uint64_t ns = 0;

	if (wasi_clock_time_get(WASI_CLOCK_MONOTONIC, 0, wasi_ptr(&ns)) !=
	    WASI_ESUCCESS)
		return (0);
	return (ns);
}

uint64_t
wasm_realtime_ns(void)
{
	uint64_t ns = 0;

	if (wasi_clock_time_get(WASI_CLOCK_REALTIME, 0, wasi_ptr(&ns)) !=
	    WASI_ESUCCESS)
		return (0);
	return (ns);
}

ssize_t
wasm_write(int fd, const void *buf, size_t count)
{
	struct wasi_iovec iov;
	uint32_t nwritten = 0;

	if (count == 0)
		return (0);
	iov.buf = wasi_ptr(buf);
	iov.buf_len = (uint32_t)(count > UINT32_MAX ? UINT32_MAX : count);
	if (wasi_fd_write((uint32_t)fd, wasi_ptr(&iov), 1,
	    wasi_ptr(&nwritten)) != WASI_ESUCCESS)
		return (-1);
	return ((ssize_t)nwritten);
}

size_t
wasm_console_read(void *buf, size_t count)
{
	struct wasi_iovec iov;
	uint32_t nread = 0;
	uint32_t err;

	if (count == 0)
		return (0);
	iov.buf = wasi_ptr(buf);
	iov.buf_len = (uint32_t)(count > UINT32_MAX ? UINT32_MAX : count);
	err = wasi_fd_read(0, wasi_ptr(&iov), 1, wasi_ptr(&nread));
	if (err != WASI_ESUCCESS)
		return (0);
	return ((size_t)nread);
}

void
wasm_idle(int64_t timeout_ns)
{
	struct wasi_subscription subs[2];
	struct wasi_event events[2];
	uint32_t nevents = 0;
	uint32_t nsubs = 0;

	memset(subs, 0, sizeof(subs));
	memset(events, 0, sizeof(events));

	/* Subscribe to stdin readability so console input wakes idle early. */
	subs[nsubs].userdata = 1;
	subs[nsubs].tag = WASI_EVENTTYPE_FD_READ;
	subs[nsubs].u.fd_read.fd = 0;
	nsubs++;

	/* If a deadline was requested, add a relative monotonic clock timer. */
	if (timeout_ns >= 0) {
		subs[nsubs].userdata = 2;
		subs[nsubs].tag = WASI_EVENTTYPE_CLOCK;
		subs[nsubs].u.clock.clock_id = WASI_CLOCK_MONOTONIC;
		subs[nsubs].u.clock.timeout = (uint64_t)timeout_ns;
		subs[nsubs].u.clock.precision = 0;
		subs[nsubs].u.clock.flags = 0;
		nsubs++;
	}

	(void)wasi_poll_oneoff(wasi_ptr(subs), wasi_ptr(events), nsubs,
	    wasi_ptr(&nevents));
}

void
wasm_yield(void)
{
	(void)wasi_sched_yield();
}

size_t
wasm_cmdline(char *buf, size_t size)
{
	static uint32_t argv_ptrs[64];
	static char argv_buf[4096];
	uint32_t argc = 0, buf_size = 0;
	size_t out = 0;

	if (size == 0)
		return (0);
	buf[0] = '\0';

	if (wasi_args_sizes_get(wasi_ptr(&argc), wasi_ptr(&buf_size)) !=
	    WASI_ESUCCESS)
		return (0);
	if (argc <= 1 || argc > nitems(argv_ptrs) ||
	    buf_size > sizeof(argv_buf))
		return (0);
	if (wasi_args_get(wasi_ptr(argv_ptrs), wasi_ptr(argv_buf)) !=
	    WASI_ESUCCESS)
		return (0);

	/* Join argv[1..argc-1] with single spaces (argv[0] is image name). */
	for (uint32_t i = 1; i < argc; i++) {
		const char *arg = (const char *)(uintptr_t)argv_ptrs[i];
		size_t alen = strlen(arg);

		if (alen == 0)
			continue;
		if (out > 0 && out + 1 < size)
			buf[out++] = ' ';
		if (out + alen >= size)
			alen = size - 1 - out;
		if (alen > 0) {
			memcpy(buf + out, arg, alen);
			out += alen;
		}
	}
	buf[out] = '\0';
	return (out);
}

/*
 * WASI preview 1 minimal initrd rights (pinned wasi-sdk-34 wasip1.h):
 *   __WASI_RIGHTS_FD_READ         = (1ULL << 1)
 *   __WASI_RIGHTS_FD_FILESTAT_GET = (1ULL << 21)
 */
#define	WASI_RIGHT_FD_READ		(1ULL << 1)
#define	WASI_RIGHT_FD_FILESTAT_GET	(1ULL << 21)
#define	WASI_RIGHTS_INITRD_BASE		(WASI_RIGHT_FD_READ | WASI_RIGHT_FD_FILESTAT_GET)

/*
 * Locate the preopened WASI root directory (typically fd 3, "/") and open
 * "initrd" read-only requesting ONLY the required read/stat rights
 * (fs_rights_base = FD_READ | FD_FILESTAT_GET, fs_rights_inheriting = 0).
 */
static int
wasi_open_initrd(uint32_t *fd_out)
{
	static const char initrd_name[] = "initrd";
	struct wasi_prestat ps;
	char dir_name[64];
	uint32_t fd;

	for (uint32_t dirfd = 3; dirfd < 16; dirfd++) {
		if (wasi_fd_prestat_get(dirfd, wasi_ptr(&ps)) != WASI_ESUCCESS)
			continue;
		if (ps.tag != 0)
			continue;
		if (ps.pr_name_len > 0 && ps.pr_name_len < sizeof(dir_name)) {
			if (wasi_fd_prestat_dir_name(dirfd, wasi_ptr(dir_name),
			    ps.pr_name_len) != WASI_ESUCCESS)
				continue;
		}
		fd = 0;
		if (wasi_path_open(dirfd, 0, wasi_ptr(initrd_name),
		    sizeof(initrd_name) - 1, 0, WASI_RIGHTS_INITRD_BASE, 0, 0,
		    wasi_ptr(&fd)) == WASI_ESUCCESS) {
			*fd_out = fd;
			return (0);
		}
	}
	return (-1);
}

uint64_t
wasm_initrd_size(void)
{
	struct wasi_filestat st;
	uint32_t fd = 0;
	uint64_t sz = 0;

	if (wasi_open_initrd(&fd) != 0)
		return (0);
	memset(&st, 0, sizeof(st));
	if (wasi_fd_filestat_get(fd, wasi_ptr(&st)) == WASI_ESUCCESS &&
	    st.filetype == 4)
		sz = st.size;
	(void)wasi_fd_close(fd);
	return (sz);
}

int
wasm_initrd_read(void *buf, uint64_t size)
{
	uint8_t *dst = (uint8_t *)buf;
	uint64_t done = 0;
	uint32_t fd = 0;

	if (wasi_open_initrd(&fd) != 0)
		return (-1);

	while (done < size) {
		struct wasi_iovec iov;
		uint32_t nread = 0;
		uint64_t rem = size - done;
		uint32_t chunk = (uint32_t)(rem > (16U * 1024 * 1024) ?
		    (16U * 1024 * 1024) : rem);

		iov.buf = wasi_ptr(dst + done);
		iov.buf_len = chunk;
		if (wasi_fd_read(fd, wasi_ptr(&iov), 1, wasi_ptr(&nread)) !=
		    WASI_ESUCCESS || nread == 0) {
			(void)wasi_fd_close(fd);
			return (-1);
		}
		done += nread;
	}
	(void)wasi_fd_close(fd);
	return (0);
}

int
wasm_random(void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;

	while (len > 0) {
		uint32_t chunk = (uint32_t)(len > 65536 ? 65536 : len);
		if (wasi_random_get(wasi_ptr(p), chunk) != WASI_ESUCCESS)
			return (EIO);
		p += chunk;
		len -= chunk;
	}
	return (0);
}

void
wasm_halt(int code)
{
	wasi_proc_exit((uint32_t)code);
	__builtin_unreachable();
}

void
wasm_panic(const char *msg)
{
	if (msg != NULL) {
		size_t len = strlen(msg);
		if (len > 0)
			(void)wasm_write(2, msg, len);
		(void)wasm_write(2, "\n", 1);
	}
	wasi_proc_exit(WASI_EXIT_PANIC);
	__builtin_unreachable();
}

/*
 * Feed host entropy into FreeBSD random(4) so early boot never blocks
 * waiting for Fortuna seeding.
 */
static u_int
wasi_random_read(void *buf, u_int c)
{
	if (wasm_random(buf, c) != 0)
		return (0);
	return (c);
}

static const struct random_source wasi_random_source = {
	.rs_ident = "WASI random_get",
	.rs_source = RANDOM_PURE_VIRTIO,
	.rs_read = wasi_random_read,
};

static void
wasi_random_init(void *dummy __unused)
{
	uint8_t seed[64];

	random_source_register(&wasi_random_source);
	if (wasm_random(seed, sizeof(seed)) == 0) {
		random_harvest_direct(seed, sizeof(seed), RANDOM_PURE_VIRTIO);
		explicit_bzero(seed, sizeof(seed));
	}
}
SYSINIT(wasi_random, SI_SUB_RANDOM, SI_ORDER_MIDDLE, wasi_random_init, NULL);
