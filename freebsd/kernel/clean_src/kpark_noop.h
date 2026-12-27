/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * No-op machine/kpark.h for the First Runnable Slice (snapshots and thread
 * parking are out of scope for P0).
 */

#ifndef	_MACHINE_KPARK_H_
#define	_MACHINE_KPARK_H_

#define	KPARK_DEADLINE(td, sbtp)	do { (void)(td); (void)(sbtp); } while (0)
#define	KPARK_RESTART(td)		((void)(td), false)
#define	KPARK_RESTARTED(td)		((void)(td), false)
#define	KPARK_MSLEEP(chan, lock, fn, arg) do {				\
	(void)(chan); (void)(lock); (void)(fn); (void)(arg);		\
} while (0)
#define	KPARK_TSLEEP(chan, fn, arg)	KPARK_MSLEEP(chan, NULL, fn, arg)
#define	KPARK_CV_WAIT(cvp, lock, fn, arg) KPARK_MSLEEP(cvp, lock, fn, arg)
#define	KPARK_IWAIT(fn, arg)		KPARK_MSLEEP(NULL, NULL, fn, arg)

#endif /* !_MACHINE_KPARK_H_ */
