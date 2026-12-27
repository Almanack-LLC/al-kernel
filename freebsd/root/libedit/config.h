/*
 * SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * libedit's build configuration for FreeBSD 15.2, written for this
 * project in place of contrib/libedit/config.h, which carries no license
 * notice. Each macro answers a test in the pinned libedit sources with a
 * fact about the pinned FreeBSD headers.
 */
#ifndef ALMANACK_LIBEDIT_CONFIG_H
#define ALMANACK_LIBEDIT_CONFIG_H

/* sys.h: <sys/cdefs.h> exists. */
#define HAVE_SYS_CDEFS_H 1

/* el.c: libc has issetugid(2) (<unistd.h>). */
#define HAVE_ISSETUGID 1

/* filecomplete.c, readline.c: getpwnam_r and getpwuid_r take the POSIX
 * arguments (<pwd.h>); the draft-POSIX variant stays undefined. */
#define HAVE_GETPW_R_POSIX 1

/* filecomplete.c: struct dirent has d_namlen (<sys/dirent.h>). */
#define HAVE_STRUCT_DIRENT_D_NAMLEN 1

/* terminal.c: ncurses installs <termcap.h>, <curses.h> and <term.h>.
 * <curses.h> is preferred, so HAVE_NCURSES_H stays undefined. */
#define HAVE_TERMCAP_H 1
#define HAVE_CURSES_H 1
#define HAVE_TERM_H 1

/* Every libedit source includes this file first and expects sys.h. */
#include "sys.h"

#endif
