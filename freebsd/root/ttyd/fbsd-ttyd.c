/*-
 * SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * fbsd-ttyd: terminal sessions for the host, over the guest's network.
 *
 * The guest's network reaches the host's NetStack, which only carries
 * connections the guest opens. So fbsd-ttyd connects out: a control
 * connection to HOST:PORT, on which the host asks for sessions, and one
 * connection to HOST:PORT+1 per session. Each session is a pseudo-terminal
 * (posix_openpt(2)) with a login shell on it, as its controlling terminal,
 * and TERM=xterm.
 *
 * Control (text lines):
 *   guest -> host  "FBSD-TTYD 1\n" once, on connect
 *   host -> guest  "open ID COLS ROWS\n"
 * Session (HOST:PORT+1): the guest first sends "session ID\n", then both
 * sides send frames: type (1 byte), length (2 bytes, big-endian), payload.
 *   F_DATA    either way: terminal bytes
 *   F_WINSIZE host -> guest: cols, rows (2 bytes each, big-endian); the
 *             pty's size, so the session's foreground job gets SIGWINCH
 *   F_EXIT    guest -> host: the shell's wait status (4 bytes, big-endian),
 *             then the guest closes the connection
 * The host closing a session's connection hangs its terminal up (SIGHUP).
 *
 *   fbsd-ttyd [-h HOST] [-p PORT] [-s SHELL]
 * Defaults: 192.0.2.1, 7071, /bin/sh. 192.0.2.1 is in TEST-NET-1 (RFC 5737),
 * which nothing routes: the host's NetStack serves it in the page
 * (freebsd/kernel/fbsd_tty_host.mjs), and it reaches no network.
 * Without a control connection it retries every second.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define	F_DATA		0
#define	F_WINSIZE	1
#define	F_EXIT		2

static const char *host = "192.0.2.1";
static int port = 7071;
static const char *shell = "/bin/sh";

static int
dial(int p)
{
	struct sockaddr_in sin;
	int s;

	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(p);
	if (inet_pton(AF_INET, host, &sin.sin_addr) != 1)
		return (-1);
	if ((s = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		return (-1);
	if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		close(s);
		return (-1);
	}
	return (s);
}

static int
writeall(int fd, const void *buf, size_t n)
{
	const char *p = buf;
	ssize_t w;

	while (n > 0) {
		w = write(fd, p, n);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return (-1);
		}
		p += w;
		n -= (size_t)w;
	}
	return (0);
}

static int
frame(int s, int type, const void *buf, size_t n)
{
	unsigned char h[3];

	h[0] = (unsigned char)type;
	h[1] = (unsigned char)(n >> 8);
	h[2] = (unsigned char)n;
	if (writeall(s, h, sizeof(h)) < 0)
		return (-1);
	return (n > 0 ? writeall(s, buf, n) : 0);
}

static void
setsize(int fd, int cols, int rows)
{
	struct winsize ws;

	if (cols <= 0 || rows <= 0)
		return;
	memset(&ws, 0, sizeof(ws));
	ws.ws_col = (unsigned short)cols;
	ws.ws_row = (unsigned short)rows;
	(void)ioctl(fd, TIOCSWINSZ, &ws);
}

static void
reset_signals(void)
{
	sigset_t none;
	int sig;

	for (sig = 1; sig < NSIG; sig++)
		if (sig != SIGKILL && sig != SIGSTOP)
			(void)signal(sig, SIG_DFL);
	sigemptyset(&none);
	(void)sigprocmask(SIG_SETMASK, &none, NULL);
}

/* The shell, on the pty's slave side as its controlling terminal. */
static void
child(const char *pts)
{
	static char login[] = "-sh";
	char *argv[] = { login, NULL };
	int fd;

	if (setsid() < 0)
		_exit(126);
	if ((fd = open(pts, O_RDWR)) < 0)
		_exit(126);
	if (ioctl(fd, TIOCSCTTY, 0) < 0)
		_exit(126);
	if (dup2(fd, 0) < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0)
		_exit(126);
	if (fd > 2)
		close(fd);
	/*
	 * Every signal as at a fresh login: whatever started the daemon may
	 * have ignored some (sh ignores SIGINT and SIGQUIT in an asynchronous
	 * command without job control, as /.profile starts it), or blocked
	 * them, and exec keeps both.
	 */
	reset_signals();
	/* The host's terminal is xterm-compatible (termcap has xterm). */
	(void)setenv("TERM", "xterm", 1);
	/* A login shell ("-sh"), so it reads /.profile as the console's does. */
	execv(shell, argv);
	_exit(127);
}

/* One session: relay between the connection and the pty until both end. */
static void
session(unsigned long id, int cols, int rows)
{
	unsigned char in[3 + 65535], out[4096], st[4];
	char hello[64];
	size_t have = 0, need;
	struct pollfd pf[2];
	pid_t pid;
	ssize_t r;
	int m, s, status = 0, done = 0;

	if ((s = dial(port + 1)) < 0)
		_exit(1);
	snprintf(hello, sizeof(hello), "session %lu\n", id);
	if (writeall(s, hello, strlen(hello)) < 0)
		_exit(1);
	if ((m = posix_openpt(O_RDWR | O_NOCTTY)) < 0 || grantpt(m) < 0 || unlockpt(m) < 0)
		_exit(1);
	setsize(m, cols, rows);
	if ((pid = fork()) < 0)
		_exit(1);
	if (pid == 0) {
		close(s);
		child(ptsname(m));
	}
	pf[0].fd = s;
	pf[1].fd = m;
	while (!done) {
		pf[0].events = POLLIN;
		pf[1].events = POLLIN;
		if (poll(pf, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pf[1].revents & (POLLIN | POLLHUP)) {
			r = read(m, out, sizeof(out));
			if (r <= 0)
				break;		/* the shell and its jobs closed the tty */
			if (frame(s, F_DATA, out, (size_t)r) < 0)
				break;
		}
		if (pf[0].revents & (POLLIN | POLLHUP)) {
			r = read(s, in + have, sizeof(in) - have);
			if (r <= 0) {
				/* The host closed the session: hang the terminal up. */
				kill(-pid, SIGHUP);
				kill(pid, SIGHUP);
				done = 1;
				break;
			}
			have += (size_t)r;
			while (have >= 3 && have >= (need = 3 + ((size_t)in[1] << 8 | in[2]))) {
				if (in[0] == F_DATA)
					(void)writeall(m, in + 3, need - 3);
				else if (in[0] == F_WINSIZE && need == 7)
					setsize(m, in[3] << 8 | in[4], in[5] << 8 | in[6]);
				memmove(in, in + need, have - need);
				have -= need;
			}
		}
	}
	close(m);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	st[0] = (unsigned char)(status >> 24);
	st[1] = (unsigned char)(status >> 16);
	st[2] = (unsigned char)(status >> 8);
	st[3] = (unsigned char)status;
	(void)frame(s, F_EXIT, st, sizeof(st));
	close(s);
	_exit(0);
}

static void
reap(int sig __unused)
{
	int e = errno;

	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	errno = e;
}

int
main(int argc, char **argv)
{
	char line[256];
	size_t have;
	ssize_t r;
	unsigned long id;
	int c, cols, rows, s;

	while ((c = getopt(argc, argv, "h:p:s:")) != -1) {
		switch (c) {
		case 'h':
			host = optarg;
			break;
		case 'p':
			port = atoi(optarg);
			break;
		case 's':
			shell = optarg;
			break;
		default:
			fprintf(stderr, "usage: fbsd-ttyd [-h host] [-p port] [-s shell]\n");
			return (2);
		}
	}
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, reap);
	for (;;) {
		if ((s = dial(port)) < 0) {
			sleep(1);
			continue;
		}
		if (writeall(s, "FBSD-TTYD 1\n", 12) < 0) {
			close(s);
			continue;
		}
		have = 0;
		for (;;) {
			r = read(s, line + have, sizeof(line) - 1 - have);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				break;
			have += (size_t)r;
			line[have] = '\0';
			for (char *nl; (nl = strchr(line, '\n')) != NULL;) {
				*nl = '\0';
				if (sscanf(line, "open %lu %d %d", &id, &cols, &rows) == 3) {
					pid_t p = fork();

					if (p == 0) {
						close(s);
						signal(SIGCHLD, SIG_DFL);
						session(id, cols, rows);
					}
				}
				have -= (size_t)(nl + 1 - line);
				memmove(line, nl + 1, have + 1);
			}
			if (have == sizeof(line) - 1)
				have = 0;	/* an overlong line: drop it */
		}
		close(s);
		sleep(1);
	}
}
