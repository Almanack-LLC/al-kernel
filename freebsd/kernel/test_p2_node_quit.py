#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# How the Node CLI quits (bin/run_node.mjs --interactive): each case writes a
# file on the disk, quits at once, and boots again to read it. The disk is /data
# of the interactive bundle (--data), or the complete system's own (--disk).
#
#   ctrl_bracket  Ctrl-] in a terminal: saved, the terminal's modes restored
#   sigint, sigterm, sighup   the same by signal, without a terminal
#   window_closed the terminal goes away (its master side closes), and a second
#                 SIGHUP follows, as from a shell: saved
#   reader_gone   the reader of its output goes away (a closed pipe): saved
#   sync_fails    every fdatasync fails: it says so, and quits after about 5 s
#   second_quit   the same, and a second SIGTERM a second later: quits at once
#                 and says that it does not wait
#   halt_in_quit  the guest halts itself while a quit waits for its save: exit 0,
#                 and nothing is said to be lost
#   halt_sync_fails   a guest halt whose flushes fail: not exit 0, and it says so
#   halt_write_fails  one write fails, every flush succeeds, the guest halts: the same
#                 (where the write is of the complete system's root, FreeBSD may
#                 panic instead: UFS gives up a disk that fails, and that is its root)
#   sync_step     --input {sync}, then SIGKILL at once: the file is there
#   no_template   without the template no disk is made: it says so and boots
#                 (not for the complete system, which has no template)
#   bad_disk      a disk that is not a file system is left byte for byte (the
#                 complete system then asks for its root)
#   no_disk       without --data or --disk there is nothing to save, and it quits
#                 at once
#   early         SIGTERM as soon as the kernel prints: quits; the disk mounts next time
#
#   python3 -I test_p2_node_quit.py [--bundle DIR] [--node NODE] [--out FILE] [CASE…]

import json, os, pty, re, select, shutil, signal, subprocess, sys, tempfile, termios, time

HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
def opt(name, default):
    if name not in args: return default
    i = args.index(name); v = args[i + 1]; del args[i:i + 2]; return v
BUNDLE = os.path.abspath(opt("--bundle", os.path.join(HERE, "out/release-candidate-interactive")))
NODE = opt("--node", "node")
OUT = opt("--out", None)
RUNNER = os.path.join(BUNDLE, "bin/run_node.mjs")
SYSTEM = os.path.isdir(os.path.join(BUNDLE, "system"))
DISK, HOME = ("--disk", "/home/user") if SYSTEM else ("--data", "/data/home")
HALT = "su root -c 'shutdown -p now'\r" if SYSTEM else "kill -USR2 1\r"
work = tempfile.mkdtemp(prefix="fbsd-node-quit-")

class Cli:
    """The CLI on a terminal of its own (tty), or on pipes."""
    def __init__(self, cli, tty=False, fail_sync=False):
        node = [NODE]
        env = dict(os.environ)
        if fail_sync:
            pre = os.path.join(work, "fail-sync.mjs")
            with open(pre, "w") as f:
                f.write('import fs from "node:fs"; const real = fs.fdatasyncSync;\n'
                        'fs.fdatasyncSync = (fd) => { if (fs.existsSync(process.env.FAIL_SYNC)) '
                        'throw Object.assign(new Error("EIO: test"), { code: "EIO" }); return real(fd); };\n'
                        'const write = fs.writeSync; let failed = false;\n'
                        'fs.writeSync = (fd, b, ...x) => { if (!failed && b.length >= 512 && fs.existsSync(process.env.FAIL_WRITE)) '
                        '{ failed = true; throw Object.assign(new Error("EIO: test write"), { code: "EIO" }); } return write(fd, b, ...x); };\n')
            env["FAIL_WRITE"] = os.path.join(work, "fail-write")
            env["FAIL_SYNC"] = os.path.join(work, "fail-now")
            node += ["--import", "file://" + pre]
        cmd = node + [RUNNER, "--interactive", "--no-net"] + cli
        self.out = b""
        self.slave = None
        if tty:
            self.master, self.slave = pty.openpty()
            self.modes = termios.tcgetattr(self.master)
            def ctty():
                import fcntl
                os.setsid(); fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            self.p = subprocess.Popen(cmd, stdin=self.slave, stdout=self.slave, stderr=self.slave, preexec_fn=ctty, env=env)
            self.rfd = self.wfd = self.master
        else:
            self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            self.rfd, self.wfd = self.p.stdout.fileno(), self.p.stdin.fileno()
    def pump(self, wait=0.05):
        if self.rfd is None: time.sleep(wait); return
        if select.select([self.rfd], [], [], wait)[0]:
            try: b = os.read(self.rfd, 65536)
            except OSError: b = b""
            if b: self.out += b
            else: time.sleep(wait)
    def text(self): return self.out.decode("utf-8", "replace").replace("\r", "")
    def until(self, rx, secs=60):
        end = time.time() + secs
        while time.time() < end:
            m = re.search(rx, self.text(), re.M)
            if m: return m
            if self.p.poll() is not None: self.pump(0); break
            self.pump()
        raise RuntimeError(f"no {rx!r} in: {self.text()[-600:]}")
    def type(self, s): os.write(self.wfd, s.encode())
    def prompt(self):
        self.until(r"^user@freebsd:~ \$ $" if SYSTEM else r"Enter full pathname of shell or RETURN", 120); time.sleep(0.2)
        self.type("PS1='# '\r" if SYSTEM else "\r"); self.until(r"^# ")
    def exit(self, secs=20):
        """Seconds until the process ends, or None (killed)."""
        t = time.time()
        while self.p.poll() is None:
            if time.time() - t > secs:
                self.p.kill(); self.p.wait(); return None
            self.pump()
        took = time.time() - t
        for _ in range(20): self.pump(0.01)
        return round(took, 2)

def write(c, tag):
    c.prompt()
    c.type(f'echo {tag} > {HOME}/{tag}; echo WR""OTE\r')
    c.until(r"^WROTE")

def read_back(img, tag):
    c = Cli([DISK, img])
    try:
        c.prompt()
        c.type(f'read -r v < {HOME}/{tag}; echo "GOT""[$v]"; mount\r')
        got = c.until(r"^GOT\[(.*)\]").group(1)
        c.until(r"on / \(" if SYSTEM else r"on /data \(|^# $")
        c.type(HALT)
        code = None if c.exit(60) is None else c.p.returncode
        return {"read": got, "halt_exit": code}
    finally:
        if c.p.poll() is None: c.p.kill()

got, checks = {}, {}
def saved(name, act, tty=False, seconds=6):
    img = os.path.join(work, f"{name}.img")
    c = Cli([DISK, img], tty=tty)
    write(c, name)
    act(c)
    r = got[name] = {"seconds": c.exit(), "exit": c.p.returncode,
                     "said_quit": "exited: kind=stopped" in c.text(), "tail": c.text()[-300:]}
    if tty and c.rfd is not None: r["modes_restored"] = termios.tcgetattr(c.master) == c.modes
    r.update(read_back(img, name))
    checks[name] = (r["seconds"] is not None and r["seconds"] < seconds and r["exit"] == 1
                    and r["read"] == name and r["halt_exit"] == 0 and r.get("modes_restored", True)
                    and (r["said_quit"] or c.rfd is None))
    os.unlink(img)

def ctrl_bracket(): saved("ctrl_bracket", lambda c: c.type("\x1d"), tty=True)
def by_signal(sig): return lambda: saved(sig.name.lower(), lambda c: c.p.send_signal(sig))
def window_closed():
    def close(c):
        c.rfd = None
        os.close(c.slave); os.close(c.master)
        time.sleep(0.05); c.p.send_signal(signal.SIGHUP)
    saved("window_closed", close, tty=True)
def reader_gone():
    def close(c):
        c.rfd = None
        c.p.stdout.close(); c.type("echo more\r")
    saved("reader_gone", close)
def failing(name, second):
    img = os.path.join(work, f"{name}.img"); flag = os.path.join(work, "fail-now")
    c = Cli([DISK, img], fail_sync=True)
    write(c, name)
    open(flag, "w").close()
    try:
        c.p.send_signal(signal.SIGTERM)
        if second:
            c.until(r"^\[host\] saving "); time.sleep(1); c.p.send_signal(signal.SIGTERM)
        r = got[name] = {"seconds": c.exit(), "exit": c.p.returncode,
                         "warned": "not everything may be saved" in c.text(),
                         "forced": "quitting now, without waiting" in c.text(), "tail": c.text()[-300:]}
    finally: os.unlink(flag)
    ok = r["seconds"] is not None and r["exit"] == 1
    checks[name] = ok and (r["seconds"] < 2 and r["forced"] if second else 4 < r["seconds"] < 8 and r["warned"])
    os.unlink(img)
def halt_in_quit():
    img = os.path.join(work, "halt_in_quit.img")
    c = Cli([DISK, img]); write(c, "halt_in_quit")
    c.type(HALT); c.until(r"[Uu]ptime|[Ss]yncing|[Ss]hutdown|halted|Waiting", 30)
    c.p.send_signal(signal.SIGTERM)
    r = got["halt_in_quit"] = {"seconds": c.exit(40), "exit": c.p.returncode, "tail": c.text()[-600:]}
    r.update(read_back(img, "halt_in_quit"))
    halted = "kind=halt" in c.text()
    # Whichever comes first, the outcome must match what it says.
    checks["halt_in_quit"] = r["read"] == "halt_in_quit" and r["seconds"] is not None and (
        r["exit"] == 0 and "not everything" not in c.text() if halted else r["exit"] == 1)
    r["halted_first"] = halted
    os.unlink(img)
def halt_sync_fails():
    img = os.path.join(work, "halt_sync_fails.img"); flag = os.path.join(work, "fail-now")
    c = Cli([DISK, img], fail_sync=True); write(c, "halt_sync_fails")
    open(flag, "w").close()
    try:
        c.type(HALT)
        r = got["halt_sync_fails"] = {"seconds": c.exit(60), "exit": c.p.returncode, "tail": c.text()[-600:]}
    finally: os.unlink(flag)
    checks["halt_sync_fails"] = r["seconds"] is not None and r["exit"] != 0 and "not everything may be saved" in c.text()
    os.unlink(img)
def halt_write_fails():
    img = os.path.join(work, "halt_write_fails.img"); flag = os.path.join(work, "fail-write")
    c = Cli([DISK, img], fail_sync=True); write(c, "before")
    open(flag, "w").close()
    try:
        c.type(f"echo x > {HOME}/x; {HALT}")
        r = got["halt_write_fails"] = {"seconds": c.exit(90), "exit": c.p.returncode, "tail": c.text()[-900:]}
    finally: os.unlink(flag)
    r["halted"] = "kind=halt" in c.text() or (SYSTEM and "kind=panic code=253 reason=panic: UFS: root fs would be forcibly unmounted" in c.text())
    checks["halt_write_fails"] = r["halted"] and r["seconds"] is not None and r["exit"] != 0 and "not everything may be saved (EIO: test write)" in c.text()
    os.unlink(img)
def sync_step():
    img = os.path.join(work, "sync_step.img")
    c = Cli([DISK, img, "--input", f"\\n{{2}}echo sync_step > {HOME}/sync_step\\n{{0.3}}{{sync}}"])
    c.until(r"^\[host\] sync: saved$"); c.p.kill(); c.p.wait()
    r = got["sync_step"] = {"tail": c.text()[-300:]}
    r.update(read_back(img, "sync_step"))
    checks["sync_step"] = r["read"] == "sync_step" and r["halt_exit"] == 0
    os.unlink(img)
def no_template():
    global RUNNER
    b = os.path.join(work, "bundle"); shutil.copytree(BUNDLE, b)
    d = os.path.join(b, "disk"); os.chmod(d, 0o755)
    real, tpl = RUNNER, os.path.join(d, "kwdata-ufs.img.gz")
    os.chmod(tpl, 0o644); os.unlink(tpl)
    img = os.path.join(work, "no_template.img")
    try:
        RUNNER = os.path.join(b, "bin/run_node.mjs")
        c = Cli([DISK, img]); c.prompt()
        c.type('[ -c /dev/wd0 ] && echo HAS""_WD0 || echo NO""_WD0\r'); c.until(r"^NO_WD0")
        c.p.send_signal(signal.SIGTERM); c.exit()
        said = "booting without /data" in c.text(); made = os.path.exists(img)
    finally: RUNNER = real; shutil.rmtree(b)
    got["no_template"] = {"said": said, "made": made, "tail": c.text()[-300:]}
    checks["no_template"] = said and not made
def bad_disk():
    img = os.path.join(work, "bad_disk.img"); size = 64 << 20
    ok = True; got["bad_disk"] = {}
    for kind, data in (("zero", bytes(size)), ("noise", (b"not a file system " * 4000000)[:size])):
        with open(img, "wb") as f: f.write(data)
        c = Cli([DISK, img])
        if SYSTEM:
            c.until(r"^mountroot>", 120); mounted = "user@freebsd" in c.text()
            c.p.send_signal(signal.SIGTERM); c.exit(40)
        else:
            c.prompt(); c.until(r"dataup: .* not mounted")
            c.type("mount\r"); c.until(r"on / "); mounted = " on /data" in c.text()
            c.type(HALT); c.exit(40)
        with open(img, "rb") as f: same = f.read() == data
        got["bad_disk"][kind] = {"mounted": mounted, "same": same}
        ok = ok and same and not mounted
        os.unlink(img)
    checks["bad_disk"] = ok
def no_disk():
    c = Cli([]); c.prompt(); c.p.send_signal(signal.SIGTERM)
    r = got["no_disk"] = {"seconds": c.exit(), "exit": c.p.returncode, "tail": c.text()[-200:]}
    checks["no_disk"] = r["seconds"] is not None and r["seconds"] < 2 and "saving" not in c.text()
def early():
    img = os.path.join(work, "early.img")
    c = Cli([DISK, img]); c.until(r"FreeBSD"); c.p.send_signal(signal.SIGTERM)
    r = got["early"] = {"seconds": c.exit(), "exit": c.p.returncode, "tail": c.text()[-300:]}
    c = Cli([DISK, img]); write(c, "early"); r["next_mounts"] = SYSTEM or "dataup: /dev/wd0 on /data" in c.text()	# the system's shell is on that disk
    c.p.kill(); c.p.wait()
    checks["early"] = r["seconds"] is not None and r["seconds"] < 8 and r["next_mounts"]
    os.unlink(img)

CASES = {"ctrl_bracket": ctrl_bracket, "sigint": by_signal(signal.SIGINT), "sigterm": by_signal(signal.SIGTERM),
         "sighup": by_signal(signal.SIGHUP), "window_closed": window_closed, "reader_gone": reader_gone,
         "sync_fails": lambda: failing("sync_fails", False), "second_quit": lambda: failing("second_quit", True),
         "halt_in_quit": halt_in_quit, "halt_sync_fails": halt_sync_fails, "halt_write_fails": halt_write_fails, "sync_step": sync_step,
         "no_template": no_template, "bad_disk": bad_disk, "no_disk": no_disk, "early": early}
NOT_APPLICABLE = ["no_template"] if SYSTEM else []
for name in args or [n for n in CASES if n not in NOT_APPLICABLE]:
    try: CASES[name]()
    except Exception as e: checks[name] = False; got.setdefault(name, {})["error"] = repr(e)[:900]
    print(name, "ok" if checks[name] else "FAILED " + json.dumps(got.get(name)), flush=True)
shutil.rmtree(work, ignore_errors=True)
report = {"test": "p2-node-quit", "passed": all(checks.values()), "not_applicable": NOT_APPLICABLE, "checks": checks, "got": got}
if OUT:
    with open(OUT, "w") as f: json.dump(report, f, indent=2)
sys.exit(0 if report["passed"] else 1)
