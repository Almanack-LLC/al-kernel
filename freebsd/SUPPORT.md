<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# What works, and where it was tested

This is the feature list of the FreeBSD/Wasm candidate: the complete system, which is FreeBSD 15.2
as built from source, and the two bundles with a small root, which start one shell. Anything not listed is not claimed.

## What was tested

Two complete test runs of 2027-01-01 on a clean build: everything fetched and built in a new clone and
a new directory.

**The complete system** ([record](acceptance/2027-01-01-system.txt)): 48 steps passed, none failed or skipped.
It is the second run of this system. In the first one `pkg-node` failed on a stalled download, see
[below](#the-complete-system).

**The small bundles** ([record](acceptance/2027-01-01.txt)): 80 steps passed, none failed or skipped.

| | |
| --- | --- |
| Source | `1ae2cfa`, with the `PIN.json` and candidate manifests of this commit |
| Kernel | `9bd47d2466d0`, FreeBSD 16.0-CURRENT, host contract 4.1.0 (complete system) and 4.0.0 |
| System disk | `aeeb3530e152`, FreeBSD 15.2 from source, 2 GiB, UFS2 |
| Minimal root | `00deff6cdbd0`, programs of FreeBSD 15.2 |
| Interactive root | `96ad7bf7c855`, programs of FreeBSD 15.2 |
| Data disk template | `39e5bdab003a`, 64 MiB, UFS2, for the small bundles |
| Settings | 1 CPU, no JIT; 2048 MiB of guest memory (complete system) and 256 MiB |
| Host | macOS 27.2.1 on arm64, in a VM |
| Node | 24.24.0 |
| Browser | Chrome 159, headless |

Other versions, Linux and Windows hosts were not tested.

**Yes**: accepted by the steps named. **Partly**: accepted with the limit given. **No**: not offered.
**Not run**: no step covers it there.
The steps are those of `kernel/run_battery.sh`, for the complete system with `--system`.

## The complete system

It starts through `/etc/rc` into multi-user mode and logs `user` in on the console. `su` asks for no password.

| Feature | Node | Chromium | Steps |
| --- | --- | --- | --- |
| Start, log in, `shutdown -p` | Yes | Yes | `smoke-*`, `contract`, `programs-*`, `page` |
| FreeBSD's own programs: `ls`, `cat`, `cp`, `grep`, `awk`, `sed`, `find`, `tar`, `ps`, `top`, `vi` and others | Yes, those the steps run | Yes, the same | `programs-*` |
| Dynamically linked programs, users and permissions, `service` | Yes | Yes | `programs-*` |
| `pkg install` from FreeBSD's repository, and a C compiler from it | Yes | Yes | `pkg-node`, `pkg-chrome` |
| Network: TCP out, names, HTTPS | Yes | Yes | `node-cli`, `net-browser`, `*-internet` |
| Ctrl-C | Partly: see the limit on `sh` | Partly: the same | `ctrlc-flood`, `tabs-browser` |
| UTF-8 typed and shown at the prompt | Yes | Yes | `raw-utf8`, `ime-browser` |
| Chinese input method | Not run | Partly: synthetic composition events, no real input method | `ime-browser` |
| More terminals beside the console | No | Yes, as tabs | `tabs-browser`, `page`; the guest's side also in Node: `programs-node` |
| What the guest writes is kept | Yes, in a file | Yes, in IndexedDB, one tab at a time | `node-cli`, `persist`, `page` |
| Save before quitting or when the page is hidden | Yes | Yes, as far as the browser gives it time | `node-quit`, `page` |
| Repair after a killed process, tab or browser | Yes | Yes | `recovery-*`, `persist` |
| Repair after a simulated power cut | Partly: see the limit on power cuts | Not run | `recovery-node` |
| Export, import and reset of the disk | The disk is a file | Yes, after a halt | `page` |
| Send host files into the guest | No | Yes, button and drop | `upload-browser`, `page` |
| A full browser quota or a disk that cannot be written is reported | Yes | Yes | `disk-errors`, `page` |
| A second visit reuses the kernel and most of the disk's parts | Not applicable | Yes: 1.3 MB instead of 43 MB | `cache-browser` |

Its limits, beside those [below](#limits) that are not about the small root:

- **Ctrl-C in `sh`.** FreeBSD's shell has a race (`bin/sh/jobs.c`, `forkshell`): a Ctrl-C that comes before a
  command just started has become the terminal's foreground job is forgotten, or stops the shell. It shows in
  loops of short commands; a second Ctrl-C may be needed. The step interrupts one long-running process. We ship
  `sh` unchanged. The small roots have the same `sh`.
- **Power cuts.** After a cut in the middle of writes the system can stop at the single-user shell and ask for
  `fsck -y` by hand. After a repair that filled `lost+found`, a directory can keep a link count that is one too
  high until the next check. In the accepted run 15 of the 95 starts of the recovery test needed that repair
  and 3 had such a link count; no file that a sync had acknowledged was lost.
- **One CPU, no JIT.** Programs are interpreted. Compiling is possible and slow.
- **Memory.** Tested with 2048 MiB. The page takes less where the browser refuses that; how little is enough was not measured.
- **Size.** The disk is a file of 268 MB. The page loads the parts that the guest reads: in the test 43 MB, kernel and page included,
  for a first visit up to the prompt and a halt. How long that takes over a real network was not measured.
- **The page does not hash the disk** it downloads. It relies on the server, and on the connection.
- **`pkg` packages are FreeBSD's**, with their own licenses. The license checks of this project cover what is in
  the bundle, not what a user installs.
- **A large `pkg` download stalled once** in Node: of 91 MiB less than a tenth came in ten minutes, then `pkg` gave up. If the
  network or this project's code was the cause is not known. It did not come back in the ten downloads and
  the complete run after it. Run `pkg install` again.
- **A failed write** to the root file system can end in a kernel panic, which is FreeBSD's own rule for it. The host says that the
  write failed and ends with an error. (`disk-errors`)
- **Not all of FreeBSD's `base`.** Left out are, among others, the compiler and debugger, ZFS, DTrace, sendmail, ntpd,
  and a few files whose license we do not ship: `system/src.conf` and `system/leave-out.tsv` have the lists, and
  `system/differences.tsv` the reason for every difference to the official `base.txz`.

## The small bundles

The root is a quick-shell profile: FreeBSD's `init` in single-user mode starts one login shell.
There is no `/etc/rc` start-up, no user database and no login.

| Feature | Node | Chromium | Steps |
| --- | --- | --- | --- |
| Boot to a shell, power off with `kill -USR2 1` | Yes | Yes | `release-candidate-*`, `host-contract-*`, `prefetch` |
| Static arm64 programs: threads, signal stacks, memory mapping | Yes | Yes | `guest-accept`, with a root of its own |
| Console: Ctrl-C | Yes | Yes | `ctrlc-flood`, `ui` |
| Console: a changed window size reaches the guest | Not run | Yes | `vi` |
| UTF-8 typed and shown at the prompt | Yes | Yes | `raw-utf8`, `ui`, `ime-browser` |
| Chinese input method | Not run | Partly: synthetic composition events, no real input method | `ime-browser` |
| `vi` | Not run | Partly: ASCII only | `vi` |
| More terminals beside the console | No | Yes, as tabs | `tabs-browser`, `tty-host-unit`; the guest's side also in Node: `pty-node` |
| Network: TCP out, names, HTTPS with a CA bundle | Yes | Yes | `node-cli`, `net-browser`, `*-internet`, `p21-*`, `wisp-relay-unit`, `server-requests` |
| Reach the host's 127.0.0.1 from the guest | Yes, at 10.0.2.2 | No, refused | `node-cli`, `net-browser`, `wisp-relay-unit` |
| `/data` kept across runs | Yes, in a file | Yes, in IndexedDB | `file-disk-unit`, `node-cli`, `data-browser` |
| A data disk that is in use is refused | No, as in unkernel | Yes, one tab at a time | `data-browser` |
| Save before quitting or when the page is hidden | Yes | Yes, as far as the browser gives it time | `node-quit`, `data-browser`, `wasm-sync-node` |
| Repair after a killed process, tab or browser | Yes | Yes | `recovery-*` |
| Repair after a simulated power cut | Partly: may need `fsck_ffs -y` by hand | Not run | `recovery-node` |
| Export and import of the data disk | The disk is a file | Yes, after a halt | `data-browser` |
| Install awk, sed and flua with `fbsd-pkg` | Yes | Yes | `p21b-*`, `node-cli`, `data-browser` |
| Send host files into the guest | No (`fetch` from 10.0.2.2) | Yes, button and drop | `upload-browser` |
| Second visit without a new download | Not applicable | Yes | `cache-browser` |

The steps `mem-pressure` and `recovery-hang` test the kernel short of memory and the recovery test itself.
The first row holds for both roots, `guest-accept` boots a diagnostic root on the same kernel, and
the rest is about the interactive root. The minimal one has only `sh`, `uname` and `halt`. The
program `halt` itself is not covered by a step.

## Known defects

In the bundles of the runs above the reviews left these small ones, beside the [limits](#limits) below.
None was seen to fail in use:

- The relay does not check all of the WebSocket protocol: reserved bits, unknown opcodes, text messages.
- The page's server ignores `identity;q=0` and `*` in `Accept-Encoding`.
- `fbsd-ttyd` does not handle `POLLERR`, and takes the rest of an overlong control line for a new one.
  A fix changes the interactive root and the system disk.

Do not use a bundle built from `1bbe13d` or earlier. `1985b0e` fixed these, with the tests named:

- **The relay could be led to the host's own network.** `kernel/wisp_relay.mjs` took some spellings of
  an IPv4 address inside an IPv6 one, such as `0::ffff:7f00:1`, for public. A program in the guest could
  then reach services on the relay's 127.0.0.1 and private network. (`wisp-relay-unit`, `net-browser`)
- **The relay's connections and memory.** A connection could outlive the page or stream it was made
  for, and eight pages that went away without closing left no place for another. Neither what the relay
  queued nor its name lookups had a limit. (`wisp-relay-unit`)
- **Any web page could stop the server.** `serve_browser.mjs` ended with an error at a request whose
  address is no URL, such as `//[`, which a page of any site can make the browser send. (`server-requests`)
- **A session's first output could be garbled**, and a tab that ended while it opened could stay.
  (`tty-host-unit`, `tabs-browser`)

## Limits

The first four are about the small bundles only.

- **Few programs.** The interactive root has `sh`, `vi`, `stty`, `fetch`, `mkdir`, `mv`, `rm`,
  `chmod`, `md5`, `sha256`, `uname`, `mount`, `newfs`, `fsck_ffs`, `ifconfig`, `route` and `halt`,
  and can install `awk`, `sed` and `flua`. There is no `ls`, `cat`, `cp`, `grep` or `ps`.
- **Static programs only.** It has no run-time linker, so dynamically linked FreeBSD programs
  do not start.
- **No `pkg(8)`.** `fbsd-pkg` installs the three programs above from the bundle, not from FreeBSD's
  repositories or ports.
- **Fixed address.** `netup` sets 10.0.2.15; there is no DHCP client.
- **Network.** Chromium carries TCP only.
  In Node the guest can reach whatever this machine can, its private network included.
- **Many slow uploads in Chromium.** The page's relay queues 64 MiB of what servers have not taken yet.
  Past that it closes the connection that holds the most, and the program has to try again: of 20
  stalled uploads at once a test lost 11, of 6 none. (`wisp-relay-unit`)
- **The page's server** listens on 127.0.0.1 only and does not check the `Host` header. A web site that
  points its own name at 127.0.0.1 (DNS rebinding) can read the bundle, which holds nothing of the
  user's, and use the relay to public addresses. Its limits are per page or queue; there is none on the
  connections or memory of the whole server. Do not make it reachable for others.
- **`vi`** does not convert encodings, so editing anything but ASCII is not claimed. Its recovery
  files are in memory and are lost at a halt.
- **Lost writes.** Killing the browser or the process can lose what was written in the last few
  seconds: 0.4 to 3.4 s in 20 kills ([PLAN.md](PLAN.md#current-implementation-batch)).
- **A save that fails.** When the browser cannot store the disk (its quota is full, for example),
  everything written since the last good save is only in the page, however old it is, until a save
  or an export succeeds. The bar says so.
- **One process per `--data` or `--disk` file.** In Node nothing stops a second process from opening the same file,
  and two at once corrupt it.
- **Data disk** of the small bundles. 64 MiB, no journal. `dataup` never runs `fsck_ffs -y` by itself, because it can drop
  damaged files.

## Not verified

Not known to be broken; there is no result.

- On the desktop, wanted for the next milestone: a real Chinese input method, a page that the
  browser throttles or suspends in the background, memory needed and long runs with this kernel
  (64 MiB worked in Node; the 40 and 44 MiB floors and the 30-minute run are from an older one).
- A real power cut, and quitting while the kernel panics.
- Firefox, Safari, and any phone.

## Not offered

A JIT, reading the root on demand, snapshots, more than one CPU, vsock, Wayland, GPU, audio, OPFS
for the data disk, and soft updates with a journal. [PLAN.md](PLAN.md) says why and in which order
they may come.

## Before a public release

- The NSH source archive still has to be supplied by hand (`FBSD_NSH_ARCHIVE`): `release.sh fetch` checks
  it against its pin and does not download it. Everything else comes from a clone: on 2027-01-01 the kernel, both
  roots, the data disk template, NSH's runtime and the system disk came out byte for byte as before, in another directory.
- A FreeBSD release path. `.github/workflows/release.yml` publishes the Linux version, and starts
  on every `v*` tag, so a FreeBSD release must not use such a tag.

## Records

- **In git:** `acceptance/`, a dated file for each accepted complete run: the source commit, the
  artifacts' hashes, the versions, every step's result, and the hash of the evidence list. The
  hashes of the audits' reports are in `kernel/PIN.json`.
- **Only on the build machine, in `vendor/`:** the logs and JSON reports of each step, the license
  reports, the artifacts, and the reviews (`vendor/kernel-review/`). A record is only an index of
  them: if this copy is lost, nobody can check it. A copy elsewhere is needed before a public
  release; where is not decided.

A new accepted run gets a new file in `acceptance/`, and the table above changes with it. A record
says what passed that day, not that nothing was found later: that is under
[Known defects](#known-defects). [`check.sh`](check.sh) compares the table, both records and the steps
each run must have (`acceptance/steps.txt`, and `steps-system.txt` for the complete system). It also
runs the tests that need only a clone, and is what `.github/workflows/freebsd.yml` runs; that is not
an acceptance run.
