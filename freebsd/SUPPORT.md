<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# What works, and where it was tested

This is the feature list of the FreeBSD/Wasm candidate. "Every declared feature works in Node and
Chromium" means: every row under [Features](#features) says Yes there, or No (not offered).
That is not so yet. Anything not listed is not claimed.

## What was tested

The full test run of 2026-12-28 ([record](acceptance/2026-12-28.txt)): 79 steps passed, none failed
or skipped.

| | |
| --- | --- |
| Source | `1bbe13d` |
| Kernel | `ff14d95f9efb`, FreeBSD 16.0-CURRENT, host contract 4.0.0 |
| Minimal root | `00deff6cdbd0`, programs of FreeBSD 15.2 |
| Interactive root | `96ad7bf7c855`, programs of FreeBSD 15.2 |
| Data disk template | `39e5bdab003a`, 64 MiB, UFS2 |
| Settings | 1 CPU, no JIT, 256 MiB of guest memory |
| Host | macOS 27.2.1 on arm64, in a VM |
| Node | 24.24.0 |
| Browser | Chrome 159, headless |

Other versions, Linux and Windows hosts were not tested.

The root is a quick-shell profile: FreeBSD's `init` in single-user mode starts one login shell.
There is no `/etc/rc` start-up, no user database and no login.

## Features

**Yes**: accepted by the steps named. **Partly**: accepted with the limit given. **No**: not offered.
**Not run**: no step covers it there.
The steps are those of `kernel/run_battery.sh`.

| Feature | Node | Chromium | Steps |
| --- | --- | --- | --- |
| Boot to a shell, power off with `kill -USR2 1` | Yes | Yes | `release-candidate-*`, `host-contract-*`, `prefetch` |
| Static arm64 programs: threads, signal stacks, memory mapping | Yes | Yes | `guest-accept`, with a root of its own |
| Console: Ctrl-C | Yes | Yes | `ctrlc-flood`, `ui` |
| Console: a changed window size reaches the guest | Not run | Yes | `vi` |
| UTF-8 typed and shown at the prompt | Yes | Yes | `raw-utf8`, `ui`, `ime-browser` |
| Chinese input method | Not run | Partly: synthetic composition events, no real input method | `ime-browser` |
| `vi` | Not run | Partly: ASCII only | `vi` |
| More terminals beside the console | No | Partly, as tabs: see the known defects | `tabs-browser`; the guest's side also in Node: `pty-node` |
| Network: TCP out, names, HTTPS with a CA bundle | Yes | Partly: see the known defect | `node-cli`, `net-browser`, `*-internet`, `p21-*` |
| Reach the host's 127.0.0.1 from the guest | Yes, at 10.0.2.2 | Meant to be refused: see the known defect | `node-cli`, `net-browser` |
| `/data` kept across runs | Yes, in a file | Yes, in IndexedDB | `node-cli`, `data-browser` |
| One owner of a data disk | Yes | Yes | `file-disk-unit`, `node-cli`, `data-browser` |
| Save before quitting or when the page is hidden | Yes | Yes, as far as the browser gives it time | `node-quit`, `data-browser`, `wasm-sync-node` |
| Repair after a killed process, tab or browser | Yes | Yes | `recovery-*` |
| Repair after a simulated power cut | Partly: may need `fsck_ffs -y` by hand | Not run | `recovery-node` |
| Export and import of the data disk | The disk is a file | Yes, after a halt | `data-browser` |
| Install awk, sed and flua with `fbsd-pkg` | Yes | Yes | `p21b-*`, `node-cli`, `data-browser` |
| Send host files into the guest | No (`fetch` from 10.0.2.2) | Yes, button and drop | `upload-browser` |
| Second visit without a new download | Not applicable | Yes | `cache-browser` |

The first row holds for both roots, `guest-accept` boots a diagnostic root on the same kernel, and
the rest is about the interactive root. The minimal one has only `sh`, `uname` and `halt`. The
program `halt` itself is not covered by a step.

## Known defects

The bundles of the run above have these. The source after `1bbe13d` fixes them, with the tests
named; the table changes with the record of the next complete run.

- **The relay can be led to the host's own network.** `kernel/wisp_relay.mjs` was meant to connect to
  public addresses only, but took some spellings of an IPv4 address inside an IPv6 one, such as
  `0::ffff:7f00:1`, for public. A program in the guest could then reach services on the relay's
  127.0.0.1 and private network. With a bundle built before the fix, run untrusted programs with
  `serve_browser.mjs --no-net`. (`wisp-relay-unit`, `net-browser`)
- **The relay's connections and memory.** A connection could outlive the page or stream it was made
  for, also one whose client did not close its end; eight pages that went away without closing left no
  place for another; and neither what the relay queued nor its name lookups had a limit.
  (`wisp-relay-unit`)
- **Any web page could stop the server.** `serve_browser.mjs` ended with an error at a request whose
  address is no URL, such as `//[`, which a page of any site can make the browser send; with
  `--no-net` also when a client reset its connection. The running page then has no network and cannot
  be loaded again. Requests for one file under many spellings of its address made the server's memory
  grow. (`server-requests`)
- **A session's first output could be garbled.** `kernel/fbsd_tty_host.mjs` decoded the start of a
  session as text, and lost the rest when other bytes came with its first line. (`tty-host-unit`)
- **Tabs that end while they open.** One still opening at a halt stayed for up to 10 s, and one whose
  shell ended at once could stay for good. (`tty-host-unit`, `tabs-browser`)

## Limits

- **Few programs.** The interactive root has `sh`, `vi`, `stty`, `fetch`, `mkdir`, `mv`, `rm`,
  `chmod`, `md5`, `sha256`, `uname`, `mount`, `newfs`, `fsck_ffs`, `ifconfig`, `route` and `halt`,
  and can install `awk`, `sed` and `flua`. There is no `ls`, `cat`, `cp`, `grep` or `ps`.
- **Static programs only.** The root has no run-time linker, so dynamically linked FreeBSD programs
  do not start.
- **No `pkg(8)`.** `fbsd-pkg` installs the three programs above from the bundle, not from FreeBSD's
  repositories or ports.
- **Fixed address.** `netup` sets 10.0.2.15; there is no DHCP client. Chromium carries TCP only.
  In Node the guest can reach whatever this machine can, its private network included.
- **Many slow uploads in Chromium.** The page's relay queues 64 MiB of what servers have not taken yet.
  Past that it closes the connection that holds the most, and the program has to try again: of 20
  stalled uploads at once a test lost 11, of 6 none. (`wisp-relay-unit`)
- **The page's server** listens on 127.0.0.1 only and does not check the `Host` header. A web site that
  points its own name at 127.0.0.1 (DNS rebinding) can read the bundle, which holds nothing of the
  user's, and use the relay to public addresses.
- **`vi`** does not convert encodings, so editing anything but ASCII is not claimed. Its recovery
  files are in memory and are lost at a halt.
- **Lost writes.** Killing the browser or the process can lose what was written in the last few
  seconds: 0.4 to 3.4 s in 20 kills ([PLAN.md](PLAN.md#current-implementation-batch)).
- **A save that fails.** When the browser cannot store the disk (its quota is full, for example),
  everything written since the last good save is only in the page, however old it is, until a save
  or an export succeeds. The bar says so.
- **Lock file.** On a file system without usable locks the Node host uses `FILE.lock`. A killed
  process leaves it behind, and the disk stays refused until the user removes it.
- **Disk.** 64 MiB, no journal. `dataup` never runs `fsck_ffs -y` by itself, because it can drop
  damaged files.

## Not verified

Not known to be broken; there is no result.

- On the desktop, wanted for the next milestone: a real Chinese input method, a page that the
  browser throttles or suspends in the background, memory needed and long runs with this kernel
  (64 MiB worked in Node; the 40 and 44 MiB floors and the 30-minute run are from an older one).
- A real power cut, and quitting while the kernel panics.
- Firefox, Safari, and any phone.
- Multi-user start-up: no root offers it.

## Not offered

A JIT, reading the root on demand, snapshots, more than one CPU, vsock, Wayland, GPU, audio, OPFS
for the data disk, and soft updates with a journal. [PLAN.md](PLAN.md) says why and in which order
they may come.

## Before a public release

- A complete run, with its record, of bundles without the known defects above.
- The bundles cannot be built from a clone alone: `release.sh fetch` was never run, and the NSH
  source archive has to be supplied by hand (`FBSD_NSH_ARCHIVE`).
- After that: a build and a complete test run from a new clone, in a new directory. It also checks
  that the interactive root comes out the same in a second directory.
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
[Known defects](#known-defects). [`check.sh`](check.sh) compares the table, the record and the steps
a run must have (`acceptance/steps.txt`). It also runs the tests that need only a clone, and is what
`.github/workflows/freebsd.yml` runs; that is not an acceptance run.
