<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Almanack LLC -->

# FreeBSD/Wasm candidate host ABI

The Node and Chromium development runners use `kernel32.wasm` with an
uncompressed USTAR root image. The tested profile uses one guest CPU, 256 MiB
of unshared linear memory, and the command line
`-s vfs.root.mountfrom=tarfs:/dev/md0`. FreeBSD mounts the image read-only and
runs the native AArch64 `init` and shell. The module's import and export
signatures below were checked against the lowered Wasm produced by
[the kernel build](REPORT.md).

## Memory and exports

`env.memory` is non-shared memory32 with a declared minimum of 16 Wasm
pages and no declared maximum. The declaration describes the module's
instantiation limit. The runners supply 4096 pages for the tested profile.
WASI offsets and lengths are 32-bit. FreeBSD kernel addresses and opaque
scheduler task IDs remain 64-bit after lowering.

| Export | Wasm type | Use |
| --- | --- | --- |
| `_start` | `() -> ()` | Enter a fresh guest with a suspendable value stack. |
| `ret_from_fork` | `(i64, i64) -> ()` | Enter a new task's value stack with the previous and next task IDs. |
| `__indirect_function_table` | `funcref` table | Kernel indirect calls. Its size is build-dependent. |
| `wasm_host_irqs` | immutable `i64` global | Address of the 32-bit host interrupt word in guest memory. |
| `__heap_base` | immutable `i64` global | Address beyond the statically linked kernel image. |

## Host imports

Besides `env.memory`, the `unkernel` namespace contains
`wasm_driver_console_size() -> i32` and
`wasm_switch_to(i64 prev, i64 next, i32 is_new, i32 prev_dead) -> i64`.
The console size packs rows in the high half and columns in the low half.
Zero leaves the guest's size unchanged.

| `wasi_snapshot_preview1` import | Wasm parameters | Result |
| --- | --- | --- |
| `args_sizes_get`, `args_get`, `fd_filestat_get`, `fd_prestat_get`, `random_get` | `i32, i32` | `i32` |
| `clock_time_get` | `i32, i64, i32` | `i32` |
| `fd_write`, `fd_read`, `poll_oneoff` | `i32, i32, i32, i32` | `i32` |
| `fd_prestat_dir_name` | `i32, i32, i32` | `i32` |
| `fd_close` | `i32` | `i32` |
| `path_open` | `i32, i32, i32, i32, i32, i64, i64, i32, i32` | `i32` |
| `sched_yield` | none | `i32` |
| `proc_exit` | `i32` | terminates the guest |

Supply command line arguments as a program name followed by the whole guest
command line in one argument. Provide the root bytes as the regular file
`initrd` inside a read-only WASI preopen, conventionally fd 3. The guest
opens that file for sizing and reopens it for sequential reads. No general
host filesystem access is needed. Route fd 0 to terminal input and fd 1 and
2 to console output. Wake any outstanding `poll_oneoff` on input, and return
WASI clock events when their deadlines expire. Supply host realtime and
monotonic clocks and the `random_get` service.

## Suspending task switches and exit

The reference host wraps `_start` and `ret_from_fork` with JSPI promising
exports. `wasm_switch_to` suspends the active value stack and associates
it with `prev`. If `is_new` is set, the host enters
`ret_from_fork(prev, next)` on a fresh value stack. Otherwise it resumes
the existing continuation for `next`, returning `prev` to that
continuation. When the parked task resumes later, its original import
returns the ID of the task that switched to it. `prev_dead` means the
host must dispose of the outgoing continuation because it will never
resume. The guest itself saves and restores the Wasm linear stack pointer
across a switch.

`poll_oneoff` may suspend, `sched_yield` yields to host work, and
`proc_exit` records the guest status and unwinds the active and parked
continuations. For this profile, successful poweroff is 0, plain halt is 1,
reset is 2, and panic is 253. Stop and exit must prevent any later guest
resumption.

This candidate contract was exercised using the [Node runner](run_node.mjs)
and the [Chromium runner](run_chromium.mjs). A native runtime integrating the
same artifact must implement equivalent stack suspension, wakeup, and unwind
semantics. iOS and Android verification is pending.
