<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# Changes proposed to the kernel build

The kernel build adopted these on 2026-12-21: the three files are in
`freebsd/kernel/conf/` and the patch is
`freebsd/kernel/patches/0002-wasm-restore-vm_machdep-notice.patch`, all
byte-identical to the copies here. `kclosure.py` vetoes a staged tree
without them.

| Proposal | Adopted as | Closes |
| --- | --- | --- |
| `conf/options.wasm`, `conf/DEFAULTS`, `conf/UNKERNEL.hints` | copying them to `freebsd/kernel/conf/`, and in build.sh step 4 staging them like `UNKERNEL_SLICE`: to `sys/conf/options.wasm`, `sys/wasm/conf/DEFAULTS` and `sys/wasm/conf/UNKERNEL.hints` | the port's three unlicensed configuration files |
| `restore-vm_machdep-notice.patch` | saving it as `freebsd/kernel/patches/0002-...patch`, applied after 0001 (the gate applies every `patches/*.patch` in name order) | arm64's notice in `sys/wasm/wasm/vm_machdep.c` |

## The configuration files

Written here (MIT) from what config(8) and the build need. Each directive
names what uses it:

- `machine wasm wasm64`: config(8) stops without a machine, and
  `UNKERNEL_SLICE` names none.
- `WASM`: config(8) turns `cpu WASM` into an option and stops with "unknown
  option" unless an options file maps it.
- `INTRNG`: tested in `kern/subr_bus.c`, `kern/kern_kexec.c`, `sys/intr.h`.
- `NETLINK`: `sys/conf/options` maps it; `sys/conf/files` builds
  `netlink_domain.c` with it, and the netlink sources test it.
- `LINK_WASM`: no source tests it, but `sys/conf/files` has
  `kern/link_elf.c optional !link_wasm`. Leaving it out compiles
  `link_elf.c`, and the link fails (`_DYNAMIC` undefined); tried 2026-12-21.
- `hint.ram.0.disabled="1"`: `kern/subr_physmem.c`'s `ram_identify()` adds
  a ram device under nexus unless this hint disables it.

The profile has no syscons. Its devices are `loop`, `ether` and `md`, and
the console is the port's `console.c`.

Result, 2026-12-21: the 15:24 staged tree, with these three files and the
patch, built in scratch with build.sh's config(8) and bmake arguments.
- **config(8) outputs:** all 191 are byte-identical to the build's (188
  `opt_*.h`, `hints.c`, `env.c`, `config.c`).
- **Objects:** 482 of 483 are byte-identical. `vm_machdep.o` differs only in
  its debug information.
- **Kernels:** kernel64 and kernel32 keep identical CODE, DATA and every
  other section except `.debug_info`, `.debug_line` and `build_id`.
- **Boot:** in the Node candidate smoke test (root `00deff6c`), the
  replaced kernel passed 4 runs of 4. The current kernel passed 2 of 3.
- **Gate:** no license or provenance veto. The one veto left was
  `armuser_glue.c`, changed in `clean_src/` after that build.

Evidence: `vendor/freebsd-kernel-audit/conf-replacement-a4bf5c10-c4df2eaf/`.
