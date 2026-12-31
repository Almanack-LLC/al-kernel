<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Steven Ng -->
# FreeBSD/Wasm entry points

## FreeBSD candidate

The candidate boots an actual FreeBSD kernel and a native FreeBSD/arm64
userland in Node and Chromium. [SUPPORT.md](SUPPORT.md) lists what works, where it
was tested and what is missing. The root is a read-only
`tarfs:/dev/md0` image supplied as an initrd, or, in the bundle of the complete
system ([system/](system/build.sh)), a UFS2 disk. The browser console uses NSH.
[release.sh](release.sh) builds both bundles (kernel, roots, NSH page) from
pinned inputs, runs their license gates and tests them; its header lists the
steps. The complete system has steps of its own there, and is not released: they stop
until PIN.json names it. [check.sh](check.sh) runs the checks that need only a clone. The
repository's release workflow (`.github/workflows/release.yml`)
publishes the Linux version only. The parts are described in the
[kernel report](kernel/REPORT.md#standard-candidate-entry-commands--scope)
and the [root build](root/README.md). The [host ABI](kernel/HOST_ABI.md)
describes the module and its task-switching contract for future hosts.

The [release gate](kernel/license/README.md) tracks which artifacts and
license records are ready for distribution. The candidate uses a distinct
boot manifest and browser asset server.

## Reference port development control

Boot a FreeBSD/arm64 kernel compiled to wasm on the unkernel SDK from two
local files: the `kernel.wasm` and `root.uzip` that `boot.json` names (both
are checked against its SHA256). The boot runs on one CPU with 1024 MiB,
uses a read-only UFS root through geom_uzip (`vfs.root.mountfrom=ufs:/dev/kwblk0.uzip`),
and has no initrd, network, vsock or data disk.

This pair contains GPL components and is kept for development comparisons.

Node (runs `js/cli.ts`; any extra arguments go to it):

```sh
node freebsd/node.ts DIR/kernel-47269b8784341b76.wasm DIR/minimal-960d15ddef7d8a66.uzip
```

Browser (Chromium with JSPI): an NSH app (`nsh/`) whose `Terminal` is the
console; its page host (`nsh/host.js`) boots the kernel with `js/web.ts`.
Build the site once with NSH 0.9 (`nsh component add web`), then serve it:

```sh
(cd freebsd/nsh && nsh package App.tsx --target web)
node freebsd/serve.ts --assets DIR        # http://127.0.0.1:8730/freebsd/app/
```

The server gives the page the two images from `DIR` (only the file names in
`boot.json`), the SDK from `js/` and the site from `nsh/.nsh/out/FreeBSD/`;
the page starts a cold boot at the terminal's size as it opens.
