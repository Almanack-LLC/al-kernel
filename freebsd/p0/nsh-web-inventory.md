<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# NSH web package: component and license inventory

Date: 2026-12-21. Scope: what `nsh package --target web` puts on a web
server for `freebsd/nsh`, plus what that page loads at run time from
outside the package. Rule: a component ships only with a known pin, a
license on the release allowlist, and its notices in the package; an
unknown is rejected.

**Verdict: not releasable as built.** Five of the six items below are
unresolved (item 2 is closed), and the gate
`freebsd/nsh-license/nshclosure.py` vetoes the package. No packaged
component is GPL-only. zstd is "BSD-3-Clause OR GPL-2.0-only" (item 3),
which the gate vetoes. The page is also wired to load the GPL-bearing
development kernel at run time.

## How it was made

- NSH CLI `nsh 0.9.0 (24aaed6)`, `~/.nsh/bin/nsh` SHA-256 `88c035e7c9a4...`;
  `~/.nsh/components/web.json` = 0.9.0, commit 24aaed6. Top-level terms:
  `~/.nsh/LICENSE-APACHE` (`ec75427a...`), "Copyright 2026 Longbridge",
  Apache-2.0.
- Command, on a copy of `freebsd/nsh` in a scratch directory (the product
  directory was not written): `nsh package --target web -o OUT .`. Output:
  44 files and 68 `.gz`/`.br` siblings, 6.1 MB.
- Every sibling was decompressed (`gzip -dc`, `brotli -dc`) and compared:
  all 68 are byte-identical to their original, so each inherits its
  original's status below. 10 small files have no siblings.
- Raw data (manifest with SHA-256, crate list with declared licenses,
  grammar list, font name tables, the package itself):
  `vendor/nsh-audit/0.9.0-24aaed6/` (gitignored).

## Components

| # | Component | Files | Pin | License | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | The app: `App.tsx`, `host.js` | `app.*.js`, `host.*.js` (verbatim `freebsd/nsh/host.js`) | this repository | MIT (SPDX line) | accept |
| 2 | NSH web runtime | `nsh.*.js` (249 KB), `browser.*/*.js`, `facades/*`, `nsh-start.*.js`, `nsh-prefetch.*.js`, `nsh-page.*.css`, `index.html`, `manifest.webmanifest` | 0.9.0 / 24aaed6 | Apache-2.0 by the top-level file; the files carry no headers | **unresolved**: no LICENSE or NOTICE in the package |
| 3 | npm code bundled into `browser.*/bootstrap.js` | base64-js 1.5.1, ieee754 1.2.1, buffer 6.0.3, path-browserify 1.0.1 | as listed | MIT, BSD-3-Clause, MIT, MIT; texts in the shipped `browser.*/LICENSES.txt` | accept, if that list is complete (vendor's statement, not verified against the bundle) |
| 4 | `nsh.*.wasm` (4.8 MB), linked by `nsh package` from `~/.nsh/runtime/web/nsh-browser.wasm` (44 MB relocatable, `ad98a072...`) | Rust std (rustc `20ddd01716a8...`), nsh's own crates, 89 registry crates seen, the zstd C library | crate versions from source paths in the binary; no Cargo.lock | declared: MIT and/or Apache-2.0 for most; also BSD-3-Clause, Zlib, Unicode-3.0, CC0-1.0, Unlicense OR MIT, Apache-2.0-only; slash forms (`MIT/Apache-2.0`) | **unresolved** (below) |
| 5 | `nsh-syntaxes.*.bin` (922 KB, = `~/.nsh/runtime/web/nsh-syntaxes.bin`) | 199 syntect grammars (bincode, uncompressed), bat's set: Sublime packages plus bat's own (CpuInfo, MemInfo, Command Help, SSH configs...) | none | per grammar, unknown; no attribution in the package | **reject** (unknown) |
| 6 | `nsh-math.*.bin` (231 KB zstd, 501 KB raw) | 19 KaTeX fonts (AMS, Caligraphic, Fraktur x2, Main x4, Math x2, SansSerif x3, Script, Size1-4, Typewriter), "Version 1.1; ttfautohint (v1.8.3)"; nothing else in the blob | KaTeX font set, via ratex-font 0.1.15 (which declares MIT) | SIL OFL 1.1 with Reserved Font Names (name ID 13/14), Design Science and Khan Academy | **unresolved**: OFL text not shipped; OFL-1.1 not on the allowlist; the crate's MIT declaration does not cover the fonts |
| 7 | Loaded at run time, outside the package | `/js/web.ts` and its imports (unkernel SDK), `/freebsd/boot.json`, `/freebsd/assets/<kernel>`, `/freebsd/assets/<root>` | `boot.json`: kernel `kernel-47269b87...wasm`, root `minimal-960d15dd...uzip`, `ufs:/dev/kwblk0.uzip` | SDK MIT; the kernel is the reference port, which statically links GPL kwemu | **reject for release** |

No font is embedded in the wasm, the JS or the CSS (checked for sfnt,
`OTTO`, WOFF and WOFF2 signatures); the terminal uses the browser's fonts.

## Unresolved items

1. **The page boots the development control.** `host.js` fetches
   `boot.json` and boots its kernel and UFS/UZIP root on a `kwblk` disk.
   The release needs a boot profile with the audited kernel and
   `root-src.tar` as initrd (`MD_ROOT`, tarfs; the slice kernel has no
   `kwblk`). That is a product change to `freebsd/nsh/host.js` and
   `boot.json`, for their owner; this audit changed neither.
2. **Rust closure: resolved, and gated.** `freebsd/nsh-license/nshclosure.py`
   takes the pinned source (v0.9.0, `24aaed6`, archive `b69a2a28…`,
   `Cargo.lock` `7727806c…`), and closes the runtime from it:
   - the linked closure comes from `cargo tree --locked`: 154 packages for
     `nsh-platform-web` `published-page` on wasm32, plus 14 from the std of
     Rust 1.100.1 (`20ddd0171`, rust-src `7fa2b631…`);
   - every `.crate` matches the lock's checksum;
   - every runtime symbol traces to the closure: 93,969 Rust and 589
     unmangled;
   - all 89 crate paths found earlier are among the packages;
   - notices are copied verbatim, and `OR` elections recorded.

   The gate vetoes the package 75 times; `freebsd/nsh-license/README.md`
   lists the vetoes and what closes each.
3. **zstd's dual license.** zstd-sys 2.1.2+zstd.1.5.7 links the zstd C
   library (236 `ZSTD_` symbols), whose files are "BSD-3-Clause OR
   GPL-2.0-only". The crate declares BSD-3-Clause, which amounts to an
   election. The release gate as specified treats `OR` conservatively, so
   every operand must be allowed, and rejects it. Shipping it needs a
   recorded decision that electing the BSD branch is acceptable under "zero
   GPL", or an NSH build without zstd. The math blob is zstd-compressed, so
   the decoder is likely needed while that asset ships.
4. **Licenses not on the allowlist.** Unicode-3.0 (icu_collections,
   icu_normalizer, unicode-normalization, unicode-properties), Zlib
   (foldhash x2; also in OR with tinyvec and miniz_oxide), CC0-1.0
   (hexf-parse), Unlicense (OR MIT: aho-corasick, memchr), OFL-1.1 (the
   fonts). Each needs an allowlist decision, or the gate rejects it. Slash
   forms (`MIT/Apache-2.0`, 7 crates) are not SPDX expressions: the gate
   rejects them unless a reviewed normalization to `OR` is added.
5. **No notices in the package** except `browser/LICENSES.txt`. Apache-2.0
   (NSH itself, many crates), BSD-3-Clause, MIT, Zlib, Unicode-3.0 and OFL
   all require the notice or license text to go with the binary form.
6. **Assets the FreeBSD console may not need.** The syntax and math
   bundles serve NSH's code highlighting and math layout; the console app
   uses only `Terminal`. If `nsh package` can leave them out (no option for
   that in `nsh package --help` for 0.9.0), items 3 (partly), 4 (OFL) and
   the grammar rejection go away. Otherwise the 199 grammars need
   per-grammar provenance (bat's acknowledgements, Sublime's packages).

## What would close it

- From NSH: a per-grammar license list for the syntax bundle (or a way to
  omit it). The `Cargo.lock` and the KaTeX font license text
  (`crates/nsh-base/fonts/katex.LICENSE.txt`) are in the pinned source.
- For 12 crates published without license text: the license file from each
  one's repository at its published commit.
- A rebuild of nsh-cli and the runtime from the pinned source, to bind the
  transformed package files (minified JS, the pruned wasm) by their bytes.
- From the project: the allowlist decisions in item 4 and the zstd
  election in item 3, then the gate again.
- For the app: a release boot profile (item 1), then this inventory again
  with the SDK files the page imports listed by hash.
