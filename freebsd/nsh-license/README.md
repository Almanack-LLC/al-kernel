<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# NSH web package release gate

`nshclosure.py` decides whether the NSH web package
(`nsh package --target web` of `freebsd/nsh`) may ship. It fails closed:
- a license expression that does not parse whole, or names an identifier
  that is on no list (`../root/spdx-allow.tsv`, `spdx-allow-nsh.tsv`,
  `spdx-known.tsv`), vetoes, also as an `OR` operand;
- a GPL-family identifier vetoes, except as an `OR` alternative that is
  not shipped under (recorded in `choices.tsv`);
- a license is shipped under only if its full text is among the package's
  notices: a whole license file reviewed as holding it (`notices.tsv`, by
  sha256);
- a file that names the GPL vetoes, unless it is a reviewed file
  (`reviewed.tsv`, by sha256) or carries a reviewed file-level grant
  (`grants.tsv`);
- so does a crate without license text, a runtime symbol or compiled
  source from outside the closure, and a shipped file it cannot attribute.

Scope: this package only. The kernel (`../kernel/license/`) and the root
(`../root/`) have their own gates; none of them is the distribution's
verdict.

| File | What it is |
| --- | --- |
| `nshclosure.py` | the gate |
| `test_nshclosure.py` | its negative tests: expressions (grammar, unknown identifiers, GPL in every position, elections); license texts (real complete files, and each cut to its title, without a middle term, without its last); whole packages (grants, GPL texts, SPDX lines, reviewed files); upstream license files; a build's compiled sources, on a fixture of their own (changed workspace, registry and generated files, a rebuilt `.crate`, paths outside) |
| `test_build_gate.py` | the gate on a real build and package, each changed once: the shipped wasm, a file added or missing, a compressed sibling, other features |
| `notices.tsv` | license files reviewed as holding full license texts, by sha256 |
| `review_notices.py` | proposes `notices.tsv` rows: whether a file holds a license's whole SPDX template body (time and size bounded) |
| `spdx-templates.tsv` | the SPDX templates `review_notices.py` uses: license-list-data v3.29.0, by git blob and sha256 |
| `generated.tsv` | files build scripts write that the runtime compiles, and how the gate makes them again |
| `build_nsh.sh` | builds the runtime and the `nsh` that packages it from the pinned source and `patches/`, with one pinned toolchain; writes `provenance.json` |
| `patches/` | changes to NSH 0.9.0; each marks the files it changes |
| `spdx-allow-nsh.tsv` | licenses accepted for this package on top of the root's allowlist |
| `spdx-known.tsv` | identifiers recognized but not allowed: an `OR` may drop them |
| `grants.tsv` | file-level grants, bound to a package's build script, features and compiled files |
| `reviewed.tsv` | files that name the GPL without being under it, by sha256 |
| `upstream.tsv` | license files of crates published without one, from their repository at the published commit |
| `resolve.py` | diagnostic only: Cargo's feature resolution reimplemented from Cargo.lock and the manifests. It agreed with `cargo tree` for `published-page`; the gate does not use it |

## The Terminal runtime

NSH 0.9.0 links all of `nsh/base`, `Shader` (naga) and the standard
modules zlib and crypto into its published runtime, whatever the app
uses. Four crates in that runtime have no license text at the commits
they were published from: `crc32c` 0.6.8, `hexf-parse` 0.2.1, `mac` 0.1.1
(tag 0.1.1) and, with the GPL alternative, `zstd-sys`. None of them is
needed by a Terminal app.

`patches/0001-web-terminal-page.patch` makes those parts features of
`nsh-platform-web` and adds the profile `terminal-page`: the core of `nsh`
and `nsh/base`, its Terminal (`part-term`), and nothing else of
`nsh/base`, no `Shader`, no zlib or crypto. `published-page` builds as
before. `Cargo.lock` is unchanged; the closure is whatever cargo resolves
for `terminal-page`: 84 packages instead of 154.

## Inputs, all pinned

- **NSH source:** v0.9.0, commit `24aaed6cad66…`, archive `b69a2a28…`. Its
  `Cargo.lock` is `7727806c…`; `LICENSE-APACHE` is `ec75427a…`. The gate
  applies the same patches as the build (`--patch FILE=SHA256`).
- **The crates of the lock:** fetched with `cargo fetch --locked` into a
  `CARGO_HOME` of their own. The gate checks every `.crate` it uses against
  the lock's checksum again. All 814 registry packages matched on
  2026-12-21.
- **The toolchain:** Rust 1.100.1 (`20ddd01716a8…`) from its channel
  manifest (`5b7037ae…`), each component by the manifest's hash; wasi-sdk
  34's clang (`19b9ef77…`) and `llvm-ar` (`43dc42ff…`) for the C crates.
- **Rust's standard library source:** `rust-src-1.100.1.tar.xz`
  (`7fa2b631…`, the manifest's hash), whose `git-commit-hash` must be the
  rustc's.
- **Upstream repositories:** bare clones at the commits `upstream.tsv`
  names, checked offline (`--upstream`).
- **SPDX templates:** `spdx/license-list-data` tag v3.29.0 (commit
  `31ba1a50e539…`), only `template/ID.template.txt` of the licenses
  `spdx-templates.tsv` lists; kept in
  `vendor/nsh-audit/spdx-license-list-data-3.29.0/`.

## The build

`build_nsh.sh` takes nothing from its environment but the five paths: `env
-i`, the toolchain it installs, cargo `--locked --offline`. Each patch is
applied by sha256 and the lock must not change. The runtime's paths do not
depend on where it is built: the source's
`target.wasm32-unknown-unknown.rustflags` gets
`--remap-path-prefix` for OUT (`/build`), the source (`/nsh`) and CARGO_HOME
(`/cargo`), and the script fails if the runtime holds either path. Three
builds in different directories with different Cargo homes made the same
runtime on 2026-12-21. `provenance.json` records the inputs, the flags,
both cargo commands and every output's sha256; `logs/` has `cargo -v`.

## What it checks

1. **The closure is cargo's.** `cargo tree --locked --offline` for
   `nsh-platform-web --no-default-features --features FEATURES` on
   `wasm32-unknown-unknown`, normal edges: what is linked, and the
   proc-macros with their dependencies, whose expansions are compiled into
   the runtime (`compile-time` in `packages.tsv`); the same for `std` and
   `panic_abort` in rust-src's `library/`. A std package also has the
   license files of the `library/` directories above it.
2. **The runtime is that closure.**
   - With `--build`, the runtime is the build's (`provenance.json`: the
     archive, the lock, the patches, the features, the rustc, every
     output's hash).
   - Every file rustc compiled for it, by the dep-info of every unit (the
     wasm32 crates, and the host's proc-macros and build scripts) is the
     gate's own bytes. A workspace source must equal the gate's patched
     source; a registry source, wherever the build's Cargo home was, the
     file in the lock's verified `.crate`; a file a build script wrote, what
     `generated.tsv` makes from the pinned build script and the build's
     `rustc -vV`. Anything else vetoes. So does a rustc invocation in
     `runtime.log` without its dep-info, a linked package the build did not
     compile, or a compiled one outside the closure; and every file of every
     registry package must be the `.crate`'s in the build's registry. The
     report binds `provenance.json`, the logs and every dep-info file by
     sha256.
   - Every Rust symbol (v0, demangled) may name only crates of the closure.
   - Every unmangled symbol must be defined in a closure crate's sources.
   - Every source path in the runtime and the shipped wasm must be a
     closure package at its exact version.
3. **Licenses**, of the declaration and of every file (`scan_package`):
   the grammar, the lists, elections, texts, GPL prose and texts,
   `grants.tsv`, `reviewed.tsv`. A GPL text dropped by an election or a
   grant does not ship, and is recorded. A full text is a whole file listed
   in `notices.tsv` for that license: the gate only looks up its sha256.
   Rows come from `review_notices.py`, which requires every literal of the
   license's SPDX template in order. Between two literals it allows only
   what the template's vars and optional parts there match, at most 6,000
   characters each. Case, whitespace, quote and dash forms and line-start
   comment markers do not count. A file over 256 KiB, or one taking over
   10 s, gets no row.

   **Review of `notices.tsv`.** The 67 rows of the catalog with sha256
   `a19020c0d1df9c552221b3ae2ea160455f1cf0f47d06d8ea470f980b83444b1e` were
   reviewed by Codex on 2026-12-21. Each hashed file was located and its
   complete text compared: MIT (46 files) and Apache-2.0 (17) body by body,
   0BSD, BSD-3-Clause, Zlib, Unicode-3.0 and the LLVM exception in full. No
   truncated text was found. The review covers those hashes; a row added
   later needs its own. Codex reviewed the 25 rows added for the
   compile-time packages on 2026-12-22, in the 92-row catalog with sha256
   `92435dbdf01bf011b17b052ee378188e8b9b94c36a9e1a68282717f15a383bcb`
   (18 MIT and 6 Apache-2.0 bodies compared, WHATWG's BSD-3-Clause and
   Unicode-3.0 in full; no truncated text). Only the comment over those
   rows has changed since; the rows alone (every line not starting with
   `#`) still hash to
   `4167da3e9439a78065d4c8fe8f7a06d30afc2149db6e9a85bbfb875b1692a39f`.
4. **Notices.** Every `LICENSE*`, `COPYING*`, `NOTICE*`, `COPYRIGHT*`,
   `UNLICENSE` and `AUTHORS*` file of each package, or its workspace's, or
   its upstream's (`upstream.tsv`), is copied verbatim into
   `notices/<name>-<version>/`.
5. **The package.** With `--build`, the build's `nsh` packages the app
   (`--app-file`) again: every shipped file must be one it makes, byte for
   byte (a `.gz` or `.br` may instead decompress to its sibling), and it
   must make no file the package lacks. `--ignore` names a builder's
   marker, which is recorded. Without `--build`, only byte copies of pinned
   files pass.

## Run

```sh
NSH_PY=python3.12 sh build_nsh.sh nsh.tar.gz FETCHED_HOME RUST_DIST WASI_SDK BUILD
python3.12 -I nshclosure.py --archive nsh.tar.gz --archive-sha b69a2a28… \
  --lock-sha 7727806c… --rust-src rust-src-1.100.1.tar.xz --rust-src-sha 7fa2b631… \
  --patch patches/0001-web-terminal-page.patch=SHA --features terminal-page \
  --cargo BUILD/rust/sysroot/bin/cargo --cargo-home FETCHED_HOME --sdk WASI_SDK \
  --runtime BUILD/runtime/web/nsh-browser.wasm --build BUILD \
  --app-file App.tsx=… --app-file nsh.json=… --app-file tsconfig.json=… --app-file host.js=… \
  --package PACKAGE_DIR --app freebsd/nsh --allow ../root/spdx-allow.tsv \
  --allow spdx-allow-nsh.tsv --upstream CLONES --work NEW_DIR --out OUT
python3.12 -I test_nshclosure.py [--crates WORK/crates]
```

It needs Python 3.11 or later (`tomllib`). `--work` must not exist.

`summary.json` has the schema `nsh-gate-report/1`: `status` (`pass` only
without a veto), `vetoes`, `runtime`, `build` (the bound build files),
`package_files` (every judged file of `--package` by sha256), `gate`
(the sha256 of the gate and of each list it read) and `report_files`
(every other file the gate wrote to `--out`, by its relative path:
`packages.tsv`, `choices.tsv`, `file-evidence.tsv`, `files.tsv`,
`vetoes.txt`, `package.log` and each file under `notices/`). `--out` must
be new or empty, so that it holds only this run's files. `files.tsv` and
`file-evidence.tsv` attribute every shipped file.

## Result, 2026-12-21: PASS (0 vetoes), `terminal-page`

Evidence in `vendor/nsh-audit/0.9.0-24aaed6/terminal-page/` (`SHA256SUMS`
covers `build/` and `package/`):
- `build/`: `build_nsh.sh`'s `runtime/`, `bin/nsh`, `logs/` and
  `provenance.json`;
- `package/`: `nsh package --target web` of `freebsd/nsh` with that `nsh`
  and runtime, the host as `host.js`;
- `gate/`: the report;
- `gate-2026-12-22/`: the same gate run again on 2026-12-22, with
  `report_files` and the reviewed 92-row `notices.tsv` (0 vetoes; the same
  `files.tsv` and `notices/` as `gate/`);
- `accept/`: the browser acceptance.

| What | sha256 |
| --- | --- |
| runtime `nsh-browser.wasm` | `9fa21afb4d802a06dc4d710c11198defb6fb48c1580741cf9e911284e5e43079` |
| shipped `nsh.a305d06137.wasm` | `a305d0613773ce5e2bbdb54f2dff779cc99bb5c9e2aba11b6ec6e34850d44513` |
| `nsh` (packager) | `65af304eff15f692ea6246be45c2579347bcbe98e3d66293972e7c9519ba6b0a` |
| `provenance.json` | `eee4d7aeeb6a60fa561c479f079f747055e9d75d124680a4ac8b03cae17f115d` |
| `gate/summary.json` | `a16e66ee0a72b5a9effc9c111ee1c7bc5ee61868b358b9671fd4400ce0127ca5` |
| `gate/files.tsv` | `5f04af02a7444bfb0c2c30f6c71ef5bf756b9357830984aa9bdd01dd53689887` |
| `gate-2026-12-22/summary.json` | `2b59166fe39bc7a21a685efe31bdca538a26a6e2d1ceab21d19a640e173d4e31` |

**Reproducibility.** The runtime is the same from three builds with
different OUT directories and Cargo homes: two of this session's and
Codex's own. Only the runtime of the second build of this session was
compared; its CLI build was stopped. The packager `nsh` is a build input:
its hash is recorded, not claimed reproducible.

**Closure.**
- 84 linked packages, 49 compile-time ones (proc-macros and their
  dependencies) and 14 of std.
- 191 rustc units (84 wasm32, 107 host), each with its dep-info.
- 2,282 compiled sources bound to the gate's bytes, and 5 generated files
  made again exactly.
- The runtime's 48,401 Rust symbols and 133 unmangled ones all trace to the
  closure.

**Licenses.**
- Every package is shipped under an elected license with its full text, by
  `notices.tsv`.
- The 25 rows added for the compile-time packages were reviewed by Codex
  on 2026-12-22 (What it checks, Review of `notices.tsv`).
- crossbeam-channel's `LICENSE-THIRD-PARTY` also holds CC-BY-3.0 and the
  Go license, for an example and tests the runtime does not compile. It
  ships verbatim among the notices.

**Package.** All 108 shipped files are made again byte for byte by the
build's `nsh`. No math, syntax or zstd files.

**Acceptance.** On 2026-12-21, headless Chromium, kernel `74c2fc1f…`. The
copies of agy's tests take the package from `NSH_PKG` and write elsewhere.
- **`test_nsh_ui_batch.mjs`** (root `00deff6c…`): 12 of 12 checks. Ctrl-C
  interrupts a blocked `read` and the shell survives; UTF-8 split across
  output batches decodes intact; clean halt; no omitted, legacy or failed
  fetch; no page error or console warning. Its `--omit-ctrl-c` negative
  control passes as a negative.
- **`test_nsh_dev_ui.mjs`** (`root-dev.tar`): 13 of 13. `stty size` follows
  a resize (34×160 to 24×99); vi writes a line read back exactly. The
  dev-root gaps stay: input encoding conversion unsupported, no
  `/var/tmp/vi.recover`, and the "press any key" prompt shown.

This passes the NSH package only. `published-page` still fails:
`crc32c` 0.6.8, `hexf-parse` 0.2.1 and `mac` 0.1.1 have no license text at
the commits they were published from.
