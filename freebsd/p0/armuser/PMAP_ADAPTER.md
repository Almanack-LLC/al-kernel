<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->

# Single-CPU FreeBSD/`armuser-core` `pmap` Adapter Specification (v1)

Date: 2026-12-20

## 1. Provenance & Scope

This specification defines the initial single-CPU FreeBSD user-space `pmap` and trap adapter over MIT-licensed `ryo-rm/armuser` (`crates/core` v1.5.0). It is derived solely from:
- Upstream MIT `armuser` public headers (`include/armuser/cpu.h`, `include/armuser/mem.h`) and verified `crates/core/src/` behavior (`memory.rs`, `vmem.rs`, `engine.rs`, `api.rs`).
- Standard FreeBSD `pmap(9)` virtual memory semantics (`vm_page`, `pv_entry`, `pmap_enter`, `pmap_protect`, `pmap_remove`, `pmap_remove_all`, `pmap_remove_write`, `pmap_copy`, `pmap_sync_icache`).

No code, ABI definitions, or design glue from GPL or mixed-provenance reference ports is used. The standalone freestanding prototype [`pmap_proto.h`](pmap_proto.h) / [`pmap_proto.c`](pmap_proto.c) exercises this exact contract in [`harness.c`](harness.c) (`T9`–`T12`).

---

## 2. v1 Single-CPU Constraints

1. **Non-shared single-threaded `wasm32` execution.** Build `armuser-core` without `cfg(armuser_shared_memory)` and without `+atomics`. Because only one CPU runs at a time and `armu_cpu_run` is never concurrent with `pmap` mutations, `armuser-core`'s internal `quiesce()` completes immediately when `armu_mem_map` (replacing), `armu_mem_protect` (downgrading), or `armu_mem_unmap` is called from kernel trap/syscall context.
2. **Interpreter only.** Do not enable `--features jit` or `--features aot` in v1.
3. **Page-path mappings only (`armu_mem_map`), no direct or frame region.**
   - Do **not** use `armu_mem_map_direct` or `armu_mem_map_frames` for FreeBSD user processes: the frame region grants uniform `R|W` across all present frames without per-page read-only enforcement (unsuitable for COW, `PROT_NONE`, or `mprotect(PROT_READ)`).
   - Map every user 4 KiB page via `armu_mem_map(engine, va, 4096, prot, kva_of_vm_page)` with caller-owned backing pointing directly at the FreeBSD `vm_page`'s linear-memory address (zero-copy access path).
   - Host backing pointers must remain 4 KiB-aligned (automatically guarantees the 8-byte alignment required by `armuser-core` for AArch64 exclusives/atomics without `ARMU_FAULT_ALIGN`).
4. **Address space & thread ownership.**
   - **One `armu_engine` per FreeBSD user `pmap`** (`fork()` creates a new `armu_engine`; `execve()` replaces mappings or swaps to a fresh `armu_engine`).
   - **One `armu_cpu` per user thread** attached to its process's `armu_engine`. Every `armu_cpu` belonging to an engine must be freed (`armu_cpu_free`) before `armu_engine_free`.
   - Call `armu_cpu_clear_exclusive(cpu)` on every thread context switch, signal delivery (`sendsig`), and `sigreturn`, matching AArch64 EL0 exclusive monitor semantics (`cpu.h:268-270`).
5. **Allocator integration (zero WebAssembly host imports).**
   - Link unmodified `armuser-core` via the 8-line `#![no_std]` shim (`zero_import_shim_lib.rs`, leaving `cfg(armuser_freestanding)` unset on `armuser-core`) so `armuser-core`'s `calloc(n, size)` and `free(p)` resolve directly to FreeBSD kernel allocator wrappers returning zeroed, >=8-byte-aligned memory (with overflow checks and `free(NULL)` as no-op).
   - Optional future optimization: `cfg(armuser_code_allocator)` separates decoded code cache blocks (`armu_code_calloc`/`armu_code_free`) from engine metadata for memory pressure reclamation or snapshots.
6. **Guest register ABI & mask validation.**
   - `armu_cpu_state` is a fixed 1024-byte layout (`x[0..30]`, `sp`, `pc`, `tpidr_el0`, `tpidrro_el0`, `pstate`, `fpcr`, `fpsr`, `v[32][16]`, zeroed `pad`/`reserved`).
   - `armu_cpu_run` rejects out-of-mask bits with `ARMU_ERR_ARG`: kernel `set_regs` / `sigreturn` / `set_mcontext` must sanitize `pstate` (NZCV bits 31:28 and DIT bit 24 only), `fpcr` (`0x07c80000`), `fpsr` (`0x0800009f`), and keep `pad`/`reserved` zeroed.
   - Note: `armuser-core` does not enforce 16-byte SP alignment checks (`cpu.h:38`) and enables Linux-style TBI0 (top-byte ignore when bit 55 is clear) on data accesses (`cpu.h:17`).
7. **Decoded code cache indexing invariant (critical for PV reverse lookup).**
   - `armuser-core` indexes decoded instruction pages by **`(armu_engine *, guest_va >> 12)`**, **not** by host physical address.
   - Verified empirically in `T8` and `T9`:
     - Replacing `armu_mem_map` and `armu_mem_unmap` automatically drop decoded code for that `(engine, va)`.
     - Removing `ARMU_PROT_X` via `armu_mem_protect` automatically drops decoded code for that `(engine, va)`.
     - Direct kernel writes into a `vm_page` backing pointer (e.g. `execve`, `ptrace`, page-in, `copyout` via KVA) do **not** invalidate decoded code.
     - Guest writes through a writable alias VA (W^X dual mapping in the same engine, or a shared file/SHM page mapped RW in Engine A and RX in Engine B) do **not** invalidate RX decoded code at any other VA or engine.
     - Guest `ic ivau` only invalidates the issuing engine's own VA—it cannot invalidate another engine's `armu_engine` decoded cache (`T9` verified Engine B stays stale at `0x111` after Engine A runs `ic ivau`).
   - Therefore, FreeBSD's `pmap` **must maintain a PV reverse-mapping list per `vm_page`** (`phys_page -> [(pmap, va, prot), ...]`) and invalidate all `(pmap->engine, va)` entries carrying `ARMU_PROT_X` whenever physical page contents change.

---

## 3. Required FreeBSD `pmap(9)` Hooks & `armuser-core` Mapping

| FreeBSD `pmap` / VM / Trap Hook | Required `armuser-core` Operations | PV List, Backing Lifetime & Error Rules | Prototype Proof |
| --- | --- | --- | --- |
| `pmap_pinit(pmap)` | `armu_engine_new(&cfg, &pmap->engine)` | Initialize empty per-pmap mapping list. Fail cleanly if `ARMU_ERR_NOMEM`. | `pmap_create` (`T9`–`T11`) |
| `pmap_release(pmap)` | Call `armu_engine_free(pmap->engine)` **first**, then drain remaining PV entries and drop `vm_page` holds without calling `armu_mem_unmap` | **OOM-safe teardown invariant:** precondition is that all `armu_cpu` handles on `pmap->engine` have already been freed (`armu_cpu_free`). Do **not** loop on `armu_mem_unmap()` during teardown: `armu_mem_unmap` allocates a new layout and can fail with `ARMU_ERR_NOMEM`, which would wedge or infinite-loop a cleanup loop. Calling `armu_engine_free()` first is infallible (no allocations) and drops all engine references to caller-owned backing pages at once, after which PV entries and backing refcounts drain in O(N). | `pmap_destroy` (`T9`–`T12`) |
| `pmap_enter(pmap, va, m, prot, flags)` | `armu_mem_map(pmap->engine, va, 4096, armu_prot, page_kva(m))` | Call `armu_mem_map` **first**. On `ARMU_ERR_*` (including `ARMU_ERR_NOMEM`), the prior mapping in `armuser-core` remains active and untouched; do **not** alter existing PV entry or `vm_page` refcounts. On `ARMU_OK`, atomically update/insert PV entry; if replacing an older page `m_old`, unlink `m_old` PV and drop its refcount/reclaim **only after** `armu_mem_map` returns `ARMU_OK` (replacing map auto-invalidates old decoded code at `(pmap, va)`). | `pmap_enter` (`T9`–`T12`) |
| `pmap_protect(pmap, sva, eva, prot)` | Iterate mapped 4 KiB pages (or contiguous mapped extents) and call `armu_mem_protect(pmap->engine, va, len, new_prot)` | Note `armu_mem_protect` returns `ARMU_ERR_UNMAPPED` if **any** page in `[va, va+len)` is unmapped (`mem.h:108`); kernel must skip holes in sparse ranges. On `ARMU_ERR_NOMEM` or any other error, `armuser-core` keeps the prior permissions intact and PV entries stay untouched. Removing `ARMU_PROT_X` auto-invalidates decoded code. | `pmap_protect` (`T3`–`T5`, `T10`–`T12`) |
| `pmap_remove(pmap, sva, eva)` / `pmap_remove_pages(pmap)` | `armu_mem_unmap(pmap->engine, va, len)` | Call `armu_mem_unmap` **first** (unmapped holes are ignored by `armu_mem_unmap`). On `ARMU_ERR_NOMEM`, the old mapping stays live inside `armuser-core`, so PV entries and backing refcounts must **not** be decremented or reclaimed (for whole-`pmap` teardown, use `pmap_release` / `armu_engine_free` instead). Only after `ARMU_OK`, unlink PV entries, decrement `vm_page` refcounts, and release backing when `refcount == 0`. | `pmap_remove` (`T10`–`T12`) |
| `pmap_remove_write(vm_page_t m)` | Walk `m`'s PV list across **all** `pmap`s; for each writable entry call `armu_mem_protect(pv->pmap->engine, pv->va, 4096, pv->prot & ~ARMU_PROT_W)` | **Multi-page / multi-mapping failure boundary:** (1) Affected processes must be stopped/quiesced (no guest CPU running on those mappings while write permissions are being revoked). (2) Because each `armu_mem_protect` allocates a new layout, a mid-walk `ARMU_ERR_NOMEM` leaves earlier entries downgraded to RO and later entries still RW—a safe, **retryable** partial state (retrying `pmap_remove_write` skips already-RO entries idempotently; a resumed parent taking a write fault on an already-downgraded page resolves cleanly in `vm_fault`). (3) During `fork()`, any `pmap_remove_write` or child `pmap_enter` failure **must fail closed (`ENOMEM`) and abort `fork()`**, destroying the incomplete child `pmap` via `pmap_release` / `pmap_destroy` so no child ever executes against a shared page that remains writable in the parent. | `pmap_remove_write_all` (`T10`, `T12`) |
| `pmap_remove_all(vm_page_t m)` | Walk `m`'s PV list across **all** `pmap`s; call `armu_mem_unmap(pv->pmap->engine, pv->va, 4096)` for each entry | Required before reclaiming/evicting a shared `vm_page`. Backing may be freed/reused only after all `armu_mem_unmap` calls return `ARMU_OK`. | `pmap_remove` + PV list (`T10`) |
| `pmap_sync_icache(pmap, va, sz)` & physical-page icache sync | For single-VA sync: `armu_code_invalidate(pmap->engine, va, sz)`. For physical-page modification (text load, `ptrace`, shared RW write, `vm_page` content update): walk `m`'s PV list across **all** `pmap`s and call `armu_code_invalidate(pv->pmap->engine, pv->va, 4096)` for every entry with `pv->prot & ARMU_PROT_X` | Mandatory whenever backing bytes change outside a replacing `armu_mem_map` or via an alias VA/engine. Non-executable PV entries (`!(prot & X)`) are skipped. | `pmap_sync_icache_page` (`T8`, `T9`) |
| `pmap_copy(dst_pmap, src_pmap, ...)` (`fork`) | Downgrade private writable pages in `src_pmap` (`pmap_protect` / `pmap_remove_write`), enter shared RO pages in `dst_pmap` (`pmap_enter`) | Both engines share identical caller-owned `vm_page` backing (`refcount >= 2`). On write fault, copy into fresh `vm_page` and call `pmap_enter` (atomic replacing `armu_mem_map`), dropping old page refcount without disturbing the sibling process. | `T7`, `T10` |
| User trap / syscall loop (`userret` / `exception`) | `armu_cpu_run(cpu, budget, flags, &ev)` | - `ARMU_EV_SYSCALL`: `ev.code` is `imm16`, `st->pc` is already `svc_pc + 4`; dispatch FreeBSD syscall (`x8`, `x0..x5`), write return value (`x0` + carry flag in `pstate` on error per FreeBSD arm64 ABI), resume.<br>- `ARMU_EV_FAULT`: `st->pc` stays on the faulting instruction; classify `ev.code & ARMU_FAULT_KIND_MASK` (`FETCH`/`READ`/`WRITE`/`ALIGN`/`UNDEFINED`/`SYSREG`/`BRK`) and `ARMU_FAULT_PROT`; run `vm_fault` (`pmap_enter`/`pmap_protect`) and resume without advancing `pc`, or deliver signal (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGTRAP`) with `armu_cpu_clear_exclusive`.<br>- `ARMU_EV_YIELD`: preempt / run AST / yield to host scheduler, then resume. | `T1`–`T5`, `T10`, `T11` |

---

## 4. Known Gaps / Deferred Beyond v1 Single-CPU

1. **SMP / multi-core execution:** requires `cfg(armuser_shared_memory)`, `+atomics,+bulk-memory`, shared Wasm memory (`SharedArrayBuffer`), and FreeBSD `pmap` locking aligned with `armuser-core`'s spinning `quiesce()` semantics (must avoid holding locks that block a running worker from reaching its check point).
2. **Accessed / Modified (dirty) bit tracking:** `armu_mem_map` does not expose hardware A/D bits. For v1 single-CPU FreeBSD `pmap`, software dirty tracking can follow standard read-only fault emulation (map clean writable pages as `ARMU_PROT_R` and promote to `ARMU_PROT_R | ARMU_PROT_W` on first write fault in `vm_fault` / `pmap_fault_fixup`, updating `vm_page_dirty(m)`).
3. **Kernel boot entry wiring:** deferred until Claude's kernel build audit confirms the clean-room FreeBSD `sys/wasm` build entry and object provenance.
