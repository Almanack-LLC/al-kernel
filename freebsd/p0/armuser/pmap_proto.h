/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room single-CPU FreeBSD/armuser pmap adapter prototype (P0 spike).
 * Models FreeBSD vm_page + pv_entry reverse-mapping tracking over armuser-core's
 * armu_mem_map / armu_mem_protect / armu_mem_unmap / armu_code_invalidate.
 * Derived solely from MIT armuser headers (cpu.h, mem.h) and standard FreeBSD
 * pmap(9) semantics.
 */
#ifndef ARMUSER_P0_PMAP_PROTO_H
#define ARMUSER_P0_PMAP_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include "armuser/cpu.h"
#include "armuser/mem.h"

#define PMAP_PAGE_SIZE 4096u

typedef struct pmap_pv_entry pmap_pv_entry;
typedef struct pmap_phys_page pmap_phys_page;
typedef struct pmap_t pmap_t;

struct pmap_pv_entry {
  pmap_t *pmap;
  pmap_phys_page *page;
  uint64_t va;
  uint32_t prot;
  uint32_t in_use;
  pmap_pv_entry *pm_next;
  pmap_pv_entry *pg_next;
};

struct pmap_phys_page {
  uint8_t *backing;
  uint32_t refcount;
  uint32_t reclaimed;
  uint32_t reclaim_count;
  pmap_pv_entry *pv_head;
};

struct pmap_t {
  armu_engine *engine;
  pmap_pv_entry *map_head;
  uint32_t mapping_count;
};

void pmap_proto_reset_pool(void);
uint32_t pmap_proto_live_pv_count(void);

void pmap_phys_init(pmap_phys_page *pg, uint8_t *backing_4k);
int32_t pmap_create(pmap_t *pm);
/* Tear down a pmap safely without allocating (OOM-safe).
 * Precondition: every armu_cpu on pm->engine has already been freed via
 * armu_cpu_free(). Calling armu_engine_free() first releases all engine
 * references to caller-owned backing pages infallibly, after which PV entries
 * and backing refcounts are drained in O(N) without calling armu_mem_unmap(). */
void pmap_destroy(pmap_t *pm);

/* Enter or atomically replace a 4 KiB mapping backed by caller-owned pg.
 * On any ARMU_ERR_* failure, prior mapping, PV list, and refcounts stay intact. */
int32_t pmap_enter(pmap_t *pm, uint64_t va, pmap_phys_page *pg, uint32_t prot);

/* Change protection on an existing 4 KiB mapping. On failure, PV state stays intact. */
int32_t pmap_protect(pmap_t *pm, uint64_t va, uint32_t prot);

/* Remove a 4 KiB mapping. Decrements backing refcount and marks reclaimed only
 * after armu_mem_unmap returns ARMU_OK and refcount reaches 0. */
int32_t pmap_remove(pmap_t *pm, uint64_t va);

/* Reverse-lookup all PV entries of physical page pg across all pmaps/engines
 * and call armu_code_invalidate on every executable (ARMU_PROT_X) mapping. */
int32_t pmap_sync_icache_page(pmap_phys_page *pg, uint32_t *out_invalidated);

/* Reverse-lookup all writable PV entries of physical page pg across all pmaps
 * and downgrade them to read-only (clearing ARMU_PROT_W). */
int32_t pmap_remove_write_all(pmap_phys_page *pg, uint32_t *out_downgraded);

#endif
