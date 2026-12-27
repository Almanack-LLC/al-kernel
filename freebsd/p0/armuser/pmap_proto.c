/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room single-CPU FreeBSD/armuser pmap adapter prototype (P0 spike).
 */
#include "pmap_proto.h"

#define PMAP_MAX_PV_ENTRIES 128u

static pmap_pv_entry g_pv_pool[PMAP_MAX_PV_ENTRIES];
static uint32_t g_pv_live = 0;

void pmap_proto_reset_pool(void) {
  for (uint32_t i = 0; i < PMAP_MAX_PV_ENTRIES; i++) {
    g_pv_pool[i].pmap = NULL;
    g_pv_pool[i].page = NULL;
    g_pv_pool[i].va = 0;
    g_pv_pool[i].prot = 0;
    g_pv_pool[i].in_use = 0;
    g_pv_pool[i].pm_next = NULL;
    g_pv_pool[i].pg_next = NULL;
  }
  g_pv_live = 0;
}

uint32_t pmap_proto_live_pv_count(void) { return g_pv_live; }

static pmap_pv_entry *pv_alloc(void) {
  for (uint32_t i = 0; i < PMAP_MAX_PV_ENTRIES; i++) {
    if (!g_pv_pool[i].in_use) {
      g_pv_pool[i].in_use = 1;
      g_pv_pool[i].pmap = NULL;
      g_pv_pool[i].page = NULL;
      g_pv_pool[i].va = 0;
      g_pv_pool[i].prot = 0;
      g_pv_pool[i].pm_next = NULL;
      g_pv_pool[i].pg_next = NULL;
      g_pv_live++;
      return &g_pv_pool[i];
    }
  }
  return NULL;
}

static void pv_free(pmap_pv_entry *pv) {
  if (pv == NULL || !pv->in_use) {
    return;
  }
  pv->in_use = 0;
  pv->pmap = NULL;
  pv->page = NULL;
  pv->va = 0;
  pv->prot = 0;
  pv->pm_next = NULL;
  pv->pg_next = NULL;
  g_pv_live--;
}

static pmap_pv_entry *pmap_find_pv(pmap_t *pm, uint64_t va) {
  for (pmap_pv_entry *pv = pm->map_head; pv != NULL; pv = pv->pm_next) {
    if (pv->va == va) {
      return pv;
    }
  }
  return NULL;
}

static void pv_unlink_from_page(pmap_pv_entry *pv) {
  pmap_phys_page *pg = pv->page;
  if (pg == NULL) {
    return;
  }
  pmap_pv_entry **pp = &pg->pv_head;
  while (*pp != NULL) {
    if (*pp == pv) {
      *pp = pv->pg_next;
      break;
    }
    pp = &(*pp)->pg_next;
  }
  pv->pg_next = NULL;
  pv->page = NULL;
  if (pg->refcount > 0) {
    pg->refcount--;
    if (pg->refcount == 0) {
      pg->reclaimed = 1;
      pg->reclaim_count++;
    }
  }
}

static void pv_link_to_page(pmap_pv_entry *pv, pmap_phys_page *pg) {
  pv->page = pg;
  pv->pg_next = pg->pv_head;
  pg->pv_head = pv;
  pg->refcount++;
  pg->reclaimed = 0;
}

static void pv_unlink_from_pmap(pmap_pv_entry *pv) {
  pmap_t *pm = pv->pmap;
  if (pm == NULL) {
    return;
  }
  pmap_pv_entry **pp = &pm->map_head;
  while (*pp != NULL) {
    if (*pp == pv) {
      *pp = pv->pm_next;
      break;
    }
    pp = &(*pp)->pm_next;
  }
  pv->pm_next = NULL;
  pv->pmap = NULL;
  if (pm->mapping_count > 0) {
    pm->mapping_count--;
  }
}

void pmap_phys_init(pmap_phys_page *pg, uint8_t *backing_4k) {
  pg->backing = backing_4k;
  pg->refcount = 0;
  pg->reclaimed = 0;
  pg->reclaim_count = 0;
  pg->pv_head = NULL;
}

int32_t pmap_create(pmap_t *pm) {
  armu_config cfg = ARMU_CONFIG_INIT;
  pm->engine = NULL;
  pm->map_head = NULL;
  pm->mapping_count = 0;
  return armu_engine_new(&cfg, &pm->engine);
}

void pmap_destroy(pmap_t *pm) {
  if (pm == NULL) {
    return;
  }
  /* Precondition: all armu_cpu handles on pm->engine are already freed.
   * Free the engine first (infallible, performs no allocations) so all engine
   * references to caller-owned backing pages are gone before draining PVs. */
  if (pm->engine != NULL) {
    armu_engine_free(pm->engine);
    pm->engine = NULL;
  }
  pmap_pv_entry *pv = pm->map_head;
  pm->map_head = NULL;
  pm->mapping_count = 0;
  while (pv != NULL) {
    pmap_pv_entry *next = pv->pm_next;
    pv->pm_next = NULL;
    pv->pmap = NULL;
    pv_unlink_from_page(pv);
    pv_free(pv);
    pv = next;
  }
}

int32_t pmap_enter(pmap_t *pm, uint64_t va, pmap_phys_page *pg, uint32_t prot) {
  if (pm == NULL || pm->engine == NULL || pg == NULL || pg->backing == NULL) {
    return ARMU_ERR_ARG;
  }
  pmap_pv_entry *existing = pmap_find_pv(pm, va);
  pmap_pv_entry *fresh = NULL;
  if (existing == NULL) {
    fresh = pv_alloc();
    if (fresh == NULL) {
      return ARMU_ERR_NOMEM;
    }
  }

  /* Execute the armuser mapping change first. On any failure, rollback cleanly
   * without touching the old PV entry or any backing page refcount. */
  int32_t err = armu_mem_map(pm->engine, va, PMAP_PAGE_SIZE, prot, pg->backing);
  if (err != ARMU_OK) {
    if (fresh != NULL) {
      pv_free(fresh);
    }
    return err;
  }

  if (existing != NULL) {
    if (existing->page != pg) {
      /* Replace backing: unlink old page (safe now that armu_mem_map returned OK). */
      pv_unlink_from_page(existing);
      pv_link_to_page(existing, pg);
    }
    existing->prot = prot;
    return ARMU_OK;
  }

  fresh->pmap = pm;
  fresh->va = va;
  fresh->prot = prot;
  fresh->pm_next = pm->map_head;
  pm->map_head = fresh;
  pm->mapping_count++;
  pv_link_to_page(fresh, pg);
  return ARMU_OK;
}

int32_t pmap_protect(pmap_t *pm, uint64_t va, uint32_t prot) {
  if (pm == NULL || pm->engine == NULL) {
    return ARMU_ERR_ARG;
  }
  int32_t err = armu_mem_protect(pm->engine, va, PMAP_PAGE_SIZE, prot);
  if (err != ARMU_OK) {
    return err;
  }
  pmap_pv_entry *pv = pmap_find_pv(pm, va);
  if (pv != NULL) {
    pv->prot = prot;
  }
  return ARMU_OK;
}

int32_t pmap_remove(pmap_t *pm, uint64_t va) {
  if (pm == NULL || pm->engine == NULL) {
    return ARMU_ERR_ARG;
  }
  int32_t err = armu_mem_unmap(pm->engine, va, PMAP_PAGE_SIZE);
  if (err != ARMU_OK) {
    return err;
  }
  pmap_pv_entry *pv = pmap_find_pv(pm, va);
  if (pv != NULL) {
    pv_unlink_from_pmap(pv);
    pv_unlink_from_page(pv);
    pv_free(pv);
  }
  return ARMU_OK;
}

int32_t pmap_sync_icache_page(pmap_phys_page *pg, uint32_t *out_invalidated) {
  if (pg == NULL) {
    return ARMU_ERR_ARG;
  }
  uint32_t count = 0;
  for (pmap_pv_entry *pv = pg->pv_head; pv != NULL; pv = pv->pg_next) {
    if ((pv->prot & ARMU_PROT_X) != 0u) {
      int32_t err = armu_code_invalidate(pv->pmap->engine, pv->va, PMAP_PAGE_SIZE);
      if (err != ARMU_OK) {
        if (out_invalidated != NULL) {
          *out_invalidated = count;
        }
        return err;
      }
      count++;
    }
  }
  if (out_invalidated != NULL) {
    *out_invalidated = count;
  }
  return ARMU_OK;
}

int32_t pmap_remove_write_all(pmap_phys_page *pg, uint32_t *out_downgraded) {
  if (pg == NULL) {
    return ARMU_ERR_ARG;
  }
  uint32_t count = 0;
  for (pmap_pv_entry *pv = pg->pv_head; pv != NULL; pv = pv->pg_next) {
    if ((pv->prot & ARMU_PROT_W) != 0u) {
      uint32_t new_prot = pv->prot & ~(uint32_t)ARMU_PROT_W;
      int32_t err = pmap_protect(pv->pmap, pv->va, new_prot);
      if (err != ARMU_OK) {
        if (out_downgraded != NULL) {
          *out_downgraded = count;
        }
        return err;
      }
      count++;
    }
  }
  if (out_downgraded != NULL) {
    *out_downgraded = count;
  }
  return ARMU_OK;
}
