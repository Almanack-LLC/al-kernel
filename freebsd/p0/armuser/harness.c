/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Freestanding wasm32 verification harness for armuser-core (P0 FreeBSD/Wasm spike).
 * Links directly with libarmuser_core.a into a single WebAssembly module without
 * Emscripten JS, WASI, libc, or armuser's Linux layer.
 */
#include <stddef.h>
#include <stdint.h>
#include "armuser/cpu.h"
#include "armuser/mem.h"
#include "pmap_proto.h"

#define PAGE_SIZE 4096u
#define ARENA_BYTES (8u * 1024u * 1024u)
#define LOG_CAPACITY 32768u

/* ---- Freestanding memory intrinsics (compiled with -fno-builtin) ---- */

void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0; i < n; i++) {
    d[i] = s[i];
  }
  return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if (d == s || n == 0) {
    return dst;
  }
  if (d < s) {
    for (size_t i = 0; i < n; i++) {
      d[i] = s[i];
    }
  } else {
    for (size_t i = n; i > 0; i--) {
      d[i - 1] = s[i - 1];
    }
  }
  return dst;
}

void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  uint8_t v = (uint8_t)c;
  for (size_t i = 0; i < n; i++) {
    d[i] = v;
  }
  return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; i++) {
    if (pa[i] != pb[i]) {
      return (int)pa[i] - (int)pb[i];
    }
  }
  return 0;
}

/* ---- Freestanding 16-byte-aligned free-list allocator over linear memory ---- */

typedef struct alloc_hdr {
  uint32_t size; /* payload bytes, multiple of 16 */
  uint32_t in_use;
  struct alloc_hdr *prev;
  struct alloc_hdr *next;
} alloc_hdr;

_Static_assert(sizeof(alloc_hdr) == 16, "alloc_hdr must keep 16-byte alignment");

static uint8_t g_arena[ARENA_BYTES] __attribute__((aligned(16)));
static alloc_hdr *g_head = NULL;
static uint32_t g_live_blocks = 0;
static uint32_t g_live_bytes = 0;
static uint32_t g_total_allocs = 0;
static uint32_t g_total_frees = 0;
/* Deterministic OOM fault injection for T12:
 *   -1 = normal allocation, 0 = fail immediately, k > 0 = allow k calls then fail. */
static int32_t g_alloc_fail_after = -1;

static void alloc_init_if_needed(void) {
  if (g_head != NULL) {
    return;
  }
  g_head = (alloc_hdr *)g_arena;
  g_head->size = ARENA_BYTES - (uint32_t)sizeof(alloc_hdr);
  g_head->in_use = 0;
  g_head->prev = NULL;
  g_head->next = NULL;
}

void *harness_calloc(size_t n, size_t size) {
  alloc_init_if_needed();
  if (g_alloc_fail_after == 0) {
    return NULL;
  }
  if (g_alloc_fail_after > 0) {
    g_alloc_fail_after--;
  }
  if (n != 0 && size > ((size_t)-1) / n) {
    return NULL;
  }
  size_t raw = n * size;
  if (raw == 0) {
    raw = 16;
  }
  if (raw > ARENA_BYTES) {
    return NULL;
  }
  uint32_t want = (uint32_t)((raw + 15u) & ~(size_t)15u);

  for (alloc_hdr *blk = g_head; blk != NULL; blk = blk->next) {
    if (!blk->in_use && blk->size >= want) {
      if (blk->size >= want + (uint32_t)sizeof(alloc_hdr) + 16u) {
        uint8_t *split_addr = (uint8_t *)(blk + 1) + want;
        alloc_hdr *rem = (alloc_hdr *)split_addr;
        rem->size = blk->size - want - (uint32_t)sizeof(alloc_hdr);
        rem->in_use = 0;
        rem->prev = blk;
        rem->next = blk->next;
        if (blk->next != NULL) {
          blk->next->prev = rem;
        }
        blk->next = rem;
        blk->size = want;
      }
      blk->in_use = 1;
      g_live_blocks++;
      g_live_bytes += blk->size;
      g_total_allocs++;
      void *payload = (void *)(blk + 1);
      memset(payload, 0, blk->size);
      return payload;
    }
  }
  return NULL;
}

void harness_free(void *p) {
  if (p == NULL) {
    return;
  }
  alloc_hdr *blk = ((alloc_hdr *)p) - 1;
  if (!blk->in_use) {
    return;
  }
  blk->in_use = 0;
  g_live_blocks--;
  g_live_bytes -= blk->size;
  g_total_frees++;

  if (blk->next != NULL && !blk->next->in_use) {
    alloc_hdr *nxt = blk->next;
    blk->size += (uint32_t)sizeof(alloc_hdr) + nxt->size;
    blk->next = nxt->next;
    if (blk->next != NULL) {
      blk->next->prev = blk;
    }
  }
  if (blk->prev != NULL && !blk->prev->in_use) {
    alloc_hdr *prv = blk->prev;
    prv->size += (uint32_t)sizeof(alloc_hdr) + blk->size;
    prv->next = blk->next;
    if (prv->next != NULL) {
      prv->next->prev = prv;
    }
  }
}

#ifdef ARMUSER_P0_DEFINE_C_ALLOC
void *calloc(size_t n, size_t size) { return harness_calloc(n, size); }
void free(void *p) { harness_free(p); }
#endif

uint32_t spike_alloc_live_blocks(void) { return g_live_blocks; }
uint32_t spike_alloc_live_bytes(void) { return g_live_bytes; }
uint32_t spike_alloc_total_allocs(void) { return g_total_allocs; }
uint32_t spike_alloc_total_frees(void) { return g_total_frees; }

/* ---- Minimal freestanding log buffer ---- */

static char g_log[LOG_CAPACITY];
static uint32_t g_log_len = 0;

static void log_reset(void) {
  g_log_len = 0;
  g_log[0] = '\0';
}

static void log_ch(char c) {
  if (g_log_len + 1u < LOG_CAPACITY) {
    g_log[g_log_len++] = c;
    g_log[g_log_len] = '\0';
  }
}

static void log_str(const char *s) {
  while (*s) {
    log_ch(*s++);
  }
}

static void log_u64(uint64_t v) {
  char tmp[24];
  uint32_t n = 0;
  if (v == 0) {
    log_ch('0');
    return;
  }
  while (v != 0) {
    tmp[n++] = (char)('0' + (v % 10u));
    v /= 10u;
  }
  while (n > 0) {
    log_ch(tmp[--n]);
  }
}

static void log_hex64(uint64_t v) {
  static const char hex[] = "0123456789abcdef";
  log_str("0x");
  int started = 0;
  for (int shift = 60; shift >= 0; shift -= 4) {
    uint32_t nib = (uint32_t)((v >> shift) & 0xfu);
    if (nib != 0 || started || shift == 0) {
      started = 1;
      log_ch(hex[nib]);
    }
  }
}

const char *spike_log_ptr(void) { return g_log; }
uint32_t spike_log_len(void) { return g_log_len; }
uint32_t spike_armu_version(void) { return armu_version(); }

/* ---- Caller-owned 4 KiB page pool (zero-copy backing for armu_mem_map) ---- */

static uint8_t g_page_code[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_data0[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_data1[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_data2[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_nx[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_fetch[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_alias[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_cow_orig[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_cow_priv[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_code_v1[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_code_v2[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_wx_dual[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_shared_x[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_helper_a[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_cow0[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_cow1[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_cow2[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_dyn0[PAGE_SIZE] __attribute__((aligned(4096)));
static uint8_t g_page_pmap_dyn1[PAGE_SIZE] __attribute__((aligned(4096)));

static void put_u32_le(uint8_t *buf, uint32_t off, uint32_t w) {
  buf[off + 0] = (uint8_t)(w & 0xffu);
  buf[off + 1] = (uint8_t)((w >> 8) & 0xffu);
  buf[off + 2] = (uint8_t)((w >> 16) & 0xffu);
  buf[off + 3] = (uint8_t)((w >> 24) & 0xffu);
}

static void put_u64_le(uint8_t *buf, uint32_t off, uint64_t v) {
  for (uint32_t i = 0; i < 8u; i++) {
    buf[off + i] = (uint8_t)((v >> (8u * i)) & 0xffu);
  }
}

static uint64_t get_u64_le(const uint8_t *buf, uint32_t off) {
  uint64_t v = 0;
  for (uint32_t i = 0; i < 8u; i++) {
    v |= ((uint64_t)buf[off + i]) << (8u * i);
  }
  return v;
}

static void write_insns(uint8_t *page, uint32_t off, const uint32_t *words, uint32_t count) {
  for (uint32_t i = 0; i < count; i++) {
    put_u32_le(page, off + i * 4u, words[i]);
  }
}

static uint32_t g_fail_mask = 0;

static void record_case(uint32_t bit, const char *name, int ok, const char *detail) {
  if (!ok) {
    g_fail_mask |= (1u << bit);
  }
  log_str(ok ? "PASS " : "FAIL ");
  log_str(name);
  if (detail != NULL && detail[0] != '\0') {
    log_str(": ");
    log_str(detail);
  }
  log_ch('\n');
}

static int make_engine_cpu(armu_engine **out_e, armu_cpu **out_c) {
  armu_config cfg = ARMU_CONFIG_INIT;
  *out_e = NULL;
  *out_c = NULL;
  if (armu_engine_new(&cfg, out_e) != ARMU_OK) {
    return 0;
  }
  if (armu_cpu_new(*out_e, out_c) != ARMU_OK) {
    armu_engine_free(*out_e);
    *out_e = NULL;
    return 0;
  }
  return 1;
}

static void reset_cpu(armu_cpu *c, uint64_t pc) {
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  memset(st, 0, sizeof(*st));
  st->pc = pc;
  armu_cpu_clear_exclusive(c);
}

/* ---- T1: SVC imm16 / PC / state / resume ---- */
static void test_t1_svc_resume(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(0, "T1_svc_imm_pc_resume", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t code_va = 0x10000ULL;
  /* Verified with clang -arch arm64:
   *   mov x0, #0x123      ; 0xd2802460
   *   mov x8, #0x40       ; 0xd2800808
   *   svc #0x1337         ; 0xd40266e1
   *   add x1, x0, #0x10   ; 0x91004001
   *   svc #0x42           ; 0xd4000841
   */
  static const uint32_t insns[] = {
    0xd2802460u,
    0xd2800808u,
    0xd40266e1u,
    0x91004001u,
    0xd4000841u,
  };
  memset(g_page_code, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 5);

  int ok = 1;
  if (armu_mem_map(e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) != ARMU_OK) {
    ok = 0;
  }
  reset_cpu(c, code_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  armu_event ev1, ev2;
  memset(&ev1, 0, sizeof(ev1));
  memset(&ev2, 0, sizeof(ev2));

  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) != ARMU_OK) {
    ok = 0;
  }
  uint64_t pc1 = st->pc;
  uint64_t x0_1 = st->x[0];
  uint64_t x8_1 = st->x[8];
  if (ev1.kind != ARMU_EV_SYSCALL || ev1.code != 0x1337u || pc1 != code_va + 12u ||
      x0_1 != 0x123u || x8_1 != 0x40u || ev1.ran != 3u) {
    ok = 0;
  }

  /* Emulate kernel syscall return in x0 and resume */
  st->x[0] = 0x500u;
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t pc2 = st->pc;
  uint64_t x1_2 = st->x[1];
  if (ev2.kind != ARMU_EV_SYSCALL || ev2.code != 0x42u || pc2 != code_va + 20u ||
      x1_2 != 0x510u || ev2.ran != 2u) {
    ok = 0;
  }

  log_str("DETAIL T1: ev1.kind="); log_u64(ev1.kind);
  log_str(" imm="); log_hex64(ev1.code);
  log_str(" pc1="); log_hex64(pc1);
  log_str(" x0="); log_hex64(x0_1);
  log_str(" x8="); log_hex64(x8_1);
  log_str(" ran1="); log_u64(ev1.ran);
  log_str(" | ev2.imm="); log_hex64(ev2.code);
  log_str(" pc2="); log_hex64(pc2);
  log_str(" x1="); log_hex64(x1_2);
  log_str(" ran2="); log_u64(ev2.ran);
  log_ch('\n');

  record_case(0, "T1_svc_imm_pc_resume", ok, ok ? "imm16, post-SVC PC, x0 return, resume verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T2: Unmapped read fault & recovery ---- */
static void test_t2_unmapped_read_fault(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(1, "T2_unmapped_read_fault_recovery", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t code_va = 0x10000ULL;
  const uint64_t data_va = 0x40000ULL;
  /* ldr x2, [x0] ; add x3, x2, #1 ; svc #1 */
  static const uint32_t insns[] = { 0xf9400002u, 0x91000443u, 0xd4000021u };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_data0, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 3);

  int ok = (armu_mem_map(e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);
  reset_cpu(c, code_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  st->x[0] = data_va + 8u;
  st->x[2] = 0xdeadbeefULL;

  armu_event ev1, ev2;
  memset(&ev1, 0, sizeof(ev1));
  memset(&ev2, 0, sizeof(ev2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) != ARMU_OK) {
    ok = 0;
  }
  uint64_t fault_pc = st->pc;
  uint64_t x2_fault = st->x[2];
  if (ev1.kind != ARMU_EV_FAULT || ev1.code != ARMU_FAULT_READ ||
      ev1.addr != data_va + 8u || ev1.size != 8u || fault_pc != code_va || x2_fault != 0xdeadbeefULL) {
    ok = 0;
  }

  /* Recover by mapping caller-owned backing page */
  put_u64_le(g_page_data0, 8u, 0x1122334455667788ULL);
  if (ok && armu_mem_map(e, data_va, PAGE_SIZE, ARMU_PROT_R, g_page_data0) != ARMU_OK) {
    ok = 0;
  }
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) != ARMU_OK) {
    ok = 0;
  }
  if (ev2.kind != ARMU_EV_SYSCALL || ev2.code != 1u ||
      st->x[2] != 0x1122334455667788ULL || st->x[3] != 0x1122334455667789ULL) {
    ok = 0;
  }

  log_str("DETAIL T2: ev1.code="); log_hex64(ev1.code);
  log_str(" addr="); log_hex64(ev1.addr);
  log_str(" size="); log_u64(ev1.size);
  log_str(" fault_pc="); log_hex64(fault_pc);
  log_str(" | recovered x2="); log_hex64(st->x[2]);
  log_str(" x3="); log_hex64(st->x[3]);
  log_ch('\n');

  record_case(1, "T2_unmapped_read_fault_recovery", ok, ok ? "unmapped read fault and caller-backed recovery verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T3: Read protection fault (PROT=0) & recovery ---- */
static void test_t3_read_prot_fault(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(2, "T3_read_prot_fault_recovery", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t code_va = 0x10000ULL;
  const uint64_t data_va = 0x41000ULL;
  /* ldr x2, [x0] ; svc #2 */
  static const uint32_t insns[] = { 0xf9400002u, 0xd4000041u };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_data1, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 2);
  put_u64_le(g_page_data1, 0, 0xcafebabe00001234ULL);

  int ok = 1;
  ok &= (armu_mem_map(e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);
  ok &= (armu_mem_map(e, data_va, PAGE_SIZE, 0u, g_page_data1) == ARMU_OK);

  reset_cpu(c, code_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  st->x[0] = data_va;
  st->x[2] = 0xfeedfaceULL;

  armu_event ev1, ev2;
  memset(&ev1, 0, sizeof(ev1));
  memset(&ev2, 0, sizeof(ev2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) != ARMU_OK) {
    ok = 0;
  }
  if (ev1.kind != ARMU_EV_FAULT || ev1.code != (ARMU_FAULT_READ | ARMU_FAULT_PROT) ||
      ev1.addr != data_va || ev1.size != 8u || st->pc != code_va || st->x[2] != 0xfeedfaceULL) {
    ok = 0;
  }

  if (ok && armu_mem_protect(e, data_va, PAGE_SIZE, ARMU_PROT_R) != ARMU_OK) {
    ok = 0;
  }
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) != ARMU_OK) {
    ok = 0;
  }
  if (ev2.kind != ARMU_EV_SYSCALL || ev2.code != 2u || st->x[2] != 0xcafebabe00001234ULL) {
    ok = 0;
  }

  log_str("DETAIL T3: ev1.code="); log_hex64(ev1.code);
  log_str(" addr="); log_hex64(ev1.addr);
  log_str(" | recovered x2="); log_hex64(st->x[2]);
  log_ch('\n');

  record_case(2, "T3_read_prot_fault_recovery", ok, ok ? "PROT=0 read fault and protect(R) recovery verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T4: Write protection fault (PROT=R) & recovery ---- */
static void test_t4_write_prot_fault(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(3, "T4_write_prot_fault_recovery", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t code_va = 0x10000ULL;
  const uint64_t data_va = 0x42000ULL;
  /* str x1, [x0] ; ldr x2, [x0] ; svc #3 */
  static const uint32_t insns[] = { 0xf9000001u, 0xf9400002u, 0xd4000061u };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_data2, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 3);
  put_u64_le(g_page_data2, 0, 0xaaaa5555aaaa5555ULL);

  int ok = 1;
  ok &= (armu_mem_map(e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);
  ok &= (armu_mem_map(e, data_va, PAGE_SIZE, ARMU_PROT_R, g_page_data2) == ARMU_OK);

  reset_cpu(c, code_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  st->x[0] = data_va;
  st->x[1] = 0x9988776655443322ULL;

  armu_event ev1, ev2;
  memset(&ev1, 0, sizeof(ev1));
  memset(&ev2, 0, sizeof(ev2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) != ARMU_OK) {
    ok = 0;
  }
  uint64_t host_before = get_u64_le(g_page_data2, 0);
  if (ev1.kind != ARMU_EV_FAULT || ev1.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      ev1.addr != data_va || ev1.size != 8u || st->pc != code_va || host_before != 0xaaaa5555aaaa5555ULL) {
    ok = 0;
  }

  if (ok && armu_mem_protect(e, data_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W) != ARMU_OK) {
    ok = 0;
  }
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t host_after = get_u64_le(g_page_data2, 0);
  if (ev2.kind != ARMU_EV_SYSCALL || ev2.code != 3u ||
      st->x[2] != 0x9988776655443322ULL || host_after != 0x9988776655443322ULL) {
    ok = 0;
  }

  log_str("DETAIL T4: ev1.code="); log_hex64(ev1.code);
  log_str(" host_before="); log_hex64(host_before);
  log_str(" host_after="); log_hex64(host_after);
  log_str(" guest_x2="); log_hex64(st->x[2]);
  log_ch('\n');

  record_case(3, "T4_write_prot_fault_recovery", ok, ok ? "RO write fault, zero-copy host update after protect(RW) verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T5: Execute protection fault (NX) & unmapped fetch fault & recovery ---- */
static void test_t5_exec_and_unmapped_fetch_faults(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(4, "T5_exec_prot_and_unmapped_fetch_recovery", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t nx_va = 0x43000ULL;
  const uint64_t unmapped_fetch_va = 0x44000ULL;
  /* T5a: mov x0, #0x77 ; svc #4 */
  static const uint32_t insns_nx[] = { 0xd2800ee0u, 0xd4000081u };
  /* T5b: mov x0, #0x88 ; svc #5 */
  static const uint32_t insns_uf[] = { 0xd2801100u, 0xd40000a1u };
  memset(g_page_nx, 0, PAGE_SIZE);
  memset(g_page_fetch, 0, PAGE_SIZE);
  write_insns(g_page_nx, 0, insns_nx, 2);
  write_insns(g_page_fetch, 0, insns_uf, 2);

  int ok = (armu_mem_map(e, nx_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W, g_page_nx) == ARMU_OK);

  /* T5a: NX fault */
  reset_cpu(c, nx_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  st->x[0] = 0x999u;
  armu_event ev_nx1, ev_nx2;
  memset(&ev_nx1, 0, sizeof(ev_nx1));
  memset(&ev_nx2, 0, sizeof(ev_nx2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev_nx1) != ARMU_OK) {
    ok = 0;
  }
  if (ev_nx1.kind != ARMU_EV_FAULT || ev_nx1.code != (ARMU_FAULT_FETCH | ARMU_FAULT_PROT) ||
      ev_nx1.addr != nx_va || ev_nx1.size != 4u || st->pc != nx_va || st->x[0] != 0x999u) {
    ok = 0;
  }
  if (ok && armu_mem_protect(e, nx_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X) != ARMU_OK) {
    ok = 0;
  }
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev_nx2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t nx_x0 = st->x[0];
  if (ev_nx2.kind != ARMU_EV_SYSCALL || ev_nx2.code != 4u || nx_x0 != 0x77u) {
    ok = 0;
  }

  /* T5b: Unmapped fetch fault */
  reset_cpu(c, unmapped_fetch_va);
  armu_event ev_uf1, ev_uf2;
  memset(&ev_uf1, 0, sizeof(ev_uf1));
  memset(&ev_uf2, 0, sizeof(ev_uf2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev_uf1) != ARMU_OK) {
    ok = 0;
  }
  if (ev_uf1.kind != ARMU_EV_FAULT || ev_uf1.code != ARMU_FAULT_FETCH ||
      ev_uf1.addr != unmapped_fetch_va || ev_uf1.size != 4u || st->pc != unmapped_fetch_va) {
    ok = 0;
  }
  if (ok && armu_mem_map(e, unmapped_fetch_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_fetch) != ARMU_OK) {
    ok = 0;
  }
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev_uf2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t uf_x0 = st->x[0];
  if (ev_uf2.kind != ARMU_EV_SYSCALL || ev_uf2.code != 5u || uf_x0 != 0x88u) {
    ok = 0;
  }

  log_str("DETAIL T5: nx.code="); log_hex64(ev_nx1.code);
  log_str(" nx_x0="); log_hex64(nx_x0);
  log_str(" | unmap_fetch.code="); log_hex64(ev_uf1.code);
  log_str(" uf_x0="); log_hex64(uf_x0);
  log_ch('\n');

  record_case(4, "T5_exec_prot_and_unmapped_fetch_recovery", ok, ok ? "NX fetch fault and unmapped fetch fault both recovered" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T6: Caller-owned same-page aliasing (two guest VAs -> one caller page) ---- */
static void test_t6_same_page_alias(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(5, "T6_caller_owned_same_page_alias", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t code_va = 0x10000ULL;
  const uint64_t va_rw = 0x50000ULL;
  const uint64_t va_ro = 0x60000ULL;
  /* T6a (off 0): str x1, [x0] ; ldr x2, [x3] ; ldr x4, [x0, #8] ; ldr x5, [x3, #8] ; svc #6
   * T6b (off 20): str x1, [x3] ; svc #7
   */
  static const uint32_t insns[] = {
    0xf9000001u, 0xf9400062u, 0xf9400404u, 0xf9400465u, 0xd40000c1u,
    0xf9000061u, 0xd40000e1u,
  };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_alias, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 7);

  int ok = 1;
  ok &= (armu_mem_map(e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);
  ok &= (armu_mem_map(e, va_rw, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W, g_page_alias) == ARMU_OK);
  ok &= (armu_mem_map(e, va_ro, PAGE_SIZE, ARMU_PROT_R, g_page_alias) == ARMU_OK);

  void *hp_rw = NULL;
  void *hp_ro = NULL;
  ok &= (armu_mem_host_ptr(e, va_rw, PAGE_SIZE, &hp_rw) == ARMU_OK);
  ok &= (armu_mem_host_ptr(e, va_ro, PAGE_SIZE, &hp_ro) == ARMU_OK);
  if (hp_rw != (void *)g_page_alias || hp_ro != (void *)g_page_alias) {
    ok = 0;
  }

  /* Direct host write into caller-owned page is immediately visible at both VAs */
  put_u64_le(g_page_alias, 0x28u, 0xfedcba9876543210ULL);

  reset_cpu(c, code_va);
  armu_cpu_state *st = armu_cpu_state_ptr(c);
  st->x[0] = va_rw + 0x20u;
  st->x[1] = 0x13579bdf2468ace0ULL;
  st->x[3] = va_ro + 0x20u;

  armu_event ev1, ev2;
  memset(&ev1, 0, sizeof(ev1));
  memset(&ev2, 0, sizeof(ev2));
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) != ARMU_OK) {
    ok = 0;
  }
  uint64_t host_seen = get_u64_le(g_page_alias, 0x20u);
  if (ev1.kind != ARMU_EV_SYSCALL || ev1.code != 6u ||
      st->x[2] != 0x13579bdf2468ace0ULL ||
      st->x[4] != 0xfedcba9876543210ULL ||
      st->x[5] != 0xfedcba9876543210ULL ||
      host_seen != 0x13579bdf2468ace0ULL) {
    ok = 0;
  }

  /* Writing via the RO alias must still fault while RW alias remains writable */
  st->x[1] = 0x0102030405060708ULL;
  if (ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t host_after_ro_fault = get_u64_le(g_page_alias, 0x20u);
  if (ev2.kind != ARMU_EV_FAULT || ev2.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      ev2.addr != va_ro + 0x20u || host_after_ro_fault != 0x13579bdf2468ace0ULL) {
    ok = 0;
  }

  log_str("DETAIL T6: hp_match="); log_u64((hp_rw == (void *)g_page_alias && hp_ro == (void *)g_page_alias) ? 1u : 0u);
  log_str(" alias_x2="); log_hex64(st->x[2]);
  log_str(" host_x4="); log_hex64(st->x[4]);
  log_str(" ro_fault="); log_hex64(ev2.code);
  log_ch('\n');

  record_case(5, "T6_caller_owned_same_page_alias", ok, ok ? "zero-copy alias coherence and independent per-VA prot verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T7: COW downgrade (protect RO) -> fault -> copy & replace map -> isolation ---- */
static void test_t7_cow_downgrade_replace(void) {
  armu_engine *parent_e = NULL;
  armu_cpu *parent_c = NULL;
  armu_engine *child_e = NULL;
  armu_cpu *child_c = NULL;
  if (!make_engine_cpu(&parent_e, &parent_c) || !make_engine_cpu(&child_e, &child_c)) {
    if (parent_c) armu_cpu_free(parent_c);
    if (parent_e) armu_engine_free(parent_e);
    if (child_c) armu_cpu_free(child_c);
    if (child_e) armu_engine_free(child_e);
    record_case(6, "T7_cow_downgrade_replace", 0, "engine/cpu init failed");
    return;
  }

  const uint64_t code_va = 0x10000ULL;
  const uint64_t cow_va = 0x70000ULL;
  /* ldr x2, [x0] ; str x1, [x0] ; ldr x3, [x0] ; ldr x4, [x0, #8] ; svc #8 */
  static const uint32_t insns_cow[] = {
    0xf9400002u, 0xf9000001u, 0xf9400003u, 0xf9400404u, 0xd4000101u,
  };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_cow_orig, 0, PAGE_SIZE);
  memset(g_page_cow_priv, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns_cow, 5);
  put_u64_le(g_page_cow_orig, 0, 0x1111222233334444ULL);
  put_u64_le(g_page_cow_orig, 8, 0x5555666677778888ULL);

  int ok = 1;
  ok &= (armu_mem_map(parent_e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);
  ok &= (armu_mem_map(parent_e, cow_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W, g_page_cow_orig) == ARMU_OK);
  ok &= (armu_mem_map(child_e, code_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);

  /* fork(): downgrade parent to RO and share same caller-owned page RO in child */
  ok &= (armu_mem_protect(parent_e, cow_va, PAGE_SIZE, ARMU_PROT_R) == ARMU_OK);
  ok &= (armu_mem_map(child_e, cow_va, PAGE_SIZE, ARMU_PROT_R, g_page_cow_orig) == ARMU_OK);

  reset_cpu(child_c, code_va);
  armu_cpu_state *cst = armu_cpu_state_ptr(child_c);
  cst->x[0] = cow_va;
  cst->x[1] = 0xdeadbeefcafe0001ULL;

  armu_event cev1, cev2;
  memset(&cev1, 0, sizeof(cev1));
  memset(&cev2, 0, sizeof(cev2));
  if (ok && armu_cpu_run(child_c, 0, ARMU_RUN_EXACT, &cev1) != ARMU_OK) {
    ok = 0;
  }
  uint64_t orig_after_fault = get_u64_le(g_page_cow_orig, 0);
  if (cev1.kind != ARMU_EV_FAULT || cev1.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      cev1.addr != cow_va || cst->pc != code_va + 4u ||
      cst->x[2] != 0x1111222233334444ULL || orig_after_fault != 0x1111222233334444ULL) {
    ok = 0;
  }

  /* COW break: copy page into private caller buffer and replace child's mapping atomically */
  memcpy(g_page_cow_priv, g_page_cow_orig, PAGE_SIZE);
  ok &= (armu_mem_map(child_e, cow_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W, g_page_cow_priv) == ARMU_OK);

  if (ok && armu_cpu_run(child_c, 0, ARMU_RUN_EXACT, &cev2) != ARMU_OK) {
    ok = 0;
  }
  uint64_t orig_final = get_u64_le(g_page_cow_orig, 0);
  uint64_t priv_final = get_u64_le(g_page_cow_priv, 0);
  void *hp_parent = NULL;
  void *hp_child = NULL;
  ok &= (armu_mem_host_ptr(parent_e, cow_va, PAGE_SIZE, &hp_parent) == ARMU_OK);
  ok &= (armu_mem_host_ptr(child_e, cow_va, PAGE_SIZE, &hp_child) == ARMU_OK);

  if (cev2.kind != ARMU_EV_SYSCALL || cev2.code != 8u ||
      cst->x[3] != 0xdeadbeefcafe0001ULL || cst->x[4] != 0x5555666677778888ULL ||
      orig_final != 0x1111222233334444ULL || priv_final != 0xdeadbeefcafe0001ULL ||
      hp_parent != (void *)g_page_cow_orig || hp_child != (void *)g_page_cow_priv) {
    ok = 0;
  }

  /* Verify parent still sees old value and still faults on write because of RO downgrade */
  reset_cpu(parent_c, code_va);
  armu_cpu_state *pst = armu_cpu_state_ptr(parent_c);
  pst->x[0] = cow_va;
  pst->x[1] = 0x2222222222222222ULL;
  armu_event pev;
  memset(&pev, 0, sizeof(pev));
  if (ok && armu_cpu_run(parent_c, 0, ARMU_RUN_EXACT, &pev) != ARMU_OK) {
    ok = 0;
  }
  if (pev.kind != ARMU_EV_FAULT || pev.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      pst->x[2] != 0x1111222233334444ULL || get_u64_le(g_page_cow_orig, 0) != 0x1111222233334444ULL) {
    ok = 0;
  }

  log_str("DETAIL T7: child_fault="); log_hex64(cev1.code);
  log_str(" child_x3="); log_hex64(cst->x[3]);
  log_str(" child_x4="); log_hex64(cst->x[4]);
  log_str(" parent_x2="); log_hex64(pst->x[2]);
  log_str(" parent_fault="); log_hex64(pev.code);
  log_ch('\n');

  record_case(6, "T7_cow_downgrade_replace", ok, ok ? "cross-engine fork COW downgrade, replace map, and isolation verified" : "mismatch");

  armu_cpu_free(child_c);
  armu_engine_free(child_e);
  armu_cpu_free(parent_c);
  armu_engine_free(parent_e);
}

/* ---- T8: Executable remap & code cache invalidation (replace map, host mutate, W^X alias) ---- */
static void test_t8_exec_remap_invalidation(void) {
  armu_engine *e = NULL;
  armu_cpu *c = NULL;
  if (!make_engine_cpu(&e, &c)) {
    record_case(7, "T8_exec_remap_and_invalidation", 0, "engine/cpu init failed");
    return;
  }
  const uint64_t exec_va = 0x80000ULL;
  const uint64_t wx_exec_va = 0x81000ULL;
  const uint64_t wx_rw_va = 0x82000ULL;
  const uint64_t helper_va = 0x83000ULL;

  /* v1: mov x0, #0x111 ; svc #10
   * v2: mov x0, #0x222 ; svc #10
   * v3: mov x0, #0x333 ; svc #10
   */
  static const uint32_t insns_v1[] = { 0xd2802220u, 0xd4000141u };
  static const uint32_t insns_v2[] = { 0xd2804440u, 0xd4000141u };
  static const uint32_t insns_v3[] = { 0xd2806660u, 0xd4000141u };
  /* wx v1: mov x0, #0x444 ; svc #11 ; word v2: mov x0, #0x555 */
  static const uint32_t insns_wx1[] = { 0xd2808880u, 0xd4000161u };
  const uint32_t word_wx2 = 0xd280aaa0u;
  /* helper off 0: str w1, [x2] ; svc #12
   * helper off 8: ic ivau, x0 ; isb ; svc #13
   */
  static const uint32_t insns_helper[] = {
    0xb9000041u, 0xd4000181u,
    0xd50b7520u, 0xd5033fdfu, 0xd40001a1u,
  };

  memset(g_page_code_v1, 0, PAGE_SIZE);
  memset(g_page_code_v2, 0, PAGE_SIZE);
  memset(g_page_wx_dual, 0, PAGE_SIZE);
  memset(g_page_code, 0, PAGE_SIZE);
  write_insns(g_page_code_v1, 0, insns_v1, 2);
  write_insns(g_page_code_v2, 0, insns_v2, 2);
  write_insns(g_page_wx_dual, 0, insns_wx1, 2);
  write_insns(g_page_code, 0, insns_helper, 5);

  int ok = 1;
  armu_event ev;
  armu_cpu_state *st = armu_cpu_state_ptr(c);

  /* T8a: Replacing armu_mem_map automatically invalidates decoded code */
  ok &= (armu_mem_map(e, exec_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code_v1) == ARMU_OK);
  reset_cpu(c, exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_v1 = st->x[0];
  uint64_t cache_v1 = armu_code_cache_bytes(e);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 10u || r_v1 != 0x111u || cache_v1 == 0u) {
    ok = 0;
  }

  ok &= (armu_mem_map(e, exec_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code_v2) == ARMU_OK);
  uint64_t cache_after_replace = armu_code_cache_bytes(e);
  reset_cpu(c, exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_v2 = st->x[0];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 10u || cache_after_replace != 0u || r_v2 != 0x222u) {
    ok = 0;
  }

  /* T8b: Host direct mutation of caller-owned backing requires explicit armu_code_invalidate */
  write_insns(g_page_code_v2, 0, insns_v3, 2);
  reset_cpu(c, exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_stale_host = st->x[0]; /* expected 0x222 (stale decode cache) */

  ok &= (armu_code_invalidate(e, exec_va, PAGE_SIZE) == ARMU_OK);
  uint64_t cache_after_inv = armu_code_cache_bytes(e);
  reset_cpu(c, exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_v3 = st->x[0]; /* expected 0x333 */
  if (r_stale_host != 0x222u || cache_after_inv != 0u || r_v3 != 0x333u) {
    ok = 0;
  }

  /* T8c: W^X same-page alias (VA_EXEC = R|X, VA_RW = R|W on same host page) */
  ok &= (armu_mem_map(e, wx_exec_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_wx_dual) == ARMU_OK);
  ok &= (armu_mem_map(e, wx_rw_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_W, g_page_wx_dual) == ARMU_OK);
  ok &= (armu_mem_map(e, helper_va, PAGE_SIZE, ARMU_PROT_R | ARMU_PROT_X, g_page_code) == ARMU_OK);

  reset_cpu(c, wx_exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_wx1 = st->x[0];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 11u || r_wx1 != 0x444u) {
    ok = 0;
  }

  /* Guest writes new instruction through RW alias VA */
  reset_cpu(c, helper_va);
  st->x[1] = word_wx2;
  st->x[2] = wx_rw_va;
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 12u) {
    ok = 0;
  }

  /* Run RX alias VA BEFORE invalidation: armuser indexes decoded pages by guest VA, so RX stays stale (0x444) */
  reset_cpu(c, wx_exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_wx_stale_alias = st->x[0];

  /* Guest executes ic ivau, x0 (x0 = wx_exec_va) ; isb */
  reset_cpu(c, helper_va + 8u);
  st->x[0] = wx_exec_va;
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 13u) {
    ok = 0;
  }

  /* Re-run RX alias VA AFTER ic ivau -> sees 0x555 */
  reset_cpu(c, wx_exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_wx_after_ic = st->x[0];

  /* Write back v1 via RW alias VA, then host calls armu_code_invalidate(e, wx_exec_va, PAGE_SIZE) */
  reset_cpu(c, helper_va);
  st->x[1] = 0xd2802220u; /* mov x0, #0x111 */
  st->x[2] = wx_rw_va;
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  ok &= (armu_code_invalidate(e, wx_exec_va, PAGE_SIZE) == ARMU_OK);

  reset_cpu(c, wx_exec_va);
  ok &= (armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t r_wx_after_host_inv = st->x[0];

  if (r_wx_stale_alias != 0x444u || r_wx_after_ic != 0x555u || r_wx_after_host_inv != 0x111u) {
    ok = 0;
  }

  log_str("DETAIL T8: v1="); log_hex64(r_v1);
  log_str(" cache_v1="); log_u64(cache_v1);
  log_str(" cache_after_replace="); log_u64(cache_after_replace);
  log_str(" v2="); log_hex64(r_v2);
  log_str(" stale_host="); log_hex64(r_stale_host);
  log_str(" cache_after_inv="); log_u64(cache_after_inv);
  log_str(" v3="); log_hex64(r_v3);
  log_str(" wx1="); log_hex64(r_wx1);
  log_str(" wx_stale_alias="); log_hex64(r_wx_stale_alias);
  log_str(" wx_after_ic="); log_hex64(r_wx_after_ic);
  log_str(" wx_after_host_inv="); log_hex64(r_wx_after_host_inv);
  log_ch('\n');

  record_case(7, "T8_exec_remap_and_invalidation", ok, ok ? "replacing map auto-invalidation, host invalidate, and W^X alias ic ivau/host invalidate verified" : "mismatch");

  armu_cpu_free(c);
  armu_engine_free(e);
}

/* ---- T9: Cross-engine, cross-VA shared physical page RX/RW alias & PV reverse-lookup invalidation ---- */
static void test_t9_cross_engine_rx_rw_alias_pv_invalidation(void) {
  pmap_t pm_a, pm_b;
  armu_cpu *cpu_a = NULL;
  armu_cpu *cpu_b = NULL;
  if (pmap_create(&pm_a) != ARMU_OK || pmap_create(&pm_b) != ARMU_OK) {
    pmap_destroy(&pm_a);
    pmap_destroy(&pm_b);
    record_case(8, "T9_cross_engine_cross_va_rx_rw_alias_pv_invalidation", 0, "pmap_create failed");
    return;
  }
  if (armu_cpu_new(pm_a.engine, &cpu_a) != ARMU_OK || armu_cpu_new(pm_b.engine, &cpu_b) != ARMU_OK) {
    if (cpu_a) armu_cpu_free(cpu_a);
    if (cpu_b) armu_cpu_free(cpu_b);
    pmap_destroy(&pm_a);
    pmap_destroy(&pm_b);
    record_case(8, "T9_cross_engine_cross_va_rx_rw_alias_pv_invalidation", 0, "cpu_new failed");
    return;
  }

  const uint64_t va_a_rx = 0x90000ULL;
  const uint64_t va_a_rw = 0x91000ULL;
  const uint64_t va_a_helper = 0x92000ULL;
  const uint64_t va_b_rx = 0xa0000ULL;

  /* Verified with clang -arch arm64:
   *   v1:       mov x0, #0x111 ; svc #20  -> 0xd2802220, 0xd4000281
   *   v2 word:  mov x0, #0x777            -> 0xd280eee0
   *   v3 word:  mov x0, #0x888            -> 0xd2811100
   *   writer:   str w1, [x2] ; svc #21    -> 0xb9000041, 0xd40002a1
   *   ic_ivau:  ic ivau, x0 ; isb ; svc #22 -> 0xd50b7520, 0xd5033fdf, 0xd40002c1
   */
  static const uint32_t insns_v1[] = { 0xd2802220u, 0xd4000281u };
  static const uint32_t insns_helper[] = {
    0xb9000041u, 0xd40002a1u,
    0xd50b7520u, 0xd5033fdfu, 0xd40002c1u,
  };
  const uint32_t word_v2 = 0xd280eee0u;
  const uint32_t word_v3 = 0xd2811100u;

  memset(g_page_pmap_shared_x, 0, PAGE_SIZE);
  memset(g_page_pmap_helper_a, 0, PAGE_SIZE);
  write_insns(g_page_pmap_shared_x, 0, insns_v1, 2);
  write_insns(g_page_pmap_helper_a, 0, insns_helper, 5);

  pmap_phys_page phys_shared, phys_helper;
  pmap_phys_init(&phys_shared, g_page_pmap_shared_x);
  pmap_phys_init(&phys_helper, g_page_pmap_helper_a);

  int ok = 1;
  ok &= (pmap_enter(&pm_a, va_a_rx, &phys_shared, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  ok &= (pmap_enter(&pm_a, va_a_rw, &phys_shared, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);
  ok &= (pmap_enter(&pm_a, va_a_helper, &phys_helper, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  ok &= (pmap_enter(&pm_b, va_b_rx, &phys_shared, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  if (phys_shared.refcount != 3u) {
    ok = 0;
  }

  armu_event ev;
  armu_cpu_state *sta = armu_cpu_state_ptr(cpu_a);
  armu_cpu_state *stb = armu_cpu_state_ptr(cpu_b);

  /* 1. Warm decoded code cache on BOTH Engine A (VA 0x90000) and Engine B (VA 0xa0000) */
  reset_cpu(cpu_a, va_a_rx);
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t a_v1 = sta->x[0];
  reset_cpu(cpu_b, va_b_rx);
  ok &= (armu_cpu_run(cpu_b, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t b_v1 = stb->x[0];
  if (a_v1 != 0x111u || b_v1 != 0x111u ||
      armu_code_cache_bytes(pm_a.engine) == 0u || armu_code_cache_bytes(pm_b.engine) == 0u) {
    ok = 0;
  }

  /* 2. Guest A writes v2 (0x777) through its RW alias VA; both A and B remain stale */
  reset_cpu(cpu_a, va_a_helper);
  sta->x[1] = word_v2;
  sta->x[2] = va_a_rw;
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);

  reset_cpu(cpu_a, va_a_rx);
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t a_stale1 = sta->x[0];
  reset_cpu(cpu_b, va_b_rx);
  ok &= (armu_cpu_run(cpu_b, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t b_stale1 = stb->x[0];

  /* 3. Guest A executes local ic ivau on va_a_rx: updates A to 0x777, while B STILL caches old 0x111 */
  reset_cpu(cpu_a, va_a_helper + 8u);
  sta->x[0] = va_a_rx;
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);

  reset_cpu(cpu_a, va_a_rx);
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t a_after_local_ic = sta->x[0];
  reset_cpu(cpu_b, va_b_rx);
  ok &= (armu_cpu_run(cpu_b, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t b_still_stale = stb->x[0];

  /* 4. Guest A writes v3 (0x888) via RW alias, then pmap_sync_icache_page walks PV list across A & B */
  reset_cpu(cpu_a, va_a_helper);
  sta->x[1] = word_v3;
  sta->x[2] = va_a_rw;
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);

  uint32_t inv_count = 0;
  ok &= (pmap_sync_icache_page(&phys_shared, &inv_count) == ARMU_OK);
  uint64_t cache_b_after_sync = armu_code_cache_bytes(pm_b.engine);

  reset_cpu(cpu_a, va_a_rx);
  ok &= (armu_cpu_run(cpu_a, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t a_after_pv_sync = sta->x[0];
  reset_cpu(cpu_b, va_b_rx);
  ok &= (armu_cpu_run(cpu_b, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t b_after_pv_sync = stb->x[0];

  if (a_stale1 != 0x111u || b_stale1 != 0x111u ||
      a_after_local_ic != 0x777u || b_still_stale != 0x111u ||
      inv_count != 2u || cache_b_after_sync != 0u ||
      a_after_pv_sync != 0x888u || b_after_pv_sync != 0x888u) {
    ok = 0;
  }

  armu_cpu_free(cpu_a);
  armu_cpu_free(cpu_b);
  pmap_destroy(&pm_a);
  pmap_destroy(&pm_b);
  if (phys_shared.refcount != 0u || phys_shared.reclaimed != 1u ||
      phys_helper.refcount != 0u || phys_helper.reclaimed != 1u) {
    ok = 0;
  }

  log_str("DETAIL T9: a_v1="); log_hex64(a_v1);
  log_str(" b_v1="); log_hex64(b_v1);
  log_str(" a_stale="); log_hex64(a_stale1);
  log_str(" b_stale="); log_hex64(b_stale1);
  log_str(" a_local_ic="); log_hex64(a_after_local_ic);
  log_str(" b_after_a_ic="); log_hex64(b_still_stale);
  log_str(" pv_inv="); log_u64(inv_count);
  log_str(" b_cache_after="); log_u64(cache_b_after_sync);
  log_str(" a_sync="); log_hex64(a_after_pv_sync);
  log_str(" b_sync="); log_hex64(b_after_pv_sync);
  log_ch('\n');

  record_case(8, "T9_cross_engine_cross_va_rx_rw_alias_pv_invalidation", ok,
              ok ? "cross-engine stale cache confirmed; PV reverse-lookup invalidation updated both A and B" : "mismatch");
}

/* ---- T10: COW downgrade, remap/unmap, error-return rollback, and backing lifecycle ---- */
static void test_t10_pmap_cow_remap_unmap_lifecycle(void) {
  pmap_t pm_parent, pm_child;
  armu_cpu *cpu_p = NULL;
  armu_cpu *cpu_c = NULL;
  if (pmap_create(&pm_parent) != ARMU_OK || pmap_create(&pm_child) != ARMU_OK) {
    pmap_destroy(&pm_parent);
    pmap_destroy(&pm_child);
    record_case(9, "T10_pmap_cow_remap_unmap_backing_lifecycle", 0, "pmap_create failed");
    return;
  }
  if (armu_cpu_new(pm_parent.engine, &cpu_p) != ARMU_OK || armu_cpu_new(pm_child.engine, &cpu_c) != ARMU_OK) {
    if (cpu_p) armu_cpu_free(cpu_p);
    if (cpu_c) armu_cpu_free(cpu_c);
    pmap_destroy(&pm_parent);
    pmap_destroy(&pm_child);
    record_case(9, "T10_pmap_cow_remap_unmap_backing_lifecycle", 0, "cpu_new failed");
    return;
  }

  const uint64_t va_code = 0x10000ULL;
  const uint64_t va_data = 0x70000ULL;
  /* off 0 (cow_seq): ldr x2,[x0]; str x1,[x0]; ldr x3,[x0]; ldr x4,[x0,#8]; svc #23
   * off 20 (read_only): ldr x2,[x0]; svc #24
   */
  static const uint32_t insns[] = {
    0xf9400002u, 0xf9000001u, 0xf9400003u, 0xf9400404u, 0xd40002e1u,
    0xf9400002u, 0xd4000301u,
  };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_pmap_cow0, 0, PAGE_SIZE);
  memset(g_page_pmap_cow1, 0, PAGE_SIZE);
  memset(g_page_pmap_cow2, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 7);
  put_u64_le(g_page_pmap_cow0, 0, 0xaaaa1111bbbb2222ULL);
  put_u64_le(g_page_pmap_cow0, 8, 0xcccc3333dddd4444ULL);
  put_u64_le(g_page_pmap_cow2, 0, 0x5555666677778888ULL);

  pmap_phys_page pg_code, pg_orig, pg_priv1, pg_priv2;
  pmap_phys_init(&pg_code, g_page_code);
  pmap_phys_init(&pg_orig, g_page_pmap_cow0);
  pmap_phys_init(&pg_priv1, g_page_pmap_cow1);
  pmap_phys_init(&pg_priv2, g_page_pmap_cow2);

  int ok = 1;
  ok &= (pmap_enter(&pm_parent, va_code, &pg_code, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  ok &= (pmap_enter(&pm_child, va_code, &pg_code, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  ok &= (pmap_enter(&pm_parent, va_data, &pg_orig, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);

  /* fork(): downgrade parent via PV reverse-lookup pmap_remove_write_all & share RO in child */
  uint32_t downgraded = 0;
  ok &= (pmap_remove_write_all(&pg_orig, &downgraded) == ARMU_OK);
  ok &= (pmap_enter(&pm_child, va_data, &pg_orig, ARMU_PROT_R) == ARMU_OK);
  if (downgraded != 1u || pg_orig.refcount != 2u || pg_orig.reclaimed != 0u) {
    ok = 0;
  }

  /* Child hits COW write fault at va_code + 4 */
  reset_cpu(cpu_c, va_code);
  armu_cpu_state *cst = armu_cpu_state_ptr(cpu_c);
  cst->x[0] = va_data;
  cst->x[1] = 0x9999000011112222ULL;
  armu_event ev;
  ok &= (armu_cpu_run(cpu_c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_FAULT || ev.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      cst->pc != va_code + 4u || cst->x[2] != 0xaaaa1111bbbb2222ULL) {
    ok = 0;
  }

  /* Error-return rollback checks: invalid VA, unmapped protect, invalid prot bit */
  int32_t err_unaligned = pmap_enter(&pm_child, va_data + 1u, &pg_priv1, ARMU_PROT_R | ARMU_PROT_W);
  int32_t err_unmapped = pmap_protect(&pm_child, 0xdead0000ULL, ARMU_PROT_R | ARMU_PROT_W);
  int32_t err_badprot = pmap_enter(&pm_child, va_data, &pg_priv1, 0x80u);
  void *hp_after_errs = NULL;
  ok &= (armu_mem_host_ptr(pm_child.engine, va_data, PAGE_SIZE, &hp_after_errs) == ARMU_OK);
  if (err_unaligned != ARMU_ERR_ARG || err_unmapped != ARMU_ERR_UNMAPPED || err_badprot != ARMU_ERR_ARG ||
      pg_orig.refcount != 2u || pg_orig.reclaimed != 0u ||
      pg_priv1.refcount != 0u || hp_after_errs != (void *)g_page_pmap_cow0) {
    ok = 0;
  }

  /* COW break: copy page into pg_priv1 and atomically replace child mapping */
  memcpy(pg_priv1.backing, pg_orig.backing, PAGE_SIZE);
  ok &= (pmap_enter(&pm_child, va_data, &pg_priv1, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);
  if (pg_orig.refcount != 1u || pg_orig.reclaimed != 0u || pg_priv1.refcount != 1u) {
    ok = 0;
  }

  /* Resume child from faulting store -> completes store, loads back, hits svc #23 */
  ok &= (armu_cpu_run(cpu_c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 23u ||
      cst->x[3] != 0x9999000011112222ULL || cst->x[4] != 0xcccc3333dddd4444ULL) {
    ok = 0;
  }

  /* Remap child va_data from pg_priv1 -> pg_priv2: pg_priv1 refcount hits 0 (reclaimed=1) */
  ok &= (pmap_enter(&pm_child, va_data, &pg_priv2, ARMU_PROT_R) == ARMU_OK);
  if (pg_priv1.refcount != 0u || pg_priv1.reclaimed != 1u || pg_priv2.refcount != 1u) {
    ok = 0;
  }
  reset_cpu(cpu_c, va_code + 20u);
  cst->x[0] = va_data;
  ok &= (armu_cpu_run(cpu_c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t child_remap_val = cst->x[2];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 24u || child_remap_val != 0x5555666677778888ULL) {
    ok = 0;
  }

  /* Unmap child va_data: pg_priv2 reclaimed; child now faults UNMAPPED, parent still reads pg_orig */
  ok &= (pmap_remove(&pm_child, va_data) == ARMU_OK);
  if (pg_priv2.refcount != 0u || pg_priv2.reclaimed != 1u || pg_orig.refcount != 1u || pg_orig.reclaimed != 0u) {
    ok = 0;
  }
  reset_cpu(cpu_c, va_code + 20u);
  cst->x[0] = va_data;
  ok &= (armu_cpu_run(cpu_c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint32_t child_unmap_fault = ev.code;
  if (ev.kind != ARMU_EV_FAULT || child_unmap_fault != ARMU_FAULT_READ) {
    ok = 0;
  }

  reset_cpu(cpu_p, va_code + 20u);
  armu_cpu_state *pst = armu_cpu_state_ptr(cpu_p);
  pst->x[0] = va_data;
  ok &= (armu_cpu_run(cpu_p, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t parent_still_val = pst->x[2];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 24u || parent_still_val != 0xaaaa1111bbbb2222ULL) {
    ok = 0;
  }

  /* Final unmap in parent: pg_orig refcount hits 0 (reclaimed=1) */
  ok &= (pmap_remove(&pm_parent, va_data) == ARMU_OK);
  if (pg_orig.refcount != 0u || pg_orig.reclaimed != 1u || pg_orig.reclaim_count != 1u) {
    ok = 0;
  }

  armu_cpu_free(cpu_p);
  armu_cpu_free(cpu_c);
  pmap_destroy(&pm_parent);
  pmap_destroy(&pm_child);
  if (pg_code.refcount != 0u || pg_code.reclaimed != 1u) {
    ok = 0;
  }

  log_str("DETAIL T10: downgraded="); log_u64(downgraded);
  log_str(" errs=("); log_u64((uint64_t)(err_unaligned == ARMU_ERR_ARG));
  log_ch(','); log_u64((uint64_t)(err_unmapped == ARMU_ERR_UNMAPPED));
  log_ch(','); log_u64((uint64_t)(err_badprot == ARMU_ERR_ARG));
  log_str(") remap="); log_hex64(child_remap_val);
  log_str(" unmap_fault="); log_hex64(child_unmap_fault);
  log_str(" parent="); log_hex64(parent_still_val);
  log_str(" reclaims=("); log_u64(pg_orig.reclaim_count);
  log_ch(','); log_u64(pg_priv1.reclaim_count);
  log_ch(','); log_u64(pg_priv2.reclaim_count);
  log_ch(')');
  log_ch('\n');

  record_case(9, "T10_pmap_cow_remap_unmap_backing_lifecycle", ok,
              ok ? "COW downgrade, error rollback, remap/unmap refcount & reclaim lifecycle verified" : "mismatch");
}

/* ---- T11: Interleaved syscall, demand-page fault, COW fault, and clean resume ---- */
static void test_t11_interleaved_syscall_fault_resume(void) {
  pmap_t pm;
  armu_cpu *cpu = NULL;
  if (pmap_create(&pm) != ARMU_OK) {
    record_case(10, "T11_pmap_fault_and_syscall_interleaved_resume", 0, "pmap_create failed");
    return;
  }
  if (armu_cpu_new(pm.engine, &cpu) != ARMU_OK) {
    pmap_destroy(&pm);
    record_case(10, "T11_pmap_fault_and_syscall_interleaved_resume", 0, "cpu_new failed");
    return;
  }

  const uint64_t va_code = 0x10000ULL;
  const uint64_t va_dyn = 0xb0000ULL;
  /* Verified with clang -arch arm64:
   *   0x00: svc #0x100     (0xd4002001)  -> mmap demand guard page (PROT=0)
   *   0x04: mov x4, x0     (0xaa0003e4)
   *   0x08: str x1, [x4]   (0xf9000081)  -> WRITE|PROT fault -> upgrade R|W -> resume
   *   0x0c: ldr x2, [x4]   (0xf9400082)
   *   0x10: svc #0x101     (0xd4002021)  -> mprotect(RO) -> downgrade R -> resume
   *   0x14: str x3, [x4]   (0xf9000083)  -> WRITE|PROT COW fault -> replace backing R|W -> resume
   *   0x18: ldr x5, [x4]   (0xf9400085)
   *   0x1c: svc #0x102     (0xd4002041)  -> exit
   */
  static const uint32_t insns[] = {
    0xd4002001u, 0xaa0003e4u, 0xf9000081u, 0xf9400082u,
    0xd4002021u, 0xf9000083u, 0xf9400085u, 0xd4002041u,
  };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_pmap_dyn0, 0, PAGE_SIZE);
  memset(g_page_pmap_dyn1, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns, 8);

  pmap_phys_page pg_code, pg_dyn0, pg_dyn1;
  pmap_phys_init(&pg_code, g_page_code);
  pmap_phys_init(&pg_dyn0, g_page_pmap_dyn0);
  pmap_phys_init(&pg_dyn1, g_page_pmap_dyn1);

  int ok = (pmap_enter(&pm, va_code, &pg_code, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  reset_cpu(cpu, va_code);
  armu_cpu_state *st = armu_cpu_state_ptr(cpu);
  st->x[1] = 0x1020304050607080ULL;
  st->x[3] = 0x8877665544332211ULL;

  armu_event ev;
  /* Step 1: svc #0x100 -> enter PROT=0 page and return VA in x0 */
  ok &= (armu_cpu_run(cpu, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 0x100u || st->pc != va_code + 4u) {
    ok = 0;
  }
  ok &= (pmap_enter(&pm, va_dyn, &pg_dyn0, 0u) == ARMU_OK);
  st->x[0] = va_dyn;

  /* Step 2: str x1, [x4] faults WRITE|PROT -> upgrade to R|W and resume */
  ok &= (armu_cpu_run(cpu, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_FAULT || ev.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      ev.addr != va_dyn || st->pc != va_code + 8u) {
    ok = 0;
  }
  ok &= (pmap_protect(&pm, va_dyn, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);

  /* Step 3: resume -> str + ldr succeed -> hits svc #0x101 -> downgrade to RO */
  ok &= (armu_cpu_run(cpu, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t read_after_first = st->x[2];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 0x101u || st->pc != va_code + 20u ||
      read_after_first != 0x1020304050607080ULL) {
    ok = 0;
  }
  ok &= (pmap_protect(&pm, va_dyn, ARMU_PROT_R) == ARMU_OK);
  st->x[0] = 0u;

  /* Step 4: str x3, [x4] faults WRITE|PROT -> COW replace pg_dyn0 -> pg_dyn1 */
  ok &= (armu_cpu_run(cpu, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_FAULT || ev.code != (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) ||
      ev.addr != va_dyn || st->pc != va_code + 20u) {
    ok = 0;
  }
  memcpy(pg_dyn1.backing, pg_dyn0.backing, PAGE_SIZE);
  ok &= (pmap_enter(&pm, va_dyn, &pg_dyn1, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);
  if (pg_dyn0.refcount != 0u || pg_dyn0.reclaimed != 1u || pg_dyn1.refcount != 1u) {
    ok = 0;
  }

  /* Step 5: resume -> str x3 + ldr x5 -> svc #0x102 */
  ok &= (armu_cpu_run(cpu, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  uint64_t read_after_cow = st->x[5];
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 0x102u || st->pc != va_code + 32u ||
      read_after_cow != 0x8877665544332211ULL ||
      get_u64_le(pg_dyn0.backing, 0) != 0x1020304050607080ULL ||
      get_u64_le(pg_dyn1.backing, 0) != 0x8877665544332211ULL) {
    ok = 0;
  }

  armu_cpu_free(cpu);
  pmap_destroy(&pm);
  if (pg_dyn1.refcount != 0u || pg_dyn1.reclaimed != 1u || pg_code.refcount != 0u || pg_code.reclaimed != 1u) {
    ok = 0;
  }

  log_str("DETAIL T11: x2="); log_hex64(read_after_first);
  log_str(" x5="); log_hex64(read_after_cow);
  log_str(" dyn0_reclaimed="); log_u64(pg_dyn0.reclaimed);
  log_str(" dyn1_reclaimed="); log_u64(pg_dyn1.reclaimed);
  log_ch('\n');

  record_case(10, "T11_pmap_fault_and_syscall_interleaved_resume", ok,
              ok ? "interleaved svc/demand-fault/mprotect/COW/resume and teardown verified" : "mismatch");
}

/* ---- T12: OOM rollback (preserve old mapping), OOM-safe pmap_destroy, and partial write-revoke retry ---- */
static void test_t12_oom_preserve_destroy_and_partial_revoke(void) {
  int ok = 1;
  uint32_t blocks_before = g_live_blocks;

  /* Part A: OOM during pmap_enter / pmap_protect / pmap_remove preserves old mapping,
   * and pmap_destroy succeeds without leaking or looping even under total OOM. */
  pmap_t pm_oom;
  armu_cpu *cpu_oom = NULL;
  if (pmap_create(&pm_oom) != ARMU_OK || armu_cpu_new(pm_oom.engine, &cpu_oom) != ARMU_OK) {
    if (cpu_oom) armu_cpu_free(cpu_oom);
    pmap_destroy(&pm_oom);
    record_case(11, "T12_pmap_oom_preserve_destroy_and_partial_revoke", 0, "init failed");
    return;
  }

  const uint64_t va_code = 0x10000ULL;
  const uint64_t va_data = 0xc0000ULL;
  /* ldr x2, [x0] ; str x1, [x0] ; svc #25 (0x19 -> 0xd4000321) */
  static const uint32_t insns_oom[] = { 0xf9400002u, 0xf9000001u, 0xd4000321u };
  memset(g_page_code, 0, PAGE_SIZE);
  memset(g_page_pmap_cow0, 0, PAGE_SIZE);
  memset(g_page_pmap_cow1, 0, PAGE_SIZE);
  write_insns(g_page_code, 0, insns_oom, 3);
  put_u64_le(g_page_pmap_cow0, 0, 0x1111000022220000ULL);

  pmap_phys_page pg_code, pg_orig, pg_new;
  pmap_phys_init(&pg_code, g_page_code);
  pmap_phys_init(&pg_orig, g_page_pmap_cow0);
  pmap_phys_init(&pg_new, g_page_pmap_cow1);

  ok &= (pmap_enter(&pm_oom, va_code, &pg_code, ARMU_PROT_R | ARMU_PROT_X) == ARMU_OK);
  ok &= (pmap_enter(&pm_oom, va_data, &pg_orig, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);

  /* Warm decode cache before enabling OOM so the post-OOM guest probe runs without decoding */
  reset_cpu(cpu_oom, va_code);
  armu_cpu_state *st = armu_cpu_state_ptr(cpu_oom);
  st->x[0] = va_data;
  st->x[1] = 0x1111000022220001ULL;
  armu_event ev;
  ok &= (armu_cpu_run(cpu_oom, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 25u || st->x[2] != 0x1111000022220000ULL) {
    ok = 0;
  }

  /* Inject total OOM: every calloc returns NULL */
  g_alloc_fail_after = 0;

  int32_t err_enter_oom = pmap_enter(&pm_oom, va_data, &pg_new, ARMU_PROT_R | ARMU_PROT_W);
  int32_t err_prot_oom = pmap_protect(&pm_oom, va_data, ARMU_PROT_R);
  int32_t err_rem_oom = pmap_remove(&pm_oom, va_data);

  void *hp_oom = NULL;
  ok &= (armu_mem_host_ptr(pm_oom.engine, va_data, PAGE_SIZE, &hp_oom) == ARMU_OK);
  if (err_enter_oom != ARMU_ERR_NOMEM || err_prot_oom != ARMU_ERR_NOMEM || err_rem_oom != ARMU_ERR_NOMEM ||
      pg_orig.refcount != 1u || pg_orig.reclaimed != 0u || pg_new.refcount != 0u ||
      hp_oom != (void *)g_page_pmap_cow0) {
    ok = 0;
  }

  /* Guest can still read & write the preserved old RW mapping while OOM is active */
  reset_cpu(cpu_oom, va_code);
  st->x[0] = va_data;
  st->x[1] = 0x3333444455556666ULL;
  ok &= (armu_cpu_run(cpu_oom, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK);
  if (ev.kind != ARMU_EV_SYSCALL || ev.code != 25u ||
      st->x[2] != 0x1111000022220001ULL || get_u64_le(g_page_pmap_cow0, 0) != 0x3333444455556666ULL) {
    ok = 0;
  }

  /* Free CPU then destroy pmap STILL UNDER TOTAL OOM: must not loop or leak */
  armu_cpu_free(cpu_oom);
  pmap_destroy(&pm_oom);
  if (pg_orig.refcount != 0u || pg_orig.reclaimed != 1u ||
      pg_code.refcount != 0u || pg_code.reclaimed != 1u ||
      pmap_proto_live_pv_count() != 0u || g_live_blocks != blocks_before) {
    ok = 0;
  }

  /* Restore allocator for Part B */
  g_alloc_fail_after = -1;

  /* Part B: Multi-mapping pmap_remove_write_all partial OOM, fail-closed fork abort, and idempotent retry */
  pmap_t pm_p1, pm_p2, pm_child_abort;
  if (pmap_create(&pm_p1) != ARMU_OK || pmap_create(&pm_p2) != ARMU_OK || pmap_create(&pm_child_abort) != ARMU_OK) {
    pmap_destroy(&pm_p1);
    pmap_destroy(&pm_p2);
    pmap_destroy(&pm_child_abort);
    record_case(11, "T12_pmap_oom_preserve_destroy_and_partial_revoke", 0, "Part B pmap_create failed");
    return;
  }

  pmap_phys_page pg_shared, pg_child_only;
  pmap_phys_init(&pg_shared, g_page_pmap_cow2);
  pmap_phys_init(&pg_child_only, g_page_pmap_dyn0);
  ok &= (pmap_enter(&pm_p1, 0x70000ULL, &pg_shared, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);
  ok &= (pmap_enter(&pm_p2, 0x71000ULL, &pg_shared, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK);
  ok &= (pmap_enter(&pm_child_abort, 0x72000ULL, &pg_child_only, ARMU_PROT_R) == ARMU_OK);

  /* Allow 2 allocations (first armu_mem_protect allocates Layout + Extent array),
   * then fail the 2nd armu_mem_protect with ARMU_ERR_NOMEM -> true partial revoke (d1 == 1). */
  g_alloc_fail_after = 2;
  uint32_t d1 = 0;
  int32_t err_partial = pmap_remove_write_all(&pg_shared, &d1);

  /* Fail-closed fork abort tears down incomplete child even while still under OOM */
  pmap_destroy(&pm_child_abort);

  /* Clear OOM and retry pmap_remove_write_all: idempotently finishes remaining writable mapping */
  g_alloc_fail_after = -1;
  uint32_t d2 = 0, d3 = 0;
  int32_t err_retry = pmap_remove_write_all(&pg_shared, &d2);
  int32_t err_noop = pmap_remove_write_all(&pg_shared, &d3);

  if (err_partial != ARMU_ERR_NOMEM || d1 != 1u ||
      pg_child_only.refcount != 0u || pg_child_only.reclaimed != 1u ||
      err_retry != ARMU_OK || d2 != 1u || err_noop != ARMU_OK || d3 != 0u ||
      pg_shared.refcount != 2u) {
    ok = 0;
  }

  pmap_destroy(&pm_p1);
  pmap_destroy(&pm_p2);
  if (pg_shared.refcount != 0u || pg_shared.reclaimed != 1u ||
      pmap_proto_live_pv_count() != 0u || g_live_blocks != blocks_before) {
    ok = 0;
  }

  log_str("DETAIL T12: oom_errs=("); log_u64((uint64_t)(err_enter_oom == ARMU_ERR_NOMEM));
  log_ch(','); log_u64((uint64_t)(err_prot_oom == ARMU_ERR_NOMEM));
  log_ch(','); log_u64((uint64_t)(err_rem_oom == ARMU_ERR_NOMEM));
  log_str(") partial=("); log_u64((uint64_t)(err_partial == ARMU_ERR_NOMEM));
  log_ch(','); log_u64(d1);
  log_str(") retry=("); log_u64((uint64_t)(err_retry == ARMU_OK));
  log_ch(','); log_u64(d2);
  log_ch(','); log_u64(d3);
  log_str(") destroy_oom_ok=1\n");

  record_case(11, "T12_pmap_oom_preserve_destroy_and_partial_revoke", ok,
              ok ? "OOM preserves old mappings, OOM-safe pmap_destroy leaks 0, partial write-revoke retry & fork abort verified" : "mismatch");
}

uint32_t spike_run_all(void) {
  log_reset();
  pmap_proto_reset_pool();
  g_alloc_fail_after = -1;
  g_fail_mask = 0;

  uint32_t ver = armu_version();
  log_str("HEADER armu_version="); log_hex64(ver);
  log_str(" (expected "); log_hex64(ARMU_VERSION); log_str(")\n");
  if (ver != ARMU_VERSION) {
    g_fail_mask |= (1u << 31);
  }

  test_t1_svc_resume();
  test_t2_unmapped_read_fault();
  test_t3_read_prot_fault();
  test_t4_write_prot_fault();
  test_t5_exec_and_unmapped_fetch_faults();
  test_t6_same_page_alias();
  test_t7_cow_downgrade_replace();
  test_t8_exec_remap_invalidation();
  test_t9_cross_engine_rx_rw_alias_pv_invalidation();
  test_t10_pmap_cow_remap_unmap_lifecycle();
  test_t11_interleaved_syscall_fault_resume();
  test_t12_oom_preserve_destroy_and_partial_revoke();

  uint32_t live_pv = pmap_proto_live_pv_count();
  log_str("ALLOC live_blocks="); log_u64(g_live_blocks);
  log_str(" live_bytes="); log_u64(g_live_bytes);
  log_str(" total_allocs="); log_u64(g_total_allocs);
  log_str(" total_frees="); log_u64(g_total_frees);
  log_str(" live_pv="); log_u64(live_pv);
  log_ch('\n');
  if (g_live_blocks != 0u || g_live_bytes != 0u || g_total_allocs == 0u ||
      g_total_allocs != g_total_frees || live_pv != 0u) {
    g_fail_mask |= (1u << 30);
  }

  log_str("SUMMARY fail_mask="); log_hex64(g_fail_mask); log_ch('\n');
  return g_fail_mask;
}
