/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Freestanding C harness for the wasm64 allocator-namespace PoC. It plays the
 * kernel: it defines a free(9)-shaped two-argument free and a three-argument
 * malloc, both exported, and serves the armuser core through
 * armu_embedder_calloc and armu_embedder_free. It then runs real AArch64
 * code through the core. No libc, WASI, Emscripten or host import.
 */
#include <stddef.h>
#include <stdint.h>
#include "armuser/cpu.h"
#include "armuser/mem.h"
#include "armuser/version.h"

#define EXPORT(name) __attribute__((export_name(#name)))
#define PAGE 4096u

/* ---- The C library the module has no other source of (built -fno-builtin). ---- */
void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *dp = d; const uint8_t *sp = s;
  while (n--) *dp++ = *sp++;
  return d;
}
void *memmove(void *d, const void *s, size_t n) {
  uint8_t *dp = d; const uint8_t *sp = s;
  if (dp < sp) { while (n--) *dp++ = *sp++; }
  else { dp += n; sp += n; while (n--) *--dp = *--sp; }
  return d;
}
void *memset(void *d, int c, size_t n) {
  uint8_t *dp = d;
  while (n--) *dp++ = (uint8_t)c;
  return d;
}
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *ap = a, *bp = b;
  for (; n; n--, ap++, bp++) if (*ap != *bp) return *ap < *bp ? -1 : 1;
  return 0;
}
int bcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }

/* ---- Kernel-shaped allocator symbols: they must stay out of the core's way. ---- */
struct malloc_type { const char *name; uint64_t calls; };
static struct malloc_type M_HARNESS = { "harness", 0 };
static uint64_t g_kernel_free_calls, g_kernel_malloc_calls;

EXPORT(malloc) void *malloc(size_t size, struct malloc_type *type, int flags) {
  (void)size; (void)flags;
  g_kernel_malloc_calls++;
  if (type) type->calls++;
  return NULL;
}
EXPORT(free) void free(void *p, struct malloc_type *type) {
  (void)p;
  g_kernel_free_calls++;
  if (type) type->calls++;
}

/* ---- The embedder allocator: first fit over a static arena, 16-byte aligned. ---- */
#define ARENA_BYTES (16u << 20)
static uint8_t g_arena[ARENA_BYTES] __attribute__((aligned(16)));
typedef struct blk { size_t size; struct blk *next; size_t used, pad; } blk; /* 32 bytes: payload stays 16-aligned */
static blk *g_free_list;
static size_t g_arena_top;
static uint64_t g_live_blocks, g_live_bytes, g_allocs, g_frees, g_free_null;

void *armu_embedder_calloc(size_t n, size_t size) {
  if (size != 0 && n > SIZE_MAX / size) return NULL;
  size_t want = (n * size + 15u) & ~(size_t)15u;
  if (want == 0) want = 16;
  blk **pp = &g_free_list, *b;
  for (b = g_free_list; b; pp = &b->next, b = b->next)
    if (b->size >= want) { *pp = b->next; break; }
  if (!b) {
    if (want > ARENA_BYTES - sizeof(blk) || g_arena_top > ARENA_BYTES - sizeof(blk) - want) return NULL;
    b = (blk *)(void *)(g_arena + g_arena_top);
    b->size = want;
    g_arena_top += sizeof(blk) + want;
  }
  b->used = 1; b->next = NULL;
  memset(b + 1, 0, b->size);
  g_live_blocks++; g_live_bytes += b->size; g_allocs++;
  return b + 1;
}
void armu_embedder_free(void *p) {
  if (!p) { g_free_null++; return; }
  blk *b = (blk *)p - 1;
  if (!b->used) __builtin_trap(); /* double free */
  b->used = 0;
  g_live_blocks--; g_live_bytes -= b->size; g_frees++;
  b->next = g_free_list; g_free_list = b;
}

/* ---- Log ---- */
static char g_log[8192];
static size_t g_log_len;
static void log_s(const char *s) { while (*s && g_log_len < sizeof g_log - 1) g_log[g_log_len++] = *s++; }
static void log_x(uint64_t v) {
  char b[19]; int i = 18; b[i] = 0;
  do { b[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v && i > 2);
  b[--i] = 'x'; b[--i] = '0';
  log_s(b + i);
}
static uint32_t g_fail_mask;
static void record(int bit, const char *name, int ok) {
  if (!ok) g_fail_mask |= 1u << bit;
  log_s(ok ? "PASS " : "FAIL "); log_s(name); log_s("\n");
}

/* ---- Guest pages ---- */
static uint8_t g_code[PAGE] __attribute__((aligned(PAGE)));
static uint8_t g_data[PAGE] __attribute__((aligned(PAGE)));

static void put32(uint8_t *p, uint32_t off, uint32_t v) { for (int i = 0; i < 4; i++) p[off + i] = (uint8_t)(v >> (8 * i)); }
static void put64(uint8_t *p, uint32_t off, uint64_t v) { for (int i = 0; i < 8; i++) p[off + i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t *p, uint32_t off) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | p[off + i]; return v; }
static void code(const uint32_t *w, int n) { memset(g_code, 0, PAGE); for (int i = 0; i < n; i++) put32(g_code, 4u * i, w[i]); }

static int new_cpu(armu_engine **e, armu_cpu **c, uint64_t pc) {
  armu_config cfg = ARMU_CONFIG_INIT;
  *e = NULL; *c = NULL;
  if (armu_engine_new(&cfg, e) != ARMU_OK) return 0;
  if (armu_cpu_new(*e, c) != ARMU_OK) { armu_engine_free(*e); *e = NULL; return 0; }
  armu_cpu_state *st = armu_cpu_state_ptr(*c);
  memset(st, 0, sizeof *st);
  st->pc = pc;
  return 1;
}
static void done(armu_engine *e, armu_cpu *c) { if (c) armu_cpu_free(c); if (e) armu_engine_free(e); }

/* T1: movz, movk, add (register), svc: registers, imm16 and the pc after svc. */
static void t1(void) {
  static const uint32_t w[] = { 0xd2824680u /* movz x0,#0x1234 */, 0xf2b579a0u /* movk x0,#0xabcd,lsl#16 */,
                                0x8b000001u /* add x1,x0,x0 */, 0xd4000841u /* svc #0x42 */ };
  const uint64_t va = 0x10000;
  armu_engine *e; armu_cpu *c; armu_event ev; int ok = new_cpu(&e, &c, va);
  code(w, 4);
  ok = ok && armu_mem_map(e, va, PAGE, ARMU_PROT_R | ARMU_PROT_X, g_code) == ARMU_OK;
  ok = ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK;
  armu_cpu_state *st = ok ? armu_cpu_state_ptr(c) : NULL;
  ok = ok && ev.kind == ARMU_EV_SYSCALL && ev.code == 0x42 && st->pc == va + 16 &&
       st->x[0] == 0xabcd1234u && st->x[1] == 0x1579a2468ull;
  if (st) { log_s("T1 x0="); log_x(st->x[0]); log_s(" x1="); log_x(st->x[1]); log_s(" pc="); log_x(st->pc); log_s("\n"); }
  record(0, "T1_alu_svc", ok);
  done(e, c);
}

/* T2: ldr, add (immediate), str above 4 GiB of guest address, into a page the harness owns (no copy). */
static void t2(void) {
  static const uint32_t w[] = { 0xf9400043u /* ldr x3,[x2] */, 0x91000463u /* add x3,x3,#1 */,
                                0xf9000443u /* str x3,[x2,#8] */, 0xd4000021u /* svc #1 */ };
  const uint64_t cva = 0x100000000ull, dva = 0x8000000000ull;
  armu_engine *e; armu_cpu *c; armu_event ev; int ok = new_cpu(&e, &c, cva);
  code(w, 4);
  memset(g_data, 0, PAGE);
  put64(g_data, 0, 0x1122334455667788ull);
  ok = ok && armu_mem_map(e, cva, PAGE, ARMU_PROT_R | ARMU_PROT_X, g_code) == ARMU_OK;
  ok = ok && armu_mem_map(e, dva, PAGE, ARMU_PROT_R | ARMU_PROT_W, g_data) == ARMU_OK;
  if (ok) armu_cpu_state_ptr(c)->x[2] = dva;
  ok = ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev) == ARMU_OK;
  void *hp = NULL;
  ok = ok && armu_mem_host_ptr(e, dva, PAGE, &hp) == ARMU_OK && hp == (void *)g_data;
  ok = ok && ev.kind == ARMU_EV_SYSCALL && ev.code == 1 && get64(g_data, 8) == 0x1122334455667789ull;
  log_s("T2 data[8]="); log_x(get64(g_data, 8)); log_s("\n");
  record(1, "T2_load_store_high_va_zero_copy", ok);
  done(e, c);
}

/* T3: a store to a read-only page faults with the pc at the store; after protect(RW) the same run resumes. */
static void t3(void) {
  static const uint32_t w[] = { 0xf9000041u /* str x1,[x2] */, 0xd4000061u /* svc #3 */ };
  const uint64_t cva = 0x20000, dva = 0x30000;
  armu_engine *e; armu_cpu *c; armu_event ev1, ev2; int ok = new_cpu(&e, &c, cva);
  code(w, 2);
  memset(g_data, 0, PAGE);
  ok = ok && armu_mem_map(e, cva, PAGE, ARMU_PROT_R | ARMU_PROT_X, g_code) == ARMU_OK;
  ok = ok && armu_mem_map(e, dva, PAGE, ARMU_PROT_R, g_data) == ARMU_OK;
  armu_cpu_state *st = ok ? armu_cpu_state_ptr(c) : NULL;
  if (st) { st->x[1] = 0xfeedfacecafebeefull; st->x[2] = dva; }
  ok = ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev1) == ARMU_OK;
  ok = ok && ev1.kind == ARMU_EV_FAULT && ev1.code == (ARMU_FAULT_WRITE | ARMU_FAULT_PROT) && ev1.addr == dva &&
       st->pc == cva && get64(g_data, 0) == 0;
  ok = ok && armu_mem_protect(e, dva, PAGE, ARMU_PROT_R | ARMU_PROT_W) == ARMU_OK;
  ok = ok && armu_cpu_run(c, 0, ARMU_RUN_EXACT, &ev2) == ARMU_OK;
  ok = ok && ev2.kind == ARMU_EV_SYSCALL && ev2.code == 3 && get64(g_data, 0) == 0xfeedfacecafebeefull;
  log_s("T3 fault="); log_x(ev1.code); log_s(" addr="); log_x(ev1.addr); log_s("\n");
  record(2, "T3_write_prot_fault_resume", ok);
  done(e, c);
}

/* T4: a counted loop (subs, b.ne): taken branches, the check points of the core. */
static void t4(void) {
  static const uint32_t w[] = { 0xd2800140u /* movz x0,#10 */, 0x91000421u /* add x1,x1,#1 */,
                                0xf1000400u /* subs x0,x0,#1 */, 0x54ffffc1u /* b.ne -8 */, 0xd40000a1u /* svc #5 */ };
  const uint64_t va = 0x40000;
  armu_engine *e; armu_cpu *c; armu_event ev; int ok = new_cpu(&e, &c, va);
  code(w, 5);
  ok = ok && armu_mem_map(e, va, PAGE, ARMU_PROT_R | ARMU_PROT_X, g_code) == ARMU_OK;
  ok = ok && armu_cpu_run(c, 0, 0, &ev) == ARMU_OK;
  armu_cpu_state *st = ok ? armu_cpu_state_ptr(c) : NULL;
  ok = ok && ev.kind == ARMU_EV_SYSCALL && ev.code == 5 && st->x[0] == 0 && st->x[1] == 10;
  if (st) { log_s("T4 x1="); log_x(st->x[1]); log_s(" ran="); log_x(ev.ran); log_s("\n"); }
  record(3, "T4_branch_loop", ok);
  done(e, c);
}

EXPORT(poc_run_all) uint32_t poc_run_all(void) {
  g_log_len = 0; g_fail_mask = 0;
  uint32_t v = armu_version();
  log_s("armu_version="); log_x(v); log_s("\n");
  if (v != ARMU_VERSION) g_fail_mask |= 1u << 31;
  t1(); t2(); t3(); t4();
  /* Everything the core took is back, and none of it went through the two-argument free. */
  if (g_live_blocks != 0 || g_live_bytes != 0 || g_allocs == 0 || g_allocs != g_frees) g_fail_mask |= 1u << 29;
  if (g_kernel_free_calls != 0 || g_kernel_malloc_calls != 0 || M_HARNESS.calls != 0) g_fail_mask |= 1u << 30;
  log_s("alloc allocs="); log_x(g_allocs); log_s(" frees="); log_x(g_frees); log_s(" free_null="); log_x(g_free_null);
  log_s(" live_blocks="); log_x(g_live_blocks); log_s(" kernel_free_calls="); log_x(g_kernel_free_calls); log_s("\n");
  g_log[g_log_len] = 0;
  return g_fail_mask;
}
EXPORT(poc_log_ptr) const char *poc_log_ptr(void) { return g_log; }
EXPORT(poc_log_len) uint32_t poc_log_len(void) { return (uint32_t)g_log_len; }
EXPORT(poc_kernel_free_calls) uint64_t poc_kernel_free_calls(void) { return g_kernel_free_calls; }
EXPORT(poc_live_blocks) uint64_t poc_live_blocks(void) { return g_live_blocks; }
EXPORT(poc_allocs) uint64_t poc_allocs(void) { return g_allocs; }

/* ---- Panics: the shim's panic handler calls armu_embedder_panic, which traps. ---- */
static uint64_t g_panic_calls;
_Noreturn void armu_embedder_panic(void) {
  g_panic_calls++;
  __builtin_trap();
}
_Noreturn void poc_shim_panic(void); /* the shim's test hook: panic!() */
EXPORT(poc_trigger_panic) void poc_trigger_panic(void) { poc_shim_panic(); }
EXPORT(poc_panic_calls) uint64_t poc_panic_calls(void) { return g_panic_calls; }
