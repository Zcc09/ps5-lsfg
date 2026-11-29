/* ps5-lsfg — v21: full argument capture for sceVideoOutRegisterBuffers2.
 *
 * Captures all six register arguments plus the stack-passed ones, and 64 bytes
 * of every pointer it receives, so the buffer attribute (format, pitch, tiling)
 * is visible instead of guessed.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/payload.h>

#include "hijacker.hpp"
#include "nid_resolver/resolver.h"

extern "C" {
uint64_t kernel_base = 0;
int sceSystemServiceGetAppIdOfRunningBigApp(void);
int sceSystemServiceGetAppTitleId(int app_id, char *title_id);
}

static FILE *g_log;
static void lg(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
  fputc('\n', g_log); fflush(g_log);
}

static uintptr_t resolve(Hijacker *h, const char *libneedle, const char *sym) {
  for (auto lib : h->getLibs()) {
    const char *p = lib->getPath().c_str();
    if (!p || !strstr(p, libneedle)) continue;
    ManagedResolver res;
    if (res.add_library_metadata(lib->imagebase(), lib->getMetaDataAddress()) != 0) continue;
    uintptr_t a = res.lookup_symbol(sym);
    if (a) return a;
  }
  return 0;
}

/* Block layout (qwords):
 *  0 count, 1..6 rdi rsi rdx rcx r8 r9, 7 rsp_at_entry,
 *  8..15   [rcx], 16..23 [r9], 24..29 [rsp+8 .. rsp+0x28]
 */
static uintptr_t g_block;

static void emit_patch(uint8_t *stub, size_t at, uint64_t imm) {
  memcpy(stub + at, &imm, 8);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/args.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v21 RegisterBuffers2 argument capture");

  lg("phase 1: waiting for the running title to close");
  for (int t = 0; t < 1200; t++) {
    if (sceSystemServiceGetAppIdOfRunningBigApp() < 0) break;
    usleep(500000);
  }
  lg("phase 1 done; launch the title now");

  int pid = -1;
  char tid[16] = {0};
  for (int t = 0; t < 6000 && pid < 0; t++) {
    int appid = sceSystemServiceGetAppIdOfRunningBigApp();
    if (appid >= 0) {
      memset(tid, 0, sizeof tid);
      if (sceSystemServiceGetAppTitleId(appid, tid) == 0 && tid[0]) {
        for (auto proc : getAllProcs()) {
          auto ptid = proc->titleId(); const char *s = ptid.c_str();
          if (s && *s && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
        }
      }
    }
    if (pid < 0) usleep(10000);
  }
  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }

  UniquePtr<Hijacker> h;
  uintptr_t fn = 0;
  for (int attempt = 0; attempt < 20000; attempt++) {
    h = Hijacker::getHijacker(pid);
    if (h) {
      if (!fn) fn = resolve(h.operator->(), "libSceVideoOut.sprx", "sceVideoOutRegisterBuffers2");
      if (fn) break;
    }
    usleep(1000);
  }
  if (!h || !fn) { lg("never resolved"); fclose(g_log); return 0; }

  uint8_t orig[12];
  if (!h->read(fn, orig, sizeof orig)) { lg("read failed"); fclose(g_log); return 0; }
  g_block = h->getDataAllocator().allocate(0x100);
  uint64_t zero[32] = {0};
  h->write(g_block, zero, sizeof zero);

  uintptr_t tramp = h->getTextAllocator().allocate(0x200);
  uint8_t stub[256];
  size_t k = 0;
  k += 8;                                 /* pushfq etc. handled below      */
  /* Build: mov r10, rsp (4C 89 D4) happens before any push */
  size_t p = 0;
  stub[p++] = 0x4C; stub[p++] = 0x89; stub[p++] = 0xD4;      /* mov r10, rsp */
  stub[p++] = 0x9C;                                          /* pushfq       */
  stub[p++] = 0x50; stub[p++] = 0x51; stub[p++] = 0x52; stub[p++] = 0x53;
  stub[p++] = 0x55; stub[p++] = 0x56; stub[p++] = 0x57;
  stub[p++] = 0x41; stub[p++] = 0x50; stub[p++] = 0x41; stub[p++] = 0x51;
  stub[p++] = 0x41; stub[p++] = 0x52; stub[p++] = 0x41; stub[p++] = 0x53;
  stub[p++] = 0x41; stub[p++] = 0x54; stub[p++] = 0x41; stub[p++] = 0x55;
  stub[p++] = 0x41; stub[p++] = 0x56; stub[p++] = 0x41; stub[p++] = 0x57;
  stub[p++] = 0x41; stub[p++] = 0x52;                        /* push r10     */

  stub[p++] = 0x48; stub[p++] = 0xB8;                        /* mov rax,blk  */
  size_t rax_imm = p; p += 8;
  stub[p++] = 0xF0; stub[p++] = 0x48; stub[p++] = 0xFF; stub[p++] = 0x00;

  auto store = [&](int disp, int which) {
    if (which == 8) { stub[p++] = 0x4C; stub[p++] = 0x89; stub[p++] = 0x40; stub[p++] = disp; return; }
    if (which == 9) { stub[p++] = 0x4C; stub[p++] = 0x89; stub[p++] = 0x48; stub[p++] = disp; return; }
    static const uint8_t r[4] = {0x78, 0x70, 0x50, 0x48};
    stub[p++] = 0x48; stub[p++] = 0x89; stub[p++] = r[which]; stub[p++] = disp;
  };
  store(8, 0); store(16, 1); store(24, 2); store(32, 3); store(40, 8); store(48, 9);

  /* r10 (saved original rsp) is at [rax+208]? Simpler: pop it later. Store it
   * by moving through rbx: mov rbx, r10 is not available; instead use stack:
   * the pushed r10 sits at [rsp], so load it with 41 52? We instead re-derive:
   * original rsp = rsp_now + 0x88 (17 pushes + flags = 8 + 16*8 = 136 = 0x88) */
  stub[p++] = 0x48; stub[p++] = 0x89; stub[p++] = 0xE3;      /* mov rbx, rsp */
  stub[p++] = 0x48; stub[p++] = 0x83; stub[p++] = 0xC3; stub[p++] = 0x88; /* add rbx,0x88 */
  stub[p++] = 0x48; stub[p++] = 0x89; stub[p++] = 0x58; stub[p++] = 0x38; /* mov [rax+0x38], rbx */

  /* copy 8 qwords from rcx and r9, 6 from [rbx+8..] */
  auto copy8 = [&](int src, int base) {
    stub[p++] = 0x48; stub[p++] = 0x85;
    stub[p++] = (src == 1 ? 0xC9 : 0xC9);
    if (src == 3) { stub[p-3] = 0x4D; }
    stub[p++] = 0x74; stub[p++] = 0x28;
    stub[p++] = 0x48; stub[p++] = 0xBB; size_t imm = p; p += 8;
    for (int i = 0; i < 8; i++) {
      if (src == 1) { stub[p++] = 0x48; stub[p++] = 0x8B; stub[p++] = 0x41; stub[p++] = i*8; }
      else          { stub[p++] = 0x49; stub[p++] = 0x8B; stub[p++] = 0x41; stub[p++] = i*8; }
      stub[p++] = 0x48; stub[p++] = 0x89; stub[p++] = 0x43; stub[p++] = base + i*8;
    }
    emit_patch(stub, imm, g_block);
  };
  copy8(1, 64);
  copy8(3, 128);

  /* stack args: rbx holds original rsp; copy 6 qwords from [rbx+8] */
  stub[p++] = 0x48; stub[p++] = 0xBB; size_t imm2 = p; p += 8;   /* mov rbx,blk */
  for (int i = 0; i < 6; i++) {
    /* mov rcx,[rsp+0x88+8+i*8] -> use rax? keep simple: recompute from rsp */
    stub[p++] = 0x48; stub[p++] = 0x8B; stub[p++] = 0x8C; stub[p++] = 0x24;
    stub[p++] = (uint8_t)(0x90 + i*8); stub[p++] = 0x00; stub[p++] = 0x00; stub[p++] = 0x00;
    stub[p++] = 0x48; stub[p++] = 0x89; stub[p++] = 0x4B; stub[p++] = 192 + i*8;
  }
  emit_patch(stub, imm2, g_block);

  /* restore */
  stub[p++] = 0x41; stub[p++] = 0x5A;                        /* pop r10      */
  stub[p++] = 0x41; stub[p++] = 0x5F; stub[p++] = 0x41; stub[p++] = 0x5E;
  stub[p++] = 0x41; stub[p++] = 0x5D; stub[p++] = 0x41; stub[p++] = 0x5C;
  stub[p++] = 0x41; stub[p++] = 0x5B; stub[p++] = 0x41; stub[p++] = 0x5A;
  stub[p++] = 0x41; stub[p++] = 0x59; stub[p++] = 0x41; stub[p++] = 0x58;
  stub[p++] = 0x5F; stub[p++] = 0x5E; stub[p++] = 0x5D; stub[p++] = 0x5B;
  stub[p++] = 0x5A; stub[p++] = 0x59; stub[p++] = 0x58;
  stub[p++] = 0x9D;
  memcpy(stub + p, orig, 12); p += 12;
  stub[p++] = 0x48; stub[p++] = 0xB8; uint64_t back = fn + 12; memcpy(stub + p, &back, 8); p += 8;
  stub[p++] = 0xFF; stub[p++] = 0xE0;
  emit_patch(stub, rax_imm, g_block);

  h->write(tramp, stub, p);
  uint8_t patch[12];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  h->write(fn, patch, 12);
  lg("hooked at %#llx, sampling", (unsigned long long)fn);

  bool dumped = false;
  for (int i = 0; i < 600 && !dumped; i++) {
    usleep(200000);
    uint64_t blk[40] = {0};
    if (!h->read(g_block, blk, sizeof blk)) continue;
    if (!blk[0]) continue;
    lg("calls=%llu rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx r8=%#llx r9=%#llx rsp=%#llx",
       (unsigned long long)blk[0], (unsigned long long)blk[1], (unsigned long long)blk[2],
       (unsigned long long)blk[3], (unsigned long long)blk[4], (unsigned long long)blk[5],
       (unsigned long long)blk[6], (unsigned long long)blk[7]);
    for (int r = 0; r < 3; r++) {
      const char *nm = r == 0 ? "rcx" : (r == 1 ? "r9" : "stack");
      int base = 8 + r * 8;
      int cnt = r == 2 ? 6 : 8;
      lg("%s block:", nm);
      for (int j = 0; j < cnt; j += 4)
        lg("  +%02x: %016llx %016llx %016llx %016llx", j * 8,
           (unsigned long long)blk[base + j], (unsigned long long)blk[base + j + 1],
           (unsigned long long)blk[base + j + 2], (unsigned long long)blk[base + j + 3]);
    }
    dumped = true;
  }
  h->write(fn, orig, 12);
  lg("restored");
  fclose(g_log);
  return 0;
}
