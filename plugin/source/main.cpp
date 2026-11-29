/* ps5-lsfg — v7: capture present arguments.
 *
 * Hooks sceVideoOutSubmitEopFlip with argument capture (handle, bufferIndex,
 * flipMode, flipArg) and polls the target's counter block, so the buffer-index
 * sequence is visible. Also installs a RegisterBuffers catcher.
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
  if (!g_log) return;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

struct Emit {
  uint8_t *p;
  void b(uint8_t v) { *p++ = v; }
  void u64(uint64_t v) { memcpy(p, &v, 8); p += 8; }
  void movabs_rax(uint64_t v) { b(0x48); b(0xB8); u64(v); }
  void movabs_rbx(uint64_t v) { b(0x48); b(0xBB); u64(v); }
  void load_rdx(int disp) { b(0x48); b(0x8B); b(0x42); b((uint8_t)disp); }
  void store_rbx(int disp) { b(0x48); b(0x89); b(0x43); b((uint8_t)disp); }
  /* mov [rax+disp8], reg */
  void store(int disp, int which) {
    if (which == 8) { b(0x4C); b(0x89); b(0x40); b((uint8_t)disp); return; }
    static const uint8_t regs[4] = {0x78, 0x70, 0x50, 0x48}; /* rdi rsi rdx rcx */
    b(0x48); b(0x89); b(regs[which]); b((uint8_t)disp);
  }
};

struct Hook {
  uintptr_t fn = 0, tramp = 0, counter = 0;
  uint8_t orig[12] = {0};
  bool installed = false;
};

static bool install_hook(Hijacker *h, Hook &k, uintptr_t fn, const char *name, bool capture,
                          bool copy_buffers = false) {
  if (!fn) return false;
  k.fn = fn;
  if (!h->read(fn, k.orig, sizeof k.orig)) return false;

  k.counter = h->getDataAllocator().allocate(0x80);
  if (!k.counter) return false;
  uint64_t zero[16] = {0};
  if (!h->write(k.counter, zero, sizeof zero)) return false;

  k.tramp = h->getTextAllocator().allocate(0x100);
  if (!k.tramp) return false;

  uint8_t stub[160];
  Emit e{stub};
  e.b(0x9C);
  e.b(0x50); e.b(0x51); e.b(0x52); e.b(0x53);
  e.b(0x55); e.b(0x56); e.b(0x57);
  e.b(0x41); e.b(0x50); e.b(0x41); e.b(0x51);
  e.b(0x41); e.b(0x52); e.b(0x41); e.b(0x53);
  e.b(0x41); e.b(0x54); e.b(0x41); e.b(0x55);
  e.b(0x41); e.b(0x56); e.b(0x41); e.b(0x57);
  e.movabs_rax(k.counter);
  e.b(0xF0); e.b(0x48); e.b(0xFF); e.b(0x00);   /* lock inc qword [rax] */
  if (capture) {
    e.store(8, 0);    /* handle      */
    e.store(16, 1);   /* bufferIndex */
    e.store(24, 2);   /* flipMode    */
    e.store(32, 3);   /* flipArg     */
    e.store(40, 8);   /* r8          */
  }
  if (copy_buffers) {
    /* if (rdx) copy 4 pointers from *rdx into counter+48.. */
    e.b(0x48); e.b(0x85); e.b(0xD2);          /* test rdx, rdx */
    e.b(0x74); e.b(0x20);                     /* jz +32        */
    e.movabs_rbx(k.counter);
    for (int i = 0; i < 4; i++) { e.load_rdx(i * 8); e.store_rbx(48 + i * 8); }
  }
  e.b(0x41); e.b(0x5F); e.b(0x41); e.b(0x5E);
  e.b(0x41); e.b(0x5D); e.b(0x41); e.b(0x5C);
  e.b(0x41); e.b(0x5B); e.b(0x41); e.b(0x5A);
  e.b(0x41); e.b(0x59); e.b(0x41); e.b(0x58);
  e.b(0x5F); e.b(0x5E); e.b(0x5D); e.b(0x5B);
  e.b(0x5A); e.b(0x59); e.b(0x58);
  e.b(0x9D);
  memcpy(e.p, k.orig, sizeof k.orig); e.p += sizeof k.orig;
  e.movabs_rax(fn + sizeof k.orig);
  e.b(0xFF); e.b(0xE0);
  size_t len = (size_t)(e.p - stub);

  if (!h->write(k.tramp, stub, len)) return false;

  uint8_t patch[12];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &k.tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  if (!h->write(fn, patch, sizeof patch)) return false;

  k.installed = true;
  lg("hooked %s at %#llx", name, (unsigned long long)fn);
  return true;
}

static void restore_hook(Hijacker *h, Hook &k) {
  if (!k.installed) return;
  if (h->write(k.fn, k.orig, sizeof k.orig)) k.installed = false;
  else lg("RESTORE FAILED %#llx", (unsigned long long)k.fn);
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

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;

  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/flip.log", "w");
  if (!g_log) return 1;

  lg("ps5-lsfg v8 daemon: waiting up to 300 s for a title");

  /* Phase 1: wait for the current title to close, so phase 2 sees a fresh
   * launch and can hook RegisterBuffers before the title calls it. */
  lg("phase 1: waiting for the running title to close");
  for (int t = 0; t < 600; t++) {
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
          auto ptid = proc->titleId();
          const char *s = ptid.c_str();
          if (s && *s && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
        }
      }
    }
    if (pid < 0) usleep(10000);
  }

  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { lg("no title appeared"); fclose(g_log); return 0; }

  /* The title is still loading when its app id appears: libSceVideoOut is not
   * mapped yet. Poll at 1 ms and hook each function the instant it resolves,
   * RegisterBuffers first, because a title registers its buffers right after
   * VideoOut comes up. */
  UniquePtr<Hijacker> h;
  uintptr_t eop = 0, sf = 0, reg = 0;
  Hook flip, plain, regs;
  for (int attempt = 0; attempt < 20000; attempt++) {
    h = Hijacker::getHijacker(pid);
    if (h) {
      if (!reg) reg = resolve(h.operator->(), "libSceVideoOut.sprx", "sceVideoOutRegisterBuffers");
      if (reg && !regs.installed) install_hook(h.operator->(), regs, reg, "RegisterBuffers", true, true);
      if (!eop) eop = resolve(h.operator->(), "libSceVideoOut.sprx", "sceVideoOutSubmitEopFlip");
      if (eop && !flip.installed) install_hook(h.operator->(), flip, eop, "EopFlip", true);
      if (!sf) sf = resolve(h.operator->(), "libSceVideoOut.sprx", "sceVideoOutSubmitFlip");
      if (sf && !plain.installed) install_hook(h.operator->(), plain, sf, "SubmitFlip", true);
    }
    if (eop && reg) break;
    usleep(1000);
  }
  if (!h || !eop) { lg("VideoOut never appeared"); fclose(g_log); return 0; }
  lg("EopFlip=%#llx SubmitFlip=%#llx RegisterBuffers=%#llx",
     (unsigned long long)eop, (unsigned long long)sf, (unsigned long long)reg);



  lg("sampling 120 s:");
  uint64_t last = 0, last_reg = 0;
  for (int i = 0; i < 600; i++) {
    usleep(200000);

    uint64_t rb_now[10] = {0};
    if (regs.installed && h->read(regs.counter, rb_now, sizeof rb_now)) {
      if (rb_now[0] != last_reg) {
        last_reg = rb_now[0];
        lg("  REGISTER calls=%llu handle=%llu start=%llu ptr=%#llx num=%llu",
           (unsigned long long)rb_now[0], (unsigned long long)rb_now[1],
           (unsigned long long)rb_now[2], (unsigned long long)rb_now[3],
           (unsigned long long)rb_now[4]);
        lg("    buffers: %#llx %#llx %#llx %#llx",
           (unsigned long long)rb_now[6], (unsigned long long)rb_now[7],
           (unsigned long long)rb_now[8], (unsigned long long)rb_now[9]);
      }
    }

    uint64_t blk[6] = {0};
    if (!h->read(flip.counter, blk, sizeof blk)) continue;
    if (blk[0] != last) {
      last = blk[0];
      lg("  calls=%-5llu handle=%llu index=%llu mode=%llu arg=%lld",
         (unsigned long long)blk[0], (unsigned long long)blk[1],
         (unsigned long long)blk[2], (unsigned long long)blk[3], (long long)blk[4]);
    }
  }

  uint64_t pb[6] = {0}, rb[10] = {0};
  h->read(plain.counter, pb, sizeof pb);
  h->read(regs.counter, rb, sizeof rb);
  lg("SubmitFlip calls=%llu", (unsigned long long)pb[0]);
  lg("RegisterBuffers calls=%llu handle=%llu start=%llu ptr=%#llx num=%llu",
     (unsigned long long)rb[0], (unsigned long long)rb[1], (unsigned long long)rb[2],
     (unsigned long long)rb[3], (unsigned long long)rb[4]);
  lg("registered buffers: %#llx %#llx %#llx %#llx",
     (unsigned long long)rb[6], (unsigned long long)rb[7],
     (unsigned long long)rb[8], (unsigned long long)rb[9]);

  restore_hook(h.operator->(), flip);
  restore_hook(h.operator->(), plain);
  restore_hook(h.operator->(), regs);
  lg("restored");
  fclose(g_log);
  return 0;
}
