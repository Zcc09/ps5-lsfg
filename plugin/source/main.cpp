/* ps5-lsfg — v16: capture the RegisterBuffers2 descriptors at call time.
 *
 * sceVideoOutRegisterBuffers2(handle, start, ?, attr, count, ?) is what the
 * title uses. The buffer addresses live inside the structs at rcx and r9, so
 * the trampoline copies 64 bytes of each while the call is in flight, and the
 * payload dumps them afterwards.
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

struct Emit {
  uint8_t *p;
  void b(uint8_t v) { *p++ = v; }
  void u64(uint64_t v) { memcpy(p, &v, 8); p += 8; }
  void movabs_rax(uint64_t v) { b(0x48); b(0xB8); u64(v); }
  void movabs_rbx(uint64_t v) { b(0x48); b(0xBB); u64(v); }
  void store_rax(int d, int which) {
    if (which == 8) { b(0x4C); b(0x89); b(0x40); b((uint8_t)d); return; }
    if (which == 9) { b(0x4C); b(0x89); b(0x48); b((uint8_t)d); return; }
    static const uint8_t r[4] = {0x78, 0x70, 0x50, 0x48};
    b(0x48); b(0x89); b(r[which]); b((uint8_t)d);
  }
  /* copy n qwords from [src_reg] into counter+base, guarded by a null test */
  void copy_qwords(int src_reg, int base, int n) {
    if (src_reg == 3) { b(0x4D); b(0x85); b(0xC9); }          /* test r9, r9  */
    else              { b(0x48); b(0x85); b(src_reg == 1 ? 0xC9 : 0xD2); }
    b(0x74); b((uint8_t)(n * 8 + 10));                 /* jz over the block      */
    movabs_rbx(0);                                     /* patched below          */
    for (int i = 0; i < n; i++) {
      if (src_reg == 1)      { b(0x48); b(0x8B); b(0x41); b((uint8_t)(i * 8)); }
      else if (src_reg == 2) { b(0x48); b(0x8B); b(0x42); b((uint8_t)(i * 8)); }
      else                   { b(0x49); b(0x8B); b(0x41); b((uint8_t)(i * 8)); }
      b(0x48); b(0x89); b(0x43); b((uint8_t)(base + i * 8));
    }
  }
};

struct Hook {
  const char *name;
  uintptr_t fn = 0, tramp = 0, counter = 0;
  uint8_t orig[12] = {0};
  bool installed = false;
  uint64_t last = 0;
};

static bool install_hook(Hijacker *h, Hook &k) {
  if (!k.fn) return false;
  if (!h->read(k.fn, k.orig, sizeof k.orig)) return false;
  k.counter = h->getDataAllocator().allocate(0x300);
  if (!k.counter) return false;
  uint64_t zero[32] = {0};
  if (!h->write(k.counter, zero, sizeof zero)) return false;
  k.tramp = h->getTextAllocator().allocate(0x200);
  if (!k.tramp) return false;

  uint8_t stub[256];
  Emit e{stub};
  e.b(0x9C);
  e.b(0x50); e.b(0x51); e.b(0x52); e.b(0x53);
  e.b(0x55); e.b(0x56); e.b(0x57);
  e.b(0x41); e.b(0x50); e.b(0x41); e.b(0x51);
  e.b(0x41); e.b(0x52); e.b(0x41); e.b(0x53);
  e.b(0x41); e.b(0x54); e.b(0x41); e.b(0x55);
  e.b(0x41); e.b(0x56); e.b(0x41); e.b(0x57);
  e.movabs_rax(k.counter);
  e.b(0xF0); e.b(0x48); e.b(0xFF); e.b(0x00);
  e.store_rax(8, 0); e.store_rax(16, 1); e.store_rax(24, 2);
  e.store_rax(32, 3); e.store_rax(40, 8); e.store_rax(48, 9);

  /* rcx block: 64 bytes at counter+64 ; r9 block: 64 bytes at counter+128 */
  size_t rcx_patch = (size_t)(e.p - stub) + 7;   /* test(3)+jz(2)+opcode(2) */
  e.copy_qwords(1, 64, 8);
  size_t r9_patch = (size_t)(e.p - stub) + 7;
  e.copy_qwords(3, 128, 8);

  e.b(0x41); e.b(0x5F); e.b(0x41); e.b(0x5E);
  e.b(0x41); e.b(0x5D); e.b(0x41); e.b(0x5C);
  e.b(0x41); e.b(0x5B); e.b(0x41); e.b(0x5A);
  e.b(0x41); e.b(0x59); e.b(0x41); e.b(0x58);
  e.b(0x5F); e.b(0x5E); e.b(0x5D); e.b(0x5B);
  e.b(0x5A); e.b(0x59); e.b(0x58);
  e.b(0x9D);
  memcpy(e.p, k.orig, sizeof k.orig); e.p += sizeof k.orig;
  e.movabs_rax(k.fn + sizeof k.orig);
  e.b(0xFF); e.b(0xE0);
  size_t len = (size_t)(e.p - stub);

  uint64_t ctr = k.counter;
  memcpy(stub + rcx_patch, &ctr, 8);
  memcpy(stub + r9_patch, &ctr, 8);

  if (!h->write(k.tramp, stub, len)) return false;

  uint8_t patch[12];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &k.tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  if (!h->write(k.fn, patch, sizeof patch)) return false;
  k.installed = true;
  lg("hooked %-34s %#llx", k.name, (unsigned long long)k.fn);
  return true;
}

static void restore_hook(Hijacker *h, Hook &k) {
  if (k.installed && h->write(k.fn, k.orig, sizeof k.orig)) k.installed = false;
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

static void dumpq(const char *label, const uint64_t *v, int n) {
  lg("%s", label);
  for (int i = 0; i < n; i += 4)
    lg("  +%02x: %016llx %016llx %016llx %016llx", i * 8,
       (unsigned long long)v[i], (unsigned long long)v[i + 1],
       (unsigned long long)v[i + 2], (unsigned long long)v[i + 3]);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/buffers2.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v16 RegisterBuffers2 structure capture");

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

  Hook hooks[] = {
      {"sceVideoOutRegisterBuffers2", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutSubmitEopFlip", 0, 0, 0, {0}, false, 0},
  };
  const int NHOOKS = 2;

  UniquePtr<Hijacker> h;
  for (int attempt = 0; attempt < 20000; attempt++) {
    h = Hijacker::getHijacker(pid);
    if (h) {
      bool pending = false;
      for (int i = 0; i < NHOOKS; i++) {
        if (hooks[i].installed) continue;
        if (!hooks[i].fn)
          hooks[i].fn = resolve(h.operator->(), "libSceVideoOut.sprx", hooks[i].name);
        if (hooks[i].fn && !hooks[i].installed) install_hook(h.operator->(), hooks[i]);
        if (!hooks[i].installed) pending = true;
      }
      if (!pending) break;
    }
    usleep(1000);
  }
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  bool dumped = false;
  for (int i = 0; i < 600; i++) {
    usleep(200000);
    uint64_t reg[40] = {0};
    if (!dumped && hooks[0].installed && h->read(hooks[0].counter, reg, sizeof reg) && reg[0]) {
      lg("RegisterBuffers2 calls=%llu rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx r8=%#llx r9=%#llx",
         (unsigned long long)reg[0], (unsigned long long)reg[1], (unsigned long long)reg[2],
         (unsigned long long)reg[3], (unsigned long long)reg[4], (unsigned long long)reg[5],
         (unsigned long long)reg[6]);
      dumpq("rcx struct:", &reg[8], 8);
      dumpq("r9 struct:", &reg[16], 8);
      dumped = true;
    }
    uint64_t fl[6] = {0};
    if (hooks[1].installed && h->read(hooks[1].counter, fl, sizeof fl) && fl[0] != hooks[1].last) {
      hooks[1].last = fl[0];
      lg("EopFlip calls=%llu index=%llu", (unsigned long long)fl[0], (unsigned long long)fl[2]);
    }
  }
  for (int j = 0; j < NHOOKS; j++) restore_hook(h.operator->(), hooks[j]);
  lg("restored");
  fclose(g_log);
  return 0;
}
