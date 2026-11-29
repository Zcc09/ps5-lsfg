/* ps5-lsfg — v15: capture every buffer-registration API at launch.
 *
 * Hooks RegisterBuffers / RegisterBuffers2 / AddBuffer / AddBufferAttributeOption
 * plus the two flip calls, each with register capture and a 4-pointer copy, then
 * reports which one the title actually uses and what it passes.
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
  void load_rdx(int d) { b(0x48); b(0x8B); b(0x42); b((uint8_t)d); }
  void store_rbx(int d) { b(0x48); b(0x89); b(0x43); b((uint8_t)d); }
  void store_rax(int d, int which) {
    if (which == 8) { b(0x4C); b(0x89); b(0x40); b((uint8_t)d); return; }
    if (which == 9) { b(0x4C); b(0x89); b(0x48); b((uint8_t)d); return; }
    static const uint8_t r[4] = {0x78, 0x70, 0x50, 0x48};
    b(0x48); b(0x89); b(r[which]); b((uint8_t)d);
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
  k.counter = h->getDataAllocator().allocate(0x80);
  if (!k.counter) return false;
  uint64_t zero[16] = {0};
  if (!h->write(k.counter, zero, sizeof zero)) return false;
  k.tramp = h->getTextAllocator().allocate(0x100);
  if (!k.tramp) return false;

  uint8_t stub[192];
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
  /* copy 4 pointers from rdx when rdx is non-null */
  e.b(0x48); e.b(0x85); e.b(0xD2);
  e.b(0x74); e.b(0x20);
  e.movabs_rbx(k.counter);
  for (int i = 0; i < 4; i++) { e.load_rdx(i * 8); e.store_rbx(56 + i * 8); }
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

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/buffers.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v15 buffer API capture");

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
      {"sceVideoOutRegisterBuffers", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutRegisterBuffers2", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutAddBuffer", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutAddBufferAttributeOption", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutSubmitEopFlip", 0, 0, 0, {0}, false, 0},
      {"sceVideoOutSubmitFlip", 0, 0, 0, {0}, false, 0},
  };
  const int NHOOKS = 6;

  UniquePtr<Hijacker> h;
  for (int attempt = 0; attempt < 20000; attempt++) {
    h = Hijacker::getHijacker(pid);
    if (h) {
      bool pending = false;
      for (int i = 0; i < NHOOKS; i++) {
        if (hooks[i].installed) continue;
        if (!hooks[i].fn) hooks[i].fn = resolve(h.operator->(), "libSceVideoOut.sprx", hooks[i].name);
        if (hooks[i].fn && !hooks[i].installed) install_hook(h.operator->(), hooks[i]);
        if (!hooks[i].installed) pending = true;
      }
      if (!pending) break;
    }
    usleep(1000);
  }
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  lg("sampling 120 s");
  for (int i = 0; i < 600; i++) {
    usleep(200000);
    for (int j = 0; j < NHOOKS; j++) {
      if (!hooks[j].installed) continue;
      uint64_t blk[12] = {0};
      if (!h->read(hooks[j].counter, blk, sizeof blk)) continue;
      if (blk[0] == hooks[j].last) continue;
      hooks[j].last = blk[0];
      lg("%-34s calls=%-4llu rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx r8=%#llx r9=%#llx",
         hooks[j].name, (unsigned long long)blk[0], (unsigned long long)blk[1],
         (unsigned long long)blk[2], (unsigned long long)blk[3], (unsigned long long)blk[4],
         (unsigned long long)blk[5], (unsigned long long)blk[6]);
      if (blk[7] || blk[8] || blk[9] || blk[10])
        lg("    copied: %#llx %#llx %#llx %#llx", (unsigned long long)blk[7],
           (unsigned long long)blk[8], (unsigned long long)blk[9], (unsigned long long)blk[10]);
    }
  }
  for (int j = 0; j < NHOOKS; j++) restore_hook(h.operator->(), hooks[j]);
  lg("restored");
  fclose(g_log);
  return 0;
}
