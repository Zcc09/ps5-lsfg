/* ps5-lsfg — v6: hook self-test + present-path census.
 *
 * 1) Self-test: hook nanosleep in this very process, call it, confirm the
 *    trampoline counts. Proves the hook machinery before trusting a zero.
 * 2) Census: hook every plausible present call in the running title and see
 *    which one it actually uses.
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
  void movabs(uint64_t v) { b(0x48); b(0xB8); u64(v); }
};

struct Hook {
  uintptr_t fn = 0, tramp = 0, counter = 0;
  uint8_t orig[12] = {0};
  bool installed = false;
};

static bool install_hook(Hijacker *h, Hook &k, uintptr_t fn, const char *name) {
  if (!fn) return false;
  k.fn = fn;
  if (!h->read(fn, k.orig, sizeof k.orig)) return false;

  k.counter = h->getDataAllocator().allocate(0x40);
  if (!k.counter) return false;
  uint64_t zero = 0;
  if (!h->write(k.counter, zero)) return false;

  k.tramp = h->getTextAllocator().allocate(0x100);
  if (!k.tramp) return false;

  uint8_t stub[128];
  Emit e{stub};
  e.b(0x9C);
  e.b(0x50); e.b(0x51); e.b(0x52); e.b(0x53);
  e.b(0x55); e.b(0x56); e.b(0x57);
  e.b(0x41); e.b(0x50); e.b(0x41); e.b(0x51);
  e.b(0x41); e.b(0x52); e.b(0x41); e.b(0x53);
  e.b(0x41); e.b(0x54); e.b(0x41); e.b(0x55);
  e.b(0x41); e.b(0x56); e.b(0x41); e.b(0x57);
  e.movabs(k.counter);
  e.b(0xF0); e.b(0x48); e.b(0xFF); e.b(0x00);
  e.b(0x41); e.b(0x5F); e.b(0x41); e.b(0x5E);
  e.b(0x41); e.b(0x5D); e.b(0x41); e.b(0x5C);
  e.b(0x41); e.b(0x5B); e.b(0x41); e.b(0x5A);
  e.b(0x41); e.b(0x59); e.b(0x41); e.b(0x58);
  e.b(0x5F); e.b(0x5E); e.b(0x5D); e.b(0x5B);
  e.b(0x5A); e.b(0x59); e.b(0x58);
  e.b(0x9D);
  memcpy(e.p, k.orig, sizeof k.orig); e.p += sizeof k.orig;
  e.movabs(fn + sizeof k.orig);
  e.b(0xFF); e.b(0xE0);
  size_t len = (size_t)(e.p - stub);

  if (!h->write(k.tramp, stub, len)) return false;

  uint8_t patch[12];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &k.tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  if (!h->write(fn, patch, sizeof patch)) return false;

  k.installed = true;
  lg("hooked %s at %#llx (tramp %#llx)", name, (unsigned long long)fn,
     (unsigned long long)k.tramp);
  return true;
}

static void restore_hook(Hijacker *h, Hook &k) {
  if (!k.installed) return;
  if (h->write(k.fn, k.orig, sizeof k.orig)) k.installed = false;
  else lg("RESTORE FAILED at %#llx", (unsigned long long)k.fn);
}

static uint64_t read_counter(Hijacker *h, const Hook &k) {
  uint64_t v = 0;
  if (k.counter) h->read(k.counter, &v, sizeof v);
  return v;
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
  g_log = fopen("/data/ps5-lsfg/census.log", "w");
  if (!g_log) return 1;

  lg("ps5-lsfg v6 census");

  /* ---- 1. self-test on our own process ---- */
  auto self = Hijacker::getHijacker(getpid());
  if (!self) {
    lg("self attach failed");
  } else {
    uintptr_t ns = resolve(self.operator->(), "libkernel", "nanosleep");
    lg("nanosleep=%#llx", (unsigned long long)ns);
    Hook k;
    if (install_hook(self.operator->(), k, ns, "nanosleep")) {
      for (int i = 0; i < 5; i++) usleep(2000);
      lg("self-test calls: %llu (expect >=5)", (unsigned long long)read_counter(self.operator->(), k));
      restore_hook(self.operator->(), k);
      lg("self-test restored");
    }
  }

  /* ---- 2. census in the running title ---- */
  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  if (!tid[0]) strncpy(tid, "NPXS40087", sizeof tid - 1);

  int pid = -1;
  for (auto proc : getAllProcs()) {
    auto ptid = proc->titleId();
    const char *s = ptid.c_str();
    if (s && *s && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
  }
  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }

  auto h = Hijacker::getHijacker(pid);
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  struct Target { const char *lib; const char *sym; Hook k; };
  Target targets[] = {
      {"libSceVideoOut.sprx", "sceVideoOutSubmitFlip", {}},
      {"libSceVideoOut.sprx", "sceVideoOutSubmitEopFlip", {}},
      {"libSceGnmDriver.sprx", "sceGnmSubmitAndFlipCommandBuffers", {}},
      {"libSceGnmDriver.sprx", "sceGnmSubmitCommandBuffers", {}},
      {"libSceAgcDriver.sprx", "sceAgcDriverSubmitCommandBuffers", {}},
      {"libSceAgc.sprx", "sceAgcCbFlip", {}},
  };

  int hooks = 0;
  for (auto &t : targets) {
    uintptr_t fn = resolve(h.operator->(), t.lib, t.sym);
    if (!fn) { lg("%s: not found", t.sym); continue; }
    if (install_hook(h.operator->(), t.k, fn, t.sym)) hooks++;
  }
  lg("active hooks=%d, sampling 3s", hooks);

  sleep(3);

  for (auto &t : targets) {
    if (!t.k.installed) continue;
    lg("%-36s calls=%llu", t.sym, (unsigned long long)read_counter(h.operator->(), t.k));
  }
  for (auto &t : targets) restore_hook(h.operator->(), t.k);
  lg("all restored");

  fclose(g_log);
  return 0;
}
