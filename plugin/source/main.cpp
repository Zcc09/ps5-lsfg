/* ps5-lsfg — v22: arm on a title, catch its buffer registration, then read a frame.
 *
 * Waits for a big app, attaches as early as possible, hooks both registration
 * APIs and the flip call. When a registration is seen the frame addresses are
 * recorded; a 1920x1080 PPM is dumped from the first one afterwards.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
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
  k.counter = h->getDataAllocator().allocate(0x100);
  if (!k.counter) return false;
  uint64_t zero[32] = {0};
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
  /* copy 4 qwords from rdx and 4 from rcx when non-null */
  auto copy4 = [&](int src, int base) {
    if (src == 2) { e.b(0x48); e.b(0x85); e.b(0xD2); }
    else          { e.b(0x48); e.b(0x85); e.b(0xC9); }
    e.b(0x74); e.b(0x2A);                        /* jz past movabs(10)+4*8 */
    e.movabs_rbx(k.counter);
    for (int i = 0; i < 4; i++) {
      if (src == 2) { e.b(0x48); e.b(0x8B); e.b(0x42); }
      else          { e.b(0x48); e.b(0x8B); e.b(0x41); }
      e.b((uint8_t)(i * 8));
      e.b(0x48); e.b(0x89); e.b(0x43); e.b((uint8_t)(base + i * 8));
    }
  };
  copy4(2, 56);
  copy4(1, 88);
  e.b(0x41); e.b(0x5F); e.b(0x41); e.b(0x5E);
  e.b(0x41); e.b(0x5D); e.b(0x41); e.b(0x5C);
  e.b(0x41); e.b(0x5B); e.b(0x41); e.b(0x5A);
  e.b(0x41); e.b(0x59); e.b(0x41); e.b(0x58);
  e.b(0x5F); e.b(0x5E); e.b(0x5D); e.b(0x5B);
  e.b(0x5A); e.b(0x59); e.b(0x58);
  e.b(0x9D);
  memcpy(e.p, k.orig, 12); e.p += 12;
  e.movabs_rax(k.fn + 12);
  e.b(0xFF); e.b(0xE0);
  size_t len = (size_t)(e.p - stub);
  if (!h->write(k.tramp, stub, len)) return false;

  uint8_t patch[12];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &k.tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  if (!h->write(k.fn, patch, 12)) return false;
  k.installed = true;
  lg("hooked %-30s %#llx", k.name, (unsigned long long)k.fn);
  return true;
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

static void dump_ppm(Hijacker *h, uintptr_t base, int w, int hgt, int step, const char *path) {
  int ow = w / step, oh = hgt / step;
  unsigned char *row = (unsigned char *)malloc((size_t)w * 4);
  unsigned char *out = (unsigned char *)malloc((size_t)ow * oh * 3);
  if (!row || !out) { free(row); free(out); return; }
  for (int y = 0; y < oh; y++) {
    if (!h->read(base + (uintptr_t)(y * step) * w * 4, row, (size_t)w * 4)) break;
    for (int x = 0; x < ow; x++) {
      const unsigned char *p = row + (size_t)x * step * 4;
      unsigned char *q = out + ((size_t)y * ow + x) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
    }
  }
  FILE *f = fopen(path, "wb");
  if (f) {
    fprintf(f, "P6\n%d %d\n255\n", ow, oh);
    fwrite(out, 1, (size_t)ow * oh * 3, f);
    fclose(f);
    lg("wrote %s", path);
  }
  free(row); free(out);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/gta.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v22 arm");

  int pid = -1;
  char tid[16] = {0};
  for (int t = 0; t < 9000 && pid < 0; t++) {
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

  Hook reg1{"sceVideoOutRegisterBuffers"}, reg2{"sceVideoOutRegisterBuffers2"},
       flip{"sceVideoOutSubmitEopFlip"};
  Hook *all[] = {&reg1, &reg2, &flip};

  UniquePtr<Hijacker> h;
  for (int attempt = 0; attempt < 30000; attempt++) {
    h = Hijacker::getHijacker(pid);
    if (h) {
      bool pending = false;
      for (Hook *k : all) {
        if (k->installed) continue;
        if (!k->fn) k->fn = resolve(h.operator->(), "libSceVideoOut.sprx", k->name);
        if (k->fn && !k->installed) install_hook(h.operator->(), *k);
        if (!k->installed) pending = true;
      }
      if (!pending) break;
    }
    usleep(1000);
  }
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  uintptr_t buf0 = 0, buf1 = 0;
  for (int i = 0; i < 600; i++) {
    usleep(200000);
    for (Hook *k : all) {
      uint64_t blk[16] = {0};
      if (!k->installed || !h->read(k->counter, blk, sizeof blk)) continue;
      if (blk[0] == k->last) continue;
      k->last = blk[0];
      lg("%-30s calls=%-3llu rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx r8=%#llx",
         k->name, (unsigned long long)blk[0], (unsigned long long)blk[1],
         (unsigned long long)blk[2], (unsigned long long)blk[3],
         (unsigned long long)blk[4], (unsigned long long)blk[5]);
      if (k == &reg1 || k == &reg2) {
        uint64_t p0 = blk[7], p1 = blk[8];      /* copied from rdx */
        if (!p0) { p0 = blk[11]; p1 = blk[12]; } /* copied from rcx */
        lg("   buffers %#llx %#llx", (unsigned long long)p0, (unsigned long long)p1);
        if (!buf0 && p0 > 0x100000000ull) { buf0 = p0; buf1 = p1; }
      }
    }
    if (buf0 && i > 20) break;
  }

  if (!buf0) { lg("no registration seen"); fclose(g_log); return 0; }

  lg("dumping frames from %#llx / %#llx", (unsigned long long)buf0, (unsigned long long)buf1);
  dump_ppm(h.operator->(), buf0, 1920, 1080, 3, "/data/ps5-lsfg/g_buf0.ppm");
  if (buf1) dump_ppm(h.operator->(), buf1, 1920, 1080, 3, "/data/ps5-lsfg/g_buf1.ppm");

  for (Hook *k : all) if (k->installed) h->write(k->fn, k->orig, 12);
  lg("restored");
  fclose(g_log);
  return 0;
}
