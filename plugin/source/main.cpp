/* ps5-lsfg — v17: read the title's frame buffers.
 *
 * The two surfaces found in the RegisterBuffers2 descriptor
 * (0x294800000 / 0x296800000, 3840x2160 BGRA, 32 MB apart) are read row by row
 * and written out as downscaled PPM files, so the frames can be inspected.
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

/* Read a w*h BGRA surface, downsample by `step` into a PPM (RGB). */
static bool write_ppm(Hijacker *h, uintptr_t base, int w, int hgt, int step, const char *path) {
  const int ow = w / step, oh = hgt / step;
  const size_t row_bytes = (size_t)w * 4;
  unsigned char *row = (unsigned char *)malloc(row_bytes);
  unsigned char *out = (unsigned char *)malloc((size_t)ow * oh * 3);
  if (!row || !out) { free(row); free(out); return false; }

  uint64_t sum = 0;
  int nonzero = 0;
  for (int y = 0; y < oh; y++) {
    uintptr_t src = base + (uintptr_t)(y * step) * row_bytes;
    if (!h->read(src, row, row_bytes)) { free(row); free(out); return false; }
    for (int x = 0; x < ow; x++) {
      const unsigned char *p = row + (size_t)x * step * 4;
      unsigned char *q = out + ((size_t)y * ow + x) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];   /* BGRA -> RGB */
      sum += p[0] + p[1] + p[2];
      if (p[0] | p[1] | p[2]) nonzero++;
    }
  }

  FILE *f = fopen(path, "wb");
  if (!f) { free(row); free(out); return false; }
  fprintf(f, "P6\n%d %d\n255\n", ow, oh);
  fwrite(out, 1, (size_t)ow * oh * 3, f);
  fclose(f);

  lg("%s: %dx%d sum=%llu lit=%.1f%%", path, ow, oh,
     (unsigned long long)sum, 100.0 * nonzero / (ow * oh));
  free(row);
  free(out);
  return true;
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/frame.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v17 frame read");

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  int pid = -1;
  for (auto proc : getAllProcs()) {
    auto ptid = proc->titleId(); const char *s = ptid.c_str();
    if (s && *s && tid[0] && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
  }
  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }

  auto h = Hijacker::getHijacker(pid);
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  /* The two surfaces from the RegisterBuffers2 descriptor. */
  const uintptr_t buf0 = 0x294800000ull;
  const uintptr_t buf1 = 0x296800000ull;
  const int W = 3840, H = 2160;

  write_ppm(h.operator->(), buf0, W, H, 12, "/data/ps5-lsfg/frame0.ppm");
  write_ppm(h.operator->(), buf1, W, H, 12, "/data/ps5-lsfg/frame1.ppm");

  lg("done");
  fclose(g_log);
  return 0;
}
