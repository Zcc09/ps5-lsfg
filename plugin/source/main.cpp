/* ps5-lsfg — v18: find the frame surface geometry.
 *
 * The same pixel data is dumped assuming 4K, 1440p and 1080p surfaces; the
 * coherent one is the real geometry.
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

static bool write_ppm(Hijacker *h, uintptr_t base, int w, int hgt, int out_w,
                      const char *path) {
  int step = w / out_w;
  if (step < 1) step = 1;
  const int ow = w / step, oh = hgt / step;
  const size_t row_bytes = (size_t)w * 4;
  unsigned char *row = (unsigned char *)malloc(row_bytes);
  unsigned char *out = (unsigned char *)malloc((size_t)ow * oh * 3);
  if (!row || !out) { free(row); free(out); return false; }

  uint64_t sum = 0;
  long lit = 0;
  int first_lit_row = -1, last_lit_row = -1;
  for (int y = 0; y < oh; y++) {
    if (!h->read(base + (uintptr_t)(y * step) * row_bytes, row, row_bytes)) {
      free(row); free(out); return false;
    }
    long row_lit = 0;
    for (int x = 0; x < ow; x++) {
      const unsigned char *p = row + (size_t)x * step * 4;
      unsigned char *q = out + ((size_t)y * ow + x) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
      sum += p[0] + p[1] + p[2];
      if (p[0] | p[1] | p[2]) { lit++; row_lit++; }
    }
    if (row_lit) { if (first_lit_row < 0) first_lit_row = y; last_lit_row = y; }
  }

  FILE *f = fopen(path, "wb");
  if (!f) { free(row); free(out); return false; }
  fprintf(f, "P6\n%d %d\n255\n", ow, oh);
  fwrite(out, 1, (size_t)ow * oh * 3, f);
  fclose(f);

  lg("%s: %dx%d sum=%llu lit=%.1f%% rows %d..%d", path, ow, oh,
     (unsigned long long)sum, 100.0 * lit / (ow * oh), first_lit_row, last_lit_row);
  free(row); free(out);
  return true;
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/geometry.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v18 geometry probe");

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

  const uintptr_t buf0 = 0x294800000ull;
  write_ppm(h.operator->(), buf0, 3840, 2160, 640, "/data/ps5-lsfg/g4k.ppm");
  write_ppm(h.operator->(), buf0, 2560, 1440, 640, "/data/ps5-lsfg/g1440.ppm");
  write_ppm(h.operator->(), buf0, 1920, 1080, 640, "/data/ps5-lsfg/g1080.ppm");

  lg("done");
  fclose(g_log);
  return 0;
}
