/* ps5-lsfg — v19: 1:1 patch dump to expose the surface layout.
 *
 * Reads 128x128 pixels without scaling from three places in the surface. A
 * tiled layout shows up as block structure; a linear one as zoomed UI.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>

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

static void patch(Hijacker *h, uintptr_t base, int pitch_px, int x0, int y0,
                  int w, int hgt, const char *path) {
  unsigned char *out = (unsigned char *)malloc((size_t)w * hgt * 3);
  unsigned char *row = (unsigned char *)malloc((size_t)w * 4);
  if (!out || !row) { free(out); free(row); return; }
  for (int y = 0; y < hgt; y++) {
    uintptr_t src = base + (uintptr_t)(y0 + y) * pitch_px * 4 + (uintptr_t)x0 * 4;
    if (!h->read(src, row, (size_t)w * 4)) { free(out); free(row); return; }
    for (int x = 0; x < w; x++) {
      const unsigned char *p = row + (size_t)x * 4;
      unsigned char *q = out + ((size_t)y * w + x) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
    }
  }
  FILE *f = fopen(path, "wb");
  if (f) {
    fprintf(f, "P6\n%d %d\n255\n", w, hgt);
    fwrite(out, 1, (size_t)w * hgt * 3, f);
    fclose(f);
    lg("wrote %s (%d,%d)", path, x0, y0);
  }
  free(out); free(row);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/patch.log", "w");
  if (!g_log) return 1;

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
  patch(h.operator->(), buf0, 1920, 0, 0, 128, 128, "/data/ps5-lsfg/p_tl.ppm");
  patch(h.operator->(), buf0, 1920, 960, 540, 128, 128, "/data/ps5-lsfg/p_c.ppm");
  patch(h.operator->(), buf0, 1920, 0, 0, 256, 64, "/data/ps5-lsfg/p_row.ppm");
  lg("done");
  fclose(g_log);
  return 0;
}
