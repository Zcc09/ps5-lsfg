/* ps5-lsfg — v28: on-console detile, both geometries.
 *
 * Reads the 4K VideoOut surface and decodes it twice — as 1920x1080 and as
 * 3840x2176 — scoring each layout by the ratio of 8x8 tile-seam discontinuity
 * to interior discontinuity. The correct geometry shows a ratio near 1.
 * Writes one PPM per geometry, all computed on the console.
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
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

/* addrlib MicroEq for 2D/4BPE: pixel slot = X0,Y0,X1,Y1,X2,Y2 */
static inline int interleave(int x, int y, int bits) {
  int v = 0;
  for (int i = 0; i < bits; i++) {
    v |= ((x >> i) & 1) << (2 * i);
    v |= ((y >> i) & 1) << (2 * i + 1);
  }
  return v;
}

/* 8x8 px micro (256 B) -> 16x16 micros per 64 KB block -> blocks raster */
static inline size_t src_offset(int x, int y, int W) {
  int block = (y >> 7) * (W >> 7) + (x >> 7);
  int micro = ((y >> 3) & 15) * 16 + ((x >> 3) & 15);
  int slot = interleave(x & 7, y & 7, 3);
  return ((size_t)block * 256 + (size_t)micro) * 64 + (size_t)slot;
}

static void analyse(const unsigned char *src, int W, int H, int half, const char *tag) {
  int OW = half ? W / 2 : W;
  int OH = half ? H / 2 : H;
  unsigned char *out = (unsigned char *)malloc((size_t)OW * OH * 3);
  if (!out) {
    lg("%s: oom", tag);
    return;
  }
  for (int oy = 0; oy < OH; oy++) {
    int y = half ? oy * 2 : oy;
    for (int ox = 0; ox < OW; ox++) {
      int x = half ? ox * 2 : ox;
      const unsigned char *p = src + src_offset(x, y, W);
      unsigned char *q = out + ((size_t)oy * OW + ox) * 3;
      q[0] = p[2];
      q[1] = p[1];
      q[2] = p[0];
    }
  }

  double seam = 0.0, interior = 0.0;
  long sn = 0, in = 0;
  for (int y = 0; y < H; y += 2) {
    for (int x = 2; x < W; x += 2) {
      const unsigned char *a = src + src_offset(x - 2, y, W);
      const unsigned char *b = src + src_offset(x, y, W);
      double d = (abs((int)a[0] - b[0]) + abs((int)a[1] - b[1]) + abs((int)a[2] - b[2])) / 3.0;
      if ((x & 7) == 0) { seam += d; sn++; } else { interior += d; in++; }
    }
  }
  double s = sn ? seam / sn : 0.0;
  double i = in ? interior / in : 0.0;
  lg("%s %dx%d seam=%.2f interior=%.2f ratio=%.2f", tag, W, H, s, i, i > 0.0 ? s / i : 0.0);

  char path[80];
  snprintf(path, sizeof path, "/data/ps5-lsfg/dec_%s.ppm", tag);
  FILE *f = fopen(path, "wb");
  if (f) {
    fprintf(f, "P6\n%d %d\n255\n", OW, OH);
    fwrite(out, 1, (size_t)OW * OH * 3, f);
    fclose(f);
    lg("wrote %s", path);
  }
  free(out);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/decode.log", "w");
  if (!g_log) return 1;

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  int pid = -1;
  for (auto proc : getAllProcs()) {
    auto ptid = proc->titleId();
    const char *s = ptid.c_str();
    if (s && *s && tid[0] && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
  }
  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }

  auto h = Hijacker::getHijacker(pid);
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  const size_t total = 33423360ull;   /* 3840 x 2176 x 4 */
  unsigned char *src = (unsigned char *)malloc(total);
  if (!src) { lg("oom"); fclose(g_log); return 0; }

  const uintptr_t base = 0x1055c20000ull;
  size_t done = 0;
  const size_t chunk = 64 * 1024;
  while (done < total) {
    size_t n = (total - done) < chunk ? (total - done) : chunk;
    if (!h->read(base + done, src + done, n)) { lg("read fail at %zu", done); break; }
    done += n;
  }
  lg("read %zu bytes", done);

  analyse(src, 1920, 1080, 0, "1080p");
  analyse(src, 3840, 2176, 1, "4k");

  free(src);
  fclose(g_log);
  return 0;
}
