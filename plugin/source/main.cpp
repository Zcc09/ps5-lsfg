/* ps5-lsfg — v27: on-console detile. Reads the 4K surface, undoes the AMD
 * 64 KB macro-tile layout (addrlib MicroEq: X0,Y0,X1,Y1,X2,Y2) and writes a
 * 1080p PPM plus a seam-continuity score, all on the console.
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

static int rot3(int x, int y, int b) {       /* interleave Xb,Yb pairs */
  int v = 0;
  for (int i = 0; i < b; i++) {
    v |= ((x >> i) & 1) << (2 * i);
    v |= ((y >> i) & 1) << (2 * i + 1);
  }
  return v;
}

/* micro tile: 8x8 px = 256 B; 16x16 micros per 64 KB block; blocks raster */
static inline size_t src_offset(int x, int y, int W) {
  int mx = x >> 7, my = y >> 7;              /* 128 px macro block */
  int bx = (x >> 3) & 15, by = (y >> 3) & 15;/* micro within block */
  int slot = rot3(x & 7, y & 7, 3);
  int blocks_per_row = W >> 7;
  return ((size_t)(my * blocks_per_row + mx) * 256 + (by * 16 + bx)) * 64 + slot;
}

static void analyse(unsigned char *src, int W, int H, const char *tag) {
  const int OW = W > 1920 ? W / 2 : W, OH = W > 1920 ? H / 2 : H;
  unsigned char *out = (unsigned char *)malloc((size_t)OW * OH * 3);
  if (!out) { lg("%s oom", tag); return; }
  for (int oy = 0; oy < OH; oy++) {
    int y = (W > 1920) ? oy * 2 : oy;
    for (int ox = 0; ox < OW; ox++) {
      int x = (W > 1920) ? ox * 2 : ox;
      size_t o = src_offset(x, y, W);
      const unsigned char *p = src + o;
      unsigned char *q = out + ((size_t)oy * OW + ox) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
    }
  }
  double seam = 0, interior = 0; long sn = 0, in = 0;
  for (int y = 0; y < H; y += 2) {
    for (int x = 2; x < W; x += 2) {
      const unsigned char *a = src + src_offset(x - 2, y, W);
      const unsigned char *b = src + src_offset(x, y, W);
      double d = (abs((int)a[0] - b[0]) + abs((int)a[1] - b[1]) + abs((int)a[2] - b[2])) / 3.0;
      if ((x & 7) == 0) { seam += d; sn++; } else { interior += d; in++; }
    }
  }
  lg("%s %dx%d seam=%.2f interior=%.2f ratio=%.2f", tag, W, H,
     seam / (sn ? sn : 1), interior / (in ? in : 1),
     (interior > 0 && in) ? (seam / sn) / (interior / in) : 0.0);
  char path[64]; snprintf(path, sizeof path, "/data/ps5-lsfg/dec_%s.ppm", tag);
  FILE *f = fopen(path, "wb");
  if (f) { fprintf(f, "P6
%d %d
255
", OW, OH); fwrite(out, 1, (size_t)OW * OH * 3, f); fclose(f); lg("wrote %s", path); }
  free(out);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/decode.log", "w");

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

  const size_t total = 33423360ull;
  unsigned char *src = (unsigned char *)malloc(total);
  if (!src) { lg("oom"); fclose(g_log); return 0; }

  const uintptr_t base = 0x1055c20000ull;
  const size_t chunk = 64 * 1024;
  size_t done = 0;
  while (done < total) {
    size_t n = total - done < chunk ? total - done : chunk;
    if (!h->read(base + done, src + done, n)) { lg("read fail %zu", done); break; }
    done += n;
  }
  lg("read %zu bytes", done);

  analyse(src, 1920, 1080, "1080p");
  analyse(src, 3840, 2176, "4k");
  free(out); free(src);
  fclose(g_log);
  return 0;
}
