/* ps5-lsfg — v29: sample both VideoOut buffers, reject flat frames, score both
 * geometries. Everything runs in the payload on the console.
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

static inline int interleave(int x, int y, int bits) {
  int v = 0;
  for (int i = 0; i < bits; i++) {
    v |= ((x >> i) & 1) << (2 * i);
    v |= ((y >> i) & 1) << (2 * i + 1);
  }
  return v;
}

static inline size_t src_offset(int x, int y, int W) {
  int block = (y >> 7) * (W >> 7) + (x >> 7);
  int micro = ((y >> 3) & 15) * 16 + ((x >> 3) & 15);
  int slot = interleave(x & 7, y & 7, 3);
  return ((size_t)block * 256 + (size_t)micro) * 64 + (size_t)slot;
}

static bool read_surface(Hijacker *h, uintptr_t base, size_t total, unsigned char *dst) {
  size_t done = 0;
  const size_t chunk = 64 * 1024;
  while (done < total) {
    size_t n = (total - done) < chunk ? (total - done) : chunk;
    if (!h->read(base + done, dst + done, n)) return false;
    done += n;
  }
  return true;
}

/* mean and variance over a strided sample, cheap and enough to spot a blank */
static void stats(const unsigned char *src, size_t total, double *mean, double *var) {
  double s = 0.0, s2 = 0.0;
  long n = 0;
  for (size_t i = 0; i + 3 < total; i += 4096) {
    double v = (src[i] + src[i + 1] + src[i + 2]) / 3.0;
    s += v; s2 += v * v; n++;
  }
  *mean = n ? s / n : 0.0;
  *var = n ? (s2 / n - (*mean) * (*mean)) : 0.0;
}

static void analyse(const unsigned char *src, int W, int H, int half, const char *tag) {
  int OW = half ? W / 2 : W;
  int OH = half ? H / 2 : H;
  unsigned char *out = (unsigned char *)malloc((size_t)OW * OH * 3);
  if (!out) { lg("%s: oom", tag); return; }

  for (int oy = 0; oy < OH; oy++) {
    int y = half ? oy * 2 : oy;
    for (int ox = 0; ox < OW; ox++) {
      int x = half ? ox * 2 : ox;
      const unsigned char *p = src + src_offset(x, y, W);
      unsigned char *q = out + ((size_t)oy * OW + ox) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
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
  lg("%-6s %dx%d seam=%.2f interior=%.2f ratio=%.2f", tag, W, H, s, i, i > 0.0 ? s / i : 0.0);

  char path[80];
  snprintf(path, sizeof path, "/data/ps5-lsfg/dec_%s.ppm", tag);
  FILE *f = fopen(path, "wb");
  if (f) {
    fprintf(f, "P6\n%d %d\n255\n", OW, OH);
    fwrite(out, 1, (size_t)OW * OH * 3, f);
    fclose(f);
  }
  free(out);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/scan.log", "w");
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

  const size_t total = 33423360ull;             /* 3840 x 2176 x 4 */
  const uintptr_t bases[2] = {0x1055c20000ull, 0x1057c00000ull};
  unsigned char *src = (unsigned char *)malloc(total);
  if (!src) { lg("oom"); fclose(g_log); return 0; }

  for (int i = 0; i < 2; i++) {
    if (!read_surface(h.operator->(), bases[i], total, src)) {
      lg("buffer%d read failed", i);
      continue;
    }
    double mean = 0.0, var = 0.0;
    stats(src, total, &mean, &var);
    lg("buffer%d @%#llx mean=%.1f var=%.1f", i, (unsigned long long)bases[i], mean, var);
    if (var < 25.0) {
      lg("buffer%d flat (blocked scene or unused) - skipping decode", i);
      continue;
    }
    analyse(src, 1920, 1080, 0, i ? "1080p_b" : "1080p");
    analyse(src, 3840, 2176, 1, i ? "4k_b" : "4k");
  }

  free(src);
  fclose(g_log);
  return 0;
}
