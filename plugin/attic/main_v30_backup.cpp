/* ps5-lsfg — v30: layout search on the console.
 *
 * Decodes the live surface under a table of tile layouts (micro size, micro
 * order, macro size, macro order) and scores each by total gradient energy:
 * the correct layout is the smoothest. Writes the winner as a PPM.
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

static inline int bits_for(int v) {
  int b = 0;
  while ((1 << b) < v) b++;
  return b;
}

struct Layout {
  int micro;        /* tile edge in pixels: 8 or 16 */
  int micro_morton;
  int block;        /* macro block edge: 64/128/256 */
  int block_morton;
};

static inline size_t offset_for(int x, int y, int W, const Layout &L) {
  int mbits = bits_for(L.micro);
  int bx = x / L.block, by = y / L.block;
  int blocks_per_row = W / L.block;
  int block_index = by * blocks_per_row + bx;
  if (L.block_morton) {
    int bbits = bits_for(blocks_per_row > 0 ? (W / L.block) : 1);
    block_index = interleave(bx, by, bbits);
  }

  int per_block = L.block / L.micro;          /* micros per block edge */
  int mx = (x % L.block) / L.micro;
  int my = (y % L.block) / L.micro;
  int micro_index = my * per_block + mx;
  if (L.micro_morton) micro_index = interleave(mx, my, bits_for(per_block));

  int px = x % L.micro, py = y % L.micro;
  int slot = interleave(px, py, mbits);

  size_t micro_bytes = (size_t)L.micro * L.micro * 4;
  size_t per_block_count = (size_t)per_block * per_block;
  return ((size_t)block_index * per_block_count + micro_index) * micro_bytes + (size_t)slot;
}

static double score(const unsigned char *src, int W, int H, const Layout &L) {
  double total = 0.0;
  long n = 0;
  for (int y = 0; y < H; y += 2) {
    for (int x = 2; x < W; x += 2) {
      const unsigned char *a = src + offset_for(x - 2, y, W, L);
      const unsigned char *b = src + offset_for(x, y, W, L);
      total += (abs((int)a[0] - b[0]) + abs((int)a[1] - b[1]) + abs((int)a[2] - b[2])) / 3.0;
      n++;
    }
  }
  return n ? total / n : 0.0;
}

static void write_ppm(const unsigned char *src, int W, int H, const Layout &L, const char *path) {
  int OW = W / 2, OH = H / 2;
  unsigned char *out = (unsigned char *)malloc((size_t)OW * OH * 3);
  if (!out) return;
  for (int oy = 0; oy < OH; oy++) {
    int y = oy * 2;
    for (int ox = 0; ox < OW; ox++) {
      int x = ox * 2;
      const unsigned char *p = src + offset_for(x, y, W, L);
      unsigned char *q = out + ((size_t)oy * OW + ox) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
    }
  }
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
  g_log = fopen("/data/ps5-lsfg/search.log", "w");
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

  const int W = 1920, H = 1080;
  const size_t total = 33423360ull;
  unsigned char *src = (unsigned char *)malloc(total);
  if (!src) { lg("oom"); fclose(g_log); return 0; }

  size_t done = 0;
  const size_t chunk = 64 * 1024;
  while (done < total) {
    size_t n = (total - done) < chunk ? (total - done) : chunk;
    if (!h->read(0x1055c20000ull + done, src + done, n)) { lg("read fail %zu", done); break; }
    done += n;
  }
  lg("read %zu bytes", done);

  Layout cands[] = {
    {8,  0, 128, 0}, {8,  1, 128, 0}, {8,  0, 128, 1}, {8,  1, 128, 1},
    {16, 0, 128, 0}, {16, 1, 128, 0}, {8,  0,  64, 0}, {8,  0, 256, 0},
    {16, 0, 256, 0}, {8,  1, 256, 0},
  };
  double best = 1e9;
  int best_i = -1;
  for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
    double s = score(src, W, H, cands[i]);
    lg("micro=%d/%s block=%d/%s score=%.3f", cands[i].micro,
       cands[i].micro_morton ? "z" : "r", cands[i].block,
       cands[i].block_morton ? "z" : "r", s);
    if (s < best) { best = s; best_i = (int)i; }
  }
  lg("best index=%d score=%.3f", best_i, best);
  if (best_i >= 0) {
    write_ppm(src, W, H, cands[best_i], "/data/ps5-lsfg/best.ppm");
    lg("wrote best.ppm");
  }

  free(src);
  fclose(g_log);
  return 0;
}
