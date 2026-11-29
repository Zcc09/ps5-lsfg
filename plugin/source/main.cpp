/* ps5-lsfg — v23: dump GTA VI surfaces at known addresses. */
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

static void dump(Hijacker *h, uintptr_t base, int w, int hgt, int step, const char *path) {
  int ow = w / step, oh = hgt / step;
  unsigned char *row = (unsigned char *)malloc((size_t)w * 4);
  unsigned char *out = (unsigned char *)malloc((size_t)ow * oh * 3);
  if (!row || !out) { free(row); free(out); return; }
  long lit = 0;
  for (int y = 0; y < oh; y++) {
    if (!h->read(base + (uintptr_t)(y * step) * w * 4, row, (size_t)w * 4)) { lg("%s read fail y=%d", path, y); break; }
    for (int x = 0; x < ow; x++) {
      const unsigned char *p = row + (size_t)x * step * 4;
      unsigned char *q = out + ((size_t)y * ow + x) * 3;
      q[0] = p[2]; q[1] = p[1]; q[2] = p[0];
      if (p[0] | p[1] | p[2]) lit++;
    }
  }
  FILE *f = fopen(path, "wb");
  if (f) { fprintf(f, "P6\n%d %d\n255\n", ow, oh); fwrite(out, 1, (size_t)ow * oh * 3, f); fclose(f); }
  lg("%s lit=%.1f%%", path, 100.0 * lit / (ow * oh));
  free(row); free(out);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/g23.log", "w");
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
  dump(h.operator->(), 0x1055c20000ull, 1920, 1080, 3, "/data/ps5-lsfg/g0.ppm");
  dump(h.operator->(), 0x1057c20000ull, 1920, 1080, 3, "/data/ps5-lsfg/g1.ppm");
  fclose(g_log);
  return 0;
}
