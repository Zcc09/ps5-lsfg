/* ps5-lsfg — v26: dump both VideoOut surfaces back to back (consecutive frames). */
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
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

static void dump(Hijacker *h, uintptr_t base, const char *path, size_t total) {
  const size_t chunk = 64 * 1024;
  unsigned char *buf = (unsigned char *)malloc(chunk);
  FILE *f = fopen(path, "wb");
  if (!buf || !f) { lg("%s setup failed", path); free(buf); return; }
  size_t done = 0;
  while (done < total) {
    size_t n = total - done < chunk ? total - done : chunk;
    if (!h->read(base + done, buf, n)) { lg("%s read fail at %zu", path, done); break; }
    fwrite(buf, 1, n, f);
    done += n;
  }
  fclose(f); free(buf);
  lg("%s %zu bytes", path, done);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/dual.log", "w");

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

  const uintptr_t b0 = 0x1055c20000ull;
  const uintptr_t b1 = 0x1057c00000ull;
  const size_t total = 33423360ull;   /* 3840 x 2176 x 4 */
  dump(h.operator->(), b0, "/data/ps5-lsfg/fa.bin", total);
  dump(h.operator->(), b1, "/data/ps5-lsfg/fb.bin", total);
  fclose(g_log);
  return 0;
}
