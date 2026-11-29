/* ps5-lsfg — v20: dump a whole frame surface raw, for offline detiling.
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

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;
  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/raw.log", "w");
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

  const uintptr_t base = 0x294800000ull;
  const size_t total = 1920ull * 1080 * 4;
  const size_t chunk = 64 * 1024;
  unsigned char *buf = (unsigned char *)malloc(chunk);
  if (!buf) { fclose(g_log); return 0; }

  FILE *f = fopen("/data/ps5-lsfg/raw.bin", "wb");
  if (!f) { lg("open raw.bin failed"); fclose(g_log); return 0; }

  size_t done = 0;
  while (done < total) {
    size_t n = total - done < chunk ? total - done : chunk;
    if (!h->read(base + done, buf, n)) { lg("read failed at %zu", done); break; }
    fwrite(buf, 1, n, f);
    done += n;
  }
  fclose(f);
  lg("wrote %zu of %zu bytes", done, total);
  lg("done");
  fclose(g_log);
  free(buf);
  return 0;
}
