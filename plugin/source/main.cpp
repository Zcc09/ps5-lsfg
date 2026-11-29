/* ps5-lsfg — v24: read the RegisterBuffers2 descriptor the game built. */
#include <cstdarg>
#include <cstdio>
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
  g_log = fopen("/data/ps5-lsfg/desc.log", "w");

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

  uint64_t blk[64] = {0};
  if (h->read((uintptr_t)0xe7bee20ull, blk, sizeof blk)) {
    lg("descriptor @0xe7bee20:");
    for (int i = 0; i < 64; i += 4)
      lg("  +%02x: %016llx %016llx %016llx %016llx", i*8,
         (unsigned long long)blk[i], (unsigned long long)blk[i+1],
         (unsigned long long)blk[i+2], (unsigned long long)blk[i+3]);
  } else {
    lg("descriptor unreadable (freed)");
  }
  fclose(g_log);
  return 0;
}
