/* ps5-lsfg — v14: probe which VideoOut buffer API exists in this firmware. */

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/payload.h>

#include "hijacker.hpp"
#include "nid_resolver/resolver.h"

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
  g_log = fopen("/data/ps5-lsfg/probe.log", "w");
  if (!g_log) return 1;

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  if (!tid[0]) strncpy(tid, "NPXS40087", sizeof tid - 1);
  int pid = -1;
  for (auto proc : getAllProcs()) {
    auto ptid = proc->titleId(); const char *s = ptid.c_str();
    if (s && *s && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
  }
  lg("probe title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }
  auto h = Hijacker::getHijacker(pid);
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  const char *names[] = {
      "sceVideoOutRegisterBuffers",
      "sceVideoOutRegisterBuffers2",
      "sceVideoOutRegisterBuffers3",
      "sceVideoOutAddBuffer",
      "sceVideoOutAddBuffer2",
      "sceVideoOutAddBufferInternal",
      "sceVideoOutAddBufferAttributeOption",
      "sceVideoOutSetBufferAttribute",
      "sceVideoOutGetBufferAttribute",
      "sceVideoOutUnregisterBuffers",
      "sceVideoOutUnregisterBuffers2",
      "sceVideoOutOpen",
      "sceVideoOutClose",
      "sceVideoOutSubmitEopFlip",
      "sceVideoOutSubmitFlip",
      "sceVideoOutGetFlipStatus",
      "sceVideoOutSetFlipRate",
      "sceVideoOutAddFlipEvent",
  };
  for (auto lib : h->getLibs()) {
    const char *p = lib->getPath().c_str();
    if (!p || !strstr(p, "libSceVideoOut.sprx")) continue;
    ManagedResolver res;
    res.add_library_metadata(lib->imagebase(), lib->getMetaDataAddress());
    for (const char *n : names) {
      uintptr_t a = res.lookup_symbol(n);
      lg("%-40s %s%#llx", n, a ? "" : "MISSING ", (unsigned long long)a);
    }
  }
  lg("done");
  fclose(g_log);
  return 0;
}
