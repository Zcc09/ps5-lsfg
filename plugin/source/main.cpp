/* ps5-lsfg — v11: dump the real export tables of the graphics libraries.
 *
 * The PRXes keep symbol names, so the resolver's symtab/strtab can be walked
 * directly. This prints every VideoOut entry and the Agc entries that mention
 * flip/submit, which settles which API a PS5 title actually calls.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/payload.h>
#include <ps5/kernel.h>

#include "hijacker.hpp"
#include "nid_resolver/resolver.h"

extern "C" {
uint64_t kernel_base = 0;

int sceSystemServiceGetAppIdOfRunningBigApp(void);
int sceSystemServiceGetAppTitleId(int app_id, char *title_id);
}

static FILE *g_log;

static void lg(const char *fmt, ...) {
  if (!g_log) return;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

static void dump(Hijacker *h, const char *libneedle, const char *filter, int limit) {
  for (auto lib : h->getLibs()) {
    const char *p = lib->getPath().c_str();
    if (!p || !strstr(p, libneedle)) continue;
    auto *m = lib->getMetaData();
    if (!m) { lg("%s: no metadata", p); return; }
    size_t count = m->symtabSize() / sizeof(Elf64_Sym);
    size_t ssz = m->strtabSize();
    lg("== %s base=%#llx symbols=%zu strtab=%zu", p,
       (unsigned long long)lib->imagebase(), count, ssz);
    if (count == 0 || count > 20000 || ssz == 0 || ssz > (2u << 20)) {
      lg("   implausible sizes, skip");
      return;
    }
    Elf64_Sym *syms = (Elf64_Sym *)malloc(count * sizeof(Elf64_Sym));
    char *str = (char *)malloc(ssz);
    if (!syms || !str) { lg("   oom"); free(syms); free(str); return; }
    if (kernel_copyout(m->symtab(), syms, count * sizeof(Elf64_Sym)) < 0 ||
        kernel_copyout(m->strtab(), str, ssz) < 0) {
      lg("   kernel_copyout failed");
      free(syms); free(str);
      return;
    }
    int shown = 0;
    for (size_t i = 0; i < count && shown < limit; i++) {
      if (syms[i].st_name >= ssz) continue;
      const char *nm = str + syms[i].st_name;
      if (!*nm) continue;
      if (filter && !strstr(nm, filter)) continue;
      lg("   %#llx %s", (unsigned long long)(lib->imagebase() + syms[i].st_value), nm);
      shown++;
    }
    free(syms);
    free(str);
    return;
  }
  lg("== %s: library not found", libneedle);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;

  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/symbols.log", "w");
  if (!g_log) return 1;
  lg("ps5-lsfg v11 symbol dump");

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  if (!tid[0]) strncpy(tid, "NPXS40087", sizeof tid - 1);

  int pid = -1;
  for (auto proc : getAllProcs()) {
    auto ptid = proc->titleId();
    const char *s = ptid.c_str();
    if (s && *s && strncmp(s, tid, 9) == 0) { pid = proc->pid(); break; }
  }
  lg("title=%s pid=%d", tid, pid);
  if (pid < 0) { fclose(g_log); return 0; }

  auto h = Hijacker::getHijacker(pid);
  if (!h) { lg("attach failed"); fclose(g_log); return 0; }

  dump(h.operator->(), "libSceVideoOut.sprx", nullptr, 220);
  dump(h.operator->(), "libSceAgc.sprx", "Flip", 80);
  dump(h.operator->(), "libSceAgc.sprx", "Submit", 80);
  dump(h.operator->(), "libSceGnmDriver.sprx", nullptr, 120);

  lg("done");
  fclose(g_log);
  return 0;
}
