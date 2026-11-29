/* ps5-lsfg — v2: attach to a running title and list its modules.
 *
 * Read-only. Proves the attach path (lo libhijacker) before anything hooks.
 * Writes /data/ps5-lsfg/game.log.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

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
  if (!g_log) return;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;

  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/game.log", "w");
  if (!g_log) return 1;

  lg("ps5-lsfg v2 attach test");
  lg("kernel_base=%#llx pid=%d", (unsigned long long)kernel_base, getpid());

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  lg("running big app id=%d", appid);
  if (appid >= 0 && sceSystemServiceGetAppTitleId(appid, tid) == 0)
    lg("running title=%s", tid);
  if (!tid[0]) {
    /* No big app; the home UI is always up and presents through VideoOut. */
    strncpy(tid, "NPXS40087", sizeof tid - 1);
    lg("no big app; falling back to SceShellUI");
  }

  int pid = -1;
  char found[16] = {0};
  int procs = 0;
  for (auto proc : getAllProcs()) {
    procs++;
    auto ptid = proc->titleId();
    const char *s = ptid.c_str();
    if (!s || !*s) continue;
    if (pid < 0 && tid[0] && strncmp(s, tid, 9) == 0) {
      pid = proc->pid();
      strncpy(found, s, sizeof found - 1);
    }
  }
  lg("scanned %d processes, match pid=%d title=%s", procs, pid, found);

  if (pid < 0) {
    lg("no running title matched; nothing to attach");
    fclose(g_log);
    return 0;
  }

  auto h = Hijacker::getHijacker(pid);
  if (!h) {
    lg("attach FAILED for pid %d", pid);
    fclose(g_log);
    return 0;
  }

  lg("attached pid=%d imagebase=%#llx", h->getPid(), (unsigned long long)h->imagebase());

  int n = 0;
  for (auto lib : h->getLibs()) {
    const char *name = lib->getPath().c_str();
    uintptr_t base = lib->imagebase();
    n++;
    if (name && (strstr(name, "VideoOut") || strstr(name, "Agc") ||
                 strstr(name, "libkernel") || strstr(name, "VideoOutCore")))
      lg("  LIB %-28s base=%#llx", name, (unsigned long long)base);
  }
  lg("module count=%d", n);

  for (auto lib : h->getLibs()) {
    const char *p = lib->getPath().c_str();
    if (!p || !strstr(p, "libSceVideoOut.sprx")) continue;
    lg("VIDEOOUT %s base=%#llx", p, (unsigned long long)lib->imagebase());

    ManagedResolver res;
    int rc = res.add_library_metadata(lib->imagebase(), lib->getMetaDataAddress());
    lg("resolver add_library_metadata rc=%d meta=%#llx", rc,
       (unsigned long long)lib->getMetaDataAddress());

    uintptr_t flip = res.lookup_symbol("sceVideoOutSubmitFlip");
    uintptr_t reg = res.lookup_symbol("sceVideoOutRegisterBuffers");
    uintptr_t eop = res.lookup_symbol("sceVideoOutSubmitEopFlip");
    lg("sceVideoOutSubmitFlip      -> %#llx", (unsigned long long)flip);
    lg("sceVideoOutRegisterBuffers -> %#llx", (unsigned long long)reg);
    lg("sceVideoOutSubmitEopFlip   -> %#llx", (unsigned long long)eop);
    if (!flip) {
      uintptr_t k = h->getLibKernelBase();
      lg("kernel base %#llx for reference", (unsigned long long)k);
    }

    uint8_t buf[32] = {0};
    if (flip && h->read(flip, buf, sizeof buf)) {
      lg("flip prologue:");
      for (int i = 0; i < 32; i += 16) {
        char hex[3 * 16 + 1] = {0};
        for (int j = 0; j < 16; j++)
          snprintf(hex + j * 3, 4, "%02x ", buf[i + j]);
        lg("  %s", hex);
      }
    } else {
      lg("flip prologue unreadable");
    }
  }

  lg("done");
  fclose(g_log);
  return 0;
}
