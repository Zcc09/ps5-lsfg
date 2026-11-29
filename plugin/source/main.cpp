/* ps5-lsfg — v5: temporary present-path hook.
 *
 * Installs a 12-byte absolute jump over sceVideoOutSubmitFlip's prologue into a
 * trampoline that counts calls, then restores the original bytes. Read-only
 * apart from the counter; no GPU work yet.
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

struct Emit {
  uint8_t *p;
  void b(uint8_t v) { *p++ = v; }
  void u64(uint64_t v) { memcpy(p, &v, 8); p += 8; }
  void movabs(int reg_op, uint64_t v) { b(0x48); b(0xB8 + reg_op); u64(v); }
};

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;

  mkdir("/data/ps5-lsfg", 0777);
  g_log = fopen("/data/ps5-lsfg/hook.log", "w");
  if (!g_log) return 1;

  lg("ps5-lsfg v5 flip hook");

  char tid[16] = {0};
  int appid = sceSystemServiceGetAppIdOfRunningBigApp();
  if (appid >= 0) sceSystemServiceGetAppTitleId(appid, tid);
  if (!tid[0]) {
    strncpy(tid, "NPXS40087", sizeof tid - 1);
    lg("no big app; using SceShellUI");
  }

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

  uintptr_t flip = 0;
  for (auto lib : h->getLibs()) {
    const char *p = lib->getPath().c_str();
    if (!p || !strstr(p, "libSceVideoOut.sprx")) continue;
    ManagedResolver res;
    if (res.add_library_metadata(lib->imagebase(), lib->getMetaDataAddress()) != 0) continue;
    flip = res.lookup_symbol("sceVideoOutSubmitFlip");
  }
  lg("sceVideoOutSubmitFlip=%#llx", (unsigned long long)flip);
  if (!flip) { fclose(g_log); return 0; }

  constexpr size_t PROLOGUE = 12;
  uint8_t original[PROLOGUE];
  if (!h->read(flip, original, PROLOGUE)) { lg("cannot read prologue"); fclose(g_log); return 0; }
  lg("prologue: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
     original[0], original[1], original[2], original[3], original[4], original[5],
     original[6], original[7], original[8], original[9], original[10], original[11]);

  /* Counter lives in the target's data section; the trampoline bumps it. */
  uintptr_t counter = h->getDataAllocator().allocate(0x40);
  uint64_t zero = 0;
  if (!counter || !h->write(counter, zero)) { lg("counter alloc failed"); fclose(g_log); return 0; }
  lg("counter=%#llx", (unsigned long long)counter);

  uintptr_t tramp = h->getTextAllocator().allocate(0x100);
  if (!tramp) { lg("trampoline alloc failed"); fclose(g_log); return 0; }
  lg("trampoline=%#llx", (unsigned long long)tramp);

  uint8_t stub[128];
  Emit e{stub};
  e.b(0x9C);                                            /* pushfq            */
  e.b(0x50); e.b(0x51); e.b(0x52); e.b(0x53);           /* rax rcx rdx rbx   */
  e.b(0x55); e.b(0x56); e.b(0x57);                      /* rbp rsi rdi       */
  e.b(0x41); e.b(0x50); e.b(0x41); e.b(0x51);           /* r8  r9            */
  e.b(0x41); e.b(0x52); e.b(0x41); e.b(0x53);           /* r10 r11           */
  e.b(0x41); e.b(0x54); e.b(0x41); e.b(0x55);           /* r12 r13           */
  e.b(0x41); e.b(0x56); e.b(0x41); e.b(0x57);           /* r14 r15           */
  e.movabs(0, counter);                                 /* mov rax, counter  */
  e.b(0xF0); e.b(0x48); e.b(0xFF); e.b(0x00);           /* lock inc [rax]    */
  e.b(0x41); e.b(0x5F); e.b(0x41); e.b(0x5E);           /* pop r15 r14       */
  e.b(0x41); e.b(0x5D); e.b(0x41); e.b(0x5C);           /* r13 r12           */
  e.b(0x41); e.b(0x5B); e.b(0x41); e.b(0x5A);           /* r11 r10           */
  e.b(0x41); e.b(0x59); e.b(0x41); e.b(0x58);           /* r9  r8            */
  e.b(0x5F); e.b(0x5E); e.b(0x5D); e.b(0x5B);           /* rdi rsi rbp rbx   */
  e.b(0x5A); e.b(0x59); e.b(0x58);                      /* rdx rcx rax       */
  e.b(0x9D);                                            /* popfq             */
  memcpy(e.p, original, PROLOGUE); e.p += PROLOGUE;     /* displaced code    */
  e.movabs(0, flip + PROLOGUE);                         /* mov rax, resume   */
  e.b(0xFF); e.b(0xE0);                                 /* jmp rax           */
  size_t stub_len = (size_t)(e.p - stub);

  if (!h->write(tramp, stub, stub_len)) { lg("stub write failed"); fclose(g_log); return 0; }

  uint8_t patch[PROLOGUE];
  uint8_t *q = patch;
  *q++ = 0x48; *q++ = 0xB8; memcpy(q, &tramp, 8); q += 8; *q++ = 0xFF; *q++ = 0xE0;
  if (!h->write(flip, patch, PROLOGUE)) { lg("patch failed"); fclose(g_log); return 0; }
  lg("hooked, sampling 3s");

  sleep(3);

  uint64_t count = 0;
  bool ok = h->read(counter, &count, sizeof count);
  lg("flip calls in 3s: %llu (read ok=%d)", (unsigned long long)count, (int)ok);

  if (h->write(flip, original, PROLOGUE)) lg("prologue restored");
  else lg("RESTORE FAILED");

  uint64_t after = 0;
  h->read(counter, &after, sizeof after);
  lg("counter after restore: %llu", (unsigned long long)after);
  lg("done");
  fclose(g_log);
  return 0;
}
