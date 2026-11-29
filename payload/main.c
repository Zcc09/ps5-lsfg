/* ps5-lsfg — v1: environment recon for the present-path hook.
 *
 * Answers, from inside a real PS5 payload:
 *   - is /proc present, and can we enumerate processes?
 *   - what does the payload's own address space look like?
 *   - are the VideoOut / GPU device nodes reachable from a payload?
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#define LOG_DIR "/data/ps5-lsfg"
#define LOG_FILE LOG_DIR "/env.log"

static FILE *out;

static void line(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(out, fmt, ap);
  va_end(ap);
  fputc('\n', out);
  fflush(out);
}

static void list_dir(const char *path, int max) {
  DIR *d = opendir(path);
  if (!d) {
    line("%s: opendir failed: %s", path, strerror(errno));
    return;
  }
  int n = 0, used = 0;
  char buf[4096];
  buf[0] = 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < max) {
    int w = snprintf(buf + used, sizeof buf - used, "%s ", e->d_name);
    if (w < 0 || used + w >= (int)sizeof buf) break;
    used += w;
    n++;
  }
  closedir(d);
  line("%s: %d entries", path, n);
  line("  %s", buf);
}

int main(void) {
  mkdir(LOG_DIR, 0777);
  out = fopen(LOG_FILE, "w");
  if (!out) return 1;

  struct utsname u;
  memset(&u, 0, sizeof u);
  uname(&u);
  line("ps5-lsfg v1 recon");
  line("uname: %s %s %s %s", u.sysname, u.release, u.version, u.machine);
  line("pid=%d ppid=%d uid=%d", getpid(), getppid(), getuid());

  list_dir("/proc", 40);
  list_dir("/dev", 60);
  list_dir("/data", 30);

  const char *devs[] = {"/dev/videoout0", "/dev/videoout1", "/dev/videoout2",
                        "/dev/videoout3", "/dev/dmap", "/dev/agc", NULL};
  for (int i = 0; devs[i]; i++) {
    int fd = open(devs[i], O_RDWR);
    line("open(%s) = %d (%s)", devs[i], fd, fd < 0 ? strerror(errno) : "ok");
    if (fd >= 0) close(fd);
  }

  line("self maps:");
  FILE *m = fopen("/proc/curproc/map", "r");
  if (!m) m = fopen("/proc/self/maps", "r");
  if (m) {
    char l[512];
    int n = 0;
    while (fgets(l, sizeof l, m) && n < 24) {
      l[strcspn(l, "\n")] = 0;
      line("  %s", l);
      n++;
    }
    fclose(m);
  } else {
    line("  none (%s)", strerror(errno));
  }

  line("done");
  fclose(out);
  return 0;
}
