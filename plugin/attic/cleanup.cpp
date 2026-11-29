/* ps5-lsfg cleanup — remove everything this project left on the console.
 *
 * Deletes /data/ps5-lsfg recursively, then writes a report OUTSIDE that tree so
 * its success can be checked afterwards.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ps5/payload.h>

extern "C" {
uint64_t kernel_base = 0;
}

static int removed_files = 0;
static int removed_dirs = 0;

static void purge(const char *path) {
  DIR *d = opendir(path);
  if (!d) {
    if (unlink(path) == 0) removed_files++;
    return;
  }
  struct dirent *e;
  while ((e = readdir(d)) != nullptr) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char child[512];
    snprintf(child, sizeof child, "%s/%s", path, e->d_name);
    purge(child);
  }
  closedir(d);
  if (rmdir(path) == 0) removed_dirs++;
}

int main(void) {
  auto *args = payload_get_args();
  if (args) kernel_base = args->kdata_base_addr;

  purge("/data/ps5-lsfg");

  struct stat st;
  int still_there = (stat("/data/ps5-lsfg", &st) == 0);

  FILE *f = fopen("/data/lsfg_cleanup_report.txt", "w");
  if (f) {
    fprintf(f, "removed_files=%d removed_dirs=%d still_present=%d\n",
            removed_files, removed_dirs, still_there);
    fclose(f);
  }
  return 0;
}
