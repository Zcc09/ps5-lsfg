/* ps5-lsfg — milestone 0: prove the native payload path.
 *
 * Copyright (C) 2026 Zcc09
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#define LOG_DIR "/data/ps5-lsfg"
#define LOG_FILE LOG_DIR "/boot.log"

#define SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM 0xFE
int sceNotificationSend(int userId, bool isLogged, const char *payload);

static void toast(const char *body, const char *sub) {
  char json[1024];
  snprintf(json, sizeof json,
           "{\"rawData\":{\"viewTemplateType\":\"InteractiveToastTemplateB\","
           "\"channelType\":\"Downloads\",\"useCaseId\":\"IDC\","
           "\"toastOverwriteType\":\"No\",\"isImmediate\":true,\"priority\":100,"
           "\"viewData\":{"
           "\"icon\":{\"type\":\"Predefined\",\"parameters\":{\"icon\":\"download\"}},"
           "\"message\":{\"body\":\"%s\"},\"subMessage\":{\"body\":\"%s\"}},"
           "\"platformViews\":{\"previewDisabled\":{\"viewData\":{"
           "\"icon\":{\"type\":\"Predefined\",\"parameters\":{\"icon\":\"download\"}},"
           "\"message\":{\"body\":\"%s\"}}}}},"
           "\"createdDateTime\":\"2026-11-29T00:00:00.000Z\","
           "\"localNotificationId\":\"588193127\"}",
           body, sub, body);
  sceNotificationSend(SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM, true, json);
}

int main(void) {
  struct utsname u;
  memset(&u, 0, sizeof u);
  uname(&u);

  mkdir(LOG_DIR, 0777);
  FILE *f = fopen(LOG_FILE, "a");
  if (f) {
    fprintf(f, "ps5-lsfg v0 observer: %s %s %s\n", u.sysname, u.release, u.machine);
    fclose(f);
  }

  char body[128];
  snprintf(body, sizeof body, "ps5-lsfg alive: %s", u.release[0] ? u.release : "unknown");
  toast(body, "observer payload v0");
  return 0;
}
