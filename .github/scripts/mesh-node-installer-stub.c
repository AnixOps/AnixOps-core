/* A stand-in for anixops-mesh in the node installer test
 * (mesh-node-installer-test.sh). The real build does not list `run` in its
 * capabilities yet, so the installers would stop before they start a
 * service; this program lists it, so the whole install, upgrade, failure and
 * uninstall paths run for real.
 *
 * Built with -DVERSION="..." (distinguishes builds, so each has its own
 * SHA-256), -DMARKER="path" and -DSTATUS_CMD="shell command" (what
 * restore-host records: the service state at the time it runs), and
 * -DFAIL=1 for a build whose `run` exits at once.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef FAIL
#define FAIL 0
#endif

int main(int argc, char **argv) {
  if (argc < 2) {
    return 2;
  }
  if (strcmp(argv[1], "version") == 0) {
    puts(VERSION);
    return 0;
  }
  if (strcmp(argv[1], "capabilities") == 0) {
    printf("{\"version\":\"%s\",\"commands\":[\"capabilities\",\"restore-host\",\"run\",\"version\"]}\n", VERSION);
    return 0;
  }
  if (strcmp(argv[1], "restore-host") == 0) {
    char command[1024];
    snprintf(command, sizeof command, "{ %s; } >%s 2>&1", STATUS_CMD, MARKER);
    if (system(command) < 0) {
      return 1;
    }
    puts("{\"restored\":true,\"warnings\":[]}");
    return 0;
  }
  if (strcmp(argv[1], "run") == 0) {
    if (FAIL) {
      fprintf(stderr, "stub %s: refusing to run\n", VERSION);
      return 1;
    }
    fprintf(stderr, "stub %s: running\n", VERSION);
    for (;;) {
      pause();
    }
  }
  return 2;
}
