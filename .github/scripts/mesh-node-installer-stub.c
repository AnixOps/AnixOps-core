/* A stand-in for anixops-mesh in the node installer test
 * (mesh-node-installer-test.sh). The real build does not list `run` in its
 * capabilities yet, so the installers would stop before they start a
 * service; this program lists it, so the whole install, upgrade, failure and
 * uninstall paths run for real.
 *
 * Built with -DVERSION="..." (distinguishes builds, so each has its own
 * SHA-256), -DMARKER="path" and -DSTATUS_CMD="shell command" (what
 * restore-host records: the service state at the time it runs), and
 * -DFAIL=1 for a build whose `run` exits at once, and -DTAKELOG="path"
 * (appended with one line per `import`, `takeover`, `takeover --dry-run` and
 * `rollback` call, so a test can count them).
 *
 * -DTAKE7=1 makes `takeover` (not --dry-run) exit 7, as when its own undo
 * fails.
 *
 * `import` writes one network configuration into --out-dir (exit 0).
 * `takeover` records one step in STATE/takeover.json, written like the real
 * program (pretty JSON, "steps": [...]); with steps already recorded it
 * continues that record and adds none, as the real one does when it finds
 * nothing left to take over. `--dry-run` writes nothing. `rollback` empties
 * the steps of the record, as the real one does when everything is undone.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef FAIL
#define FAIL 0
#endif
#ifndef TAKE7
#define TAKE7 0
#endif
#ifndef TAKELOG
#define TAKELOG "/dev/null"
#endif

static const char *option(int argc, char **argv, const char *name) {
  for (int i = 2; i + 1 < argc; i++) {
    if (strcmp(argv[i], name) == 0) {
      return argv[i + 1];
    }
  }
  return NULL;
}

static int flag(int argc, char **argv, const char *name) {
  for (int i = 2; i < argc; i++) {
    if (strcmp(argv[i], name) == 0) {
      return 1;
    }
  }
  return 0;
}

static void note(const char *what) {
  FILE *log = fopen(TAKELOG, "a");
  if (log != NULL) {
    fprintf(log, "%s\n", what);
    fclose(log);
  }
}

static void write_file(const char *path, const char *text) {
  FILE *file = fopen(path, "w");
  if (file != NULL) {
    fputs(text, file);
    fclose(file);
  }
}

static void write_report(int argc, char **argv) {
  const char *report = option(argc, argv, "--report");
  if (report != NULL) {
    write_file(report, "{}\n");
  }
}

/* "steps": [] is the empty record; anything else holds steps. */
static int record_has_steps(const char *path) {
  char text[4096];
  FILE *file = fopen(path, "r");
  if (file == NULL) {
    return 0;
  }
  size_t n = fread(text, 1, sizeof text - 1, file);
  fclose(file);
  text[n] = 0;
  return strstr(text, "\"steps\": []") == NULL;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    return 2;
  }
  if (strcmp(argv[1], "version") == 0) {
    puts(VERSION);
    return 0;
  }
  if (strcmp(argv[1], "capabilities") == 0) {
    printf("{\"version\":\"%s\",\"commands\":[\"capabilities\",\"import\",\"restore-host\",\"rollback\",\"run\",\"takeover\",\"version\"]}\n", VERSION);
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
  if (strcmp(argv[1], "import") == 0) {
    const char *out = option(argc, argv, "--out-dir");
    char path[1024];
    note("import");
    if (out == NULL) {
      return 2;
    }
    mkdir(out, 0700);
    snprintf(path, sizeof path, "%s/network.json", out);
    write_file(path, "{\"config_version\":1,\"marker\":\"imported\"}\n");
    write_report(argc, argv);
    return 0;
  }
  if (strcmp(argv[1], "takeover") == 0 || strcmp(argv[1], "rollback") == 0) {
    int rolling = strcmp(argv[1], "rollback") == 0;
    const char *state = option(argc, argv, "--state-dir");
    char path[1024];
    if (state == NULL) {
      return 2;
    }
    snprintf(path, sizeof path, "%s/takeover.json", state);
    write_report(argc, argv);
    if (rolling) {
      note("rollback");
      if (access(path, F_OK) == 0) {
        write_file(path, "{\n  \"manifest_version\": 1,\n  \"steps\": [],\n  \"runs\": 0\n}");
      }
      return 0;
    }
    if (flag(argc, argv, "--dry-run")) {
      note("takeover-dry-run");
      return 0;
    }
    note("takeover");
    if (TAKE7) {
      return 7;
    }
    if (!record_has_steps(path)) {
      mkdir(state, 0700);
      write_file(path, "{\n  \"manifest_version\": 1,\n  \"steps\": [\n    {\n      \"run\": 1\n    }\n  ],\n  \"runs\": 1\n}");
    }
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
