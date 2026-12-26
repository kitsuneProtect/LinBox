/*
 * sandbox-pkg-sudo — in-box sudo shim for package-install mode.
 *
 * In root-only package mode the process already runs as uid 0 inside the
 * sandbox user namespace, so this just executes the requested command.
 * With user isolation + package-install, the launcher keeps ambient
 * CAP_SETGID/CAP_SETUID inside the same user namespace; this shim switches
 * to uid/gid 0 (root inside the sandbox userns) and executes the command.
 * -u/-g switch to the requested sandbox user/group (resolved from the
 * in-box /etc/passwd and /etc/group) and drop the switch capabilities.
 * No host privilege is ever granted.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int set_switch_caps(void) {
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  unsigned long long mask = (1ULL << 6) | (1ULL << 7) | (1ULL << 13);
  data[0].effective = data[0].permitted = data[0].inheritable = (unsigned int)(mask & 0xffffffffULL);
  data[1].effective = data[1].permitted = data[1].inheritable = (unsigned int)(mask >> 32);
  if (syscall(SYS_capset, &hdr, data) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 6, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 7, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 13, 0, 0) != 0) return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return 0;
}

static void drop_all_caps(void) {
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  syscall(SYS_capset, &hdr, data);
}

/* Resolve a user name or numeric id from the in-box /etc/passwd. */
static long resolve_user(const char *name, long *gid_out) {
  if (!name || !name[0]) return -1;
  if (isdigit((unsigned char)name[0])) {
    char *end = NULL;
    long v = strtol(name, &end, 10);
    if (end && *end == '\0' && v >= 0) {
      if (gid_out) *gid_out = -1;
      return v;
    }
    return -1;
  }
  FILE *f = fopen("/etc/passwd", "r");
  if (!f) return -1;
  char line[512];
  long uid = -1, gid = -1;
  size_t nlen = strlen(name);
  while (fgets(line, sizeof(line), f)) {
    char *p = strchr(line, ':');
    if (!p) continue;
    if ((size_t)(p - line) != nlen || strncmp(line, name, nlen) != 0) continue;
    char *g1 = strchr(p + 1, ':');
    if (!g1) continue;
    char *g2 = strchr(g1 + 1, ':');
    if (!g2) continue;
    uid = strtol(g1 + 1, NULL, 10);
    gid = strtol(g2 + 1, NULL, 10);
    break;
  }
  fclose(f);
  if (gid_out) *gid_out = gid;
  return uid;
}

/* Resolve a group name or numeric id from the in-box /etc/group. */
static long resolve_group(const char *name) {
  if (!name || !name[0]) return -1;
  if (isdigit((unsigned char)name[0])) {
    char *end = NULL;
    long v = strtol(name, &end, 10);
    if (end && *end == '\0' && v >= 0) return v;
    return -1;
  }
  FILE *f = fopen("/etc/group", "r");
  if (!f) return -1;
  char line[512];
  long gid = -1;
  size_t nlen = strlen(name);
  while (fgets(line, sizeof(line), f)) {
    char *p = strchr(line, ':');
    if (!p) continue;
    if ((size_t)(p - line) != nlen || strncmp(line, name, nlen) != 0) continue;
    char *g1 = strchr(p + 1, ':');
    if (!g1) continue;
    gid = strtol(g1 + 1, NULL, 10);
    break;
  }
  fclose(f);
  return gid;
}

int main(int argc, char **argv) {
  int i = 1;
  int want_shell = 0;
  const char *opt_user = NULL;
  const char *opt_group = NULL;
  while (i < argc) {
    const char *a = argv[i];
    if (!strcmp(a, "--")) {
      i++;
      break;
    }
    if (!strcmp(a, "-n") || !strcmp(a, "-E") || !strcmp(a, "-H") ||
        !strcmp(a, "-k") || !strcmp(a, "-K") || !strcmp(a, "-v") ||
        !strcmp(a, "-l")) {
      i++;
      continue;
    }
    if (!strcmp(a, "-i") || !strcmp(a, "-s")) {
      want_shell = 1;
      i++;
      continue;
    }
    if (!strcmp(a, "-u") || !strcmp(a, "-g")) {
      if (i + 1 >= argc) {
        fprintf(stderr, "sudo: option %s requires an argument\n", a);
        return 1;
      }
      if (a[1] == 'u') opt_user = argv[i + 1];
      else opt_group = argv[i + 1];
      i += 2;
      continue;
    }
    if (a[0] == '-' && (a[1] == 'u' || a[1] == 'g') && a[2] != '\0') {
      if (a[1] == 'u') opt_user = &a[2];
      else opt_group = &a[2];
      i++;
      continue;
    }
    if (!strcmp(a, "-p") || !strcmp(a, "-C") || !strcmp(a, "-D") ||
        !strcmp(a, "-R") || !strcmp(a, "-T") || !strcmp(a, "-U")) {
      i += 2;
      continue;
    }
    if (a[0] == '-' && a[1] != '\0') {
      i++;
      continue;
    }
    break;
  }
  if (geteuid() != 0) {
    if (setgroups(0, NULL) != 0) {
      /* best effort */
    }
    if (setgid(0) != 0) {
      fprintf(stderr, "sudo: setgid(0): %s\n", strerror(errno));
      return 1;
    }
    if (setuid(0) != 0) {
      fprintf(stderr, "sudo: setuid(0): %s\n", strerror(errno));
      return 1;
    }
    if (set_switch_caps() != 0) {
      fprintf(stderr, "sudo: caps: %s\n", strerror(errno));
      return 1;
    }
  }
  if (i >= argc) {
    if (want_shell) {
      char *sh[] = {"/bin/sh", NULL};
      execv("/bin/sh", sh);
      fprintf(stderr, "sudo: /bin/sh: %s\n", strerror(errno));
      return 127;
    }
    /* No-op flags only (-v/-k/-K/-l/-n): succeed without a command instead
     * of exec'ing a shell that would consume the caller's stdin. */
    return 0;
  }
  long target_gid = opt_group ? resolve_group(opt_group) : -1;
  if (opt_group && target_gid < 0) {
    fprintf(stderr, "sudo: unknown group: %s\n", opt_group);
    return 1;
  }
  if (opt_user) {
    long pw_gid = -1;
    long uid = resolve_user(opt_user, &pw_gid);
    if (uid < 0) {
      fprintf(stderr, "sudo: unknown user: %s\n", opt_user);
      return 1;
    }
    if (uid != 0) {
      /* Drop to a regular user: perform the switch while the switch
       * capabilities are held (setgroups needs CAP_SETGID), then clear the
       * ambient/effective caps so the target process runs without them. */
      gid_t gid = target_gid >= 0 ? (gid_t)target_gid : (pw_gid >= 0 ? (gid_t)pw_gid : 0);
      if (setgroups(1, &gid) != 0) {
        fprintf(stderr, "sudo: setgroups: %s\n", strerror(errno));
        return 1;
      }
      if (setgid(gid) != 0) {
        fprintf(stderr, "sudo: setgid(%ld): %s\n", (long)gid, strerror(errno));
        return 1;
      }
      if (setuid((uid_t)uid) != 0) {
        fprintf(stderr, "sudo: setuid(%ld): %s\n", uid, strerror(errno));
        return 1;
      }
      drop_all_caps();
    }
  } else if (target_gid >= 0) {
    if (setgroups(1, &(gid_t){(gid_t)target_gid}) != 0 ||
        setgid((gid_t)target_gid) != 0) {
      fprintf(stderr, "sudo: setgid(%ld): %s\n", target_gid, strerror(errno));
      return 1;
    }
  }
  execvp(argv[i], &argv[i]);
  fprintf(stderr, "sudo: %s: %s\n", argv[i], strerror(errno));
  return 127;
}
