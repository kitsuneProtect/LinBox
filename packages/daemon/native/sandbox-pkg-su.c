/*
 * sandbox-pkg-su — in-box su shim for package-install mode.
 *
 * Switches between root (uid 0) and the sandbox account (uid 1000) inside the
 * sandbox user namespace. No host privilege is involved: both UIDs are mapped
 * by the sandbox's outer user namespace, and the launcher keeps ambient
 * CAP_SETUID/CAP_SETGID so switching works without setuid/PAM.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif
#ifndef CAP_LAST_CAP
#define CAP_LAST_CAP 40
#endif

static int set_switch_caps(void) {
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  unsigned long long mask = (1ULL << 6) | (1ULL << 7) | (1ULL << 13); /* CAP_SETGID | CAP_SETUID */
  data[0].effective = data[0].permitted = data[0].inheritable = (unsigned int)(mask & 0xffffffffULL);
  data[1].effective = data[1].permitted = data[1].inheritable = (unsigned int)(mask >> 32);
  if (syscall(SYS_capset, &hdr, data) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 6, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 7, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 13, 0, 0) != 0) return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return 0;
}

static int become(uid_t uid, gid_t gid) {
  uid_t cur = geteuid();
  if (cur == uid) {
    if (getegid() != gid) {
      if (setgid(gid) != 0) {
        fprintf(stderr, "su: setgid(%u): %s\n", (unsigned)gid, strerror(errno));
        return -1;
      }
    }
    return 0;
  }
  if (cur == 0) {
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) {
      fprintf(stderr, "su: PR_SET_KEEPCAPS: %s\n", strerror(errno));
      return -1;
    }
    if (setgroups(0, NULL) != 0 && errno != EPERM) {
      fprintf(stderr, "su: setgroups: %s\n", strerror(errno));
      return -1;
    }
    if (setgid(gid) != 0) {
      fprintf(stderr, "su: setgid(%u): %s\n", (unsigned)gid, strerror(errno));
      return -1;
    }
    if (setuid(uid) != 0) {
      fprintf(stderr, "su: setuid(%u): %s\n", (unsigned)uid, strerror(errno));
      return -1;
    }
    if (set_switch_caps() != 0) {
      fprintf(stderr, "su: caps: %s\n", strerror(errno));
      return -1;
    }
    return 0;
  }
  /* Non-root -> root/other: ambient CAP_SETGID/CAP_SETUID are expected. */
  if (setgroups(0, NULL) != 0 && errno != EPERM) {
    fprintf(stderr, "su: setgroups: %s\n", strerror(errno));
    return -1;
  }
  if (setgid(gid) != 0) {
    fprintf(stderr, "su: setgid(%u): %s\n", (unsigned)gid, strerror(errno));
    return -1;
  }
  if (setuid(uid) != 0) {
    fprintf(stderr, "su: setuid(%u): %s\n", (unsigned)uid, strerror(errno));
    return -1;
  }
  if (set_switch_caps() != 0) {
    fprintf(stderr, "su: caps: %s\n", strerror(errno));
    return -1;
  }
  return 0;
}

static const char *base_name(const char *path) {
  const char *slash = strrchr(path, '/');
  return slash ? slash + 1 : path;
}

int main(int argc, char **argv) {
  int login = 0;
  int preserve = 0;
  const char *cmd = NULL;
  const char *shell = NULL;
  int i = 1;
  if (argc > 1 && !strcmp(argv[1], "-")) {
    login = 1;
    i = 2;
  }
  while (i < argc) {
    const char *a = argv[i];
    if (!strcmp(a, "--")) {
      i++;
      break;
    }
    if (!strcmp(a, "-l") || !strcmp(a, "--login")) {
      login = 1;
      i++;
      continue;
    }
    if (!strcmp(a, "-c") || !strcmp(a, "--command")) {
      if (i + 1 >= argc) {
        fprintf(stderr, "su: option requires an argument -- 'c'\n");
        return 1;
      }
      cmd = argv[i + 1];
      i += 2;
      continue;
    }
    if (!strcmp(a, "-s") || !strcmp(a, "--shell")) {
      if (i + 1 >= argc) {
        fprintf(stderr, "su: option requires an argument -- 's'\n");
        return 1;
      }
      shell = argv[i + 1];
      i += 2;
      continue;
    }
    if (!strcmp(a, "-m") || !strcmp(a, "-p") || !strcmp(a, "--preserve-environment")) {
      preserve = 1;
      i++;
      continue;
    }
    if (!strcmp(a, "-g") || !strcmp(a, "--group") || !strcmp(a, "-G") ||
        !strcmp(a, "--supp-group") || !strcmp(a, "-w") ||
        !strcmp(a, "--whitelist-environment")) {
      i += 2;
      continue;
    }
    if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
      printf("Usage: su [options] [-] [user [argument...]]\n");
      return 0;
    }
    if (a[0] == '-' && a[1] != '\0') {
      fprintf(stderr, "su: invalid option -- '%s'\n", a);
      return 1;
    }
    break;
  }

  const char *pkg_user = getenv("SANDBOX_PKG_USER");
  if (!pkg_user || !*pkg_user) pkg_user = "sandbox";
  char default_home[PATH_MAX];
  const char *pkg_home = getenv("SANDBOX_PKG_HOME");
  if (!pkg_home || !*pkg_home) {
    snprintf(default_home, sizeof(default_home), "/home/%s", pkg_user);
    pkg_home = default_home;
  }
  uid_t pkg_uid = 1000;
  gid_t pkg_gid = 1000;
  const char *eu = getenv("SANDBOX_PKG_UID");
  const char *eg = getenv("SANDBOX_PKG_GID");
  if (eu && *eu) pkg_uid = (uid_t)strtoul(eu, NULL, 10);
  if (eg && *eg) pkg_gid = (gid_t)strtoul(eg, NULL, 10);

  const char *target = i < argc ? argv[i++] : "root";
  int is_root = !strcmp(target, "root") || !strcmp(target, "0");
  int is_pkg = !strcmp(target, pkg_user) || !strcmp(target, "1000");
  if (!is_root && !is_pkg && target[0] >= '0' && target[0] <= '9') {
    unsigned long n = strtoul(target, NULL, 10);
    if (n == 0) is_root = 1;
    else if (n == (unsigned long)pkg_uid) is_pkg = 1;
  }
  if (!is_root && !is_pkg) {
    fprintf(stderr, "su: user %s does not exist in this sandbox\n", target);
    return 1;
  }

  uid_t target_uid = is_root ? 0 : pkg_uid;
  gid_t target_gid = is_root ? 0 : pkg_gid;
  const char *target_name = is_root ? "root" : pkg_user;
  const char *current_home = getenv("HOME");
  const char *target_home = pkg_home;
  if (!shell || !*shell) shell = "/bin/sh";

  if (become(target_uid, target_gid) != 0) return 1;
  if (is_root) {
    if (access("/root", X_OK | W_OK) == 0) {
      target_home = "/root";
    } else if (current_home && *current_home && access(current_home, X_OK | W_OK) == 0) {
      target_home = current_home;
    } else if (access("/tmp", X_OK | W_OK) == 0) {
      target_home = "/tmp";
    } else {
      target_home = "/";
    }
  }
  if (chdir(target_home) != 0) {
    if (chdir("/") != 0) {
      /* keep cwd */
    }
  }
  if (!preserve) setenv("HOME", target_home, 1);
  setenv("USER", target_name, 1);
  setenv("LOGNAME", target_name, 1);
  setenv("SHELL", shell, 1);

  char login_argv0[PATH_MAX];
  const char *argv0 = shell;
  if (login) {
    snprintf(login_argv0, sizeof(login_argv0), "-%s", base_name(shell));
    argv0 = login_argv0;
  }

  char **sargv = calloc((size_t)argc + 6, sizeof(char *));
  if (!sargv) {
    fprintf(stderr, "su: out of memory\n");
    return 1;
  }
  int n = 0;
  sargv[n++] = (char *)argv0;
  if (cmd) {
    sargv[n++] = "-c";
    sargv[n++] = (char *)cmd;
    while (i < argc) sargv[n++] = argv[i++];
  } else {
    while (i < argc) sargv[n++] = argv[i++];
  }
  sargv[n] = NULL;
  execv(shell, sargv);
  fprintf(stderr, "su: %s: %s\n", shell, strerror(errno));
  return 127;
}
