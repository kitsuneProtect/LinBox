/*
 * sandbox-pkg-bwrap — bwrap wrapper for package-install + user-isolation mode.
 *
 * The package-install launcher keeps ambient CAP_SETUID/CAP_SETGID/CAP_NET_RAW
 * on the sandbox user so sudo/su/ping shims work without host root. Bubblewrap
 * refuses to start as a non-root user when effective capabilities are present
 * ("Unexpected capabilities but not setuid"), which breaks nested bwrap users
 * such as GTK/glycin SVG loaders and Firefox/Tor Browser.
 *
 * This wrapper drops the ambient/effective/permitted capabilities for non-root
 * invocations and execs the real bwrap binary mounted at /tmp/.sandbox-bwrap-real.
 * The outer shell keeps its capabilities, so sudo/su/ping are unaffected.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

static void drop_caps_for_bwrap(void) {
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  syscall(SYS_capset, &hdr, data);
}

int main(int argc, char **argv) {
  (void)argc;
  if (geteuid() != 0) drop_caps_for_bwrap();
  execv("/tmp/.sandbox-bwrap-real", argv);
  fprintf(stderr, "sandbox-pkg-bwrap: /tmp/.sandbox-bwrap-real: %s\n", strerror(errno));
  return 127;
}
