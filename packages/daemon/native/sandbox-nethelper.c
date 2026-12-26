/*
 * sandbox-nethelper — optional privileged helper for Sandbox veth/bridge backend.
 *
 * Installed setuid root (or run as root) so an unprivileged daemon can attach a
 * sandbox network namespace to a host bridge:
 *   sandbox-nethelper setup --box NAME --pid PID --bridge BR --veth VETH
 *       --peer PEER --table TABLE --gateway GW --prefix PREFIX
 *   sandbox-nethelper teardown --box NAME --bridge BR --veth VETH --table TABLE
 *   sandbox-nethelper tap-setup --box NAME --pid PID --tap TAP --bridge BR
 *                                 --table TABLE
 *   sandbox-nethelper tap-teardown --box NAME --tap TAP --table TABLE
 *
 * tap-setup creates a TAP device, attaches it to the (existing) host bridge and
 * moves it into the target namespace as eth0 — no NAT, the box addresses the
 * bridge subnet directly (staticIp). All arguments are strictly validated. The
 * helper only creates/removes a veth
 * pair, adds the peer (renamed eth0) to the target namespace, maintains a
 * bridge address, forwarding sysctls and one per-box nftables NAT/forward table.
 * No shell is invoked; child processes receive a sanitized environment.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *ip_bin = "/usr/bin/ip";
static const char *nft_bin = "/usr/bin/nft";
static const char *nsenter_bin = "/usr/bin/nsenter";

static void msg(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "sandbox-nethelper: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
}

static const char *find_bin(const char *const *candidates) {
  for (int i = 0; candidates[i]; i++) {
    if (access(candidates[i], X_OK) == 0) return candidates[i];
  }
  return candidates[0];
}

static void resolve_bins(void) {
  static const char *const ips[] = {"/usr/bin/ip", "/usr/sbin/ip", "/sbin/ip", "/bin/ip", NULL};
  static const char *const nfts[] = {"/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft", NULL};
  static const char *const nss[] = {"/usr/bin/nsenter", "/usr/sbin/nsenter", "/bin/nsenter", NULL};
  ip_bin = find_bin(ips);
  nft_bin = find_bin(nfts);
  nsenter_bin = find_bin(nss);
}

static int valid_box(const char *s) {
  size_t n = strlen(s);
  if (n < 1 || n > 48) return 0;
  if (!isalnum((unsigned char)s[0])) return 0;
  for (size_t i = 1; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (!isalnum(c) && c != '.' && c != '_' && c != '-') return 0;
  }
  return 1;
}

static uint32_t box_hash(const char *s) {
  uint32_t h = 2166136261u;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    h ^= (uint32_t)*p;
    h *= 16777619u;
  }
  return h;
}

static int valid_bridge(const char *s) {
  if (strncmp(s, "sandbox", 7) != 0) return 0;
  const char *rest = s + 7;
  size_t n = strlen(rest);
  if (n > 2) return 0;
  for (size_t i = 0; i < n; i++) {
    if (!isdigit((unsigned char)rest[i])) return 0;
  }
  return 1;
}

static int valid_iface_name(const char *s) {
  size_t n = strlen(s);
  if (n < 1 || n > 15) return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (!isalnum(c) && c != '.' && c != '_' && c != '-') return 0;
  }
  return 1;
}

static int matches_hash_name(const char *value, const char *prefix, uint32_t hash) {
  char expected[32];
  snprintf(expected, sizeof(expected), "%s%08x", prefix, hash);
  return strcmp(value, expected) == 0;
}

static int parse_uint(const char *s, unsigned long *out, unsigned long max) {
  if (!s || !*s) return -1;
  for (const char *p = s; *p; p++) {
    if (!isdigit((unsigned char)*p)) return -1;
  }
  errno = 0;
  char *end = NULL;
  unsigned long v = strtoul(s, &end, 10);
  if (errno != 0 || !end || *end != '\0' || v > max) return -1;
  *out = v;
  return 0;
}

static int parse_ipv4(const char *s, struct in_addr *out) {
  return inet_pton(AF_INET, s, out) == 1 ? 0 : -1;
}

static int run_cmd(const char *const argv[]) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    execv(argv[0], (char *const *)argv);
    msg("exec %s failed: %s", argv[0], strerror(errno));
    _exit(127);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int run_cmd_capture(const char *const argv[], char *out, size_t outlen) {
  int pfd[2];
  if (pipe(pfd) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  if (pid == 0) {
    dup2(pfd[1], STDOUT_FILENO);
    dup2(pfd[1], STDERR_FILENO);
    close(pfd[0]);
    close(pfd[1]);
    execv(argv[0], (char *const *)argv);
    _exit(127);
  }
  close(pfd[1]);
  size_t used = 0;
  if (out && outlen > 0) out[0] = '\0';
  char buf[512];
  for (;;) {
    ssize_t n = read(pfd[0], buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    if (out && outlen > 1) {
      size_t copy = (size_t)n;
      if (used + copy > outlen - 1) copy = outlen - 1 - used;
      if (copy > 0) {
        memcpy(out + used, buf, copy);
        used += copy;
        out[used] = '\0';
      }
    }
  }
  close(pfd[0]);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int run_nft_script(const char *script) {
  int pfd[2];
  if (pipe(pfd) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  if (pid == 0) {
    dup2(pfd[0], STDIN_FILENO);
    close(pfd[0]);
    close(pfd[1]);
    execl(nft_bin, nft_bin, "-f", "-", (char *)NULL);
    msg("exec %s failed: %s", nft_bin, strerror(errno));
    _exit(127);
  }
  close(pfd[0]);
  size_t len = strlen(script);
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(pfd[1], script + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    off += (size_t)n;
  }
  close(pfd[1]);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int iface_exists(const char *name) {
  const char *argv[] = {ip_bin, "-o", "link", "show", "dev", name, NULL};
  char out[64];
  return run_cmd_capture(argv, out, sizeof(out)) == 0;
}

static int write_sysctl(const char *path, const char *value) {
  FILE *f = fopen(path, "r");
  if (f) {
    char buf[32] = {0};
    if (fgets(buf, sizeof(buf), f)) {
      if (strncmp(buf, value, strlen(value)) == 0) {
        fclose(f);
        return 0;
      }
    }
    fclose(f);
  }
  f = fopen(path, "w");
  if (!f) return -1;
  int ok = fputs(value, f) >= 0 ? 0 : -1;
  fclose(f);
  return ok;
}

static int bridge_has_addr(const char *bridge, const char *gateway, int prefix) {
  char cmd[160];
  snprintf(cmd, sizeof(cmd), "%s/%d", gateway, prefix);
  const char *argv[] = {ip_bin, "-4", "-o", "addr", "show", "dev", bridge, NULL};
  char out[4096];
  if (run_cmd_capture(argv, out, sizeof(out)) != 0) return 0;
  char needle[192];
  snprintf(needle, sizeof(needle), "inet %s ", cmd);
  return strstr(out, needle) != NULL;
}

static int bridge_has_addr6(const char *bridge, const char *gateway6, int prefix6) {
  char cmd[160];
  snprintf(cmd, sizeof(cmd), "%s/%d", gateway6, prefix6);
  const char *argv[] = {ip_bin, "-6", "-o", "addr", "show", "dev", bridge, NULL};
  char out[4096];
  if (run_cmd_capture(argv, out, sizeof(out)) != 0) return 0;
  char needle[192];
  snprintf(needle, sizeof(needle), "inet6 %s ", cmd);
  return strstr(out, needle) != NULL;
}

static int bridge_empty(const char *bridge) {
  const char *argv[] = {ip_bin, "-o", "link", "show", "master", bridge, NULL};
  char out[4096];
  if (run_cmd_capture(argv, out, sizeof(out)) != 0) return 0;
  return out[0] == '\0';
}

static void nft_delete_table(const char *table) {
  const char *argv[] = {nft_bin, "delete", "table", "ip", table, NULL};
  char out[256];
  run_cmd_capture(argv, out, sizeof(out));
}

static void remove_veth(const char *veth) {
  const char *argv[] = {ip_bin, "link", "del", "dev", veth, NULL};
  char out[256];
  run_cmd_capture(argv, out, sizeof(out));
}

struct Args {
  const char *box;
  const char *bridge;
  const char *tap;
  const char *veth;
  const char *peer;
  const char *table;
  const char *gateway;
  const char *prefix;
  const char *gateway6;
  const char *prefix6;
  const char *pid;
};

static int parse_args(int argc, char **argv, struct Args *a) {
  memset(a, 0, sizeof(*a));
  for (int i = 2; i < argc; i++) {
    const char *k = argv[i];
    if (i + 1 >= argc) return -1;
    const char *v = argv[++i];
    if (!strcmp(k, "--box")) a->box = v;
    else if (!strcmp(k, "--bridge")) a->bridge = v;
    else if (!strcmp(k, "--veth")) a->veth = v;
    else if (!strcmp(k, "--peer")) a->peer = v;
    else if (!strcmp(k, "--table")) a->table = v;
    else if (!strcmp(k, "--gateway")) a->gateway = v;
    else if (!strcmp(k, "--prefix")) a->prefix = v;
    else if (!strcmp(k, "--gateway6")) a->gateway6 = v;
    else if (!strcmp(k, "--prefix6")) a->prefix6 = v;
    else if (!strcmp(k, "--pid")) a->pid = v;
    else return -1;
  }
  return 0;
}

static int validate_common(const struct Args *a, int need_pid, int is_tap) {
  if (!a->box || !valid_box(a->box)) {
    msg("invalid --box");
    return -1;
  }
  uint32_t h = box_hash(a->box);
  if (is_tap) {
    if (!a->tap || !matches_hash_name(a->tap, "sbx", h)) {
      msg("invalid --tap (must match sbx<hash> for --box)");
      return -1;
    }
    if (!a->bridge || !valid_iface_name(a->bridge)) {
      msg("invalid --bridge (existing host bridge, 1..15 chars)");
      return -1;
    }
    if (!a->table || !matches_hash_name(a->table, "sbxt", h)) {
      msg("invalid --table (must match sbxt<hash> for --box)");
      return -1;
    }
  } else {
    if (!a->bridge || !valid_bridge(a->bridge)) {
      msg("invalid --bridge (expected sandbox, sandbox0..sandbox99)");
      return -1;
    }
    if (!a->veth || !matches_hash_name(a->veth, "sbx", h)) {
      msg("invalid --veth (must match sbx<hash> for --box)");
      return -1;
    }
    if (!a->table || !matches_hash_name(a->table, "sbxv", h)) {
      msg("invalid --table (must match sbxv<hash> for --box)");
      return -1;
    }
  }
  if (need_pid) {
    if (!a->peer || !matches_hash_name(a->peer, "sbxp", h)) {
      msg("invalid --peer (must match sbxp<hash> for --box)");
      return -1;
    }
    if (!a->gateway || !a->prefix) {
      msg("missing --gateway/--prefix");
      return -1;
    }
    unsigned long prefix = 0;
    if (parse_uint(a->prefix, &prefix, 30) != 0 || prefix < 1) {
      msg("invalid --prefix");
      return -1;
    }
    struct in_addr gw;
    if (parse_ipv4(a->gateway, &gw) != 0) {
      msg("invalid --gateway");
      return -1;
    }
    if (a->gateway6 || a->prefix6) {
      if (!a->gateway6 || !a->prefix6) {
        msg("missing --gateway6/--prefix6");
        return -1;
      }
      struct in6_addr gw6;
      if (inet_pton(AF_INET6, a->gateway6, &gw6) != 1) {
        msg("invalid --gateway6");
        return -1;
      }
      unsigned long prefix6 = 0;
      if (parse_uint(a->prefix6, &prefix6, 126) != 0 || prefix6 < 1) {
        msg("invalid --prefix6");
        return -1;
      }
    }
    if (!a->pid) {
      msg("missing --pid");
      return -1;
    }
    unsigned long pid = 0;
    if (parse_uint(a->pid, &pid, 4194304) != 0 || pid == 0) {
      msg("invalid --pid");
      return -1;
    }
    char procpath[64];
    snprintf(procpath, sizeof(procpath), "/proc/%lu", pid);
    struct stat st;
    if (stat(procpath, &st) != 0 || !S_ISDIR(st.st_mode)) {
      msg("target process %lu not found", pid);
      return -1;
    }
    if (st.st_uid != getuid()) {
      msg("target process %lu is not owned by the caller", pid);
      return -1;
    }
    char nspath[80];
    snprintf(nspath, sizeof(nspath), "/proc/%lu/ns/net", pid);
    if (stat(nspath, &st) != 0) {
      msg("target network namespace not accessible");
      return -1;
    }
  }
  return 0;
}

static int do_tap_setup(const struct Args *a) {
  /* The bridge must already exist on the host (a LAN bridge, libvirt br0, ...).
   * The helper never creates arbitrary bridges for tap mode. */
  if (!iface_exists(a->bridge)) {
    msg("bridge %s does not exist (tap mode attaches to an existing bridge)", a->bridge);
    return -1;
  }
  remove_veth(a->tap); /* stale tap from a previous run */
  const char *add[] = {ip_bin, "tuntap", "add", "dev", a->tap, "mode", "tap", NULL};
  if (run_cmd(add) != 0) {
    msg("failed to create tap device %s", a->tap);
    return -1;
  }
  const char *master[] = {ip_bin, "link", "set", "dev", a->tap, "master", a->bridge, NULL};
  if (run_cmd(master) != 0) {
    msg("failed to attach %s to bridge %s", a->tap, a->bridge);
    remove_veth(a->tap);
    return -1;
  }
  const char *up[] = {ip_bin, "link", "set", "dev", a->tap, "up", NULL};
  if (run_cmd(up) != 0) {
    msg("failed to bring %s up", a->tap);
    remove_veth(a->tap);
    return -1;
  }
  const char *movens[] = {ip_bin, "link", "set", "dev", a->tap, "netns", a->pid, NULL};
  if (run_cmd(movens) != 0) {
    msg("failed to move %s into network namespace of pid %s", a->tap, a->pid);
    remove_veth(a->tap);
    return -1;
  }
  const char *rename_argv[] = {
    nsenter_bin, "-t", a->pid, "-n", "--preserve-credentials", "--",
    ip_bin, "link", "set", "dev", a->tap, "name", "eth0", NULL,
  };
  if (run_cmd(rename_argv) != 0) {
    msg("failed to rename %s to eth0 inside the namespace", a->tap);
    remove_veth(a->tap);
    return -1;
  }
  return 0;
}

static int do_tap_teardown(const struct Args *a) {
  /* Same ownership rule as veth teardown: only the creating user (or root). */
  char state_path[256];
  snprintf(state_path, sizeof(state_path), "/run/sandbox-nethelper/%s.uid", a->table);
  struct stat st;
  uid_t creator = 0;
  int have_state = 0;
  if (stat(state_path, &st) == 0 && S_ISREG(st.st_mode)) {
    creator = st.st_uid;
    have_state = 1;
  }
  uid_t caller = getuid();
  if (caller != 0) {
    if (!have_state) {
      msg("tap teardown of %s denied: no ownership record", a->table);
      return -1;
    }
    if (caller != creator) {
      msg("tap teardown of %s denied: created by uid %u", a->table, (unsigned)creator);
      return -1;
    }
  }
  remove_veth(a->tap);
  unlink(state_path);
  return 0;
}

static int do_setup(const struct Args *a) {
  unsigned long prefix = 0;
  unsigned long pid = 0;
  parse_uint(a->prefix, &prefix, 30);
  parse_uint(a->pid, &pid, 4194304);
  struct in_addr gw;
  parse_ipv4(a->gateway, &gw);
  uint32_t gw_host = ntohl(gw.s_addr);
  uint32_t mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
  uint32_t subnet_host = gw_host & mask;
  char subnet[64];
  snprintf(
    subnet,
    sizeof(subnet),
    "%u.%u.%u.%u/%lu",
    (subnet_host >> 24) & 0xff,
    (subnet_host >> 16) & 0xff,
    (subnet_host >> 8) & 0xff,
    subnet_host & 0xff,
    prefix
  );
  char gw_cidr[96];
  snprintf(gw_cidr, sizeof(gw_cidr), "%s/%lu", a->gateway, prefix);

  /* Ensure bridge exists and is up. */
  if (!iface_exists(a->bridge)) {
    const char *add[] = {ip_bin, "link", "add", a->bridge, "type", "bridge", NULL};
    if (run_cmd(add) != 0) {
      msg("failed to create bridge %s", a->bridge);
      return -1;
    }
  }
  const char *up[] = {ip_bin, "link", "set", "dev", a->bridge, "up", NULL};
  if (run_cmd(up) != 0) {
    msg("failed to bring bridge %s up", a->bridge);
    return -1;
  }
  if (!bridge_has_addr(a->bridge, a->gateway, (int)prefix)) {
    const char *addr[] = {ip_bin, "addr", "add", gw_cidr, "dev", a->bridge, NULL};
    if (run_cmd(addr) != 0) {
      msg("failed to assign %s to bridge %s", gw_cidr, a->bridge);
      return -1;
    }
  }
  if (a->gateway6 && a->prefix6) {
    unsigned long prefix6 = 0;
    parse_uint(a->prefix6, &prefix6, 126);
    if (!bridge_has_addr6(a->bridge, a->gateway6, (int)prefix6)) {
      char gw6_cidr[160];
      snprintf(gw6_cidr, sizeof(gw6_cidr), "%s/%lu", a->gateway6, prefix6);
      const char *addr6[] = {ip_bin, "-6", "addr", "add", gw6_cidr, "dev", a->bridge, "nodad", NULL};
      if (run_cmd(addr6) != 0) {
        msg("failed to assign %s to bridge %s", gw6_cidr, a->bridge);
        return -1;
      }
    }
  }

  /* Replace any stale veth with the same name. */
  remove_veth(a->veth);
  const char *addv[] = {ip_bin, "link", "add", a->veth, "type", "veth", "peer", "name", a->peer, NULL};
  if (run_cmd(addv) != 0) {
    msg("failed to create veth pair %s/%s", a->veth, a->peer);
    return -1;
  }
  const char *master[] = {ip_bin, "link", "set", "dev", a->veth, "master", a->bridge, NULL};
  if (run_cmd(master) != 0) {
    msg("failed to attach %s to bridge %s", a->veth, a->bridge);
    remove_veth(a->veth);
    return -1;
  }
  const char *vethup[] = {ip_bin, "link", "set", "dev", a->veth, "up", NULL};
  if (run_cmd(vethup) != 0) {
    msg("failed to bring %s up", a->veth);
    remove_veth(a->veth);
    return -1;
  }
  const char *movens[] = {ip_bin, "link", "set", "dev", a->peer, "netns", a->pid, NULL};
  if (run_cmd(movens) != 0) {
    msg("failed to move %s into network namespace of pid %s", a->peer, a->pid);
    remove_veth(a->veth);
    return -1;
  }
  const char *rename_argv[] = {
    nsenter_bin,
    "-t",
    a->pid,
    "-n",
    "--preserve-credentials",
    "--",
    ip_bin,
    "link",
    "set",
    "dev",
    a->peer,
    "name",
    "eth0",
    NULL,
  };
  if (run_cmd(rename_argv) != 0) {
    msg("failed to rename %s to eth0 inside the namespace", a->peer);
    remove_veth(a->veth);
    return -1;
  }

  /* Host-side forwarding + masquerade table for this box subnet. */
  write_sysctl("/proc/sys/net/ipv4/ip_forward", "1\n");
  write_sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
  nft_delete_table(a->table);
  char script[2048];
  snprintf(
    script,
    sizeof(script),
    "add table ip %s\n"
    "add chain ip %s postrouting { type nat hook postrouting priority srcnat; }\n"
    "add rule ip %s postrouting ip saddr %s oifname != \"%s\" masquerade\n"
    "add chain ip %s forward { type filter hook forward priority filter; }\n"
    "add rule ip %s forward iifname \"%s\" accept\n"
    "add rule ip %s forward oifname \"%s\" ct state established,related accept\n",
    a->table,
    a->table,
    a->table,
    subnet,
    a->bridge,
    a->table,
    a->table,
    a->bridge,
    a->table,
    a->bridge
  );
  if (run_nft_script(script) != 0) {
    msg("failed to install nftables table %s", a->table);
    nft_delete_table(a->table);
    remove_veth(a->veth);
    return -1;
  }
  return 0;
}

static int do_teardown(const struct Args *a) {
  /* Ownership check: only the user who created this box's networking (or
   * root) may tear it down. The helper is setuid-root, so without this any
   * local user could delete another user's veth/nftables by guessing the
   * box name (veth/table names are derived from a public hash). */
  char state_path[256];
  snprintf(state_path, sizeof(state_path), "/run/sandbox-nethelper/%s.uid", a->table);
  struct stat st;
  uid_t creator = 0;
  int have_state = 0;
  if (stat(state_path, &st) == 0 && S_ISREG(st.st_mode)) {
    creator = st.st_uid;
    have_state = 1;
  }
  uid_t caller = getuid();
  if (have_state && caller != 0 && caller != creator) {
    msg("teardown of %s denied: created by uid %u", a->table, (unsigned)creator);
    return -1;
  }
  if (!have_state && caller != 0) {
    /* No state file: refuse unless the caller happens to own the processes
     * currently using the veth (best-effort signal of ownership). */
    msg("teardown of %s denied: no ownership record", a->table);
    return -1;
  }
  remove_veth(a->veth);
  nft_delete_table(a->table);
  if (bridge_empty(a->bridge)) {
    const char *del[] = {ip_bin, "link", "del", "dev", a->bridge, NULL};
    char out[256];
    run_cmd_capture(del, out, sizeof(out));
  }
  unlink(state_path);
  return 0;
}

static int write_state_file_key(const char *key) {
  mkdir("/run/sandbox-nethelper", 0755);
  char state_path[256];
  snprintf(state_path, sizeof(state_path), "/run/sandbox-nethelper/%s.uid", key);
  FILE *f = fopen(state_path, "w");
  if (!f) return -1;
  fprintf(f, "%u\n", (unsigned)getuid());
  fclose(f);
  /* Only the creating user (and root) may read/remove the record. */
  chmod(state_path, 0600);
  if (chown(state_path, getuid(), getgid()) != 0) {
    /* best effort: the file is owned by root otherwise */
  }
  return 0;
}

static int write_state_file(const struct Args *a) {
  return write_state_file_key(a->table);
}

int main(int argc, char **argv) {
  clearenv();
  setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
  setenv("LC_ALL", "C", 1);
  resolve_bins();
  if (argc < 2) {
    msg("usage: sandbox-nethelper setup|teardown ...");
    return 2;
  }
  if (geteuid() != 0) {
    msg("must be root (install setuid root or run via a privileged wrapper)");
    return 1;
  }
  int is_setup = !strcmp(argv[1], "setup");
  int is_teardown = !strcmp(argv[1], "teardown");
  int is_tap_setup = !strcmp(argv[1], "tap-setup");
  int is_tap_teardown = !strcmp(argv[1], "tap-teardown");
  if (!is_setup && !is_teardown && !is_tap_setup && !is_tap_teardown) {
    msg("unknown command");
    return 2;
  }
  struct Args args;
  if (parse_args(argc, argv, &args) != 0) {
    msg("invalid arguments");
    return 2;
  }
  if (is_tap_setup || is_tap_teardown) {
    if (validate_common(&args, is_tap_setup, 1) != 0) return 2;
    if (is_tap_setup) {
      if (do_tap_setup(&args) != 0) return 1;
      write_state_file_key(args.table);
    } else {
      if (do_tap_teardown(&args) != 0) return 1;
    }
    return 0;
  }
  if (validate_common(&args, is_setup, 0) != 0) return 2;
  if (is_setup) {
    if (do_setup(&args) != 0) return 1;
    write_state_file(&args);
  } else {
    if (do_teardown(&args) != 0) return 1;
  }
  return 0;
}
