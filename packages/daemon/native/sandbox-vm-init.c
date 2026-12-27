/*
 * sandbox-vm-init: PID 1 init + control agent for Sandbox microVM boxes.
 *
 * Boots from the initramfs, loads virtio/9p/overlay modules from /mods,
 * mounts the host root read-only over 9p and an ext4 (or tmpfs) upper,
 * builds an overlayfs root, chroots into it and serves a simple line
 * protocol over a virtio-serial port named "sandbox.ctrl".
 *
 * Protocol (tab-separated, newline-delimited, all variable strings base64):
 *   host -> guest: SETUP id hostname hide mask machineid resolv [spoof_mounts sysctls]
 *                  RUN id command cwd env uid gid flags [cols rows]
 *                  INPUT id data | RESIZE id cols rows | CLOSE id
 *                  PROCS id | POWEROFF id | PING id
 *   guest -> host: HELLO 1 kernel
 *                  OK id | STARTED id pid | OUT id stream data
 *                  EXIT id code signal | ERROR id message | PROCS id data
 *                  PONG id
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <net/if.h>
#include <net/route.h>
#include <time.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef SYS_finit_module
#define SYS_finit_module 313
#endif

#define MAX_JOBS 64
#define MAX_LINE (4 * 1024 * 1024)

static int g_console_fd = -1;

static void msg(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  if (g_console_fd >= 0) {
    vdprintf(g_console_fd, fmt, ap);
  } else {
    vdprintf(1, fmt, ap);
  }
  va_end(ap);
}

static void ensure_dir(const char *path, mode_t mode) {
  if (mkdir(path, mode) != 0 && errno != EEXIST) {
    /* ignore */
  }
}

static void poweroff_now(void) {
  sync();
  reboot(LINUX_REBOOT_CMD_POWER_OFF);
  for (;;) pause();
}

static void sleep_ms(int ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
}

/* ---------- base64 ---------- */

static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const unsigned char *data, size_t len) {
  size_t out_len = 4 * ((len + 2) / 3);
  char *out = malloc(out_len + 1);
  if (!out) return NULL;
  size_t i = 0, j = 0;
  while (i < len) {
    uint32_t a = i < len ? data[i++] : 0;
    uint32_t b = i < len ? data[i++] : 0;
    uint32_t c = i < len ? data[i++] : 0;
    uint32_t triple = (a << 16) | (b << 8) | c;
    out[j++] = b64_table[(triple >> 18) & 0x3f];
    out[j++] = b64_table[(triple >> 12) & 0x3f];
    out[j++] = b64_table[(triple >> 6) & 0x3f];
    out[j++] = b64_table[triple & 0x3f];
  }
  size_t mod = len % 3;
  if (mod == 1) {
    out[out_len - 1] = '=';
    out[out_len - 2] = '=';
  } else if (mod == 2) {
    out[out_len - 1] = '=';
  }
  out[out_len] = '\0';
  return out;
}

static int b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static unsigned char *b64_decode(const char *in, size_t *out_len) {
  size_t n = strlen(in);
  unsigned char *out = malloc((n / 4) * 3 + 4);
  if (!out) return NULL;
  size_t j = 0;
  int val = 0, valb = -8;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c == '=') break;
    int d = b64_val(c);
    if (d < 0) continue;
    val = (val << 6) + d;
    valb += 6;
    if (valb >= 0) {
      out[j++] = (unsigned char)((val >> valb) & 0xff);
      valb -= 8;
    }
  }
  out[j] = '\0';
  if (out_len) *out_len = j;
  return out;
}

static char *b64_decode_str(const char *in) {
  size_t n = 0;
  unsigned char *raw = b64_decode(in, &n);
  if (!raw) return NULL;
  /* raw is already NUL-terminated by allocator at [n] */
  return (char *)raw;
}

/* ---------- control channel ---------- */

static int write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

static void send_line(int fd, const char *fmt, ...) {
  if (fd < 0) return;
  char stackbuf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(stackbuf, sizeof(stackbuf), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if ((size_t)n < sizeof(stackbuf)) {
    if (write_all(fd, stackbuf, (size_t)n) != 0) return;
    return;
  }
  char *buf = malloc((size_t)n + 1);
  if (!buf) return;
  va_start(ap, fmt);
  vsnprintf(buf, (size_t)n + 1, fmt, ap);
  va_end(ap);
  write_all(fd, buf, (size_t)n);
  free(buf);
}

static void send_b64_field(int fd, const char *prefix, const char *id, const char *stream, const unsigned char *data, size_t len) {
  char *b64 = b64_encode(data, len);
  if (!b64) return;
  if (stream) {
    send_line(fd, "%s\t%s\t%s\t%s\n", prefix, id, stream, b64);
  } else {
    send_line(fd, "%s\t%s\t%s\n", prefix, id, b64);
  }
  free(b64);
}

static void send_error(int fd, const char *id, const char *message) {
  char *b64 = b64_encode((const unsigned char *)message, strlen(message));
  if (!b64) return;
  send_line(fd, "ERROR\t%s\t%s\n", id && *id ? id : "-", b64);
  free(b64);
}

static int find_control_port(char *out, size_t out_len) {
  const char *base = "/sys/class/virtio-ports";
  DIR *d = opendir(base);
  if (!d) return -1;
  struct dirent *e;
  int found = -1;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.') continue;
    char namepath[512];
    snprintf(namepath, sizeof(namepath), "%s/%s/name", base, e->d_name);
    FILE *f = fopen(namepath, "r");
    if (!f) continue;
    char name[128] = {0};
    if (fgets(name, sizeof(name), f)) {
      size_t n = strlen(name);
      while (n > 0 && (name[n - 1] == '\n' || name[n - 1] == '\r' || name[n - 1] == ' ')) name[--n] = '\0';
      if (strcmp(name, "sandbox.ctrl") == 0) {
        snprintf(out, out_len, "/dev/%s", e->d_name);
        found = 0;
        fclose(f);
        break;
      }
    }
    fclose(f);
  }
  closedir(d);
  return found;
}

static int open_control_port(void) {
  char dev[256];
  for (int i = 0; i < 100; i++) {
    if (find_control_port(dev, sizeof(dev)) == 0) {
      int fd = open(dev, O_RDWR | O_CLOEXEC);
      if (fd >= 0) return fd;
    }
    sleep_ms(50);
  }
  return -1;
}

static void send_hello(int fd) {
  struct utsname u;
  memset(&u, 0, sizeof(u));
  uname(&u);
  char *b64 = b64_encode((const unsigned char *)u.release, strlen(u.release));
  if (b64) {
    send_line(fd, "HELLO\t1\t%s\n", b64);
    free(b64);
  } else {
    send_line(fd, "HELLO\t1\t\n");
  }
}

/* ---------- boot setup ---------- */

static void load_modules(void) {
  FILE *f = fopen("/mods/load.list", "r");
  if (!f) return;
  char line[512];
  while (fgets(line, sizeof(line), f)) {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = '\0';
    if (n == 0) continue;
    char path[640];
    snprintf(path, sizeof(path), "/mods/%s", line);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      msg("vm-init: open module %s failed: %s\n", line, strerror(errno));
      continue;
    }
    int r = (int)syscall(SYS_finit_module, fd, "", 0);
    if (r != 0 && errno != EEXIST) {
      msg("vm-init: load module %s failed: %s\n", line, strerror(errno));
    }
    close(fd);
  }
  fclose(f);
}

/* Monotonic boot-time trace: printed only with sandbox.trace=1 on the cmdline. */
static long boot_t0_ms = -1;
static int trace_enabled = 0;
static void trace_phase(const char *what) {
  if (!trace_enabled) return;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  long ms = ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
  if (boot_t0_ms < 0) boot_t0_ms = ms;
  msg("vm-init-trace: %s at +%ldms\n", what, ms - boot_t0_ms);
}

static void cmdline_param(const char *key, char *out, size_t out_len) {
  out[0] = '\0';
  FILE *f = fopen("/proc/cmdline", "r");
  if (!f) return;
  char buf[4096];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = '\0';
  size_t klen = strlen(key);
  char *p = buf;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == '\n') p++;
    if (!*p) break;
    char *start = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    char saved = *p;
    *p = '\0';
    if (strncmp(start, key, klen) == 0 && start[klen] == '=') {
      snprintf(out, out_len, "%s", start + klen + 1);
      *p = saved;
      break;
    }
    *p = saved;
  }
}

static char g_net_iface[IFNAMSIZ] = "eth0";
static int g_net_user = 0;

static void configure_net(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) return;
  struct ifreq ifr;
  /* loopback */
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
  if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    ioctl(s, SIOCSIFFLAGS, &ifr);
  }
  /* find first non-lo interface (virtio-net probe may be asynchronous) */
  char ifname[IFNAMSIZ] = "eth0";
  int found_if = 0;
  for (int attempt = 0; attempt < 100 && !found_if; attempt++) {
    DIR *d = opendir("/sys/class/net");
    if (d) {
      struct dirent *e;
      while ((e = readdir(d))) {
        if (e->d_name[0] == '.' || strcmp(e->d_name, "lo") == 0) continue;
        snprintf(ifname, sizeof(ifname), "%s", e->d_name);
        found_if = 1;
        break;
      }
      closedir(d);
    }
    if (!found_if) sleep_ms(50);
  }
  if (!found_if) {
    msg("vm-init: no network interface found for user-mode networking\n");
  } else {
    snprintf(g_net_iface, sizeof(g_net_iface), "%s", ifname);
    g_net_user = 1;
  }
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
  struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
  sin->sin_family = AF_INET;
  inet_pton(AF_INET, "10.0.2.15", &sin->sin_addr);
  if (ioctl(s, SIOCSIFADDR, &ifr) != 0) {
    msg("vm-init: set addr %s failed: %s\n", ifname, strerror(errno));
  }
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
  sin = (struct sockaddr_in *)&ifr.ifr_netmask;
  sin->sin_family = AF_INET;
  inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
  ioctl(s, SIOCSIFNETMASK, &ifr);
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
  if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    ioctl(s, SIOCSIFFLAGS, &ifr);
  }
  struct rtentry rt;
  memset(&rt, 0, sizeof(rt));
  struct sockaddr_in *dst = (struct sockaddr_in *)&rt.rt_dst;
  struct sockaddr_in *gw = (struct sockaddr_in *)&rt.rt_gateway;
  struct sockaddr_in *mask = (struct sockaddr_in *)&rt.rt_genmask;
  dst->sin_family = AF_INET;
  dst->sin_addr.s_addr = INADDR_ANY;
  gw->sin_family = AF_INET;
  inet_pton(AF_INET, "10.0.2.2", &gw->sin_addr);
  mask->sin_family = AF_INET;
  mask->sin_addr.s_addr = INADDR_ANY;
  rt.rt_flags = RTF_UP | RTF_GATEWAY;
  rt.rt_dev = ifname;
  if (ioctl(s, SIOCADDRT, &rt) != 0 && errno != EEXIST) {
    msg("vm-init: add default route failed: %s\n", strerror(errno));
  }
  close(s);
}

#ifndef SIOCDIFADDR
#define SIOCDIFADDR 0x8936
#endif

static void set_guest_ip(const char *cidr) {
  if (!g_net_user || !cidr || !*cidr) return;
  char ip[64];
  int prefix = 24;
  const char *slash = strchr(cidr, '/');
  if (slash) {
    size_t n = (size_t)(slash - cidr);
    if (n >= sizeof(ip)) return;
    memcpy(ip, cidr, n);
    ip[n] = '\0';
    prefix = atoi(slash + 1);
    if (prefix < 1 || prefix > 32) prefix = 24;
  } else {
    snprintf(ip, sizeof(ip), "%s", cidr);
  }
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) return;
  struct ifreq ifr;
  struct sockaddr_in *sin;
  /* Remove the default QEMU user-net address first. */
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, g_net_iface, IFNAMSIZ - 1);
  sin = (struct sockaddr_in *)&ifr.ifr_addr;
  sin->sin_family = AF_INET;
  inet_pton(AF_INET, "10.0.2.15", &sin->sin_addr);
  ioctl(s, SIOCDIFADDR, &ifr);
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, g_net_iface, IFNAMSIZ - 1);
  sin = (struct sockaddr_in *)&ifr.ifr_addr;
  sin->sin_family = AF_INET;
  if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1) {
    close(s);
    return;
  }
  if (ioctl(s, SIOCSIFADDR, &ifr) != 0) {
    msg("vm-init: set guest ip %s failed: %s\n", ip, strerror(errno));
  }
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, g_net_iface, IFNAMSIZ - 1);
  sin = (struct sockaddr_in *)&ifr.ifr_netmask;
  sin->sin_family = AF_INET;
  uint32_t mask = prefix == 0 ? 0u : htonl(~((1u << (32 - prefix)) - 1u));
  sin->sin_addr.s_addr = mask;
  ioctl(s, SIOCSIFNETMASK, &ifr);
  close(s);
}

static void copy_file(const char *src, const char *dst, mode_t mode);
static void mkdir_p(const char *path, mode_t mode);

static void bind_mount_file(const char *src, const char *dst) {
  struct stat st;
  if (lstat(src, &st) != 0) return;
  if (lstat(dst, &st) != 0) {
    int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
      msg("vm-init: tls/io target %s unavailable: %s\n", dst, strerror(errno));
      return;
    }
    close(fd);
  }
  if (mount(src, dst, NULL, MS_BIND, NULL) != 0) {
    msg("vm-init: bind %s -> %s failed: %s\n", src, dst, strerror(errno));
  }
}

static void setup_tls_mounts(void) {
  ensure_dir("/run/.sandbox-tls", 0755);
  if (mount("tlsroot", "/run/.sandbox-tls", "9p", 0,
            "trans=virtio,version=9p2000.L,ro,cache=mmap") != 0) {
    msg("vm-init: mount 9p tlsroot failed: %s\n", strerror(errno));
    return;
  }
  copy_file("/run/.sandbox-tls/ca.crt", "/tmp/.sandbox-ca.crt", 0644);
  copy_file("/run/.sandbox-tls/ca-bundle.pem", "/tmp/.sandbox-ca-bundle.pem", 0644);
  copy_file("/run/.sandbox-tls/setup.sh", "/tmp/.sandbox-tls-setup", 0755);
  copy_file("/run/.sandbox-tls/firefox-ext.xpi", "/tmp/.sandbox-firefox-ext.xpi", 0644);
  struct stat st;
  if (lstat("/run/.sandbox-tls/ext-chromium", &st) == 0) {
    ensure_dir("/tmp/.sandbox-browser-ext", 0755);
    if (mount("/run/.sandbox-tls/ext-chromium", "/tmp/.sandbox-browser-ext", NULL, MS_BIND, NULL) != 0) {
      msg("vm-init: bind chromium extension failed: %s\n", strerror(errno));
    }
  }
  static const char *bundleTargets[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    NULL,
  };
  for (int i = 0; bundleTargets[i]; i++) {
    if (lstat(bundleTargets[i], &st) == 0) {
      bind_mount_file("/run/.sandbox-tls/ca-bundle.pem", bundleTargets[i]);
    }
  }
  static const char *chromiumPolicies[] = {
    "/etc/chromium/policies/managed/sandbox-ca.json",
    "/etc/opt/chrome/policies/managed/sandbox-ca.json",
    "/etc/opt/edge/policies/managed/sandbox-ca.json",
    "/etc/opt/helium/policies/managed/sandbox-ca.json",
    NULL,
  };
  for (int i = 0; chromiumPolicies[i]; i++) {
    char parent[1024];
    snprintf(parent, sizeof(parent), "%s", chromiumPolicies[i]);
    char *slash = strrchr(parent, '/');
    if (slash && slash != parent) {
      *slash = '\0';
      mkdir_p(parent, 0755);
    }
    bind_mount_file("/run/.sandbox-tls/chromium-policy.json", chromiumPolicies[i]);
  }
  mkdir_p("/etc/firefox/policies", 0755);
  bind_mount_file("/run/.sandbox-tls/firefox-policy.json", "/etc/firefox/policies/policies.json");
}

static void spawn_guest_daemon(const char *path, const char *arg) {
  if (access(path, X_OK) != 0) return;
  pid_t pid = fork();
  if (pid < 0) return;
  if (pid == 0) {
    setsid();
    int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (dn >= 0) {
      dup2(dn, 0);
      dup2(dn, 1);
      dup2(dn, 2);
      if (dn > 2) close(dn);
    }
    execl(path, path, arg, (char *)NULL);
    _exit(127);
  }
}

static void run_guest_nft(const char *rules) {
  const char *nft = access("/usr/sbin/nft", X_OK) == 0 ? "/usr/sbin/nft" : "/usr/bin/nft";
  if (access(nft, X_OK) != 0) {
    msg("vm-init: nft binary not found for %s\n", rules);
    return;
  }
  pid_t pid = fork();
  if (pid < 0) return;
  if (pid == 0) {
    execl(nft, "nft", "-f", rules, (char *)NULL);
    _exit(127);
  }
  int status = 0;
  if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    msg("vm-init: nft -f %s failed (status=%d)\n", rules, status);
  }
}

static void setup_io_mounts(void) {
  ensure_dir("/run/.sandbox-io", 0755);
  if (mount("guestio", "/run/.sandbox-io", "9p", 0,
            "trans=virtio,version=9p2000.L,cache=mmap") != 0) {
    msg("vm-init: mount 9p guestio failed: %s\n", strerror(errno));
    return;
  }
  bind_mount_file("/run/.sandbox-io/cmdline.rules", "/tmp/.sandbox-cmdline.rules");
  bind_mount_file("/run/.sandbox-io/audit.log", "/tmp/.sandbox-audit.log");
  bind_mount_file("/run/.sandbox-io/trace.log", "/tmp/.sandbox-trace.log");
  if (access("/run/.sandbox-io/dns.conf", R_OK) == 0) {
    spawn_guest_daemon("/run/.sandbox-vm-dns", "/run/.sandbox-io/dns.conf");
  }
  if (access("/run/.sandbox-io/tls-relay.conf", R_OK) == 0) {
    spawn_guest_daemon("/run/.sandbox-vm-tlsrelay", "/run/.sandbox-io/tls-relay.conf");
  }
  if (access("/run/.sandbox-io/proxy-relay.conf", R_OK) == 0) {
    spawn_guest_daemon("/run/.sandbox-vm-tlsrelay", "/run/.sandbox-io/proxy-relay.conf");
  }
  if (access("/run/.sandbox-io/nft.rules", R_OK) == 0) {
    run_guest_nft("/run/.sandbox-io/nft.rules");
  }
}

static int mount_rootfs(void) {
  char root_mode[32];
  char net_mode[32];
  char spoof_mode[16];
  char tls_mode[16];
  char io_mode[16];
  char trace_flag[8];

  ensure_dir("/proc", 0755);
  ensure_dir("/sys", 0755);
  ensure_dir("/dev", 0755);
  ensure_dir("/tmp", 0777);
  ensure_dir("/run", 0755);
  mount("proc", "/proc", "proc", 0, NULL);
  mount("sysfs", "/sys", "sysfs", 0, NULL);
  mount("devtmpfs", "/dev", "devtmpfs", 0, "mode=0755");
  if (g_console_fd < 0) {
    g_console_fd = open("/dev/console", O_RDWR | O_CLOEXEC);
    if (g_console_fd >= 0) {
      dup2(g_console_fd, 0);
      dup2(g_console_fd, 1);
      dup2(g_console_fd, 2);
    }
  }

  cmdline_param("sandbox.root", root_mode, sizeof(root_mode));
  if (root_mode[0] == '\0') strcpy(root_mode, "overlay");
  cmdline_param("sandbox.net", net_mode, sizeof(net_mode));
  cmdline_param("sandbox.spoof", spoof_mode, sizeof(spoof_mode));
  if (spoof_mode[0] == '\0') strcpy(spoof_mode, "0");
  cmdline_param("sandbox.tls", tls_mode, sizeof(tls_mode));
  if (tls_mode[0] == '\0') strcpy(tls_mode, "0");
  cmdline_param("sandbox.io", io_mode, sizeof(io_mode));
  if (io_mode[0] == '\0') strcpy(io_mode, "0");
  cmdline_param("sandbox.trace", trace_flag, sizeof(trace_flag));
  if (strcmp(trace_flag, "1") == 0) trace_enabled = 1;

  load_modules();
  trace_phase("modules loaded");

  if (strcmp(net_mode, "user") == 0) configure_net();

  ensure_dir("/mnt", 0755);
  ensure_dir("/mnt/host", 0755);
  ensure_dir("/mnt/disk", 0755);
  ensure_dir("/newroot", 0755);

  if (mount("hostroot", "/mnt/host", "9p", 0, "trans=virtio,version=9p2000.L,ro,cache=mmap") != 0) {
    msg("vm-init: mount 9p hostroot failed: %s\n", strerror(errno));
    return -1;
  }
  trace_phase("9p hostroot mounted");

  if (strcmp(root_mode, "readonly") == 0) {
    if (mount("/mnt/host", "/newroot", NULL, MS_BIND | MS_REC, NULL) != 0) {
      msg("vm-init: bind readonly root failed: %s\n", strerror(errno));
      return -1;
    }
    mount(NULL, "/newroot", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
  } else {
    if (strcmp(root_mode, "ephemeral") == 0) {
      if (mount("tmpfs", "/mnt/disk", "tmpfs", 0, "size=50%") != 0) {
        msg("vm-init: mount tmpfs upper failed: %s\n", strerror(errno));
        return -1;
      }
    } else {
      int mounted = mount("/dev/vda", "/mnt/disk", "ext4", 0, "rw") == 0;
      if (!mounted) {
        /* First boot of a LUKS-encrypted layered image: the payload is
         * empty until the guest formats it (the host cannot mkfs inside
         * LUKS). Host binaries run via the host dynamic loader against the
         * read-only 9p share (the initramfs has no libc of its own). */
        char mkfs_flag[16];
        cmdline_param("sandbox.mkfs", mkfs_flag, sizeof(mkfs_flag));
        if (strcmp(mkfs_flag, "1") == 0) {
          msg("vm-init: formatting the upper disk (first boot)\n");
          pid_t pid = fork();
          if (pid == 0) {
            /* mke2fs.conf ships in the initramfs; libs come from the host share. */
            const char *ld = "/mnt/host/usr/lib64/ld-linux-x86-64.so.2";
            const char *libpath = "/mnt/host/usr/lib64:/mnt/host/usr/lib:/mnt/host/lib64:/mnt/host/lib";
            execl(ld, "ld.so", "--library-path", libpath, "/mnt/host/usr/sbin/mke2fs", "-q", "-F", "/dev/vda", (char *)NULL);
            _exit(127);
          }
          int st = 0;
          if (pid > 0) waitpid(pid, &st, 0);
          mounted = mount("/dev/vda", "/mnt/disk", "ext4", 0, "rw") == 0;
        }
      }
      if (!mounted) {
        msg("vm-init: mount ext4 upper failed: %s\n", strerror(errno));
        return -1;
      }
    }
    trace_phase("upper mounted");
    ensure_dir("/mnt/disk/upper", 0755);
    ensure_dir("/mnt/disk/work", 0755);
    if (mount("overlay", "/newroot", "overlay", 0,
              "lowerdir=/mnt/host,upperdir=/mnt/disk/upper,workdir=/mnt/disk/work") != 0) {
      msg("vm-init: mount overlay root failed: %s\n", strerror(errno));
      return -1;
    }
  }

  ensure_dir("/newroot/proc", 0755);
  ensure_dir("/newroot/sys", 0755);
  ensure_dir("/newroot/dev", 0755);
  ensure_dir("/newroot/tmp", 01777);
  ensure_dir("/newroot/run", 0755);
  ensure_dir("/newroot/dev/pts", 0755);
  ensure_dir("/newroot/dev/shm", 01777);
  mount("proc", "/newroot/proc", "proc", 0, NULL);
  mount("sysfs", "/newroot/sys", "sysfs", 0, NULL);
  mount("devtmpfs", "/newroot/dev", "devtmpfs", 0, "mode=0755");
  mount("tmpfs", "/newroot/tmp", "tmpfs", 0, "mode=1777");
  mount("tmpfs", "/newroot/run", "tmpfs", 0, "mode=0755");
  copy_file("/libsandbox-audit.so", "/newroot/run/.sandbox-audit.so", 0755);
  copy_file("/sandbox-launcher", "/newroot/run/.sandbox-launcher", 0755);
  copy_file("/sandbox-vm-dns", "/newroot/run/.sandbox-vm-dns", 0755);
  copy_file("/sandbox-vm-tlsrelay", "/newroot/run/.sandbox-vm-tlsrelay", 0755);
  ensure_dir("/newroot/dev/pts", 0755);
  ensure_dir("/newroot/dev/shm", 01777);
  mount("devpts", "/newroot/dev/pts", "devpts", 0, "newinstance,ptmxmode=0666,mode=0620");
  mount("tmpfs", "/newroot/dev/shm", "tmpfs", 0, "mode=1777");
  unlink("/newroot/dev/ptmx");
  symlink("pts/ptmx", "/newroot/dev/ptmx");

  if (chroot("/newroot") != 0) {
    msg("vm-init: chroot failed: %s\n", strerror(errno));
    return -1;
  }
  trace_phase("chroot done");
  if (chdir("/") != 0) {
    /* ignore */
  }
  if (strcmp(spoof_mode, "1") == 0) {
    ensure_dir("/run/.sandbox-spoof", 0755);
    if (mount("spoofroot", "/run/.sandbox-spoof", "9p", 0,
              "trans=virtio,version=9p2000.L,ro,cache=mmap") != 0) {
      msg("vm-init: mount 9p spoofroot failed: %s\n", strerror(errno));
    }
  }
  if (strcmp(tls_mode, "1") == 0) setup_tls_mounts();
  if (strcmp(io_mode, "1") == 0) setup_io_mounts();
  return 0;
}

/* ---------- guest setup from host ---------- */

static void decode_path_list(const char *b64, char ***out, int *count) {
  *out = NULL;
  *count = 0;
  if (!b64 || !*b64) return;
  size_t len = 0;
  unsigned char *raw = b64_decode(b64, &len);
  if (!raw) return;
  int cap = 8;
  char **list = calloc((size_t)cap, sizeof(char *));
  int n = 0;
  size_t pos = 0;
  while (pos < len) {
    size_t start = pos;
    while (pos < len && raw[pos] != '\0') pos++;
    if (pos > start) {
      if (n >= cap) {
        cap *= 2;
        list = realloc(list, (size_t)cap * sizeof(char *));
      }
      list[n] = strndup((char *)raw + start, pos - start);
      n++;
    }
    if (pos < len) pos++;
  }
  free(raw);
  *out = list;
  *count = n;
}

static void free_path_list(char **list, int count) {
  if (!list) return;
  for (int i = 0; i < count; i++) free(list[i]);
  free(list);
}

static void apply_mask_path(const char *path, int hide) {
  if (!path || !*path) return;
  if (strcmp(path, "/") == 0 || strcmp(path, "/proc") == 0 || strcmp(path, "/sys") == 0 ||
      strcmp(path, "/dev") == 0 || strcmp(path, "/tmp") == 0 || strcmp(path, "/run") == 0) {
    return;
  }
  struct stat st;
  if (lstat(path, &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    const char *opts = hide ? "size=64k,mode=000" : "size=1m,mode=0755";
    if (mount("tmpfs", path, "tmpfs", 0, opts) != 0) {
      msg("vm-init: mask dir %s failed: %s\n", path, strerror(errno));
    }
  } else {
    static int counter = 0;
    char empty[128];
    snprintf(empty, sizeof(empty), "/run/.sbx-mask-%d", counter++);
    int fd = open(empty, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      close(fd);
      if (mount(empty, path, NULL, MS_BIND, NULL) != 0) {
        msg("vm-init: mask file %s failed: %s\n", path, strerror(errno));
      }
    }
  }
}

static void write_file_or_bind(const char *target, const char *data, size_t len,
                               mode_t mode, const char *run_path) {
  int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd >= 0) {
    int ok = write_all(fd, data, len) == 0;
    close(fd);
    if (ok) return;
  }
  /* Read-only root: keep content on the /run tmpfs and bind-mount it over the existing file. */
  int rfd = open(run_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (rfd < 0) {
    msg("vm-init: write %s failed: %s\n", target, strerror(errno));
    return;
  }
  int wok = write_all(rfd, data, len) == 0;
  close(rfd);
  if (!wok) {
    msg("vm-init: write %s failed\n", run_path);
    return;
  }
  struct stat st;
  if (lstat(target, &st) != 0) {
    msg("vm-init: bind %s failed: %s\n", target, strerror(errno));
    return;
  }
  if (mount(run_path, target, NULL, MS_BIND, NULL) != 0) {
    msg("vm-init: bind %s failed: %s\n", target, strerror(errno));
  }
}

static void mkdir_p(const char *path, mode_t mode) {
  char tmp[1024];
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t len = strlen(tmp);
  if (len == 0) return;
  if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      mkdir(tmp, mode);
      *p = '/';
    }
  }
  mkdir(tmp, mode);
}

static void copy_file(const char *src, const char *dst, mode_t mode) {
  int in = open(src, O_RDONLY | O_CLOEXEC);
  if (in < 0) return;
  int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (out < 0) {
    close(in);
    return;
  }
  char buf[65536];
  ssize_t n;
  while ((n = read(in, buf, sizeof(buf))) > 0) {
    if (write_all(out, buf, (size_t)n) != 0) break;
  }
  fchmod(out, mode);
  close(in);
  close(out);
}

static void apply_spoof_mounts(const char *b64) {
  if (!b64 || !*b64) return;
  char **pairs = NULL;
  int count = 0;
  decode_path_list(b64, &pairs, &count);
  for (int i = 0; i + 1 < count; i += 2) {
    const char *rel = pairs[i];
    const char *target = pairs[i + 1];
    if (!rel || !*rel || !target || !*target) continue;
    char source[1024];
    snprintf(source, sizeof(source), "/run/.sandbox-spoof/%s", rel);
    struct stat sst, tst;
    if (lstat(source, &sst) != 0) {
      msg("vm-init: spoof source %s missing\n", source);
      continue;
    }
    if (lstat(target, &tst) != 0) {
      if (strncmp(target, "/sys/", 5) == 0 || strncmp(target, "/proc/", 6) == 0) {
        /* Kernel fs is read-only; the LD_PRELOAD shim redirects these paths to /run/.sandbox-spoof. */
        continue;
      }
      if (S_ISDIR(sst.st_mode)) {
        mkdir_p(target, 0755);
      } else {
        char parent[1024];
        snprintf(parent, sizeof(parent), "%s", target);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
          *slash = '\0';
          mkdir_p(parent, 0755);
        }
        int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) close(fd);
      }
      if (lstat(target, &tst) != 0) {
        msg("vm-init: spoof target %s unavailable\n", target);
        continue;
      }
    }
    if (mount(source, target, NULL, MS_BIND, NULL) != 0) {
      msg("vm-init: bind spoof %s -> %s failed: %s\n", source, target, strerror(errno));
    }
  }
  free_path_list(pairs, count);
}

static void apply_sysctls(const char *b64) {
  if (!b64 || !*b64) return;
  char **pairs = NULL;
  int count = 0;
  decode_path_list(b64, &pairs, &count);
  for (int i = 0; i + 1 < count; i += 2) {
    const char *rel = pairs[i];
    const char *val = pairs[i + 1];
    if (!rel || !*rel || !val) continue;
    char path[512];
    snprintf(path, sizeof(path), "/proc/sys/%s", rel);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
      msg("vm-init: sysctl %s open failed: %s\n", path, strerror(errno));
      continue;
    }
    char line[128];
    int n = snprintf(line, sizeof(line), "%s\n", val);
    if (n > 0) write_all(fd, line, (size_t)n);
    close(fd);
  }
  free_path_list(pairs, count);
}

static long g_mem_mb = 0;
static int g_drop_caps = 0;

static void write_run_and_bind(const char *run_path, const char *data, size_t len,
                               const char *target, mode_t mode) {
  int fd = open(run_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0) {
    msg("vm-init: write %s failed: %s\n", run_path, strerror(errno));
    return;
  }
  if (write_all(fd, data, len) != 0) {
    msg("vm-init: write %s failed\n", run_path);
    close(fd);
    return;
  }
  close(fd);
  bind_mount_file(run_path, target);
}

static void write_sysctl_value(const char *path, const char *value) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return;
  char line[64];
  int n = snprintf(line, sizeof(line), "%s\n", value);
  if (n > 0) write_all(fd, line, (size_t)n);
  close(fd);
}

static void apply_setup(const char *hostname_b64, const char *hide_b64, const char *mask_b64,
                        const char *machineid_b64, const char *resolv_b64,
                        const char *spoof_mounts_b64, const char *sysctls_b64,
                        const char *passwd_b64, const char *group_b64, const char *home_b64,
                        const char *home_uid_s, const char *home_gid_s, const char *mem_mb_s,
                        const char *flags_b64, const char *guest_ip_b64) {
  char *hostname = b64_decode_str(hostname_b64);
  if (hostname && *hostname) {
    if (sethostname(hostname, strlen(hostname)) != 0) {
      msg("vm-init: sethostname failed: %s\n", strerror(errno));
    }
    char line[300];
    int n = snprintf(line, sizeof(line), "%s\n", hostname);
    if (n > 0 && (size_t)n < sizeof(line)) {
      write_file_or_bind("/etc/hostname", line, (size_t)n, 0644, "/run/sandbox-hostname");
    }
  }
  free(hostname);

  char *machineid = b64_decode_str(machineid_b64);
  if (machineid && *machineid) {
    char line[300];
    int n = snprintf(line, sizeof(line), "%s\n", machineid);
    if (n > 0 && (size_t)n < sizeof(line)) {
      write_file_or_bind("/etc/machine-id", line, (size_t)n, 0444, "/run/sandbox-machine-id");
      write_file_or_bind("/var/lib/dbus/machine-id", line, (size_t)n, 0444, "/run/sandbox-dbus-machine-id");
    }
  }
  free(machineid);

  char *resolv = b64_decode_str(resolv_b64);
  if (resolv && *resolv) {
    unlink("/etc/resolv.conf");
    int fd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
      write_all(fd, resolv, strlen(resolv));
      close(fd);
    } else {
      /* Read-only root: provide resolv.conf via a bind mount from /run. */
      int rfd = open("/run/sandbox-resolv.conf", O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (rfd >= 0) {
        write_all(rfd, resolv, strlen(resolv));
        close(rfd);
        if (mount("/run/sandbox-resolv.conf", "/etc/resolv.conf", NULL, MS_BIND, NULL) != 0) {
          msg("vm-init: bind resolv.conf failed: %s\n", strerror(errno));
        }
      }
    }
  }
  free(resolv);

  char **hide = NULL;
  int hide_n = 0;
  decode_path_list(hide_b64, &hide, &hide_n);
  for (int i = 0; i < hide_n; i++) apply_mask_path(hide[i], 1);
  free_path_list(hide, hide_n);

  char **mask = NULL;
  int mask_n = 0;
  decode_path_list(mask_b64, &mask, &mask_n);
  for (int i = 0; i < mask_n; i++) apply_mask_path(mask[i], 0);
  free_path_list(mask, mask_n);

  apply_spoof_mounts(spoof_mounts_b64);
  apply_sysctls(sysctls_b64);

  if (passwd_b64 && *passwd_b64) {
    size_t n = 0;
    unsigned char *raw = b64_decode(passwd_b64, &n);
    if (raw && n > 0) {
      write_run_and_bind("/run/sandbox-passwd", (const char *)raw, n, "/etc/passwd", 0644);
    }
    free(raw);
  }
  if (group_b64 && *group_b64) {
    size_t n = 0;
    unsigned char *raw = b64_decode(group_b64, &n);
    if (raw && n > 0) {
      write_run_and_bind("/run/sandbox-group", (const char *)raw, n, "/etc/group", 0644);
    }
    free(raw);
  }
  if (home_b64 && *home_b64) {
    char *home = b64_decode_str(home_b64);
    if (home && *home) {
      mkdir_p(home, 0755);
      int uid = home_uid_s ? atoi(home_uid_s) : -1;
      int gid = home_gid_s ? atoi(home_gid_s) : -1;
      if (uid >= 0 || gid >= 0) {
        if (chown(home, (uid_t)uid, (gid_t)gid) != 0) {
          /* best effort: readonly roots cannot chown */
        }
      }
    }
    free(home);
  }
  g_mem_mb = mem_mb_s ? atol(mem_mb_s) : 0;
  g_drop_caps = 0;
  char *flags = flags_b64 ? b64_decode_str(flags_b64) : NULL;
  if (flags && *flags) {
    if (strstr(flags, "dropcaps")) g_drop_caps = 1;
    if (strstr(flags, "disableuserns")) {
      write_sysctl_value("/proc/sys/user/max_user_namespaces", "0");
      write_sysctl_value("/proc/sys/kernel/unprivileged_userns_clone", "0");
    }
  }
  free(flags);
  if (guest_ip_b64 && *guest_ip_b64) {
    char *ip = b64_decode_str(guest_ip_b64);
    if (ip && *ip) set_guest_ip(ip);
    free(ip);
  }
}

/* ---------- jobs ---------- */

struct Job {
  char id[96];
  pid_t pid;
  int fd_out;
  int fd_err;
  int is_pty;
  int main_job;
  int exited;
  int status;
  int removed;
};

static struct Job g_jobs[MAX_JOBS];
static int g_job_count = 0;

static struct Job *find_job(const char *id) {
  for (int i = 0; i < g_job_count; i++) {
    if (!g_jobs[i].removed && strcmp(g_jobs[i].id, id) == 0) return &g_jobs[i];
  }
  return NULL;
}

static void remove_job(struct Job *job) {
  job->removed = 1;
  if (job->fd_out >= 0) {
    close(job->fd_out);
    job->fd_out = -1;
  }
  if (job->fd_err >= 0) {
    close(job->fd_err);
    job->fd_err = -1;
  }
  /* compact */
  int w = 0;
  for (int i = 0; i < g_job_count; i++) {
    if (!g_jobs[i].removed) {
      if (w != i) g_jobs[w] = g_jobs[i];
      w++;
    }
  }
  g_job_count = w;
}

static void set_nonblock(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void exec_child(const char *command, const char *cwd, const char *env_b64, int uid, int gid,
                       int use_pty, int slave_fd, int bg) {
  /* Build environment: env_b64 is NUL-separated KEY=VALUE strings. */
  size_t env_len = 0;
  unsigned char *env_raw = NULL;
  if (env_b64 && *env_b64) env_raw = b64_decode(env_b64, &env_len);
  char **envp = NULL;
  int env_cap = 16, env_n = 0;
  envp = calloc((size_t)env_cap, sizeof(char *));
  size_t pos = 0;
  while (env_raw && pos < env_len) {
    size_t start = pos;
    while (pos < env_len && env_raw[pos] != '\0') pos++;
    if (pos > start) {
      if (env_n + 1 >= env_cap) {
        env_cap *= 2;
        envp = realloc(envp, (size_t)env_cap * sizeof(char *));
      }
      envp[env_n++] = strndup((char *)env_raw + start, pos - start);
    }
    if (pos < env_len) pos++;
  }
  if (envp) envp[env_n] = NULL;

  if (use_pty) {
    setsid();
    ioctl(slave_fd, TIOCSCTTY, 0);
    dup2(slave_fd, 0);
    dup2(slave_fd, 1);
    dup2(slave_fd, 2);
    if (slave_fd > 2) close(slave_fd);
  } else if (bg) {
    /* Background job: keep stdout/stderr on the pipes from handle_run so the
     * host receives the output as OUT events over the control channel.
     * Writing to /dev/console would mix the output into the QEMU serial log
     * together with kernel messages. */
    int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (nfd >= 0) {
      dup2(nfd, 0);
      if (nfd > 2) close(nfd);
    }
  } else {
    int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (nfd >= 0) {
      dup2(nfd, 0);
      if (nfd > 2) close(nfd);
    }
  }

  if (gid >= 0 && setgid((gid_t)gid) != 0) {
    fprintf(stderr, "vm-init: setgid(%d): %s\n", gid, strerror(errno));
    _exit(126);
  }
  if (uid >= 0 && setuid((uid_t)uid) != 0) {
    fprintf(stderr, "vm-init: setuid(%d): %s\n", uid, strerror(errno));
    _exit(126);
  }

  if (cwd && *cwd) {
    if (chdir(cwd) != 0) chdir("/");
  } else {
    chdir("/");
  }

  if (access("/run/.sandbox-launcher", X_OK) == 0) {
    char mem_buf[32];
    char *largv[16];
    int li = 0;
    largv[li++] = "/run/.sandbox-launcher";
    if (g_mem_mb > 0) {
      snprintf(mem_buf, sizeof(mem_buf), "%ld", g_mem_mb);
      largv[li++] = "--mem-mb";
      largv[li++] = mem_buf;
    }
    if (g_drop_caps) largv[li++] = "--drop-caps";
    if (access("/run/.sandbox-io/landlock.conf", R_OK) == 0) {
      largv[li++] = "--landlock";
      largv[li++] = "/run/.sandbox-io/landlock.conf";
    }
    if (access("/run/.sandbox-io/seccomp.bpf", R_OK) == 0) {
      largv[li++] = "--seccomp";
      largv[li++] = "/run/.sandbox-io/seccomp.bpf";
    }
    largv[li++] = "--";
    largv[li++] = "/bin/sh";
    largv[li++] = "-c";
    largv[li++] = (char *)(command ? command : "");
    largv[li] = NULL;
    if (envp) {
      execve("/run/.sandbox-launcher", largv, envp);
    } else {
      execve("/run/.sandbox-launcher", largv, environ);
    }
    _exit(127);
  }
  char *argv[] = {"/bin/sh", "-c", (char *)(command ? command : ""), NULL};
  if (envp) {
    execve("/bin/sh", argv, envp);
  } else {
    execve("/bin/sh", argv, environ);
  }
  _exit(127);
}

static void handle_run(int ctrl_fd, const char *id, const char *cmd_b64, const char *cwd_b64,
                       const char *env_b64, const char *uid_s, const char *gid_s,
                       const char *flags, const char *cols_s, const char *rows_s) {
  if (g_job_count >= MAX_JOBS) {
    send_error(ctrl_fd, id, "too many concurrent jobs");
    return;
  }
  char *command = b64_decode_str(cmd_b64);
  char *cwd = b64_decode_str(cwd_b64);
  int uid = atoi(uid_s);
  int gid = atoi(gid_s);
  int is_pty = flags && strstr(flags, "pty") != NULL;
  int bg = flags && strstr(flags, "bg") != NULL;
  int main_job = flags && strstr(flags, "main") != NULL;

  if (is_pty) {
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0) {
      send_error(ctrl_fd, id, "posix_openpt failed");
      free(command);
      free(cwd);
      return;
    }
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
      send_error(ctrl_fd, id, "grantpt/unlockpt failed");
      close(master);
      free(command);
      free(cwd);
      return;
    }
    char *slave_name = ptsname(master);
    int slave = slave_name ? open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC) : -1;
    if (slave < 0) {
      send_error(ctrl_fd, id, "open pty slave failed");
      close(master);
      free(command);
      free(cwd);
      return;
    }
    int cols = cols_s ? atoi(cols_s) : 80;
    int rows = rows_s ? atoi(rows_s) : 24;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);
    ioctl(master, TIOCSWINSZ, &ws);
    pid_t pid = fork();
    if (pid < 0) {
      send_error(ctrl_fd, id, "fork failed");
      close(master);
      close(slave);
      free(command);
      free(cwd);
      return;
    }
    if (pid == 0) {
      close(master);
      /* close control fd and other job fds in child */
      if (ctrl_fd > 2) close(ctrl_fd);
      exec_child(command, cwd, env_b64, uid, gid, 1, slave, 0);
    }
    close(slave);
    set_nonblock(master);
    struct Job *job = &g_jobs[g_job_count++];
    memset(job, 0, sizeof(*job));
    snprintf(job->id, sizeof(job->id), "%s", id);
    job->pid = pid;
    job->fd_out = master;
    job->fd_err = -1;
    job->is_pty = 1;
    job->main_job = main_job;
    send_line(ctrl_fd, "STARTED\t%s\t%d\n", id, (int)pid);
    free(command);
    free(cwd);
    return;
  }

  int out_pipe[2], err_pipe[2];
  if (pipe2(out_pipe, O_CLOEXEC) != 0) {
    send_error(ctrl_fd, id, "pipe failed");
    free(command);
    free(cwd);
    return;
  }
  if (pipe2(err_pipe, O_CLOEXEC) != 0) {
    close(out_pipe[0]);
    close(out_pipe[1]);
    send_error(ctrl_fd, id, "pipe failed");
    free(command);
    free(cwd);
    return;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[0]);
    close(err_pipe[1]);
    send_error(ctrl_fd, id, "fork failed");
    free(command);
    free(cwd);
    return;
  }
  if (pid == 0) {
    if (ctrl_fd > 2) close(ctrl_fd);
    close(out_pipe[0]);
    close(err_pipe[0]);
    dup2(out_pipe[1], 1);
    dup2(err_pipe[1], 2);
    if (out_pipe[1] > 2) close(out_pipe[1]);
    if (err_pipe[1] > 2) close(err_pipe[1]);
    exec_child(command, cwd, env_b64, uid, gid, 0, -1, bg);
  }
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (bg) {
    /* Register the job so the main loop streams stdout/stderr as OUT events
     * over the control channel instead of the serial console. */
    set_nonblock(out_pipe[0]);
    set_nonblock(err_pipe[0]);
    struct Job *job = &g_jobs[g_job_count++];
    memset(job, 0, sizeof(*job));
    snprintf(job->id, sizeof(job->id), "%s", id);
    job->pid = pid;
    job->fd_out = out_pipe[0];
    job->fd_err = err_pipe[0];
    job->is_pty = 0;
    job->main_job = 0;
    send_line(ctrl_fd, "STARTED\t%s\t%d\n", id, (int)pid);
    free(command);
    free(cwd);
    return;
  }
  set_nonblock(out_pipe[0]);
  set_nonblock(err_pipe[0]);
  struct Job *job = &g_jobs[g_job_count++];
  memset(job, 0, sizeof(*job));
  snprintf(job->id, sizeof(job->id), "%s", id);
  job->pid = pid;
  job->fd_out = out_pipe[0];
  job->fd_err = err_pipe[0];
  job->is_pty = 0;
  job->main_job = main_job;
  send_line(ctrl_fd, "STARTED\t%s\t%d\n", id, (int)pid);
  free(command);
  free(cwd);
}

static void send_exit(int ctrl_fd, struct Job *job) {
  int code = 0, sig = 0;
  if (WIFEXITED(job->status)) {
    code = WEXITSTATUS(job->status);
  } else if (WIFSIGNALED(job->status)) {
    sig = WTERMSIG(job->status);
    code = 128 + sig;
  }
  send_line(ctrl_fd, "EXIT\t%s\t%d\t%d\n", job->id, code, sig);
}

static void drain_fd(int ctrl_fd, struct Job *job, int fd, const char *stream) {
  if (fd < 0) return;
  unsigned char buf[4096];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n > 0) {
      send_b64_field(ctrl_fd, "OUT", job->id, stream, buf, (size_t)n);
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    break;
  }
}

static void finish_job_if_exited(int ctrl_fd, struct Job *job) {
  if (!job->exited) return;
  /* Drain remaining buffered output before reporting exit. */
  if (job->is_pty) {
    drain_fd(ctrl_fd, job, job->fd_out, "p");
  } else {
    drain_fd(ctrl_fd, job, job->fd_out, "o");
    drain_fd(ctrl_fd, job, job->fd_err, "e");
  }
  int was_main = job->main_job;
  send_exit(ctrl_fd, job);
  remove_job(job);
  if (was_main) {
    sleep_ms(150);
    poweroff_now();
  }
}

static void handle_procs(int ctrl_fd, const char *id) {
  size_t cap = 4096, len = 0;
  char *buf = malloc(cap);
  if (!buf) {
    send_error(ctrl_fd, id, "oom");
    return;
  }
  DIR *d = opendir("/proc");
  if (d) {
    struct dirent *e;
    while ((e = readdir(d))) {
      if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
      char status_path[128], comm_path[128];
      snprintf(status_path, sizeof(status_path), "/proc/%s/status", e->d_name);
      snprintf(comm_path, sizeof(comm_path), "/proc/%s/comm", e->d_name);
      FILE *sf = fopen(status_path, "r");
      if (!sf) continue;
      int ppid = 0, uid = 0;
      char line[512];
      while (fgets(line, sizeof(line), sf)) {
        if (strncmp(line, "PPid:", 5) == 0) ppid = atoi(line + 5);
        else if (strncmp(line, "Uid:", 4) == 0) uid = atoi(line + 4);
      }
      fclose(sf);
      char comm[256] = "?";
      FILE *cf = fopen(comm_path, "r");
      if (cf) {
        if (fgets(comm, sizeof(comm), cf)) {
          size_t n = strlen(comm);
          while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r')) comm[--n] = '\0';
        }
        fclose(cf);
      }
      char rec[512];
      int rn = snprintf(rec, sizeof(rec), "%s\t%d\t%d\t%s\n", e->d_name, ppid, uid, comm);
      if (rn > 0) {
        if (len + (size_t)rn + 1 > cap) {
          while (len + (size_t)rn + 1 > cap) cap *= 2;
          char *grown = realloc(buf, cap);
          if (!grown) {
            /* Out of memory: send what was collected so far. */
            break;
          }
          buf = grown;
        }
        memcpy(buf + len, rec, (size_t)rn);
        len += (size_t)rn;
      }
    }
    closedir(d);
  }
  send_b64_field(ctrl_fd, "PROCS", id, NULL, (unsigned char *)buf, len);
  free(buf);
}

/* ---------- main loop ---------- */

static char *g_line_buf = NULL;
static size_t g_line_len = 0;
static size_t g_line_cap = 0;

static void process_line(int *ctrl_fd_ptr, char *line) {
  int ctrl_fd = *ctrl_fd_ptr;
  char *tokens[24];
  int nt = 0;
  char *p = line;
  while (nt < 24) {
    tokens[nt++] = p;
    char *tab = strchr(p, '\t');
    if (!tab) break;
    *tab = '\0';
    p = tab + 1;
  }
  if (nt == 0) return;
  const char *op = tokens[0];
  if (strcmp(op, "SETUP") == 0 && nt >= 7) {
    const char *id = tokens[1];
    apply_setup(tokens[2], tokens[3], tokens[4], tokens[5], tokens[6],
                nt >= 8 ? tokens[7] : NULL, nt >= 9 ? tokens[8] : NULL,
                nt >= 10 ? tokens[9] : NULL, nt >= 11 ? tokens[10] : NULL,
                nt >= 12 ? tokens[11] : NULL, nt >= 13 ? tokens[12] : NULL,
                nt >= 14 ? tokens[13] : NULL, nt >= 15 ? tokens[14] : NULL,
                nt >= 16 ? tokens[15] : NULL, nt >= 17 ? tokens[16] : NULL);
    send_line(ctrl_fd, "OK\t%s\n", id);
  } else if ((strcmp(op, "RUN") == 0 || strcmp(op, "EXEC") == 0) && nt >= 8) {
    const char *id = tokens[1];
    const char *cmd = tokens[2];
    const char *cwd = tokens[3];
    const char *env = tokens[4];
    const char *uid = tokens[5];
    const char *gid = tokens[6];
    const char *flags = tokens[7];
    const char *cols = nt >= 9 ? tokens[8] : NULL;
    const char *rows = nt >= 10 ? tokens[9] : NULL;
    handle_run(ctrl_fd, id, cmd, cwd, env, uid, gid, flags, cols, rows);
  } else if (strcmp(op, "INPUT") == 0 && nt >= 3) {
    struct Job *job = find_job(tokens[1]);
    if (job && job->is_pty && job->fd_out >= 0) {
      size_t len = 0;
      unsigned char *data = b64_decode(tokens[2], &len);
      if (data) {
        size_t off = 0;
        while (off < len) {
          ssize_t n = write(job->fd_out, data + off, len - off);
          if (n > 0) {
            off += (size_t)n;
          } else if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
            struct pollfd pfd = {.fd = job->fd_out, .events = POLLOUT};
            poll(&pfd, 1, 100);
          } else {
            break;
          }
        }
        free(data);
      }
    }
  } else if (strcmp(op, "RESIZE") == 0 && nt >= 4) {
    struct Job *job = find_job(tokens[1]);
    if (job && job->is_pty && job->fd_out >= 0) {
      struct winsize ws;
      memset(&ws, 0, sizeof(ws));
      ws.ws_col = (unsigned short)atoi(tokens[2]);
      ws.ws_row = (unsigned short)atoi(tokens[3]);
      ioctl(job->fd_out, TIOCSWINSZ, &ws);
    }
  } else if (strcmp(op, "CLOSE") == 0 && nt >= 2) {
    struct Job *job = find_job(tokens[1]);
    if (job) {
      kill(-job->pid, SIGHUP);
      kill(job->pid, SIGHUP);
    }
  } else if (strcmp(op, "PROCS") == 0 && nt >= 2) {
    handle_procs(ctrl_fd, tokens[1]);
  } else if (strcmp(op, "POWEROFF") == 0) {
    send_line(ctrl_fd, "OK\t%s\n", nt >= 2 ? tokens[1] : "-");
    sleep_ms(50);
    poweroff_now();
  } else if (strcmp(op, "PING") == 0 && nt >= 2) {
    send_line(ctrl_fd, "PONG\t%s\n", tokens[1]);
  } else {
    send_error(ctrl_fd, nt >= 2 ? tokens[1] : "-", "unknown command");
  }
}

static void consume_control_data(int *ctrl_fd_ptr, const char *data, size_t n) {
  if (g_line_len + n + 1 > g_line_cap) {
    size_t next = g_line_cap ? g_line_cap * 2 : 8192;
    while (next < g_line_len + n + 1) next *= 2;
    if (next > MAX_LINE) next = MAX_LINE;
    if (g_line_len + n + 1 > next) {
      /* drop oversized line */
      g_line_len = 0;
      return;
    }
    g_line_buf = realloc(g_line_buf, next);
    g_line_cap = next;
  }
  memcpy(g_line_buf + g_line_len, data, n);
  g_line_len += n;
  g_line_buf[g_line_len] = '\0';
  for (;;) {
    char *nl = memchr(g_line_buf, '\n', g_line_len);
    if (!nl) break;
    size_t line_len = (size_t)(nl - g_line_buf);
    *nl = '\0';
    if (line_len > 0 && g_line_buf[line_len - 1] == '\r') g_line_buf[line_len - 1] = '\0';
    if (*ctrl_fd_ptr >= 0) process_line(ctrl_fd_ptr, g_line_buf);
    size_t rest = g_line_len - (line_len + 1);
    memmove(g_line_buf, nl + 1, rest);
    g_line_len = rest;
    g_line_buf[g_line_len] = '\0';
  }
}

int main(void) {
  g_console_fd = open("/dev/console", O_RDWR | O_CLOEXEC);
  if (g_console_fd >= 0) {
    dup2(g_console_fd, 0);
    dup2(g_console_fd, 1);
    dup2(g_console_fd, 2);
  }
  signal(SIGPIPE, SIG_IGN);
  setvbuf(stdout, NULL, _IONBF, 0);

  trace_phase("init start");
  if (mount_rootfs() != 0) {
    msg("vm-init: boot failed, powering off\n");
    sleep_ms(200);
    poweroff_now();
  }

  trace_phase("rootfs ready");
  int ctrl_fd = open_control_port();
  if (ctrl_fd < 0) {
    msg("vm-init: control port sandbox.ctrl not found\n");
  } else {
    send_hello(ctrl_fd);
  }

  for (;;) {
    /* Reap children. */
    int status;
    pid_t pid;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
      for (int i = 0; i < g_job_count; i++) {
        if (g_jobs[i].pid == pid && !g_jobs[i].exited) {
          g_jobs[i].exited = 1;
          g_jobs[i].status = status;
          break;
        }
      }
    }

    for (int i = 0; i < g_job_count;) {
      if (g_jobs[i].exited) {
        finish_job_if_exited(ctrl_fd, &g_jobs[i]);
        /* g_jobs may be compacted; restart scan */
        i = 0;
      } else {
        i++;
      }
    }

    struct pollfd pfds[MAX_JOBS * 2 + 2];
    int nfds = 0;
    int ctrl_idx = -1;
    if (ctrl_fd >= 0) {
      ctrl_idx = nfds;
      pfds[nfds].fd = ctrl_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      nfds++;
    }
    int job_out_idx[MAX_JOBS], job_err_idx[MAX_JOBS];
    for (int i = 0; i < g_job_count; i++) {
      job_out_idx[i] = -1;
      job_err_idx[i] = -1;
      if (g_jobs[i].fd_out >= 0) {
        job_out_idx[i] = nfds;
        pfds[nfds].fd = g_jobs[i].fd_out;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
      }
      if (g_jobs[i].fd_err >= 0) {
        job_err_idx[i] = nfds;
        pfds[nfds].fd = g_jobs[i].fd_err;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
      }
    }

    int timeout = ctrl_fd < 0 ? 200 : 100;
    int pr = poll(pfds, (nfds_t)nfds, timeout);

    if (ctrl_idx >= 0 && pr > 0) {
      if (pfds[ctrl_idx].revents & (POLLIN | POLLHUP | POLLERR)) {
        char buf[8192];
        ssize_t n = read(ctrl_fd, buf, sizeof(buf));
        if (n > 0) {
          consume_control_data(&ctrl_fd, buf, (size_t)n);
        } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
          close(ctrl_fd);
          ctrl_fd = -1;
        }
      }
    }

    if (pr > 0) {
      for (int i = 0; i < g_job_count; i++) {
        if (job_out_idx[i] >= 0 && job_out_idx[i] < nfds) {
          short rev = pfds[job_out_idx[i]].revents;
          if (rev & (POLLIN | POLLHUP | POLLERR)) {
            drain_fd(ctrl_fd, &g_jobs[i], g_jobs[i].fd_out, g_jobs[i].is_pty ? "p" : "o");
            if (rev & (POLLHUP | POLLERR)) {
              close(g_jobs[i].fd_out);
              g_jobs[i].fd_out = -1;
            }
          }
        }
        if (job_err_idx[i] >= 0 && job_err_idx[i] < nfds) {
          short rev = pfds[job_err_idx[i]].revents;
          if (rev & (POLLIN | POLLHUP | POLLERR)) {
            drain_fd(ctrl_fd, &g_jobs[i], g_jobs[i].fd_err, "e");
            if (rev & (POLLHUP | POLLERR)) {
              close(g_jobs[i].fd_err);
              g_jobs[i].fd_err = -1;
            }
          }
        }
      }
    }

    /* Jobs whose output pipes closed but child still running: keep waiting.
       Jobs that exited will be finalized at the top of the next iteration. */

    if (ctrl_fd < 0) {
      /* Try to reattach to the virtio-serial control port after a host disconnect. */
      static int retry_counter = 0;
      if (++retry_counter >= 5) {
        retry_counter = 0;
        char dev[256];
        if (find_control_port(dev, sizeof(dev)) == 0) {
          int fd = open(dev, O_RDWR | O_CLOEXEC);
          if (fd >= 0) {
            ctrl_fd = fd;
            send_hello(ctrl_fd);
          }
        }
      }
    }
  }
  return 0;
}
