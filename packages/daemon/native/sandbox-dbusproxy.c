#define _GNU_SOURCE
#include <dbus/dbus.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/*
 * sandbox-dbusproxy: small filtering D-Bus proxy (xdg-dbus-proxy analog).
 *
 * Each client connection gets its own upstream connection to the real session
 * bus (after D-Bus EXTERNAL auth). Method calls are checked against an allow-list
 * of bus names and a deny-list of interfaces (secrets/keyring and, in protect
 * mode, screenshot/keylogging portals). Replies/signals are relayed as-is.
 * The client's Hello is forwarded to the real bus, so the unique name returned
 * to the client matches its upstream connection and normal D-Bus semantics work.
 */

#define MAX_PATTERNS 128
#define MAX_MESSAGE_SIZE (64 * 1024 * 1024)

static const char **g_allow = NULL;
static int g_allow_n = 0;
static int g_allow_cap = 0;
static const char **g_deny = NULL;
static int g_deny_n = 0;
static int g_deny_cap = 0;
static const char **g_deny_iface = NULL;
static int g_deny_iface_n = 0;
static int g_deny_iface_cap = 0;
static bool g_protect = false;
static const char *g_log_path = NULL;
static FILE *g_log = NULL;
static const char *g_bus_arg = NULL;
static volatile sig_atomic_t g_stop = 0;
static uint32_t g_serial = 1;

static void log_line(const char *fmt, ...) {
  if (!g_log) return;
  char ts[64];
  time_t now = time(NULL);
  struct tm tm;
  localtime_r(&now, &tm);
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
  fprintf(g_log, "%s ", ts);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

static bool pattern_match(const char *pat, const char *name) {
  if (!pat || !name) return false;
  size_t pl = strlen(pat);
  if (pl > 0 && pat[pl - 1] == '*') {
    return strncmp(pat, name, pl - 1) == 0;
  }
  return strcmp(pat, name) == 0;
}

static bool match_any(const char **arr, int n, const char *name) {
  for (int i = 0; i < n; i++) {
    if (pattern_match(arr[i], name)) return true;
  }
  return false;
}

static void add_pattern(const char ***arr, int *n, int *cap, const char *pat) {
  if (!pat || !*pat || *n >= MAX_PATTERNS) return;
  if (*n >= *cap) {
    int nc = *cap ? *cap * 2 : 16;
    const char **na = realloc(*arr, (size_t)nc * sizeof(char *));
    if (!na) return;
    *arr = na;
    *cap = nc;
  }
  (*arr)[(*n)++] = strdup(pat);
}

static bool is_unique_name(const char *name) {
  return name && name[0] == ':';
}

static bool destination_allowed(const char *dest, const char *client_unique) {
  if (!dest || !*dest) return false;
  if (strcmp(dest, "org.freedesktop.DBus") == 0) return true;
  if (is_unique_name(dest)) {
    return client_unique && *client_unique && strcmp(dest, client_unique) == 0;
  }
  if (match_any(g_deny, g_deny_n, dest)) return false;
  return match_any(g_allow, g_allow_n, dest);
}

static bool interface_allowed(const char *iface) {
  if (!iface || !*iface) return true;
  if (match_any(g_deny_iface, g_deny_iface_n, iface)) return false;
  return true;
}

static int write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int read_line(int fd, char *out, size_t outsz) {
  size_t len = 0;
  while (len + 1 < outsz) {
    char c;
    ssize_t n = read(fd, &c, 1);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    out[len++] = c;
    if (c == '\n') {
      out[len] = 0;
      return (int)len;
    }
  }
  out[len] = 0;
  return -1;
}

static void hex_encode(const char *in, char *out, size_t outsz) {
  static const char *hex = "0123456789abcdef";
  size_t j = 0;
  for (size_t i = 0; in[i] && j + 2 < outsz; i++) {
    out[j++] = hex[((unsigned char)in[i]) >> 4];
    out[j++] = hex[((unsigned char)in[i]) & 0xf];
  }
  out[j] = 0;
}

static int percent_decode(const char *in, char *out, size_t outsz) {
  size_t j = 0;
  for (size_t i = 0; in[i] && j + 1 < outsz; i++) {
    if (in[i] == '%' && in[i + 1] && in[i + 2]) {
      char h[3] = {in[i + 1], in[i + 2], 0};
      char *end = NULL;
      long v = strtol(h, &end, 16);
      if (end && *end == 0) {
        out[j++] = (char)v;
        i += 2;
        continue;
      }
    }
    out[j++] = in[i];
  }
  out[j] = 0;
  return (int)j;
}

static int connect_bus(const char *address) {
  if (!address || !*address) return -1;
  const char *addr = address;
  const char *semi = strchr(addr, ';');
  char first[1024];
  if (semi) {
    size_t l = (size_t)(semi - addr);
    if (l >= sizeof(first)) l = sizeof(first) - 1;
    memcpy(first, addr, l);
    first[l] = 0;
    addr = first;
  }
  if (strncmp(addr, "unix:", 5) != 0) return -1;
  addr += 5;
  const char *path = strstr(addr, "path=");
  const char *abstract = strstr(addr, "abstract=");
  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  socklen_t salen = 0;
  if (path) {
    path += 5;
    size_t l = strcspn(path, ",;");
    char raw[1000], decoded[1000];
    if (l >= sizeof(raw)) l = sizeof(raw) - 1;
    memcpy(raw, path, l);
    raw[l] = 0;
    percent_decode(raw, decoded, sizeof(decoded));
    if (strlen(decoded) >= sizeof(sa.sun_path)) return -1;
    strcpy(sa.sun_path, decoded);
    salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sa.sun_path) + 1);
  } else if (abstract) {
    abstract += 9;
    size_t l = strcspn(abstract, ",;");
    char raw[1000], decoded[1000];
    if (l >= sizeof(raw)) l = sizeof(raw) - 1;
    memcpy(raw, abstract, l);
    raw[l] = 0;
    int dl = percent_decode(raw, decoded, sizeof(decoded));
    if (dl + 1 >= (int)sizeof(sa.sun_path)) return -1;
    sa.sun_path[0] = 0;
    memcpy(sa.sun_path + 1, decoded, (size_t)dl);
    salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + dl);
  } else {
    return -1;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  if (connect(fd, (struct sockaddr *)&sa, salen) != 0) {
    close(fd);
    return -1;
  }
  char uidstr[32];
  snprintf(uidstr, sizeof(uidstr), "%u", (unsigned)getuid());
  char hexuid[80];
  hex_encode(uidstr, hexuid, sizeof(hexuid));
  char auth[256];
  int alen = snprintf(auth + 1, sizeof(auth) - 1, "AUTH EXTERNAL %s\r\n", hexuid);
  auth[0] = 0;
  size_t auth_len = (size_t)alen + 1;
  if (alen < 0 || write_all(fd, auth, auth_len) != 0) {
    close(fd);
    return -1;
  }
  char line[1024];
  if (read_line(fd, line, sizeof(line)) < 0 || strncmp(line, "OK ", 3) != 0) {
    close(fd);
    return -1;
  }
  if (write_all(fd, "BEGIN\r\n", 7) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

struct client {
  int fd;
  int upstream_fd;
  bool relay;
  bool nul_seen;
  unsigned char *inbuf;
  size_t inlen;
  size_t incap;
  unsigned char *upbuf;
  size_t uplen;
  size_t upcap;
  char unique_name[128];
  bool has_unique;
  uint32_t hello_serial;
};

static int buf_append(unsigned char **buf, size_t *len, size_t *cap, const unsigned char *data, size_t n) {
  if (*len + n > *cap) {
    size_t nc = *cap ? *cap * 2 : 4096;
    while (nc < *len + n) nc *= 2;
    unsigned char *nb = realloc(*buf, nc);
    if (!nb) return -1;
    *buf = nb;
    *cap = nc;
  }
  memcpy(*buf + *len, data, n);
  *len += n;
  return 0;
}

static int send_access_denied(struct client *c, const unsigned char *raw, size_t rawlen) {
  DBusError err;
  dbus_error_init(&err);
  DBusMessage *call = dbus_message_demarshal((const char *)raw, (int)rawlen, &err);
  if (!call) {
    dbus_error_free(&err);
    return -1;
  }
  const char *dest = dbus_message_get_destination(call);
  const char *iface = dbus_message_get_interface(call);
  const char *member = dbus_message_get_member(call);
  log_line("DENY dest=%s iface=%s member=%s", dest ? dest : "-", iface ? iface : "-", member ? member : "-");
  if (dbus_message_get_no_reply(call)) {
    dbus_message_unref(call);
    return 0;
  }
  DBusMessage *reply = dbus_message_new_error(call, "org.freedesktop.DBus.Error.AccessDenied",
                                              "Blocked by sandbox D-Bus policy");
  dbus_message_unref(call);
  if (!reply) return -1;
  if (c->has_unique && c->unique_name[0]) {
    dbus_message_set_destination(reply, c->unique_name);
  }
  dbus_message_set_serial(reply, g_serial++);
  char *marshalled = NULL;
  int mlen = 0;
  if (!dbus_message_marshal(reply, &marshalled, &mlen)) {
    dbus_message_unref(reply);
    return -1;
  }
  int rc = write_all(c->fd, marshalled, (size_t)mlen);
  dbus_free(marshalled);
  dbus_message_unref(reply);
  return rc;
}

static int handle_client_message(struct client *c, const unsigned char *raw, size_t rawlen) {
  DBusError err;
  dbus_error_init(&err);
  DBusMessage *msg = dbus_message_demarshal((const char *)raw, (int)rawlen, &err);
  if (!msg) {
    log_line("DEMARSHAL_FAIL len=%zu err=%s", rawlen, err.message ? err.message : "?");
    dbus_error_free(&err);
    return -1;
  }
  int type = dbus_message_get_type(msg);
  const char *dest = dbus_message_get_destination(msg);
  const char *iface = dbus_message_get_interface(msg);
  const char *member = dbus_message_get_member(msg);
  bool allow = true;
  if (type == DBUS_MESSAGE_TYPE_METHOD_CALL) {
    if (!destination_allowed(dest, c->has_unique ? c->unique_name : NULL)) allow = false;
    if (allow && !interface_allowed(iface)) allow = false;
  } else if (type == DBUS_MESSAGE_TYPE_SIGNAL) {
    if (iface && !interface_allowed(iface)) allow = false;
  }
  if (allow && type == DBUS_MESSAGE_TYPE_METHOD_CALL && dest && strcmp(dest, "org.freedesktop.DBus") == 0 &&
      iface && strcmp(iface, "org.freedesktop.DBus") == 0 && member && strcmp(member, "Hello") == 0) {
    c->hello_serial = dbus_message_get_serial(msg);
  }
  dbus_message_unref(msg);
  if (!allow) {
    return send_access_denied(c, raw, rawlen);
  }
  return write_all(c->upstream_fd, raw, rawlen);
}

static int handle_upstream_message(struct client *c, const unsigned char *raw, size_t rawlen) {
  DBusError err;
  dbus_error_init(&err);
  DBusMessage *msg = dbus_message_demarshal((const char *)raw, (int)rawlen, &err);
  if (msg) {
    if (dbus_message_get_type(msg) == DBUS_MESSAGE_TYPE_METHOD_RETURN && c->hello_serial &&
        dbus_message_get_reply_serial(msg) == c->hello_serial) {
      const char *name = NULL;
      if (dbus_message_get_args(msg, &err, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID) && name) {
        snprintf(c->unique_name, sizeof(c->unique_name), "%s", name);
        c->has_unique = true;
      } else {
        dbus_error_free(&err);
      }
      c->hello_serial = 0;
    }
    dbus_message_unref(msg);
  } else {
    dbus_error_free(&err);
  }
  return write_all(c->fd, raw, rawlen);
}

/* Return total message size from fixed 16-byte header, or 0 if incomplete, -1 invalid. */
static long message_size(const unsigned char *buf, size_t len) {
  if (len < 16) return 0;
  unsigned char endian = buf[0];
  if (endian != 'l' && endian != 'B') return -1;
  if (buf[3] != 1) return -1;
  bool le = endian == 'l';
  uint32_t body_len, serial, fields_len;
  memcpy(&body_len, buf + 4, 4);
  memcpy(&serial, buf + 8, 4);
  memcpy(&fields_len, buf + 12, 4);
  if (!le) {
    body_len = __builtin_bswap32(body_len);
    serial = __builtin_bswap32(serial);
    fields_len = __builtin_bswap32(fields_len);
  }
  (void)serial;
  if (fields_len > MAX_MESSAGE_SIZE || body_len > MAX_MESSAGE_SIZE) return -1;
  unsigned long long header_len = (16ULL + fields_len + 7ULL) & ~7ULL;
  unsigned long long total = header_len + body_len;
  if (total > MAX_MESSAGE_SIZE) return -1;
  return (long)total;
}

static void client_close(struct client *c) {
  if (c->fd >= 0) close(c->fd);
  if (c->upstream_fd >= 0) close(c->upstream_fd);
  free(c->inbuf);
  free(c->upbuf);
  free(c);
}

static bool process_client_auth(struct client *c, bool *begun) {
  *begun = false;
  static const char *ok = "OK 0123456789abcdef0123456789abcdef\r\n";
  if (!c->nul_seen) {
    if (c->inlen == 0) return true;
    if (c->inbuf[0] != 0) return false;
    memmove(c->inbuf, c->inbuf + 1, --c->inlen);
    c->nul_seen = true;
  }
  /* process auth lines while complete */
  while (c->inlen > 0) {
    unsigned char *nl = memchr(c->inbuf, '\n', c->inlen);
    if (!nl) break;
    size_t linelen = (size_t)(nl - c->inbuf) + 1;
    char line[1024];
    size_t copy = linelen < sizeof(line) ? linelen : sizeof(line) - 1;
    memcpy(line, c->inbuf, copy);
    line[copy] = 0;
    memmove(c->inbuf, c->inbuf + linelen, c->inlen - linelen);
    c->inlen -= linelen;
    /* strip CRLF */
    size_t l = strlen(line);
    while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
    if (strcmp(line, "AUTH") == 0) {
      if (write_all(c->fd, "REJECTED EXTERNAL\r\n", 19) != 0) return false;
    } else if (strcmp(line, "AUTH EXTERNAL") == 0) {
      if (write_all(c->fd, "DATA\r\n", 6) != 0) return false;
    } else if (strncmp(line, "AUTH EXTERNAL ", 14) == 0) {
      if (write_all(c->fd, ok, strlen(ok)) != 0) return false;
    } else if (strncmp(line, "DATA", 4) == 0) {
      if (write_all(c->fd, ok, strlen(ok)) != 0) return false;
    } else if (strncmp(line, "AUTH ", 5) == 0) {
      if (write_all(c->fd, "REJECTED EXTERNAL\r\n", 19) != 0) return false;
    } else if (strcmp(line, "BEGIN") == 0) {
      *begun = true;
      return true;
    } else if (strcmp(line, "NEGOTIATE_UNIX_FD") == 0) {
      if (write_all(c->fd, "ERROR\r\n", 7) != 0) return false;
    } else if (strcmp(line, "CANCEL") == 0) {
      if (write_all(c->fd, "REJECTED EXTERNAL\r\n", 18) != 0) return false;
    } else {
      if (write_all(c->fd, "ERROR\r\n", 7) != 0) return false;
    }
  }
  return true;
}

static int process_client_messages(struct client *c) {
  while (c->inlen >= 16) {
    long total = message_size(c->inbuf, c->inlen);
    if (total < 0) { log_line("BAD_MSG_SIZE len=%zu", c->inlen); return -1; }
    if (total == 0) break;
    if (c->inlen < (size_t)total) break;
    if (handle_client_message(c, c->inbuf, (size_t)total) != 0) return -1;
    memmove(c->inbuf, c->inbuf + total, c->inlen - (size_t)total);
    c->inlen -= (size_t)total;
  }
  return 0;
}

static int process_upstream_messages(struct client *c) {
  while (c->uplen >= 16) {
    long total = message_size(c->upbuf, c->uplen);
    if (total < 0) return -1;
    if (total == 0) break;
    if (c->uplen < (size_t)total) break;
    if (handle_upstream_message(c, c->upbuf, (size_t)total) != 0) return -1;
    memmove(c->upbuf, c->upbuf + total, c->uplen - (size_t)total);
    c->uplen -= (size_t)total;
  }
  return 0;
}

static void on_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static int listen_unix(const char *path) {
  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(sa.sun_path)) return -1;
  strcpy(sa.sun_path, path);
  unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
    close(fd);
    return -1;
  }
  chmod(path, 0660);
  if (listen(fd, 32) != 0) {
    close(fd);
    unlink(path);
    return -1;
  }
  return fd;
}

static void usage(void) {
  fprintf(stderr,
          "usage: sandbox-dbusproxy --listen <path> [--bus <address>] [--allow <pattern>]... [--deny <pattern>]...\n"
          "       [--deny-interface <pattern>]... [--protect] [--log <file>]\n");
}

int main(int argc, char **argv) {
  const char *listen_path = NULL;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
      listen_path = argv[++i];
    } else if (strcmp(argv[i], "--bus") == 0 && i + 1 < argc) {
      g_bus_arg = argv[++i];
    } else if (strcmp(argv[i], "--allow") == 0 && i + 1 < argc) {
      add_pattern(&g_allow, &g_allow_n, &g_allow_cap, argv[++i]);
    } else if (strcmp(argv[i], "--deny") == 0 && i + 1 < argc) {
      add_pattern(&g_deny, &g_deny_n, &g_deny_cap, argv[++i]);
    } else if (strcmp(argv[i], "--deny-interface") == 0 && i + 1 < argc) {
      add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, argv[++i]);
    } else if (strcmp(argv[i], "--protect") == 0) {
      g_protect = true;
    } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
      g_log_path = argv[++i];
    } else {
      usage();
      return 2;
    }
  }
  if (!listen_path) {
    usage();
    return 2;
  }
  if (g_log_path) {
    g_log = fopen(g_log_path, "a");
  }
  /* default allow-list */
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.freedesktop.DBus");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.freedesktop.portal.*");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.freedesktop.Notifications");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.freedesktop.FileManager1");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.freedesktop.ScreenSaver");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.kde.StatusNotifierWatcher");
  add_pattern(&g_allow, &g_allow_n, &g_allow_cap, "org.kde.StatusNotifierItem-*");
  /* default deny names (secrets/keyring and portal backends) */
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.freedesktop.secrets");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.freedesktop.secrets.*");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.gnome.keyring");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.gnome.keyring.*");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.kde.kwalletd*");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.kde.KWallet");
  add_pattern(&g_deny, &g_deny_n, &g_deny_cap, "org.freedesktop.impl.portal.*");
  /* default denied interfaces: secrets + portal secret/backends */
  add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.Secret");
  add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.Secret");
  add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.kde.KWallet");
  add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.gnome.keyring");
  add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.impl.portal.*");
  if (g_protect) {
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.ScreenCast");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.Screenshot");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.RemoteDesktop");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.InputCapture");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.GlobalShortcuts");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.Camera");
    add_pattern(&g_deny_iface, &g_deny_iface_n, &g_deny_iface_cap, "org.freedesktop.portal.Location");
  }
  signal(SIGPIPE, SIG_IGN);
  signal(SIGTERM, on_signal);
  signal(SIGINT, on_signal);
  int listen_fd = listen_unix(listen_path);
  if (listen_fd < 0) {
    fprintf(stderr, "sandbox-dbusproxy: failed to listen on %s: %s\n", listen_path, strerror(errno));
    return 1;
  }
  const char *bus = g_bus_arg ? g_bus_arg : getenv("DBUS_SESSION_BUS_ADDRESS");
  if (!bus || !*bus) {
    fprintf(stderr, "sandbox-dbusproxy: no bus address (DBUS_SESSION_BUS_ADDRESS)\n");
    close(listen_fd);
    unlink(listen_path);
    return 1;
  }
  log_line("START listen=%s protect=%d", listen_path, g_protect ? 1 : 0);

  struct client **clients = NULL;
  size_t nclients = 0;

  while (!g_stop) {
    struct pollfd *pfds = calloc(1 + nclients * 2, sizeof(struct pollfd));
    if (!pfds) break;
    pfds[0].fd = listen_fd;
    pfds[0].events = POLLIN;
    for (size_t i = 0; i < nclients; i++) {
      pfds[1 + i * 2].fd = clients[i]->fd;
      pfds[1 + i * 2].events = POLLIN;
      pfds[1 + i * 2 + 1].fd = clients[i]->upstream_fd;
      pfds[1 + i * 2 + 1].events = clients[i]->upstream_fd >= 0 ? POLLIN : 0;
    }
    int pr = poll(pfds, (nfds_t)(1 + nclients * 2), 1000);
    if (pr < 0) {
      free(pfds);
      if (errno == EINTR) continue;
      break;
    }
    if (pfds[0].revents & POLLIN) {
      int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
      if (cfd >= 0) {
        struct client *c = calloc(1, sizeof(*c));
        if (!c) {
          close(cfd);
        } else {
          c->fd = cfd;
          c->upstream_fd = -1;
          struct client **nc = realloc(clients, (nclients + 1) * sizeof(*clients));
          if (!nc) {
            client_close(c);
          } else {
            clients = nc;
            clients[nclients++] = c;
          }
        }
      }
    }
    for (size_t i = 0; i < nclients; i++) {
      struct client *c = clients[i];
      bool dead = false;
      short crev = pfds[1 + i * 2].revents;
      if (crev & (POLLIN | POLLHUP | POLLERR)) {
        unsigned char tmp[8192];
        ssize_t n = read(c->fd, tmp, sizeof(tmp));
        if (n <= 0) {
          dead = true;
        } else {
          if (buf_append(&c->inbuf, &c->inlen, &c->incap, tmp, (size_t)n) != 0) dead = true;
        }
      }
      if (!dead && !c->relay && c->inlen > 0) {
        bool begun = false;
        if (!process_client_auth(c, &begun)) {
          dead = true;
        } else if (begun) {
          c->upstream_fd = connect_bus(bus);
          if (c->upstream_fd < 0) {
            log_line("ERROR upstream connect failed");
            dead = true;
          } else {
            c->relay = true;
          }
        }
      }
      if (!dead && c->relay) {
        if (process_client_messages(c) != 0) dead = true;
      }
      if (!dead && c->relay && c->upstream_fd >= 0) {
        short urev = pfds[1 + i * 2 + 1].revents;
        if (urev & (POLLIN | POLLHUP | POLLERR)) {
          unsigned char tmp[8192];
          ssize_t n = read(c->upstream_fd, tmp, sizeof(tmp));
          if (n <= 0) {
            dead = true;
          } else {
            if (buf_append(&c->upbuf, &c->uplen, &c->upcap, tmp, (size_t)n) != 0) dead = true;
          }
        }
        if (!dead && process_upstream_messages(c) != 0) dead = true;
      }
      if (dead) {
        client_close(c);
        clients[i] = clients[nclients - 1];
        nclients--;
        i--;
      }
    }
    free(pfds);
  }
  for (size_t i = 0; i < nclients; i++) client_close(clients[i]);
  free(clients);
  close(listen_fd);
  unlink(listen_path);
  log_line("STOP");
  if (g_log) fclose(g_log);
  return 0;
}
