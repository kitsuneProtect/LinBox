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
  uint32_t fake_req_serial[4];
  int fake_req_n;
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

/* fake-service forward declarations (defined below) */
static bool is_fake_dest(const char *dest);
static int handle_fake_call(DBusMessage *msg, int fd);
struct prop_ctx {
  const char *iface;
  bool is_upower;
};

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
  if (type == DBUS_MESSAGE_TYPE_METHOD_CALL && is_fake_dest(dest)) {
    int rc = handle_fake_call(msg, c->fd);
    dbus_message_unref(msg);
    if (rc != 0) return rc;
    return 0;
  }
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

static int handle_upstream_message(struct client *c, const unsigned char *raw, size_t rawlen);

/* ---------- Fake UPower / UDisks2 services (spoofing) ----------
 * When spoofing is enabled the proxy synthesizes battery/disk answers
 * instead of letting the box see the host's (or no) services. The proxy
 * owns the well-known names on the session bus (DO_NOT_QUEUE: a real host
 * service keeps the name and the box simply talks to it, fail-open). */

static bool g_fake_upower = false;
static bool g_fake_udisks = false;
static char g_upower_model[128] = "BAT0";
static double g_upower_capacity = 87.0;
static unsigned g_upower_state = 4; /* 1 charging, 2 discharging, 4 full */
static int g_upower_on_battery = 0;
static char g_udisks_model[128] = "Sandbox Disk";
static char g_udisks_serial[128] = "SBX0000001";
static unsigned long long g_udisks_size = 512ULL * 1024 * 1024 * 1024;

#define FAKE_UPOWER_ROOT "/org/freedesktop/UPower"
#define FAKE_UPOWER_DEV "/org/freedesktop/UPower/devices/DisplayDevice"
#define FAKE_UDISKS_MANAGER "/org/freedesktop/UDisks2/Manager"
#define FAKE_UDISKS_BLOCK "/org/freedesktop/UDisks2/block_devices/sda"
#define FAKE_UDISKS_DRIVE "/org/freedesktop/UDisks2/drives/spoofdisk"

static bool is_fake_dest(const char *dest) {
  if (!dest) return false;
  if (g_fake_upower && strcmp(dest, "org.freedesktop.UPower") == 0) return true;
  if (g_fake_udisks && strcmp(dest, "org.freedesktop.UDisks2") == 0) return true;
  return false;
}

static int send_message_on(int fd, DBusMessage *msg) {
  dbus_message_set_serial(msg, g_serial++);
  char *buf = NULL;
  int len = 0;
  if (!dbus_message_marshal(msg, &buf, &len)) return -1;
  int rc = write_all(fd, buf, (size_t)len);
  dbus_free(buf);
  return rc;
}

static int send_fake_error(DBusMessage *call, int fd, const char *errname, const char *text) {
  DBusMessage *reply = dbus_message_new_error(call, errname, text ? text : "sandbox-dbusproxy");
  if (!reply) return -1;
  int rc = send_message_on(fd, reply);
  dbus_message_unref(reply);
  return rc;
}

static void append_variant_basic(DBusMessageIter *dict_iter, const char *key, int type, const void *value) {
  DBusMessageIter entry, variant;
  dbus_message_iter_open_container(dict_iter, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
  dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key);
  char sig[2] = {(char)type, 0};
  dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, sig, &variant);
  /* string-like basic types take a char** in append_basic */
  if (type == DBUS_TYPE_STRING || type == DBUS_TYPE_OBJECT_PATH) {
    const char *s = (const char *)value;
    dbus_message_iter_append_basic(&variant, type, &s);
  } else {
    dbus_message_iter_append_basic(&variant, type, value);
  }
  dbus_message_iter_close_container(&entry, &variant);
  dbus_message_iter_close_container(dict_iter, &entry);
}

/* Build a reply whose only argument is the object produced by |fill| */
static int send_fake_reply(DBusMessage *call, int fd, const char *contained_sig,
                           void (*fill)(DBusMessageIter *, void *), void *ud) {
  DBusMessage *reply = dbus_message_new_method_return(call);
  if (!reply) return -1;
  DBusMessageIter iter, sub;
  dbus_message_iter_init_append(reply, &iter);
  if (contained_sig) {
    if (dbus_message_iter_open_container(&iter, DBUS_TYPE_ARRAY, contained_sig, &sub) != TRUE) {
      dbus_message_unref(reply);
      return -1;
    }
    fill(&sub, ud);
    if (dbus_message_iter_close_container(&iter, &sub) != TRUE) {
      dbus_message_unref(reply);
      return -1;
    }
  } else {
    fill(&iter, ud);
  }
  int rc = send_message_on(fd, reply);
  dbus_message_unref(reply);
  return rc;
}

static void append_array_of_paths(DBusMessageIter *arr, void *ud) {
  const char *paths[4];
  int n = 0;
  if (strcmp((const char *)ud, "upower") == 0) paths[n++] = FAKE_UPOWER_DEV;
  else { paths[n++] = FAKE_UDISKS_BLOCK; }
  for (int i = 0; i < n; i++)
    dbus_message_iter_append_basic(arr, DBUS_TYPE_OBJECT_PATH, &paths[i]);
}

/* property value lookup shared by Get and GetAll */
static bool fake_upower_prop(const char *iface, const char *prop, int *type, const void **value,
                             char *strbuf, size_t strbuf_n) {
  static const dbus_bool_t btrue = TRUE, bfalse = FALSE;
  static const double dcap = 87.0; /* overwritten below per-call via strbuf? keep simple */
  (void)dcap;
  if (strcmp(iface, "org.freedesktop.UPower") == 0) {
    if (!strcmp(prop, "OnBattery")) { *type = DBUS_TYPE_BOOLEAN; *value = g_upower_on_battery ? &btrue : &bfalse; return true; }
    if (!strcmp(prop, "LidPresent")) { *type = DBUS_TYPE_BOOLEAN; *value = &bfalse; return true; }
    if (!strcmp(prop, "DaemonVersion")) { *type = DBUS_TYPE_STRING; snprintf(strbuf, strbuf_n, "0.99.20"); *value = strbuf; return true; }
    if (!strcmp(prop, "DisplayDevice")) { *type = DBUS_TYPE_OBJECT_PATH; *value = FAKE_UPOWER_DEV; return true; }
    return false;
  }
  if (strcmp(iface, "org.freedesktop.UPower.Device") == 0) {
    static dbus_uint32_t utype = 2, ustate = 4;
    static double dval = 0, dfull = 0, dvolt = 12.6;
    static dbus_int64_t ttempty = 0;
    utype = 2;
    ustate = g_upower_state;
    dval = g_upower_capacity * 0.5;      /* Energy, Wh */
    dfull = 50.0;                        /* EnergyFull */
    ttempty = g_upower_state == 2 ? 7200 : 0;
    if (!strcmp(prop, "Type")) { *type = DBUS_TYPE_UINT32; *value = &utype; return true; }
    if (!strcmp(prop, "State")) { *type = DBUS_TYPE_UINT32; *value = &ustate; return true; }
    if (!strcmp(prop, "Percentage")) { dval = g_upower_capacity; *type = DBUS_TYPE_DOUBLE; *value = &dval; return true; }
    if (!strcmp(prop, "Energy")) { *type = DBUS_TYPE_DOUBLE; *value = &dval; return true; }
    if (!strcmp(prop, "EnergyFull")) { *type = DBUS_TYPE_DOUBLE; *value = &dfull; return true; }
    if (!strcmp(prop, "EnergyRate")) { dval = g_upower_state == 2 ? 8.4 : 0; *type = DBUS_TYPE_DOUBLE; *value = &dval; return true; }
    if (!strcmp(prop, "Voltage")) { *type = DBUS_TYPE_DOUBLE; *value = &dvolt; return true; }
    if (!strcmp(prop, "TimeToEmpty")) { *type = DBUS_TYPE_INT64; *value = &ttempty; return true; }
    if (!strcmp(prop, "Model")) { *type = DBUS_TYPE_STRING; *value = g_upower_model; return true; }
    if (!strcmp(prop, "NativePath")) { *type = DBUS_TYPE_STRING; *value = "BAT0"; return true; }
    if (!strcmp(prop, "PowerSupply")) { *type = DBUS_TYPE_BOOLEAN; *value = &btrue; return true; }
    if (!strcmp(prop, "IsPresent")) { *type = DBUS_TYPE_BOOLEAN; *value = &btrue; return true; }
    return false;
  }
  return false;
}

static bool fake_udisks_prop(const char *iface, const char *prop, int *type, const void **value,
                             char *strbuf, size_t strbuf_n) {
  static const dbus_bool_t btrue = TRUE, bfalse = FALSE;
  static dbus_uint64_t size = 0;
  size = g_udisks_size;
  (void)strbuf; (void)strbuf_n;
  if (strcmp(iface, "org.freedesktop.UDisks2.Block") == 0) {
    if (!strcmp(prop, "Size")) { *type = DBUS_TYPE_UINT64; *value = &size; return true; }
    if (!strcmp(prop, "IdLabel")) { *type = DBUS_TYPE_STRING; *value = ""; return true; }
    if (!strcmp(prop, "IdType")) { *type = DBUS_TYPE_STRING; *value = "ext4"; return true; }
    if (!strcmp(prop, "IdUsage")) { *type = DBUS_TYPE_STRING; *value = "filesystem"; return true; }
    if (!strcmp(prop, "IdUUID")) { *type = DBUS_TYPE_STRING; *value = "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"; return true; }
    if (!strcmp(prop, "Drive")) { *type = DBUS_TYPE_OBJECT_PATH; *value = FAKE_UDISKS_DRIVE; return true; }
    if (!strcmp(prop, "ReadOnly")) { *type = DBUS_TYPE_BOOLEAN; *value = &bfalse; return true; }
    return false;
  }
  if (strcmp(iface, "org.freedesktop.UDisks2.Drive") == 0) {
    if (!strcmp(prop, "Model")) { *type = DBUS_TYPE_STRING; *value = g_udisks_model; return true; }
    if (!strcmp(prop, "Serial")) { *type = DBUS_TYPE_STRING; *value = g_udisks_serial; return true; }
    if (!strcmp(prop, "Vendor")) { *type = DBUS_TYPE_STRING; *value = ""; return true; }
    if (!strcmp(prop, "Size")) { *type = DBUS_TYPE_UINT64; *value = &size; return true; }
    if (!strcmp(prop, "Media")) { *type = DBUS_TYPE_STRING; *value = "disk"; return true; }
    if (!strcmp(prop, "MediaAvailable")) { *type = DBUS_TYPE_BOOLEAN; *value = &btrue; return true; }
    if (!strcmp(prop, "Removable")) { *type = DBUS_TYPE_BOOLEAN; *value = &bfalse; return true; }
    if (!strcmp(prop, "ConnectionBus")) { *type = DBUS_TYPE_STRING; *value = "sata"; return true; }
    return false;
  }
  return false;
}

static void fill_prop_dict(DBusMessageIter *dict, void *ud) {
  struct prop_ctx *ctx = ud;
  char strbuf[128];
  /* known properties enumerated statically */
  static const char *upower_root_props[] = {"OnBattery", "LidPresent", "DaemonVersion", "DisplayDevice"};
  static const char *upower_dev_props[] = {"Type",       "State",     "Percentage", "Energy",
                                           "EnergyFull", "EnergyRate", "Voltage",   "TimeToEmpty",
                                           "Model",      "NativePath", "PowerSupply", "IsPresent"};
  static const char *udisks_block_props[] = {"Size", "IdLabel", "IdType", "IdUsage", "IdUUID", "Drive", "ReadOnly"};
  static const char *udisks_drive_props[] = {"Model", "Serial", "Vendor", "Size", "Media",
                                             "MediaAvailable", "Removable", "ConnectionBus"};
  const char **props = NULL;
  int n = 0;
  if (ctx->is_upower && strcmp(ctx->iface, "org.freedesktop.UPower") == 0) { props = upower_root_props; n = 4; }
  else if (ctx->is_upower) { props = upower_dev_props; n = 12; }
  else if (strcmp(ctx->iface, "org.freedesktop.UDisks2.Block") == 0) { props = udisks_block_props; n = 7; }
  else { props = udisks_drive_props; n = 8; }
  for (int i = 0; i < n; i++) {
    int type = 0;
    const void *value = NULL;
    bool ok = ctx->is_upower ? fake_upower_prop(ctx->iface, props[i], &type, &value, strbuf, sizeof(strbuf))
                             : fake_udisks_prop(ctx->iface, props[i], &type, &value, strbuf, sizeof(strbuf));
    if (!ok) continue;
    /* fake_upower_prop fills strbuf per call; copy immediately */
    char persist[128];
    if (type == DBUS_TYPE_STRING) snprintf(persist, sizeof(persist), "%s", (const char *)value);
    append_variant_basic(dict, props[i], type, type == DBUS_TYPE_STRING ? (const void *)persist : value);
  }
}

static int handle_fake_get_all(DBusMessage *call, int fd, const char *iface, bool is_upower) {
  struct prop_ctx ctx = {iface, is_upower};
  return send_fake_reply(call, fd, "{sv}", fill_prop_dict, &ctx);
}

static int handle_fake_get(DBusMessage *call, int fd, const char *iface, const char *prop, bool is_upower) {
  char strbuf[128];
  int type = 0;
  const void *value = NULL;
  bool ok = is_upower ? fake_upower_prop(iface, prop, &type, &value, strbuf, sizeof(strbuf))
                      : fake_udisks_prop(iface, prop, &type, &value, strbuf, sizeof(strbuf));
  if (!ok) return send_fake_error(call, fd, "org.freedesktop.DBus.Error.InvalidArgs", "No such property");
  DBusMessage *reply = dbus_message_new_method_return(call);
  if (!reply) return -1;
  DBusMessageIter iter, variant;
  dbus_message_iter_init_append(reply, &iter);
  char sig[2] = {(char)type, 0};
  dbus_message_iter_open_container(&iter, DBUS_TYPE_VARIANT, sig, &variant);
  if (type == DBUS_TYPE_STRING || type == DBUS_TYPE_OBJECT_PATH) {
    const char *s = (const char *)value;
    dbus_message_iter_append_basic(&variant, type, &s);
  } else {
    dbus_message_iter_append_basic(&variant, type, value);
  }
  dbus_message_iter_close_container(&iter, &variant);
  int rc = send_message_on(fd, reply);
  dbus_message_unref(reply);
  return rc;
}

static int handle_fake_managed_objects(DBusMessage *call, int fd, bool is_upower) {
  /* a{oa{sa{sv}}} with one object and two ifaces for udisks, one for upower */
  DBusMessage *reply = dbus_message_new_method_return(call);
  if (!reply) return -1;
  DBusMessageIter iter, objs, entry_obj, ifaces, entry_iface, props;
  dbus_message_iter_init_append(reply, &iter);
  dbus_message_iter_open_container(&iter, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", &objs);
  dbus_message_iter_open_container(&objs, DBUS_TYPE_DICT_ENTRY, NULL, &entry_obj);
  const char *obj = is_upower ? FAKE_UPOWER_DEV : FAKE_UDISKS_BLOCK;
  dbus_message_iter_append_basic(&entry_obj, DBUS_TYPE_OBJECT_PATH, &obj);
  dbus_message_iter_open_container(&entry_obj, DBUS_TYPE_ARRAY, "{sa{sv}}", &ifaces);
  static const char *upower_ifaces[] = {"org.freedesktop.UPower", "org.freedesktop.UPower.Device"};
  static const char *udisks_ifaces[] = {"org.freedesktop.UDisks2.Block", "org.freedesktop.UDisks2.Drive"};
  const char **iflist = is_upower ? upower_ifaces : udisks_ifaces;
  for (int i = 0; i < 2; i++) {
    dbus_message_iter_open_container(&ifaces, DBUS_TYPE_DICT_ENTRY, NULL, &entry_iface);
    dbus_message_iter_append_basic(&entry_iface, DBUS_TYPE_STRING, &iflist[i]);
    struct prop_ctx ctx = {iflist[i], is_upower};
    dbus_message_iter_open_container(&entry_iface, DBUS_TYPE_ARRAY, "{sv}", &props);
    fill_prop_dict(&props, &ctx);
    dbus_message_iter_close_container(&entry_iface, &props);
    dbus_message_iter_close_container(&ifaces, &entry_iface);
  }
  dbus_message_iter_close_container(&entry_obj, &ifaces);
  dbus_message_iter_close_container(&objs, &entry_obj);
  dbus_message_iter_close_container(&iter, &objs);
  int rc = send_message_on(fd, reply);
  dbus_message_unref(reply);
  return rc;
}

/* Handle a method call addressed to a fake service. fd is where the reply
 * goes (client fd for box-originated calls, upstream fd for calls from
 * other bus clients routed to the name we own). */
static int handle_fake_call(DBusMessage *msg, int fd) {
  const char *iface = dbus_message_get_interface(msg);
  const char *member = dbus_message_get_member(msg);
  bool upower = is_fake_dest("org.freedesktop.UPower") && iface &&
                strncmp(iface, "org.freedesktop.UPower", 22) == 0;
  if (!iface || !member) return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.UnknownMethod", NULL);
  if (strcmp(iface, "org.freedesktop.DBus.Properties") == 0) {
    DBusError err;
    dbus_error_init(&err);
    char *piface = NULL, *prop = NULL;
    bool is_get = strcmp(member, "Get") == 0;
    bool ok;
    if (is_get)
      ok = dbus_message_get_args(msg, &err, DBUS_TYPE_STRING, &piface, DBUS_TYPE_STRING, &prop,
                                 DBUS_TYPE_INVALID);
    else
      ok = dbus_message_get_args(msg, &err, DBUS_TYPE_STRING, &piface, DBUS_TYPE_INVALID);
    if (!ok) { dbus_error_free(&err); return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.InvalidArgs", NULL); }
    if (is_get) {
      if (strstr(piface, "UPower")) return handle_fake_get(msg, fd, piface, prop, true);
      return handle_fake_get(msg, fd, piface, prop, false);
    }
    if (strcmp(member, "GetAll") == 0) {
      if (strstr(piface, "UPower")) return handle_fake_get_all(msg, fd, piface, true);
      return handle_fake_get_all(msg, fd, piface, false);
    }
    if (strcmp(member, "Set") == 0)
      return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.PropertyReadOnly", NULL);
    return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.UnknownMethod", NULL);
  }
  if (strcmp(iface, "org.freedesktop.DBus.ObjectManager") == 0) {
    if (strcmp(member, "GetManagedObjects") == 0)
      return handle_fake_managed_objects(msg, fd, upower);
    return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.UnknownMethod", NULL);
  }
  if (upower && strcmp(member, "EnumerateDevices") == 0)
    return send_fake_reply(msg, fd, "o", append_array_of_paths, (void *)"upower");
  if (upower && strcmp(member, "GetDisplayDevice") == 0) {
    /* deprecated API: returns a single object path */
    DBusMessage *reply = dbus_message_new_method_return(msg);
    if (!reply) return -1;
    DBusMessageIter it;
    dbus_message_iter_init_append(reply, &it);
    const char *p = FAKE_UPOWER_DEV;
    dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &p);
    int rc = send_message_on(fd, reply);
    dbus_message_unref(reply);
    return rc;
  }
  if (upower && strcmp(member, "AboutToSleep") == 0) return 0; /* signal-ish, no reply needed */
  if (!upower && strcmp(member, "BlockDevices") == 0)
    return send_fake_reply(msg, fd, "o", append_array_of_paths, (void *)"udisks");
  return send_fake_error(msg, fd, "org.freedesktop.DBus.Error.UnknownMethod", NULL);
}

static int fake_request_names(struct client *c) {
  static const char *names[] = {"org.freedesktop.UPower", "org.freedesktop.UDisks2"};
  bool wanted[2] = {g_fake_upower, g_fake_udisks};
  for (int i = 0; i < 2; i++) {
    if (!wanted[i] || c->fake_req_n >= 4) continue;
    DBusMessage *m = dbus_message_new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                  "org.freedesktop.DBus", "RequestName");
    if (!m) return -1;
    DBusMessageIter it;
    dbus_message_iter_init_append(m, &it);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &names[i]);
    /* DBUS_NAME_FLAG_DO_NOT_QUEUE: never steal an existing host service */
    dbus_uint32_t flags = DBUS_NAME_FLAG_DO_NOT_QUEUE;
    dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
    c->fake_req_serial[c->fake_req_n++] = g_serial;
    if (send_message_on(c->upstream_fd, m) != 0) {
      dbus_message_unref(m);
      return -1;
    }
    dbus_message_unref(m);
  }
  return 0;
}

static int handle_upstream_message(struct client *c, const unsigned char *raw, size_t rawlen) {
  DBusError err;
  dbus_error_init(&err);
  DBusMessage *msg = dbus_message_demarshal((const char *)raw, (int)rawlen, &err);
  if (msg) {
    int type = dbus_message_get_type(msg);
    if (type == DBUS_MESSAGE_TYPE_METHOD_RETURN && c->hello_serial &&
        dbus_message_get_reply_serial(msg) == c->hello_serial) {
      const char *name = NULL;
      if (dbus_message_get_args(msg, &err, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID) && name) {
        snprintf(c->unique_name, sizeof(c->unique_name), "%s", name);
        c->has_unique = true;
        if ((g_fake_upower || g_fake_udisks) && fake_request_names(c) != 0) {
          dbus_message_unref(msg);
          dbus_error_free(&err);
          return -1;
        }
      } else {
        dbus_error_free(&err);
      }
      c->hello_serial = 0;
      dbus_message_unref(msg);
      return write_all(c->fd, raw, rawlen);
    }
    if (type == DBUS_MESSAGE_TYPE_METHOD_RETURN && c->fake_req_n > 0) {
      uint32_t rs = dbus_message_get_reply_serial(msg);
      for (int i = 0; i < c->fake_req_n; i++) {
        if (c->fake_req_serial[i] == rs) {
          memmove(c->fake_req_serial + i, c->fake_req_serial + i + 1,
                  (size_t)(c->fake_req_n - i - 1) * sizeof(uint32_t));
          c->fake_req_n--;
          dbus_message_unref(msg);
          dbus_error_free(&err);
          return 0; /* consume RequestName reply */
        }
      }
    }
    if (type == DBUS_MESSAGE_TYPE_METHOD_CALL) {
      const char *dest = dbus_message_get_destination(msg);
      if (is_fake_dest(dest)) {
        int rc = handle_fake_call(msg, c->upstream_fd);
        dbus_message_unref(msg);
        dbus_error_free(&err);
        return rc;
      }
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
          "       [--deny-interface <pattern>]... [--protect] [--log <file>]\n"
          "       [--fake-upower] [--fake-udisks]\n");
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
    } else if (strcmp(argv[i], "--fake-upower") == 0) {
      g_fake_upower = true;
    } else if (strcmp(argv[i], "--fake-udisks") == 0) {
      g_fake_udisks = true;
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
  /* fake-service values come from the daemon via environment */
  if (g_fake_upower) {
    const char *m = getenv("SANDBOX_DBUS_UPOWER_MODEL");
    if (m && m[0]) snprintf(g_upower_model, sizeof(g_upower_model), "%s", m);
    const char *cap = getenv("SANDBOX_DBUS_UPOWER_CAPACITY");
    if (cap && cap[0]) {
      double v = strtod(cap, NULL);
      if (v >= 0.0 && v <= 100.0) g_upower_capacity = v;
    }
    const char *st = getenv("SANDBOX_DBUS_UPOWER_STATE");
    if (st) {
      if (strcmp(st, "charging") == 0) g_upower_state = 1;
      else if (strcmp(st, "discharging") == 0) g_upower_state = 2;
      else if (strcmp(st, "full") == 0) g_upower_state = 4;
    }
    const char *ob = getenv("SANDBOX_DBUS_UPOWER_ON_BATTERY");
    g_upower_on_battery = ob && ob[0] == '1';
  }
  if (g_fake_udisks) {
    const char *m = getenv("SANDBOX_DBUS_UDISKS_MODEL");
    if (m && m[0]) snprintf(g_udisks_model, sizeof(g_udisks_model), "%s", m);
    const char *s = getenv("SANDBOX_DBUS_UDISKS_SERIAL");
    if (s && s[0]) snprintf(g_udisks_serial, sizeof(g_udisks_serial), "%s", s);
    const char *gb = getenv("SANDBOX_DBUS_UDISKS_SIZE_GB");
    if (gb && gb[0]) {
      unsigned long long v = strtoull(gb, NULL, 10);
      if (v > 0 && v < 1024 * 1024) g_udisks_size = v * 1024ULL * 1024 * 1024;
    }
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
