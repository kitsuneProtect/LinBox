/*
 * sandbox-wlproxy — tiny Wayland wire proxy for spoofing wl_output metadata.
 *
 * The nested wlroots compositor is a Wayland client of the host; its output
 * geometry/mode may not reflect spoofing.monitors (especially when the host
 * rejects custom modes). This proxy forwards the Wayland protocol stream
 * between sandbox clients and the nested compositor and rewrites wl_output
 * events (geometry/mode/scale/description) according to the per-box model.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_FDS 64
#define MAX_IDS 256

typedef struct {
  uint32_t id;
  uint32_t version;
  int is_registry;
  int is_output;
} ObjInfo;

typedef struct {
  unsigned char *data;
  size_t len;
  size_t cap;
} Buf;

typedef struct {
  int fds[MAX_FDS];
  int count;
} FdList;

static char g_make[128] = "";
static char g_model[128] = "";
static char g_serial[128] = "";
static int g_width = 0, g_height = 0, g_refresh_mhz = 0;
static int g_scale = 1;
static int g_phys_w = 0, g_phys_h = 0;
static int g_spoof = 0;

static void die(const char *m) { perror(m); exit(2); }

static void buf_reserve(Buf *b, size_t add) {
  if (b->len + add <= b->cap) return;
  size_t cap = b->cap ? b->cap : 8192;
  while (cap < b->len + add) cap *= 2;
  unsigned char *p = realloc(b->data, cap);
  if (!p) die("realloc");
  b->data = p;
  b->cap = cap;
}

static void buf_consume(Buf *b, size_t n) {
  if (n >= b->len) { b->len = 0; return; }
  memmove(b->data, b->data + n, b->len - n);
  b->len -= n;
}

static void fdlist_close(FdList *f) {
  for (int i = 0; i < f->count; i++) close(f->fds[i]);
  f->count = 0;
}

static ssize_t recv_with_fds(int fd, void *buf, size_t len, FdList *fds) {
  struct iovec iov = { .iov_base = buf, .iov_len = len };
  char cmsg[CMSG_SPACE(sizeof(int) * MAX_FDS)];
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg;
  msg.msg_controllen = sizeof(cmsg);
  ssize_t n;
  do { n = recvmsg(fd, &msg, 0); } while (n < 0 && errno == EINTR);
  if (n <= 0) return n;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      int cnt = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      int *vals = (int *)CMSG_DATA(c);
      for (int i = 0; i < cnt; i++) {
        if (fds->count < MAX_FDS) {
          fds->fds[fds->count++] = vals[i];
        } else {
          /* recvmsg installed every delivered fd into this process; close
           * any beyond capacity so clients cannot drain the fd table. */
          close(vals[i]);
        }
      }
    }
  }
  return n;
}

static int send_with_fds(int fd, const void *buf, size_t len, FdList *fds) {
  struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
  char cmsg[CMSG_SPACE(sizeof(int) * MAX_FDS)];
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  if (fds && fds->count > 0) {
    memset(cmsg, 0, sizeof(cmsg));
    msg.msg_control = cmsg;
    msg.msg_controllen = CMSG_SPACE(sizeof(int) * fds->count);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * fds->count);
    memcpy(CMSG_DATA(c), fds->fds, sizeof(int) * fds->count);
  }
  ssize_t n;
  do { n = sendmsg(fd, &msg, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
  if (n > 0) fdlist_close(fds);
  return (int)n;
}

static int send_all(int fd, const void *buf, size_t len, FdList *fds) {
  const unsigned char *p = buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = send_with_fds(fd, p + off, len - off, off == 0 ? fds : NULL);
    if (n <= 0) {
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        if (poll(&pfd, 1, 1000) > 0) continue;
      }
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

static ObjInfo *obj_find(ObjInfo *objs, int *n, uint32_t id) {
  for (int i = 0; i < *n; i++) if (objs[i].id == id) return &objs[i];
  return NULL;
}

static ObjInfo *obj_add(ObjInfo *objs, int *n, uint32_t id) {
  ObjInfo *o = obj_find(objs, n, id);
  if (o) return o;
  if (*n >= MAX_IDS) return NULL;
  o = &objs[(*n)++];
  memset(o, 0, sizeof(*o));
  o->id = id;
  return o;
}

static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(unsigned char *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

static size_t pad4(size_t n) { return (n + 3) & ~(size_t)3; }

static void append_bytes(Buf *b, const void *data, size_t len) {
  buf_reserve(b, len);
  memcpy(b->data + b->len, data, len);
  b->len += len;
}

static void append_string(Buf *b, const char *s) {
  uint32_t len = (uint32_t)strlen(s) + 1;
  unsigned char hdr[4];
  wr32(hdr, len);
  append_bytes(b, hdr, 4);
  append_bytes(b, s, len);
  size_t pad = pad4(len) - len;
  if (pad) {
    unsigned char z[4] = {0, 0, 0, 0};
    append_bytes(b, z, pad);
  }
}

static void append_u32(Buf *b, uint32_t v) {
  unsigned char p[4];
  wr32(p, v);
  append_bytes(b, p, 4);
}

/* Parse client->server messages to learn registry/output object ids. */
static void parse_client_messages(ObjInfo *objs, int *n, const unsigned char *msg, size_t size) {
  if (size < 8) return;
  uint32_t obj = rd32(msg);
  uint32_t word = rd32(msg + 4);
  uint32_t opcode = word & 0xffff;
  uint32_t msize = word >> 16;
  if (msize > size || msize < 8) return;
  if (obj == 1 && opcode == 1 && msize >= 12) {
    // wl_display.get_registry(new_id registry)
    uint32_t id = rd32(msg + 8);
    ObjInfo *o = obj_add(objs, n, id);
    if (o) o->is_registry = 1;
    return;
  }
  ObjInfo *target = obj_find(objs, n, obj);
  if (!target) return;
  if (target->is_registry && opcode == 0 && msize >= 16) {
    // wl_registry.bind(name u32, interface string, version u32, id new_id)
    size_t off = 8 + 4; // skip name
    if (off + 4 > msize) return;
    uint32_t slen = rd32(msg + off);
    off += 4;
    if (slen == 0 || off + slen > msize) return;
    const char *iface = (const char *)(msg + off);
    size_t next = off + pad4(slen);
    if (next + 8 > msize) return;
    uint32_t version = rd32(msg + next);
    uint32_t id = rd32(msg + next + 4);
    ObjInfo *o = obj_add(objs, n, id);
    if (o) {
      o->version = version;
      o->is_output = strcmp(iface, "wl_output") == 0;
    }
  }
}

static int rewrite_server_message(ObjInfo *objs, int *n, const unsigned char *msg, size_t size, Buf *out) {
  if (size < 8) return 0;
  uint32_t obj = rd32(msg);
  uint32_t word = rd32(msg + 4);
  uint32_t opcode = word & 0xffff;
  uint32_t msize = word >> 16;
  if (msize > size || msize < 8) return 0;
  ObjInfo *target = obj_find(objs, n, obj);
  if (!target || !target->is_output) return 0;
  /* Without spoofing arguments the proxy is a transparent relay (used to keep
   * the sandbox-facing Wayland socket stable across compositor restarts). */
  if (!g_spoof) return 0;
  const unsigned char *p = msg + 8;
  size_t plen = msize - 8;
  if (opcode == 0 && plen >= 20) {
    // geometry: x, y, phys_w, phys_h, subpixel, make(s), model(s), transform
    uint32_t x = rd32(p), y = rd32(p + 4), sub = rd32(p + 16);
    size_t off = 20;
    if (off + 4 > plen) return 0;
    uint32_t l1 = rd32(p + off); off += 4;
    if (off + l1 > plen) return 0;
    off += pad4(l1);
    if (off + 4 > plen) return 0;
    uint32_t l2 = rd32(p + off); off += 4;
    if (off + l2 > plen) return 0;
    off += pad4(l2);
    if (off + 4 > plen) return 0;
    uint32_t transform = rd32(p + off);
    Buf body = {0};
    append_u32(&body, x);
    append_u32(&body, y);
    append_u32(&body, g_phys_w > 0 ? (uint32_t)g_phys_w : rd32(p + 8));
    append_u32(&body, g_phys_h > 0 ? (uint32_t)g_phys_h : rd32(p + 12));
    append_u32(&body, sub);
    append_string(&body, g_make[0] ? g_make : "");
    append_string(&body, g_model[0] ? g_model : "");
    append_u32(&body, transform);
    append_u32(out, obj);
    append_u32(out, ((uint32_t)(8 + body.len) << 16) | 0);
    append_bytes(out, body.data, body.len);
    free(body.data);
    return 1;
  }
  if (opcode == 1 && plen >= 16) {
    uint32_t flags = rd32(p);
    uint32_t w = g_width > 0 ? (uint32_t)g_width : rd32(p + 4);
    uint32_t h = g_height > 0 ? (uint32_t)g_height : rd32(p + 8);
    uint32_t r = g_refresh_mhz > 0 ? (uint32_t)g_refresh_mhz : rd32(p + 12);
    flags |= 1u; // WL_OUTPUT_MODE_CURRENT
    append_u32(out, obj);
    append_u32(out, ((uint32_t)24 << 16) | 1);
    append_u32(out, flags);
    append_u32(out, w);
    append_u32(out, h);
    append_u32(out, r);
    return 1;
  }
  if (opcode == 3 && plen >= 4) {
    append_u32(out, obj);
    append_u32(out, ((uint32_t)12 << 16) | 3);
    append_u32(out, (uint32_t)(g_scale > 0 ? g_scale : 1));
    return 1;
  }
  if (opcode == 5) {
    char desc[384];
    snprintf(desc, sizeof(desc), "%s %s%s%s", g_make, g_model,
             g_serial[0] ? " (" : "", g_serial[0] ? g_serial : "");
    if (g_serial[0]) strncat(desc, ")", sizeof(desc) - strlen(desc) - 1);
    Buf body = {0};
    append_string(&body, desc);
    append_u32(out, obj);
    append_u32(out, ((uint32_t)(8 + body.len) << 16) | 5);
    append_bytes(out, body.data, body.len);
    free(body.data);
    return 1;
  }
  return 0;
}

static int connect_upstream(const char *upstream_path) {
  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  if (strlen(upstream_path) >= sizeof(sa.sun_path)) return -1;
  strcpy(sa.sun_path, upstream_path);
  for (int attempt = 0; attempt < 40; attempt++) {
    int up = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (up >= 0) {
      if (connect(up, (struct sockaddr *)&sa, sizeof(sa)) == 0) return up;
      close(up);
    }
    /* The nested compositor may be restarting after its host window was closed. */
    if (attempt < 39) usleep(50000);
  }
  return -1;
}

static void relay(int client_fd, const char *upstream_path) {
  int up = connect_upstream(upstream_path);
  if (up < 0) _exit(1);

  Buf c2s = {0}, s2c = {0};
  FdList c2s_fds = {0}, s2c_fds = {0};
  ObjInfo objs[MAX_IDS];
  int nobjs = 0;
  ObjInfo *o = obj_add(objs, &nobjs, 1); // wl_display
  (void)o;

  int open = 1;
  while (open) {
    struct pollfd pfds[2] = {
      { .fd = client_fd, .events = POLLIN },
      { .fd = up, .events = POLLIN },
    };
    int pr = poll(pfds, 2, -1);
    if (pr < 0) { if (errno == EINTR) continue; break; }
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      unsigned char tmp[65536];
      ssize_t n = recv_with_fds(client_fd, tmp, sizeof(tmp), &c2s_fds);
      if (n <= 0) { open = 0; break; }
      buf_reserve(&c2s, (size_t)n);
      memcpy(c2s.data + c2s.len, tmp, (size_t)n);
      c2s.len += (size_t)n;
      while (c2s.len >= 8) {
        uint32_t word = rd32(c2s.data + 4);
        uint32_t msize = word >> 16;
        if (msize < 8) { open = 0; break; }
        if (c2s.len < msize) break;
        parse_client_messages(objs, &nobjs, c2s.data, msize);
        if (send_all(up, c2s.data, msize, &c2s_fds) != 0) { open = 0; break; }
        buf_consume(&c2s, msize);
      }
    }
    if (open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      unsigned char tmp[65536];
      ssize_t n = recv_with_fds(up, tmp, sizeof(tmp), &s2c_fds);
      if (n <= 0) { open = 0; break; }
      buf_reserve(&s2c, (size_t)n);
      memcpy(s2c.data + s2c.len, tmp, (size_t)n);
      s2c.len += (size_t)n;
      while (s2c.len >= 8) {
        uint32_t word = rd32(s2c.data + 4);
        uint32_t msize = word >> 16;
        if (msize < 8) { open = 0; break; }
        if (s2c.len < msize) break;
        Buf out = {0};
        if (rewrite_server_message(objs, &nobjs, s2c.data, msize, &out)) {
          if (send_all(client_fd, out.data, out.len, &s2c_fds) != 0) { free(out.data); open = 0; break; }
          free(out.data);
        } else {
          if (send_all(client_fd, s2c.data, msize, &s2c_fds) != 0) { open = 0; break; }
        }
        buf_consume(&s2c, msize);
      }
    }
  }
  fdlist_close(&c2s_fds);
  fdlist_close(&s2c_fds);
  free(c2s.data);
  free(s2c.data);
  close(client_fd);
  close(up);
}

static void parse_arg(int argc, char **argv, const char *flag, char *out, size_t outsz) {
  for (int i = 1; i + 1 < argc; i++) {
    if (!strcmp(argv[i], flag)) {
      snprintf(out, outsz, "%s", argv[i + 1]);
      return;
    }
  }
}
static int parse_int(int argc, char **argv, const char *flag, int def) {
  char tmp[64];
  tmp[0] = 0;
  parse_arg(argc, argv, flag, tmp, sizeof(tmp));
  return tmp[0] ? atoi(tmp) : def;
}

int main(int argc, char **argv) {
  char listen_path[256] = "", upstream_path[256] = "";
  parse_arg(argc, argv, "--listen", listen_path, sizeof(listen_path));
  parse_arg(argc, argv, "--upstream", upstream_path, sizeof(upstream_path));
  parse_arg(argc, argv, "--make", g_make, sizeof(g_make));
  parse_arg(argc, argv, "--model", g_model, sizeof(g_model));
  parse_arg(argc, argv, "--serial", g_serial, sizeof(g_serial));
  g_width = parse_int(argc, argv, "--width", 0);
  g_height = parse_int(argc, argv, "--height", 0);
  int refresh = parse_int(argc, argv, "--refresh", 0);
  g_refresh_mhz = refresh > 0 ? refresh * 1000 : 0;
  g_scale = parse_int(argc, argv, "--scale", 1);
  g_phys_w = parse_int(argc, argv, "--phys-width", 0);
  g_phys_h = parse_int(argc, argv, "--phys-height", 0);
  for (int i = 1; i + 1 < argc; i++) {
    if (!strcmp(argv[i], "--make") || !strcmp(argv[i], "--model") || !strcmp(argv[i], "--serial") ||
        !strcmp(argv[i], "--width") || !strcmp(argv[i], "--height") || !strcmp(argv[i], "--refresh") ||
        !strcmp(argv[i], "--scale") || !strcmp(argv[i], "--phys-width") || !strcmp(argv[i], "--phys-height")) {
      g_spoof = 1;
      break;
    }
  }
  if (!listen_path[0] || !upstream_path[0]) {
    fprintf(stderr, "usage: sandbox-wlproxy --listen PATH --upstream PATH [--make M --model M --serial S --width W --height H --refresh HZ --scale S --phys-width MM --phys-height MM]\n");
    return 2;
  }
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);
  int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0) die("socket");
  struct sockaddr_un sa;
  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  if (strlen(listen_path) >= sizeof(sa.sun_path)) { fprintf(stderr, "socket path too long\n"); return 2; }
  strcpy(sa.sun_path, listen_path);
  unlink(listen_path);
  if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) die("bind");
  if (listen(lfd, 32) != 0) die("listen");
  for (;;) {
    int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c < 0) { if (errno == EINTR) continue; break; }
    pid_t pid = fork();
    if (pid == 0) {
      close(lfd);
      relay(c, upstream_path);
      _exit(0);
    }
    close(c);
  }
  close(lfd);
  unlink(listen_path);
  return 0;
}
