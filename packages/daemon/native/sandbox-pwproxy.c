/*
 * sandbox-pwproxy — PipeWire native-protocol MITM for property spoofing.
 *
 * Sits between sandbox PipeWire clients and the host pipewire daemon and
 * rewrites string property values inside SPA property dicts on the wire
 * (both directions), so the server (and every other client: pw-dump,
 * wpctl, pavucontrol, ...) never sees the box's real application name,
 * binary, pid, user or host. Values are rewritten IN PLACE — a replacement
 * longer than the original is truncated to its length, so message sizes
 * never change and the stream cannot desync (blank "-" empties a value).
 *
 * Wire facts (pipewire src/modules/module-protocol-native/connection.c):
 *   header = 16 bytes LE: [0-3] id, [4-7] opcode:8<<24 | size:24, [8-11] seq,
 *   [12-15] n_fds; body = SPA POD; pod total = ROUND_UP(8 + size, 8);
 *   property dicts are Struct[ Int(n), (String key, String value) * n ]
 *   (protocol-native.c push_dict/push_item; keys and values are both String
 *   pods). Ancillary fds are forwarded per message.
 *
 * Rules: --set key=value (repeatable), or --set key=- to blank the value.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_FDS 28
#define MAX_RULES 64

typedef struct {
  char key[64];
  char value[128];
} Rule;

static Rule g_rules[MAX_RULES];
static int g_rule_count = 0;
static int g_debug = 0;
static long g_rewrites = 0;

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
} Buf;

static void die(const char *m);

static void bput(Buf *b, const void *d, size_t n) {
  if (b->len + n > b->cap) {
    size_t cap = b->cap ? b->cap : 8192;
    while (cap < b->len + n) cap *= 2;
    uint8_t *p = realloc(b->data, cap);
    if (!p) die("realloc");
    b->data = p;
    b->cap = cap;
  }
  memcpy(b->data + b->len, d, n);
  b->len += n;
}

static void die(const char *m) { perror(m); exit(2); }

static void dbg(const char *fmt, ...) {
  if (!g_debug) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "sandbox-pwproxy: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
}

/* ------------------------------------------------------------------ */
/* fd passing                                                          */
/* ------------------------------------------------------------------ */

static ssize_t recv_with_fds(int fd, void *buf, size_t len, int *fds, int *nfd) {
  struct iovec iov = { .iov_base = buf, .iov_len = len };
  char cmsg[CMSG_SPACE(sizeof(int) * MAX_FDS)];
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg;
  msg.msg_controllen = sizeof(cmsg);
  ssize_t n;
  do { n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
  *nfd = 0;
  if (n <= 0) return n;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      int cnt = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      int *vals = (int *)CMSG_DATA(c);
      for (int i = 0; i < cnt; i++) {
        if (*nfd < MAX_FDS) fds[(*nfd)++] = vals[i];
        else close(vals[i]);
      }
    }
  }
  return n;
}

static int send_with_fds(int fd, const void *buf, size_t len, const int *fds, int *nfd) {
  struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
  char cmsg[CMSG_SPACE(sizeof(int) * MAX_FDS)];
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  int nf = *nfd;
  if (nf > 0) {
    memset(cmsg, 0, sizeof(cmsg));
    msg.msg_control = cmsg;
    msg.msg_controllen = CMSG_SPACE(sizeof(int) * nf);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * nf);
    memcpy(CMSG_DATA(c), fds, sizeof(int) * nf);
  }
  size_t off = 0;
  while (off < len) {
    msg.msg_iov->iov_base = (void *)((const uint8_t *)buf + off);
    msg.msg_iov->iov_len = len - off;
    ssize_t w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)w;
    if (off < len && nf > 0) {
      /* fds ride with the first chunk only */
      msg.msg_control = NULL;
      msg.msg_controllen = 0;
      nf = 0;
    }
  }
  *nfd = 0;
  return 0;
}

/* ------------------------------------------------------------------ */
/* SPA POD property-dict rewriting                                     */
/* ------------------------------------------------------------------ */

#define SPA_TYPE_Int 4
#define SPA_TYPE_String 8
#define SPA_TYPE_Struct 14

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}

/* total size of a pod with body size `size` (header + body padded to 8) */
static size_t pod_total(uint32_t size) {
  return (size_t)((8 + size + 7) & ~(size_t)7);
}

static const Rule *match_rule(const char *key, size_t klen) {
  for (int i = 0; i < g_rule_count; i++) {
    if (strlen(g_rules[i].key) == klen && memcmp(g_rules[i].key, key, klen) == 0) {
      return &g_rules[i];
    }
  }
  return NULL;
}

/* Rewrite a String POD in place WITHOUT changing the pod size: the new value
 * is written and the rest of the original body is zero-filled. The pod size
 * field stays original (C-string semantics make the trailing NULs harmless),
 * so every parser position in the stream is preserved — a shrunken pod size
 * would misalign the demarshaler's key/value walk. */
static void rewrite_string_pod(uint8_t *pod, uint32_t old_size, const Rule *r) {
  uint8_t *body = pod + 8;
  if (strcmp(r->value, "-") == 0) {
    memset(body, 0, old_size);
    return;
  }
  size_t vlen = strlen(r->value);
  if (vlen + 1 > old_size) vlen = old_size - 1;
  memcpy(body, r->value, vlen);
  memset(body + vlen, 0, old_size - vlen);
}

/* Walk a Struct pod body (size bytes) and rewrite property values whose key
 * matches a rule. Returns 1 when the body looks like a property dict. */
static int dict_rewrite(uint8_t *body, uint32_t size, int depth) {
  if (depth > 8) return 0;
  dbg("dict_rewrite size=%u depth=%d", size, depth);
  size_t o = 0;
  long count = -1;
  const Rule *pending_rule = NULL;
  int looks_dict = 0;
  while (o + 8 <= size) {
    uint32_t csize = rd32(body + o);
    uint32_t ctype = rd32(body + o + 4) & 0x3fffff;
    size_t ctotal = pod_total(csize);
    if (ctotal == 0 || o + ctotal > size) break;
    uint8_t *cbody = body + o + 8;
    if (count < 0 && ctype == SPA_TYPE_Int) {
      count = (long)rd32(cbody);
      looks_dict = 1;
    } else if (ctype == SPA_TYPE_String && count >= 0) {
      if (pending_rule != NULL) {
        rewrite_string_pod(body + o, csize, pending_rule);
        g_rewrites++;
        dbg("rewrote value for key (csize=%u)", csize);
        pending_rule = NULL;
      } else {
        const Rule *r = match_rule((const char *)cbody, csize > 0 ? csize - 1 : 0);
        pending_rule = r;
      }
    } else if (ctype == SPA_TYPE_Struct && looks_dict) {
      dict_rewrite(cbody, csize, depth + 1);
    }
    o += ctotal;
  }
  return looks_dict;
}

/* Walk a Struct pod body and recurse into nested structs (node params,
 * nested dicts). Kept separate so a dict match does not consume children. */
static void struct_walk_nested(uint8_t *body, uint32_t size, int depth) {
  if (depth > 8) return;
  dbg("struct_walk size=%u depth=%d", size, depth);
  size_t o = 0;
  while (o + 8 <= size) {
    uint32_t csize = rd32(body + o);
    uint32_t ctype = rd32(body + o + 4) & 0x3fffff;
    size_t ctotal = pod_total(csize);
    if (ctotal == 0 || o + ctotal > size) break;
    if (ctype == SPA_TYPE_Struct) {
      dict_rewrite(body + o + 8, csize, depth + 1);
      struct_walk_nested(body + o + 8, csize, depth + 1);
    }
    o += ctotal;
  }
}

/* Process the accumulated stream: frame messages on the 16-byte header and
 * rewrite property strings inside each COMPLETE message. Returns the number
 * of consumed bytes (complete messages only; partial tails stay buffered). */
static size_t process_stream(uint8_t *buf, size_t n) {
  size_t off = 0;
  while (off + 16 <= n) {
    uint32_t opcode_size = rd32(buf + off + 4);
    uint32_t len = opcode_size & 0xffffff;
    if (len > 0x1000000u) break; /* insane: stop here */
    if (off + 16 + len > n) break; /* partial message: wait for more */
    if (len > 8) {
      uint8_t *body = buf + off + 16;
      /* the body may be Struct[ Struct[ Int(n), (key,value)* ] ] — recurse
       * into all nested structs regardless of the outer shape */
      struct_walk_nested(body, len, 0);
    }
    off += 16 + len;
  }
  return off;
}

/* ------------------------------------------------------------------ */
/* relay                                                               */
/* ------------------------------------------------------------------ */

static void handle_client(int cfd, int sfd) {
  Buf cbuf = {0}, sbuf = {0};
  int c_fds[MAX_FDS], s_fds[MAX_FDS];
  int c_nfd = 0, s_nfd = 0;
  uint8_t chunk[262144];
  for (;;) {
    struct pollfd pfd[2] = {
      {.fd = cfd, .events = POLLIN},
      {.fd = sfd, .events = POLLIN},
    };
    int pr = poll(pfd, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pfd[0].revents & (POLLIN | POLLHUP)) {
      ssize_t n = recv_with_fds(cfd, chunk, sizeof(chunk), c_fds, &c_nfd);
      if (n <= 0) break;
      bput(&cbuf, chunk, (size_t)n);
      size_t done = process_stream(cbuf.data, cbuf.len);
      if (done > 0) {
        if (send_with_fds(sfd, cbuf.data, done, c_fds, &c_nfd) != 0) break;
        memmove(cbuf.data, cbuf.data + done, cbuf.len - done);
        cbuf.len -= done;
      }
    }
    if (pfd[1].revents & (POLLIN | POLLHUP)) {
      ssize_t n = recv_with_fds(sfd, chunk, sizeof(chunk), s_fds, &s_nfd);
      if (n <= 0) break;
      bput(&sbuf, chunk, (size_t)n);
      size_t done = process_stream(sbuf.data, sbuf.len);
      if (done > 0) {
        if (send_with_fds(cfd, sbuf.data, done, s_fds, &s_nfd) != 0) break;
        memmove(sbuf.data, sbuf.data + done, sbuf.len - done);
        sbuf.len -= done;
      }
    }
  }
  free(cbuf.data);
  free(sbuf.data);
  close(cfd);
  close(sfd);
}

int main(int argc, char **argv) {
  char listen_path[256] = "";
  char upstream_path[256] = "";
  signal(SIGPIPE, SIG_IGN);
  g_debug = getenv("SANDBOX_PWPROXY_DEBUG") != NULL;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (i + 1 >= argc) break;
    if (!strcmp(a, "--listen")) snprintf(listen_path, sizeof(listen_path), "%s", argv[++i]);
    else if (!strcmp(a, "--upstream")) snprintf(upstream_path, sizeof(upstream_path), "%s", argv[++i]);
    else if (!strcmp(a, "--set")) {
      const char *spec = argv[++i];
      const char *eq = strchr(spec, '=');
      if (eq && eq != spec && g_rule_count < MAX_RULES) {
        size_t klen = (size_t)(eq - spec);
        if (klen < sizeof(g_rules[g_rule_count].key)) {
          memcpy(g_rules[g_rule_count].key, spec, klen);
          g_rules[g_rule_count].key[klen] = 0;
          snprintf(g_rules[g_rule_count].value, sizeof(g_rules[g_rule_count].value), "%s", eq + 1);
          g_rule_count++;
        }
      }
    }
  }
  if (!listen_path[0] || !upstream_path[0]) {
    fprintf(stderr, "usage: sandbox-pwproxy --listen PATH --upstream PATH [--set key=value]...\n");
    return 2;
  }
  unlink(listen_path);
  int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (lfd < 0) die("socket");
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(listen_path) >= sizeof(addr.sun_path)) die("listen path too long");
  strcpy(addr.sun_path, listen_path);
  if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) die("bind");
  if (listen(lfd, 16) != 0) die("listen");
  signal(SIGCHLD, SIG_IGN);
  dbg("listening on %s -> %s (%d rules)", listen_path, upstream_path, g_rule_count);
  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      break;
    }
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
      close(cfd);
      continue;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, upstream_path);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
      dbg("upstream connect failed: %s", upstream_path);
      close(cfd);
      close(sfd);
      continue;
    }
    pid_t pid = fork();
    if (pid == 0) {
      close(lfd);
      handle_client(cfd, sfd);
      _exit(0);
    }
    close(cfd);
    close(sfd);
  }
  return 0;
}
