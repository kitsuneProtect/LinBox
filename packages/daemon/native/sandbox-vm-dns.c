/* Guest-side DNS policy proxy for microVM boxes.
 * Reads /run/.sandbox-io/dns.conf, listens on 127.0.0.1:53 (UDP+TCP),
 * enforces allow/deny patterns and forwards allowed queries to the upstream
 * resolver with SO_MARK=2 (the guest nft rules allow mark 0x2 for DNS).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_PATTERNS 256
#define MAX_PACKET 65535

static int g_enabled = 1;
static int g_mode_allow = 0; /* 1 = allow-list only */
static char *g_allow[MAX_PATTERNS];
static int g_allow_n = 0;
static char *g_deny[MAX_PATTERNS];
static int g_deny_n = 0;
static struct sockaddr_in g_upstream;
static int g_upstream_set = 0;

static char *trim(char *s) {
  while (*s && isspace((unsigned char)*s)) s++;
  char *e = s + strlen(s);
  while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
  return s;
}

static int parse_host_port(const char *s, struct sockaddr_in *out) {
  char buf[128];
  snprintf(buf, sizeof(buf), "%s", s);
  char *colon = strrchr(buf, ':');
  int port = 53;
  if (colon) {
    *colon = '\0';
    port = atoi(colon + 1);
    if (port <= 0 || port > 65535) port = 53;
  }
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, buf, &out->sin_addr) != 1) return -1;
  return 0;
}

static void load_config(const char *file) {
  FILE *f = fopen(file, "r");
  if (!f) return;
  char line[1024];
  while (fgets(line, sizeof(line), f)) {
    char *s = trim(line);
    if (!*s || *s == '#') continue;
    char *sp = s;
    while (*sp && !isspace((unsigned char)*sp)) sp++;
    char *rest = sp;
    while (*rest && isspace((unsigned char)*rest)) rest++;
    *sp = '\0';
    if (!strcmp(s, "upstream")) {
      if (parse_host_port(rest, &g_upstream) == 0) g_upstream_set = 1;
    } else if (!strcmp(s, "enabled")) {
      g_enabled = atoi(rest) != 0;
    } else if (!strcmp(s, "mode")) {
      g_mode_allow = !strcmp(rest, "allow");
    } else if (!strcmp(s, "allow")) {
      if (*rest && g_allow_n < MAX_PATTERNS) g_allow[g_allow_n++] = strdup(rest);
    } else if (!strcmp(s, "deny")) {
      if (*rest && g_deny_n < MAX_PATTERNS) g_deny[g_deny_n++] = strdup(rest);
    }
  }
  fclose(f);
  if (!g_upstream_set) {
    memset(&g_upstream, 0, sizeof(g_upstream));
    g_upstream.sin_family = AF_INET;
    g_upstream.sin_port = htons(53);
    inet_pton(AF_INET, "10.0.2.3", &g_upstream.sin_addr);
  }
}

static void lower_domain(char *s) {
  for (; *s; s++) *s = (char)tolower((unsigned char)*s);
  size_t n = strlen(s);
  if (n > 0 && s[n - 1] == '.') s[n - 1] = '\0';
}

static int domain_matches(const char *host, const char *pattern) {
  char h[256], p[256];
  snprintf(h, sizeof(h), "%s", host);
  snprintf(p, sizeof(p), "%s", pattern);
  lower_domain(h);
  char *pp = trim(p);
  lower_domain(pp);
  if (!*pp) return 0;
  if (!strcmp(pp, "*")) return 1;
  const char *suffix = NULL;
  if (!strncmp(pp, "*.", 2)) suffix = pp + 2;
  else if (pp[0] == '.') suffix = pp + 1;
  if (suffix) {
    size_t hl = strlen(h), sl = strlen(suffix);
    return hl > sl && h[hl - sl - 1] == '.' && !strcmp(h + hl - sl, suffix);
  }
  size_t hl = strlen(h), pl = strlen(pp);
  return !strcmp(h, pp) || (hl > pl && h[hl - pl - 1] == '.' && !strcmp(h + hl - pl, pp));
}

static int parse_qname(const unsigned char *q, size_t len, char *out, size_t outsz, size_t *qend) {
  if (len < 12) return 0;
  unsigned qd = ((unsigned)q[4] << 8) | q[5];
  if (qd < 1) return 0;
  size_t off = 12;
  size_t pos = 0;
  out[0] = '\0';
  while (off < len) {
    unsigned l = q[off++];
    if (l == 0) break;
    if ((l & 0xc0) || l > 63 || off + l > len) return 0;
    if (pos + l + 2 >= outsz) return 0;
    if (pos) out[pos++] = '.';
    memcpy(out + pos, q + off, l);
    pos += l;
    off += l;
  }
  if (off + 4 > len) return 0;
  out[pos] = '\0';
  lower_domain(out);
  *qend = off + 4;
  return 1;
}

static size_t error_response(const unsigned char *query, size_t qlen, size_t qend, int rcode,
                             unsigned char *out, size_t outsz) {
  size_t end = qend < qlen ? qend : qlen;
  if (end < 12) end = qlen < 12 ? qlen : 12;
  if (end > outsz) end = outsz;
  memset(out, 0, end);
  memcpy(out, query, end);
  if (end >= 12) {
    unsigned flags = ((unsigned)query[2] << 8) | query[3];
    unsigned rd = flags & 0x0100;
    unsigned opcode = flags & 0x7800;
    unsigned resp = 0x8000 | opcode | rd | 0x0080 | ((unsigned)rcode & 0x0f);
    out[2] = (unsigned char)(resp >> 8);
    out[3] = (unsigned char)(resp & 0xff);
    out[6] = 0; out[7] = 0;
    out[8] = 0; out[9] = 0;
    out[10] = 0; out[11] = 0;
  }
  return end;
}

static ssize_t forward_query(const unsigned char *query, size_t len, unsigned char *resp, size_t respsz) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  int mark = 2;
  setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
  struct timeval tv = { .tv_sec = 2, .tv_usec = 500000 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (sendto(fd, query, len, 0, (struct sockaddr *)&g_upstream, sizeof(g_upstream)) != (ssize_t)len) {
    close(fd);
    return -1;
  }
  ssize_t n = recv(fd, resp, respsz, 0);
  close(fd);
  return n;
}

static size_t handle_query(const unsigned char *query, size_t len, unsigned char *resp, size_t respsz) {
  char name[256];
  size_t qend = 0;
  if (!parse_qname(query, len, name, sizeof(name), &qend)) {
    return error_response(query, len, len, 1, resp, respsz);
  }
  if (!g_enabled) return error_response(query, len, qend, 5, resp, respsz);
  for (int i = 0; i < g_deny_n; i++) {
    if (domain_matches(name, g_deny[i])) return error_response(query, len, qend, 5, resp, respsz);
  }
  if (g_mode_allow) {
    int ok = 0;
    for (int i = 0; i < g_allow_n; i++) {
      if (domain_matches(name, g_allow[i])) { ok = 1; break; }
    }
    if (!ok) return error_response(query, len, qend, 5, resp, respsz);
  }
  ssize_t n = forward_query(query, len, resp, respsz);
  if (n <= 0) return error_response(query, len, qend, 2, resp, respsz);
  return (size_t)n;
}

static void handle_tcp_client(int cfd) {
  unsigned char lenbuf[2];
  ssize_t n = recv(cfd, lenbuf, 2, MSG_WAITALL);
  if (n != 2) return;
  size_t qlen = ((size_t)lenbuf[0] << 8) | lenbuf[1];
  if (qlen == 0 || qlen > MAX_PACKET) return;
  unsigned char *query = malloc(qlen);
  unsigned char *resp = malloc(MAX_PACKET);
  if (!query || !resp) { free(query); free(resp); return; }
  if (recv(cfd, query, qlen, MSG_WAITALL) == (ssize_t)qlen) {
    size_t rlen = handle_query(query, qlen, resp, MAX_PACKET);
    unsigned char hdr[2] = { (unsigned char)(rlen >> 8), (unsigned char)(rlen & 0xff) };
    send(cfd, hdr, 2, 0);
    send(cfd, resp, rlen, 0);
  }
  free(query);
  free(resp);
  close(cfd);
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  load_config(argv[1]);
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);

  int us = socket(AF_INET, SOCK_DGRAM, 0);
  int ts = socket(AF_INET, SOCK_STREAM, 0);
  if (us < 0 || ts < 0) return 1;
  int one = 1;
  setsockopt(ts, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(53);
  inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (bind(us, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 1;
  if (bind(ts, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(ts, 16) != 0) return 1;

  unsigned char *query = malloc(MAX_PACKET);
  unsigned char *resp = malloc(MAX_PACKET);
  if (!query || !resp) return 1;
  for (;;) {
    struct pollfd pfd[2] = {
      { .fd = us, .events = POLLIN },
      { .fd = ts, .events = POLLIN },
    };
    int pr = poll(pfd, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pfd[0].revents & POLLIN) {
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(us, query, MAX_PACKET, 0, (struct sockaddr *)&from, &fl);
      if (n > 0) {
        size_t rlen = handle_query(query, (size_t)n, resp, MAX_PACKET);
        sendto(us, resp, rlen, 0, (struct sockaddr *)&from, fl);
      }
    }
    if (pfd[1].revents & POLLIN) {
      int cfd = accept(ts, NULL, NULL);
      if (cfd >= 0) {
        pid_t pid = fork();
        if (pid == 0) {
          close(us);
          close(ts);
          handle_tcp_client(cfd);
          _exit(0);
        }
        close(cfd);
      }
    }
  }
  return 0;
}
