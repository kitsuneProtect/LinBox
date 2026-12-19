/*
 * sandbox-transproxy — minimal transparent TCP proxy for Sandbox managed netns.
 *
 * Listens on 127.0.0.1:<port>; nftables redirects outbound TCP connections here.
 * For each connection it reads the original destination (SO_ORIGINAL_DST),
 * applies allow/deny rules, connects to an upstream HTTP CONNECT or SOCKS5 proxy
 * and relays bytes. If the proxy is unreachable the connection is closed
 * (fail-closed).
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
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif

#define MAX_RULES 256
#define PROTO_ANY 0
#define PROTO_TCP 1
#define PROTO_UDP 2
#define PROTO_ICMP 3

typedef struct {
  int allow;
  int has_cidr;
  uint32_t net; /* host byte order */
  uint32_t mask;
  int has_port;
  int port_lo;
  int port_hi;
  int proto;
} Rule;

static Rule rules[MAX_RULES];
static int rule_count = 0;

static char proxy_kind[16] = "http";
static char proxy_host[64] = "";
static int proxy_port = 0;
static char proxy_user[256] = "";
static char proxy_pass[256] = "";
static int listen_port = 9040;

static void die(const char *msg) {
  fprintf(stderr, "sandbox-transproxy: %s\n", msg);
  exit(2);
}

static int parse_proto(const char *s) {
  if (!strcmp(s, "any") || !strcmp(s, "*") || !s[0]) return PROTO_ANY;
  if (!strcmp(s, "tcp")) return PROTO_TCP;
  if (!strcmp(s, "udp")) return PROTO_UDP;
  if (!strcmp(s, "icmp")) return PROTO_ICMP;
  return -1;
}

static int parse_rule(const char *spec) {
  if (rule_count >= MAX_RULES) return -1;
  char *copy = strdup(spec);
  if (!copy) return -1;
  char *save = NULL;
  char *action = strtok_r(copy, ",", &save);
  char *cidr = strtok_r(NULL, ",", &save);
  char *port = strtok_r(NULL, ",", &save);
  char *proto = strtok_r(NULL, ",", &save);
  if (!action || !cidr || !port || !proto) {
    free(copy);
    return -1;
  }
  Rule r;
  memset(&r, 0, sizeof(r));
  if (!strcmp(action, "allow")) r.allow = 1;
  else if (!strcmp(action, "deny")) r.allow = 0;
  else {
    free(copy);
    return -1;
  }
  if (strcmp(cidr, "*") && cidr[0]) {
    char addr_part[64];
    int prefix = 32;
    const char *slash = strchr(cidr, '/');
    if (slash) {
      size_t n = (size_t)(slash - cidr);
      if (n >= sizeof(addr_part)) {
        free(copy);
        return -1;
      }
      memcpy(addr_part, cidr, n);
      addr_part[n] = '\0';
      prefix = atoi(slash + 1);
      if (prefix < 0 || prefix > 32) {
        free(copy);
        return -1;
      }
    } else {
      snprintf(addr_part, sizeof(addr_part), "%s", cidr);
    }
    struct in_addr in;
    if (inet_pton(AF_INET, addr_part, &in) != 1) {
      free(copy);
      return -1;
    }
    uint32_t mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
    r.has_cidr = 1;
    r.mask = mask;
    r.net = ntohl(in.s_addr) & mask;
  }
  if (strcmp(port, "*") && port[0]) {
    int lo = 0, hi = 0;
    const char *dash = strchr(port, '-');
    if (dash) {
      lo = atoi(port);
      hi = atoi(dash + 1);
    } else {
      lo = hi = atoi(port);
    }
    if (lo < 1 || hi > 65535 || hi < lo) {
      free(copy);
      return -1;
    }
    r.has_port = 1;
    r.port_lo = lo;
    r.port_hi = hi;
  }
  r.proto = parse_proto(proto);
  if (r.proto < 0) {
    free(copy);
    return -1;
  }
  rules[rule_count++] = r;
  free(copy);
  return 0;
}

static void parse_args(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--listen") && i + 1 < argc) {
      const char *spec = argv[++i];
      const char *colon = strrchr(spec, ':');
      if (!colon) die("invalid --listen");
      listen_port = atoi(colon + 1);
    } else if (!strcmp(argv[i], "--proxy-kind") && i + 1 < argc) {
      snprintf(proxy_kind, sizeof(proxy_kind), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-host") && i + 1 < argc) {
      snprintf(proxy_host, sizeof(proxy_host), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-port") && i + 1 < argc) {
      proxy_port = atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-user") && i + 1 < argc) {
      snprintf(proxy_user, sizeof(proxy_user), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-pass") && i + 1 < argc) {
      snprintf(proxy_pass, sizeof(proxy_pass), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--rule") && i + 1 < argc) {
      if (parse_rule(argv[++i]) != 0) die("invalid --rule");
    } else {
      die("unknown argument");
    }
  }
  if (listen_port <= 0 || listen_port > 65535) die("invalid listen port");
  if (proxy_port <= 0 || proxy_port > 65535) die("invalid proxy port");
  if (!proxy_host[0]) die("missing --proxy-host");
  if (strcmp(proxy_kind, "http") && strcmp(proxy_kind, "socks5")) die("unsupported --proxy-kind");
}

static int rule_matches(const Rule *r, uint32_t dst_ip, int dst_port) {
  if (r->proto == PROTO_UDP || r->proto == PROTO_ICMP) return 0;
  if (r->has_cidr && ((dst_ip & r->mask) != r->net)) return 0;
  if (r->has_port && (dst_port < r->port_lo || dst_port > r->port_hi)) return 0;
  return 1;
}

static int destination_allowed(uint32_t dst_ip, int dst_port) {
  int any_allow = 0;
  for (int i = 0; i < rule_count; i++) {
    if (rules[i].allow) any_allow = 1;
    if (rule_matches(&rules[i], dst_ip, dst_port)) return rules[i].allow;
  }
  return any_allow ? 0 : 1;
}

static int send_all(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  while (len > 0) {
    ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static ssize_t recv_all(int fd, void *buf, size_t len) {
  char *p = (char *)buf;
  size_t got = 0;
  while (got < len) {
    ssize_t n = recv(fd, p + got, len - got, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    got += (size_t)n;
  }
  return (ssize_t)got;
}

static int connect_proxy(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)proxy_port);
  if (inet_pton(AF_INET, proxy_host, &addr.sin_addr) != 1) {
    close(fd);
    return -1;
  }
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void base64_encode(const unsigned char *in, size_t len, char *out) {
  static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i = 0, o = 0;
  while (i < len) {
    size_t rem = len - i;
    unsigned int a = in[i++];
    unsigned int b = rem > 1 ? in[i++] : 0;
    unsigned int c = rem > 2 ? in[i++] : 0;
    unsigned int triple = (a << 16) | (b << 8) | c;
    out[o++] = tbl[(triple >> 18) & 63];
    out[o++] = tbl[(triple >> 12) & 63];
    out[o++] = rem > 1 ? tbl[(triple >> 6) & 63] : '=';
    out[o++] = rem > 2 ? tbl[triple & 63] : '=';
  }
  out[o] = '\0';
}

static int http_connect(int fd, uint32_t dst_ip, int dst_port) {
  char ip[INET_ADDRSTRLEN];
  struct in_addr in;
  in.s_addr = htonl(dst_ip);
  inet_ntop(AF_INET, &in, ip, sizeof(ip));
  char req[2048];
  int n = snprintf(req, sizeof(req), "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n", ip, dst_port, ip, dst_port);
  if (proxy_user[0] || proxy_pass[0]) {
    char creds[600];
    char b64[1024];
    snprintf(creds, sizeof(creds), "%s:%s", proxy_user, proxy_pass);
    base64_encode((const unsigned char *)creds, strlen(creds), b64);
    n += snprintf(req + n, sizeof(req) - (size_t)n, "Proxy-Authorization: Basic %s\r\n", b64);
  }
  n += snprintf(req + n, sizeof(req) - (size_t)n, "\r\n");
  if (send_all(fd, req, (size_t)n) != 0) return -1;
  char resp[8192];
  size_t got = 0;
  while (got + 4 <= sizeof(resp)) {
    char ch;
    if (recv_all(fd, &ch, 1) != 1) return -1;
    resp[got++] = ch;
    if (got >= 4 && !memcmp(resp + got - 4, "\r\n\r\n", 4)) break;
  }
  if (got < 12 || memcmp(resp, "HTTP/", 5) != 0) return -1;
  const char *sp = memchr(resp, ' ', got);
  if (!sp) return -1;
  int code = atoi(sp + 1);
  return (code >= 200 && code < 300) ? 0 : -1;
}

static int socks5_connect(int fd, uint32_t dst_ip, int dst_port) {
  unsigned char buf[512];
  int has_auth = proxy_user[0] || proxy_pass[0];
  size_t n = 0;
  buf[n++] = 0x05;
  if (has_auth) {
    buf[n++] = 0x02;
    buf[n++] = 0x00;
    buf[n++] = 0x02;
  } else {
    buf[n++] = 0x01;
    buf[n++] = 0x00;
  }
  if (send_all(fd, buf, n) != 0) return -1;
  if (recv_all(fd, buf, 2) != 2) return -1;
  if (buf[0] != 0x05) return -1;
  if (buf[1] == 0x02) {
    if (!has_auth) return -1;
    size_t ulen = strlen(proxy_user);
    size_t plen = strlen(proxy_pass);
    if (ulen > 255 || plen > 255) return -1;
    n = 0;
    buf[n++] = 0x01;
    buf[n++] = (unsigned char)ulen;
    memcpy(buf + n, proxy_user, ulen);
    n += ulen;
    buf[n++] = (unsigned char)plen;
    memcpy(buf + n, proxy_pass, plen);
    n += plen;
    if (send_all(fd, buf, n) != 0) return -1;
    if (recv_all(fd, buf, 2) != 2) return -1;
    if (buf[1] != 0x00) return -1;
  } else if (buf[1] != 0x00) {
    return -1;
  }
  n = 0;
  buf[n++] = 0x05;
  buf[n++] = 0x01;
  buf[n++] = 0x00;
  buf[n++] = 0x01;
  uint32_t ip_be = htonl(dst_ip);
  memcpy(buf + n, &ip_be, 4);
  n += 4;
  uint16_t port_be = htons((uint16_t)dst_port);
  memcpy(buf + n, &port_be, 2);
  n += 2;
  if (send_all(fd, buf, n) != 0) return -1;
  if (recv_all(fd, buf, 4) != 4) return -1;
  if (buf[0] != 0x05 || buf[1] != 0x00) return -1;
  size_t rest = 0;
  if (buf[3] == 0x01) rest = 4 + 2;
  else if (buf[3] == 0x04) rest = 16 + 2;
  else if (buf[3] == 0x03) {
    if (recv_all(fd, buf, 1) != 1) return -1;
    rest = (size_t)buf[0] + 2;
  } else return -1;
  if (rest > sizeof(buf)) return -1;
  if (recv_all(fd, buf, rest) != (ssize_t)rest) return -1;
  return 0;
}

static void relay_fds(int a, int b) {
  struct pollfd fds[2];
  int open_a = 1, open_b = 1;
  char buf[16384];
  while (open_a || open_b) {
    fds[0].fd = a;
    fds[0].events = open_a ? POLLIN : 0;
    fds[0].revents = 0;
    fds[1].fd = b;
    fds[1].events = open_b ? POLLIN : 0;
    fds[1].revents = 0;
    int pr = poll(fds, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (open_a && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = recv(a, buf, sizeof(buf), 0);
      if (n <= 0) {
        open_a = 0;
        shutdown(b, SHUT_WR);
      } else if (send_all(b, buf, (size_t)n) != 0) {
        break;
      }
    }
    if (open_b && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t n = recv(b, buf, sizeof(buf), 0);
      if (n <= 0) {
        open_b = 0;
        shutdown(a, SHUT_WR);
      } else if (send_all(a, buf, (size_t)n) != 0) {
        break;
      }
    }
  }
}

static void handle_client(int client) {
  struct sockaddr_in dst;
  socklen_t dlen = sizeof(dst);
  memset(&dst, 0, sizeof(dst));
  if (getsockopt(client, SOL_IP, SO_ORIGINAL_DST, &dst, &dlen) != 0 || dst.sin_family != AF_INET) {
    close(client);
    return;
  }
  uint32_t dst_ip = ntohl(dst.sin_addr.s_addr);
  int dst_port = ntohs(dst.sin_port);
  if (!destination_allowed(dst_ip, dst_port)) {
    close(client);
    return;
  }
  int proxy = connect_proxy();
  if (proxy < 0) {
    close(client);
    return;
  }
  int rc;
  if (!strcmp(proxy_kind, "http")) rc = http_connect(proxy, dst_ip, dst_port);
  else rc = socks5_connect(proxy, dst_ip, dst_port);
  if (rc != 0) {
    close(proxy);
    close(client);
    return;
  }
  relay_fds(client, proxy);
  close(proxy);
  close(client);
}

int main(int argc, char **argv) {
  parse_args(argc, argv);
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);

  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) die("socket failed");
  int one = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)listen_port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) die("bind failed");
  if (listen(listen_fd, 128) != 0) die("listen failed");

  for (;;) {
    int client = accept(listen_fd, NULL, NULL);
    if (client < 0) {
      if (errno == EINTR) continue;
      break;
    }
    pid_t pid = fork();
    if (pid == 0) {
      prctl(PR_SET_PDEATHSIG, SIGTERM);
      close(listen_fd);
      handle_client(client);
      _exit(0);
    }
    close(client);
  }
  close(listen_fd);
  return 0;
}
