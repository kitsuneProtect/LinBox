/*
 * sandbox-transproxy — transparent TCP/UDP proxy for Sandbox managed netns.
 *
 * TCP: nftables redirects outbound TCP connections to local listeners (IPv4
 * and/or IPv6). The original destination is read with SO_ORIGINAL_DST, rules
 * are applied, and the connection is relayed via an upstream HTTP CONNECT or
 * SOCKS5 proxy (fail-closed). Upstream sockets are marked 0x3 so the netns
 * firewall distinguishes helper traffic from sandboxed traffic.
 *
 * UDP (SOCKS5 only): nftables queues outbound UDP packets to NFQUEUE before
 * NAT (table sandbox_udp / sandbox_udp6). The helper receives the original
 * packet, checks rules, opens a SOCKS5 UDP ASSOCIATE session per client flow,
 * encapsulates the datagram and drops the queued packet. Replies from the
 * proxy are injected back to the client from a transparent UDP socket bound
 * to the original destination address/port (IP_TRANSPARENT, marked 0x3).
 * HTTP proxies have no UDP support, so no queue is installed for them
 * (fail-closed). If the proxy is unreachable the packet is dropped.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef IP6T_SO_ORIGINAL_DST
#define IP6T_SO_ORIGINAL_DST 80
#endif
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif

#define MAX_RULES 256
#define MAX_LISTEN 8
#define MAX_UDP_SESSIONS 256
#define MAX_REPLY_SOCKS 128
#define PROXY_MARK 0x3
#define UDP_SESSION_IDLE_SEC 120
#define REPLY_SOCK_IDLE_SEC 120

#define PROTO_ANY 0
#define PROTO_TCP 1
#define PROTO_UDP 2
#define PROTO_ICMP 3

typedef struct {
  int allow;
  int has_cidr;
  int family; /* 4 or 6 */
  uint32_t net4;
  uint32_t mask4;
  unsigned char net6[16];
  unsigned char mask6[16];
  int has_port;
  int port_lo;
  int port_hi;
  int proto;
} Rule;

static Rule rules[MAX_RULES];
static int rule_count = 0;

static char proxy_kind[16] = "http";
static char proxy_host[128] = "";
static int proxy_port = 0;
static char proxy_user[256] = "";
static char proxy_pass[256] = "";
static struct sockaddr_storage proxy_addr;
static socklen_t proxy_addrlen = 0;
static int proxy_family = 0;
static struct in_addr host_v4;
static int has_host_v4 = 0;
static struct in6_addr host_v6;
static int has_host_v6 = 0;

typedef struct {
  struct sockaddr_storage addr;
  socklen_t len;
  int family;
} BindSpec;

static BindSpec tcp_binds[MAX_LISTEN];
static int tcp_bind_count = 0;

typedef struct {
  int fd;
  int family;
} ListenSock;

static ListenSock tcp_listeners[MAX_LISTEN];
static int tcp_listener_count = 0;
static int udp_queue_num = -1;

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
    char addr_part[128];
    int prefix = -1;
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
    } else {
      snprintf(addr_part, sizeof(addr_part), "%s", cidr);
    }
    if (strchr(addr_part, ':')) {
      struct in6_addr in6;
      if (inet_pton(AF_INET6, addr_part, &in6) != 1) {
        free(copy);
        return -1;
      }
      if (prefix < 0) prefix = 128;
      if (prefix < 0 || prefix > 128) {
        free(copy);
        return -1;
      }
      r.has_cidr = 1;
      r.family = 6;
      for (int i = 0; i < 16; i++) {
        int bits = prefix - i * 8;
        unsigned char m = bits >= 8 ? 0xff : (bits <= 0 ? 0 : (unsigned char)(0xff << (8 - bits)));
        r.mask6[i] = m;
        r.net6[i] = in6.s6_addr[i] & m;
      }
    } else {
      struct in_addr in;
      if (inet_pton(AF_INET, addr_part, &in) != 1) {
        free(copy);
        return -1;
      }
      if (prefix < 0) prefix = 32;
      if (prefix < 0 || prefix > 32) {
        free(copy);
        return -1;
      }
      uint32_t mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
      r.has_cidr = 1;
      r.family = 4;
      r.mask4 = mask;
      r.net4 = ntohl(in.s_addr) & mask;
    }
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

static int parse_hostport(const char *spec, BindSpec *out) {
  memset(out, 0, sizeof(*out));
  if (spec[0] == '[') {
    const char *end = strchr(spec, ']');
    if (!end || end[1] != ':') return -1;
    char host[128];
    size_t n = (size_t)(end - spec - 1);
    if (n >= sizeof(host)) return -1;
    memcpy(host, spec + 1, n);
    host[n] = '\0';
    int port = atoi(end + 2);
    if (port <= 0 || port > 65535) return -1;
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&out->addr;
    if (inet_pton(AF_INET6, host, &a->sin6_addr) != 1) return -1;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons((uint16_t)port);
    out->len = sizeof(*a);
    out->family = 6;
    return 0;
  }
  const char *colon = strrchr(spec, ':');
  if (!colon) return -1;
  char host[128];
  size_t n = (size_t)(colon - spec);
  if (n >= sizeof(host)) return -1;
  memcpy(host, spec, n);
  host[n] = '\0';
  int port = atoi(colon + 1);
  if (port <= 0 || port > 65535) return -1;
  struct sockaddr_in *a = (struct sockaddr_in *)&out->addr;
  if (inet_pton(AF_INET, host, &a->sin_addr) != 1) return -1;
  a->sin_family = AF_INET;
  a->sin_port = htons((uint16_t)port);
  out->len = sizeof(*a);
  out->family = 4;
  return 0;
}

static void parse_args(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--listen") && i + 1 < argc) {
      if (tcp_bind_count >= MAX_LISTEN) die("too many --listen");
      if (parse_hostport(argv[++i], &tcp_binds[tcp_bind_count]) != 0) die("invalid --listen");
      tcp_bind_count++;
    } else if (!strcmp(argv[i], "--udp-queue") && i + 1 < argc) {
      udp_queue_num = atoi(argv[++i]);
      if (udp_queue_num < 0 || udp_queue_num > 65535) die("invalid --udp-queue");
    } else if (!strcmp(argv[i], "--proxy-kind") && i + 1 < argc) {
      snprintf(proxy_kind, sizeof(proxy_kind), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-host") && i + 1 < argc) {
      snprintf(proxy_host, sizeof(proxy_host), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--proxy-port") && i + 1 < argc) {
      proxy_port = atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--host-v4") && i + 1 < argc) {
      if (inet_pton(AF_INET, argv[++i], &host_v4) != 1) die("invalid --host-v4");
      has_host_v4 = 1;
    } else if (!strcmp(argv[i], "--host-v6") && i + 1 < argc) {
      if (inet_pton(AF_INET6, argv[++i], &host_v6) != 1) die("invalid --host-v6");
      has_host_v6 = 1;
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
  if (tcp_bind_count == 0 && udp_queue_num < 0) die("missing --listen or --udp-queue");
  if (proxy_port <= 0 || proxy_port > 65535) die("invalid proxy port");
  if (!proxy_host[0]) die("missing --proxy-host");
  if (strcmp(proxy_kind, "http") && strcmp(proxy_kind, "socks5")) die("unsupported --proxy-kind");
  if (udp_queue_num >= 0 && strcmp(proxy_kind, "socks5") != 0) die("UDP proxying requires socks5");
  memset(&proxy_addr, 0, sizeof(proxy_addr));
  struct sockaddr_in *a4 = (struct sockaddr_in *)&proxy_addr;
  if (inet_pton(AF_INET, proxy_host, &a4->sin_addr) == 1) {
    a4->sin_family = AF_INET;
    a4->sin_port = htons((uint16_t)proxy_port);
    proxy_addrlen = sizeof(*a4);
    proxy_family = 4;
  } else {
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&proxy_addr;
    if (inet_pton(AF_INET6, proxy_host, &a6->sin6_addr) != 1) die("invalid --proxy-host (use numeric IP)");
    a6->sin6_family = AF_INET6;
    a6->sin6_port = htons((uint16_t)proxy_port);
    proxy_addrlen = sizeof(*a6);
    proxy_family = 6;
  }
}

static int rule_matches(const Rule *r, int family, const void *addr, int dst_port, int proto) {
  if (r->proto != PROTO_ANY && r->proto != proto) return 0;
  if (r->has_cidr) {
    if (r->family != family) return 0;
    if (family == 4) {
      uint32_t ip = ntohl(*(const uint32_t *)addr);
      if ((ip & r->mask4) != r->net4) return 0;
    } else {
      const unsigned char *b = (const unsigned char *)addr;
      for (int i = 0; i < 16; i++) {
        if ((b[i] & r->mask6[i]) != r->net6[i]) return 0;
      }
    }
  }
  if (r->has_port && (dst_port < r->port_lo || dst_port > r->port_hi)) return 0;
  return 1;
}

static int destination_allowed(int family, const void *addr, int dst_port, int proto) {
  int any_allow = 0;
  for (int i = 0; i < rule_count; i++) {
    if (rules[i].allow) any_allow = 1;
    if (rule_matches(&rules[i], family, addr, dst_port, proto)) return rules[i].allow;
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

static int mark_socket(int fd) {
  int mark = PROXY_MARK;
  return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
}

static int connect_proxy(void) {
  int fd = socket(proxy_family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  mark_socket(fd);
  struct timeval tv;
  tv.tv_sec = 10;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (connect(fd, (struct sockaddr *)&proxy_addr, proxy_addrlen) != 0) {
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

static int http_connect(int fd, int family, const void *addr, int dst_port) {
  char ip[INET6_ADDRSTRLEN];
  if (!inet_ntop(family == 6 ? AF_INET6 : AF_INET, addr, ip, sizeof(ip))) return -1;
  char target[192];
  if (family == 6) snprintf(target, sizeof(target), "[%s]:%d", ip, dst_port);
  else snprintf(target, sizeof(target), "%s:%d", ip, dst_port);
  char req[2048];
  int n = snprintf(req, sizeof(req), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target);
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

static int socks5_auth(int fd) {
  unsigned char buf[600];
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
  return 0;
}

static int socks5_send_request(int fd, int cmd, int family, const void *addr, int dst_port) {
  unsigned char buf[64];
  size_t n = 0;
  buf[n++] = 0x05;
  buf[n++] = (unsigned char)cmd;
  buf[n++] = 0x00;
  if (family == 6) {
    buf[n++] = 0x04;
    memcpy(buf + n, addr, 16);
    n += 16;
  } else {
    buf[n++] = 0x01;
    memcpy(buf + n, addr, 4);
    n += 4;
  }
  uint16_t port_be = htons((uint16_t)dst_port);
  memcpy(buf + n, &port_be, 2);
  n += 2;
  return send_all(fd, buf, n);
}

static int socks5_read_reply(int fd, int *bnd_family, unsigned char *bnd_addr, int *bnd_port) {
  unsigned char hdr[4];
  if (recv_all(fd, hdr, 4) != 4) return -1;
  if (hdr[0] != 0x05 || hdr[1] != 0x00) return -1;
  if (hdr[3] == 0x01) {
    unsigned char rest[6];
    if (recv_all(fd, rest, 6) != 6) return -1;
    *bnd_family = 4;
    memcpy(bnd_addr, rest, 4);
    *bnd_port = (rest[4] << 8) | rest[5];
    return 0;
  }
  if (hdr[3] == 0x04) {
    unsigned char rest[18];
    if (recv_all(fd, rest, 18) != 18) return -1;
    *bnd_family = 6;
    memcpy(bnd_addr, rest, 16);
    *bnd_port = (rest[16] << 8) | rest[17];
    return 0;
  }
  if (hdr[3] == 0x03) {
    unsigned char l;
    if (recv_all(fd, &l, 1) != 1) return -1;
    unsigned char rest[258];
    if (recv_all(fd, rest, (size_t)l + 2) != (ssize_t)l + 2) return -1;
    *bnd_family = 0;
    *bnd_port = (rest[l] << 8) | rest[l + 1];
    return 0;
  }
  return -1;
}

static int socks5_connect(int fd, int family, const void *addr, int dst_port) {
  if (socks5_auth(fd) != 0) return -1;
  if (socks5_send_request(fd, 0x01, family, addr, dst_port) != 0) return -1;
  int bf = 0, bp = 0;
  unsigned char ba[16];
  if (socks5_read_reply(fd, &bf, ba, &bp) != 0) return -1;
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

static void handle_client(int client, int listen_family) {
  struct sockaddr_storage dst;
  socklen_t dlen = sizeof(dst);
  memset(&dst, 0, sizeof(dst));
  int family = 0;
  unsigned char dst_addr[16];
  int dst_port = 0;
  if (listen_family == 4) {
    struct sockaddr_in *d = (struct sockaddr_in *)&dst;
    dlen = sizeof(*d);
    if (getsockopt(client, SOL_IP, SO_ORIGINAL_DST, d, &dlen) != 0 || d->sin_family != AF_INET) {
      close(client);
      return;
    }
    family = 4;
    memcpy(dst_addr, &d->sin_addr, 4);
    dst_port = ntohs(d->sin_port);
  } else {
    struct sockaddr_in6 *d = (struct sockaddr_in6 *)&dst;
    dlen = sizeof(*d);
    if (getsockopt(client, IPPROTO_IPV6, IP6T_SO_ORIGINAL_DST, d, &dlen) != 0 || d->sin6_family != AF_INET6) {
      close(client);
      return;
    }
    family = 6;
    memcpy(dst_addr, &d->sin6_addr, 16);
    dst_port = ntohs(d->sin6_port);
  }
  if (!destination_allowed(family, dst_addr, dst_port, PROTO_TCP)) {
    close(client);
    return;
  }
  int proxy = connect_proxy();
  if (proxy < 0) {
    close(client);
    return;
  }
  int rc;
  if (!strcmp(proxy_kind, "http")) rc = http_connect(proxy, family, dst_addr, dst_port);
  else rc = socks5_connect(proxy, family, dst_addr, dst_port);
  if (rc != 0) {
    close(proxy);
    close(client);
    return;
  }
  relay_fds(client, proxy);
  close(proxy);
  close(client);
}

/* ---------------- UDP relay (SOCKS5 UDP ASSOCIATE over NFQUEUE) ---------------- */

typedef struct {
  int used;
  struct sockaddr_storage client;
  socklen_t client_len;
  int control_fd;
  int relay_fd;
  time_t last_active;
} UdpSession;

static UdpSession sessions[MAX_UDP_SESSIONS];

typedef struct {
  int used;
  int family;
  unsigned char addr[16];
  int port;
  int fd;
  time_t last_active;
} ReplySock;

static ReplySock reply_socks[MAX_REPLY_SOCKS];

static int same_client(const UdpSession *s, const struct sockaddr_storage *client) {
  if (s->client.ss_family != client->ss_family) return 0;
  if (client->ss_family == AF_INET) {
    const struct sockaddr_in *a = (const struct sockaddr_in *)&s->client;
    const struct sockaddr_in *b = (const struct sockaddr_in *)client;
    return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
  }
  if (client->ss_family == AF_INET6) {
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&s->client;
    const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)client;
    return a->sin6_port == b->sin6_port && !memcmp(&a->sin6_addr, &b->sin6_addr, 16);
  }
  return 0;
}

static void close_session(UdpSession *s) {
  if (!s->used) return;
  if (s->control_fd >= 0) close(s->control_fd);
  if (s->relay_fd >= 0) close(s->relay_fd);
  memset(s, 0, sizeof(*s));
  s->control_fd = -1;
  s->relay_fd = -1;
}

static UdpSession *find_session(const struct sockaddr_storage *client) {
  for (int i = 0; i < MAX_UDP_SESSIONS; i++) {
    if (sessions[i].used && same_client(&sessions[i], client)) return &sessions[i];
  }
  return NULL;
}

static UdpSession *create_udp_session(const struct sockaddr_storage *client, socklen_t client_len) {
  UdpSession *slot = NULL;
  time_t now = time(NULL);
  for (int i = 0; i < MAX_UDP_SESSIONS; i++) {
    if (!sessions[i].used) {
      slot = &sessions[i];
      break;
    }
    if (!slot || sessions[i].last_active < slot->last_active) slot = &sessions[i];
  }
  if (!slot) return NULL;
  if (slot->used) close_session(slot);
  memset(slot, 0, sizeof(*slot));
  slot->control_fd = -1;
  slot->relay_fd = -1;

  int control = connect_proxy();
  if (control < 0) return NULL;
  if (socks5_auth(control) != 0) {
    close(control);
    return NULL;
  }
  unsigned char zero_addr[4] = {0, 0, 0, 0};
  if (socks5_send_request(control, 0x03, 4, zero_addr, 0) != 0) {
    close(control);
    return NULL;
  }
  int bf = 0, bp = 0;
  unsigned char ba[16];
  memset(ba, 0, sizeof(ba));
  if (socks5_read_reply(control, &bf, ba, &bp) != 0 || bp <= 0) {
    close(control);
    return NULL;
  }
  struct sockaddr_storage relay;
  socklen_t relay_len = 0;
  int relay_family = 0;
  memset(&relay, 0, sizeof(relay));
  if (bf == 4) {
    int all_zero = 1;
    int loopback = (ba[0] == 127);
    for (int i = 0; i < 4; i++) if (ba[i]) all_zero = 0;
    struct sockaddr_in *r = (struct sockaddr_in *)&relay;
    r->sin_family = AF_INET;
    r->sin_port = htons((uint16_t)bp);
    if (all_zero || loopback) {
      if (has_host_v4) {
        memcpy(&r->sin_addr, &host_v4, 4);
      } else if (proxy_family == 4) {
        memcpy(&r->sin_addr, &((struct sockaddr_in *)&proxy_addr)->sin_addr, 4);
      } else {
        close(control);
        return NULL;
      }
    } else {
      memcpy(&r->sin_addr, ba, 4);
    }
    relay_len = sizeof(*r);
    relay_family = 4;
  } else if (bf == 6) {
    int all_zero = 1;
    int loopback = 1;
    for (int i = 0; i < 15; i++) if (ba[i]) { loopback = 0; break; }
    if (ba[15] != 1) loopback = 0;
    for (int i = 0; i < 16; i++) if (ba[i]) all_zero = 0;
    struct sockaddr_in6 *r = (struct sockaddr_in6 *)&relay;
    r->sin6_family = AF_INET6;
    r->sin6_port = htons((uint16_t)bp);
    if (all_zero || loopback) {
      if (has_host_v6) {
        memcpy(&r->sin6_addr, &host_v6, 16);
      } else if (proxy_family == 6) {
        memcpy(&r->sin6_addr, &((struct sockaddr_in6 *)&proxy_addr)->sin6_addr, 16);
      } else {
        close(control);
        return NULL;
      }
    } else {
      memcpy(&r->sin6_addr, ba, 16);
    }
    relay_len = sizeof(*r);
    relay_family = 6;
  } else {
    close(control);
    return NULL;
  }
  int relay_fd = socket(relay_family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
  if (relay_fd < 0) {
    close(control);
    return NULL;
  }
  mark_socket(relay_fd);
  if (connect(relay_fd, (struct sockaddr *)&relay, relay_len) != 0) {
    close(relay_fd);
    close(control);
    return NULL;
  }
  int flags = fcntl(relay_fd, F_GETFL, 0);
  if (flags >= 0) fcntl(relay_fd, F_SETFL, flags | O_NONBLOCK);
  slot->used = 1;
  memcpy(&slot->client, client, client_len);
  slot->client_len = client_len;
  slot->control_fd = control;
  slot->relay_fd = relay_fd;
  slot->last_active = now;
  return slot;
}

static int udp_send_via_session(UdpSession *s, int family, const unsigned char *addr, int port, const unsigned char *payload, size_t plen) {
  if (plen > 65507) return -1;
  unsigned char buf[65536 + 32];
  size_t n = 0;
  buf[n++] = 0x00;
  buf[n++] = 0x00;
  buf[n++] = 0x00;
  if (family == 6) {
    buf[n++] = 0x04;
    memcpy(buf + n, addr, 16);
    n += 16;
  } else {
    buf[n++] = 0x01;
    memcpy(buf + n, addr, 4);
    n += 4;
  }
  buf[n++] = (unsigned char)((port >> 8) & 0xff);
  buf[n++] = (unsigned char)(port & 0xff);
  memcpy(buf + n, payload, plen);
  n += plen;
  ssize_t r = send(s->relay_fd, buf, n, MSG_NOSIGNAL);
  return r == (ssize_t)n ? 0 : -1;
}

static int get_reply_socket(int family, const unsigned char *addr, int port) {
  time_t now = time(NULL);
  ReplySock *slot = NULL;
  for (int i = 0; i < MAX_REPLY_SOCKS; i++) {
    ReplySock *r = &reply_socks[i];
    if (r->used) {
      if (r->family == family && r->port == port && !memcmp(r->addr, addr, family == 6 ? 16 : 4)) {
        r->last_active = now;
        return r->fd;
      }
      if (!slot || r->last_active < slot->last_active) slot = r;
    } else if (!slot) {
      slot = r;
    }
  }
  if (!slot) return -1;
  if (slot->used) {
    close(slot->fd);
    memset(slot, 0, sizeof(*slot));
  }
  int fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  mark_socket(fd);
  if (setsockopt(fd, SOL_IP, IP_TRANSPARENT, &one, sizeof(one)) != 0) {
    close(fd);
    return -1;
  }
  if (family == 6) {
    setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &one, sizeof(one));
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons((uint16_t)port);
    memcpy(&sa.sin6_addr, addr, 16);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
      close(fd);
      return -1;
    }
  } else {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    memcpy(&sa.sin_addr, addr, 4);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
      close(fd);
      return -1;
    }
  }
  slot->used = 1;
  slot->family = family;
  memcpy(slot->addr, addr, family == 6 ? 16 : 4);
  slot->port = port;
  slot->fd = fd;
  slot->last_active = now;
  return fd;
}

static void send_udp_reply(int family, const unsigned char *src_addr, int src_port, const struct sockaddr_storage *client, socklen_t client_len, const unsigned char *payload, size_t plen) {
  int fd = get_reply_socket(family, src_addr, src_port);
  if (fd < 0) return;
  sendto(fd, payload, plen, 0, (const struct sockaddr *)client, client_len);
}

static void udp_session_readable(UdpSession *s) {
  unsigned char buf[65536 + 64];
  for (;;) {
    ssize_t n = recv(s->relay_fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == EINTR) continue;
      close_session(s);
      break;
    }
    if (n == 0) break;
    if (n < 4) continue;
    if (buf[0] != 0 || buf[1] != 0) continue;
    if (buf[2] != 0) continue; /* fragmentation not supported */
    size_t addrlen = 0;
    int family = 0;
    if (buf[3] == 0x01) {
      addrlen = 4;
      family = 4;
    } else if (buf[3] == 0x04) {
      addrlen = 16;
      family = 6;
    } else if (buf[3] == 0x03) {
      if (n < 5) continue;
      addrlen = 1 + (size_t)buf[4];
    } else continue;
    if (4 + addrlen + 2 > (size_t)n) continue;
    unsigned char src_addr[16];
    memset(src_addr, 0, sizeof(src_addr));
    size_t addr_off = 4;
    if (buf[3] == 0x03) addr_off = 5;
    memcpy(src_addr, buf + addr_off, family == 6 ? 16 : (family == 4 ? 4 : 0));
    size_t port_off = 4 + addrlen;
    int src_port = (buf[port_off] << 8) | buf[port_off + 1];
    size_t payload_off = port_off + 2;
    size_t plen = (size_t)n - payload_off;
    if (family == 4 || family == 6) {
      send_udp_reply(family, src_addr, src_port, &s->client, s->client_len, buf + payload_off, plen);
    }
    s->last_active = time(NULL);
  }
}

/* ---------------- NFQUEUE helpers ---------------- */

static uint32_t nl_seq = 1;

static void *nl_attr_put(char *buf, size_t buflen, size_t *off, uint16_t type, const void *data, size_t len) {
  size_t total = NLA_HDRLEN + len;
  size_t aligned = NLA_ALIGN(total);
  if (*off + aligned > buflen) return NULL;
  struct nlattr *nla = (struct nlattr *)(buf + *off);
  nla->nla_type = type;
  nla->nla_len = (uint16_t)total;
  if (len > 0 && data) memcpy((char *)nla + NLA_HDRLEN, data, len);
  if (aligned > total) memset((char *)nla + total, 0, aligned - total);
  *off += aligned;
  return nla;
}

#define MY_NLA_OK(nla, len) ((len) >= (int)sizeof(struct nlattr) && (nla)->nla_len >= sizeof(struct nlattr) && (nla)->nla_len <= (len))
#define MY_NLA_NEXT(nla, len) ((len) -= (int)NLA_ALIGN((nla)->nla_len), (struct nlattr *)((char *)(nla) + NLA_ALIGN((nla)->nla_len)))

static struct nlattr *nl_attr_find(struct nlmsghdr *nlh, int type) {
  int len = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct nfgenmsg));
  if (len < 0) return NULL;
  struct nlattr *nla = (struct nlattr *)((char *)NLMSG_DATA(nlh) + NLMSG_ALIGN(sizeof(struct nfgenmsg)));
  while (MY_NLA_OK(nla, len)) {
    if ((nla->nla_type & NLA_TYPE_MASK) == type) return nla;
    nla = MY_NLA_NEXT(nla, len);
  }
  return NULL;
}

static int nl_send_msg(int fd, void *buf, size_t len) {
  struct sockaddr_nl sa;
  memset(&sa, 0, sizeof(sa));
  sa.nl_family = AF_NETLINK;
  ssize_t n = sendto(fd, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa));
  return n == (ssize_t)len ? 0 : -1;
}

static int nfq_open_bind(int queue_num) {
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
  if (fd < 0) return -1;
  struct sockaddr_nl local;
  memset(&local, 0, sizeof(local));
  local.nl_family = AF_NETLINK;
  if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
    close(fd);
    return -1;
  }
  int rcvbuf = 4 * 1024 * 1024;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
  char buf[512];
  memset(buf, 0, sizeof(buf));
  struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
  nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
  nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nlh->nlmsg_seq = nl_seq++;
  nlh->nlmsg_pid = 0;
  struct nfgenmsg *nfg = (struct nfgenmsg *)NLMSG_DATA(nlh);
  nfg->nfgen_family = AF_UNSPEC;
  nfg->version = NFNETLINK_V0;
  nfg->res_id = htons((uint16_t)queue_num);
  size_t off = NLMSG_LENGTH(sizeof(struct nfgenmsg));
  struct nfqnl_msg_config_cmd cmd;
  memset(&cmd, 0, sizeof(cmd));
  cmd.command = NFQNL_CFG_CMD_BIND;
  cmd.pf = htons(AF_UNSPEC);
  if (!nl_attr_put(buf, sizeof(buf), &off, NFQA_CFG_CMD, &cmd, sizeof(cmd))) {
    close(fd);
    return -1;
  }
  struct nfqnl_msg_config_params params;
  memset(&params, 0, sizeof(params));
  params.copy_range = htonl(0xffff);
  params.copy_mode = NFQNL_COPY_PACKET;
  if (!nl_attr_put(buf, sizeof(buf), &off, NFQA_CFG_PARAMS, &params, sizeof(params))) {
    close(fd);
    return -1;
  }
  uint32_t maxlen = htonl(1024);
  if (!nl_attr_put(buf, sizeof(buf), &off, NFQA_CFG_QUEUE_MAXLEN, &maxlen, sizeof(maxlen))) {
    close(fd);
    return -1;
  }
  nlh->nlmsg_len = (uint32_t)off;
  if (nl_send_msg(fd, buf, off) != 0) {
    close(fd);
    return -1;
  }
  struct timeval tv;
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  char rbuf[4096];
  ssize_t r;
  do {
    r = recv(fd, rbuf, sizeof(rbuf), 0);
  } while (r < 0 && errno == EINTR);
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (r <= 0) {
    close(fd);
    return -1;
  }
  struct nlmsghdr *rh = (struct nlmsghdr *)rbuf;
  if (rh->nlmsg_type == NLMSG_ERROR) {
    struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(rh);
    if (e->error != 0) {
      close(fd);
      return -1;
    }
  }
  return fd;
}

static void nfq_verdict(int fd, int queue_num, uint32_t packet_id_be, uint32_t verdict) {
  char buf[256];
  memset(buf, 0, sizeof(buf));
  struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
  nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
  nlh->nlmsg_flags = NLM_F_REQUEST;
  nlh->nlmsg_seq = nl_seq++;
  nlh->nlmsg_pid = 0;
  struct nfgenmsg *nfg = (struct nfgenmsg *)NLMSG_DATA(nlh);
  nfg->nfgen_family = AF_UNSPEC;
  nfg->version = NFNETLINK_V0;
  nfg->res_id = htons((uint16_t)queue_num);
  size_t off = NLMSG_LENGTH(sizeof(struct nfgenmsg));
  struct nfqnl_msg_verdict_hdr vh;
  vh.verdict = htonl(verdict);
  vh.id = packet_id_be;
  if (!nl_attr_put(buf, sizeof(buf), &off, NFQA_VERDICT_HDR, &vh, sizeof(vh))) return;
  nlh->nlmsg_len = (uint32_t)off;
  nl_send_msg(fd, buf, off);
}

static void handle_nfq_packet(int nlfd, int queue_num, struct nlmsghdr *nlh) {
  struct nlattr *hdr_attr = nl_attr_find(nlh, NFQA_PACKET_HDR);
  struct nlattr *payload_attr = nl_attr_find(nlh, NFQA_PAYLOAD);
  /* Every queued packet needs a verdict; drop malformed messages when the
   * packet id is recoverable so the NFQUEUE never stalls. */
  if (!hdr_attr || !payload_attr) return; /* no id recoverable: skip */
  if (hdr_attr->nla_len < NLA_HDRLEN + sizeof(struct nfqnl_msg_packet_hdr)) {
    if (hdr_attr->nla_len >= NLA_HDRLEN + 4) {
      struct nfqnl_msg_packet_hdr *ph = (struct nfqnl_msg_packet_hdr *)((char *)hdr_attr + NLA_HDRLEN);
      nfq_verdict(nlfd, queue_num, ph->packet_id, NF_DROP);
    }
    return;
  }
  struct nfqnl_msg_packet_hdr *ph = (struct nfqnl_msg_packet_hdr *)((char *)hdr_attr + NLA_HDRLEN);
  uint32_t packet_id_be = ph->packet_id;
  const unsigned char *pkt = (const unsigned char *)payload_attr + NLA_HDRLEN;
  size_t pkt_len = payload_attr->nla_len - NLA_HDRLEN;
  if (pkt_len < 1) {
    nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
    return;
  }
  int version = pkt[0] >> 4;
  int family = 0;
  unsigned char src_addr[16];
  unsigned char dst_addr[16];
  int src_port = 0, dst_port = 0;
  const unsigned char *data = NULL;
  size_t data_len = 0;
  memset(src_addr, 0, sizeof(src_addr));
  memset(dst_addr, 0, sizeof(dst_addr));
  if (version == 4) {
    if (pkt_len < 20) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || pkt_len < ihl + 8 || pkt[9] != 17) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if ((frag & 0x3fff) != 0) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    family = 4;
    memcpy(src_addr, pkt + 12, 4);
    memcpy(dst_addr, pkt + 16, 4);
    src_port = (pkt[ihl] << 8) | pkt[ihl + 1];
    dst_port = (pkt[ihl + 2] << 8) | pkt[ihl + 3];
    size_t udp_len = (size_t)((pkt[ihl + 4] << 8) | pkt[ihl + 5]);
    if (udp_len < 8) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    data = pkt + ihl + 8;
    data_len = udp_len - 8;
    if (data_len > pkt_len - ihl - 8) data_len = pkt_len - ihl - 8;
  } else if (version == 6) {
    if (pkt_len < 48 || pkt[6] != 17) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    family = 6;
    memcpy(src_addr, pkt + 8, 16);
    memcpy(dst_addr, pkt + 24, 16);
    src_port = (pkt[40] << 8) | pkt[41];
    dst_port = (pkt[42] << 8) | pkt[43];
    size_t udp_len = (size_t)((pkt[44] << 8) | pkt[45]);
    if (udp_len < 8) {
      nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
      return;
    }
    data = pkt + 48;
    data_len = udp_len - 8;
    if (data_len > pkt_len - 48) data_len = pkt_len - 48;
  } else {
    nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
    return;
  }
  if (!destination_allowed(family, dst_addr, dst_port, PROTO_UDP)) {
    nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
    return;
  }
  struct sockaddr_storage client;
  socklen_t client_len = 0;
  memset(&client, 0, sizeof(client));
  if (family == 4) {
    struct sockaddr_in *c = (struct sockaddr_in *)&client;
    c->sin_family = AF_INET;
    c->sin_port = htons((uint16_t)src_port);
    memcpy(&c->sin_addr, src_addr, 4);
    client_len = sizeof(*c);
  } else {
    struct sockaddr_in6 *c = (struct sockaddr_in6 *)&client;
    c->sin6_family = AF_INET6;
    c->sin6_port = htons((uint16_t)src_port);
    memcpy(&c->sin6_addr, src_addr, 16);
    client_len = sizeof(*c);
  }
  UdpSession *s = find_session(&client);
  if (!s) s = create_udp_session(&client, client_len);
  if (s) {
    s->last_active = time(NULL);
    udp_send_via_session(s, family, dst_addr, dst_port, data, data_len);
  }
  nfq_verdict(nlfd, queue_num, packet_id_be, NF_DROP);
}

static void run_udp_worker(int nlfd, int queue_num) {
  struct pollfd pfds[1 + MAX_UDP_SESSIONS * 2];
  int kinds[1 + MAX_UDP_SESSIONS * 2];
  int idxs[1 + MAX_UDP_SESSIONS * 2];
  unsigned char nlbuf[262144];
  for (;;) {
    int nfds = 0;
    pfds[nfds].fd = nlfd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    kinds[nfds] = 0;
    idxs[nfds] = 0;
    nfds++;
    for (int i = 0; i < MAX_UDP_SESSIONS; i++) {
      if (!sessions[i].used) continue;
      pfds[nfds].fd = sessions[i].control_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      kinds[nfds] = 1;
      idxs[nfds] = i;
      nfds++;
      pfds[nfds].fd = sessions[i].relay_fd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      kinds[nfds] = 2;
      idxs[nfds] = i;
      nfds++;
    }
    int pr = poll(pfds, (nfds_t)nfds, 1000);
    if (pr > 0) {
      for (int k = 0; k < nfds; k++) {
        if (!pfds[k].revents) continue;
        if (kinds[k] == 0) {
          if (pfds[k].revents & POLLIN) {
            for (;;) {
              ssize_t r = recv(nlfd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT);
              if (r < 0) {
                if (errno == EINTR) continue;
                break;
              }
              if (r == 0) break;
              int rem = (int)r;
              for (struct nlmsghdr *nlh = (struct nlmsghdr *)nlbuf; NLMSG_OK(nlh, rem); nlh = NLMSG_NEXT(nlh, rem)) {
                if (nlh->nlmsg_type == (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET)) {
                  handle_nfq_packet(nlfd, queue_num, nlh);
                }
              }
            }
          }
        } else if (kinds[k] == 1) {
          UdpSession *s = &sessions[idxs[k]];
          if (!s->used) continue;
          if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) {
            unsigned char tmp[64];
            ssize_t r = recv(s->control_fd, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (r == 0) close_session(s);
            else if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) close_session(s);
          }
        } else if (kinds[k] == 2) {
          UdpSession *s = &sessions[idxs[k]];
          if (!s->used) continue;
          if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) udp_session_readable(s);
        }
      }
    }
    time_t now = time(NULL);
    for (int i = 0; i < MAX_UDP_SESSIONS; i++) {
      if (sessions[i].used && now - sessions[i].last_active > UDP_SESSION_IDLE_SEC) close_session(&sessions[i]);
    }
    for (int i = 0; i < MAX_REPLY_SOCKS; i++) {
      if (reply_socks[i].used && now - reply_socks[i].last_active > REPLY_SOCK_IDLE_SEC) {
        close(reply_socks[i].fd);
        memset(&reply_socks[i], 0, sizeof(reply_socks[i]));
      }
    }
  }
}

static int bind_tcp_listener(const BindSpec *b) {
  int fd = socket(b->family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0) die("socket failed");
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (b->family == 6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
  if (bind(fd, (const struct sockaddr *)&b->addr, b->len) != 0) die("bind failed");
  if (listen(fd, 128) != 0) die("listen failed");
  return fd;
}

int main(int argc, char **argv) {
  parse_args(argc, argv);
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);

  for (int i = 0; i < tcp_bind_count; i++) {
    int fd = bind_tcp_listener(&tcp_binds[i]);
    tcp_listeners[tcp_listener_count].fd = fd;
    tcp_listeners[tcp_listener_count].family = tcp_binds[i].family;
    tcp_listener_count++;
  }
  for (int i = 0; i < MAX_UDP_SESSIONS; i++) {
    sessions[i].control_fd = -1;
    sessions[i].relay_fd = -1;
  }

  int nlfd = -1;
  if (udp_queue_num >= 0) {
    nlfd = nfq_open_bind(udp_queue_num);
    if (nlfd < 0) die("failed to bind NFQUEUE (UDP proxy unavailable)");
  }

  if (udp_queue_num >= 0) {
    pid_t w = fork();
    if (w < 0) die("fork udp worker failed");
    if (w == 0) {
      prctl(PR_SET_PDEATHSIG, SIGTERM);
      if (getppid() == 1) _exit(0);
      for (int i = 0; i < tcp_listener_count; i++) close(tcp_listeners[i].fd);
      run_udp_worker(nlfd, udp_queue_num);
      _exit(0);
    }
    close(nlfd);
    nlfd = -1;
  }

  if (tcp_listener_count == 0) {
    for (;;) pause();
  }

  struct pollfd pfds[MAX_LISTEN];
  for (;;) {
    for (int i = 0; i < tcp_listener_count; i++) {
      pfds[i].fd = tcp_listeners[i].fd;
      pfds[i].events = POLLIN;
      pfds[i].revents = 0;
    }
    int pr = poll(pfds, (nfds_t)tcp_listener_count, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < tcp_listener_count; i++) {
      if (!(pfds[i].revents & POLLIN)) continue;
      int client = accept(tcp_listeners[i].fd, NULL, NULL);
      if (client < 0) continue;
      pid_t pid = fork();
      if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        for (int j = 0; j < tcp_listener_count; j++) close(tcp_listeners[j].fd);
        handle_client(client, tcp_listeners[i].family);
        _exit(0);
      }
      close(client);
    }
  }
  for (int i = 0; i < tcp_listener_count; i++) close(tcp_listeners[i].fd);
  return 0;
}
