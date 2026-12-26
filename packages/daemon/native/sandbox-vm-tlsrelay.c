/* Guest-side transparent TLS relay for microVM boxes.
 * nft redirects outbound TCP/443 to 127.0.0.1:19081; this relay recovers the
 * original destination (SO_ORIGINAL_DST) and opens an authenticated HTTP
 * CONNECT tunnel to the host sandbox-tlsproxy helper at 10.0.2.2:<port>.
 * Upstream sockets carry SO_MARK=3 (allowed by the guest nft rules and exempt
 * from the redirect).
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

static struct sockaddr_in g_listen;
static struct sockaddr_in g_upstream;
static char g_auth[512] = "";
static char g_user[128] = "";
static char g_pass[128] = "";
static int g_socks5 = 0;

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
  int port = 0;
  if (colon) {
    *colon = '\0';
    port = atoi(colon + 1);
  }
  if (port <= 0 || port > 65535) return -1;
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_port = htons((uint16_t)port);
  return inet_pton(AF_INET, buf, &out->sin_addr) == 1 ? 0 : -1;
}

static int load_config(const char *file) {
  FILE *f = fopen(file, "r");
  if (!f) return -1;
  int have_listen = 0, have_up = 0;
  char line[1024];
  while (fgets(line, sizeof(line), f)) {
    char *s = trim(line);
    if (!*s || *s == '#') continue;
    char *sp = s;
    while (*sp && !isspace((unsigned char)*sp)) sp++;
    char *rest = sp;
    while (*rest && isspace((unsigned char)*rest)) rest++;
    *sp = '\0';
    if (!strcmp(s, "listen")) {
      if (parse_host_port(rest, &g_listen) == 0) have_listen = 1;
    } else if (!strcmp(s, "upstream")) {
      if (parse_host_port(rest, &g_upstream) == 0) have_up = 1;
    } else if (!strcmp(s, "auth")) {
      snprintf(g_auth, sizeof(g_auth), "%s", rest);
    } else if (!strcmp(s, "kind")) {
      g_socks5 = !strcmp(rest, "socks5");
    } else if (!strcmp(s, "user")) {
      snprintf(g_user, sizeof(g_user), "%s", rest);
    } else if (!strcmp(s, "pass")) {
      snprintf(g_pass, sizeof(g_pass), "%s", rest);
    }
  }
  fclose(f);
  if (!have_listen) {
    memset(&g_listen, 0, sizeof(g_listen));
    g_listen.sin_family = AF_INET;
    g_listen.sin_port = htons(19081);
    inet_pton(AF_INET, "127.0.0.1", &g_listen.sin_addr);
  }
  return have_up ? 0 : -1;
}

static int send_all(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
    if (n > 0) off += (size_t)n;
    else if (n < 0 && errno == EINTR) continue;
    else return -1;
  }
  return 0;
}

static int get_original_dst(int fd, struct sockaddr_in *out) {
  socklen_t len = sizeof(*out);
  memset(out, 0, sizeof(*out));
  if (getsockopt(fd, IPPROTO_IP, 80, out, &len) != 0) return -1;
  return out->sin_family == AF_INET ? 0 : -1;
}

static void relay_loop(int cfd, int ufd) {
  char buf[32768];
  for (;;) {
    struct pollfd pfd[2] = {
      { .fd = cfd, .events = POLLIN },
      { .fd = ufd, .events = POLLIN },
    };
    int pr = poll(pfd, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < 2; i++) {
      if (!(pfd[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      int src = i == 0 ? cfd : ufd;
      int dst = i == 0 ? ufd : cfd;
      ssize_t n = recv(src, buf, sizeof(buf), 0);
      if (n <= 0) return;
      if (send_all(dst, buf, (size_t)n) != 0) return;
    }
  }
}

static int socks5_connect(int fd, const struct sockaddr_in *orig) {
  unsigned char buf[512];
  size_t n = 0;
  int with_auth = g_user[0] || g_pass[0];
  buf[n++] = 0x05;
  if (with_auth) {
    buf[n++] = 0x02;
    buf[n++] = 0x00;
    buf[n++] = 0x02;
  } else {
    buf[n++] = 0x01;
    buf[n++] = 0x00;
  }
  if (send_all(fd, buf, n) != 0) return -1;
  unsigned char rep[2];
  ssize_t r = recv(fd, rep, 2, MSG_WAITALL);
  if (r != 2 || rep[0] != 0x05) return -1;
  if (rep[1] == 0x02) {
    size_t ul = strlen(g_user), pl = strlen(g_pass);
    if (ul > 255 || pl > 255) return -1;
    unsigned char auth[600];
    size_t an = 0;
    auth[an++] = 0x01;
    auth[an++] = (unsigned char)ul;
    memcpy(auth + an, g_user, ul); an += ul;
    auth[an++] = (unsigned char)pl;
    memcpy(auth + an, g_pass, pl); an += pl;
    if (send_all(fd, auth, an) != 0) return -1;
    unsigned char ar[2];
    if (recv(fd, ar, 2, MSG_WAITALL) != 2 || ar[1] != 0x00) return -1;
  } else if (rep[1] != 0x00) {
    return -1;
  }
  unsigned char req[10];
  req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;
  memcpy(req + 4, &orig->sin_addr.s_addr, 4);
  memcpy(req + 8, &orig->sin_port, 2);
  if (send_all(fd, req, sizeof(req)) != 0) return -1;
  unsigned char head[4];
  if (recv(fd, head, 4, MSG_WAITALL) != 4 || head[0] != 0x05 || head[1] != 0x00) return -1;
  size_t skip = 0;
  if (head[3] == 0x01) skip = 4 + 2;
  else if (head[3] == 0x04) skip = 16 + 2;
  else if (head[3] == 0x03) {
    unsigned char l = 0;
    if (recv(fd, &l, 1, MSG_WAITALL) != 1) return -1;
    skip = (size_t)l + 2;
  } else return -1;
  while (skip > 0) {
    unsigned char tmp[64];
    size_t want = skip > sizeof(tmp) ? sizeof(tmp) : skip;
    if (recv(fd, tmp, want, MSG_WAITALL) != (ssize_t)want) return -1;
    skip -= want;
  }
  return 0;
}

static void handle_client(int cfd) {
  struct sockaddr_in orig;
  if (get_original_dst(cfd, &orig) != 0) return;
  char host[INET_ADDRSTRLEN];
  if (!inet_ntop(AF_INET, &orig.sin_addr, host, sizeof(host))) return;
  int port = ntohs(orig.sin_port);

  int ufd = socket(AF_INET, SOCK_STREAM, 0);
  if (ufd < 0) return;
  int mark = 3;
  setsockopt(ufd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
  struct timeval tv = { .tv_sec = 8, .tv_usec = 0 };
  setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(ufd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (connect(ufd, (struct sockaddr *)&g_upstream, sizeof(g_upstream)) != 0) {
    close(ufd);
    return;
  }
  if (g_socks5) {
    if (socks5_connect(ufd, &orig) != 0) {
      close(ufd);
      return;
    }
  } else {
    char req[2048];
    int n = snprintf(req, sizeof(req),
                     "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%s%s%s\r\n",
                     host, port, host, port,
                     g_auth[0] ? "Proxy-Authorization: Basic " : "",
                     g_auth[0] ? g_auth : "",
                     g_auth[0] ? "\r\n" : "");
    if (n <= 0 || send_all(ufd, req, (size_t)n) != 0) {
      close(ufd);
      return;
    }
    char resp[4096];
    size_t rlen = 0;
    resp[0] = '\0';
    while (rlen + 1 < sizeof(resp)) {
      ssize_t r = recv(ufd, resp + rlen, sizeof(resp) - 1 - rlen, 0);
      if (r <= 0) break;
      rlen += (size_t)r;
      resp[rlen] = '\0';
      if (strstr(resp, "\r\n\r\n")) break;
    }
    if (rlen == 0 || (!strstr(resp, " 200 ") && !strstr(resp, " 200\r\n"))) {
      close(ufd);
      return;
    }
  }
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(ufd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  relay_loop(cfd, ufd);
  close(ufd);
}

int main(int argc, char **argv) {
  if (argc < 2 || load_config(argv[1]) != 0) return 2;
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(s, (struct sockaddr *)&g_listen, sizeof(g_listen)) != 0) return 1;
  if (listen(s, 64) != 0) return 1;
  for (;;) {
    int c = accept(s, NULL, NULL);
    if (c < 0) {
      if (errno == EINTR) continue;
      break;
    }
    pid_t pid = fork();
    if (pid == 0) {
      close(s);
      handle_client(c);
      close(c);
      _exit(0);
    }
    close(c);
  }
  return 0;
}
