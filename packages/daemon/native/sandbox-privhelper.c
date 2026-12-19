/*
 * sandbox-privhelper — optional privileged helper for Sandbox.
 *
 * Installed setuid root (or run as root / via a polkit wrapper):
 *   sandbox-privhelper status
 *   sandbox-privhelper relay --proto tcp|udp --listen ADDR --port PORT
 *                            --target-host ADDR --target-port PORT
 *
 * relay binds a TCP/UDP socket on the requested host address/port (needed for
 * privileged ports <1024), drops root privileges to the invoking real uid/gid,
 * prints READY and relays traffic to the numeric target address/port.
 * Non-root callers may only bind privileged ports on loopback addresses, so the
 * setuid helper cannot be abused to hijack public system ports.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static int parse_port(const char *s, int *out) {
  if (!s || !*s) return -1;
  for (const char *p = s; *p; p++) {
    if (*p < '0' || *p > '9') return -1;
  }
  long v = strtol(s, NULL, 10);
  if (v < 1 || v > 65535) return -1;
  *out = (int)v;
  return 0;
}

static int parse_addr(const char *s, struct sockaddr_storage *ss, socklen_t *len) {
  memset(ss, 0, sizeof(*ss));
  struct sockaddr_in *v4 = (struct sockaddr_in *)ss;
  if (inet_pton(AF_INET, s, &v4->sin_addr) == 1) {
    v4->sin_family = AF_INET;
    *len = sizeof(*v4);
    return AF_INET;
  }
  struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)ss;
  if (inet_pton(AF_INET6, s, &v6->sin6_addr) == 1) {
    v6->sin6_family = AF_INET6;
    *len = sizeof(*v6);
    return AF_INET6;
  }
  return -1;
}

static bool is_loopback(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET) {
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)ss;
    uint32_t a = ntohl(v4->sin_addr.s_addr);
    return (a >> 24) == 127;
  }
  if (ss->ss_family == AF_INET6) {
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)ss;
    static const unsigned char lo[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return memcmp(&v6->sin6_addr, lo, 16) == 0;
  }
  return false;
}

static int write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;
  while (len > 0) {
    ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static void drop_privileges(void) {
  if (geteuid() == 0 && getuid() != 0) {
    setgroups(0, NULL);
    if (setgid(getgid()) != 0 || setuid(getuid()) != 0) {
      fprintf(stderr, "sandbox-privhelper: failed to drop privileges: %s\n", strerror(errno));
      _exit(1);
    }
  }
}

static int tcp_relay(int listen_fd, const struct sockaddr_storage *target, socklen_t target_len) {
  signal(SIGCHLD, SIG_IGN);
  signal(SIGPIPE, SIG_IGN);
  while (!g_stop) {
    struct pollfd pfd = {.fd = listen_fd, .events = POLLIN};
    int pr = poll(&pfd, 1, 1000);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (!(pfd.revents & POLLIN)) continue;
    int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      continue;
    }
    pid_t pid = fork();
    if (pid < 0) {
      close(cfd);
      continue;
    }
    if (pid > 0) {
      close(cfd);
      continue;
    }
    close(listen_fd);
    int ufd = socket(target->ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ufd < 0 || connect(ufd, (const struct sockaddr *)target, target_len) != 0) {
      close(cfd);
      _exit(1);
    }
    int fds[2] = {cfd, ufd};
    int open_fd[2] = {1, 1};
    char buf[65536];
    while (open_fd[0] || open_fd[1]) {
      struct pollfd pfds[2];
      for (int i = 0; i < 2; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = open_fd[i] ? POLLIN : 0;
        pfds[i].revents = 0;
      }
      int r = poll(pfds, 2, 60000);
      if (r < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (r == 0) break;
      for (int i = 0; i < 2; i++) {
        if (!open_fd[i]) continue;
        if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        ssize_t n = recv(fds[i], buf, sizeof(buf), 0);
        if (n <= 0) {
          open_fd[i] = 0;
          shutdown(fds[1 - i], SHUT_WR);
          continue;
        }
        if (write_all(fds[1 - i], buf, (size_t)n) != 0) {
          open_fd[0] = open_fd[1] = 0;
          break;
        }
      }
    }
    close(cfd);
    close(ufd);
    _exit(0);
  }
  return 0;
}

struct udp_client {
  int fd;
  struct sockaddr_storage addr;
  socklen_t addrlen;
  time_t last;
};

static int udp_relay(int listen_fd, int listen_family, const struct sockaddr_storage *target, socklen_t target_len) {
  signal(SIGPIPE, SIG_IGN);
  enum { MAX_CLIENTS = 128 };
  struct udp_client clients[MAX_CLIENTS];
  memset(clients, 0, sizeof(clients));
  for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;
  char buf[65536];
  while (!g_stop) {
    struct pollfd pfds[MAX_CLIENTS + 1];
    int map[MAX_CLIENTS + 1];
    int nfds = 1;
    pfds[0].fd = listen_fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    map[0] = -1;
    for (int i = 0; i < MAX_CLIENTS; i++) {
      if (clients[i].fd >= 0) {
        pfds[nfds].fd = clients[i].fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        map[nfds] = i;
        nfds++;
      }
    }
    int r = poll(pfds, (nfds_t)nfds, 1000);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    time_t now = time(NULL);
    if (pfds[0].revents & POLLIN) {
      struct sockaddr_storage src;
      socklen_t srclen = sizeof(src);
      ssize_t n = recvfrom(listen_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
      if (n > 0) {
        int idx = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
          if (clients[i].fd >= 0 && clients[i].addrlen == srclen &&
              memcmp(&clients[i].addr, &src, srclen) == 0) {
            idx = i;
            break;
          }
        }
        if (idx < 0) {
          for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].fd < 0) {
              idx = i;
              break;
            }
          }
          if (idx < 0) {
            /* evict oldest */
            idx = 0;
            for (int i = 1; i < MAX_CLIENTS; i++) {
              if (clients[i].last < clients[idx].last) idx = i;
            }
            close(clients[idx].fd);
            clients[idx].fd = -1;
          }
          int fd = socket(target->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
          if (fd >= 0) {
            clients[idx].fd = fd;
            clients[idx].addr = src;
            clients[idx].addrlen = srclen;
            clients[idx].last = now;
          }
        } else {
          clients[idx].last = now;
        }
        if (idx >= 0 && clients[idx].fd >= 0) {
          sendto(clients[idx].fd, buf, (size_t)n, MSG_NOSIGNAL, (const struct sockaddr *)target, target_len);
        }
      }
    }
    for (int k = 1; k < nfds; k++) {
      int idx = map[k];
      if (idx < 0 || clients[idx].fd < 0) continue;
      if (!(pfds[k].revents & POLLIN)) continue;
      ssize_t n = recv(clients[idx].fd, buf, sizeof(buf), 0);
      if (n > 0) {
        clients[idx].last = now;
        sendto(listen_fd, buf, (size_t)n, MSG_NOSIGNAL, (struct sockaddr *)&clients[idx].addr, clients[idx].addrlen);
      }
    }
    for (int i = 0; i < MAX_CLIENTS; i++) {
      if (clients[i].fd >= 0 && now - clients[i].last > 300) {
        close(clients[i].fd);
        clients[i].fd = -1;
      }
    }
    (void)listen_family;
  }
  for (int i = 0; i < MAX_CLIENTS; i++) {
    if (clients[i].fd >= 0) close(clients[i].fd);
  }
  return 0;
}

static int do_relay(int argc, char **argv) {
  const char *proto = NULL, *listen_addr = NULL, *target_host = NULL;
  const char *port_s = NULL, *target_port_s = NULL;
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "--proto") && i + 1 < argc) proto = argv[++i];
    else if (!strcmp(argv[i], "--listen") && i + 1 < argc) listen_addr = argv[++i];
    else if (!strcmp(argv[i], "--port") && i + 1 < argc) port_s = argv[++i];
    else if (!strcmp(argv[i], "--target-host") && i + 1 < argc) target_host = argv[++i];
    else if (!strcmp(argv[i], "--target-port") && i + 1 < argc) target_port_s = argv[++i];
    else {
      fprintf(stderr, "sandbox-privhelper: unknown argument: %s\n", argv[i]);
      return 2;
    }
  }
  if (!proto || !listen_addr || !port_s || !target_host || !target_port_s) {
    fprintf(stderr, "sandbox-privhelper: missing relay arguments\n");
    return 2;
  }
  int is_udp;
  if (!strcmp(proto, "tcp")) is_udp = 0;
  else if (!strcmp(proto, "udp")) is_udp = 1;
  else {
    fprintf(stderr, "sandbox-privhelper: invalid proto: %s\n", proto);
    return 2;
  }
  int port = 0, target_port = 0;
  if (parse_port(port_s, &port) != 0 || parse_port(target_port_s, &target_port) != 0) {
    fprintf(stderr, "sandbox-privhelper: invalid port\n");
    return 2;
  }
  struct sockaddr_storage laddr, taddr;
  socklen_t llen = 0, tlen = 0;
  int lfam = parse_addr(listen_addr, &laddr, &llen);
  int tfam = parse_addr(target_host, &taddr, &tlen);
  if (lfam < 0 || tfam < 0) {
    fprintf(stderr, "sandbox-privhelper: invalid address (numeric IPv4/IPv6 required)\n");
    return 2;
  }
  if (lfam == AF_INET) {
    ((struct sockaddr_in *)&laddr)->sin_port = htons((uint16_t)port);
  } else {
    ((struct sockaddr_in6 *)&laddr)->sin6_port = htons((uint16_t)port);
  }
  if (tfam == AF_INET) {
    ((struct sockaddr_in *)&taddr)->sin_port = htons((uint16_t)target_port);
  } else {
    ((struct sockaddr_in6 *)&taddr)->sin6_port = htons((uint16_t)target_port);
  }
  if (port < 1024 && getuid() != 0 && !is_loopback(&laddr)) {
    fprintf(stderr, "sandbox-privhelper: privileged port %d is only allowed on loopback for non-root callers\n", port);
    return 3;
  }
  int fd = socket(lfam, (is_udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    fprintf(stderr, "sandbox-privhelper: socket: %s\n", strerror(errno));
    return 1;
  }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(fd, (const struct sockaddr *)&laddr, llen) != 0) {
    fprintf(stderr, "sandbox-privhelper: bind %s:%d: %s\n", listen_addr, port, strerror(errno));
    close(fd);
    return 1;
  }
  if (!is_udp && listen(fd, 128) != 0) {
    fprintf(stderr, "sandbox-privhelper: listen: %s\n", strerror(errno));
    close(fd);
    return 1;
  }
  drop_privileges();
  signal(SIGTERM, on_signal);
  signal(SIGINT, on_signal);
  printf("READY\n");
  fflush(stdout);
  int rc = is_udp ? udp_relay(fd, lfam, &taddr, tlen) : tcp_relay(fd, &taddr, tlen);
  close(fd);
  return rc == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: sandbox-privhelper status | relay --proto tcp|udp --listen ADDR --port PORT --target-host ADDR --target-port PORT\n");
    return 2;
  }
  if (!strcmp(argv[1], "status") || !strcmp(argv[1], "--version")) {
    printf("{\"version\":1,\"uid\":%u,\"euid\":%u,\"root\":%s,\"capabilities\":[\"relay\",\"privileged-ports\"]}\n",
           (unsigned)getuid(), (unsigned)geteuid(), geteuid() == 0 ? "true" : "false");
    return 0;
  }
  if (!strcmp(argv[1], "relay")) {
    return do_relay(argc - 2, argv + 2);
  }
  fprintf(stderr, "sandbox-privhelper: unknown command: %s\n", argv[1]);
  return 2;
}
