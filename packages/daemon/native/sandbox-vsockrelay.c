/*
 * sandbox-vsockrelay — bridges AF_VSOCK connections to unix sockets.
 *
 * The microVM GUI/audio tunnels work over virtio-vsock: the guest connects to
 * vsock:<host-cid>:<port> and the relay forwards the stream to a host unix
 * socket (the host PipeWire, a waypipe endpoint, X11, ...). Runs as
 *
 *   sandbox-vsockrelay --port N --unix PATH [--unix-listen] [--cid CID]
 *
 * With --unix-listen the direction flips: unix clients are accepted and each
 * connection dials vsock CID:port (host listening inside the guest).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int vsock_listen(uint32_t cid, uint32_t port) {
  int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_vm addr;
  memset(&addr, 0, sizeof(addr));
  addr.svm_family = AF_VSOCK;
  addr.svm_cid = cid;
  addr.svm_port = port;
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  if (listen(fd, 16) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int vsock_connect(uint32_t cid, uint32_t port) {
  int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_vm addr;
  memset(&addr, 0, sizeof(addr));
  addr.svm_family = AF_VSOCK;
  addr.svm_cid = cid;
  addr.svm_port = port;
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int unix_connect(const char *path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(addr.sun_path)) {
    close(fd);
    return -1;
  }
  strcpy(addr.sun_path, path);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int unix_listen(const char *path) {
  unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strcpy(addr.sun_path, path);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  if (listen(fd, 16) != 0) {
    close(fd);
    return -1;
  }
  chmod(path, 0666);
  return fd;
}

static void pump_pair(int a, int b) {
  /* single-process bidirectional pump with poll */
  struct pollfd pfd[2] = {
    {.fd = a, .events = POLLIN},
    {.fd = b, .events = POLLIN},
  };
  char buf[65536];
  for (;;) {
    int pr = poll(pfd, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return;
    }
    for (int i = 0; i < 2; i++) {
      if (pfd[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        ssize_t n = read(pfd[i].fd, buf, sizeof(buf));
        if (n <= 0) {
          if (n < 0 && errno == EINTR) continue;
          return;
        }
        int dst = pfd[i].fd == a ? b : a;
        size_t off = 0;
        while (off < (size_t)n) {
          ssize_t w = write(dst, buf + off, (size_t)n - off);
          if (w < 0) {
            if (errno == EINTR) continue;
            return;
          }
          off += (size_t)w;
        }
      }
    }
  }
}

static void handle_pair(int a, int b) {
  pid_t pid = fork();
  if (pid == 0) {
    /* the child owns both fds; the parent closes its copies */
    pump_pair(a, b);
    _exit(0);
  }
  close(a);
  close(b);
}

int main(int argc, char **argv) {
  uint32_t port = 0, cid = VMADDR_CID_HOST;
  char unix_path[256] = "";
  int unix_listen_mode = 0;
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (i + 1 >= argc) break;
    if (!strcmp(a, "--port")) port = (uint32_t)atoi(argv[++i]);
    else if (!strcmp(a, "--cid")) cid = (uint32_t)atoi(argv[++i]);
    else if (!strcmp(a, "--unix")) snprintf(unix_path, sizeof(unix_path), "%s", argv[++i]);
    else if (!strcmp(a, "--unix-listen")) unix_listen_mode = 1;
  }
  if (port == 0 || !unix_path[0]) {
    fprintf(stderr, "usage: sandbox-vsockrelay --port N [--cid CID] --unix PATH [--unix-listen]\n");
    return 2;
  }
  int listen_fd;
  if (unix_listen_mode) {
    listen_fd = unix_listen(unix_path);
  } else {
    listen_fd = vsock_listen(VMADDR_CID_ANY, port);
  }
  if (listen_fd < 0) {
    perror("listen");
    return 1;
  }
  for (;;) {
    int in = accept(listen_fd, NULL, NULL);
    if (in < 0) {
      if (errno == EINTR) continue;
      break;
    }
    int out;
    if (unix_listen_mode) {
      out = vsock_connect(cid, port);
    } else {
      out = unix_connect(unix_path);
    }
    if (out < 0) {
      fprintf(stderr, "relay: downstream connect failed: %s\n", strerror(errno));
      close(in);
      continue;
    }
    handle_pair(in, out);
  }
  return 0;
}
