/*
 * sandbox-init — tiny in-box supervisor for Confidential Box mode.
 *
 * It stays dumpable (PR_SET_DUMPABLE=1) so the daemon can nsenter into the
 * box namespaces through it, while the actual boxed command tree runs under
 * the LD_PRELOAD shim with PR_SET_DUMPABLE=0. It forwards termination signals
 * to the main child and exits with its status.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_child = 0;

static void forward_signal(int sig) {
  if (g_child > 0) kill((pid_t)g_child, sig);
}

int main(int argc, char **argv) {
  int cmd_idx = 1;
  if (cmd_idx < argc && !strcmp(argv[cmd_idx], "--")) cmd_idx++;
  if (cmd_idx >= argc) {
    fprintf(stderr, "sandbox-init: missing command\n");
    return 126;
  }
  prctl(PR_SET_NAME, "sandbox-init", 0, 0, 0);
  prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
  signal(SIGPIPE, SIG_IGN);

  /* Block termination signals across fork() so a signal arriving before the
   * handlers are installed (or before g_child is set) cannot kill the
   * supervisor and orphan the child. */
  sigset_t block, oldmask;
  sigemptyset(&block);
  sigaddset(&block, SIGTERM);
  sigaddset(&block, SIGINT);
  sigaddset(&block, SIGHUP);
  if (sigprocmask(SIG_BLOCK, &block, &oldmask) != 0) {
    sigemptyset(&oldmask);
  }

  pid_t pid = fork();
  if (pid < 0) {
    fprintf(stderr, "sandbox-init: fork: %s\n", strerror(errno));
    return 126;
  }
  if (pid == 0) {
    /* Child inherits the blocked mask; restore the default (unblocked) mask
     * so the sandboxed command receives signals normally. */
    sigprocmask(SIG_SETMASK, &oldmask, NULL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    execvp(argv[cmd_idx], &argv[cmd_idx]);
    fprintf(stderr, "sandbox-init: exec %s: %s\n", argv[cmd_idx], strerror(errno));
    _exit(127);
  }
  g_child = pid;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = forward_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGHUP, &sa, NULL);
  sigprocmask(SIG_SETMASK, &oldmask, NULL);

  int status = 0;
  for (;;) {
    pid_t r = waitpid(-1, &status, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (r == pid) {
      if (WIFEXITED(status)) return WEXITSTATUS(status);
      if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
      return 0;
    }
  }
}
