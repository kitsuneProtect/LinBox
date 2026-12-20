/* Measure the host TSC frequency in kHz (used for guest tsc_early_khz). */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static inline uint64_t rdtsc(void) {
  unsigned lo = 0, hi = 0;
  __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
  return ((uint64_t)hi << 32) | lo;
}

int main(void) {
  struct timespec a, b;
  if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) return 1;
  uint64_t t0 = rdtsc();
  usleep(150000);
  uint64_t t1 = rdtsc();
  if (clock_gettime(CLOCK_MONOTONIC, &b) != 0) return 1;
  long long ns = (long long)(b.tv_sec - a.tv_sec) * 1000000000LL + (long long)(b.tv_nsec - a.tv_nsec);
  if (ns <= 0) return 1;
  uint64_t khz = (uint64_t)(((__uint128_t)(t1 - t0) * 1000000ULL) / (uint64_t)ns);
  if (khz < 100000ULL || khz > 20000000ULL) return 1;
  printf("%llu\n", (unsigned long long)khz);
  return 0;
}
