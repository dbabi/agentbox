// sbdrop DEV OFF: drops the page of DEV at OFF from the page cache, again and again, and counts how often it stays.
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdint.h>
struct cr { uint64_t off, len; }; struct cs { uint64_t cache, dirty, wb, evicted, recent; };
static volatile sig_atomic_t stop; static void on(int s) { stop = s; }
int main(int c, char **v) {
	if (c < 3) errx(2, "usage");
	signal(SIGTERM, on); signal(SIGINT, on);
	int f = open(v[1], O_RDONLY); if (f < 0) err(1, "%s", v[1]);
	struct cr r = { strtoull(v[2], 0, 10), 4096 }; struct cs s;
	unsigned long n = 0, had = 0, kept = 0;
	while (!stop) {
		if (syscall(SYS_cachestat, f, &r, &s, 0)) err(1, "cachestat");
		had += s.cache > 0;
		posix_fadvise(f, r.off, r.len, POSIX_FADV_DONTNEED);
		if (syscall(SYS_cachestat, f, &r, &s, 0)) err(1, "cachestat");
		kept += s.cache > 0; n++;
	}
	printf("drops %lu, page was cached before %lu, still cached after %lu\n", n, had, kept);
}
