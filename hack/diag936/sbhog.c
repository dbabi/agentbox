// sbhog FILE MODE: a process that fills its cgroup's memory, then syncs again and again.
// MODE fsync: fsync(FILE). MODE syncfs: syncfs(). MODE none: no sync.
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PG 4096UL
static char cg[600];
static unsigned long rd(const char *n) {
	char p[800], b[64]; snprintf(p, sizeof p, "/sys/fs/cgroup%s/%s", cg, n);
	int f = open(p, O_RDONLY); if (f < 0) err(1, "%s", p);
	ssize_t k = read(f, b, 63); close(f); if (k <= 0) err(1, "read %s", p); b[k] = 0;
	return strtoul(b, 0, 10);
}
int main(int c, char **v) {
	if (c < 3) errx(2, "usage");
	FILE *s = fopen("/proc/self/cgroup", "r"); char l[600];
	if (!s || !fgets(l, sizeof l, s)) err(1, "cgroup");
	l[strcspn(l, "\n")] = 0; strcpy(cg, strstr(l, "::") + 2);
	int f = open(v[1], O_RDWR | O_CREAT, 0600);
	if (f < 0 || ftruncate(f, PG)) err(1, "%s", v[1]);
	char *m = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
	if (m == MAP_FAILED || mlock(m, PG)) err(1, "mlock"); // no write needs a new page of the file
	unsigned long max = rd("memory.max"), n = max / PG * 2, i = 0, syncs = 0;
	char *a = mmap(0, n * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (a == MAP_FAILED) err(1, "mmap");
	madvise(a, n * PG, MADV_NOHUGEPAGE);
	while (rd("memory.current") + (1UL << 20) < max) for (int k = 0; k < 64; k++) a[i++ * PG] = 1;
	fprintf(stderr, "filled %lu pages, current %lu of %lu\n", i, rd("memory.current"), max);
	for (;;) {
		a[i++ * PG] = 1;
		m[0]++;
		int r = !strcmp(v[2], "fsync") ? fsync(f) : !strcmp(v[2], "syncfs") ? syncfs(f) : 0;
		if (r) err(3, "sync %lu", syncs);
		syncs++;
	}
}
