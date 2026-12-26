// sbhold DEV OFF: maps the page of DEV at OFF, locks it and waits.
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int c, char **v) {
	if (c < 3) errx(2, "usage");
	int f = open(v[1], O_RDONLY); if (f < 0) err(1, "%s", v[1]);
	void *m = mmap(0, 4096, PROT_READ, MAP_SHARED, f, strtoull(v[2], 0, 10));
	if (m == MAP_FAILED || mlock(m, 4096)) err(1, "lock");
	puts("held"); fflush(stdout); pause();
}
