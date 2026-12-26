#!/usr/bin/env python3
"""pace.py canary DISK EVERY | pace MS FLOOR | flush DISK MIB: candidates for #878 that act while the box runs."""
import mmap, os, random, sys, time

what = sys.argv[1]


def vmstat(*names):
    v = {}
    for l in open("/proc/vmstat"):
        k, n = l.split()
        if k in names:
            v[k] = int(n)
    return [v[n] for n in names]


def put(name, v):
    with open("/proc/sys/vm/" + name, "w") as f:
        f.write(str(int(v)))


if what == "canary":
    fd = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECT)
    size = os.lseek(fd, 0, os.SEEK_END)
    buf = mmap.mmap(-1, 4096)
    while True:
        os.preadv(fd, [buf], random.randrange(size // 4096) * 4096)
        time.sleep(float(sys.argv[3]))
elif what == "pace":
    want, floor = float(sys.argv[2]) / 1000, int(sys.argv[3]) << 20
    page, limit = os.sysconf("SC_PAGESIZE"), floor
    put("dirty_background_bytes", limit // 2)
    put("dirty_bytes", limit)
    t, w = time.monotonic(), vmstat("nr_written")[0]
    while True:
        time.sleep(0.5)
        n, (d, b, x) = time.monotonic(), vmstat("nr_dirty", "nr_writeback", "nr_written")
        rate = (x - w) * page / (n - t)
        t, w = n, x
        if (d + b) * page > limit / 2 and rate:  # the disk is what the writers wait for
            new = max(floor, int(rate * want))
            if abs(new - limit) > limit / 8:
                limit = new
                put("dirty_background_bytes", 4096)
                put("dirty_bytes", limit)
                put("dirty_background_bytes", limit // 2)
                print("%.1f: %d MB/s, limit %.1f MiB" % (n, rate / 1e6, limit / 2**20), flush=True)
elif what == "flush":
    disk, every = sys.argv[2], int(sys.argv[3]) << 11
    fd = os.open(disk, os.O_RDONLY)
    st = open("/sys/block/%s/stat" % os.path.basename(disk))
    last, n = 0, 0
    while True:
        st.seek(0)
        s = int(st.read().split()[6])
        if s - last >= every:
            last = s
            os.fsync(fd)
            n += 1
        else:
            time.sleep(0.02)
