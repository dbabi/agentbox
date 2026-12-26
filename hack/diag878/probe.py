#!/usr/bin/env python3
"""probe.py SECONDS OUT: what rootd's own writes take beside the load (#878), in a cgroup of its own, as a service is.
Every 2 s: a commit, 10 pages appended and fdatasync; then a checkpoint, 1000 pages written one by one and fdatasync."""
import json, os, sys, time

W = "/var/lib/agentbox/d878-probe"
f = os.open(W, os.O_RDWR | os.O_CREAT, 0o600)
os.pwrite(f, os.urandom(8 << 20), 0)
os.fsync(f)
end, out, n = time.monotonic() + float(sys.argv[1]), [], 0
while time.monotonic() < end:
    t = [time.monotonic()]
    for i in range(10):
        os.pwrite(f, os.urandom(4096), (4 << 20) + (n * 10 + i) % 1000 * 4096)
    os.fdatasync(f)
    t.append(time.monotonic())
    for i in range(1000):
        os.pwrite(f, os.urandom(4096), i * 4096)
    t.append(time.monotonic())
    os.fdatasync(f)
    t.append(time.monotonic())
    out.append([round((b - a) * 1000, 1) for a, b in zip(t, t[1:])])
    n += 1
    time.sleep(max(0, t[0] + 2 - time.monotonic()))
os.unlink(W)
q = lambda c, p: sorted(x[c] for x in out)[min(len(out) - 1, int(len(out) * p))]
s = "commit p50 %.0f p90 %.0f max %.0f ms; 4 MB written p50 %.0f p90 %.0f max %.0f ms; its fdatasync p50 %.0f p90 %.0f max %.0f ms" % tuple(q(c, p) for c in range(3) for p in (.5, .9, 1))
open(sys.argv[2], "w").write(s + "\n")
