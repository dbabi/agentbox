# a stand-in for auditd in the quick test: appends and syncs, prints its times
import os, sys, time
f = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
end = time.monotonic() + float(sys.argv[2])
w = []
while time.monotonic() < end:
    t = time.monotonic(); os.write(f, b"x" * 700); os.fdatasync(f); w.append(time.monotonic() - t); time.sleep(0.1)
w.sort()
print("fsync n", len(w), "p50 %.1f ms p90 %.1f max %.1f" % (w[len(w)//2] * 1e3, w[len(w)*9//10] * 1e3, w[-1] * 1e3), flush=True)
