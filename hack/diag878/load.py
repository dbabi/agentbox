#!/usr/bin/env python3
"""load.py NAME SECONDS INTERVAL [gate|loop|hog|direct|none] [-- systemd-run options]

Sends auditd a taint.clear INTENT and its failed RESULT every INTERVAL seconds for SECONDS, as stage fill of
hack/osplan-gate.sh does, while a writer works as the agent does there: 1 GiB blobs, git add, commit, push.
gate: 2/0 is nearly full, three pushes. loop: no limit, pushes until SECONDS are over. none: no writer.
hog: one writer fills files through the page cache as fast as it can. direct: the same past the page cache, 64 MiB at once.
Writes /run/d878/NAME.json: each ACK, the stacks of auditd while one is slow, the disk's queue every 20 ms."""
import json, os, random, socket, subprocess, sys, threading, time

name, seconds, interval, mode = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
extra = sys.argv[6:] if len(sys.argv) > 5 else []
OUT = "/run/d878"
os.makedirs(OUT, exist_ok=True)
SOCK = "/run/agentbox-audit/rootd.sock"
M = "/var/lib/agentbox"


def sh(cmd, check=True):
    return subprocess.run(["sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=check).stdout


def send(rec):
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(60)
    c.connect(SOCK)
    b = json.dumps(rec).encode() + b"\n"
    t = time.monotonic()
    c.sendall(b)
    r = b""
    while not r.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        r += d
    return t, time.monotonic() - t, json.loads(r or b"{}")


def rid():
    return "0" + "".join(random.choice("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for _ in range(25))


sub = "workspace:gatefill"
send({"type": "TAINT", "subject": sub, "source": "gate"})
epoch = send({"type": "taint.subject", "subject": sub})[2]["subject"]["epoch"]
tmpl = json.loads(subprocess.run(["sh", "-c", '. /tmp/clearrec.sh; clearrec "$@"', "sh", sub, str(epoch)], stdout=subprocess.PIPE, check=True).stdout.splitlines()[0])

disk = os.environ.get("D878_DISK") or [d for d in os.listdir("/sys/block") if d.startswith(("nvme", "sd", "vd"))][0]
auditd = int(sh("systemctl show -P MainPID agentbox-auditd.service"))
pending = None  # (record number, start)
stop = False
stacks, samples, acks = [], [], []


def stack(p):
    try:
        with open(p) as f:
            return [l.split("] ", 1)[1].split("+")[0].strip() for l in f if "] " in l]
    except OSError:
        return []


def sampler():
    n = 0
    while not stop:
        p = pending
        now = time.monotonic()
        if p and now - p[1] > 0.02:
            for t in os.listdir("/proc/%d/task" % auditd):
                try:
                    st = open("/proc/%d/task/%s/stat" % (auditd, t)).read().rsplit(")", 1)[1].split()[0]
                except OSError:
                    continue
                if st == "D":
                    stacks.append([p[0], round(now, 4), int(t), stack("/proc/%d/task/%s/stack" % (auditd, t))[:14]])
            n += 1
            if n % 10 == 0 and now - p[1] > 0.2:  # everything else that waits for the disk
                for q in os.listdir("/proc"):
                    if not q.isdigit() or int(q) == auditd:
                        continue
                    try:
                        s = open("/proc/%s/stat" % q).read()
                    except OSError:
                        continue
                    if s.rsplit(")", 1)[1].split()[0] == "D":
                        stacks.append([p[0], round(now, 4), s[s.index("(") + 1:s.rindex(")")] + "/" + q, stack("/proc/%s/stack" % q)[:14]])
        time.sleep(0.005)


def disks():
    fi = open("/sys/block/%s/inflight" % disk)
    try:
        fb = open("/sys/kernel/debug/block/%s/rqos/wbt/wb_normal" % disk)
    except OSError:
        fb = open("/dev/null")
    fs = open("/sys/block/%s/stat" % disk)
    fm = open("/proc/meminfo")
    while not stop:
        for f in (fi, fs, fm, fb):
            f.seek(0)
        i, s = fi.read().split(), fs.read().split()
        m = {l.split(":")[0]: int(l.split()[1]) for l in fm if l.startswith(("Dirty:", "Writeback:"))}
        # time, writes in flight, sectors written, flushes done, ms flushing, dirty KiB, writeback KiB, sectors read, wbt's depth
        samples.append([round(time.monotonic(), 4), int(i[1]), int(s[6]), int(s[15]), int(s[16]), m["Dirty"], m["Writeback"], int(s[2]), int(fb.read() or 0)])
        time.sleep(0.02)


ths = [threading.Thread(target=sampler, daemon=True), threading.Thread(target=disks, daemon=True)]
for t in ths:
    t.start()

W = "/var/tmp/d878"
WRITER = r"""
set -u
R=/var/lib/agentbox/git/d878/fill.git W=/var/tmp/d878
export HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
k=0
while [ "$(cut -d. -f1 /proc/uptime)" -lt "$1" ]; do
  k=$((k+1)); [ "$2" = 0 ] || [ $k -le "$2" ] || break
  a=$(cut -d' ' -f1 /proc/uptime)
  rm -rf $W/w && git init -q $W/w && head -c 1073741824 /dev/urandom > $W/w/blob$k
  b=$(cut -d' ' -f1 /proc/uptime)
  git -C $W/w -c core.compression=0 add blob$k && git -C $W/w -c user.email=g@g.example -c user.name=g commit -qm fill$k
  c=$(cut -d' ' -f1 /proc/uptime)
  git -C $W/w -c pack.compression=0 push -q $R HEAD:refs/heads/fill$k > $W/push.out 2>&1; r=$?
  d=$(cut -d' ' -f1 /proc/uptime)
  echo "push $k: blob at $a, add at $b, push at $c, ended at $d, status $r $(grep -i -m 1 -E 'quota|no space' $W/push.out || :)"
  [ "$2" != 0 ] || { git -C $R update-ref -d refs/heads/fill$k; rm -rf $R/objects/??; }
done
"""
writer = None
if mode in ("hog", "direct"):
    sh("rm -rf %s; mkdir -p %s && chown agentbox-git: %s" % (W, W, W))
    how = ["--ioengine=psync", "--direct=0"] if mode == "hog" else ["--ioengine=libaio", "--direct=1", "--iodepth=64"]
    writer = subprocess.Popen(["systemd-run", "--quiet", "--collect", "--pipe", "--wait", "--unit=d878-load", "--slice=d878.slice", "--uid=agentbox-git",
                               "-p", "IOAccounting=yes", "-p", "MemoryAccounting=yes", "-p", "MemoryMax=700M", "-p", "MemorySwapMax=0", "-E", "LD_LIBRARY_PATH=/opt/bt/lib"] + extra +
                              ["/opt/bt/fio", "--name=w", "--filename=%s/hog" % W, "--rw=write", "--bs=1M", "--size=3G", "--time_based", "--runtime=%d" % (seconds - 6),
                               "--refill_buffers", "--buffer_compress_percentage=0", "--output-format=terse", "--terse-version=3"] + how,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
elif mode != "none":
    sh("rm -rf %s; mkdir -p %s && chown agentbox-git: %s" % (W, W, W))
    sh("runuser -u agentbox-git -- env HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null sh -c 'mkdir -p -m 0700 %s/git/d878 && { [ -d %s/git/d878/fill.git ] || git init -q --bare %s/git/d878/fill.git; }'" % (M, M, M))
    until = int(time.clock_gettime(time.CLOCK_BOOTTIME) + seconds - 8)
    writer = subprocess.Popen(["systemd-run", "--quiet", "--collect", "--pipe", "--wait", "--unit=d878-load", "--slice=d878.slice", "--uid=agentbox-git",
                               "-p", "IOAccounting=yes", "-p", "MemoryAccounting=yes"] + extra + ["sh", "-c", WRITER, "sh", str(until), "3" if mode == "gate" else "0"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

probe = None
if os.environ.get("D878_PROBE"):
    probe = subprocess.Popen(["systemd-run", "--quiet", "--collect", "--wait", "--unit=d878-probe", "python3", "/tmp/probe.py", str(seconds - 6), OUT + "/probe.txt"])
end = time.monotonic() + seconds
n = nacks = 0
while time.monotonic() < end:
    start = time.monotonic()
    n += 1
    op = "pnd_" + rid()
    rec = json.loads(json.dumps(tmpl))
    rec["opId"] = op
    pending = (n, start)
    t0, d0, r0 = send(rec)
    pending = (-n, time.monotonic())
    t1, d1, r1 = send({"type": "RESULT", "opId": op, "status": "failed", "errorCode": "EFFECT_FAILED"})
    pending = None
    nacks += (not r0.get("ok")) + (not r1.get("ok"))
    acks.append([round(t0, 4), round(d0, 4), round(t1, 4), round(d1, 4)])
    time.sleep(max(0, start + interval - time.monotonic()))
out = writer.communicate()[0] if writer else ""
if probe:
    probe.wait()
stop = True
for t in ths:
    t.join(2)
json.dump({"name": name, "wall": time.time() - time.monotonic(), "acks": acks, "stacks": stacks, "samples": samples, "writer": out, "nacks": nacks, "disk": disk}, open("%s/%s.json" % (OUT, name), "w"))
i = sorted(a[1] for a in acks)
b = sorted(x for a in acks for x in (a[1], a[3]))
q = lambda v, p: v[min(len(v) - 1, int(len(v) * p))] * 1000
print("RUN %-22s acks %3d intent p50 %6.0f p90 %6.0f p99 %6.0f max %6.0f ms; all max %6.0f; over 1 s %d; nacks %d" % (
    name, len(i), q(i, .5), q(i, .9), q(i, .99), i[-1] * 1000, b[-1] * 1000, sum(x > 1 for x in b), nacks), flush=True)
if mode in ("hog", "direct"):
    f = [l for l in out.splitlines() if l.startswith("3;")]
    out = "the writer: %.0f MB/s" % (int(f[0].split(";")[47]) * 1024 / 1e6) if f else out
sec = [(s[2]) for s in samples]
print("    %s: wrote %d MB in %.0f s; writer: %s" % (name, (sec[-1] - sec[0]) * 512 / 1e6, samples[-1][0] - samples[0][0], out.strip().replace("\n", "\n            ")), flush=True)
if probe:
    print("    PROBE %s: %s" % (name, open(OUT + "/probe.txt").read().strip()), flush=True)
