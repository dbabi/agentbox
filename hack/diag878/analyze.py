#!/usr/bin/env python3
"""analyze.py NAME.json [TRACE] [SLOW seconds] [HOST.json]: where the time of each slow ACK goes."""
import bisect, collections, json, sys

J = json.load(open(sys.argv[1]))
slow = float(sys.argv[3]) if len(sys.argv) > 3 else 0.25
acks, samples, stacks = J["acks"], J["samples"], J["stacks"]
host = json.load(open(sys.argv[4])) if len(sys.argv) > 4 else None  # [wall time, dirty KiB, writeback KiB, MB written, ms flushing, writes in flight]
print("== %s: %d ACKs of an INTENT; nacks %d" % (J["name"], len(acks), J["nacks"]))


def stage(st):  # which part of the ACK a kernel stack belongs to
    s = " ".join(st)
    has = lambda *w: any(x in s for x in w)
    if has("btrfs_commit_transaction"):
        part = "commit"
        if has("barrier_all_devices", "write_dev_flush", "wait_dev_flush"):
            part = "commit: flush"
        elif has("write_all_supers"):
            part = "commit: super block"
        elif has("btrfs_write_and_wait_transaction", "btrfs_wait_extents", "btrfs_write_marked_extents"):
            part = "commit: metadata"
        elif has("wait_for_commit"):
            part = "commit: another task's"
    elif has("barrier_all_devices", "write_dev_flush", "wait_dev_flush"):
        part = "flush"
    elif has("write_all_supers"):
        part = "super block"
    elif has("wait_log_commit"):
        part = "another log commit"
    elif has("btrfs_sync_log"):
        part = "log tree"
        if has("mutex_lock"):
            part = "lock in the log's commit"
    elif has("wait_current_trans", "start_transaction", "join_transaction"):
        part = "start of a transaction"
    elif has("btrfs_log_inode", "btrfs_log_dentry"):
        part = "logging the inode"
    elif has("btrfs_sync_file"):
        part = "data"
        if has("mutex_lock", "rwsem", "down_write"):
            part = "lock of the inode"
    elif has("btree_writepages", "write_one_eb"):  # the stack is cut off below: a log commit or a transaction commit
        part = "metadata of a commit"
    elif has("extent_writepage", "submit_one_bio", "extent_write_cache_pages"):
        part = "data"
    elif has("btrfs_buffered_write", "btrfs_do_write_iter", "vfs_write", "pwrite"):
        part = "write()"
    else:
        part = "other: " + " < ".join(x.split("+")[0] for x in st[:7])
    if has("wbt_wait", "rq_qos_wait"):
        part += ", for the writeback throttle"
    elif has("blk_mq_get_tag", "blk_mq_get_request", "__blk_mq_alloc_requests"):
        part += ", for a request tag"
    elif has("read_extent_buffer", "btrfs_read_extent_buffer", "read_tree_block"):
        part += ", reads metadata"
    return part


I, B, W, S = {}, [], [], []
reqs, sync = [], {}
if len(sys.argv) > 2 and sys.argv[2] != "-":
    cur = None
    for l in open(sys.argv[2], errors="replace"):
        f = l.split()
        if not f:
            continue
        try:
            if cur is not None and l[0] in " \t":
                cur["st"].append(f[0])
                continue
            cur = None
            if l[0] == "I":
                r = {"i": int(f[1]) / 1e9, "op": int(f[3], 16), "len": int(f[4]), "sec": int(f[5]), "pid": int(f[6]), "comm": " ".join(f[7:]), "c": None}
                I[f[2]] = r
                reqs.append(r)
            elif l[0] == "C":
                r = I.pop(f[2], None)
                if r:
                    r["c"] = int(f[1]) / 1e9
            elif l[0] == "B":
                B.append({"q": int(f[1]) / 1e9, "op": int(f[2], 16), "len": int(f[3]), "sec": int(f[4]), "pid": int(f[5]), "comm": " ".join(f[6:]), "r": None})
            elif l[0] == "W":
                cur = {"t": int(f[1]) / 1e9, "d": int(f[2]) / 1e9, "tid": int(f[3]), "st": []}
                W.append(cur)
            elif l[0] == "S":
                sync[f[2]] = int(f[1]) / 1e9
            elif l[0] == "E" and f[2] in sync:
                a = sync.pop(f[2])
                S.append((a, int(f[1]) / 1e9 - a))
        except (ValueError, IndexError):
            cur = None
done = [r for r in reqs if r["c"]]
print("trace: %d bios, %d requests, %d of them done; %d waits and %d fsyncs of auditd" % (len(B), len(reqs), len(done), len(W), len(S)))

WR, FL = 1, 2
# each bio's request: the first one issued after it whose range holds the bio's start (a bio may be merged into a request, or split)
span = collections.defaultdict(list)
for r in done:
    if r["op"] & 0xff == WR:
        for k in range(r["sec"] >> 11, ((r["sec"] + (r["len"] >> 9)) >> 11) + 1):
            span[k].append(r)
for x in B:
    if x["op"] & 0xff == WR and x["len"]:
        c = [r for r in span.get(x["sec"] >> 11, []) if r["i"] >= x["q"] - 1e-5 and r["sec"] <= x["sec"] < r["sec"] + (r["len"] >> 9)]
        x["r"] = min(c, key=lambda r: r["i"]) if c else None
fl = sorted((r for r in done if r["op"] & 0xff == FL), key=lambda r: r["i"])
auditd = {b["pid"] for b in B if b["comm"].startswith(("agentbox", "auditd"))}

ev = sorted([(r["i"], r["len"], 1) for r in done] + [(r["c"], -r["len"], -1) for r in done])
et, eb, en = [], [], []
b = n = 0
for t, l, k in ev:
    b += l
    n += k
    et.append(t)
    eb.append(b)
    en.append(n)
at = lambda t: (en[k], eb[k]) if (k := bisect.bisect_right(et, t) - 1) >= 0 else (0, 0)
ct = sorted((r["c"], r["len"]) for r in done if r["op"] & 0xff == WR)
cts = [x[0] for x in ct]
cum = [0]
for x in ct:
    cum.append(cum[-1] + x[1])
written = lambda a, z: cum[bisect.bisect_right(cts, z)] - cum[bisect.bisect_left(cts, a)]
bq = sorted((x for x in B if x["r"]), key=lambda x: x["r"]["c"])
bqc = [x["r"]["c"] for x in bq]


def split(w, part):
    """The request whose end woke auditd from w, and w's time before the request was there, in the queue, in the disk, after it."""
    a, z = w["t"], w["t"] + w["d"]
    if "flush" in part and "throttle" not in part:
        c = [r for r in fl if a < r["c"] <= z + 1e-3]
        if not c:
            return None
        r = max(c, key=lambda r: r["c"])
        q = a
    else:
        lo, hi = bisect.bisect_left(bqc, a), bisect.bisect_right(bqc, z + 5e-4)
        c = [x for x in bq[lo:hi] if x["pid"] in auditd or (x["op"] >> 11 & 1 and x["len"] <= 131072)]
        c = [x for x in c if x["pid"] in auditd] or c
        if not c:
            return None
        x = max(c, key=lambda x: x["r"]["c"])
        r, q = x["r"], x["q"]
    cl = lambda t: min(max(t, a), z)
    return r, cl(q) - a, cl(r["i"]) - cl(q), cl(r["c"]) - cl(r["i"]), z - cl(r["c"])


tot, cnt, where = collections.Counter(), collections.Counter(), collections.Counter()
nslow, whole = 0, 0.0
ahead = []
for k, a in enumerate(acks):
    for t0, d, what in ((a[0], a[1], "INTENT"), (a[2], a[3], "RESULT")):
        if d < slow:
            continue
        nslow += 1
        whole += d
        parts, num = collections.Counter(), collections.Counter()
        lines = []
        for w in W:
            lo, hi = max(w["t"], t0), min(w["t"] + w["d"], t0 + d)
            if hi <= lo:
                continue
            p = stage(w["st"])
            parts[p] += hi - lo
            num[p] += 1
            if hi - lo < 0.005:
                where["short waits"] += hi - lo
                continue
            s = split(w, p)
            if "throttle" in p or "tag" in p:
                where["held back in the block layer (writeback throttle or request tags)"] += hi - lo
                lines.append("       +%.3f %.3f s %s" % (lo - t0, hi - lo, p))
            elif s:
                r, before, queue, disk, after = s
                nn, bb = at(r["i"] - 1e-7)
                isf = r["op"] & 0xff == FL
                where["before its request was there"] += before
                where["held back in the block layer (writeback throttle or request tags)"] += queue
                where["in the disk: flushes" if isf else "in the disk: writes, behind others"] += disk
                where["after its request was done"] += after
                if not isf:
                    ahead.append((disk, nn, bb))
                lines.append("       +%.3f %.3f s %s: %.3f before the request, %.3f queued, %.3f in the disk behind %d requests of %.0f MB, %.3f after; %d bytes, op %x" % (
                    lo - t0, hi - lo, p, before, queue, disk, nn, bb / 1e6, after, r["len"], r["op"]))
            else:
                where["no request found"] += hi - lo
                lines.append("       +%.3f %.3f s %s: no request found" % (lo - t0, hi - lo, p))
        tot.update(parts)
        cnt.update(num)
        s = [x for x in samples if t0 <= x[0] <= t0 + d] or [samples[0]]
        mb = written(t0, t0 + d) / 1e6
        fs = [x for x in S if x[0] < t0 + d and x[0] + x[1] > t0]
        print("%s %d at %.1f: %.3f s; accounted %.3f s; fsyncs %s; %d MB written meanwhile, %.0f MB/s; dirty %d MB, under writeback %d MB; %d flushes, %d ms flushing" % (
            what, k + 1, t0, d, sum(parts.values()), " + ".join("%.3f" % x[1] for x in fs), mb, mb / d, s[0][5] / 1024, s[0][6] / 1024, s[-1][3] - s[0][3], s[-1][4] - s[0][4]))
        if host:
            w0 = t0 + J["wall"]
            h = [x for x in host if w0 - 0.1 <= x[0] <= w0 + d + 0.1]
            if h:
                print("     the runner: dirty %d MB, under writeback %d MB, wrote %.0f MB, %d ms flushing" % (h[0][1] / 1024, h[0][2] / 1024, h[-1][3] - h[0][3], h[-1][4] - h[0][4]))
        for p, v in parts.most_common():
            print("     %6.3f s  %2d x  %s" % (v, num[p], p))
        print("\n".join(lines[:24]))
        if not W:  # no bpftrace: the stacks sampled every 5 ms
            m = collections.Counter(stage(x[3]) for x in stacks if x[0] == (k + 1 if what == "INTENT" else -(k + 1)) and isinstance(x[2], int))
            for p, v in m.most_common():
                print("     %6.3f s  sampled  %s" % (v * 0.005, p))
if nslow:
    print("ALL %d slow ACKs: %.3f s; accounted %.3f s (%.0f%%)" % (nslow, whole, sum(tot.values()), 100 * sum(tot.values()) / whole))
    print("  by what auditd waited for:")
    for p, v in tot.most_common():
        print("     %7.3f s  %5.1f%%  %3d x  %s" % (v, 100 * v / whole, cnt[p], p))
    print("  by where the time went:")
    for p, v in where.most_common():
        print("     %7.3f s  %5.1f%%  %s" % (v, 100 * v / whole, p))
    if ahead:
        ahead.sort()
        m = ahead[len(ahead) // 2]
        print("  auditd's writes that took 5 ms or more: %d, in the disk %.3f s at the median, behind %d requests of %.0f MB; most %.3f s behind %.0f MB" % (
            len(ahead), m[0], m[1], m[2] / 1e6, ahead[-1][0], ahead[-1][2] / 1e6))
if done:
    w = [r for r in done if r["op"] & 0xff == WR]
    lat = sorted(r["c"] - r["i"] for r in w)
    print("writes: %d, %.0f MB, mean %.0f KiB; in the disk p50 %.1f ms, p90 %.1f, p99 %.1f, max %.1f; most in flight %d requests, %.0f MB" % (
        len(w), sum(r["len"] for r in w) / 1e6, sum(r["len"] for r in w) / len(w) / 1024, lat[len(lat) // 2] * 1e3, lat[len(lat) * 9 // 10] * 1e3,
        lat[len(lat) * 99 // 100] * 1e3, lat[-1] * 1e3, max(en), max(eb) / 1e6))
    if fl:
        lat = sorted(r["c"] - r["i"] for r in fl)
        print("flushes: %d; p50 %.1f ms, p90 %.1f, p99 %.1f, max %.1f" % (len(fl), lat[len(lat) // 2] * 1e3, lat[len(lat) * 9 // 10] * 1e3, lat[len(lat) * 99 // 100] * 1e3, lat[-1] * 1e3))
    rd = sorted(r["c"] - r["i"] for r in done if r["op"] & 0xff == 0)
    if rd:
        print("reads: %d; p50 %.1f ms, p90 %.1f, max %.1f" % (len(rd), rd[len(rd) // 2] * 1e3, rd[len(rd) * 9 // 10] * 1e3, rd[-1] * 1e3))
    who = collections.Counter()
    for r in w:
        who[r["comm"].split("/")[0]] += r["len"]
    print("written by: " + ", ".join("%s %d MB" % (c, b / 1e6) for c, b in who.most_common(8)))
if samples and len(samples[0]) > 8:
    v = [x[8] for x in samples if x[8]]
    if v:
        print("wbt: a depth of %d to %d requests for normal writeback" % (min(v), max(v)))
# what else waited for the disk while an ACK was slow
o = collections.Counter()
for x in stacks:
    if not isinstance(x[2], int):
        o[x[2].split("/")[0] + ": " + " < ".join(x[3][:9])] += 1
for s, v in o.most_common(12):
    print("  other %4d x %s" % (v, s[:420]))
