#!/usr/bin/env python3
"""host.py OUT.json: the runner's own disk and dirty pages, ten times a second, until SIGTERM."""
import json, os, signal, sys, time
rows, on = [], True


def end(*_):
    global on
    on = False


signal.signal(signal.SIGTERM, end)
dev = os.path.basename(os.path.realpath("/sys/dev/block/%d:%d" % (os.major(os.stat(".").st_dev), os.minor(os.stat(".").st_dev))))
disk = os.path.basename(os.path.dirname(os.path.realpath("/sys/class/block/" + dev)))
disk = disk if os.path.exists("/sys/block/%s/stat" % disk) else dev
while on:
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith(("Dirty:", "Writeback:"))}
    s = open("/sys/block/%s/stat" % disk).read().split()
    rows.append([round(time.time(), 3), m["Dirty"], m["Writeback"], int(s[6]) * 512 / 1e6, int(s[16]), int(s[8])])
    time.sleep(0.1)
json.dump(rows, open(sys.argv[1], "w"))
