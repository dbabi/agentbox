#!/bin/sh
# The box half of the stage clear of hack/gocache-gate.sh, and of the stage deps of hack/clear-gate.sh: helpers they source, as root on
# the VM, before each of their calls, after the clear gate's. The host sets GOP and GOS, the ports of the fake proxy.golang.org and
# sum.golang.org, and GOT, the token of their control path. Test VMs only.
. /run/cg/lib.sh
GC=/run/gc C=$M/data/cache
# golang [NAME=ADDR=PORT...]: the two Go hosts are the fakes, and the proxy takes the fakes' CA and checksum key; and what reaches takes
golang() {
  reaches "proxy.golang.org=192.88.96.60=$GOP" "sum.golang.org=192.88.96.61=$GOS" "$@" && mkdir -p $RS/agentbox-proxy.service.d &&
    printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem "AGENTBOX_TEST_SUMDB=%s"\n' $GC "$(cat $GC/vkey)" > $RS/agentbox-proxy.service.d/50-gocache.conf &&
    systemctl daemon-reload && systemctl try-restart agentbox-proxy.service
}
# gopher NAME [OPTION...]: a new agent NAME with both Go hosts on its list. gohosts NAME: that list alone
gopher() { renew "$@" && gohosts "$1"; }
gohosts() { printf 'proxy.golang.org:443\nsum.golang.org:443\n' > "$M/control/egress/$1.list" && chmod 0644 "$M/control/egress/$1.list"; }
# gets AGENT TASK: TASK asks the cache for the same 30 modules, on its proxy socket as AGENT, and gets each. Prints how many of them
# the fake proxy.golang.org was asked for meanwhile
gets() {
  uplog > /dev/null && runuser -u "ag-$1" -- sh -c 'for i in $(seq -w 1 30); do
    curl -s -o /dev/null -w "%{http_code}\n" --unix-socket "$1" "http://proxy/_cache/go/example.com/w/m$i/@v/v1.0.0.zip"; done' sh "/run/agentbox-proxy/t/$2/proxy.sock" > $G/gets
  sort $G/gets | uniq -c >&2
  [ "$(grep -cx 200 $G/gets)" = 30 ] && uplog > $G/up && grep -cE '^GET /example\.com/w/m[0-9]+/@v/v1\.0\.0\.zip$' $G/up
}
# uplog: the requests to both fakes since the last call, read as root straight from 10.0.2.2
uplog() { curl -sSf --cacert $GC/ca.pem --resolve "proxy.golang.org:$GOP:10.0.2.2" "https://proxy.golang.org:$GOP/_ctl/$GOT/log"; }
# fills AGENT: a new task of AGENT, clean at its start, gets the 30 modules, each from the fake, and ends. That tainted the workspace
fills() {
  t=$(tnew "$1") && [ -n "$t" ] && [ "$(taint "task:$t") $(taint "$(wsub "$1")")" = "0 0" ] && [ "$(gets "$1" "$t")" = 30 ] && tdone "$1" "$t" &&
    [ "$(taint "task:$t") $(taint "$(wsub "$1")")" = "1 1" ] && stored "$1"
}
# store AGENT: the rows, the blobs and the files with checksum state in AGENT's cache. stored AGENT: it has all 30 modules
store() { python3 - "$C/$1" <<'PY'
import os, sqlite3, sys
d = sys.argv[1]
if not os.path.isdir(d):
    sys.exit(d + ": no such store")
db = d + "/index.db"
rows = sqlite3.connect("file:" + db + "?mode=ro", uri=True).execute("select count(*) from entries").fetchone()[0] if os.path.exists(db) else 0
print(rows, *(len(os.listdir(d + "/" + p)) if os.path.exists(d + "/" + p) else 0 for p in ("blobs", "sumdb")))
PY
}
stored() { store "$1" | { read -r rows blobs sums && echo "$1: $rows rows, $blobs blobs, $sums files of checksum state" && [ "$rows $blobs" = "30 30" ] && [ "$sums" -gt 0 ]; }; }
# subvol AGENT: the id of the subvolume of AGENT's cache, and its own limit
subvol() { i=$(btrfs inspect-internal rootid "$C/$1") && echo "$i $(qg "0/$i" max_exclusive)"; }
# proxied: whether the proxy runs, and when it started last
proxied() { systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic agentbox-proxy.service | tr '\n' ' '; }
proxypid() { systemctl show -P MainPID agentbox-proxy.service; }
# purges AGENT: the chain's seqs of the INTENT and the RESULT of AGENT's newest cache.purge, and how it ended; "0 0 -" with none
purges() { recs "$1" <<'PY'
import glob, json, sys
at, out = {}, [0, 0, "-"]
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") == "INTENT" and b.get("name") == "cache.purge" and (b.get("args") or {}).get("agent") == sys.argv[2]:
            at, out = b["opId"], [r["seq"], 0, "-"]
        elif r.get("type") == "RESULT" and b.get("opId") == at:
            out[1:] = r["seq"], b.get("status")
print(*out)
PY
}
# crowd AGENT: AGENT, which may hold 64 MiB, writes until they are full, and then holds more: a delete writes metadata that no quota
# stops, and a snapshot keeps what that replaces (#741)
crowd() {
  n=$(($(id -u "ag-$1") - 70000)) && cd "$WS/$1" || return 1
  runuser -u "ag-$1" -- sh -c 'mkdir d && seq -f d/one-of-many-files-with-a-long-name-%g 8000 | xargs touch; dd if=/dev/urandom of=fill bs=64k' || :
  btrfs subvolume snapshot -r -i "1/$n" . "$AG/$1/gate-snap" && sync && runuser -u "ag-$1" -- sh -c 'ls d | awk "NR % 7 == 0" | sed s,^,d/, | xargs rm' && sync &&
    cd / && e=$(qg "1/$n" exclusive) && echo "$1 holds $e bytes" && [ "$e" -gt $((64 << 20)) ]
}
# stuck AGENT: a write of AGENT in its workspace fails with "Disk quota exceeded". It adds to a file that is there: only such a write
# leaves a change time in memory that isn't on the disk. A new file is refused before it has one, and the time of crowd's last write can
# reach the disk
stuck() { ! e=$(LC_ALL=C runuser -u "ag-$1" -- dd if=/dev/urandom "of=$WS/$1/fill" bs=64k count=1 oflag=append conv=notrunc 2>&1) && echo "$e" && echo "$e" | grep -q 'Disk quota exceeded'; }
