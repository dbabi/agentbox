#!/bin/sh
# The box half of hack/workspace-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
M=/var/lib/agentbox B=/var/lib/agentbox/current/bin/agentbox DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit
TDB=/var/lib/agentbox/audit/taint.db WS=/var/lib/agentbox/data/workspaces AG=/var/lib/agentbox/data/agents
G=/run/wg HOLD=/run/agentbox-snapshot-hold CN=192.88.96.22 RS=/run/systemd/system
mkdir -p $G
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
rowst() { sq 'select state from pending where id=?' "$1"; }
reason() { sq 'select coalesce(reason, "-") from pending where id=?' "$1"; }
h() { sq 'select h from pending where id=?' "$1"; }
signer() { sq 'select coalesce(signer, "-") from pending where id=?' "$1"; }
# bnd ID KEY: the bound KEY of row ID's P; binds ID SUBJECT: the epoch its P binds SUBJECT at
bnd() { sq "select json_extract(op, '\$.bound.' || ?) from pending where id=?" "$2" "$1"; }
binds() { sq "select json_extract(op, '\$.taintEpochs.\"' || ? || '\"') from pending where id=?" "$2" "$1"; }
# rowsof TASK: the pending rows of TASK; snaps WS KIND: the snapshot rows of workspace subject WS of KIND
rowsof() { sq 'select count(*) from pending where task=?' "$1"; }
snaps() { sq 'select count(*) from workspace_snapshots where workspace=? and kind=?' "$1" "$2"; }
# srow ID: snapshot ID's row: its workspace, agent, task and kind; startsnap TASK: TASK's start snapshot
srow() { sq "select workspace||' '||agent||' '||coalesce(task,'-')||' '||kind from workspace_snapshots where id=?" "$1"; }
startsnap() { sq "select id from workspace_snapshots where task=? and kind='task-start'" "$1"; }
# taint SUBJECT, epoch SUBJECT: taint.db's tainted flag and epoch of SUBJECT, 0 with no row
taint() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select tainted from taint where subject=?",(sys.argv[2],)).fetchone(); print(0 if r is None else r[0])' $TDB "$1"; }
epoch() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select epoch from taint where subject=?",(sys.argv[2],)).fetchone(); print(0 if r is None else r[0])' $TDB "$1"; }
wsub() { echo "workspace:$1#$(( $(id -u "ag-$1") - 70000 ))"; }
# recs ARGS: python over the audit chain's records, in order, as r (type, body); ARGS go to it as sys.argv[1:]
recs() { python3 - "$AU" "$@"; }
# intents ID: the INTENT records the audit chain holds for op ID
intents() { recs "$1" <<'PY'
import glob, json, sys
n = 0
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        n += r.get("type") == "INTENT" and (r.get("body") or {}).get("opId") == sys.argv[2]
print(n)
PY
}
# order ID SNAP: the types of the chain's INTENT and RESULT of op ID and its TAINT of snap:SNAP, in chain order
order() { recs "$1" "$2" <<'PY'
import glob, json, sys
out = []
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") in ("INTENT", "RESULT") and b.get("opId") == sys.argv[2] or r.get("type") == "TAINT" and b.get("subject") == "snap:" + sys.argv[3]:
            out.append(r["type"])
print(" ".join(out))
PY
}
# at TYPE ID: the chain seq of the first TYPE record of op ID, 0 with none; ofsnap SNAP: the op id of snapshot SNAP's
# INTENT (an agent snapshot's run row, or the snapshot id itself for one rootd takes)
at() { recs "$1" "$2" <<'PY'
import glob, json, sys
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("type") == sys.argv[2] and (r.get("body") or {}).get("opId") == sys.argv[3]:
            print(r["seq"])
            sys.exit(0)
print(0)
PY
}
# intent ID KEY: KEY of op ID's INTENT body, as JSON
intent() { recs "$1" "$2" <<'PY'
import glob, json, sys
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") == "INTENT" and b.get("opId") == sys.argv[2]:
            print(json.dumps(b.get(sys.argv[3]), sort_keys=True))
            sys.exit(0)
PY
}
# waits ID STATE [SECONDS]: until the row is in STATE, at most SECONDS (default 60)
waits() { i=0; while [ "$(rowst "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt $(( ${3:-60} * 5 )) ] || return 1; sleep 0.2; done; }
# logged TEXT: rootd's journal of this boot has a line holding TEXT, within 30 s
logged() { i=0; until journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qF -- "$1"; do i=$((i+1)); [ $i -lt 150 ] || return 1; sleep 0.2; done; }
# holds WS: how many snapshots of workspace subject WS rootd logged waiting in the hook's hold this boot; holding WS N:
# until more than N, within 30 s
holds() { journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -cF " of $1: held between its INTENT's ACK and the btrfs call" || :; }
holding() { i=0; until [ "$(holds "$1")" -gt "$2" ]; do i=$((i+1)); [ $i -lt 150 ] || return 1; sleep 0.2; done; }
# line.py SOCK LINE: LINE on one connection to SOCK; the reply line
cat > $G/line.py <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(90)
c.connect(sys.argv[1])
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
sys.stdout.write(b.decode())
PY
# tnew AGENT: a new task of AGENT's, with no launch: its id; task new's reply in $G/new.<pid>.out
tnew() { echo "a workspace gate task" | $B task new --agent "$1" --cli sh --asks 10 > $G/new.$$.out 2>&1; sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new.$$.out; }
# rpc AGENT TASK METHOD PARAMS: one call on TASK's gate socket, as AGENT's uid; the reply line
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}"; }
# tdone AGENT TASK: TASK's result, exit 0, on its gate socket, as its CLI's end sends it: agentboxd ends it completed.
# rootd's task.stop revokes the task's socket before agentboxd writes the reply, so this waits for the registry row
tdone() { rpc "$1" "$2" task.result '{"exit":0,"output":"","outputLen":0}' >/dev/null 2>&1; i=0
  until [ "$(sq "select coalesce(end_reason, '') from task_registry where task=?" "$2")" = completed ]; do i=$((i+1))
    [ $i -lt 150 ] || { echo "task $2 did not end completed: $(sq "select coalesce(end_reason, '-') from task_registry where task=?" "$2")" >&2; return 1; }
    sleep 0.2; done; }
# snap AGENT TASK [FILE]: TASK's workspace.snapshot, its reply in FILE (default $G/snap.out): the new snapshot's id
snap() { f=${3:-$G/snap.out}; rpc "$1" "$2" workspace.snapshot '{}' > "$f"; sid "$f"; }
# sid FILE: the snapshot id of the in-task reply in FILE, {"result":{"opId":..., "result":{"id":...}}}
sid() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read() or "{}"); print(((r.get("result") or {}).get("result") or {}).get("id", ""))' "$1" 2>/dev/null; }
# code FILE: the denial code of the reply in FILE; what FILE: its what; dn FILE: its denial id; pnd FILE: the pending
# id of a NEEDS_SIGNATURE in FILE; chan FILE: its channel
den() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read() or "{}"); d=((r.get("error") or {}).get("data") or {}); print(d.get(sys.argv[2], ""))' "$1" "$2" 2>/dev/null; }
code() { den "$1" code; }
what() { den "$1" what; }
pnd() { [ "$(code "$1")" = NEEDS_SIGNATURE ] && den "$1" id; }
chan() { den "$1" channel; }
# restore AGENT TASK SNAP [FILE]: TASK's workspace.restore of SNAP, its reply in FILE (default $G/restore.out); the
# pending id of its NEEDS_SIGNATURE
restore() { f=${4:-$G/restore.out}; rpc "$1" "$2" workspace.restore "{\"id\":\"$3\"}" > "$f"; pnd "$f"; }
# opof FILE: the op id of the in-task reply in FILE; runof TASK: TASK's newest workspace.snapshot run row
opof() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read() or "{}"); print((r.get("result") or {}).get("opId", ""))' "$1" 2>/dev/null; }
runof() { sq "select id from pending where task=? and kind='run' and json_extract(op, '\$.name') = 'workspace.snapshot' order by created_at desc, id desc" "$1"; }
# tintents TASK: the INTENT records of TASK's ops
tintents() { recs "$1" <<'PY'
import glob, json, sys
n = 0
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        n += r.get("type") == "INTENT" and (r.get("body") or {}).get("task") == sys.argv[2]
print(n)
PY
}
# idforms KIND...: each task, pending and snapshot id in rootd.db, each task and message id in state.db, each fact id in memory.db and
# each denial id in the audit log is <kind>_<ULID>, as internal/ids mints it (C-G1), and there is at least one id of each KIND named
# (task, msg, fact, pnd, snap, dn). The denial of an ask that waits for a signature has its pending op's id, not one of its own
idforms() { recs "$DB" "$M/state/state.db" "$M/memory/memory.db" "$@" <<'PY'
import glob, json, re, sqlite3, sys
db, state, memory = (sqlite3.connect("file:" + f + "?mode=ro", uri=True) for f in sys.argv[2:5])
ids = {k: [r[0] for r in d.execute(q)] for k, d, q in (("task", db, "select task from task_registry"), ("msg", state, "select id from messages"),
    ("fact", memory, "select id from facts"), ("pnd", db, "select id from pending"), ("snap", db, "select id from workspace_snapshots"))}
ids["task"] += [r[0] for r in state.execute("select id from tasks")]
recs = [json.loads(l) for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")) for l in open(f, encoding="utf-8")]
denies = [r["body"] for r in recs if r["type"] == "DENY"]
ids["dn"] = [b.get("id") for b in denies if b.get("code") != "NEEDS_SIGNATURE"]
ids["pnd"] += [b.get("id") for b in denies if b.get("code") == "NEEDS_SIGNATURE"]
print(", ".join("%s: %d" % (k, len(v)) for k, v in ids.items()))
bad = ["not a %s id: %r" % (k, i) for k, v in ids.items() for i in v if not re.fullmatch(k + "_[0-7][0-9A-HJKMNP-TV-Z]{25}", str(i))]
bad += ["no %s id" % k for k in sys.argv[5:] if not ids.get(k)]
print("\n".join(bad))
sys.exit(1 if bad else 0)
PY
}
# block AGENT: the session that holds AGENT's task block, "" with none
block() { sq 'select session from task_block where agent=?' "$1"; }
# bg NAME CMD: CMD, after these helpers, as root in the transient unit wg-NAME, apart from the caller's SSH session;
# bgdone NAME SECONDS: until the unit is gone
bg() { systemctl reset-failed "wg-$1" 2>/dev/null; systemd-run -q --unit="wg-$1" --collect sh -c ". /run/wg/lib.sh; $2"; }
bgdone() { i=0; while systemctl is-active -q "wg-$1"; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
# connect AGENT TASK: one CONNECT to cn.gate.test:443 on TASK's proxy socket, as AGENT's uid; 0 once the tunnel is up
connect() { runuser -u "ag-$1" -- python3 - "/run/agentbox-proxy/t/$2/proxy.sock" <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(30)
c.connect(sys.argv[1])
c.sendall(b"CONNECT cn.gate.test:443 HTTP/1.1\r\nHost: cn.gate.test:443\r\n\r\n")
b = b""
while b"\r\n\r\n" not in b:
    d = c.recv(4096)
    if not d:
        break
    b += d
sys.exit(0 if b.startswith(b"HTTP/1.1 200") else 1)
PY
}
# put AGENT NAME TEXT: TEXT in the file NAME of AGENT's workspace, written as AGENT, as a task would
put() { runuser -u "ag-$1" -- sh -c 'printf %s "$2" > "$1"' sh "$WS/$1/$2" "$3"; }
# taintself AGENT TASK: TASK taints itself on its gate socket (task.taint_self, the Go module filter's call)
taintself() { rpc "$1" "$2" task.taint_self '{"source":"cache:go"}' | grep -qF '"result":{}'; }
# agent NAME [OPTION...]: NAME is an agent, added with these options if not
agent() { $B agent list | grep -q "\"name\":\"$1\"" || $B agent add --name "$@" >/dev/null; }
# stuffs AGENT: AGENT writes files into its workspace until its disk limit takes no more; swells AGENT SIZE: it writes one of SIZE
stuffs() {
  runuser -u "ag-$1" -- sh -c 'cd "$1" && for size in 64M 1M 64K 4K; do while i=$((${i:-0} + 1)) && fallocate -l $size "log.$i"; do :; done; done' sh "$WS/$1" 2> $G/stuffs
  tail -n 1 $G/stuffs; grep -qF 'Disk quota exceeded' $G/stuffs
}
swells() { runuser -u "ag-$1" -- fallocate -l "$2" "$WS/$1/more" 2>&1; }
# looks AGENT: a line for each thing in its workspace, with all that a change of it would change
looks() { find "$WS/$1" -printf '%P %y %m %u %s %i %T@ %l\n' | LC_ALL=C sort; }
# within SECONDS CMD...: until CMD succeeds
within() { left=$(($1 * 5)); shift; until "$@"; do left=$((left-1)); [ $left -gt 0 ] || return 1; sleep 0.2; done; }
# mainpid: rootd's process; restarted PID: it is another one than PID, and answers; holdsopen PID PATTERN SIZE: PID has a file open whose path
# matches PATTERN, of SIZE bytes or more; lets PID PATTERN: it has none
mainpid() { systemctl show -p MainPID --value agentbox-rootd.service; }
restarted() { [ "$(mainpid)" != 0 ] && [ "$(mainpid)" != "$1" ] && $B agent list > /dev/null 2>&1; }
holdsopen() { f=$(find "/proc/$1/fd" -lname "$2" 2>/dev/null | head -n 1); [ -n "$f" ] && [ "$(stat -L -c %s "$f" 2>/dev/null || echo 0)" -ge "$3" ]; }
lets() { ! holdsopen "$1" "$2" 0; }
# cnsetup: cn.gate.test answers $CN for this boot (gate-dns, which relays the rest to slirp's DNS), a NAT rule sends
# agentbox-proxy's https connections to it on to the Mac's stub at 10.0.2.2:$UP, which only this allow_private4 tuple
# admits, and cn.gate.test:443 is on common.list: a CONNECT there gets its tunnel, and taints its task
cnsetup() {
  PU=$(id -u agentbox-proxy) && systemctl stop wg-dns.service 2>/dev/null; systemctl reset-failed wg-dns.service 2>/dev/null
  systemd-run -q --unit=wg-dns $G/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a cn.gate.test=$CN &&
    mkdir -p /run/systemd/resolved.conf.d && printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-workspace-gate.conf &&
    systemctl restart systemd-resolved.service && sleep 2 || return 1
  nft delete table ip wg 2>/dev/null
  printf 'table ip wg {\n  chain out {\n    type nat hook output priority -100;\n    meta skuid %s ip daddr %s tcp dport 443 counter dnat to 10.0.2.2:%s\n  }\n}\n' \
    "$PU" $CN "$UP" | nft -f - &&
    python3 -c "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('insert or ignore into set_elements values (?, ?, NULL)', ('allow_private4', sys.argv[2])); c.commit()" \
      $DB "$PU . 10.0.2.2 . $UP" && $B egress refill >/dev/null && install -d -m 0755 $M/control/egress &&
    { grep -qx cn.gate.test:443 $M/control/egress/common.list 2>/dev/null || echo cn.gate.test:443 >> $M/control/egress/common.list; } &&
    resolvectl query -4 cn.gate.test | grep -qF $CN
}
# setup: rootd starts tasks with no launch, so it gives no agent the task image that the box builds, and with the snapshot hook while $HOLD
# exists; agentboxd runs tasks as sh
setup() {
  mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_NO_IMAGE_BUILD=1 AGENTBOX_TEST_SNAPSHOT_HOLD=%s\n' $HOLD > $RS/agentbox-rootd.service.d/50-workspace.conf &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-workspace.conf &&
    rm -f $HOLD && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service &&
    systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service
}
