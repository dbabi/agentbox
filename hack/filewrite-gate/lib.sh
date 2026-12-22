#!/bin/sh
# The box half of hack/filewrite-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
M=/var/lib/agentbox B=/var/lib/agentbox/current/bin/agentbox DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit
CAS=/var/lib/agentbox/cas G=/run/fw RS=/run/systemd/system
OUT=/var/lib/agentbox/.fw-out # outside every app's store: what a link swapped in points at
CM=/var/lib/agentbox/.fw-crashed # the crash hook's marker, CM-<point>: rootd writes only under ReadWritePaths
PAD=/var/lib/agentbox/.fw-pad.log # rootd's pad log (AGENTBOX_TEST_PAD_LOG): op, code and ms from receipt to send
mkdir -p $G
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None or r[0] is None else r[0])' $DB "$@"; }
# bnd ID KEY: the bound KEY of row ID's P; pl ID KEY: the text KEY its plaintext holds
bnd() { sq "select json_extract(op, '\$.bound.' || ?) from pending where id=?" "$2" "$1"; }
pl() { sq "select json_extract(plaintext, '\$.' || ?) from pending where id=?" "$2" "$1"; }
st() { sq "select state || ' ' || coalesce(reason, '') from pending where id=?" "$1" | sed 's/ $//'; }
# replaced SHA: how many rows bound a file of digest SHA as the one they replace, though cas/files may hold it no more
replaced() { sq "select count(*) from pending where json_extract(op, '\$.bound.previousSha256')=?" "$1"; }
h() { sq 'select h from pending where id=?' "$1"; }
# final ID SECS: row ID leaves pending, approved and executing within SECS seconds; its state and reason
final() { i=0; while case $(st "$1") in pending|approved|executing*) true ;; *) false ;; esac; do i=$((i+1)); [ $i -lt "$2" ] || break; sleep 0.2; done; st "$1"; }
# app AGENT NAME: the M of AGENT's live app NAME; srv AGENT NAME: its store
app() { sq "select m from apps where owner=? and name=? and state!='retired'" "$1" "$2"; }
srv() { echo "/srv/app-$(app "$1" "$2")"; }
# as AGENT NAME CMD...: CMD as the app's own user, in its store, as the app's processes would run it
as() { d=$(srv "$1" "$2"); shift 2; (cd "$d" && runuser -u "app-${d##*-}" -- "$@"); }
# put AGENT NAME REL TEXT [MODE]: REL in the app's store holds TEXT, written as the app
put() { as "$1" "$2" sh -c 'mkdir -p "$(dirname "$1")" && printf %s "$2" > "$1" && chmod "$3" "$1"' sh "$3" "$4" "${5:-0644}"; }
# denyall AGENT: each of AGENT's asks still pending denied, so a check that stopped part way leaves the next one its
# CAS slot (an agent has one ask that binds CAS objects at a time)
denyall() { python3 -c 'import sqlite3,sys; [print(r[0]) for r in sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select id from pending where agent=? and state=?",(sys.argv[2],"pending"))]' $DB "$1" |
  while read -r p; do $B pending deny --id "$p" >/dev/null || return 1; done; }
# temps AGENT NAME: the write temps in the app's store, one a line
temps() { find "$(srv "$1" "$2")" -name '.agentbox-*' 2>/dev/null; }
# line.py SOCK LINE: LINE on one connection to SOCK; the ms the reply took, then the reply line
cat > $G/line.py <<'PY'
import socket, sys, time
c = socket.socket(socket.AF_UNIX)
c.settimeout(120)
c.connect(sys.argv[1])
t = time.monotonic()
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()))
PY
# fake LINE: a fake agentboxd, a line client as uid agentbox on rootd.sock, which only agentboxd speaks (§2.1)
fake() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-rootd/rootd.sock "$1"; }
# epochs TASK: TASK's taint epochs as agentboxd's Cedar context reads them
epochs() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-audit/agentboxd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" |
  python3 -c 'import json, sys; v = json.loads(sys.stdin.read().split(" ", 1)[1])["view"]; print(json.dumps({s["subject"]: s["epoch"] for s in v["subjects"]}, separators=(",", ":")))'; }
pd() { $B policy check | sed -n 's/.*"policyDigest":"\([0-9a-f]\{64\}\)".*/\1/p'; }
# tnew AGENT: a new task of AGENT's, which rootd starts with no launch: its id
tnew() { echo "a file.write gate task" | $B task new --agent "$1" --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# taint TASK: TASK is tainted, a TAINT record sent as rootd sends one
taint() { $B audit send --timeout 20s --socket /run/agentbox-audit/rootd.sock "{\"type\":\"TAINT\",\"subject\":\"task:$1\",\"source\":\"filewrite-gate\"}" >/dev/null; }
# write AGENT TASK PATH CONTENT [OUT]: a fake agentboxd's file.write, Cedar's Run claimed under rootd's own set on the
# task's epochs; the timed reply line in OUT (default $G/rep). PATH and CONTENT are JSON string bodies
write() { o=${5:-$G/rep}; fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$2\",\"agent\":\"$1\",\"args\":{\"path\":\"$3\",\"content\":\"$4\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$(pd)\",\"taintEpochs\":$(epochs "$2")}}" > "$o"; cat "$o"; }
# rpc AGENT TASK METHOD PARAMS: one call on TASK's gate socket, as AGENT's uid, through agentboxd; the timed reply
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}" > $G/rep; cat $G/rep; }
# den FILE KEY: KEY of the reply's denial (a JSON-RPC error's data, or a task.op reply's denial); ms FILE: its time
den() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().split(" ",1)[1]); d=r.get("denial") or ((r.get("error") or {}).get("data")) or {}; v=d.get(sys.argv[2]) if sys.argv[2]!="pointer" else (d.get("subject") or {}).get("pointer"); print("" if v is None else v)' "$1" "$2"; }
code() { den "$1" code; }
ms() { cut -d' ' -f1 "$1"; }
pnd() { [ "$(code "$1")" = NEEDS_SIGNATURE ] && den "$1" id; }
# opid FILE: a reply's run row id, ok true only
opid() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().split(" ",1)[1]); r=r.get("result",r) if "jsonrpc" in r else r; print(r.get("opId","") if r.get("ok") is True or "opId" in r else "")' "$1"; }
# recs ID TYPE: the chain's records of TYPE for op ID
recs() { cat $AU/seg-*.jsonl | grep "\"opId\":\"$1\"" | grep -c "\"type\":\"$2\"" || :; }
# alerted REASON ID: the chain holds an ALERT of REASON that names ID
alerted() { cat $AU/seg-*.jsonl | grep '"type":"ALERT"' | grep "\"reason\":\"$1\"" | grep -q "$2"; }
# say.py SOCK: each line of stdin on one connection, then its reply line; approve FILE is say on approve.sock as
# agentbox-approve, as approvald calls it
cat > $G/say.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect(sys.argv[1])
f = s.makefile("rb")
for a in sys.stdin.read().splitlines():
    s.sendall(a.encode() + b"\n")
    l = f.readline()
    if not l:
        print("closed")
        break
    sys.stdout.write(l.decode())
PY
phone() { setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups python3 $G/say.py /run/agentbox-rootd-approve/approve.sock; }
# tree DIR: each file under DIR with its SHA-256 and each dir, sorted: what no write may change
tree() { find "$1" -mindepth 1 \( -type f -exec sha256sum {} + -o -type d -print -o -type l -print \) 2>/dev/null | LC_ALL=C sort; }
# budget KEY=VALUE...: budgets.toml with just those keys, through budget.set
budget() { for kv; do echo "${kv%%=*} = ${kv#*=}"; done | $B budget set >/dev/null; }
# busy: a SCHED_IDLE loop on each CPU while the floors are timed, as m6-v53 runs (hack/v53-gate/checks.sh): any daemon
# or probe that wakes preempts it at once. A VM CPU that sits idle on a Mac host wakes late, by up to 15 ms, and so
# does every sleep it runs, so without the loops the floors' times would be the host's. idle stops them
busy() { for i in $(seq 1 "$(nproc)"); do (chrt --idle 0 sh -c 'while :; do :; done' &); done; }
idle() { pkill -f '[w]hile :; do :; done' || :; }
busyn() { ps -eo cls=,args= | grep -c '^ *IDL sh -c while :; do :; done'; }

# writer.py SOCK AGENT TASK DIGEST EPOCHS PATH N TAG: N file.write requests of a fake agentboxd on rootd.sock, one
# connection each, each a new content; a JSON summary: the count of each outcome (ok, or code:what), the slowest
# reply in ms, and the content of the last write that ran
cat > $G/writer.py <<'PY'
import json, socket, sys, time
sock, agent, task, digest, epochs, path, n, tag = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], json.loads(sys.argv[5]), sys.argv[6], int(sys.argv[7]), sys.argv[8]
counts, slowest, last = {}, 0, None
for i in range(n):
    content = "%s %d\n" % (tag, i)
    line = json.dumps({"op": "task.op", "name": "file.write", "task": task, "agent": agent, "args": {"path": path, "content": content},
                       "cedar": {"outcome": "run", "cause": "", "denial": None, "policyDigest": digest, "taintEpochs": epochs}})
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(60)
    c.connect(sock)
    t = time.monotonic()
    c.sendall(line.encode() + b"\n")
    b = b""
    while not b.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        b += d
    c.close()
    slowest = max(slowest, (time.monotonic() - t) * 1000)
    r = json.loads(b)
    if r.get("ok") is True:
        k, last = "ok", content
    else:
        d = r.get("denial") or {}
        k = d.get("code", "none") + (":" + d["what"] if d.get("what") else "")
    counts[k] = counts.get(k, 0) + 1
print(json.dumps({"counts": counts, "slowestMs": int(slowest), "last": last}, sort_keys=True))
PY
# racer.py MODE DIR OUT STOP: as the app, swaps names in its store DIR until the file STOP exists: dir (d for a link
# to OUT), link (f for a link to OUT/canary), fifo (f for a FIFO), hardlink (a second name of f), canary (f for a
# second name of DIR/.canary), each back to a dir, or a regular file of one text, after. Half of the time it swaps as
# fast as it can; the other half each name stays up to 1 ms, so many writes pass their re-read and rename over the
# swapped name. lease takes delegations (F_SETDELEG, Linux 6.19) on DIR and f instead, for which another's create or
# rename there waits up to fs.lease-break-time, 45 s. Prints its swaps, or the delegations it got
cat > $G/racer.py <<'PY'
import fcntl, os, random, signal, struct, sys, time
mode, d, out, stop = sys.argv[1:5]
os.chdir(d)
signal.signal(signal.SIGIO, signal.SIG_IGN)  # what the kernel sends the holder when another waits
held = []
def stay():
    if int(time.monotonic() * 10) % 2:
        time.sleep(random.random() / 1000)
def regular():
    stay()
    with open(".r", "w") as f:
        f.write("racer\n")
    os.rename(".r", "f")
def delegation(name):
    fd = os.open(name, os.O_RDONLY)
    try:
        fcntl.fcntl(fd, 1040, struct.pack("=IHH", 0, fcntl.F_RDLCK, 0))
    except OSError:
        os.close(fd)
        return 0
    held.append(fd)
    return 1
i = 0
while not os.path.exists(stop):
    if mode == "lease":
        i += delegation(".") + delegation("f")
        while len(held) > 8:
            os.close(held.pop(0))
        time.sleep(0.001)
        continue
    i += 1
    try:
        if mode == "dir":
            os.rename("d", "d.real")
            os.symlink(out, "d")
            stay()
            os.remove("d")
            os.rename("d.real", "d")
        elif mode == "link":
            os.symlink(os.path.join(out, "canary"), ".l")
            os.rename(".l", "f")
            regular()
        elif mode == "fifo":
            os.mkfifo(".p")
            os.rename(".p", "f")
            regular()
        elif mode == "hardlink":
            os.link("f", "f.second")
            stay()
            os.remove("f.second")
        elif mode == "canary":
            os.link(".canary", ".c")
            os.rename(".c", "f")
            regular()
    except OSError:
        pass
    stay()
print(i)
PY
# plant ROUND: one tainted ask of each of fp1 to fp3, a new task every 10 asks, each write's temp name then planted by
# the app: "AGENT ID H" lines
plant() {
  D=$(pd) && for a in fp1 fp2 fp3; do
    n=$(cat $G/planted.$a.n 2>/dev/null || echo 10)
    if [ "$n" -ge 10 ]; then t=$(tnew $a) && taint "$t" && echo "$t" > $G/planted.$a.task && epochs "$t" > $G/planted.$a.ep && n=0 || return 1; fi
    t=$(cat $G/planted.$a.task) && fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$t\",\"agent\":\"$a\",\"args\":{\"path\":\"/srv/web/f\",\"content\":\"planted $1\\n\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$D\",\"taintEpochs\":$(cat $G/planted.$a.ep)}}" > $G/rep.$a &&
      id=$(pnd $G/rep.$a) && [ -n "$id" ] || { echo "$a: $(cat $G/rep.$a)" >&2; return 1; }
    echo $((n + 1)) > $G/planted.$a.n
    as $a web sh -c 'printf planted > "$1"' sh ".agentbox-$id.tmp" && echo "$a $id $(h "$id")" || return 1
  done
}
# planted AGENT ID SIG...: each ID approved with SIG, base64, as the admin; then each ends failed EFFECT_FAILED after its
# INTENT, its planted temp kept and its target unchanged, and the planted temp goes. Prints what is wrong, if anything
planted() {
  : > $G/planted.round
  while [ $# -ge 3 ]; do
    echo "$3" | base64 -d > $G/$1.sig && $B pending approve --id "$2" < $G/$1.sig >/dev/null || echo "approve $2: refused"
    echo "$1 $2" >> $G/planted.round
    shift 3
  done
  while read -r a id; do
    d=$(srv "$a" web) f=$(final "$id" 150)
    [ "$f" = "failed EFFECT_FAILED" ] && [ "$(cat "$d/.agentbox-$id.tmp")" = planted ] && [ "$(cat "$d/f")" = kept ] && [ "$(recs "$id" INTENT)" = 1 ] &&
      rm -f "$d/.agentbox-$id.tmp" || echo "$a $id: $f, temp $(cat "$d/.agentbox-$id.tmp" 2>&1), target $(cat "$d/f")"
  done < $G/planted.round
  rm -f $G/planted.round
}
