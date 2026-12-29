#!/bin/sh
# The box half of hack/pending-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit B=/var/lib/agentbox/current/bin/agentbox GIT=/var/lib/agentbox/git
G=/run/pg HOLD=/run/agentbox-claim-hold REPO=/var/lib/agentbox/git/pa/app.git
# git as root on the service's repo, which is agentbox-git's
git() { command git -c safe.directory='*' "$@"; }
# rpush REFSPEC...: root's push from $G/w into pa's repo app; the repo is root's for the push, since git drops -c
# safe.directory for the receive-pack it runs there, then agentbox-git's again
rpush() { { [ ! -d $REPO ] || chown -R root:root $REPO; } && git -C $G/w push -q -f $REPO "$@"; r=$?; chown -R agentbox-git:agentbox-git $GIT/pa; return $r; }
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
# row ID: the row's state, reason, signer, approved_at and signature as one line, and the nonces its P's nonce is in
row() { sq "select state||' '||coalesce(reason,'-')||' '||coalesce(signer,'-')||' '||coalesce(approved_at,'-')||' '||coalesce(sig,'-')||
  ' nonces '||(select count(*) from used_nonces where nonce=json_extract(p.op,'\$.nonce')) from pending p where id=?" "$1"; }
state() { sq 'select state from pending where id=?' "$1"; }
h() { sq 'select h from pending where id=?' "$1"; }
# intents ID: the INTENT records the audit chain holds for op ID
intents() { python3 - "$AU" "$1" <<'PY'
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
# waits ID STATE: until the row is in STATE, at most 60 s
waits() { i=0; while [ "$(state "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done; }
# logged TEXT: rootd's journal of this boot has a line holding TEXT, within 30 s
logged() { i=0; until journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qF -- "$1"; do i=$((i+1)); [ $i -lt 150 ] || return 1; sleep 0.2; done; }
held() { logged "pending $1: the runner holds before its claim"; }
approvers() { sq 'select count(*) from approvers where name=?' "$1"; }
tip() { git -C $REPO rev-parse "$1"; }
# setup: rootd starts tasks with no launch and holds each claim while $HOLD exists, agentboxd runs tasks as sh, and
# agent pa has a local repo app: main at m0, agent/pa/f at f1 (one commit on m0) and agent/pa/m at m1 (another),
# their OIDs in $G
setup() {
  mkdir -p /run/systemd/system/agentbox-rootd.service.d /run/systemd/system/agentboxd.service.d &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_CLAIM_HOLD=%s\n' $HOLD > /run/systemd/system/agentbox-rootd.service.d/50-pending.conf &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-pending.conf &&
    rm -f $HOLD && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service || return 1
  $B agent list | grep -q '"name":"pa"' || $B agent add --name pa || return 1
  # line.py SOCK LINE: LINE on one connection to SOCK; the reply line
  cat > $G/line.py <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(60)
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
  w=$G/w
  rm -rf $w && mkdir -p $GIT/pa && { [ -f $REPO/HEAD ] || git init -q --bare -b main $REPO; } && git init -q -b main $w &&
    git -C $w config user.email g@g.example && git -C $w config user.name g &&
    echo base > $w/a && git -C $w add a && git -C $w commit -qm base && git -C $w rev-parse HEAD > $G/m0 &&
    echo f > $w/f && git -C $w add f && git -C $w commit -qm f && git -C $w rev-parse HEAD > $G/f1 &&
    git -C $w checkout -q -b m "$(cat $G/m0)" && echo m > $w/m && git -C $w add m && git -C $w commit -qm m && git -C $w rev-parse HEAD > $G/m1 &&
    rpush "$(cat $G/m0):refs/heads/main" "$(cat $G/f1):refs/heads/agent/pa/f" "$(cat $G/m1):refs/heads/agent/pa/m" && chmod 0700 $GIT/pa
}
# task: a new task of pa's, with no launch; its id
task() { echo "a pending gate task" | $B task new --agent pa --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# merge TASK SRC DST: TASK's repo.merge on its gate socket, as pa's uid; the pending id of its NEEDS_SIGNATURE
merge() {
  runuser -u ag-pa -- python3 $G/line.py "/run/agentbox-gate/t/$1/gate.sock" \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.merge\",\"params\":{\"p\":\"app\",\"srcOid\":\"$2\",\"dstOid\":\"$3\"}}" > $G/merge.out || return 1
  grep -q '"code":"NEEDS_SIGNATURE"' $G/merge.out && grep -o '"id":"pnd_[0-9A-Z]*"' $G/merge.out | head -1 | cut -d'"' -f4
}
# --- recover (#351): the helpers of hack/pending-gate.sh recover, which sets UP (the stub's forwarded port) first ---
TDB=$AU/taint.db WS=/var/lib/agentbox/data/workspaces GG=/run/gg CN=192.88.96.22
# waitsn ID STATE SECONDS: waits with a longer bound, for a reconcile's 30 s second look
waitsn() { i=0; while [ "$(state "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt $(($3 * 5)) ] || return 1; sleep 0.2; done; }
kind() { sq 'select kind from pending where id=?' "$1"; }
reason() { sq 'select coalesce(reason, "-") from pending where id=?' "$1"; }
next() { sq 'select coalesce(next, "") from pending where id=?' "$1"; }
used() { sq 'select asks_used from task_registry where task=?' "$1"; }
rows() { sq 'select count(*) from pending where task=?' "$1"; }
# binds ID SUBJECT: the epoch row ID's P binds SUBJECT at
binds() { sq "select json_extract(op, '\$.taintEpochs.\"' || ? || '\"') from pending where id=?" "$2" "$1"; }
# marked MARKER: the kind free rows whose P names MARKER as its gh.* marker
marked() { sq "select count(*) from pending where kind='free' and json_extract(op, '\$.bound.marker')=?" "$1"; }
# taint SUBJECT: taint.db's tainted flag of SUBJECT
taint() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select tainted from taint where subject=?",(sys.argv[2],)).fetchone(); print(0 if r is None else r[0])' $TDB "$1"; }
wsub() { echo "workspace:$1#$(( $(id -u "ag-$1") - 70000 ))"; }
# outbox TEXT: the alerts that wait in rootd.db's outbox and hold TEXT (ntfy is stopped, so none leaves)
outbox() { sq "select count(*) from alert_outbox where msg like ?" "%$1%"; }
stub() { curl -sf --cacert $GG/ca.pem --resolve "api.github.com:$UP:10.0.2.2" "https://api.github.com:$UP/_gate/$1"; }
posts() { stub state | python3 -c 'import json,sys; print(json.load(sys.stdin)["posts"])'; }
# tnew AGENT: a new task of AGENT's, with no launch; its id
tnew() { echo "a pending gate task" | $B task new --agent "$1" --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# rpc AGENT TASK METHOD PARAMS: one call on TASK's gate socket, as AGENT's uid; the reply line
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}"; }
# pnd FILE: the pending id of the NEEDS_SIGNATURE reply in FILE
pnd() { grep -q '"code":"NEEDS_SIGNATURE"' "$1" && grep -o '"id":"pnd_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
# push AGENT TASK REF OID: TASK's repo.push of OID to AGENT-origin's REF; its pending id, the reply in $G/push.out
push() { rpc "$1" "$2" repo.push "{\"remote\":\"$1-origin\",\"ref\":\"$3\",\"oid\":\"$4\"}" > $G/push.out && pnd $G/push.out; }
# comment TASK BODY: TASK's gh.pr.comment on pull request 1 of gg-origin; its pending id
comment() { rpc gg "$1" gh.pr.comment "{\"remote\":\"gg-origin\",\"number\":1,\"body\":\"$2\"}" > $G/comment.out && pnd $G/comment.out; }
# gcommit AGENT NAME [PARENT]: a new commit in AGENT's local repo app, made by git's plumbing (no hook), on refs/heads/agent/AGENT/NAME
gcommit() { r=$GIT/$1/app.git && o=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir=$r commit-tree "$(git --git-dir=$r mktree </dev/null)" ${3:+-p "$3"} -m "$2") &&
  git --git-dir=$r update-ref "refs/heads/agent/$1/$2" "$o" && chown -R agentbox-git:agentbox-git $r && echo "$o"; }
# fresh NAME: a new commit on m0 in pa's repo app, on refs/heads/agent/pa/NAME, for a merge; its OID
fresh() { w=$G/w && git -C $w checkout -q -B "$1" "$(cat $G/m0)" && echo "$1" > "$w/$1" && git -C $w add "$1" && git -C $w commit -qm "$1" &&
  rpush "HEAD:refs/heads/agent/pa/$1" && git -C $w rev-parse HEAD; }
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
# crash POINT: rootd restarted to die at AGENTBOX_TEST_CRASH POINT, once (its marker in a dir rootd may write); with no
# POINT, restarted with none
CM=/var/lib/agentbox/.pending-gate-crashed
crash() {
  if [ -n "${1:-}" ]; then rm -f "$CM-$1" && printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=%s:%s\n' "$1" "$CM-$1" > /run/systemd/system/agentbox-rootd.service.d/60-crash.conf
  else rm -f /run/systemd/system/agentbox-rootd.service.d/60-crash.conf "$CM"-*; fi
  systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service
}
# crashed POINT: rootd died at POINT and systemd started it again, within 60 s
crashed() { i=0; until [ -e "$CM-$1" ] && systemctl is-active -q agentbox-rootd.service &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qx "AGENTBOX_TEST_CRASH: SIGKILL at $1"; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done; }
# resolved ID OUTCOME: op.resolve's INTENT for row ID with OUTCOME, under an op_ id, and its RESULT executed
resolved() { python3 - "$AU" "$1" "$2" <<'PY'
import glob, json, sys
recs = []
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            recs.append(json.loads(l))
        except ValueError:
            pass
ops = [r["body"]["opId"] for r in recs if r.get("type") == "INTENT" and (r.get("body") or {}).get("name") == "op.resolve" and
       r["body"].get("args") == {"id": sys.argv[2], "outcome": sys.argv[3]} and r["body"]["opId"].startswith("op_")]
res = [r for r in recs if r.get("type") == "RESULT" and (r.get("body") or {}).get("opId") in ops and r["body"].get("status") == "executed"]
print(ops, len(res))
sys.exit(not (len(ops) == 1 and len(res) == 1))
PY
}
# clearrec SUBJECT EPOCH: the records of a signed taint.clear of SUBJECT, tainted at EPOCH, as rootd sends them (#951): the
# INTENT, then its RESULT, executed, one line each. auditd holds no approver's key and takes h, sig and signer by their form,
# so a key made here for this one clear signs a random h. The key is in /run, since a suite calls this on a full disk. Other
# suites take this function out of this file on its own: it uses nothing else of it, and none of its lines starts with a brace.
clearrec() {
  python3 - "$1" "$2" <<'PY'
import hashlib, json, secrets, subprocess, sys, tempfile
subject, epoch = sys.argv[1], int(sys.argv[2])
def new(prefix): return prefix + "_0" + "".join(secrets.choice("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for _ in range(25))
op, h = new("pnd"), secrets.token_hex(32)
with tempfile.TemporaryDirectory(dir="/run") as d:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "clearrec", "-f", d + "/key"], stdin=subprocess.DEVNULL, check=True)
    sig = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", "agentbox-approve-v1", "-f", d + "/key"], input=h, text=True, stdout=subprocess.PIPE, check=True).stdout
bound = {"epoch": epoch, "base": "", "treeDigest": "", "controlPaths": 0, "controlDigest": "", "added": 0, "changed": 0, "deleted": 0, "notShown": 0,
         "gitMoves": 0, "commits": 0, "report": "", "highRisk": 0, "mismatch": 0, "diff": {"sha256": hashlib.sha256(b"").hexdigest(), "len": 0}}
for r in ({"type": "INTENT", "opId": op, "name": "taint.clear", "origin": "admin", "signer": "gate:ssh", "args": {"subject": subject, "contentId": new("snap")},
           "taintEpochs": {subject: epoch}, "h": h, "bound": bound, "sig": {"kind": "ssh", "armored": sig}},
          {"type": "RESULT", "opId": op, "status": "executed"}):
    print(json.dumps(r, separators=(",", ":")))
PY
}
# person WHAT ...: a person's side of an op that waits for a signature, all of it on the box (#967). It is for a stage that fills
# a store, which tests how the op ends there and not the laptop's part. Other suites take it out of this file as they take clearrec.
#   person key           a throwaway approver key in /run, which root adds: from root, an approver counts at once
#   person ask ARGS...   agentbox ARGS as the admin, a taint review or a memory purge: the ids of the rows that now wait
#   person sign ID       the key's signature over row ID's H, given to pending approve as the admin
#   person ends ID       waits for the end of row ID. It succeeds if the row is executed, with one INTENT and one RESULT, both within 60 s
#                        after its approval, and if what it cleared is clean and one epoch up, or the fact that it purged is gone. Its output:
#                        when these two records were made, in ms
person() {
  python3 - "$@" <<'PY'
import glob, json, re, sqlite3, subprocess, sys, time
what, args = sys.argv[1], sys.argv[2:]
top, key = "/var/lib/agentbox", "/run/gate-person"
box, admin = top + "/current/bin/agentbox", ["runuser", "-u", "boxadmin", "--"]
def run(argv, text=""):
    p = subprocess.run(argv, input=text, text=True, stdout=subprocess.PIPE)
    print(" ".join(argv[:12]) + ": exit " + str(p.returncode) + "\n" + p.stdout[-3000:], file=sys.stderr)
    return p.stdout if p.returncode == 0 else sys.exit("person " + what + ": failed")
def row(db, query, *values):
    with sqlite3.connect("file:" + top + "/" + db + "?mode=ro", uri=True) as c:
        return c.execute(query, values).fetchone()
if what == "key":
    run(["sh", "-c", 'rm -f "$1" "$1.pub" && ssh-keygen -q -t ed25519 -N "" -C gate-person -f "$1"', "sh", key])
    added = run([box, "approver", "add", "--name", "person-%d" % time.time(), "--pub", open(key + ".pub").read().strip()])
    sys.exit('"ok":true' not in added)
elif what == "ask":
    # each at the start of a line, where a review's page has no text of a task
    waits = list(dict.fromkeys(re.findall(r"(?m)^(?:pending )?(pnd_[0-9A-Z]{26})\b", run(admin + [box] + args))))
    print("\n".join(waits))
    sys.exit(not waits)
elif what == "sign":
    signed = run(["ssh-keygen", "-q", "-Y", "sign", "-n", "agentbox-approve-v1", "-f", key], row("rootd.db", "select h from pending where id=?", args[0])[0])
    sys.exit(run(admin + [box, "pending", "approve", "--id", args[0]], signed).strip() != '{"ok":true,"state":"approved"}')
until = time.monotonic() + 75
while True:
    state, reason, approved, op = row("rootd.db", "select state, coalesce(reason, ''), approved_at, op from pending where id=?", args[0])
    if state not in ("pending", "approved", "executing") or time.monotonic() > until:
        break
    time.sleep(0.05)
op, recs = json.loads(op), []
for f in sorted(glob.glob(top + "/audit/seg-*.jsonl")):
    for line in open(f, encoding="utf-8", errors="replace"):
        if args[0] in line and line.endswith("}\n"):
            r = json.loads(line)
            if r["type"] in ("INTENT", "RESULT") and r["body"].get("opId") == args[0]:
                recs.append((r["type"], r["body"].get("status", ""), r["ts_wall"]))
ok = state == "executed" and [r[:2] for r in recs] == [("INTENT", ""), ("RESULT", "executed")] and approved <= recs[0][2] <= recs[1][2] <= approved + 60000
says = ["%s %s: %s %s" % (op["name"], args[0], state, reason)] + ["%s %s %d ms after the approval" % (t, s, at - (approved or 0)) for t, s, at in recs]
if op["name"] == "taint.clear":
    subject = op["args"]["subject"]
    now = row("audit/taint.db", "select tainted, epoch from taint where subject=?", subject)
    ok = ok and now == (0, op["taintEpochs"][subject] + 1)
    says.append("%s was bound at epoch %d; now tainted, epoch: %s" % (subject, op["taintEpochs"][subject], now))
elif op["name"] == "memory.purge":
    left = row("memory/memory.db", "select count(*) from facts where id=?", op["args"]["factId"])
    ok = ok and left == (0,)
    says.append("rows of %s: %d" % (op["args"]["factId"], *left))
print("; ".join(says), file=sys.stderr)
print(*(at for _, _, at in recs))
sys.exit(not ok)
PY
}
