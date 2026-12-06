#!/bin/sh
# The box half of hack/pending-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit B=/var/lib/agentbox/current/bin/agentbox GIT=/var/lib/agentbox/git
G=/run/pg HOLD=/run/agentbox-claim-hold REPO=/var/lib/agentbox/git/pa/app.git
# git as root on the service's repo, which is agentbox-git's
git() { command git -c safe.directory='*' "$@"; }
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
    git -C $w push -q -f $REPO "$(cat $G/m0):refs/heads/main" "$(cat $G/f1):refs/heads/agent/pa/f" "$(cat $G/m1):refs/heads/agent/pa/m" &&
    chown -R agentbox-git:agentbox-git $GIT/pa && chmod 0700 $GIT/pa
}
# task: a new task of pa's, with no launch; its id
task() { echo "a pending gate task" | $B task new --agent pa --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# merge TASK SRC DST: TASK's repo.merge on its gate socket, as pa's uid; the pending id of its NEEDS_SIGNATURE
merge() {
  runuser -u ag-pa -- python3 $G/line.py "/run/agentbox-gate/t/$1/gate.sock" \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.merge\",\"params\":{\"p\":\"app\",\"srcOid\":\"$2\",\"dstOid\":\"$3\"}}" > $G/merge.out || return 1
  grep -q '"code":"NEEDS_SIGNATURE"' $G/merge.out && grep -o '"id":"pnd_[0-9A-Z]*"' $G/merge.out | head -1 | cut -d'"' -f4
}
