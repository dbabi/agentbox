#!/bin/sh
# The box half of hack/egress-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit B=/var/lib/agentbox/current/bin/agentbox
E=/var/lib/agentbox/control/egress WS=/var/lib/agentbox/data/workspaces G=/run/eg
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
state() { sq 'select state from pending where id=?' "$1"; }
reason() { sq 'select coalesce(reason, "-") from pending where id=?' "$1"; }
bound() { sq "select json_extract(op, '\$.bound.' || ?) from pending where id=?" "$2" "$1"; }
# asks HOST: the net.allow_domain rows of HOST, every state
asks() { sq "select count(*) from pending where json_extract(op, '\$.name') = 'net.allow_domain' and json_extract(op, '\$.args.host') = ?" "$1"; }
# waits ID STATE: until the row is in STATE, at most 60 s
waits() { i=0; while [ "$(state "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done; }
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
# intent ID ORIGIN: op ID has one INTENT, with origin ORIGIN and an approver's SSH signature
intent() { python3 - "$AU" "$1" "$2" <<'PY'
import glob, json, sys
b = []
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("type") == "INTENT" and (r.get("body") or {}).get("opId") == sys.argv[2]:
            b.append(r["body"])
print(b)
sys.exit(not (len(b) == 1 and b[0].get("origin") == sys.argv[3] and str(b[0].get("signer", "")).endswith(":ssh")))
PY
}
# adminop NAME ARGS: the audit chain has an INTENT of NAME, origin admin, with ARGS (JSON), and its RESULT executed
adminop() { python3 - "$AU" "$1" "$2" <<'PY'
import glob, json, sys
recs = []
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            recs.append(json.loads(l))
        except ValueError:
            pass
ids = [r["body"]["opId"] for r in recs if r.get("type") == "INTENT" and (r.get("body") or {}).get("name") == sys.argv[2] and
       r["body"].get("origin") == "admin" and r["body"].get("args") == json.loads(sys.argv[3])]
done = [r for r in recs if r.get("type") == "RESULT" and (r.get("body") or {}).get("opId") in ids and r["body"].get("status") == "executed"]
print(ids, len(done))
sys.exit(not (len(ids) >= 1 and len(done) == len(ids)))
PY
}
# listed NAME ENTRY: NAME.list holds ENTRY; lists NAME: its entries, sorted, on one line
listed() { grep -qx "$2" "$E/$1.list" 2>/dev/null; }
lists() { grep -v '^#' "$E/$1.list" 2>/dev/null | sort | tr '\n' ' '; }
# setup: rootd launches no task (each task's gate socket is the gate's to drive), agentboxd takes --cli sh, and agents
# ea and eb exist, with clean workspaces and no list of their own
setup() {
  mkdir -p $G /run/systemd/system/agentbox-rootd.service.d /run/systemd/system/agentboxd.service.d &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > /run/systemd/system/agentbox-rootd.service.d/50-egress.conf &&
    printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-egress.conf &&
    systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service || return 1
  for a in ea eb; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a >/dev/null || return 1; done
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
}
# tnew AGENT [FLAG...]: a new task of AGENT's, with no launch; its id, and task new's reply in $G/new.out
tnew() { a=$1; shift; echo "an egress gate task" | $B task new --agent "$a" --cli sh --asks 10 "$@" > $G/new.out; r=$?
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new.out; return $r; }
# rpc AGENT TASK METHOD PARAMS: one call on TASK's gate socket, as AGENT's uid; the reply line
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}"; }
# allow AGENT TASK HOST PORT REASON: TASK's net.allow_domain, its reply in $G/allow.out
allow() { rpc "$1" "$2" net.allow_domain "{\"host\":\"$3\",\"port\":$4,\"reason\":\"$5\"}" > $G/allow.out; cat $G/allow.out; }
# pnd FILE: the pending id of the NEEDS_SIGNATURE reply in FILE
pnd() { grep -q '"code":"NEEDS_SIGNATURE"' "$1" && grep -o '"id":"pnd_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
# pending FILE: the pending id an egress allow printed
pending() { sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' "$1" | head -1; }
# plant AGENT FILE: a new token of a GitHub token's shape (made here, never committed) in AGENT's workspace at FILE,
# line 2, written as the agent; root keeps it in $G/AGENT.tok (0600) for leaks, and it goes through no argv or output
plant() { umask 077 && t=$(head -c 600 /dev/urandom | tr -dc A-Za-z0-9 | head -c 36) && printf 'ghp_%s\n' "$t" >> $G/"$1".tok &&
  runuser -u "ag-$1" -- mkdir -p "$WS/$1/$(dirname "$2")" && printf 'x\nGH_TOKEN=ghp_%s\n' "$t" | runuser -u "ag-$1" -- tee "$WS/$1/$2" >/dev/null; }
# leaks FILE...: a token kept in FILE is in this boot's journal, the audit chain, rootd.db or FILE's reply
leaks() { t=$1; shift; journalctl -b -o cat | grep -qFf "$t" || grep -rqFf "$t" $AU $DB $DB-wal "$@" 2>/dev/null; }
