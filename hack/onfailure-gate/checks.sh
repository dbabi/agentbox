#!/bin/sh
# The box half of hack/onfailure-gate.sh, run as root on the VM: `triage` runs the onfailure checks (#755).
# Prints PASS/FAIL lines, then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/ag B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db A=/var/lib/agentbox/audit UJ=/var/lib/agentbox/os/units.json P=agentbox-proxy.service
mkdir -p $G
check() { if (eval "$2") >>$G/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
# line.py SOCK LINE...: each line on its own connection; it prints the ms the reply took, then the reply
cat > $G/line.py <<'PY'
import socket, sys, time
for l in sys.argv[2:]:
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(60)
    c.connect(sys.argv[1])
    t = time.monotonic()
    c.sendall(l.encode() + b"\n")
    b = b""
    while not b.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        b += d
    print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()), flush=True)
    c.close()
PY
# jx PATH < FILE: the value at PATH (a.b.c) of each "ms reply" line, "" when absent
cat > $G/jx.py <<'PY'
import json, sys
for l in sys.stdin:
    try:
        v = json.loads(l.strip().partition(" ")[2])
    except ValueError:
        print("")
        continue
    for k in sys.argv[1].split("."):
        v = v.get(k) if isinstance(v, dict) else None
    print("" if v is None else v if isinstance(v, str) else json.dumps(v, sort_keys=True, separators=(",", ":")))
PY
jx() { python3 $G/jx.py "$1"; }
code() { jx error.data.code < "$1"; }
# rpc AGENT TASK METHOD PARAMS: one JSON-RPC line on the task's gate socket, as the agent's uid
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}"; }
# comment AGENT TASK N: gh.pr.comment on PR N of the agent's remote, which always asks
comment() { rpc "$1" "$2" gh.pr.comment "{\"remote\":\"$1-origin\",\"number\":$3,\"body\":\"a comment on $3\"}"; }
# ualerts UNIT: the ALERT unit_failed records of UNIT in the audit chain, as unit/result lines
cat > $G/ualerts.py <<'PY'
import glob, json, sys
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") == "ALERT" and b.get("reason") == "unit_failed" and b.get("unit") == sys.argv[2]:
            print(json.dumps(b, sort_keys=True, separators=(",", ":")))
PY
ualerts() { python3 $G/ualerts.py $A "$1"; }
# recs.py: the audit chain's records, one JSON object a line, a line that isn't JSON (a torn tail) skipped
cat > $G/recs.py <<'PY'
import glob, json
def recs(a):
    for f in sorted(glob.glob(a + "/seg-*.jsonl")):
        for l in open(f, encoding="utf-8", errors="replace"):
            try:
                yield json.loads(l)
            except ValueError:
                pass
PY
nalerts() { ualerts "$1" | wc -l | tr -d ' '; }
# ntfy UNIT: the unit's alerts waiting in rootd.db's outbox (ntfy is stopped, so none leaves)
ntfy() { sq "select count(*) from alert_outbox where title='agentbox: unit' and msg like ?" "$1 %"; }
daemons() { sq "select count(*) from task_registry where origin='daemon'"; }
# kill_unit UNIT: start it if it isn't running (the proxy starts at a task's first register), SIGKILL its main process,
# then wait until systemd restarted it (its NRestarts grew, active again). The manual start counts no restart.
kill_unit() {
  systemctl is-active -q "$1" || systemctl start "$1" || return 1
  n=$(systemctl show -p NRestarts --value "$1") pid=$(systemctl show -p MainPID --value "$1")
  [ "${pid:-0}" -gt 1 ] && kill -KILL "$pid" || return 1
  i=0
  until [ "$(systemctl show -p NRestarts --value "$1")" -gt "$n" ] && systemctl is-active -q "$1"; do
    i=$((i+1)); [ $i -lt 60 ] || return 1; sleep 1
  done
}
# health: one run of the health check now; the timer's own runs go on
health() { systemctl start agentbox-health.service; }
# triage UNIT [OLD]: the task of UNIT's newest started triage row but OLD, once agentboxd started it (up to 30 s). rootd
# sets started_at as it registers the task, before its TAINT and launch step, so this waits for agentboxd's log of the
# start's reply too: a check that reads the task's start, its gate socket or rootd's launch step must not race them.
triage() {
  i=0
  until t=$(sq "select task from onfailure_queue where unit=? and started_at is not null and task != ? order by id desc limit 1" "$1" "${2:-}") &&
    [ -n "$t" ] && journalctl -b -u agentboxd -o cat --no-pager | grep -q "task $t (agent .*) started"; do
    i=$((i+1)); [ $i -lt 60 ] || return 1; sleep 0.5
  done
  echo "$t"
}
# fixed.txt: the triage prompt's fixed text, byte for byte (TestOnfailureGatePrompt holds it to onfailure.Prompt's)
cat > $G/fixed.txt <<'FIXED'
An agentbox unit failed or restarted, and you are its triage task. Work out the likely cause from the record below and what you can read, then report what you found and what a human should do next.

The record is agentbox's own, made from systemd's state of the unit: its name (app:<name> for one of your apps), systemd's result (restart when systemd restarted the unit), the exit status, the signal, when the unit last became active and inactive, in microseconds since the Unix epoch, and how many times systemd restarted it. It holds no log text. This task started tainted, so every operation but reads and safe ones waits for a human's signature.

FIXED

case ${1:-} in
triage)
# --- the box: tasks with no launch, ntfy stopped so every alert waits in the outbox, one agent tr and its remote ---
mkdir -p $RS/agentbox-rootd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-onfailure.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
systemctl stop ntfy.service
systemctl --failed --no-legend --plain >> $G/check.log # for the log: a unit failed before this block shows here
check "an agent tr" '$B agent list | grep -q "\"name\":\"tr\"" || $B agent add --name tr'
python3 - $DB <<'PY'
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
d.execute("insert or replace into remotes values('tr-origin', 'app', 'tr', 'https://github.com/acme/app', 'R_kgDOTriage', 'private', ?)", (int(time.time() * 1000),))
d.commit()
PY
check "budgets: ask.daemon_per_day = 1, the rest at their defaults" 'printf "ask.daemon_per_day = 1\n" | $B budget set | grep -q "\"ok\":true"'
check "agentbox status: onfailure agent none" '$B status > $G/st0; cat $G/st0; grep -A1 "^onfailure$" $G/st0 | grep -qx "  agent: none"'
health # the failures before this block, sent once
python3 -c 'import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); d.execute("delete from onfailure_units"); d.commit()' $DB # each unit's alert hour starts now
A0=$(nalerts $P) N0=$(ntfy $P)

# --- issues-92: no agent named ---
check "kill $P: systemd restarts it" 'kill_unit $P'
health
check "issues-92: with no agent named, the health run gives one ALERT unit_failed, result restart" '
  ualerts $P | tail -1 > $G/a1; cat $G/a1; [ "$(nalerts $P)" = $((A0+1)) ] && grep -q "\"result\":\"restart\"" $G/a1'
check "  ... one ntfy alert, and no triage row or daemon task" '[ "$(ntfy $P)" = $((N0+1)) ] && [ "$(sq "select count(*) from onfailure_queue")" = 0 ] && [ "$(daemons)" = 0 ]'
check "  ... units.json, root 0600, holds the restart count systemd has" '
  [ "$(stat -c %a:%U $UJ)" = 600:root ] && python3 -c "import json, sys; u = json.load(open(sys.argv[1]))[\"units\"][sys.argv[2]]; sys.exit(u[\"restarts\"] != int(sys.argv[3]))" \
    $UJ $P "$(systemctl show -p NRestarts --value $P)"'

# --- llm-decide-53: after onfailure set ---
check "onfailure set --agent tr names it, and warns that its workspace turns tainted" '
  $B onfailure set --agent tr > $G/set 2> $G/set.err; cat $G/set $G/set.err; grep -q "\"agent\":\"tr\"" $G/set && grep -q "turns tainted" $G/set.err'
check "  ... agentbox status shows it" '$B status > $G/st1; grep -A2 "^onfailure$" $G/st1 > $G/st1o; cat $G/st1o; grep -qx "  agent: tr" $G/st1o && grep -qx "  cli: claude" $G/st1o'
check "  ... audited: onfailure.set's INTENT naming tr, and its RESULT executed" 'PYTHONPATH=$G python3 - $A <<"PY"
import sys
from recs import recs
recs = list(recs(sys.argv[1]))
ops = [r["body"]["opId"] for r in recs if r.get("type") == "INTENT" and r["body"].get("name") == "onfailure.set" and r["body"].get("args") == {"agent": "tr"}]
print("intents", ops)
assert len(ops) == 1 and any(r.get("type") == "RESULT" and r["body"].get("opId") == ops[0] and r["body"].get("status") == "executed" for r in recs)
PY'
kill_unit $P
health
T1=$(triage $P)
check "llm-decide-53: the next kill starts one daemon task of tr" '[ -n "$T1" ] && [ "$(daemons)" = 1 ] && [ "$(sq "select agent from task_registry where task=?" "$T1")" = tr ]'
check "  ... whose prompt is exactly the fixed text and the struct" '
  rpc tr "$T1" task.fetch "{}" > $G/fetch; sq "select struct from onfailure_queue where task=?" "$T1" > $G/struct
  python3 - $G/fetch $G/fixed.txt $G/struct $P <<"PY"
import json, sys
rep = json.loads(open(sys.argv[1]).read().partition(" ")[2])["result"]
fixed, st = open(sys.argv[2]).read(), open(sys.argv[3]).read().rstrip("\n")
s = json.loads(st)
print(rep["prompt"])
assert rep["prompt"] == fixed + st, "the prompt is not the fixed text and the struct"
assert rep["cli"] == "claude" and s["unit"] == sys.argv[4] and s["result"] == "restart" and s["timestamps"]["restarts"] >= 2
assert st == json.dumps(s, sort_keys=True, separators=(",", ":")), "the struct is not in its JCS form"
PY'

# --- code-81, llm-decide-52, llm-decide-54 ---
check "code-81: the triage task has origin daemon and asks_budget 1" '[ "$(sq "select origin || asks_budget from task_registry where task=?" "$T1")" = daemon1 ]'
check "llm-decide-52: the task's TAINT record, source origin:daemon, written before rootd's launch step, and its start says tainted" '
  journalctl -b -u agentboxd -o cat --no-pager | grep -q "task $T1 (agent tr, claude) started, tainted true" &&
  journalctl -b -u agentbox-rootd -o json --no-pager > $G/rootd.json && PYTHONPATH=$G python3 - $A "$T1" $G/rootd.json <<"PY"
import json, sys
from recs import recs
a, t, j = sys.argv[1:]
launch = [int(r["__REALTIME_TIMESTAMP"]) for r in map(json.loads, open(j)) if "task %s (agent tr): AGENTBOX_TEST_NO_LAUNCH" % t in str(r.get("MESSAGE"))]
taint = [r["ts_wall"] * 1000 for r in recs(a) if r.get("type") == "TAINT" and r.get("body") == {"source": "origin:daemon", "subject": "task:" + t}]
print("taint", taint, "launch step", launch)
assert len(taint) == 1 and len(launch) == 1 and taint[0] <= launch[0]
PY'
A2=$(nalerts $P)
kill_unit $P
health
check "llm-decide-54: a second kill while it runs: one more ALERT, no row, no task, no alert in the hour" '
  sleep 3; [ "$(nalerts $P)" = $((A2+1)) ] && [ "$(daemons)" = 1 ] && [ "$(ntfy $P)" = $((N0+1)) ] &&
  [ "$(sq "select count(*) from onfailure_queue where task is null")" = 0 ]'

# --- llm-decide-55: the triage task's asks ---
comment tr "$T1" 1 > $G/ask1
comment tr "$T1" 2 > $G/ask2
check "llm-decide-55: the triage task's first ask waits for a signature, reason tainted" 'cat $G/ask1; [ "$(code $G/ask1)" = NEEDS_SIGNATURE ] && [ "$(jx error.data.reason < $G/ask1)" = tainted ]'
check "  ... its second ask gets ASK_CAP{task_budget}" 'cat $G/ask2; [ "$(code $G/ask2)" = ASK_CAP ] && [ "$(jx error.data.what < $G/ask2)" = task_budget ]'
$B task stop --task "$T1" > /dev/null
kill_unit $P
health
T2=$(triage $P "$T1")
comment tr "$T2" 3 > $G/ask3
check "  ... past ask.daemon_per_day (1), a new triage task's first ask gets BUSY" 'cat $G/ask3; [ -n "$T2" ] && [ "$T2" != "$T1" ] && [ "$(code $G/ask3)" = BUSY ]'

# --- off ---
check "onfailure set --off: status shows agent none" '$B onfailure set --off > /dev/null && $B status | grep -A1 "^onfailure$" | grep -qx "  agent: none"'
$B task stop --task "$T2" > /dev/null
kill_unit $P
health
check "  ... the next kill is only an ALERT: no row, no task" 'sleep 3; [ "$(daemons)" = 2 ] && [ "$(sq "select count(*) from onfailure_queue where task is null")" = 0 ]'

# --- units.json with rootd stopped: auditd, which needs no rootd to start, is the unit killed ---
U=agentbox-auditd.service
SOCKS=$(cd /var/lib/agentbox/current/systemd && ls agentbox-rootd*.socket) # by name: a glob matches only units systemd holds loaded
systemctl list-units --plain --no-legend --state=active "user@7*.service" agentbox-agent-stub.service | cut -d" " -f1 > $G/deps
cp $UJ $G/uj.before
A3=$(nalerts $U)
check "with rootd and its sockets stopped, a kill of $U and a health run leave units.json as it was" '
  [ -n "$SOCKS" ] && systemctl stop $SOCKS agentbox-rootd.service && kill_unit $U && health && cmp $UJ $G/uj.before'
# shellcheck disable=SC2086 # one socket name a word
systemctl start $SOCKS agentbox-rootd.service
# shellcheck disable=SC2046 # one unit name a line
systemctl start $(cat $G/deps)
health
check "  ... with rootd back, the next run sends it, one ALERT, and moves units.json on" '! cmp -s $UJ $G/uj.before && [ "$(nalerts $U)" = $((A3+1)) ]'

# --- the end ---
rm -f $RS/agentbox-rootd.service.d/50-onfailure.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl start ntfy.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;
*) echo "unknown stage ${1:-} (triage)" >&2; exit 2 ;;
esac
echo "fails=$fails"
