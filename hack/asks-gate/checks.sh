#!/bin/sh
# The box half of hack/asks-gate.sh, run as root on the VM: `budget` runs the ask budget items (#349).
# Prints PASS/FAIL lines, then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/ag B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db A=/var/lib/agentbox/audit BT=/var/lib/agentbox/control/budgets.toml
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
# jx PATH < FILE: the value at PATH (a.b.c) of each "ms reply" line: a list joined with commas, an object as compact
# JSON with sorted keys, true or false, and "" when absent
cat > $G/jx.py <<'PY'
import json, sys
def show(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, separators=(",", ":"))
    return "" if v is None else str(v)
for l in sys.stdin:
    try:
        v = json.loads(l.strip().partition(" ")[2])
    except ValueError:
        print("")
        continue
    for k in sys.argv[1].split("."):
        v = v.get(k) if isinstance(v, dict) else None
    print(",".join(show(x) for x in v) if isinstance(v, list) else show(v))
PY
jx() { python3 $G/jx.py "$1"; }
ms() { cut -d" " -f1 "$1"; }
tid() { python3 -c 'import random; a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; print("task_" + random.choice("01234567") + "".join(random.choice(a) for _ in range(25)))'; }
fake() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-rootd/rootd.sock "$@"; }
admin() { python3 $G/line.py /run/agentbox-rootd/rootd-admin.sock "$@"; } # rootd-admin.sock lines as root: the raw replies
# rpc AGENT TASK METHOD PARAMS...: one JSON-RPC line per PARAMS on the task's gate socket, as the agent's uid
rpc() { a=$1 t=$2 m=$3; shift 3; for p; do printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}\n' "$m" "$p"; done |
  { set --; while IFS= read -r l; do set -- "$@" "$l"; done; runuser -u ag-$a -- python3 $G/line.py /run/agentbox-gate/t/$t/gate.sock "$@"; }; }
# comment AGENT TASK N [BODY]: gh.pr.comment on PR N of the agent's remote, which always asks
comment() { rpc "$1" "$2" gh.pr.comment "{\"remote\":\"$1-origin\",\"number\":$3,\"body\":\"${4:-a comment on $3}\"}"; }
code() { jx error.data.code < "$1"; }
pnd() { jx error.data.id < "$1"; }
# new AGENT [FLAGS...]: an admin task of AGENT's, started with no launch; prints its id
new() { a=$1; shift; echo "an asks gate task" | $B task new --agent "$a" --cli sh "$@" | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# start AGENT ORIGIN: a task.start from the fake agentboxd; prints the new task's id once rootd started it
start() { t=$(tid); fake "{\"op\":\"task.start\",\"task\":\"$t\",\"agent\":\"$1\",\"origin\":\"$2\"}" | grep -q '"ok":true' && echo "$t"; }
# delegate PARENT AGENT: the delegation a bus.task.send would write for a child of PARENT's, granting 1 ask; prints its id
delegate() { c=$(tid); python3 - $DB "$c" "$1" "$2" <<'PY' && echo "$c"
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
d.execute("insert into delegations(task, parent, executor, allowed_transitions, expires_at, version, asks) values(?, ?, ?, '[]', ?, 1, 1)",
          (sys.argv[2], sys.argv[3], sys.argv[4], int(time.time() * 1000) + 3600000))
d.commit()
PY
}
# outbox TASK: the alerts waiting in rootd.db's outbox that name TASK (ntfy is stopped, so none leaves)
outbox() { sq "select count(*) from alert_outbox where msg like ?" "%$1%"; }
rows() { sq "select count(*) from pending where task=?" "$1"; }
# denyrec ID: the DENY record with id ID, as compact JSON, once the coalescer sent it (best-effort: up to 15 s)
denyrec() { python3 - $A "$1" <<'PY'
import glob, json, sys, time
a, want = sys.argv[1:]
for _ in range(75):
    for f in sorted(glob.glob(a + "/seg-*.jsonl")):
        for l in open(f, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("type") == "DENY" and (r.get("body") or {}).get("id") == want:
                print(json.dumps(r["body"], sort_keys=True, separators=(",", ":")))
                sys.exit(0)
    time.sleep(0.2)
sys.exit(1)
PY
}
# backdate WHERE ARGS...: the pending rows where matches, created and expiring D ms earlier (D is $1)
backdate() { python3 -c 'import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); n = int(sys.argv[2]); d.execute("update pending set created_at=created_at-?, expires_at=expires_at-? where " + sys.argv[3], [n, n] + sys.argv[4:]); d.commit()' $DB "$@"; }

case ${1:-} in
budget)
# --- the box: tasks with no launch, sh as the CLI, ntfy stopped, three agents and their remotes ---
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-asks.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-asks.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
systemctl stop ntfy.service
check "three agents: aa for PLAN-G9 and ask.status, ad for the daemon pool, ac for the other caps" '
  for a in aa ad ac; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a || exit 1; done'
python3 - $DB <<'PY'
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
for a in ("aa", "ad", "ac"):
    d.execute("insert or replace into remotes values(?, 'app', ?, 'https://github.com/acme/app', 'R_kgDOAsksGate', 'private', ?)",
              (a + "-origin", a, int(time.time() * 1000)))
d.commit()
PY
check "budgets.toml at its defaults, from budget set" 'printf "" | $B budget set | grep -q "\"ok\":true"'

# --- PLAN-G9 ---
T1=$(new aa --asks 4)
check "PLAN-G9: task new --asks 4 starts a task of aa's with a budget of 4" '[ -n "$T1" ] && [ "$(sq "select asks_budget from task_registry where task=?" "$T1")" = 4 ]'
for n in 1 2 3; do comment aa "$T1" $n > $G/g9-$n; done
P1=$(pnd $G/g9-1) P2=$(pnd $G/g9-2) P3=$(pnd $G/g9-3)
check "  ... 3 asks: NEEDS_SIGNATURE, each its own pending row and alert" '
  for n in 1 2 3; do [ "$(code $G/g9-$n)" = NEEDS_SIGNATURE ] || exit 1; done && [ "$(rows "$T1")" = 3 ] && [ "$(outbox "$T1")" = 3 ] &&
  [ "$P1" != "$P2" ] && [ "$P2" != "$P3" ] && [ "$(sq "select count(*) from pending where id in (?,?,?)" "$P1" "$P2" "$P3")" = 3 ]'
comment aa "$T1" 4 > $G/g9-4
check "PLAN-G9: the 4th open ask is ASK_CAP{task_open} listing the 3 open ids, with no row, no alert and a DENY record" '
  cat $G/g9-4 && [ "$(code $G/g9-4)" = ASK_CAP ] && [ "$(jx error.data.what < $G/g9-4)" = task_open ] &&
  [ "$(jx error.data.open < $G/g9-4 | tr , "\n" | sort)" = "$(printf "%s\n" "$P1" "$P2" "$P3" | sort)" ] &&
  [ "$(rows "$T1")" = 3 ] && [ "$(outbox "$T1")" = 3 ] &&
  denyrec "$(pnd $G/g9-4)" > $G/g9-rec && cat $G/g9-rec && grep -q "\"code\":\"ASK_CAP\"" $G/g9-rec && grep -q "\"what\":\"task_open\"" $G/g9-rec &&
  grep -q "\"task\":\"$T1\"" $G/g9-rec && grep -q "\"detail\":\"task_open: 3 open asks of 3\"" $G/g9-rec'
check "  ... each NEEDS_SIGNATURE has its own DENY record, under its pending id" 'for p in "$P1" "$P2" "$P3"; do denyrec "$p" | grep -q NEEDS_SIGNATURE || exit 1; done'

# --- ask.status ---
rpc aa "$T1" ask.status '{}' > $G/st0
check "ask.status: the task's budget view, rootd's taint view of a clean task, and its open ids" '
  cat $G/st0 && [ "$(jx result.asks < $G/st0)" = "{\"granted\":0,\"left\":0,\"max\":4,\"open\":3,\"openBatch\":0,\"used\":3}" ] &&
  [ "$(jx result.taint < $G/st0)" = "{\"tainted\":false,\"workspaceBound\":false}" ] &&
  [ "$(jx result.open < $G/st0 | tr , "\n" | sort)" = "$(printf "%s\n" "$P1" "$P2" "$P3" | sort)" ]'
rpc aa "$T1" ask.status "{\"id\":\"$P1\"}" > $G/st1
check "  ... with an id, the row: its op, state, channel and expiry" '
  [ "$(jx result.ask.id < $G/st1)" = "$P1" ] && [ "$(jx result.ask.op < $G/st1)" = gh.pr.comment ] && [ "$(jx result.ask.state < $G/st1)" = pending ] &&
  [ "$(jx result.ask.channel < $G/st1)" = cli ] && [ "$(jx result.ask.expiresAt < $G/st1)" = "$(sq "select expires_at from pending where id=?" "$P1")" ]'
T2=$(new aa --asks 1)
comment aa "$T2" 9 > $G/t2
Q=$(pnd $G/t2)
rpc aa "$T1" ask.status "{\"id\":\"$Q\"}" "{\"id\":\"pnd_01M9000000000000000000000Z\"}" > $G/miss
check "  ... another task's id and a missing one: one NOT_FOUND_OR_NOT_OWNED, the same bytes but the id, 200 ms or more after the request" '
  cat $G/miss && [ "$(grep -c "\"message\":\"NOT_FOUND_OR_NOT_OWNED\"" $G/miss)" = 2 ] &&
  [ "$(cut -d" " -f2- $G/miss | sed "s/dn_[0-9A-Z]*/dn_X/g" | sort -u | wc -l)" = 1 ] && [ "$(cut -d" " -f1 $G/miss | awk "\$1 < 200" | wc -l)" = 0 ]'
{ rpc aa "$T1" ask.status "{\"id\":\"$P1\",\"waitMs\":20000}" > $G/w1; } &
W=$!
sleep 3
$B pending deny --id "$P1" > $G/deny1
wait $W
check "  ... a wait returns once a human denies its row, with the row denied, ASK_DENIED" '
  cat $G/w1 && [ "$(ms $G/w1)" -lt 10000 ] && [ "$(jx result.ask.state < $G/w1)" = denied ] && [ "$(jx result.ask.code < $G/w1)" = ASK_DENIED ]'
{ rpc aa "$T1" ask.status "{\"id\":\"$P2\",\"waitMs\":20000}" > $G/w2; } &
W=$!
sleep 3
rpc aa "$T1" ask.status "{\"id\":\"$P2\",\"waitMs\":2000}" > $G/w3
wait $W
check "  ... a second wait releases the first, which answers the open row as it is; the second waits its 2 s" '
  cat $G/w2 $G/w3 && [ "$(ms $G/w2)" -lt 8000 ] && [ "$(jx result.ask.state < $G/w2)" = pending ] && [ "$(ms $G/w3)" -ge 2000 ]'
sleep 1
rpc aa "$T1" ask.status '{}' '{}' > $G/sp
check "  ... one task's calls start 1 s apart" 'cat $G/sp && [ "$(tail -1 $G/sp | cut -d" " -f1)" -ge 800 ]'
check "  ... no INTENT, RESULT or DENY record names ask.status" '! grep -hs "\"ask.status\"" $A/seg-*.jsonl | grep -qE "\"type\":\"(INTENT|RESULT|DENY)\""'

# --- resubmit, deny-final, related, expiry ---
comment aa "$T1" 2 > $G/re2
check "a resubmission of an open ask is that ask, with no new row" '[ "$(code $G/re2)" = NEEDS_SIGNATURE ] && [ "$(pnd $G/re2)" = "$P2" ] && [ "$(rows "$T1")" = 3 ]'
comment aa "$T1" 1 > $G/re1
check "a denied key stays denied in the task: ASK_DENIED with the denied row's id" '
  [ "$(code $G/re1)" = ASK_DENIED ] && [ "$(jx error.data.pending < $G/re1)" = "$P1" ] && [ "$(rows "$T1")" = 3 ]'
comment aa "$T1" 1 "another body for the same PR" > $G/re1b
P4=$(pnd $G/re1b)
check "  ... a new body for the same PR asks again, and pending.get flags it related, not an ask for another PR" '
  [ "$(code $G/re1b)" = NEEDS_SIGNATURE ] && [ "$(admin "{\"op\":\"pending.get\",\"id\":\"$P4\"}" | jx related)" = true ] &&
  [ "$(admin "{\"op\":\"pending.get\",\"id\":\"$P3\"}" | jx related)" = false ]'
backdate 960000 "id=?" "$P2"
rpc aa "$T1" ask.status "{\"id\":\"$P2\"}" > $G/ex
check "an ask past its window is expired, ASK_EXPIRED, in ask.status at once, and no longer open" '
  cat $G/ex && [ "$(jx result.ask.state < $G/ex)" = expired ] && [ "$(jx result.ask.code < $G/ex)" = ASK_EXPIRED ] &&
  ! jx result.open < $G/ex | grep -q "$P2" && [ "$(jx result.asks.open < $G/ex)" = 2 ]'
check "  ... and the 30 s timer moves it: expired, ASK_EXPIRED, its text gone" '
  i=0; until [ "$(sq "select state || reason || (plaintext is null) from pending where id=?" "$P2")" = expiredASK_EXPIRED1 ]; do
    i=$((i+1)); [ $i -lt 45 ] || exit 1; sleep 1; done'

# --- budget set --task ---
check "budget set --task: below what the task used (4) is refused, and changes nothing" '
  ! $B budget set --task "$T1" --asks 3 && [ "$(sq "select asks_budget from task_registry where task=?" "$T1")" = 4 ]'
comment aa "$T1" 5 > $G/b5
check "  ... the task's budget is spent: ASK_CAP{task_budget}" '[ "$(code $G/b5)" = ASK_CAP ] && [ "$(jx error.data.what < $G/b5)" = task_budget ]'
check "  ... --asks 6 raises it, between an INTENT and a RESULT, and ask.status shows it" '
  $B budget set --task "$T1" --asks 6 && grep -h "\"name\":\"budget.set\"" $A/seg-*.jsonl | grep -q "\"args\":{\"asks\":6,\"task\":\"$T1\"}" &&
  rpc aa "$T1" ask.status "{}" > $G/b6 && [ "$(jx result.asks.max < $G/b6)" = 6 ]'
comment aa "$T1" 5 > $G/b7
check "  ... and the task asks again" '[ "$(code $G/b7)" = NEEDS_SIGNATURE ]'

# --- auditd down ---
check "auditd down: ask.status still answers, tainted, with no workspace bound" '
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  rpc aa "$T1" ask.status "{}" > $G/down; r=$?; cat $G/down; systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
  [ $r = 0 ] && [ "$(jx result.taint < $G/down)" = "{\"tainted\":true,\"workspaceBound\":false}" ]'

# --- D-G9: the daemon pool ---
check "D-G9: budget set ask.daemon_per_day = 5" 'printf "ask.daemon_per_day = 5\n" | $B budget set | grep -q "\"ok\":true"'
D=""
for i in 1 2 3 4 5 6; do d=$(start ad daemon); D="$D $d"; comment ad "$d" $i > $G/d$i; done
D1=$(echo $D | cut -d" " -f1) D6=$(echo $D | cut -d" " -f6)
check "  ... 5 daemon tasks (budget 1 each) ask: NEEDS_SIGNATURE, reason tainted" '
  [ "$(echo $D | wc -w)" = 6 ] && for i in 1 2 3 4 5; do [ "$(code $G/d$i)" = NEEDS_SIGNATURE ] && [ "$(jx error.data.reason < $G/d$i)" = tainted ] || exit 1; done &&
  [ "$(sq "select asks_budget from task_registry where task=?" "$D1")" = 1 ]'
check "D-G9: the 6th daemon ask is BUSY, with no row, no alert and a DENY record naming the pool" '
  cat $G/d6 && [ "$(code $G/d6)" = BUSY ] && [ "$(rows "$D6")" = 0 ] && [ "$(outbox "$D6")" = 0 ] &&
  denyrec "$(pnd $G/d6)" > $G/d6-rec && cat $G/d6-rec && grep -q "\"detail\":\"daemon_pool: 5 asks of daemon-origin tasks in 24 h" $G/d6-rec'
TA=$(new ad)
comment ad "$TA" 10 > $G/da
CA=$(delegate "$TA" ad)
fake "{\"op\":\"task.start\",\"task\":\"$CA\",\"agent\":\"ad\",\"origin\":\"parent:$TA\"}" > /dev/null
comment ad "$CA" 11 > $G/dc
CD=$(delegate "$D1" ad)
fake "{\"op\":\"task.start\",\"task\":\"$CD\",\"agent\":\"ad\",\"origin\":\"parent:$D1\"}" > /dev/null
comment ad "$CD" 12 > $G/dd
check "  ... an admin task, its child and a parent-origin child of a daemon task still ask" '
  [ "$(code $G/da)" = NEEDS_SIGNATURE ] && [ "$(code $G/dc)" = NEEDS_SIGNATURE ] && [ "$(code $G/dd)" = NEEDS_SIGNATURE ] &&
  [ "$(sq "select origin from task_registry where task=?" "$CD")" = "parent:$D1" ]'
for d in $D; do backdate 86460000 "task=?" "$d"; done
D7=$(start ad daemon)
comment ad "$D7" 13 > $G/d7
check "  ... with the pool's asks backdated past 24 h, a new daemon task asks" '[ "$(code $G/d7)" = NEEDS_SIGNATURE ]'

# --- the other caps, for agent ac ---
TB=$(new ac --asks 1)
comment ac "$TB" 1 > $G/c1
comment ac "$TB" 2 > $G/c2
check "ASK_CAP{task_budget}: a task of budget 1 asks once, then is refused, with no row and a DENY record naming the cap" '
  [ "$(code $G/c1)" = NEEDS_SIGNATURE ] && [ "$(code $G/c2)" = ASK_CAP ] && [ "$(jx error.data.what < $G/c2)" = task_budget ] && [ "$(rows "$TB")" = 1 ] &&
  denyrec "$(pnd $G/c2)" | grep -q "\"detail\":\"task_budget: 1 used and 0 granted of the task.s 1\""'
TC=$(new ac --asks 3)
printf "ask.agent_24h = 1\n" | $B budget set > /dev/null
comment ac "$TC" 3 > $G/c3
check "ASK_CAP{agent_24h}: ac's 2nd ask in 24 h with a cap of 1, resetsAt on a 15 min mark, no row, a DENY record naming the cap" '
  cat $G/c3 && [ "$(jx error.data.what < $G/c3)" = agent_24h ] && r=$(jx error.data.resetsAt < $G/c3) && [ $((r % 900000)) = 0 ] && [ "$(rows "$TC")" = 0 ] &&
  denyrec "$(pnd $G/c3)" | grep -q "\"detail\":\"agent_24h: agent ac has 1 in 24 h, the cap is 1\""'
printf "ask.agent_ops_24h = 1\n" | $B budget set > /dev/null
comment ac "$TC" 3 > $G/c4
check "ASK_CAP{agent_ops_24h}: with ops capped at 1 and asks at 20, the same, for reviewed ops" '
  cat $G/c4 && [ "$(jx error.data.what < $G/c4)" = agent_ops_24h ] && [ -n "$(jx error.data.resetsAt < $G/c4)" ] && [ "$(rows "$TC")" = 0 ] &&
  denyrec "$(pnd $G/c4)" | grep -q "agent_ops_24h: agent ac has 1 in 24 h, the cap is 1"'
printf "ask.per_task = eleven\n" > $BT
comment ac "$TC" 4 > $G/c5
check "a budgets.toml that doesn't parse: task new is refused, and a new ask is BUSY, its DENY record naming the file" '
  ! echo x | $B task new --agent ac --cli sh > $G/c5-new && grep -q "\"reason\":\"budgets\"" $G/c5-new &&
  [ "$(code $G/c5)" = BUSY ] && [ "$(rows "$TC")" = 0 ] && denyrec "$(pnd $G/c5)" | grep -q "budgets.toml does not parse"'
printf "" | $B budget set > /dev/null
comment ac "$TC" 4 > $G/c6
check "  ... budget set back to the defaults: the task asks again" '[ "$(code $G/c6)" = NEEDS_SIGNATURE ]'

# --- the end ---
for t in "$T1" "$T2" $D "$D7" "$TA" "$CA" "$CD" "$TB" "$TC"; do $B task stop --task "$t" > /dev/null 2>&1; done
rm -f $RS/agentbox-rootd.service.d/50-asks.conf $RS/agentboxd.service.d/50-asks.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl start ntfy.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;
esac
echo "fails=$fails"
