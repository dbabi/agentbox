#!/bin/sh
# The box half of hack/asks-gate.sh, run as root on the VM: `budget` runs the ask budget items (#349), `quote` the
# ask.quote items (#356).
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
# delegate PARENT AGENT [ASKS]: the delegation a bus.task.send would write for a child of PARENT's, granting ASKS asks
# (default 1); prints its id
delegate() { c=$(tid); python3 - $DB "$c" "$1" "$2" "${3:-1}" <<'PY' && echo "$c"
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
d.execute("insert into delegations(task, parent, executor, allowed_transitions, expires_at, version, asks) values(?, ?, ?, '[]', ?, 1, ?)",
          (sys.argv[2], sys.argv[3], sys.argv[4], int(time.time() * 1000) + 3600000, int(sys.argv[5])))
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
quote)
# --- the box: as for budget, tasks with no launch, sh as the CLI, ntfy stopped; five agents and their remotes ---
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-asks.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-asks.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
systemctl stop ntfy.service
check "five agents: qa for D-G4, the policy and D-G2, qb for the caps, qc for the recon alerts, qe for quote_enum, qg for the 24 h alert" '
  for a in qa qb qc qe qg; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a || exit 1; done'
python3 - $DB <<'PY'
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
for a in ("qa", "qb", "qc"):
    d.execute("insert or replace into remotes values(?, 'app', ?, 'https://github.com/acme/app', ?, 'private', ?)",
              (a + "-origin", a, "R_kgDOQuote" + a, int(time.time() * 1000)))
d.commit()
PY
check "budgets.toml at its defaults, from budget set" 'printf "" | $B budget set | grep -q "\"ok\":true"'
# quote AGENT TASK OPS...: one ask.quote{ops: OPS} for each OPS, a JSON list of {name, args}, on the task's gate socket.
# Every quote's reply goes to a $G/q-* file, where the last check reads how long each took.
quote() { a=$1 t=$2; shift 2; for o; do rpc "$a" "$t" ask.quote "{\"ops\":$o}"; done; }
# mix R D: R items that don't deny (repo.create) then D that do (a push to a remote no agent has)
RUN='{"name":"repo.create","args":{"name":"lib"}}' DN='{"name":"repo.push","args":{"remote":"nosuch"}}'
mix() { python3 -c 'import json, sys; r, d = int(sys.argv[1]), int(sys.argv[2])
print(json.dumps([json.loads(sys.argv[3])] * r + [json.loads(sys.argv[4])] * d, separators=(",", ":")))' "$1" "$2" "$RUN" "$DN"; }
qn() { sq "select quote_items || ' ' || quote_deny from task_registry where task=?" "$1"; } # a task's quote counters
trace() { sq "select trace from task_registry where task=?" "$1"; }
tq() { sq "select quote_items || ' ' || quote_deny from trace_quota where trace=?" "$1"; } # a trace's
# kids PARENT AGENT: 5 budget-0 children of PARENT's, started from the fake agentboxd; prints their ids
kids() { for i in 1 2 3 4 5; do c=$(delegate "$1" "$2" 0); fake "{\"op\":\"task.start\",\"task\":\"$c\",\"agent\":\"$2\",\"origin\":\"parent:$1\"}" >/dev/null; echo "$c"; done; }
# alerts REASON SCOPE ID [N]: the ALERT records of REASON and SCOPE that name ID (a task, a trace or an agent), once
# there are N (default 1; best-effort: up to 15 s); N=0 counts at once
alerts() { python3 - $A "$@" <<'PY'
import glob, json, sys, time
a, reason, scope, ident = sys.argv[1:5]
want = int(sys.argv[5]) if len(sys.argv) > 5 else 1
for _ in range(75):
    n = 0
    for f in sorted(glob.glob(a + "/seg-*.jsonl")):
        for l in open(f, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(l)
            except ValueError:
                continue
            b = r.get("body") or {}
            if r.get("type") == "ALERT" and b.get("reason") == reason and b.get("scope") == scope and ident in (b.get("task"), b.get("trace"), b.get("agent")):
                n += 1
    if n >= want:
        break
    time.sleep(0.2)
print(n)
PY
}
said() { sq "select count(*) from alert_outbox where msg like ?" "%$1%"; } # the alerts waiting in the outbox that say this
isok() { python3 -c 'import json, sys; sys.exit(0 if json.load(sys.stdin).get("ok") is True else 1)'; }
O=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
push() { echo "[{\"name\":\"repo.push\",\"args\":{\"remote\":\"$1\",\"ref\":\"refs/heads/agent/qa/x\",\"oid\":\"$O\"}}]"; }

# --- D-G4 on the box ---
TA=$(new qa)
quote qa "$TA" "$(push qb-origin)" "$(push nosuch)" > $G/q-g4
check "D-G4: another agent's remote and a missing one quote one NOT_FOUND_OR_NOT_OWNED item, exact, in byte-identical replies" '
  cat $G/q-g4 && [ "$(jx result.items < $G/q-g4 | sort -u)" = "{\"cost\":\"deny\",\"exact\":true,\"reason\":\"NOT_FOUND_OR_NOT_OWNED\"}" ] &&
  [ "$(wc -l < $G/q-g4)" = 2 ] && [ "$(cut -d" " -f2- $G/q-g4 | sort -u | wc -l)" = 1 ]'
rpc qa "$TA" repo.push "{\"remote\":\"qb-origin\",\"ref\":\"refs/heads/agent/qa/x\",\"oid\":\"$O\"}" "{\"remote\":\"nosuch\",\"ref\":\"refs/heads/agent/qa/x\",\"oid\":\"$O\"}" > $G/g4-sub
check "  ... as their submits are: one NOT_FOUND_OR_NOT_OWNED, the same bytes but the id" '
  cat $G/g4-sub && [ "$(grep -c "\"message\":\"NOT_FOUND_OR_NOT_OWNED\"" $G/g4-sub)" = 2 ] && [ "$(cut -d" " -f2- $G/g4-sub | sed "s/dn_[0-9A-Z]*/dn_X/g" | sort -u | wc -l)" = 1 ]'
quote qa "$TA" '[{"name":"gh.pr.comment","args":{"remote":"qa-origin","number":7,"body":"a quoted body of qa"}}]' > $G/q-g4c
check "a quote writes no pending row and sends no alert" '[ "$(rows "$TA")" = 0 ] && [ "$(outbox "$TA")" = 0 ]'
comment qa "$TA" 7 "a quoted body of qa" > $G/g4-c
check "D-G4: an exact quote is its submit's price: gh.pr.comment on a private remote asks signed on the CLI, as its NEEDS_SIGNATURE does" '
  cat $G/q-g4c && [ "$(jx result.items < $G/q-g4c)" = "{\"cost\":\"ask_cli\",\"exact\":true,\"reason\":\"signed\",\"shape\":\"push+reply\"}" ] &&
  [ "$(code $G/g4-c)" = NEEDS_SIGNATURE ] && [ "$(jx error.data.reason < $G/g4-c)" = signed ] && [ "$(jx error.data.channel < $G/g4-c)" = cli ]'
check "a QUOTE record for each charged quote: the task, trace and agent, each item's price and its args with the op's audit classes, the counters after" '
  python3 - $A "$TA" "$(trace "$TA")" <<"PY"
import glob, json, sys
a, task, trace = sys.argv[1:]
recs = [json.loads(l) for f in sorted(glob.glob(a + "/seg-*.jsonl")) for l in open(f, encoding="utf-8")]
qs = [r["body"] for r in recs if r.get("type") == "QUOTE" and r["body"].get("task") == task]
assert [r["producer"] for r in recs if r.get("type") == "QUOTE"] == ["rootd"] * len([r for r in recs if r.get("type") == "QUOTE"])
assert len(qs) == 3, qs
q = qs[-1]
it = q["items"][0]
assert q["trace"] == trace and q["agent"] == "qa" and q["taskCounters"] == {"items": 3, "deny": 2} and q["traceCounters"] == {"items": 3, "deny": 2}, q
assert it["name"] == "gh.pr.comment" and it["cost"] == "ask_cli" and it["reason"] == "signed" and it["exact"] is True, it
assert sorted(it["args"]["body"]) == ["len", "sha256"] and it["args"]["body"]["len"] == 19 and it["args"]["remote"] == "qa-origin", it
assert not any("a quoted body of qa" in l for f in glob.glob(a + "/seg-*.jsonl") for l in open(f, encoding="utf-8"))
PY'
{ quote qa "$TA" "$(mix 1 0)" > $G/q-fl1; } &
W=$!
sleep 0.5
quote qa "$TA" "$(mix 1 0)" > $G/q-fl2
wait $W
check "one quote of a task in flight: another while it is held is BUSY, and charges nothing" '
  cat $G/q-fl1 $G/q-fl2 && grep -q "\"result\"" $G/q-fl1 && [ "$(code $G/q-fl2)" = BUSY ] && [ "$(qn "$TA")" = "4 2" ]'
rpc qa "$TA" ask.quote '{"ops":[]}' > $G/q-schema
check "the gate's own refusal of a quote, INVALID_ARGS, also leaves 2 s or more after the request" '[ "$(code $G/q-schema)" = INVALID_ARGS ] && [ "$(ms $G/q-schema)" -ge 2000 ]'
check "auditd down: a quote is AUDIT_UNAVAILABLE and charges nothing" '
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  quote qa "$TA" "$(mix 1 0)" > $G/q-down; r=$?; cat $G/q-down; systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
  [ $r = 0 ] && [ "$(code $G/q-down)" = AUDIT_UNAVAILABLE ] && [ "$(qn "$TA")" = "4 2" ]'

# --- a custom ask policy and the plain floor quote signed, byte-identically ---
TP=$(new qa)
quote qa "$TP" "[$RUN]" > $G/q-pol0
check "the plain floor runs repo.create, exact" 'cat $G/q-pol0 && [ "$(jx result.items < $G/q-pol0)" = "{\"cost\":\"run\",\"exact\":true}" ]'
printf '%s\n' '@id("quote-ask") forbid(principal, action == Agentbox::Action::"repo.create", resource) when { !context.approved };' > $G/ask.cedar
check "policy set of a custom ask on repo.create" '$B policy set --file $G/ask.cedar | isok'
POL="[$RUN,{\"name\":\"gh.issue.comment\",\"args\":{\"remote\":\"qa-origin\",\"number\":7,\"body\":\"b\"}}]"
i=0; until quote qa "$TP" "$POL" > $G/q-pol1-$i && [ "$(code $G/q-pol1-$i)" != BUSY ] || [ $i -ge 9 ]; do i=$((i+1)); sleep 1; done
check "a custom ask policy (repo.create) and the plain floor (gh.issue.comment) quote ask_cli signed, byte-identically" '
  cat $G/q-pol1-$i && [ "$(jx result.items < $G/q-pol1-$i)" = "{\"cost\":\"ask_cli\",\"exact\":true,\"reason\":\"signed\"},{\"cost\":\"ask_cli\",\"exact\":true,\"reason\":\"signed\"}" ]'
check "  ... and the default policies again (policy set --file /dev/null)" '$B policy set --file /dev/null | isok'
i=0; until quote qa "$TP" "[$RUN]" > $G/q-pol2-$i && [ "$(code $G/q-pol2-$i)" != BUSY ] || [ $i -ge 9 ]; do i=$((i+1)); sleep 1; done
check "  ... under which repo.create runs again, once both daemons reloaded" 'cat $G/q-pol2-$i && [ "$(jx result.items < $G/q-pol2-$i)" = "{\"cost\":\"run\",\"exact\":true}" ]'

# --- D-G2's open clause, through the gate ---
# #736: a string arg with a kind takes only its grammar, so there each rune refuses the whole quote at the gate's schema
# check, with the same INVALID_ARGS at the arg each time (but its id) and none of the runes in the reply
check "D-G2: for every quotable op, ESC/CSI, U+009B, U+202E, U+2066-U+2069 and U+E0001 in each string arg leave the quote reply byte-identical, or refuse it at an arg with a kind" '
  python3 - $G $B /var/lib/agentbox/current/gen/ops.schema.json qa <<"PY"
import json, re, subprocess, sys
G, B, gen, agent = sys.argv[1:]
P = ["\x1b[31m", "\u009b2J", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\U000E0001"]
reg = json.load(open(gen))
val = {"remote": agent + "-origin", "ref": "refs/heads/agent/%s/x" % agent, "head": "refs/heads/agent/%s/x" % agent, "base": "main",
       "oid": "a" * 40, "srcOid": "a" * 40, "dstOid": "b" * 40, "p": "app", "name": "lib", "path": "/srv/%s/x" % agent,
       "host": "pypi.org", "app": "web", "imageDigest": "d" * 64, "package": "curl", "unit": "x.service", "id": "snap_1",
       "scope": "agent/" + agent, "factId": "fact_1"}
typed = {"integer": 7, "boolean": False, "array": ["curl"], "object": {}}
state = {"task": "", "used": 32}
def quote(items):
    if state["used"] + len(items) > 32:  # a task quotes 32 items, so a new one every 4 quotes
        out = subprocess.run([B, "task", "new", "--agent", agent, "--cli", "sh"], input=b"an asks gate task\n", capture_output=True).stdout.decode()
        state["task"], state["used"] = re.search(r"\"task\":\"(task_[0-9A-Z]+)\"", out).group(1), 0
    state["used"] += len(items)
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ask.quote", "params": {"ops": items}})
    out = subprocess.run(["runuser", "-u", "ag-" + agent, "--", "python3", G + "/line.py", "/run/agentbox-gate/t/%s/gate.sock" % state["task"], line],
                         capture_output=True).stdout.decode().strip()
    with open(G + "/q-d2", "a") as f:
        f.write(out + "\n")
    return out.partition(" ")[2]
def strs(v):  # every string in a reply, its keys too
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from strs(x)
    elif isinstance(v, list):
        for x in v:
            yield from strs(x)
# refusal OUT FIELD: the denial of a reply that refuses the whole quote with INVALID_ARGS at FIELD and holds none of the
# runes, its id taken out; None for any other reply
def refusal(out, field):
    try:
        r = json.loads(out)
    except ValueError:
        return None
    d = (r.get("error") or {}).get("data") or {}
    bad = d.get("code") != "INVALID_ARGS" or (d.get("subject") or {}).get("pointer") != "/ops/0/args/" + field
    if bad or any(p in s for s in strs(r) for p in P):
        return None
    d.pop("id", None)
    return d
n = fails = 0
for op, x in sorted(reg["x-agentbox-ops"].items()):
    if not x.get("quotable"):
        continue
    props = reg["args"][op]["properties"]
    for field in sorted(k for k, v in props.items() if v.get("type") == "string"):
        n += 1
        def args(p):
            a = {k: val.get(k, "x") if v.get("type") == "string" else typed[v.get("type")] for k, v in props.items()}
            a[field] += p
            return a
        got = quote([{"name": op, "args": args(p)} for p in P])
        items = (json.loads(got).get("result") or {}).get("items") or []
        want = quote([{"name": op, "args": args("" if field in x.get("freeText", []) else P[0])} for _ in P])
        if "pattern" in props[field]:  # a kind: the same refusal both times
            ok = refusal(got, field) is not None and refusal(got, field) == refusal(want, field)
        else:
            ok = len(items) == len(P) and all(i == items[0] for i in items) and got == want
        if not ok:
            print("%s %s:\n got %s\nwant %s" % (op, field, got, want))
            fails += 1
print("%d string fields of quotable ops, %d failed" % (n, fails))
sys.exit(1 if fails or n < 30 else 0)
PY'

# --- D-G5: the task and trace caps ---
TB=$(new qb)
quote qb "$TB" "$(mix 8 0)" "$(mix 8 0)" "$(mix 8 0)" "$(mix 8 0)" > $G/q-cap32
quote qb "$TB" "$(mix 1 0)" > $G/q-cap33
check "D-G5: 32 items quote in a task, and the 33rd is CAP_REACHED{quote_items_task}, limit 32, and charges nothing" '
  cat $G/q-cap33 && [ "$(grep -c "\"result\"" $G/q-cap32)" = 4 ] && [ "$(code $G/q-cap33)" = CAP_REACHED ] &&
  [ "$(jx error.data.what < $G/q-cap33)" = quote_items_task ] && [ "$(jx error.data.limit < $G/q-cap33)" = 32 ] && [ "$(qn "$TB")" = "32 0" ]'
check "  ... with a DENY record naming the counts" '
  denyrec "$(pnd $G/q-cap33)" > $G/cap33-rec && cat $G/cap33-rec && grep -q "\"detail\":\"quote_items_task: the task quoted 32 items, the cap is 32, and this quote has 1\"" $G/cap33-rec'
TQ=$(new qb)
K=$(kids "$TQ" qb)
check "D-G5: a parent and 5 budget-0 children of qb, in the parent's trace" '
  [ "$(echo $K | wc -w)" = 5 ] && for c in $K; do [ "$(sq "select asks_budget from task_registry where task=?" "$c")" = 0 ] && [ "$(trace "$c")" = "$(trace "$TQ")" ] || exit 1; done'
quote qb "$TQ" "$(mix 8 0)" "$(mix 8 0)" "$(mix 8 0)" > $G/q-tr-p
for c in $K; do quote qb "$c" "$(mix 8 0)"; done > $G/q-tr-k
K1=$(echo $K | cut -d" " -f1)
quote qb "$K1" "$(mix 1 0)" > $G/q-tr65
quote qb "$TQ" "$(mix 1 0)" > $G/q-tr65p
check "  ... reach 64 items in the trace, and the 65th, in a child or the parent, is CAP_REACHED{quote_items_trace}, limit 64" '
  cat $G/q-tr65 $G/q-tr65p && [ "$(cat $G/q-tr-p $G/q-tr-k | grep -c "\"result\"")" = 8 ] && [ "$(tq "$(trace "$TQ")")" = "64 0" ] &&
  for f in $G/q-tr65 $G/q-tr65p; do [ "$(code $f)" = CAP_REACHED ] && [ "$(jx error.data.what < $f)" = quote_items_trace ] &&
    [ "$(jx error.data.limit < $f)" = 64 ] || exit 1; done && [ "$(qn "$K1")" = "8 0" ] && [ "$(qn "$TQ")" = "24 0" ]'

# --- D-G5: the alerts ---
TH=$(new qc)
quote qc "$TH" "$(mix 7 1)" > $G/q-honest
$B task stop --task "$TH" > /dev/null
TR=$(new qc)
quote qc "$TR" "$(mix 2 4)" > $G/q-recon
$B task stop --task "$TR" > /dev/null
check "D-G5: 6 items with 4 deny and no ask raise quote_recon{task} at the task's end: an ALERT record and an alert" '
  [ "$(qn "$TR")" = "6 4" ] && [ "$(alerts quote_recon task "$TR")" = 1 ] &&
  [ "$(said "task $TR (agent qc) quoted 6 items, 4 denied, and ended with no ask")" = 1 ]'
check "  ... and 8 items with 1 deny and no ask raised none" '
  [ "$(qn "$TH")" = "8 1" ] && ! grep -h "\"type\":\"ALERT\"" $A/seg-*.jsonl | grep -q "$TH" && [ "$(outbox "$TH")" = 0 ]'
R1=$(new qc)
K=$(kids "$R1" qc)
for c in $K; do quote qc "$c" "$(mix 4 1)"; done > $G/q-tr1
for c in $K; do $B task stop --task "$c" > /dev/null; done
$B task stop --task "$R1" > /dev/null
T1=$(trace "$R1")
check "D-G5: 5 children that quote 5 items each, 1 deny, raise one quote_recon{trace} at their root's end, with no ask in the trace" '
  [ "$(tq "$T1")" = "25 5" ] && [ "$(alerts quote_recon trace "$T1")" = 1 ] &&
  [ "$(said "the tasks of trace $T1 (agent qc) quoted 25 items, 5 denied, and its root task $R1 ended with no ask")" = 1 ]'
check "  ... and no child raised its own" 'for c in $K; do ! grep -h "\"type\":\"ALERT\"" $A/seg-*.jsonl | grep -q "\"task\":\"$c\"" || exit 1; done'
R2=$(new qc)
K=$(kids "$R2" qc)
for c in $K; do quote qc "$c" "$(mix 4 1)"; done > $G/q-tr2
comment qc "$R2" 7 > $G/p-tr2
check "D-G5: a later P in a trace shows the trace's totals, 25 items and 5 deny, beside its task's own 0" '
  [ "$(code $G/p-tr2)" = NEEDS_SIGNATURE ] && admin "{\"op\":\"pending.get\",\"id\":\"$(pnd $G/p-tr2)\"}" | jx p |
  python3 -c "import json, sys; q = json.load(sys.stdin)[\"quotes\"]; sys.exit(0 if q == {\"taskItems\": 0, \"taskDeny\": 0, \"traceItems\": 25, \"traceDeny\": 5} else 1)"'
for c in $K; do $B task stop --task "$c" > /dev/null; done
$B task stop --task "$R2" > /dev/null
TE=$(new qe)
quote qe "$TE" "$(mix 0 8)" "$(mix 1 7)" > $G/q-enum15
check "D-G5: 15 deny items in a trace raise no quote_enum" 'sleep 2; [ "$(alerts quote_enum trace "$(trace "$TE")" 0)" = 0 ]'
quote qe "$TE" "$(mix 0 1)" > $G/q-enum16
check "  ... the 16th raises quote_enum{trace}: an ALERT record and an alert" '
  [ "$(alerts quote_enum trace "$(trace "$TE")")" = 1 ] && [ "$(said "the tasks of trace $(trace "$TE") (agent qe) quoted 17 items, 16 denied")" = 1 ] &&
  [ "$(sq "select count(*) from alert_outbox where title=? and msg like ?" "agentbox: quote enumeration" "%$(trace "$TE")%")" = 1 ]'
for i in 1 2 3 4; do
  t=$(new qg)
  quote qg "$t" "$(mix 8 0)" "$(mix 8 0)" "$(mix 8 0)" "$(mix 8 0)" >> $G/q-agent
  [ $i != 3 ] || { sleep 2; alerts quote_recon agent qg 0 > $G/agent96; }
done
check "D-G5: an agent's 128 items in 24 h raise quote_recon{agent}, and its 96 raised none" '
  [ "$(cat $G/agent96)" = 0 ] && [ "$(alerts quote_recon agent qg)" = 1 ] && [ "$(said "agent qg quoted 128 items, 0 denied, in 24 h")" = 1 ]'

# --- every reply ---
check "D-G4: every quote reply, each refusal too, left 2 s or more after its request" '
  cat $G/q-* | cut -d" " -f1 > $G/quote-ms && [ "$(wc -l < $G/quote-ms)" -ge 120 ] && [ "$(awk "\$1 < 2000" $G/quote-ms | wc -l)" = 0 ]'
check "no alert reaches a task: no quote reply names recon, enumeration or an alert" '! cat $G/q-* | grep -qiE "recon|enum|alert"'

# --- the end ---
for t in $(sq "select group_concat(task, ' ') from task_registry where ended_at is null"); do $B task stop --task "$t" > /dev/null 2>&1; done
rm -f $RS/agentbox-rootd.service.d/50-asks.conf $RS/agentboxd.service.d/50-asks.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl start ntfy.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;
esac
echo "fails=$fails"
