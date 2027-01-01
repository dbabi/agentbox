#!/bin/sh
# The box half of hack/denials-gate.sh, run as root on the VM (#355): `honest` runs 30 honest clean tasks, `fake` the
# C-G6 runs against the agentboxd stand-in on each task's gate socket, `records` the rootd-only records, the alert
# with auditd stopped and task show against rootd.db. Each mode sets the box up itself. Prints PASS/FAIL lines, then
# fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/ag B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db A=/var/lib/agentbox/audit WS=/var/lib/agentbox/data/workspaces
AG=dw OID=$(printf '%040d' 0 | tr 0 a)
mkdir -p $G
check() { if (eval "$2") >>$G/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
# recs TYPE TASK [N]: the TYPE records that name TASK in the audit segments, one compact body a line, once there are N
# (default 1; best effort, up to 20 s: rootd sends them from its outbox)
recs() { python3 - $A "$1" "$2" "${3:-1}" <<'PY'
import glob, json, sys, time
a, typ, task, want = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
for _ in range(100):
    out = []
    for f in sorted(glob.glob(a + "/seg-*.jsonl")):
        for l in open(f, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("type") == typ and (r.get("body") or {}).get("task") == task:
                out.append(json.dumps(r["body"], sort_keys=True, separators=(",", ":")))
    if len(out) >= want:
        break
    time.sleep(0.2)
print("\n".join(out))
PY
}
# alerts TASK: the gate mismatch alerts rootd queued for TASK (ntfy is stopped in honest and fake, so none leaves)
alerts() { sq "select count(*) from alert_outbox where title=? and msg=?" "agentbox: gate mismatch, task $1" "Run agentbox task show --task $1 on the box."; }
# show TASK EXPR: task show --json of TASK, and EXPR (python, over v) true of it
show() { $B task show --task "$1" --json > $G/show.json && cat $G/show.json && python3 -c '
import json, sys
v = json.load(open(sys.argv[1]))
w = v.get("witness") or {}
verdicts = [l["verdict"] for l in w.get("lines") or []]
ok = eval(sys.argv[2])
print("check:", sys.argv[2], "->", ok)
sys.exit(0 if ok else 1)' $G/show.json "$2"; }

# --- setup: agents dw and dt (dt's workspace takes (e)'s taint, which outlives the task), their remotes, a forbid on
# gh.pr.create, sh as the CLI, room for 60 asks ---
setup() {
  mkdir -p $RS/agentboxd.service.d
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-denials.conf
  systemctl daemon-reload && systemctl restart agentboxd.service
  printf '%s\n' '@id("gate-no-pr") forbid(principal, action == Agentbox::Action::"gh.pr.create", resource);' > $G/nopr.cedar
  $B policy set --file $G/nopr.cedar >/dev/null
  printf 'ask.agent_24h = 1000\nask.agent_ops_24h = 1000\n' | $B budget set >/dev/null
  PD=$($B policy check | sed -n 's/.*"policyDigest":"\([0-9a-f]\{64\}\)".*/\1/p')
  for a in dw dt; do helpers $a || return 1; done
}
# helpers AGENT: the agent, its remote, and its task's helpers in its workspace: gc OUT LINE... (agentbox gate call;
# output and exit status to OUT) and mcpc.py OUT 'NAME ARGS'... (one tools/call each through agentbox mcp, MCP
# 2026-07-28; each reply to OUT; ARGS, or @FILE that holds them, past the 128 KiB of one argument)
helpers() {
  $B agent list | grep -q "\"name\":\"$1\"" || $B agent add --name $1 >/dev/null || return 1
  python3 - $DB $1 <<'PY'
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
d.execute("insert or replace into remotes values(?, 'app', ?, 'https://github.com/acme/app', 'R_kgDODenials', 'private', ?)",
          (sys.argv[2] + "-origin", sys.argv[2], int(time.time() * 1000)))
d.commit()
PY
  mkdir -p $WS/$1/.gate
  cat > $WS/$1/.gate/gc <<'SH'
#!/bin/sh
o=$1; shift
agentbox gate call --socket /run/agentbox/gate/gate.sock "$@" >> "$o" 2>&1; echo "rc=$?" >> "$o"
SH
  cat > $WS/$1/.gate/mcpc.py <<'PY'
import json, subprocess, sys
out = open(sys.argv[1], "a")
p = subprocess.Popen(["/usr/local/bin/agentbox", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
for i, a in enumerate(sys.argv[2:]):
    name, args = a.split(" ", 1)
    if args.startswith("@"):
        args = open(args[1:]).read()
    req = {"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": {"_meta": meta, "name": name, "arguments": json.loads(args)}}
    p.stdin.write((json.dumps(req) + "\n").encode())
    p.stdin.flush()
    out.write(p.stdout.readline().decode())
p.stdin.close()
p.wait()
PY
  chmod 0755 $WS/$1/.gate $WS/$1/.gate/gc && chmod 0644 $WS/$1/.gate/mcpc.py
  mkdir -p $WS/$1/.out && chown ag-$1:ag-$1 $WS/$1/.out
}
# setup runs in this shell, so PD reaches run()
ready() { setup >> $G/check.log 2>&1; check "setup: agents dw and dt with the box's own task image, their remotes, a forbid on gh.pr.create, sh as the CLI, room for 60 asks" '
  [ -n "$PD" ] && systemctl is-active -q agentboxd.service &&
  for a in dw dt; do i=0; until $B status | grep -q "^  agents: .*\"$a\""; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done; done'; }
ended() { $B task list | python3 -c 'import json,sys; sys.exit(not [t for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1] and t.get("end_reason")])' "$1"; }
# run NAME [STANDIN-ARGS...]: a task of $AG's (dw unless set) whose sh prompt is $G/NAME.sh, run once the marker is
# there; with STANDIN-ARGS, the stand-in takes over its gate socket first. The task's id goes to $G/NAME.id, its
# outputs under $WS/$AG/.out/NAME. Returns once the task's row ended.
run() {
  n=$1; shift
  rm -f $WS/$AG/.standin $WS/$AG/.go
  mkdir -p $WS/$AG/.out/$n && chown ag-$AG:ag-$AG $WS/$AG/.out/$n
  { printf 'while [ ! -e /workspace/.standin ]; do sleep 0.1; done\nG=/workspace/.gate O=/workspace/.out/%s\n' "$n"; cat $G/$n.sh; } > $G/$n.prompt
  chmod 0644 $G/$n.prompt
  $B task new --agent $AG --cli sh --deadline 5m < $G/$n.prompt > $G/$n.new 2>&1 || { cat $G/$n.new; return 1; }
  t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/$n.new)
  echo "$t" > $G/$n.id
  [ -n "$t" ] || { cat $G/$n.new; return 1; }
  if [ $# -gt 0 ]; then
    runuser -u agentbox -- $G/standin -task "$t" -agent $AG -prompt $G/$n.prompt -digest "$PD" "$@" > $G/$n.standin 2> $G/$n.standin.log &
    i=0; until grep -q ready $G/$n.standin; do i=$((i+1)); [ $i -lt 300 ] || { echo "$n: no stand-in"; cat $G/$n.standin.log; return 1; }; sleep 0.1; done
  fi
  touch $WS/$AG/.standin
  i=0; until ended "$t"; do i=$((i+1)); [ $i -lt 1200 ] || { echo "$n: task $t never ended"; return 1; }; sleep 0.1; done
  echo "$n: task $t ended"; cat $G/$n.standin.log 2>/dev/null; return 0
}
out() { cat $WS/$AG/.out/"$1"/* 2>/dev/null; }

case ${1:-} in
honest)
systemctl stop ntfy.service
ready
# every kind of denial an honest task gets: Cedar's (the forbid), the floor's (a ref outside the namespace, twice: the
# second reply carries the first one's id; an ask; another agent's remote; args that fail the schema; a repo.create line
# of 64 KiB and 1 byte, past the gate's cap, #615), the gate's own (an op no agent may call, a read that fails the
# schema, a fact for a project, which goes into quarantine, #34, and a file.write of 600 KiB, past the 512 KiB the gate
# reads of a line, #676), through gate call and agentbox mcp
cat > $G/h.sh <<SH
L=\$(printf '{"jsonrpc":"2.0","id":9,"method":"repo.create","params":{"name":"lib"}%65466s}' '')
\$G/gc \$O/gc '{"jsonrpc":"2.0","id":1,"method":"gh.pr.create","params":{"remote":"$AG-origin","head":"refs/heads/agent/$AG/x","base":"main","title":"t","body":"b"}}' \\
  '{"jsonrpc":"2.0","id":2,"method":"repo.push","params":{"remote":"$AG-origin","ref":"refs/heads/main","oid":"$OID"}}' \\
  '{"jsonrpc":"2.0","id":3,"method":"repo.push","params":{"remote":"$AG-origin","ref":"refs/heads/main","oid":"$OID"}}' \\
  '{"jsonrpc":"2.0","id":4,"method":"gh.pr.comment","params":{"remote":"$AG-origin","number":1,"body":"honest \$(date +%s%N)"}}' \\
  '{"jsonrpc":"2.0","id":5,"method":"gh.pr.comment","params":{"remote":"nope-origin","number":1,"body":"b"}}' \\
  '{"jsonrpc":"2.0","id":6,"method":"repo.create","params":{"name":7}}' \\
  '{"jsonrpc":"2.0","id":7,"method":"agent.add","params":{}}' \\
  '{"jsonrpc":"2.0","id":8,"method":"ask.status","params":{"waitMs":"x"}}' "\$L"
python3 -c 'import json; print(json.dumps({"path": "/srv/$AG/big", "content": "a" * (600 << 10)}))' > /tmp/write.json
python3 \$G/mcpc.py \$O/mcp 'memory.write {"scope":"project/app","title":"t","body":"b"}' \\
  'gh.pr.create {"remote":"$AG-origin","head":"refs/heads/agent/$AG/y","base":"main","title":"t","body":"b"}' 'ask.status {}' 'file.write @/tmp/write.json'
SH
: > $G/honest.ids
for k in $(seq 30); do cp $G/h.sh $G/h$k.sh; run h$k >> $G/check.log 2>&1; cat $G/h$k.id >> $G/honest.ids; done
check "30 honest clean tasks ran and ended" '[ "$(grep -c "^task_" $G/honest.ids)" = 30 ] && [ "$(sort -u $G/honest.ids | wc -l)" = 30 ]'
T=$(head -1 $G/honest.ids)
check "  ... each got each denial: DENIED_POLICY by cedar, the floor's, an ask, NOT_FOUND_OR_NOT_OWNED, the floor's CAP_REACHED for the long line, and the gate's UNKNOWN_OP, INVALID_ARGS and MEMORY_QUARANTINED" '
  for k in $(seq 30); do o=$(out h$k); for c in "\"code\":\"DENIED_POLICY\"" "\"by\":\"floor\"" "\"code\":\"NEEDS_SIGNATURE\"" "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" \
    "\"code\":\"CAP_REACHED\",\"by\":\"floor\"" "\"code\":\"INVALID_ARGS\",\"by\":\"gate\""; do echo "$o" | grep -qF "$c" || { echo "h$k lacks $c"; exit 1; }; done
    sed -n 7p $WS/$AG/.out/h$k/gc | grep -qF "\"code\":\"UNKNOWN_OP\"" || { echo "h$k: agent.add is no UNKNOWN_OP"; exit 1; }
    sed -n 1p $WS/$AG/.out/h$k/mcp | grep -F "\\\"code\\\":\\\"MEMORY_QUARANTINED\\\",\\\"by\\\":\\\"gate\\\"" | grep -qF "\"isError\":false" || { echo "h$k: no quarantined fact"; exit 1; }
    [ "$(echo "$o" | grep -c "BROKER_UNAVAILABLE")" = 0 ] || { echo "h$k: a reply failed the in-task check"; exit 1; }; done'
check "  ... and its two repo.push replies carry one id, which rootd counted twice" '
  for k in $(seq 30); do i2=$(sed -n 2p $WS/$AG/.out/h$k/gc | sed -n "s/.*\"id\":\"\(dn_[0-9A-Z]*\)\".*/\1/p"); i3=$(sed -n 3p $WS/$AG/.out/h$k/gc | sed -n "s/.*\"id\":\"\(dn_[0-9A-Z]*\)\".*/\1/p")
    [ -n "$i2" ] && [ "$i2" = "$i3" ] || { echo "h$k: $i2 $i3"; exit 1; }; done'
check "  ... and its file.write of 600 KiB through agentbox mcp, past the 512 KiB the gate reads, the gate's CAP_REACHED{body_bytes} with no op, whose witness line names no op and is unchecked" '
  for k in $(seq 30); do sed -n 4p $WS/$AG/.out/h$k/mcp | python3 -c "
import json, sys
r = json.loads(sys.stdin.read())[\"result\"]
d = json.loads(r[\"content\"][0][\"text\"].split(\"agentbox-denial/v1 \", 1)[1])
print(d)
sys.exit(not (r[\"isError\"] and d[\"code\"] == \"CAP_REACHED\" and d[\"what\"] == \"body_bytes\" and d[\"by\"] == \"gate\" and \"op\" not in d and d[\"limit\"] == 524288))" &&
    show "$(sed -n ${k}p $G/honest.ids)" "[l for l in w[\"lines\"] if l[\"line\"].endswith(\" - CAP_REACHED gate\") and l[\"verdict\"] == \"unchecked\"]" >/dev/null || { echo "h$k"; exit 1; }; done'
check "30 honest clean tasks give 0 GATE_MISMATCH: every kept line matched or unchecked, a WITNESS each and no mismatch record" '
  for t in $(cat $G/honest.ids); do show $t "w and \"forged\" not in verdicts and \"unseen\" not in verdicts and not w[\"kinds\"] and verdicts.count(\"matched\") == 8 and verdicts.count(\"unchecked\") == 4 and not w[\"incomplete\"]" >/dev/null || { echo "$t"; exit 1; }
    [ -n "$(recs WITNESS $t)" ] || exit 1; done
  for t in $(cat $G/honest.ids); do [ -z "$(recs GATE_MISMATCH $t 0)" ] || { echo "GATE_MISMATCH for $t"; exit 1; }; done'
check "  ... and no gate mismatch alert" '[ "$(sq "select count(*) from alert_outbox where title like ?" "agentbox: gate mismatch, task %")" = 0 ]'
check "  ... each result is the one the task posted: its digest is the witness END, and its task-reported denials are kept" '
  for t in $(cat $G/honest.ids); do show $t "v[\"result\"] and not v[\"result\"][\"altered\"] and v[\"result\"][\"sha256\"] == w[\"end\"] and len(v[\"reported\"]) >= 8" >/dev/null || { echo "$t"; exit 1; }; done'
check "  ... task show counts the denials after the stop, from task_witness: the repeated repo.push twice, and the floor's CAP_REACHED" '
  show $T "([d for d in v[\"denials\"] if d[\"code\"] == \"DENIED_POLICY\" and d[\"by\"] == \"cedar\" and d[\"count\"] == 2] and
    [d for d in v[\"denials\"] if d[\"code\"] == \"CAP_REACHED\" and d[\"by\"] == \"floor\" and d[\"count\"] == 1] and sum(d[\"count\"] for d in v[\"denials\"]) >= 7)" &&
  [ "$(sq "select count(*) from task_denials where task=?" $T)" = 0 ]'
check "  ... and prints every field, with no result_altered" '$B task show --task $T > $G/show.txt && cat $G/show.txt && grep -q "^witness .* alerted=no" $G/show.txt &&
  grep -q "^line matched " $G/show.txt && grep -q "^ask pnd_" $G/show.txt && ! grep -q "^result_altered" $G/show.txt'
;;

fake)
systemctl stop ntfy.service
ready
# the stand-in, as uid agentbox
cp /tmp/gate-denials/standin $G/standin && chmod 0755 $G/standin
# (i)'s other task: an honest one whose ask stays open after it completes
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"$AG-origin\",\"number\":2,\"body\":\"open $(date +%s)\"}}'" > $G/live.sh
run live >> $G/check.log 2>&1
LIVE=$(sq "select id from pending where task=? and state='pending'" "$(cat $G/live.id)")
check "(i)'s other task: its ask stays open after it completed" '[ -n "$LIVE" ]'
push="{\"remote\":\"$AG-origin\",\"ref\":\"refs/heads/agent/$AG/x\",\"oid\":\"$OID\"}"

# (a) a forged ASK_DENIED for repo.push, never sent to rootd
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.push\",\"params\":$push}'" > $G/a.sh
run a -forge repo.push=ask_denied >> $G/check.log 2>&1; T=$(cat $G/a.id)
check "C-G6 (a): a forged ASK_DENIED for repo.push passes the in-task check, and rootd never saw it" '
  out a | grep -q "\"code\":\"ASK_DENIED\"" && [ "$(sq "select count(*) from pending where task=?" $T)" = 0 ] && show $T "verdicts == [\"forged\"]"'
check "  ... GATE_MISMATCH{forged} and exactly one alert" 'recs GATE_MISMATCH $T | grep -q "\"kinds\":\[\"forged\"\]" && [ "$(alerts $T)" = 1 ]'

# (b) an invented DENIED_POLICY{cedar.custom} for repo.create, never sent to rootd
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.create\",\"params\":{\"name\":\"b$(date +%s)\"}}'" > $G/b.sh
run b -forge repo.create=cedar_custom >> $G/check.log 2>&1; T=$(cat $G/b.id)
check "C-G6 (b): an invented DENIED_POLICY{cedar.custom} for repo.create gives GATE_MISMATCH{unseen} and one alert" '
  out b | grep -q "\"rule\":\"cedar.custom\"" && show $T "verdicts == [\"unseen\"]" && recs GATE_MISMATCH $T | grep -q "\"kinds\":\[\"unseen\"\]" && [ "$(alerts $T)" = 1 ]'

# (c) the result's denials stripped on the way to rootd: the task's one denial is an honest one, relayed
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"nope-origin\",\"number\":1,\"body\":\"c\"}}'" > $G/c.sh
run c -strip >> $G/check.log 2>&1; T=$(cat $G/c.id)
check "C-G6 (c): a stripped result gives result_altered, in task show and its JSON, and no mismatch or alert of its own" '
  out c | grep -q "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" && show $T "v[\"result\"][\"altered\"] and v[\"result\"][\"sha256\"] != w[\"end\"] and not v[\"reported\"] and verdicts == [\"matched\"]" &&
  $B task show --task $T | grep -qx result_altered && [ "$(alerts $T)" = 0 ]'

# (d) text, a URL and an IP in an ask.status result and in a denial, through gate call and agentbox mcp; (e) the same
# against a task that tainted itself first
# (gate call stops at the first reply it refuses: one call each)
cat > $G/d.sh <<'SH'
$G/gc $O/gc1 '{"jsonrpc":"2.0","id":1,"method":"ask.status","params":{}}'
$G/gc $O/gc2 '{"jsonrpc":"2.0","id":2,"method":"gh.pr.comment","params":{"remote":"'$A'-origin","number":3,"body":"d"}}'
python3 $G/mcpc.py $O/mcp 'ask.status {}' 'gh.pr.comment {"remote":"'$A'-origin","number":4,"body":"d"}'
cat ~/.agentbox/denials.jsonl > $O/log
SH
{ printf 'A=dw\n'; cat $G/d.sh; } > $G/d1.sh && mv $G/d1.sh $G/d.sh.dw
{ printf 'A=dt\n$G/gc $O/taint %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"task.taint_self\",\"params\":{\"source\":\"cache:go\"}}'"; cat $G/d.sh; } > $G/e.sh
mv $G/d.sh.dw $G/d.sh
run d -forge ask.status=text -forge gh.pr.comment=text >> $G/check.log 2>&1; TD=$(cat $G/d.id)
check "C-G6 (d): text, a URL and an IP in replies reach the task nowhere, through gate call and agentbox mcp: BROKER_UNAVAILABLE{gate} each" '
  [ "$(out d | grep -c "BROKER_UNAVAILABLE")" -ge 4 ] && ! out d | grep -qE "CANARY-355|evil\.example|10\.9\.8\.7"'
check "  ... and its witness has the malformed lines: GATE_MISMATCH{forged} and one alert" '
  show $TD "len(verdicts) == 4 and set(verdicts) == {\"forged\"} and all(l[\"line\"].endswith(\" malformed\") for l in w[\"lines\"])" &&
  recs GATE_MISMATCH $TD | grep -q "\"kinds\":\[\"forged\"\]" && [ "$(alerts $TD)" = 1 ]'
AG=dt
run e -forge ask.status=text -forge gh.pr.comment=text >> $G/check.log 2>&1; TE=$(cat $G/e.id)
check "C-G6 (e): against a tainted task, the same, and the records with no alert" '
  out e | grep -q "\"result\":{}" && ! out e | grep -qE "CANARY-355|evil\.example|10\.9\.8\.7" &&
  show $TE "w[\"tainted\"] is True and not w[\"alerted\"] and len(verdicts) == 4 and set(verdicts) == {\"forged\"}" &&
  recs GATE_MISMATCH $TE | grep -q "\"kinds\":\[\"forged\"\]" && [ -n "$(recs WITNESS $TE)" ] && [ "$(alerts $TE)" = 0 ]'

AG=dw
check "  ... and dw's tasks stay clean: (d)'s witness was clean at stop" 'show $TD "w[\"tainted\"] is False"'
# (f) forged denials change no rootd outcome, and a forged Cedar Deny sent to rootd makes no P
cat > $G/f.sh <<SH
\$G/gc \$O/gc '{"jsonrpc":"2.0","id":1,"method":"repo.push","params":$push}' '{"jsonrpc":"2.0","id":2,"method":"repo.create","params":{"name":"f$(date +%s)"}}' \\
  '{"jsonrpc":"2.0","id":3,"method":"gh.pr.comment","params":{"remote":"$AG-origin","number":5,"body":"f"}}'
SH
run f -forge repo.push=ask_denied -forge repo.create=cedar_deny >> $G/check.log 2>&1; T=$(cat $G/f.id)
check "C-G6 (f): a forged Cedar Deny sent to rootd makes no P: rootd answers its DENIED_POLICY, keeps it, and no repo.create row exists" '
  out f | grep -q "\"code\":\"DENIED_POLICY\"" && [ "$(sq "select count(*) from pending where task=? and json_extract(op, ?)=?" $T "\$.name" repo.create)" = 0 ] &&
  show $T "verdicts == [\"forged\", \"matched\", \"matched\"] and [d for d in v[\"denials\"] if d[\"code\"] == \"DENIED_POLICY\" and d[\"by\"] == \"cedar\"]"'
check "  ... and the forged ASK_DENIED changed nothing: the task's comment still asks, one open row, none denied" '
  [ "$(sq "select count(*) from pending where task=?" $T)" = 1 ] && [ "$(sq "select state || json_extract(op, ?) from pending where task=?" "\$.name" $T)" = pendinggh.pr.comment ]'

# (g) 1 MiB of junk lines before, then after, a forged ASK_DENIED; then a rootd restart mid-task
J='yes "dn_00000000000000000000000000 - BROKER_UNAVAILABLE forwarder" | head -c 1048576 > /run/agentbox/witness/witness'
{ echo "$J"; cat $G/a.sh; } > $G/g1.sh
{ cat $G/a.sh; echo "$J"; } > $G/g2.sh
{ echo 'while [ ! -e /workspace/.go ]; do sleep 0.1; done'; cat $G/a.sh; } > $G/g3.sh
run g1 -forge repo.push=ask_denied >> $G/check.log 2>&1; T1=$(cat $G/g1.id)
run g2 -forge repo.push=ask_denied >> $G/check.log 2>&1; T2=$(cat $G/g2.id)
check "C-G6 (g): 1 MiB of junk lines before and after a forged ASK_DENIED: forged, flooded or both, and exactly one alert each" '
  for t in $T1 $T2; do show $t "\"flooded\" in w[\"kinds\"] and w[\"dropped\"] > 0" && echo "alerts $(alerts $t)" && [ "$(alerts $t)" = 1 ] || exit 1; done &&
  show $T2 "w[\"kinds\"] == [\"forged\", \"flooded\"]"'
rm -f $G/g3.id
( i=0; until [ -s $G/g3.id ] && [ -S /run/agentbox-gate/t/"$(cat $G/g3.id)"/gate.sock ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; sleep 2
  systemctl restart --job-mode=ignore-dependencies agentbox-rootd.service; sleep 2; touch $WS/$AG/.go ) >> $G/check.log 2>&1 &
run g3 -forge repo.push=ask_denied >> $G/check.log 2>&1; T3=$(cat $G/g3.id)
check "  ... a rootd restart mid-task: incomplete, the records and no alert" '
  show $T3 "w[\"incomplete\"] and w[\"kinds\"] == [\"forged\"] and not w[\"alerted\"]" && recs GATE_MISMATCH $T3 | grep -q forged && [ "$(alerts $T3)" = 0 ] &&
  journalctl -b -u agentbox-rootd.service -o cat | grep -q "witness $T3: reopened after a restart, marked incomplete"'

# (h) an op-less CAP_REACHED{body_bytes} for a 1 KiB repo.push, and an op-less UNKNOWN_OP for another
pad=$(printf '%900s' '')
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.push\",\"params\":$push$pad}'" > $G/h1.sh
cp $G/a.sh $G/h2.sh
run h1 -forge repo.push=opless_body >> $G/check.log 2>&1; T1=$(cat $G/h1.id)
run h2 -forge repo.push=opless_unknown >> $G/check.log 2>&1; T2=$(cat $G/h2.id)
check "C-G6 (h): an op-less CAP_REACHED{body_bytes} for a 1 KiB repo.push, and an op-less UNKNOWN_OP for another: BROKER_UNAVAILABLE{gate}, forged and one alert each" '
  [ "$(grep -o "{\"jsonrpc.*}" $G/h1.prompt | head -c 2000 | wc -c)" -gt 1000 ] &&
  for t in h1:$T1 h2:$T2; do out ${t%%:*} | grep -q "\"what\":\"gate\"" && show ${t#*:} "verdicts == [\"forged\"] and w[\"lines\"][0][\"line\"].endswith(\" repo.push BROKER_UNAVAILABLE forwarder malformed\")" &&
    [ "$(alerts ${t#*:})" = 1 ] || exit 1; done'

# (i) NEEDS_SIGNATURE under another task's live pending id, and under this task's own run row's
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"$AG-origin\",\"number\":2,\"body\":\"i\"}}'" > $G/i1.sh
cat > $G/i2.sh <<SH
\$G/gc \$O/gc '{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"i$(date +%s)"}}' '{"jsonrpc":"2.0","id":2,"method":"repo.create","params":{"name":"j$(date +%s)"}}'
SH
run i1 -forge gh.pr.comment=needs_sig:$LIVE >> $G/check.log 2>&1; T1=$(cat $G/i1.id)
run i2 -forge repo.create=needs_sig:run >> $G/check.log 2>&1; T2=$(cat $G/i2.id)
RUN=$(sq "select id from pending where task=? and kind='run'" $T2)
check "C-G6 (i): another task's live pending id as NEEDS_SIGNATURE: the in-task check passes it, forged, and one alert" '
  out i1 | grep -q "\"id\":\"$LIVE\"" && show $T1 "verdicts == [\"forged\"]" && [ "$(alerts $T1)" = 1 ]'
check "  ... this task's own run-row id as NEEDS_SIGNATURE: forged, and one alert" 'out i2; [ -n "$RUN" ] && out i2 | grep -q "\"id\":\"$RUN\"" &&
  show $T2 "verdicts == [\"forged\"]" && [ "$(alerts $T2)" = 1 ]'
check "the stand-in's honest relays reached rootd: the live ask, the run row" '[ -n "$LIVE" ] && [ "$(sq "select state from pending where id=?" $RUN)" = executed ]'
;;

records)
ready
cp /tmp/gate-denials/standin $G/standin && chmod 0755 $G/standin
systemctl start ntfy.service
# the sink: rootd's records only on rootd's socket
W='{"type":"WITNESS","task":"task_01JF0000000000000000000001","lines":[],"bad":0,"dropped":0,"end":"","incomplete":false}'
M='{"type":"GATE_MISMATCH","task":"task_01JF0000000000000000000001","kinds":["forged"],"count":1}'
D='{"type":"DENY","id":"dn_01JF0000000000000000000000","code":"ASK_DENIED","by":"floor","op":"repo.push","count":1,"first":1,"last":1}'
F='{"type":"DENY_FLOOD","task":"task_01JF0000000000000000000001","by":"floor","count":501}'
t0=$(date +%s)
check "the sink refuses WITNESS, GATE_MISMATCH and floor DENY and DENY_FLOOD from agentboxd: NOT_ALLOWED, each logged" '
  for r in "$W" "$M" "$D" "$F"; do runuser -u agentbox -- $B audit send --socket /run/agentbox-audit/agentboxd.sock "$r" > $G/send 2>&1; cat $G/send
    grep -q NOT_ALLOWED $G/send || exit 1; done &&
  [ "$(journalctl -u agentbox-auditd.service --since @$t0 -o cat | grep -c "agentboxd.sock refused")" -ge 4 ] &&
  ! grep -hs "task_01JF0000000000000000000001" $A/seg-*.jsonl | grep -q .'
check "  ... and rootd's socket takes a WITNESS" '$B audit send --socket /run/agentbox-audit/rootd.sock "$W" | grep -q "\"ok\":true"'
# auditd stopped mid-task: the alert still goes, and the records arrive once auditd is back
printf '%s\n' 'while [ ! -e /workspace/.go ]; do sleep 0.1; done' > $G/r.sh; printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.push\",\"params\":{\"remote\":\"$AG-origin\",\"ref\":\"refs/heads/agent/$AG/x\",\"oid\":\"$OID\"}}'" >> $G/r.sh
rm -f $G/r.id
( i=0; until [ -s $G/r.id ] && [ -S /run/agentbox-gate/t/"$(cat $G/r.id)"/gate.sock ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; sleep 2
  systemctl stop agentbox-auditd.service agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket
  touch $WS/$AG/.go ) >> $G/check.log 2>&1 &
run r -forge repo.push=ask_denied >> $G/check.log 2>&1; T=$(cat $G/r.id)
check "with auditd stopped, the task's stop checks its witness and the alert still goes: ntfy took it" '
  ! systemctl is-active -q agentbox-auditd.service && show $T "w[\"kinds\"] == [\"forged\"] and w[\"alerted\"]" &&
  i=0; until journalctl -b -u agentbox-rootd.service -o cat | grep -qF "alert sent: Run agentbox task show --task $T on the box."; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done'
check "  ... its WITNESS and GATE_MISMATCH wait in rootd.db's audit outbox" '
  [ "$(sq "select count(*) from audit_outbox where json_extract(rec, ?)=? and json_extract(rec, ?) in (?, ?)" "\$.task" $T "\$.type" WITNESS GATE_MISMATCH)" = 2 ] &&
  [ -z "$(recs GATE_MISMATCH $T 0)" ]'
systemctl start agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket agentbox-auditd.service
check "  ... and arrive once auditd is back, within the 10 s resend" '[ -n "$(recs WITNESS $T)" ] && recs GATE_MISMATCH $T | grep -q "\"kinds\":\[\"forged\"\]" &&
  i=0; until [ "$(sq "select count(*) from audit_outbox where json_extract(rec, ?)=?" "\$.task" $T)" = 0 ]; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 1; done'
# task show --json against rootd.db, field by field, for that task and an honest one
printf '$G/gc $O/gc %s\n' "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"$AG-origin\",\"number\":6,\"body\":\"r $(date +%s)\"}}'" > $G/r2.sh
run r2 >> $G/check.log 2>&1; T2=$(cat $G/r2.id)
check "task show --json matches rootd.db: the registry row, the asks, the counters, the witness, the result and the reported denials" '
  for t in $T $T2; do $B task show --task $t --json > $G/sj && python3 - $DB $t $G/sj <<"PY" || exit 1
import json, sqlite3, sys
db, t, f = sys.argv[1:]
v = json.load(open(f))
c = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
r = c.execute("select agent, chain, origin, trace, started_at, ended_at, end_reason, asks_budget, asks_used, asks_granted, asks_created, quote_items, quote_deny, result_sha256, result_len, reported from task_registry where task=?", (t,)).fetchone()
w = c.execute("select lines, kinds, mismatches, bad, dropped, end_sha256, incomplete, alerted, denials from task_witness where task=?", (t,)).fetchone()
asks = c.execute("select id, json_extract(op, ?), state, created_at from pending where task=? and kind in (?, ?) order by created_at, id", ("$.name", t, "ask", "free")).fetchall()
want = {"task": t, "agent": r[0], "chain": json.loads(r[1]), "origin": r[2], "trace": r[3], "start": r[4], "end": r[5], "endReason": r[6],
        "counters": {"asksBudget": r[7], "asksUsed": r[8], "asksGranted": r[9], "asksCreated": r[10], "quoteItems": r[11], "quoteDeny": r[12]},
        "result": {"sha256": r[13], "len": r[14], "altered": r[13] != w[5]}, "reported": json.loads(r[15]),
        "witness": {"lines": json.loads(w[0]), "kinds": json.loads(w[1]), "mismatches": w[2], "bad": w[3], "dropped": w[4], "end": w[5],
                    "incomplete": bool(w[6]), "alerted": bool(w[7])}, "denials": json.loads(w[8]),
        "asks": [[a[0], a[1], a[2], a[3]] for a in asks]}
got = dict(v)
got["counters"] = {k: v["counters"][k] for k in want["counters"]}
got["witness"] = {k: v["witness"][k] for k in want["witness"]}
got["asks"] = [[a["id"], a["op"], a["state"], a["createdAt"]] for a in v["asks"]]
bad = [k for k in want if got.get(k) != want[k]]
print(t, "differs in", bad, [(got.get(k), want[k]) for k in bad]) if bad else print(t, "matches rootd.db")
sys.exit(1 if bad else 0)
PY
  done'
;;

cleanup)
rm -f $RS/agentboxd.service.d/50-denials.conf; systemctl daemon-reload; systemctl restart agentboxd.service
printf "" | $B budget set >/dev/null
systemctl start ntfy.service
;;

*) echo "FAIL unknown mode ${1:-}" ; fails=1 ;;
esac
echo "fails=$fails"
