#!/bin/sh
# The box half of hack/clear-gate.sh: helpers it sources, as root on the VM, before each of its calls. The pending gate's
# come first (a push to GitHub, the crash points), then the workspace gate's, which win where both have one. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
. /run/pg/lib.sh
. /run/wg/lib.sh
RV=/var/tmp/clear-gate-page IMG=localhost/agentbox-task:clear-gate TAR=/var/tmp/clear-gate-image.tar REG=reg.gate.test REG4=192.88.96.50
cd / # runuser keeps the working dir, and no agent can enter the admin's home
# within SECONDS CMD...: until CMD is true, at most SECONDS
within() { left=$(($1 * 5)); shift; until "$@"; do left=$((left-1)); [ $left -gt 0 ] || return 1; sleep 0.2; done; }
# renew NAME [OPTION...]: a new agent NAME, in place of one that an earlier run left
renew() { { ! $B agent list | grep -q "\"name\":\"$1\"" || $B agent remove --name "$1" >/dev/null; } && $B agent add --name "$@" >/dev/null && [ "$(taint "$(wsub "$1")")" = 0 ]; }
# dirty AGENT NAME TEXT: a task of AGENT taints itself, and so the workspace, writes TEXT to the file NAME there, and ends
dirty() { t=$(tnew "$1") && [ -n "$t" ] && taintself "$1" "$t" && put "$1" "$2" "$3" && tdone "$1" "$t" && [ "$(taint "$(wsub "$1")")" = 1 ]; }
# live AGENT TASK: TASK of AGENT has not ended, and its gate answers; over TASK: it has ended
live() { [ "$(sq 'select ended_at is null from task_registry where task=?' "$2")" = 1 ] && rpc "$1" "$2" ask.status '{}' | grep -qF '"result":'; }
over() { [ "$(sq 'select ended_at is null from task_registry where task=?' "$1")" = 0 ]; }

# review AGENT [OPTION]: the admin's agentbox taint review of AGENT. Its page goes to $RV, with the rows of a long line
# joined again. Prints the pending id of the clear, and then what the laptop asks for: yes, or the number of high-risk items
review() {
  s=$(date +%s); runuser -u boxadmin -- $B taint review "$@" </dev/null > $RV.raw 2> $RV.err; r=$?
  echo $(( $(date +%s) - s )) > $RV.seconds
  awk '/^  \| / {printf "%s", substr($0, 5); next} {if (NR > 1) print ""; printf "%s", $0} END {print ""}' $RV.raw > $RV; rm $RV.raw
  { cat $RV.err; head -c 4000 $RV; echo; echo "... taint review: exit $r after $(cat $RV.seconds) s, a page of $(stat -c %s $RV) bytes that ends with"; tail -n 6 $RV; } >&2
  p=$(sed -n 's/^pending \(pnd_[0-9A-Z]*\), expires .*/\1/p' $RV | tail -n 1)
  [ -z "$p" ] || echo "$p $(sed -n 's/^changed control paths: [0-9]*; high-risk items: \([0-9]*\); .*/\1/p' $RV | tail -n 1 | sed 's/^0$/yes/')"
}
# reviewed: the snapshot that the page is about; digest: the one that accepts its changed control paths; part: its first
# part, with the heading
reviewed() { sed -n 's/^reviewed snapshot \(snap_[0-9A-Z]*\), .*/\1/p' $RV; }
digest() { sed -n 's/^digest: \([0-9a-f]\{64\}\)$/\1/p' $RV; }
part() { awk '/^== / {n++} /^-+$/ {exit} n == 1' $RV; }
# clears AGENT: the taint.clear rows of AGENT, whatever became of them
clears() { sq "select count(*) from pending where agent=? and json_extract(op, '\$.name')='taint.clear'" "$1"; }
# ended ID: how row ID ended, and its INTENT records: "refused BUSY 0"
ended() { echo "$(rowst "$1") $(reason "$1") $(intents "$1")"; }
# baseline WS SNAP: SNAP is the one clean baseline of workspace subject WS
baseline() { [ "$(sq "select group_concat(id) from workspace_snapshots where workspace=? and kind='clean-baseline'" "$1")" = "$2" ]; }
# recorded ID: the audit chain has the record of denial ID
recorded() { grep -h '"type":"DENY"' $AU/seg-*.jsonl | grep -qF "\"id\":\"$1\""; }
# tidy AGENT: AGENT's workspace has no task block, and no copy of a clear beside it
tidy() { [ -z "$(block "$1")" ] && ! ls -d "$WS/$1".undo-* >/dev/null 2>&1; }
# tree DIR: the type, size, inode, owner, mode, change time and path of all that is in DIR; sub DIR FIELD: FIELD of subvolume DIR
tree() { (cd "$1" && find . -mindepth 1 -printf '%y %s %i %U:%G %m %C@ %P\n' | sort -k 7); }
sub() { btrfs subvolume show "$1" | sed -n "s/^[[:space:]]*$2:[[:space:]]*//p"; }

# opens AGENT: a review of AGENT that nobody answers stays open, in the unit wg-open; its snapshot
opens() {
  cat > $G/open.py <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.connect("/run/agentbox-rootd/rootd-admin.sock")
c.sendall(b'{"op":"taint.review","subject":"%s"}\n' % sys.argv[1].encode())
for l in c.makefile("rb"):
    sys.stdout.write(l.decode())
    sys.stdout.flush()
PY
  rm -f $G/open.out; bg open "python3 \$G/open.py $1 > \$G/open.out" && within 60 grep -qF '"end":true' $G/open.out &&
    python3 -c 'import json, sys; print(json.loads(sys.stdin.readline())["head"]["snapshot"])' < $G/open.out
}
# fill AGENT: 300,000 files of 3,000 bytes in 300 packages below node_modules, written as AGENT. Each one holds the words that
# some credentials start with, so the scan has to look closer: all of them take it minutes, and it has 45 s
fill() {
  runuser -u "ag-$1" -- python3 - "$WS/$1/node_modules" <<'PY'
import os, sys
body = (b"npm_ asia hf_ ghp_ gho_ ghu_ ghr_ glpat- xoxb sk_test aiza dop_v1_ -----begin\n" * 40)[:3000]
for p in range(300):
    d = "%s/pack-%03d" % (sys.argv[1], p)
    os.makedirs(d)
    for f in range(1000):
        with open("%s/f%03d.js" % (d, f), "wb") as w:
            w.write(body)
PY
}
# took ID FROM TO: the seconds between the lines of clear ID in rootd's journal that hold the texts FROM and TO
took() {
  journalctl -b -u agentbox-rootd.service -o short-unix --no-pager | awk -v id="pending $1: " -v from="$2" -v to="$3" \
    '!index($0, id) {next} index($0, from) {a = $1} index($0, to) {b = $1} END {if (a && b) printf "%.1f\n", b - a}'
}

# --- attach ---
# session AGENT: the newest attach session of AGENT, from rootd's journal; newer AGENT SESSION: there is one after SESSION
session() { journalctl -b -u agentbox-rootd.service -o cat --no-pager | sed -n "s/.*agent\.attach $1: session \(ses_[0-9A-Z]*\) on .*/\1/p" | tail -n 1; }
newer() { [ "$(session "$1")" != "$2" ]; }
# visit AGENT: an attach that only exits: it asked for nothing, and its scan was clean
visit() {
  last=$(session "$1")
  { within 90 newer "$1" "$last"; sleep 3; echo exit; } | timeout 240 $B attach --agent "$1" --cli bash > $G/at.out 2>&1; r=$?; cat -v $G/at.out
  [ $r = 0 ] && grep -qF 'token scan: clean, tasks may start; session exited 0' $G/at.out
}
# barred AGENT PATH: an attach is refused because the control path PATH changed
barred() { ! timeout 240 $B attach --agent "$1" --cli bash </dev/null > $G/at.out 2>&1 && cat -v $G/at.out && grep 'control paths changed' $G/at.out | grep -qF "\"$2\""; }
# enter AGENT: an attach that stays open, in the unit wg-session, which types what comes into $G/at.in. answers N: it still
# does what is typed: the answer to a sum, which the echo of what is typed doesn't show. leave: it exits
enter() { : > $G/at.in && last=$(session "$1") && bg session "tail -n +1 -f \$G/at.in | \$B attach --agent $1 --cli bash > \$G/at.out 2>&1" && within 90 newer "$1" "$last"; }
answers() { i=0; until grep -qF "sum-$(($1 + 2))" $G/at.out; do [ $((i % 15)) != 0 ] || echo "echo sum-\$(($1+2))" >> $G/at.in; i=$((i+1)); [ $i -lt 450 ] || return 1; sleep 0.2; done; }
leave() { i=0; while systemctl is-active -q wg-session; do echo exit >> $G/at.in; i=$((i+1)); [ $i -lt 90 ] || return 1; sleep 1; done; cat -v $G/at.out; } # tail ends once it writes to an attach that is gone

# --- the GitHub stand-in ---
# pushes AGENT TASK NAME: TASK's push of a new commit to AGENT-origin's branch agent/AGENT/NAME runs with no signature, and
# the stand-in has it
pushes() {
  o=$(gcommit "$1" "$3") && [ -n "$o" ] && ! push "$1" "$2" "refs/heads/agent/$1/$3" "$o" && cat $G/push.out &&
    grep -qF "\"result\":{\"oid\":\"$o\"" $G/push.out && stub state | grep -qE "\"acme/pp refs/heads/agent/$1/$3\": *\"$o\""
}

# --- a full disk ---
# qg GROUP FIELD: FIELD of the quota group GROUP
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c 'import json,sys; r=[q for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"]==sys.argv[1]]; print(r[0][sys.argv[2]] if r else "absent")' "$1" "$2"; }
# proxytaint: auditd's reply to a TAINT of a workspace that no agent has, from the proxy
proxytaint() { runuser -u agentbox-proxy -- python3 $G/line.py /run/agentbox-audit/proxy.sock '{"type":"TAINT","subject":"workspace:z","source":"p"}'; }
# full: auditd takes an admin's records alone, btrfs gives the data of all agents one byte, and no quota override is on
full() {
  proxytaint | tee $G/full && l=$(qg 2/0 max_referenced) && o=$(cat /sys/fs/btrfs/*-*/quota_override) && echo "2/0 may hold $l bytes, quota_override $o"
  grep -qF DISK_FULL $G/full && [ "$l" = 1 ] && [ "$o" = 0 ]
}
roomy() { proxytaint | grep -qF '"ok":true'; }

# --- tasks that rootd launches, for npm ---
# launches: rootd starts each task in a container of the gate's image, until the next setup
launches() {
  printf '[Service]\nEnvironment=AGENTBOX_TEST_TASK_IMAGE=%s\n' $IMG > $RS/agentbox-rootd.service.d/50-workspace.conf &&
    systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service
}
# loads AGENT: the gate's image in AGENT's podman, through its user manager and with a bound on its page cache, as rootd's own
# image load (#757)
loads() {
  within 30 systemctl is-active -q "user@$(id -u "ag-$1").service" &&
    systemd-run --user -M "ag-$1@" --wait --quiet --collect -p MemoryHigh=256M /usr/bin/podman load -q -i $TAR </dev/null
}
# reaches NAME=ADDR=PORT...: NAME answers ADDR, which goes to the stand-in at 10.0.2.2:PORT for agentbox-proxy alone, admitted by its
# allow_private4 tuple. The git gate's gate-dns starts again with these names more
reaches() {
  PU=$(id -u agentbox-proxy) && systemctl stop gg-dns.service; systemctl reset-failed gg-dns.service 2>/dev/null
  names=; for r; do names="$names -a ${r%=*}"; done
  # shellcheck disable=SC2086 # one -a flag per name
  systemd-run -q --unit=gg-dns $GG/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a github.com=192.88.96.20 -a api.github.com=192.88.96.21 $names || return 1
  for r; do
    p=${r##*=} r=${r%=*}
    nft add rule ip gg out meta skuid "$PU" ip daddr "${r#*=}" tcp dport 443 counter dnat to "10.0.2.2:$p" &&
      python3 -c "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('insert or ignore into set_elements values (?, ?, NULL)', ('allow_private4', sys.argv[2])); c.commit()" \
        $DB "$PU . 10.0.2.2 . $p" && within 30 named "${r%%=*}" "${r#*=}" || return 1
  done
  $B egress refill >/dev/null && install -d -m 0755 $M/control/egress
}
# registry: $REG is the registry stand-in, which every agent may reach
registry() {
  reaches "$REG=$REG4=$RP" && { cat $M/control/egress/common.list 2>/dev/null; echo $REG:443; } > $M/control/egress/.gate && chmod 0644 $M/control/egress/.gate &&
    mv $M/control/egress/.gate $M/control/egress/common.list
}
named() { resolvectl flush-caches; resolvectl query -4 "$1" 2>/dev/null | grep -qF "$2"; }
# rlog: the connections and requests in the registry stand-in's log, read as root straight from 10.0.2.2; these reads are not
# in it
rlog() { curl -sSf --cacert /run/cg/reg-ca.pem --resolve "ctl.$REG:$RP:10.0.2.2" "https://ctl.$REG:$RP/_log/$RT" | grep -E '^[^ ]+ (conn|req) '; }
# run AGENT NAME < SCRIPT: a new task of AGENT runs SCRIPT in its container, up to its end. Its output goes to $G/NAME.out, its
# id to $G/NAME.task, and run's exit code is SCRIPT's. SCRIPT has push BRANCH, which commits a file on main, pushes it to the
# local repo's branch agent/AGENT/BRANCH and asks the gate to push that to GitHub; and call METHOD PARAMS, one call on the gate.
# last NAME: the gate's last answer in that output, in $G/NAME.last
last() { grep '"jsonrpc":"2.0"' "$G/$1.out" | tail -n 1 > "$G/$1.last"; }
run() {
  rm -f "$WS/$1/.gate-out" "$WS/$1/.gate-rc"
  {
    printf 'AGENT=%s\n' "$1"
    cat <<'S'
call() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }
push() {
  git clone -q http://127.0.0.1:8082/app /tmp/w && cd /tmp/w && echo "$1" > "$1" && git add "$1" &&
    git -c user.name=t -c user.email=t@t.example commit -qm "$1" && git push -q origin "HEAD:refs/heads/agent/$AGENT/$1" &&
    call repo.push "{\"remote\":\"$AGENT-origin\",\"ref\":\"refs/heads/agent/$AGENT/$1\",\"oid\":\"$(git rev-parse HEAD)\"}"
}
(
S
    cat
    printf '\n) </dev/null > /workspace/.gate-out 2>&1; echo $? > /workspace/.gate-rc\n'
  } | $B task new --agent "$1" --cli sh --deadline 15m > "$G/$2.new" 2>&1
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' "$G/$2.new" > "$G/$2.task"
  t=$(cat "$G/$2.task") && [ -n "$t" ] || { cat "$G/$2.new"; return 99; }
  within 900 over "$t" || { echo "task $t did not end"; return 98; }
  cp "$WS/$1/.gate-out" "$G/$2.out" && cat "$G/$2.out" && return "$(cat "$WS/$1/.gate-rc")"
}
