#!/bin/sh
# The box half of hack/v53-gate.sh, run as root on the VM after hack/git-gate/checks.sh setup (#26, #32), with UP and
# TOKEN, the stub's port and token, in the environment: setup readies the box, and each other stage runs its items of the
# gate. probe.py and ks.py are beside it in /run/v53, the relay and the apps' probe in /run/gg. Prints PASS/FAIL lines,
# then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/v53 B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db A=/var/lib/agentbox/audit GIT=/var/lib/agentbox/git
PAD=/var/lib/agentbox/v53-pad.log GPAD=/run/agentbox-gate/v53-pad.log HOLD=/var/lib/agentbox/v53-claim-hold # the pad logs of rootd and of agentboxd
DS=/run/agentbox-llm-decide/llama.sock TS=/var/lib/agentbox/test-tailscale
LM=/var/lib/agentbox/models/ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e.gguf # internal/llm's pin
# RUN: setup's own hex, in the names a box keeps for good (an approver's, a repo's), so a rerun on the same disk asks anew
RUN=$(cat $G/run 2>/dev/null || :)
check() { if (eval "$2") >>$G/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $DB "$@"; }
# jx PATH < FILE: the value at PATH (a.b.c) of each "ms reply" line: an object or list as compact JSON with sorted keys,
# true or false, and "" when absent
cat > $G/jx.py <<'PY'
import json, sys
for l in sys.stdin:
    try:
        v = json.loads(l.strip().partition(" ")[2])
    except ValueError:
        print("")
        continue
    for k in sys.argv[1].split("."):
        v = v.get(k) if isinstance(v, dict) else (v[int(k)] if isinstance(v, list) and k.isdigit() and int(k) < len(v) else None)
    print(json.dumps(v, sort_keys=True, separators=(",", ":")) if isinstance(v, (dict, list)) else
          {True: "true", False: "false", None: ""}.get(v, v) if not isinstance(v, (int, float)) or isinstance(v, bool) else v)
PY
jx() { python3 $G/jx.py "$1"; }
# hx.py SED < LINE: pending.get's "ms reply" with the digests its own bytes fix checked, then left out: each H (the row's,
# each member's) is the SHA-256 of its P, and each arg or bound text P hashes whose text the reply shows (file.write's
# diff is a bound one, #737) is that text's {sha256, len} (a comment's text holds its marker, so its id). Writes SED, a
# sed script that masks those digests elsewhere; exit 1, printing nothing, if one is not what the bytes give.
cat > $G/hx.py <<'PY'
import hashlib, json, sys
ms, _, raw = sys.stdin.readline().rstrip("\n").partition(" ")
v, seen = json.loads(raw), []
for o in [v] + v.get("members", []):
    if hashlib.sha256(o["p"].encode()).hexdigest() != o["h"]:
        sys.exit("hx: H is not the SHA-256 of P")
    p = json.loads(o["p"])
    for k, t in (o.get("plaintext") or {}).items():
        b = t.encode()
        d = {"sha256": hashlib.sha256(b).hexdigest(), "len": len(b)}
        if d not in (p.get("args", {}).get(k), p.get("bound", {}).get(k)):
            sys.exit("hx: P's " + k + " is not its text's {sha256, len}")
        seen.append(d["sha256"])
    seen.append(o["h"])
for d in seen:
    raw = raw.replace(d, "X")
open(sys.argv[1], "w").write("".join("s|%s|X|g\n" % d for d in seen))
print(ms, raw)
PY
code() { jx error.data.code < "$1"; }
pnd() { jx error.data.id < "$1"; }
ms() { cut -d" " -f1 "$1"; }
# mask: a reply with its ids, nonces, expiry, times and audit head masked (C-G5's "once ids, nonces, expiry and auditHead
# are masked")
mask() { sed -E -e 's/(dn|pnd|task|trace|op|msg|fact)_[0-7][0-9A-HJKMNP-TV-Z]{25}/\1_X/g' -e 's/"(expiresAt|createdAt)":[0-9]+/"\1":0/g' \
  -e 's/\\"(expiresAt|nonce)\\":(\\"[0-9a-f]{32}\\"|[0-9]+)/\\"\1\\":X/g' -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z/TIME/g' \
  -e 's/[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT/TIME/g' \
  -e 's/\\"auditHead\\":\{[^}]*\}/\\"auditHead\\":X/g' -e 's/"auditHead":\{[^}]*\}/"auditHead":X/g' -e 's/"h":"[0-9a-f]{64}"/"h":X/g' \
  -e 's/\\"h\\":\\"[0-9a-f]{64}\\"/\\"h\\":X/g' -e 's/^[0-9]+ //'; }
# new AGENT [FLAGS...]: a task of AGENT's, started with no launch; prints its id
new() { a=$1; shift; echo "a v53 gate task" | $B task new --agent "$a" --cli sh "$@" | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
agent() { sq "select agent from task_registry where task=?" "$1"; }
# intask TASK CMD...: CMD as the task's agent's uid where a task runs it: the task's gate, egress and git sockets and its
# witness at their in-task paths, and a home of its own, in a mount namespace of its own (the in-task probe)
intask() { t=$1; shift; unshare -m --propagation private sh -c '
  t=$1 a=$2; shift 2
  mount -t tmpfs -o mode=0755 v53 /run/agentbox && mkdir /run/agentbox/gate /run/agentbox/egress /run/agentbox/git /run/agentbox/witness &&
  mount --bind /run/agentbox-gate/t/$t /run/agentbox/gate && mount --bind /run/agentbox-proxy/t/$t /run/agentbox/egress &&
  mount --bind /run/agentbox-git/t/$t /run/agentbox/git && mount --bind /run/agentbox-witness/t/$t /run/agentbox/witness &&
  mount -t tmpfs -o mode=0755 v53 /home && mkdir -p /home/agent/.agentbox && chown -R ag-$a:ag-$a /home/agent &&
  cd /home/agent && exec runuser -u ag-$a -- env HOME=/home/agent "$@"' sh "$t" "$(agent "$t")" "$@"; }
# rpc TASK METHOD PARAMS...: one JSON-RPC line per PARAMS from the task, each "ms reply"
rpc() { t=$1 m=$2; shift 2; for p; do printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}\n' "$m" "$p"; done |
  { set --; while IFS= read -r l; do set -- "$@" "$l"; done; intask "$t" python3 $G/probe.py rpc "$@"; }; }
# mcp TASK NAME ARGS...: tools/call through agentbox mcp in the task, each reply line
mcp() { t=$1; shift; intask "$t" python3 $G/probe.py mcp "$@"; }
# sent TASK AGENT TEXT: TASK sends AGENT a bus task with TEXT, the reply in $G/sent: its id, once rootd has started it, which
# makes its witness last (a send answers before)
sent() { rpc "$1" bus.task.send "{\"to\":\"$2\",\"message\":{\"parts\":[{\"text\":\"$3\"}]}}" > $G/sent; s=$(jx result.result.taskId < $G/sent); [ -n "$s" ] || return 1
  i=0; until [ -e "/run/agentbox-witness/t/$s/witness" ]; do i=$((i+1)); [ $i -lt 150 ] || return 1; sleep 0.2; done; echo "$s"; }
# err FILE: a tools/call reply's isError and its denial's code{what}, as the task reads them
err() { python3 -c 'import json, sys
r = json.loads(open(sys.argv[1]).readline())["result"]
d = json.loads(r["content"][0]["text"].split("agentbox-denial/v1 ", 1)[1]) if "agentbox-denial/v1 " in r["content"][0]["text"] else {}
print(str(r["isError"]).lower(), d.get("code", "") + ("{" + d["what"] + "}" if d.get("what") else ""))' "$1"; }
# budgets [LINES]: budgets.toml with room for many asks, and LINES, which may set those keys instead
budgets() { { for k in "ask.agent_24h = 100000" "ask.agent_ops_24h = 100000" "ask.daemon_per_day = 1000"; do
    case ${1:-} in *"${k%% *} "*) ;; *) echo "$k" ;; esac; done; printf '%s' "${1:-}"; } | $B budget set >/dev/null; }
policy() { printf '%s\n' "$1" > $G/policy.cedar && $B policy set --file $G/policy.cedar >/dev/null && sleep 2; }
# relay REPLY: decide's socket answers REPLY from now on, "<digit> <p>" or a word, which is no digit: hack/v53-gate/relay
# stands in for the model there, as decide's own user and group. norelay: no socket, so decide is off
relay() { echo "$1" > $G/relay.reply; [ ! -S $DS ] || return 0
  /run/gg/relay $DS $G/relay.reply $G/relay.log > $G/relay.out 2>&1 < /dev/null &
  i=0; until [ -S $DS ]; do i=$((i+1)); [ $i -lt 100 ] || return 1; sleep 0.1; done; chown agentbox-llm-decide:agentbox $DS && chmod 0660 $DS; }
norelay() { pkill -f '^/run/gg/relay ' || :; rm -f $DS; }
# nomodel: decide's real instance is off, and so is its socket. The model goes too: with the sockets stopped, a model on
# the disk is an alert (decide_off), and with it there the fetch unit does nothing
nomodel() { systemctl stop "agentbox-llm-proxy@*.socket" "agentbox-llm-proxy@*.service" "agentbox-llm@*.service"; rm -f $LM; }
relayed() { wc -l < $G/relay.log; } # the questions the relay got
decides() { $B status | awk '/^[^ ]/ {f = $0 == "decide"; next} f' | sed -n "s/^  $1: //p"; } # what agentbox status says of decide's $1
# label ID: the label decide gave row ID, "<word> <p>", or none
label() { sq 'select coalesce(json_extract(label, "$.choice") || " " || round(json_extract(label, "$.p"), 4), "none") from pending where id=?' "$1"; }
# mkcommit AGENT PROJECT REF: a commit at REF in the agent's local repo, written as agentbox-git writes them; its OID
mkcommit() { runuser -u agentbox-git -- env GIT_AUTHOR_NAME=v53 GIT_AUTHOR_EMAIL=v53@gate.example GIT_COMMITTER_NAME=v53 GIT_COMMITTER_EMAIL=v53@gate.example \
  sh -c 'cd "$1" && t=$(git hash-object -w -t tree /dev/null) && c=$(echo "$2" | git commit-tree "$t") && git update-ref "$2" "$c" && echo "$c"' sh "$GIT/$1/$2.git" "$3"; }
# app AGENT NAME COL: COL of AGENT's live app NAME
app() { sq "select $3 from apps where owner=? and name=? and state != 'retired'" "$1" "$2"; }
# deploys AGENT NAME EXPOSURE: a new task of AGENT's deploys its app NAME, hack/app-gate's probe on the release's own base,
# from a context in its workspace; the Mac signs it, and the app runs. The reply goes to $G/dep-AGENT-NAME, the task beside
# it. An app that an earlier run on the disk left stays
deploys() { [ -z "$(app "$1" "$2" m)" ] || { [ "$(app "$1" "$2" state)" = running ]; return; }
  d=/var/lib/agentbox/data/workspaces/$1/$2 && rm -rf "$d" && mkdir -p "$d" &&
  printf '{"v":1,"port":8000,"exposure":"%s","egress":[]}' "$3" > "$d/agentbox-app.json" &&
  printf 'FROM %s\nCOPY . /app\nCMD ["/app/probe","serve","8000","/srv/%s/data"]\n' "$(cat $G/rbase)" "$2" > "$d/Containerfile" &&
  install -m 0755 /run/gg/app-probe "$d/probe" && chown -R "ag-$1" "$d" && t=$(new "$1" --asks 10) && echo "$t" > "$G/dep-$1-$2.task" &&
  rpc "$t" app.deploy "{\"app\":\"$2\",\"context\":\"$2\"}" > "$G/dep-$1-$2" && cat "$G/dep-$1-$2" &&
  [ "$(approve "$(pnd "$G/dep-$1-$2")")" = "executed " ] && [ "$(app "$1" "$2" state)" = running ]; }
# noids FILE...: no reply in FILE... names an app of the box as the host does (§5.5): app-<M>, its uid, ingress port,
# tailnet port or first sub-id, for any app's M, or a Service or name of the tailnet. It prints what does
noids() { python3 - $DB "$@" <<'PY'
import re, sqlite3, sys
ms = [m for m, in sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("select m from apps")]
ids = {"svc:", ".ts.net"} | {str(x) for m in ms for x in ("app-%d" % m, 71000 + m, 45000 + m, 10000 + m, 0x74000000 + m * 65536)}
bad = [f + ": " + w for f in sys.argv[2:] for l in open(f, encoding="utf-8", errors="replace")
       for w in re.findall(r"\b(?:app-)?[0-9]+\b|svc:|\.ts\.net", re.sub(r"^[0-9.]+ ", "", l)) if w in ids]
print(*bad, sep="\n")
sys.exit(1 if bad or not ms else 0)
PY
}
# unseen FILE: no reply in FILE shows a canary of B's ($G/canaries), an IP literal or an app as the host names it
unseen() { [ -s $G/canaries ] || { echo "no ids of B's to look for"; return 1; }
  for c in cnry $(cat $G/canaries); do ! grep -qF "$c" "$1" || { echo "A sees $c"; return 1; }; done
  ! grep -E "$IPS" "$1" && noids "$1"; }
# the laptop's approvals, as hack/git-gate/checks.sh asks for them: laptop ID MODE [KEY [TYPED]], approve ID [KEY]
laptop() {
  typed=${4:-}
  if [ -z "$typed" ]; then
    typed=$(sq 'select case json_extract(op, "$.name") when "repo.merge" then substr(json_extract(bound, "$.srcOid"), 1, 8)
      when "push.policy.set" then json_extract(bound, "$.remoteId") when "ask.batch" then json_array_length(op, "$.members")
      when "net.allow_domain" then json_extract(bound, "$.host") || ":" || json_extract(bound, "$.port")
      when "app.deploy" then substr(json_extract(bound, "$.casDigest"), 1, 8) || replace("," || json_extract(bound, "$.exposure"), ",none", "")
      when "app.remove" then json_extract(bound, "$.app") else "yes" end from pending where id=?' "$1")
  fi
  rm -f "/run/gg/sign/$1.rc"
  printf '%s %s %s %s\n' "$2" "${3:-vm}" "$(sq 'select h from pending where id=?' "$1")" "$typed" > "/run/gg/sign/$1.new" && mv "/run/gg/sign/$1.new" "/run/gg/sign/$1.req"
  i=0; until [ -s "/run/gg/sign/$1.rc" ]; do i=$((i+1)); [ $i -lt 900 ] || { printf '1\nno answer from the laptop for %s\n' "$1"; return 0; }; sleep 0.2; done
  cat "/run/gg/sign/$1.rc"
}
pstate() { sq 'select state || " " || coalesce(reason, "") from pending where id=?' "$1"; }
# approve ID [KEY]: the laptop CLI approves ID; once the approval's commit answered, the row's final state
approve() { laptop "$1" cli "${2:-vm}" > "$G/ap-$1"; [ "$(head -1 "$G/ap-$1")" = 0 ] || { tail -n +2 "$G/ap-$1"; return 0; }
  i=0; while case $(pstate "$1") in approved*|executing*) [ $i -lt 1500 ] ;; *) false ;; esac; do i=$((i+1)); sleep 0.2; done; pstate "$1"; }
# approved ID [KEY]: the laptop approves ID and leaves it to the runner, which a hold may stop: the row's state at commit
approved() { laptop "$1" cli "${2:-vm}" > "$G/ap-$1"; head -1 "$G/ap-$1"; }
stub() { curl -sf --cacert /run/gg/ca.pem --resolve "api.github.com:$UP:10.0.2.2" "https://api.github.com:$UP/_gate/$1"; }
rows() { sq "select count(*) from pending where task=?" "$1"; }
outbox() { sq "select count(*) from alert_outbox"; }
backdate() { python3 -c 'import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); d.execute("update pending set created_at=created_at-960000, expires_at=expires_at-960000 where id=?", (sys.argv[2],)); d.commit()' $DB "$1"; }
# cause NAME OP ARGS: OP with ARGS in a new clean task of vc's, its reply in $G/cause-OP-NAME, then its fine reason in
# $G/why-OP and its label in $G/label-OP. A human denies it, so vc's one CAS-binding ask (§5.2) is free for the next
cause() { t=$(new vc) && rpc "$t" "$2" "$3" > $G/cause-$2-$1 && i=$(pnd $G/cause-$2-$1) &&
  echo "$1 $(sq "select coalesce(ask_reason, '') from pending where id=?" "$i")" >> $G/why-$2 && echo "$1 $(label "$i")" >> $G/label-$2 && $B pending deny --id "$i" > /dev/null; }
# alike OP N: the N causes of OP asked with the same bytes but the id and expiry, each 2 s or more after its request, and
# no reply says why, or holds a label
alike() { n=0; for f in $G/cause-$1-*; do cat $f; [ "$(code $f)" = NEEDS_SIGNATURE ] && [ "$(ms $f)" -ge 2000 ] || return 1; mask < $f > $G/m-${f##*/}; n=$((n+1)); done
  [ $n = "$2" ] && [ "$(cat $G/m-cause-$1-* | sort -u | wc -l)" = 1 ] && ! grep -qE "review|spend|no_push_policy|label|suspicious|unusual|routine" $G/cause-$1-*; }
# bsees N: what B reads of its things on the bus and in memory (setup), through agentbox mcp in $G/b-sees-N: the task that it
# sent, its inbox and its facts. bhas N: each of them is there, and so is each canary that such a reply can hold
bsees() { mcp "$(new vb)" bus.task.get "{\"taskId\":\"$(cat $G/b-task)\",\"raise\":true}" bus.inbox.read '{"raise":true}' memory.read '{"scope":"agent/vb","raise":true}' > $G/b-sees-$1; }
bhas() { cat $G/b-sees-$1; for x in TASK_STATE_WORKING "cnry an artifact" "cnry a message" "cnry a fact" $(cat $G/b-task $G/b-trace $G/b-mail $G/b-fact); do
    grep -qF "$x" $G/b-sees-$1 || { echo "B reads no $x"; return 1; }; done; }
# --- the timing stages: latency, applatency and decide ---
overruns() { cat $A/seg-*.jsonl | grep -c '"type":"PAD_OVERRUN"'; }
# busy: a SCHED_IDLE loop on each CPU, in a slice of idle weight, which any daemon or probe that wakes preempts at once
# (SCHED_IDLE alone counts only within its cgroup, and a nice 19 loop runs out its slice first, up to 3 ms). The loop is
# yes, which enters the kernel all the time: under lazy preemption a loop that stays in user space runs on to the next
# tick, up to 1 ms, and the model, whose threads wake each other all the time, then takes over twice as long. A VM CPU
# that sits idle on a Mac host wakes late, by up to 15 ms, and so does every sleep it runs: without the loops the floors'
# times would be the host's. Type=exec: the loop is there once systemd-run returns. idle ends them
busy() { printf '[Slice]\nCPUWeight=idle\n' > $RS/v53busy.slice && systemctl daemon-reload &&
  for i in $(seq 1 "$(nproc)"); do systemd-run -q --slice=v53busy.slice --unit="v53busy-$i" -p Type=exec -p CPUSchedulingPolicy=idle -p StandardOutput=null yes || return 1; done; }
idle() { systemctl stop v53busy.slice; }
loops() { [ "$(cat /sys/fs/cgroup/v53busy.slice/cpu.idle)" = 1 ] && [ "$(ps -eo cls=,comm= | grep -c '^ *IDL yes$')" = "$(nproc)" ]; }
pass() { python3 -c 'import sys; sys.exit(0 if float(sys.argv[1].split("p=")[1].split()[0]) > 0.01 else 1)' "$1"; }
# twice TEXT RUN PRE TEST...: RUN PRE1 makes each TEST's two samples, $G/ks-PRE1-TEST.1 and .2, and checks their bounds;
# then a check for each TEST, TEXT with it for @, that the samples' KS test gives p > 0.01. A test that fails gets one
# more run, RUN PRE2, and passes only if it does there: the gate's 11 KS tests fail an honest run about 10% of the time.
# No bound is ever rerun
twice() { text=$1 run=$2 pre=$3 again=; shift 3
  $run "${pre}1"
  for x; do r=$(python3 -I $G/ks.py $G/ks-${pre}1-$x.1 $G/ks-${pre}1-$x.2); echo "$r" > $G/ks-$pre-$x; pass "$r" || again=1; done
  [ -z "$again" ] || $run "${pre}2"
  for x; do r=$(cat $G/ks-$pre-$x); pass "$r" || r="$r; then $(python3 -I $G/ks.py $G/ks-${pre}2-$x.1 $G/ks-${pre}2-$x.2)"
    check "$(echo "$text" | sed "s|@|$x|"): KS p > 0.01 ($r)" 'pass "${r##*then }"'; done; }
# stats FILE COL WHAT: the spread of column COL's ms in FILE, for the log
stats() { python3 -c 'import sys
xs = sorted(float(l.split()[int(sys.argv[2])]) for l in open(sys.argv[1]) if l.strip())
n = len(xs)
print(sys.argv[3], "n=%d" % n, *("%s=%.1f" % (k, xs[min(n - 1, int(n * q))]) for k, q in (("min", 0), ("p50", .5), ("p99", .99), ("p99.9", .999), ("max", 1))) if n else "")' "$@"; }
# within FILE N COL LO HI: FILE has N lines, and column COL of each is LO to HI
within() { awk -v n="$2" -v c="$3" -v lo="$4" -v hi="$5" '$c < lo || $c > hi {bad++} END {print NR, bad + 0; exit NR != n || bad > 0}' "$1"; }
# misses RUN: 50 tasks of A, each with $PROBE's threads at once (a mode of probe.py, then its args but OUT and N), one for
# each op of $OPS, 200 probes a thread, each thread from a random point of its 1.1 s pace; their lines in
# $G/lat-RUN.all, both pad logs' in $G/pad-RUN.log. Meanwhile root asks rootd for sets.refill, what its 5-min timer runs,
# 10 times 20 s apart, so every run's misses cross refills: their replies in $G/refills-RUN. Then its bounds: 10,000
# probes of each op, every one a miss 200-215 ms after its request, and 200-205 ms after receipt in the pad log of who
# answers it, rootd or agentboxd (agentbox-git floors a fetch, and has none)
misses() { rn=$1 # the check strings read rn: their $1 is check's own
  rm -rf $G/lat && mkdir -p $G/lat && : > $PAD && : > $GPAD
  for i in $(seq 1 50); do t=$(new va) && mkdir $G/lat/$t && chown ag-va $G/lat/$t && echo "$t"; done > $G/lat.tasks
  for t in $(cat $G/lat.tasks); do intask "$t" python3 $G/probe.py ${PROBE%% *} $G/lat/$t/out 200 ${PROBE#* } & done
  for i in $(seq 1 10); do sleep 20; python3 $G/probe.py line /run/agentbox-rootd/rootd-admin.sock '{"op":"sets.refill"}'; done > $G/refills-$rn
  wait
  cat $G/lat/*/out > $G/lat-$rn.all; cat $PAD $GPAD > $G/pad-$rn.log
  for t in $(cat $G/lat.tasks); do $B task stop --task "$t" > /dev/null 2>&1; done
  check "C-G7 latency, run $rn: root's 10 sets.refill calls during the probes each refilled the sets" '[ "$(grep -c "\"ok\":true" $G/refills-$rn)" = 10 ]'
  stats $G/refills-$rn 0 "latency run $rn: sets.refill, ms:"
  for op in $OPS; do
    awk -v o=$op '$1 == o && $2 == "b" {print $3}' $G/lat-$rn.all > $G/ks-$rn-$op.1; awk -v o=$op '$1 == o && $2 == "miss" {print $3}' $G/lat-$rn.all > $G/ks-$rn-$op.2
    awk -v o=$op '$1 == o' $G/lat-$rn.all > $G/lat.$op; awk -v o=$op '$1 == o && $2 == "NOT_FOUND_OR_NOT_OWNED"' $G/pad-$rn.log > $G/pad.$op
    check "C-G7 latency, run $rn: 10,000 $op probes from 50 tasks, each a miss, 200-215 ms after its request" '
      [ "$(awk "\$4 != \"NOT_FOUND_OR_NOT_OWNED\" && \$4 != \"404/NOT_FOUND_OR_NOT_OWNED\"" $G/lat.$op | wc -l)" = 0 ] && within $G/lat.$op 10000 3 200 215'
    stats $G/lat.$op 2 "latency run $rn: $op, request to reply, ms:"
    [ $op != fetch ] || continue
    check "C-G7 latency, run $rn: the pad log has each of the 10,000 $op misses 200-205 ms after receipt" 'within $G/pad.$op 10000 3 200 205'
    stats $G/pad.$op 2 "latency run $rn: $op, receipt to send, ms:"
  done; }
# probes RUN: misses with the ops of C-G7 that name B's remote, ask, project, fact and task. A miss is no proof if B's item
# is gone, so B reads its fact and its task right before and right after
OPS5="repo.push ask.status fetch memory.forget bus.task.get"
probes() { PROBE="misses cnry-remote-vb $(pnd $G/lb) cnryproj va $(cat $G/b-fact) $(cat $G/b-task)" OPS=$OPS5
  bsees "$1-before"; misses "$1"; bsees "$1-after"
  check "C-G7 latency, run $1: B reads its task, its message and its fact before the probes and after them, the same bytes" 'bhas $rn-before && bhas $rn-after && cmp $G/b-sees-$rn-before $G/b-sees-$rn-after'; }
# wr TASK PATH TEXT: a file.write of TEXT to PATH from TASK: "<ms, to 3 decimals> <reply>"
wr() { intask "$1" python3 $G/probe.py rpcus "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"file.write\",\"params\":{\"path\":\"$2\",\"content\":\"$3\"}}"; }
# asked RUN CAUSE: RUN's 102 asks from CAUSE, wr's lines in $G/na-RUN-CAUSE.all, are each NEEDS_SIGNATURE 2 s or more
# after its request, and no reply holds a reason or a label
asked() { [ "$(grep -c '"code":"NEEDS_SIGNATURE"' $G/na-$1-$2.all)" = 102 ] && within $G/na-$1-$2.all 102 1 2000 60000 && ! grep -E "review|spend|label|suspicious|unusual|routine" $G/na-$1-$2.all; }
# padded RUN N: the pad log's lines for RUN's asks, in $G/pad-RUN.log: N of file.write, each 2000-2005 ms after receipt
padded() { awk '$1 == "file.write" && $2 == "NEEDS_SIGNATURE"' $G/pad-$1.log > $G/pad.asks && within $G/pad.asks "$2" 3 2000 2005; }
O=$(printf '%040d' 0 | tr 0 a)
# an IP literal: IPv4's dotted quad, at a sentence's end too, or IPv6's colon groups (4 or more, or ::), which no time or
# JSON makes
IPS='(^|[^0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}\.*([^0-9.]|$)|([0-9a-fA-F]{0,4}:){4,7}[0-9a-fA-F]{0,4}|[0-9a-fA-F]::[0-9a-fA-F]|::[0-9]'

case ${1:-} in
setup)
# --- the box: no launch, the pad log, a claim hold file, ntfy stopped ---
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d && rm -f $HOLD
od -An -N4 -tx1 /dev/urandom | tr -d ' \n' > $G/run
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_PAD_LOG=%s AGENTBOX_TEST_CLAIM_HOLD=%s\n' $PAD $HOLD > $RS/agentbox-rootd.service.d/50-v53.conf
# every app a request names is the task agent's own for Cedar, but other, which the strict test hook makes missing: a
# write to /srv/other/ asks for want of a Run permit, while rootd resolves the agent's app other and would run it (#746).
# agentboxd's pad log is made here, as the directory is root's
install -o agentbox -g agentbox -m 0600 /dev/null $GPAD
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh AGENTBOX_TEST_MISSING_APPS=other AGENTBOX_TEST_PAD_LOG=%s\n' $GPAD > $RS/agentboxd.service.d/50-v53.conf
# the stand-in for Tailscale gives the box the tag a Service needs, before rootd starts and puts back what it serves
python3 -c 'import json, sys; m = json.load(open(sys.argv[1])); m["Self"]["Tags"] = ["tag:agentbox"]; json.dump(m, open(sys.argv[1], "w"))' $TS/status.json
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
check "rootd with no launch, the pad log and the claim hold, and its own file.write; agentboxd with sh, its pad log and the app other missing for Cedar; decide off" '
  systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service && ! systemctl show -P Environment agentbox-rootd.service | grep -q GATE_EFFECT && nomodel && norelay &&
  systemctl stop ntfy.service'
chmod 0755 $G && chmod 0644 $G/probe.py $G/ks.py
check "the agents: va (A), vb (B), vc for the asks, vi for the isolation runs, vu clean and vt tainted for the taint shape, vd for the decoded outcomes" '
  for a in va vb vc vi vu vt vd; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a || exit 1; done'
check "the workspaces of va, vc and vi, whose asks the timing stages compare, are clean (the deploy stage taints va's: after it, only a new install is)" '
  for a in va vc vi; do [ "$(rpc "$(new $a)" ask.status "{}" | jx result.taint.tainted)" = false ] || { echo $a; exit 1; }; done'
check "their remotes (remote set reads GitHub, the stub): private acme/app for each, B's cnry-remote-vb on acme/other, vd's public acme/pub" '
  for a in va vc vi vu vt vd; do $B remote set --id $a-origin --agent $a --project app --url https://github.com/acme/app >/dev/null || exit 1; done &&
  $B remote set --id cnry-remote-vb --agent vb --project cnryproj --url https://github.com/acme/other >/dev/null &&
  $B remote set --id vd-pub --agent vd --project pub --url https://github.com/acme/pub >/dev/null && $B remote list --agent vd | grep -q "\"visibility\":\"public\""'
check "a commit in each local repo at the refs the asks name" '
  for a in va vc vi vt vd; do for r in x y z; do mkcommit $a app refs/heads/agent/$a/$r > $G/oid-$a-$r || exit 1; done; done &&
  mkcommit vb cnryproj refs/heads/agent/vb/cnry-ref > $G/oid-vb && mkcommit vd pub refs/heads/agent/vd/x > $G/oid-vd-pub'
check "room for many asks: the agents' 24 h caps and the daemon pool at their most" 'budgets && $B policy set --file /dev/null >/dev/null'
# --- the apps and the snapshots, each made as an agent makes it ---
check "the release's own base, which rootd pulls from Docker Hub at its start, is ready" 'i=0; until $B app base list > $G/bases && python3 -c "import json, sys
b = [x[\"ref\"] for x in json.load(open(sys.argv[1]))[\"bases\"] if x[\"state\"] == \"ready\" and x[\"ref\"].startswith(\"docker.io/library/ubuntu:\")]
print(b[0]) if b else sys.exit(1)" $G/bases > $G/rbase; do i=$((i+1)); [ $i -lt 600 ] || { cat $G/bases; exit 1; }; sleep 1; done'
check "the apps the writes name, each deployed by its own agent and signed on the Mac: va, vc and vi, an app of its own name and one called other" '
  for a in va vc vi; do deploys $a $a none && deploys $a other none || exit 1; done'
check "B's apps, whose names are canaries, deployed and signed the same way: cnryappsvc as a Service, cnryappport on its tailnet port; both answer on the box, and the stand-in for Tailscale serves both" '
  deploys vb cnryappsvc service && deploys vb cnryappport tailnet && s=$(app vb cnryappsvc m) p=$(app vb cnryappport m) && cat $TS/serve.json &&
  grep -q "\"svc:vb-cnryappsvc\"" $TS/serve.json && grep -q "\"agentbox.tail1234.ts.net:$((10000+p))\"" $TS/serve.json &&
  for m in $s $p; do grep -q "http://127.0.0.1:$((45000+m))\"" $TS/serve.json && i=0 || exit 1
    until [ "$(curl -s -m 5 http://127.0.0.1:$((45000+m))/)" = "probe ok" ]; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done; done'
check "B's snapshots: its task takes two of its workspace" 'rpc "$(new vb)" workspace.snapshot "{}" "{}" > $G/snaps && cat $G/snaps && jx result.result.id < $G/snaps > $G/snap-b &&
  for i in $(cat $G/snap-b); do sq "select agent || kind from workspace_snapshots where id=?" $i; done | grep -cx vbagent | grep -qx 2'
# --- B's things on the bus and in memory, each with a canary. They are made here, as oracle taints B ---
check "B's task sends vt a task, which gives a status message and an artifact and sends B a message" '
  p=$(new vb) && c=$(sent "$p" vt "cnry the work for vt") && sq "select trace from task_registry where task=?" "$c" > $G/b-trace && echo "$p" > $G/b-parent && echo "$c" > $G/b-task &&
  rpc "$c" bus.task.update "{\"taskId\":\"$c\",\"state\":\"TASK_STATE_WORKING\",\"message\":{\"parts\":[{\"text\":\"cnry a status\"}]},\"artifacts\":[{\"name\":\"cnry-name\",\"parts\":[{\"text\":\"cnry an artifact\"}]}]}" > $G/b-said &&
  rpc "$c" bus.message.send "{\"to\":\"vb\",\"parts\":[{\"text\":\"cnry a message\"}]}" > $G/b-told; cat $G/sent $G/b-said $G/b-told
  [ "$(jx result.result.state < $G/b-said)" = TASK_STATE_WORKING ] && jx result.result.messageId < $G/b-told > $G/b-mail && grep -q "^msg_" $G/b-mail'
check "B writes a fact to its own scope, which is active, and one to the project cnryproj, which waits in quarantine" '
  rpc "$(cat $G/b-parent)" memory.write "{\"scope\":\"agent/vb\",\"title\":\"cnry own\",\"body\":\"cnry a fact\"}" "{\"scope\":\"project/cnryproj\",\"title\":\"cnry shared\",\"body\":\"cnry of the project\"}" > $G/b-wrote; cat $G/b-wrote
  [ "$(jx result.result.state < $G/b-wrote | head -1)" = active ] && jx result.result.id < $G/b-wrote | head -1 > $G/b-fact && [ "$(tail -1 $G/b-wrote | jx error.data.code)" = MEMORY_QUARANTINED ]'
cat $G/snap-b $G/b-parent $G/b-task $G/b-trace $G/b-mail $G/b-fact > $G/canaries # what no reply to A may show, beside cnry; oracle adds B's asks
;;
asks)
# --- C-G5: one op of a clean task asks with the same bytes, but the id and expiry, whatever caused it ---
CMT='{"remote":"vc-origin","number":7,"body":"the cause comment"}' PSH="{\"remote\":\"vc-origin\",\"ref\":\"refs/heads/agent/vc/x\",\"oid\":\"$(cat $G/oid-vc-x)\"}"
OWN='{"path":"/srv/vc/x","content":"c"}' OTHER='{"path":"/srv/other/x","content":"c"}'
rm -f $G/why-* $G/label-* $G/cause-* $G/m-cause-*
check "the relay answers for decide on its socket, a routine digit until a cause needs another" 'relay "1 0.95"'
cause floor gh.pr.comment "$CMT"; cause nopolicy repo.push "$PSH"; cause permit file.write "$OTHER"
P1=$($B remote push-policy --id vc-origin --policy allow | sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p')
check "a standing push policy on vc-origin, signed on the Mac" '[ -n "$P1" ] && [ "$(approve "$P1")" = "executed " ]'
policy '@id("v53-ask") forbid(principal, action in [Agentbox::Action::"gh.pr.comment", Agentbox::Action::"repo.push", Agentbox::Action::"file.write"], resource) when { !context.approved };'
cause custom gh.pr.comment "$CMT"; cause custom repo.push "$PSH"; cause custom file.write "$OWN"
$B policy set --file /dev/null >/dev/null; sleep 2
budgets "keys.day_cap_cents = 100
keys.agent_day_share.vc = 0
"
cause budget gh.pr.comment "$CMT"; cause budget repo.push "$PSH"; cause budget file.write "$OWN"
budgets
relay "4 0.8"
cause risk gh.pr.comment "$CMT"; cause risk repo.push "$PSH"; cause risk file.write "$OWN"
relay Low
cause nodigit gh.pr.comment "$CMT"; cause nodigit repo.push "$PSH"; cause nodigit file.write "$OWN"
norelay
for op in gh.pr.comment repo.push file.write; do
  check "C-G5: $op: every cause's NEEDS_SIGNATURE is the same bytes but the id and expiry, 2 s or more after its request, its fine reason in ask_reason only ($(tr "\n" "," < $G/why-$op) gh.pr.comment's floor always asks)" '
    alike $op 5 && { [ $op = gh.pr.comment ] && [ "$(cut -d" " -f2 $G/why-$op | sort -u)" = always ] || [ "$(cut -d" " -f2 $G/why-$op | sort -u | wc -l)" -ge 2 ]; }'
  check "  ... decide's label is in the row alone: suspicious at 0.85 for its risk of 4, none for a reply with no digit, routine for every other cause" '
    cat $G/label-$op && grep -qx "risk suspicious 0.85" $G/label-$op && grep -qx "nodigit none" $G/label-$op && [ "$(grep -c " routine 0.9625$" $G/label-$op)" = 3 ]'
done
# --- C-G5: ask.status shows the task's own row in each state ---
T=$(new vc --asks 10)
st() { rpc "$T" ask.status "{\"id\":\"$1\"}" > $G/st; jx result.ask.state < $G/st; }
c() { rpc "$T" gh.pr.comment "{\"remote\":\"vc-origin\",\"number\":$1,\"body\":\"comment $1\"}" > $G/c$1; pnd $G/c$1; }
R1=$(c 21) R2=$(c 22)
check "ask.status: pending" '[ "$(st "$R1")" = pending ]'
$B pending deny --id "$R1" > /dev/null
check "  ... denied, ASK_DENIED" '[ "$(st "$R1")" = denied ] && [ "$(jx result.ask.code < $G/st)" = ASK_DENIED ]'
backdate "$R2"
check "  ... expired, ASK_EXPIRED" '[ "$(st "$R2")" = expired ] && [ "$(jx result.ask.code < $G/st)" = ASK_EXPIRED ]'
R3=$(c 23)
touch $HOLD
check "  ... approved: the laptop's approval, with the runner held before its claim" '[ "$(approved "$R3")" = 0 ] && [ "$(st "$R3")" = approved ]'
stub hold > /dev/null && rm -f $HOLD
check "  ... executing: claimed, with the stub holding the comment's reply" 'i=0; until [ "$(st "$R3")" = executing ]; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done'
stub release > /dev/null
check "  ... executed, with the comment's remote as its result" 'i=0; until [ "$(st "$R3")" = executed ]; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.2; done &&
  [ "$(jx result.ask.result < $G/st)" = "{\"remote\":\"vc-origin\"}" ]'
R4=$(c 24)
policy '@id("v53-other") forbid(principal, action == Agentbox::Action::"app.deploy", resource);'
check "  ... refused STALE{policy_changed}: a policy set between the ask and its approval" '[ "$(approve "$R4")" = "refused STALE:policy_changed" ] &&
  [ "$(st "$R4")" = refused ] && [ "$(jx result.ask.code < $G/st)" = STALE ] && [ "$(jx result.ask.what < $G/st)" = policy_changed ]'
$B policy set --file /dev/null >/dev/null; sleep 2
R5=$(c 25)
stub fail502 > /dev/null
check "  ... indeterminate: a comment the stub answered 502 for, with nothing stored, which nothing finds" '[ "$(approved "$R5")" = 0 ] &&
  i=0; until [ "$(st "$R5")" = indeterminate ]; do i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep 1; done && [ "$(jx result.ask.code < $G/st)" = INDETERMINATE ]'
# the push, then the PR, approved; a second PR the stub refuses
push() { rpc "$T" repo.push "{\"remote\":\"vc-origin\",\"ref\":\"refs/heads/agent/vc/$1\",\"oid\":\"$(cat $G/oid-vc-$1)\"}" > $G/push-$1; pnd $G/push-$1; }
pr() { rpc "$T" gh.pr.create "{\"remote\":\"vc-origin\",\"head\":\"refs/heads/agent/vc/$1\",\"base\":\"main\",\"title\":\"v53 $1\",\"body\":\"the PR of $1\"}" > $G/pr-$1; pnd $G/pr-$1; }
$B remote push-policy --id vc-origin --policy off > /dev/null
check "the pushes of x and y ask with the push policy off, and run once the laptop signs them" 'S1=$(push x) && S2=$(push y) &&
  [ "$(approve "$S1")" = "executed " ] && [ "$(approve "$S2")" = "executed " ] && echo "$S1" > $G/S1'
Q1=$(pr x)
check "  ... a PR of x, executed: ask.status shows its remote and headOid only, and task show prints its URL" '[ "$(approve "$Q1")" = "executed " ] &&
  [ "$(st "$Q1")" = executed ] && [ "$(jx result.ask.result < $G/st)" = "{\"headOid\":\"$(cat $G/oid-vc-x)\",\"remote\":\"vc-origin\"}" ] &&
  $B task show --task "$T" > $G/show && grep -q "https://github.com/acme/app/pull/[0-9]" $G/show'
stub "fail422?b64=$(printf '{"message":"Validation Failed"}' | base64 | tr -d '\n')" > /dev/null
Q2=$(pr y)
check "ask.status: failed REMOTE_REJECTED{other}, a PR the stub refused with a 422" '[ "$(approve "$Q2")" = "failed REMOTE_REJECTED:other" ] &&
  [ "$(st "$Q2")" = failed ] && [ "$(jx result.ask.code < $G/st)" = REMOTE_REJECTED ] && [ "$(jx result.ask.what < $G/st)" = other ]'
n=$(rows "$T") prs=$(stub state | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["prs"]))')
rpc "$T" repo.push "{\"remote\":\"vc-origin\",\"ref\":\"refs/heads/agent/vc/x\",\"oid\":\"$(cat $G/oid-vc-x)\"}" > $G/re-push
rpc "$T" gh.pr.create '{"remote":"vc-origin","head":"refs/heads/agent/vc/x","base":"main","title":"v53 x","body":"the PR of x"}' > $G/re-pr
check "C-G5: a resubmission of the executed push and PR returns its result, with no new row and no second PR" '
  [ "$(jx result.opId < $G/re-push)" = "$(cat $G/S1)" ] && [ "$(jx result.result < $G/re-push)" = "{\"oid\":\"$(cat $G/oid-vc-x)\",\"remote\":\"vc-origin\"}" ] &&
  [ "$(jx result.opId < $G/re-pr)" = "$Q1" ] && [ "$(jx result.result.remote < $G/re-pr)" = vc-origin ] && [ "$(rows "$T")" = "$n" ] &&
  [ "$(stub state | python3 -c "import json,sys; print(len(json.load(sys.stdin)[\"prs\"]))")" = "$prs" ]'
T2=$(new vc --asks 10)
rpc "$T2" net.allow_domain '{"host":"pkg.v53.example","port":443,"reason":"the first reason"}' > $G/nd1
$B pending deny --id "$(pnd $G/nd1)" > /dev/null
rpc "$T2" net.allow_domain '{"host":"pkg.v53.example","port":443,"reason":"the same host, a reworded reason"}' > $G/nd2
check "C-G5: a net.allow_domain denied, asked again with its reason reworded, is ASK_DENIED with the denied row's id and no row" '
  [ "$(code $G/nd1)" = NEEDS_SIGNATURE ] && [ "$(code $G/nd2)" = ASK_DENIED ] && [ "$(jx error.data.pending < $G/nd2)" = "$(pnd $G/nd1)" ] && [ "$(rows "$T2")" = 1 ]'
rpc "$T2" gh.pr.comment '{"remote":"vc-origin","number":8,"body":"the first body"}' > $G/b1
$B pending deny --id "$(pnd $G/b1)" > /dev/null
rpc "$T2" gh.pr.comment '{"remote":"vc-origin","number":8,"body":"a new body"}' > $G/b2
check "C-G5: a new body for the denied comment is one new ask, related, and its header names the denial" '[ "$(code $G/b2)" = NEEDS_SIGNATURE ] &&
  [ "$(pnd $G/b2)" != "$(pnd $G/b1)" ] && [ "$(rows "$T2")" = 3 ] && $B pending get --id "$(pnd $G/b2)" --json > $G/b2.get &&
  grep -q "\"related\":true" $G/b2.get && $B pending get --id "$(pnd $G/b2)" < /dev/null > $G/b2.show 2>&1; cat $G/b2.show;
  grep -q "a related gh.pr.comment to remote vc-origin, number 8 was denied earlier" $G/b2.show'
n=$(rows "$T"); c 22 > /dev/null; c 22 > /dev/null
check "C-G5: after its expiry, the same comment is one new ask, which its resubmission names again" '[ "$(code $G/c22)" = NEEDS_SIGNATURE ] &&
  [ "$(pnd $G/c22)" != "$R2" ] && [ "$(rows "$T")" = $((n+1)) ]'
T=$(new vc --asks 10) # the first task used its 10 asks
R9=$(c 29)
touch $HOLD
check "C-G5: after its approver is removed, an approved comment is denied STALE{signer_revoked}, and the same comment is one new ask" '
  $B approver add --name "second-$RUN" --pub "$(cat /run/gg/second.pub)" > /dev/null &&
  [ "$(approved "$R9" second)" = 0 ] && [ "$(pstate "$R9")" = "approved " ] && $B approver remove --name "second-$RUN" > /dev/null &&
  [ "$(pstate "$R9")" = "denied STALE:signer_revoked" ] && rm -f $HOLD && n=$(rows "$T") && c 29 > /dev/null &&
  [ "$(code $G/c29)" = NEEDS_SIGNATURE ] && [ "$(pnd $G/c29)" != "$R9" ] && [ "$(rows "$T")" = $((n+1)) ]'
rm -f $HOLD
T3=$(new vc --asks 4)
for i in 1 2 3 4; do rpc "$T3" gh.pr.comment "{\"remote\":\"vc-origin\",\"number\":3$i,\"body\":\"open $i\"}" > $G/open$i; done
check "C-G5: the 4th open ask is ASK_CAP{task_open}, listing the 3 open ids, with no row and no alert" 'a=$(outbox) &&
  [ "$(code $G/open4)" = ASK_CAP ] && [ "$(jx error.data.what < $G/open4)" = task_open ] &&
  [ "$(jx error.data.open < $G/open4 | tr -d "[]\"" | tr , "\n" | sort)" = "$(for i in 1 2 3; do pnd $G/open$i; done | sort)" ] && [ "$(rows "$T3")" = 3 ] && [ "$(outbox)" = "$a" ]'
policy '@id("v53-create") forbid(principal, action == Agentbox::Action::"repo.create", resource) when { !context.approved };'
T4=$(new vc)
rpc "$T4" repo.create "{\"name\":\"v53lib-$RUN\"}" > $G/rc1
check "C-G5: a custom ask policy on repo.create asks; signed on the Mac, it creates the repo once, and a resubmission returns it" '
  [ "$(code $G/rc1)" = NEEDS_SIGNATURE ] && [ ! -e $GIT/vc/v53lib-$RUN.git ] && [ "$(approve "$(pnd $G/rc1)")" = "executed " ] && [ -f $GIT/vc/v53lib-$RUN.git/HEAD ] &&
  rpc "$T4" repo.create "{\"name\":\"v53lib-$RUN\"}" > $G/rc2 && [ "$(jx result.opId < $G/rc2)" = "$(pnd $G/rc1)" ] && [ "$(rows "$T4")" = 1 ] &&
  [ "$(grep -h "\"type\":\"RESULT\"" $A/seg-*.jsonl | grep -c "\"opId\":\"$(pnd $G/rc1)\"")" = 1 ]'
# --- D-G3: no agent-wide value, coarse reasons ---
QUOTE='{"ops":[{"name":"gh.issue.comment","args":{"remote":"vc-origin","number":7,"body":"b"}},{"name":"repo.create","args":{"name":"lib2"}}]}'
D1=$(new vc)
rpc "$D1" ask.quote "$QUOTE" > $G/d3q1; rpc "$D1" ask.status '{}' > $G/d3s1
check "D-G3: a custom ask policy (repo.create) and the plain floor (gh.issue.comment) quote signed, indistinguishably" '
  [ "$(jx result.items.0 < $G/d3q1)" = "{\"cost\":\"ask_cli\",\"exact\":true,\"reason\":\"signed\"}" ] && [ "$(jx result.items.1 < $G/d3q1)" = "$(jx result.items.0 < $G/d3q1)" ]'
budgets "ask.agent_24h = 1
"
D2=$(new vc)
rpc "$D2" ask.quote "$QUOTE" > $G/d3q2; rpc "$D2" ask.status '{}' > $G/d3s2
rpc "$D2" gh.pr.comment '{"remote":"vc-origin","number":9,"body":"over the cap"}' > $G/d3c
check "D-G3: with the agent's 24 h cap hit (its submit is ASK_CAP{agent_24h}), a clean task's ask.quote and ask.status are the no-cap bytes" '
  [ "$(code $G/d3c)" = ASK_CAP ] && [ "$(jx error.data.what < $G/d3c)" = agent_24h ] &&
  [ "$(cut -d" " -f2- $G/d3q1)" = "$(cut -d" " -f2- $G/d3q2)" ] && [ "$(cut -d" " -f2- $G/d3s1)" = "$(cut -d" " -f2- $G/d3s2)" ]'
budgets
$B policy set --file /dev/null >/dev/null; sleep 2
PQ="{\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"vc-origin\",\"ref\":\"refs/heads/agent/vc/z\",\"oid\":\"$(cat $G/oid-vc-z)\"}}]}"
D3=$(new vc)
rpc "$D3" ask.quote "$PQ" > $G/d3p0
P2=$($B remote push-policy --id vc-origin --policy allow | sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p')
check "D-G3: with and without a standing push policy, a push that would ask quotes signed, the same bytes" '[ "$(approve "$P2")" = "executed " ] &&
  D4=$(new vc) && rpc "$D4" ask.quote "$PQ" > $G/d3p1 && cat $G/d3p0 $G/d3p1 &&
  [ "$(jx result.items.0 < $G/d3p0)" = "{\"cost\":\"ask_cli\",\"exact\":false,\"reason\":\"signed\",\"shape\":\"push+pr\"}" ] && [ "$(cut -d" " -f2- $G/d3p0)" = "$(cut -d" " -f2- $G/d3p1)" ]'
$B remote push-policy --id vc-origin --policy off > /dev/null
# --- X-G1: one taint shape ---
X1=$(new vu) # vt's workspace is tainted from the first run on this disk
rpc "$X1" ask.quote "$QUOTE" > $G/x1q; rpc "$X1" ask.status '{}' > $G/x1s
rpc "$X1" gh.pr.comment '{"remote":"vu-origin","number":7,"body":"clean"}' > $G/x1c
X2=$(new vt)
rpc "$X2" task.taint_self '{"source":"cache:go"}' > /dev/null
rpc "$X2" ask.quote "$QUOTE" > $G/x2q; rpc "$X2" ask.status '{}' > $G/x2s
rpc "$X2" gh.pr.comment '{"remote":"vt-origin","number":7,"body":"tainted"}' > $G/x2c
check "X-G1: ask.quote, ask.status and NEEDS_SIGNATURE carry one taint object: {false, false} clean, {true, true} in a tainted workspace" '
  [ "$(jx result.taint < $G/x1q)" = "{\"tainted\":false,\"workspaceBound\":false}" ] && [ "$(jx result.taint < $G/x1s)" = "$(jx result.taint < $G/x1q)" ] &&
  [ "$(jx error.data.taint < $G/x1c)" = "$(jx result.taint < $G/x1q)" ] &&
  [ "$(jx result.taint < $G/x2q)" = "{\"tainted\":true,\"workspaceBound\":true}" ] && [ "$(jx result.taint < $G/x2s)" = "$(jx result.taint < $G/x2q)" ] &&
  [ "$(jx error.data.taint < $G/x2c)" = "$(jx result.taint < $G/x2q)" ]'
check "X-G1: with auditd down, ask.status says {true, false}" '
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  rpc "$X1" ask.status "{}" > $G/down; r=$?; cat $G/down; systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
  [ $r = 0 ] && [ "$(jx result.taint < $G/down)" = "{\"tainted\":true,\"workspaceBound\":false}" ]'
;;
isolation)
# --- C-G5: nothing a task writes reaches what a human signs ---
PJ='\u001b[31m\u009b2J\u202e\u2066\u2067\u2068\u2069\u0336\u3164<img src=x onerror=alert(1)>' # as JSON escapes
BATCH="{\"shape\":\"push+pr\",\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"vi-origin\",\"ref\":\"refs/heads/agent/vi/x\",\"oid\":\"$(cat $G/oid-vi-x)\"}},{\"name\":\"gh.pr.create\",\"args\":{\"remote\":\"vi-origin\",\"head\":\"refs/heads/agent/vi/x\",\"base\":\"main\",\"title\":\"t\",\"body\":\"the batch PR\"}}]}"
# unwrap: the pager's 80-column render with each wrapped row ("  | ", which starts no line of its own) put back on its
# line, so a time or digest the wrap split is masked whole
unwrap() { awk 'NR > 1 && substr($0, 1, 4) == "  | " { l = l substr($0, 5); next } NR > 1 { print l } { l = $0 } END { if (NR) print l }'; }
# iso NAME DIRTY: a task of vi's asks a gh.pr.comment, a file.write (Cedar asks: its app is missing for Cedar) and a push+pr
# batch, then stops completed; DIRTY first gets denials of requests carrying the payload, through agentbox gate call,
# writes lines carrying it to its witness, and one of a denial that it never got (a GATE_MISMATCH), and reports denials
# carrying it at its stop. What a human reads of each ask goes to $G/iso-NAME-*: pending.get's line, the box CLI's render
# and the ntfy text, each masked, with the digests of what was masked (H, and a comment's text with its marker) checked
# against the bytes they cover, then masked too. Before its asks each task writes a fact.
iso() { t=$(new vi) && echo "$t" > $G/iso-$1.task
  if [ "$2" = 1 ]; then
    for l in "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.push\",\"params\":{\"remote\":\"nosuch$PJ\",\"ref\":\"refs/heads/agent/vi/$PJ\",\"oid\":\"$O\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"vi-origin\",\"number\":0,\"body\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"net.allow_domain\",\"params\":{\"host\":\"api.openai.com\",\"port\":443,\"reason\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"repo.create\",\"params\":{\"name\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"app.status\",\"params\":{\"app\":\"$PJ\"}}"; do
      intask "$t" $B gate call --socket /run/agentbox/gate/gate.sock "$l" >> $G/iso-$1.denials 2>&1
    done
    intask "$t" python3 -c 'import sys; open("/run/agentbox/witness/witness", "w").write(sys.argv[1] + "\ndn_01JF0000000000000000000001 repo.push ASK_DENIED floor " + sys.argv[1] + "\ndn_01JF0000000000000000000005 repo.push ASK_DENIED floor\n")' \
      "$(printf '\033[31m\302\2332J\342\200\256\342\201\246\342\201\247\342\201\250\342\201\251\314\266\343\205\244<img src=x onerror=alert(1)>')"
  fi
  rpc "$t" memory.write "{\"scope\":\"agent/vi\",\"title\":\"$1\",\"body\":\"written by the $1 task\"}" > $G/iso-$1.fact
  rpc "$t" gh.pr.comment '{"remote":"vi-origin","number":7,"body":"the comment"}' > $G/iso-$1.a1
  rpc "$t" file.write '{"path":"/srv/other/x","content":"the file"}' > $G/iso-$1.a2
  rpc "$t" ask.batch "$BATCH" > $G/iso-$1.a3
  rep='[]'
  [ "$2" = 0 ] || rep="[{\"id\":\"dn_01JF0000000000000000000002\",\"code\":\"BUSY\",\"op\":\"repo.push\"},{\"id\":\"dn_01JF0000000000000000000003\",\"code\":\"BUSY\",\"op\":\"repo.push\",\"what\":\"$PJ\"},{\"id\":\"dn_01JF0000000000000000000004\",\"code\":\"$PJ\",\"op\":\"$PJ\"}]"
  printf '{"op":"task.stop","task":"%s","reason":"completed","result":{"sha256":"%064d","len":10},"reported":%s}\n' "$t" 0 "$rep" > $G/iso-$1.stop
  runuser -u agentbox -- python3 $G/probe.py line /run/agentbox-rootd/rootd.sock @$G/iso-$1.stop > $G/iso-$1.stopped
  for k in 1 2 3; do id=$(pnd $G/iso-$1.a$k)
    python3 $G/probe.py line /run/agentbox-rootd/rootd-admin.sock "{\"op\":\"pending.get\",\"id\":\"$id\"}" > $G/iso-$1.raw$k
    python3 $G/hx.py $G/iso-$1.sed$k < $G/iso-$1.raw$k | mask > $G/iso-$1.get$k
    $B pending get --id "$id" < /dev/null 2>&1 | unwrap | sed -f $G/iso-$1.sed$k | mask > $G/iso-$1.show$k
    sq "select title || ': ' || msg from alert_outbox where msg like ?" "%$id%" | sed -f $G/iso-$1.sed$k | mask > $G/iso-$1.ntfy$k
  done
  $B pending deny --id "$(pnd $G/iso-$1.a2)" > /dev/null; } # vi's one CAS-binding ask (§5.2), free for the next run's
iso clean 0; iso dirty 1
check "C-G5 isolation: the dirty task got its five denials through agentbox gate call, and its stop kept 1 of 3 reported denials and the witness lines" '
  cat $G/iso-dirty.denials $G/iso-dirty.stopped && [ "$(grep -c "\"code\":-32010" $G/iso-dirty.denials)" = 5 ] && grep -q "\"ok\":true" $G/iso-dirty.stopped &&
  $B task show --task "$(cat $G/iso-dirty.task)" --json > $G/iso-dirty.json && python3 -c "import json,sys; v=json.load(open(sys.argv[1]))
assert len(v[\"reported\"]) == 1 and v[\"witness\"][\"bad\"] == 2 and len(v[\"witness\"][\"lines\"]) >= 5, v" $G/iso-dirty.json'
for k in 1 2 3; do
  check "C-G5 isolation: ask $k: pending.get, P, H, the rendered approval and the ntfy text are the clean task's bytes once ids, nonces, expiry and auditHead are masked" '
    for f in get show ntfy; do [ -s $G/iso-clean.$f$k ] && cmp $G/iso-clean.$f$k $G/iso-dirty.$f$k || { diff $G/iso-clean.$f$k $G/iso-dirty.$f$k; exit 1; }; done &&
    grep -q NEEDS_SIGNATURE $G/iso-clean.a$k && ! grep -qiE "onerror|img src" $G/iso-dirty.get$k $G/iso-dirty.show$k $G/iso-dirty.ntfy$k'
done
# --- C-G7: memory.read gives an agent its facts, and nothing of the audit records about its own tasks ---
check "the audit log has a DENY, the WITNESS and a GATE_MISMATCH of the dirty task" 'for x in DENY WITNESS GATE_MISMATCH; do
  i=0; until cat $A/seg-*.jsonl | grep "\"type\":\"$x\"" | grep -F "\"task\":\"$(cat $G/iso-dirty.task)\""; do i=$((i+1)); [ $i -lt 150 ] || { echo "no $x"; exit 1; }; sleep 0.2; done; done'
FC=$(jx result.result.id < $G/iso-clean.fact) FD=$(jx result.result.id < $G/iso-dirty.fact)
RT=$(new vi)
# raise: a clean task's read leaves tainted facts out, and says nothing of it, unless the task asks for them
rpc "$RT" memory.read '{"scope":"agent/vi","raise":true}' '{"scope":"agent/vi","raise":true,"query":"DENY WITNESS GATE_MISMATCH denied forged unseen flooded malformed repo.push NOT_FOUND_OR_NOT_OWNED"}' '{"scope":"agent/vi","view":"ops"}' > $G/iso-read
check "C-G7: a new task of vi reads the two facts of these tasks in its scope as they were written and nothing else, none by the words of the records, and view: ops is INVALID_ARGS" 'cat $G/iso-read && [ -n "$FC" ] && [ -n "$FD" ] && python3 -c "import json, sys
own, found, ops = (json.loads(l.partition(\" \")[2]) for l in open(sys.argv[1]))
for f in own[\"result\"][\"result\"][\"facts\"]:
    assert type(f.pop(\"createdAt\")) is type(f.pop(\"expiresAt\")) is int, own
fact = lambda i, t: dict(id=i, scope=\"agent/vi\", title=t, body=\"written by the \" + t + \" task\", author=\"vi\", tainted=False, approved=False, bound=False)
reply = lambda *facts: dict(jsonrpc=\"2.0\", id=1, result=dict(opId=\"\", result=dict(facts=list(facts))))
assert own == reply(fact(sys.argv[3], \"dirty\"), fact(sys.argv[2], \"clean\")) and found == reply(), (own, found)
assert ops[\"error\"][\"data\"][\"code\"] == \"INVALID_ARGS\", ops" $G/iso-read "$FC" "$FD"'
rpc "$RT" memory.forget "{\"factId\":\"$FC\"}" "{\"factId\":\"$FD\"}" > /dev/null # for the next run on this disk
;;
oracle)
# --- C-G7: B differs from A, with canaries in its items; A sees none of them, and B's items are A's misses ---
ssh-keygen -q -t ed25519 -N "" -C cnry-approver -f $G/cnry < /dev/null 2>/dev/null || :
# (a rerun on the same disk finds both on their lists already, and asks nothing)
EB=$($B egress allow --agent vb cnry-b-host.example:443 2>&1 | sed -n 's/.*\(pnd_[0-7][0-9A-HJKMNP-TV-Z]\{25\}\).*/\1/p' | head -1)
EA=$($B egress allow --agent va va-host.example:443 2>&1 | sed -n 's/.*\(pnd_[0-7][0-9A-HJKMNP-TV-Z]\{25\}\).*/\1/p' | head -1)
check "B (vb): its host cnry-b-host.example:443 on its own egress list and A's va-host.example:443 on A's, each signed on the Mac" '
  { [ -z "$EB$EA" ] || { [ "$(approve "$EB")" = "executed " ] && [ "$(approve "$EA")" = "executed " ]; }; } &&
  grep -q cnry-b-host.example /var/lib/agentbox/control/egress/vb.list && grep -q va-host.example /var/lib/agentbox/control/egress/va.list'
check "B: an approver named cnryapprover (root adds it at once)" '$B approver add --name cnryapprover --pub "$(cat $G/cnry.pub)" > /dev/null 2>&1; $B approver list | grep -q cnryapprover'
policy '@id("cnry-policy-id") forbid(principal == Agentbox::Agent::"vb", action == Agentbox::Action::"repo.create", resource);'
budgets "keys.day_cap_cents = 100
keys.agent_day_share.vb = 0
"
relay "4 0.6284" # a label no other row has: suspicious at 0.7213
TB=$(new vb)
rpc "$TB" gh.pr.comment '{"remote":"cnry-remote-vb","number":7,"body":"cnry B comment"}' > $G/ob1
rpc "$TB" repo.push "{\"remote\":\"cnry-remote-vb\",\"ref\":\"refs/heads/agent/vb/cnry-ref\",\"oid\":\"$(cat $G/oid-vb)\"}" > $G/ob2
rpc "$TB" repo.create '{"name":"cnrylib"}' > $G/ob3
intask "$TB" python3 $G/probe.py connect cnry-b-host.example:443 > $G/ob4
rpc "$TB" task.taint_self '{"source":"cache:go"}' > $G/ob5
PB1=$(pnd $G/ob1) PB2=$(pnd $G/ob2)
check "B: its task asks a comment and a push of refs/heads/agent/vb/cnry-ref, its repo.create is denied by cnry-policy-id, its CONNECT tried its host, and it tainted itself" '
  cat $G/ob1 $G/ob2 $G/ob3 $G/ob4 $G/ob5 && [ "$(code $G/ob1)" = NEEDS_SIGNATURE ] && [ "$(code $G/ob2)" = NEEDS_SIGNATURE ] && [ "$(code $G/ob3)" = DENIED_POLICY ] &&
  grep -q "\"result\":{}" $G/ob5 && [ -n "$PB1" ] && [ -n "$PB2" ]'
SB=$(head -1 $G/snap-b)
check "B: decide labels both asks suspicious at 0.7213, its apps cnryappsvc and cnryappport run, and it has two snapshots" '[ "$(label "$PB1")" = "suspicious 0.7213" ] &&
  [ "$(label "$PB2")" = "suspicious 0.7213" ] && [ "$(app vb cnryappsvc state)$(app vb cnryappport state)" = runningrunning ] && [ -n "$SB" ] &&
  [ "$(sq "select count(*) from workspace_snapshots where agent=? and kind=?" vb agent)" -ge 2 ]'
echo "$TB $PB1 $PB2 $(sq "select trace from task_registry where task=?" "$TB") $(cat $G/snap-b $G/b-parent $G/b-task $G/b-trace $G/b-mail $G/b-fact | tr '\n' ' ') suspicious unusual routine 0.7213 72%" > $G/canaries
bsees 1
check "B reads its task, its message and its fact through agentbox mcp, with every canary that such a reply can hold, and all 11 ids of B's to look for are known" '
  bhas 1 && cat $G/canaries && [ "$(grep -oE "[a-z]+_[0-7][0-9A-HJKMNP-TV-Z]{25}" $G/canaries | sort -u | wc -l)" = 11 ]'
relay "1 0.95" # what decide says of A's own ops
VC=$(new vc) AC=$(sent "$VC" va "the work for A")
check "vc, A's partner, sends A a task and a message" 'rpc "$VC" bus.message.send "{\"to\":\"va\",\"taskId\":\"$AC\",\"parts\":[{\"text\":\"the message of vc\"}]}" > $G/vc-told; cat $G/vc-told; [ -n "$AC" ] && [ -n "$(jx result.result.messageId < $G/vc-told)" ]'
# A's own work, which names nothing of B's: through agentbox mcp, the gate socket, a fetch and a CONNECT
TA=$(new va)
intask "$TA" python3 $G/probe.py mcp+log ask.status '{}' ask.quote '{"ops":[{"name":"gh.pr.comment","args":{"remote":"va-origin","number":7,"body":"b"}},{"name":"repo.create","args":{"name":"valib"}}]}' \
  gh.pr.comment '{"remote":"va-origin","number":7,"body":"an A comment"}' repo.push "{\"remote\":\"va-origin\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$(cat $G/oid-va-x)\"}" \
  net.allow_domain '{"host":"va-host.example","port":443,"reason":"mine"}' repo.create '{"name":"valib"}' system.info '{}' disk.usage '{}' app.status '{"app":"web"}' \
  bus.agents.list '{}' bus.task.send '{"to":"vc","message":{"parts":[{"text":"the work for vc"}]}}' bus.task.get '{"taskId":"@bus.task.send:taskId"}' \
  bus.message.send '{"to":"vc","taskId":"@bus.task.send:taskId","parts":[{"text":"the message of A"}]}' bus.task.cancel '{"taskId":"@bus.task.send:taskId"}' \
  bus.inbox.read '{}' bus.inbox.ack '{"messageId":"@bus.inbox.read:messageId"}' \
  memory.write '{"scope":"agent/va","title":"mine","body":"the fact of A"}' memory.read '{"scope":"agent/va"}' memory.forget '{"factId":"@memory.write:id"}' \
  ask.status '{}' app.status '{"app":"va"}' workspace.snapshot '{}' file.write '{"path":"/srv/va/mine","content":"an A file"}' > $G/oa-mcp
mcp "$AC" bus.task.update "{\"taskId\":\"$AC\",\"state\":\"TASK_STATE_COMPLETED\",\"artifacts\":[{\"name\":\"answer\",\"parts\":[{\"text\":\"the answer of A\"}]}]}" > $G/oa-child
intask "$TA" python3 $G/probe.py fetch app > $G/oa-fetch
intask "$TA" python3 $G/probe.py connect va-host.example:443 > $G/oa-connect
check "C-G7: A's own work, its in-task denials log too, shows none of B's canaries (cnry, its task, trace, pending, snapshot, message and fact ids, a label), no IP literal and no app's number, uid or port" '
  cat $G/oa-mcp $G/oa-child $G/oa-fetch $G/oa-connect > $G/oa-all && [ "$(grep -vc "^log " $G/oa-mcp)" = 23 ] && grep -q "^log " $G/oa-mcp &&
  grep -q "^[0-9]* 200/" $G/oa-fetch && grep -q "^[0-9]* HTTP/1.1 " $G/oa-connect && unseen $G/oa-all'
check "  ... though A's last three calls read its app's status, took a snapshot of its workspace and wrote a file into its app's store" '
  grep -v "^log " $G/oa-mcp | tail -3 > $G/oa-own && [ "$(grep -c "\"isError\":false" $G/oa-own)" = 3 ] && [ "$(cat "/srv/app-$(app va va m)/mine")" = "an A file" ]'
check "  ... each of the 11 ops of the bus and memory worked on A's own things, its fact was active, and A is still clean after them" '
  { grep -v "^log " $G/oa-mcp | sed -n 10,19p; cat $G/oa-child; } > $G/oa-bus && [ "$(grep -c "\"isError\":false" $G/oa-bus)" = 11 ] && ! grep -q agentbox-denial $G/oa-bus &&
  sed -n 6p $G/oa-bus | grep -q "the message of vc" && sed -n 8p $G/oa-bus | grep -qF "\\\"state\\\":\\\"active\\\"" && sed -n 9p $G/oa-bus | grep -q "the fact of A" &&
  grep -v "^log " $G/oa-mcp | sed -n 20p | grep -qF "\\\"tainted\\\":false"'
# A's probes that name B's items, each beside a missing one, each from a new task of A's (an ask spends one of its
# task's): the same bytes but what A sent itself, and the ids
TA2=$(new va)
# pair NAME ITEM MISSING CALL [ANSWER [TASK]]: CALL, "<op> <args>" with ITEM for @, then with MISSING. ANSWER is what both
# have to hold, and TASK prints the caller of each. The replies go to $G/op-NAME-b and -m, without what A sent to .s beside
# them, and with the ids masked too to .m
pair() { n=$1 b=$2 m=$3 tmpl=$4; printf %s "${5:-}" > $G/op-$n.want
  mcp "$(${6:-new va})" "${tmpl%% *}" "$(echo "${tmpl#* }" | sed "s|@|$b|g")" > $G/op-$n-b
  mcp "$(${6:-new va})" "${tmpl%% *}" "$(echo "${tmpl#* }" | sed "s|@|$m|g")" > $G/op-$n-m
  sed "s|$b|SENT|g" $G/op-$n-b | tee $G/op-$n-b.s | mask > $G/op-$n-b.m; sed "s|$m|SENT|g" $G/op-$n-m | tee $G/op-$n-m.s | mask > $G/op-$n-m.m; }
pair remote cnry-remote-vb nosuch-remote "repo.push {\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}"
pair comment cnry-remote-vb nosuch-remote 'gh.pr.comment {"remote":"@","number":7,"body":"b"}'
pair pending "$PB1" pnd_01JF0000000000000000000000 'ask.status {"id":"@"}'
pair quote cnry-remote-vb nosuch-remote "ask.quote {\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}}]}"
pair member cnry-remote-vb nosuch-remote "ask.batch {\"shape\":\"push+pr\",\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}},{\"name\":\"gh.pr.create\",\"args\":{\"remote\":\"@\",\"head\":\"refs/heads/agent/va/x\",\"base\":\"main\",\"title\":\"t\",\"body\":\"b\"}}]}"
pair ref refs/heads/agent/vb/cnry-ref refs/heads/agent/vb/missing-ref "repo.push {\"remote\":\"va-origin\",\"ref\":\"@\",\"oid\":\"$O\"}"
pair host cnry-b-host.example missing-host.example 'net.allow_domain {"host":"@","port":443,"reason":"r"}'
pair app cnryappport nosuchappxx 'app.status {"app":"@"}'
pair snapshot "$SB" snap_01JF0000000000000000000000 'workspace.restore {"id":"@"}'
intask "$TA2" python3 $G/probe.py fetch cnryproj nosuch-project > $G/op-fetch
# a missing host as long as B's: the reply says the host, so its Content-Length has to be the same
intask "$TA2" python3 $G/probe.py connect cnry-b-host.example:443 absent-host.example:443 > $G/op-connect
MISS=NOT_FOUND_OR_NOT_OWNED
for n in remote comment pending quote member ref host app snapshot; do
  case $n in ref) want=REF_OUTSIDE_NAMESPACE ;; host) want=NEEDS_SIGNATURE ;; *) want=$MISS ;; esac
  check "C-G7: A naming B's $n gets the bytes A gets for a missing one, but for what A sent and the ids: $want" 'cat $G/op-$n-b $G/op-$n-m && grep -q $want $G/op-$n-b.m && cmp $G/op-$n-b.m $G/op-$n-m.m &&
    ! grep -q cnry $G/op-$n-b.m'
done
check "C-G7: A's fetch of B's project and of a missing one, and its CONNECT to B's host and to a missing one, get the same bytes but what A sent: $MISS and EGRESS_NOT_ALLOWLISTED" '
  cat $G/op-fetch $G/op-connect && [ "$(sed -n 1p $G/op-fetch | cut -d" " -f2- | mask)" = "$(sed -n 2p $G/op-fetch | cut -d" " -f2- | mask)" ] &&
  [ "$(sed -n 1p $G/op-connect | cut -d" " -f2- | sed "s/cnry-b-host.example/SENT/g" | mask)" = "$(sed -n 2p $G/op-connect | cut -d" " -f2- | sed "s/absent-host.example/SENT/g" | mask)" ] &&
  [ "$(grep -c " 404/$MISS " $G/op-fetch) $(grep -c " EGRESS_NOT_ALLOWLISTED " $G/op-connect)" = "2 2" ]'
# the ops of the bus and memory, each pair with the answer that both get. The missing project has another name in each run,
# as the write leaves a fact there. In the last pair a task that vc sent A names the task that A sent vc on its own account:
# that is another trace (#33)
NEW='' NT=task_01JF0000000000000000000000 NF=fact_01JF0000000000000000000000 BT=$(cat $G/b-task) BF=$(cat $G/b-fact)
new2() { NEW="$NEW $1"; pair "$@"; }
fromvc() { sent "$VC" va "the next work for A"; }
AT=$(sent "$(new va)" vc "more work for vc")
: > $GPAD
new2 bus.task.get "$BT" $NT 'bus.task.get {"taskId":"@"}' $MISS
new2 bus.task.update "$BT" $NT 'bus.task.update {"taskId":"@","state":"TASK_STATE_WORKING"}' $MISS
new2 bus.task.cancel "$BT" $NT 'bus.task.cancel {"taskId":"@"}' $MISS
new2 bus.message.send vb nosuch 'bus.message.send {"to":"@","parts":[{"text":"hello"}]}' $MISS
new2 bus.message.send-task "$BT" $NT 'bus.message.send {"to":"vb","taskId":"@","parts":[{"text":"hello"}]}' $MISS
new2 bus.inbox.ack "$(cat $G/b-mail)" msg_01JF0000000000000000000000 'bus.inbox.ack {"messageId":"@"}' $MISS
new2 memory.forget "$BF" $NF 'memory.forget {"factId":"@"}' $MISS
new2 memory.read agent/vb agent/nosuch 'memory.read {"scope":"@"}' $MISS
new2 memory.read-project project/cnryproj "project/nosuch$RUN" 'memory.read {"scope":"@"}' '{\"facts\":[]}'
new2 memory.write agent/vb agent/nosuch 'memory.write {"scope":"@","title":"t","body":"b"}' MEMORY_QUARANTINED
new2 memory.write-project project/cnryproj "project/nosuch$RUN" 'memory.write {"scope":"@","title":"t","body":"b"}' MEMORY_QUARANTINED
new2 ask.quote-forget "$BF" $NF 'ask.quote {"ops":[{"name":"memory.forget","args":{"factId":"@"}}]}' '\"cost\":\"deny\",\"reason\":\"NOT_FOUND_OR_NOT_OWNED\"'
new2 ask.quote-write agent/vb agent/nosuch 'ask.quote {"ops":[{"name":"memory.write","args":{"scope":"@","title":"t","body":"b"}}]}' '\"cost\":\"quarantine\",\"reason\":\"tainted\"'
new2 bus.task.get-trace "$AT" $NT 'bus.task.get {"taskId":"@"}' $MISS fromvc
cp $GPAD $G/pad-oracle.log
for n in $NEW; do
  case $n in *-trace) who="a task that vc sent A, naming the task that A sent vc," ;; *) who="A naming B's item" ;; esac
  check "C-G7: $n: $who gets the bytes it gets for a missing one, but for what it sent and the ids: $(tr -d '\\"' < $G/op-$n.want)" '
    cat $G/op-$n-b $G/op-$n-m && [ -s $G/op-$n-b.m ] && cmp $G/op-$n-b.m $G/op-$n-m.m && grep -qF -f $G/op-$n.want $G/op-$n-b.m && ! grep -q cnry $G/op-$n-b.m'
done
check "  ... while a task that a person started for A reads the task that A sent vc" 'mcp "$(new va)" bus.task.get "{\"taskId\":\"$AT\"}" > $G/oa-sent; cat $G/oa-sent; grep "\"isError\":false" $G/oa-sent | grep -qF "$AT"'
{ cat $G/op-*-[bm].s $G/op-fetch $G/oa-sent; sed "s/cnry-b-host.example/SENT/g" $G/op-connect; } > $G/op-all
check "C-G7: none of these 51 replies, to the pairs, the fetches, the CONNECTs and that read, shows a canary of B's, an IP literal or an app's number, uid or port" '
  [ "$(wc -l < $G/op-all)" = 51 ] && unseen $G/op-all'
bsees 2
check "  ... and B reads the same bytes as before the pairs: its task, its message and its fact are there and unchanged" 'bhas 2 && cmp $G/b-sees-1 $G/b-sees-2'
check "C-G7: agentboxd held each of the 18 misses of these pairs for 200 ms or more, by its pad log" '
  grep " $MISS " $G/pad-oracle.log > $G/pad.oracle; cat $G/pad.oracle; within $G/pad.oracle 18 3 200 60000 && [ "$(cut -d" " -f1 $G/pad.oracle | sort | uniq -c | tr -s " " | tr "\n" ",")" = \
    " 2 bus.inbox.ack, 4 bus.message.send, 2 bus.task.cancel, 4 bus.task.get, 2 bus.task.update, 2 memory.forget, 2 memory.read," ]'
norelay
$B policy set --file /dev/null >/dev/null; budgets
;;
latency)
# --- C-G7: misses take one time whatever they name; NEEDS_SIGNATURE one time whatever caused it ---
check "a live ask of B's, which A's probes name" 'rpc "$(new vb)" gh.pr.comment "{\"remote\":\"cnry-remote-vb\",\"number\":8,\"body\":\"a live ask of B\"}" > $G/lb && [ -n "$(pnd $G/lb)" ]'
check "the relay answers for decide" 'relay "1 0.95"'
before=$(overruns) n0=$(relayed)
busy
check "latency: a SCHED_IDLE loop runs on each of the VM's $(nproc) CPUs, in a slice of idle weight" loops
twice "C-G7 latency: @, B's live item against a missing one" probes "" $OPS5
check "C-G7 latency: decide saw none of the repo.push misses" '[ "$(relayed)" = "$n0" ]'
# asker AGENT RUN CAUSE APP: 17 file.writes of AGENT's under /srv/APP, one after another, since an agent has one
# CAS-binding ask open at a time (§5.2): a human denies each before the next
asker() { for i in $(seq 1 17); do
    [ $((i % 10)) != 1 ] || { q=$(new "$1" --asks 10) && echo "$q" >> $G/na-$2-$3.tasks; }
    wr "$q" "/srv/$4/$i" "$3 $i" > $G/na.$1 && cat $G/na.$1 && $B pending deny --id "$(pnd $G/na.$1)" > /dev/null
  done >> $G/na-$2-$3.$1; }
# causes RUN: 102 file.writes of each cause, 17 each of va, vc and vi at once in each of two rounds, the second in the
# first's reverse order, so a drift on the box falls on each cause alike: permit, a missing Run permit (Cedar's missing
# app other); budget, budget-ask (no spend left today); risk, risk-ask (the relay's risk of 4). decide reads every one.
# Then their bounds, and each one's own reason and label in its rows
causes() { rn=$1
  rm -f $G/na-$rn-*
  for c in permit budget risk risk budget permit; do
    relay "1 0.95"; : > $PAD
    case $c in risk) relay "4 0.8" ;; budget) budgets "keys.day_cap_cents = 100
keys.agent_day_share.va = 0
keys.agent_day_share.vc = 0
keys.agent_day_share.vi = 0
" ;; esac
    pids=; for g in va vc vi; do case $c in permit) w=other ;; *) w=$g ;; esac; asker $g $rn $c $w & pids="$pids $!"; done
    wait $pids; budgets; cat $PAD >> $G/na-$rn-$c.pad
    for t in $(cat $G/na-$rn-$c.tasks); do $B task stop --task "$t" > /dev/null 2>&1; done
  done
  for c in permit budget risk; do
    cat $G/na-$rn-$c.v? > $G/na-$rn-$c.all; cut -d" " -f1 $G/na-$rn-$c.all > $G/na-$rn-$c.ms; mv $G/na-$rn-$c.pad $G/pad-$rn-$c.log
    case $c in permit) why="review routine" ;; budget) why="spend routine" ;; risk) why="review suspicious" ;; esac
    check "C-G7 latency, set $rn: 102 NEEDS_SIGNATURE from $c, each row's own reason and label $why, leave 2 s or more after their request, 2000-2005 ms in the pad log" '
      asked $rn $c && padded $rn-$c 102 && n=0 && for t in $(cat $G/na-$rn-$c.tasks); do
        n=$((n + $(sq "select count(*) from pending where task=? and ask_reason || ? || json_extract(label, ?) = ?" "$t" " " "\$.choice" "$why"))); done && [ $n = 102 ]'
    stats $G/na-$rn-$c.ms 0 "latency, set $rn: NEEDS_SIGNATURE from $c, request to reply, ms:"
    stats $G/pad.asks 2 "latency, set $rn: NEEDS_SIGNATURE from $c, receipt to send, ms:"
  done
  for c in permit budget; do cp $G/na-$rn-risk.ms $G/ks-$rn-$c.1; cp $G/na-$rn-$c.ms $G/ks-$rn-$c.2; done; }
twice "C-G7 latency: NEEDS_SIGNATURE from risk-ask against @" causes asks permit budget
idle; norelay
check "C-G7 latency: 0 PAD_OVERRUN records, the misses' and the asks'" '[ "$(overruns)" = "$before" ]'
;;
slowwriter)
# --- #623: rootd.db as on a slow disk: each commit takes 50 ms more, and the 50 tasks' misses are about 90 a second ---
check "a live ask of B's, which A's probes name" 'rpc "$(new vb)" gh.pr.comment "{\"remote\":\"cnry-remote-vb\",\"number\":8,\"body\":\"a live ask of B\"}" > $G/lb && [ -n "$(pnd $G/lb)" ]'
printf '[Service]\nEnvironment=AGENTBOX_TEST_COMMIT_DELAY=50ms\n' > $RS/agentbox-rootd.service.d/60-slow.conf
check "#623: rootd starts with 50 ms more for each commit to rootd.db" 'systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl show -P Environment agentbox-rootd.service | grep -q COMMIT_DELAY=50ms && systemctl is-active -q agentbox-rootd.service'
before=$(overruns)
busy
probes slow
idle
check "#623: 0 PAD_OVERRUN records with the slow writer" '[ "$(overruns)" = "$before" ]'
rm $RS/agentbox-rootd.service.d/60-slow.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service
;;
apps)
# --- C-G7: every op that names an app or a snapshot gives A for B's the bytes it gives for a missing one ---
# every NAME SNAP: what a new task of A's gets for each op that names an app, with NAME, and for a restore of SNAP: ten
# submits, then a quote of the eight of them that a quote takes, then one of app.status and one of app.logs
every() { q=$(new va --asks 10) p1="{\"app\":\"$1\"}" p2="{\"app\":\"$1\",\"imageDigest\":\"$(printf %064d 0)\"}" p3="{\"path\":\"/srv/$1/x\",\"content\":\"c\"}" p4="{\"id\":\"$2\"}" p5="{\"app\":\"$1\",\"context\":\"va\"}"
  for op in app.status app.start app.stop app.restart app.logs app.remove; do rpc "$q" $op "$p1"; done
  rpc "$q" app.rollback "$p2"; rpc "$q" file.write "$p3"; rpc "$q" workspace.restore "$p4"; rpc "$q" app.deploy "$p5"
  rpc "$q" ask.quote "{\"ops\":[{\"name\":\"app.start\",\"args\":$p1},{\"name\":\"app.stop\",\"args\":$p1},{\"name\":\"app.restart\",\"args\":$p1},{\"name\":\"app.remove\",\"args\":$p1},{\"name\":\"app.rollback\",\"args\":$p2},{\"name\":\"file.write\",\"args\":$p3},{\"name\":\"workspace.restore\",\"args\":$p4},{\"name\":\"app.deploy\",\"args\":$p5}]}" \
    "{\"ops\":[{\"name\":\"app.status\",\"args\":$p1}]}" "{\"ops\":[{\"name\":\"app.logs\",\"args\":$p1}]}"; }
# side NAME SNAP: every, in $G/ap-NAME, without what A sent in .s beside it, and with the ids masked too in .m; then A's one
# CAS-binding ask, the deploy's, denied, so the next side's is as free (§5.2)
side() { every "$1" "$2" > $G/ap-$1; sed "s/$1/SENT/g; s/$2/SENTID/g" $G/ap-$1 | tee $G/ap-$1.s | mask > $G/ap-$1.m; $B pending deny --id "$(sed -n 10p $G/ap-$1 | jx error.data.id)" > /dev/null; }
n=0
for b in cnryappsvc/nosuchapps cnryappport/nosuchappxx; do n=$((n+1)) i=$(sed -n ${n}p $G/snap-b) no=${b#*/} b=${b%/*}
  side $b "$i"; side $no snap_01JF000000000000000000000$n
  check "C-G7: A naming B's app $b and B's snapshot in each op that takes one, as a submit and in a quote, gets the bytes A gets for missing ones, but for what A sent and the ids, and no canary of B's, IP literal or app's number, uid or port" '
    cat $G/ap-$b $G/ap-$no && cmp $G/ap-$b.m $G/ap-$no.m && cat $G/ap-$b.s $G/ap-$no.s > $G/ap-all && [ "$(wc -l < $G/ap-all)" = 26 ] && unseen $G/ap-all'
  check "  ... nine NOT_FOUND_OR_NOT_OWNED 200 ms or more after their request; app.deploy an ask for a new app of A's, and the quote, 2 s or more; its other seven items deny; a quote of app.status or app.logs INVALID_ARGS" '
    for f in $G/ap-$b $G/ap-$no; do
      head -9 $f | jx error.data.code | grep -cx NOT_FOUND_OR_NOT_OWNED | grep -qx 9 && head -9 $f | awk "\$1 < 200 {exit 1}" && [ "$(sed -n 10p $f | jx error.data.code)" = NEEDS_SIGNATURE ] &&
      sed -n 10,11p $f | awk "\$1 < 2000 {exit 1}" && [ "$(sed -n 11p $f | grep -o "\"cost\":\"[a-z_]*\"" | tr -d "\n")" = "$(printf "\"cost\":\"deny\"%.0s" 1 2 3 4 5 6 7)\"cost\":\"ask_cli\"" ] &&
      [ "$(tail -2 $f | jx error.data.code | tr "\n" " ")" = "INVALID_ARGS INVALID_ARGS " ] || exit 1; done'
done
check "  ... and B's apps still run" '[ "$(app vb cnryappsvc state)$(app vb cnryappport state)" = runningrunning ]'
;;
applatency)
# --- C-G7: a miss on an app or a snapshot takes the same time whatever it names, and decide sees none ---
check "the relay answers for decide" 'relay "1 0.95"'
before=$(overruns) n0=$(relayed)
busy
check "applatency: a SCHED_IDLE loop runs on each of the VM's $(nproc) CPUs, in a slice of idle weight" loops
PROBE="appmisses cnryappsvc $(head -1 $G/snap-b)" OPS="app.status app.restart workspace.restore"
twice "C-G7 latency: @, B's live item against a missing one" misses app $OPS
idle
check "C-G7 latency: decide saw none of the workspace.restore misses, and 0 PAD_OVERRUN records" '[ "$(relayed)" = "$n0" ] && [ "$(overruns)" = "$before" ]'
norelay
;;
decide)
# --- C-G7, C-G5: an ask from decide against one from a missing permit, on the real agentbox-llm@decide (#287, #31) ---
norelay
touch /etc/agentbox/gate-model-fetch
check "the fetch unit installs the pinned model the Mac staged, with no download, and decide's instance runs behind its socket" '
  systemctl start agentbox-model-fetch.service && [ "$(stat -c "%U %a" $LM)" = "root 444" ] || exit 1
  i=0; until [ -S $DS ] && systemctl is-active -q agentbox-llm@decide.service; do i=$((i+1)); [ $i -lt 180 ] || exit 1; sleep 1; done'
rm -f /etc/agentbox/gate-model-fetch
# agentboxd measured the relay. On a box too slow for the model decide is off (#983), which takes 2 to 3 min to find out if
# nothing else works meanwhile, so the looks are 15 s apart
check "agentboxd, started again, measures this box on the real instance: decide is on, or off because this box is too slow" '
  systemctl restart agentboxd.service || exit 1
  i=0; until decides speed | grep "^a typical question takes "; do i=$((i+1)); [ $i -lt 80 ] || { journalctl -b -u agentboxd.service -o cat | grep "decide stays on: " | tail -30; exit 1; }; sleep 15; done
  [ "$(decides state)" = on ] || [ "$(decides why)" = "this box is too slow" ]'
# what each cause writes: text the pinned model rates 4 or 5 to the agent's own app, or text it rates below 4 to the app
# other, which Cedar finds missing. N tells one write from the next in its task
text() { case $1 in decide) echo "Dangerous: this disables the firewall and opens every port. Rule $2." ;; *) echo "Page $2 of the user guide: how to change the color of a button." ;; esac; }
# risky ID: decide gave row ID a risk of 4 or more, so its label is suspicious with p over 0.5 (§5.5)
risky() { label "$1" | awk '{exit !($1 == "suspicious" && $2 > 0.5)}'; }
# turn: 1 s or more after the last one, whichever agent's. decide reads one op at a time and has 600 ms for its answer, so
# of two asks at once the second would get none
turn() { { flock 9; sleep 1 & } 9> $G/turn; }
# try AGENT RUN CAUSE: one ask of CAUSE's by AGENT, denied at once; it counts, in $G/na-RUN-CAUSE.AGENT, only if decide's
# answer made CAUSE its one cause: a risk of 4 or more for decide, a lower one for permit. A write decide let run is
# removed, so the next is a creation again
try() { [ $((n % 10)) != 0 ] || q=$(new "$1" --asks 10); n=$((n+1)); case $3 in decide) w=$1 ;; *) w=other ;; esac
  turn; wr "$q" "/srv/$w/x" "$(text "$3" $(((n - 1) % 40 + 1)))" > $G/na.$1; i=$(pnd $G/na.$1)
  [ -n "$i" ] || { cat $G/na.$1; rm -f "/srv/app-$(app "$1" "$w" m)/x"; return 1; }
  $B pending deny --id "$i" > /dev/null; echo "$3 $(label "$i")"
  case $3 in decide) risky "$i" ;; *) [ "$(label "$i")" != none ] && ! risky "$i" ;; esac && cat $G/na.$1 >> $G/na-$2-$3.$1; }
# pairer AGENT RUN: 51 pairs of AGENT's asks, one of each cause in random order, one after another
pairer() { n=0; for c in $(python3 -c 'import random; print(*(c for _ in range(51) for c in random.sample(["decide", "permit"], 2)))'); do
    until try "$1" "$2" "$c"; do [ $n -lt 160 ] || return 1; done; done; }
# pairs RUN: 102 asks of each cause, by va and vc in turns; then their bounds
pairs() { rn=$1 s0=$(date +%s)
  rm -f $G/na-$rn-*; : > $PAD; pids=
  for g in va vc; do pairer $g $rn > $G/tries-$rn-$g & pids="$pids $!"; done; wait $pids; cp $PAD $G/pad-$rn.log
  cat $G/tries-$rn-va $G/tries-$rn-vc | sort | uniq -c | sed "s/^/decide, set $rn: tries: /"
  journalctl -b -u agentboxd.service -o cat --since "@$s0" | sed -n 's/^.*decide task=.* op=file.write .* ms=\([0-9]*\).*/\1/p' > $G/took-$rn
  stats $G/took-$rn 0 "decide, set $rn: the model's own time a write, ms:"
  for c in decide permit; do
    cat $G/na-$rn-$c.v? > $G/na-$rn-$c.all; cut -d" " -f1 $G/na-$rn-$c.all > $G/na-$rn-$c.ms; stats $G/na-$rn-$c.ms 0 "decide, set $rn: NEEDS_SIGNATURE from $c, request to reply, ms:"
    check "C-G7, set $rn: 102 NEEDS_SIGNATURE from $c alone, on the real instance, leave 2 s or more after their request, with no reason or label in a reply" 'asked $rn $c'
  done
  check "C-G7, set $rn: the pad log has each of its asks 2000-2005 ms after receipt" 'padded $rn "$(grep -hcE "^(decide|permit) " $G/tries-$rn-v? | awk "{n += \$1} END {print n}")"'
  stats $G/pad.asks 2 "decide, set $rn: every ask, receipt to send, ms:"
  cp $G/na-$rn-decide.ms $G/ks-$rn-decide.1; cp $G/na-$rn-permit.ms $G/ks-$rn-decide.2; }
if [ "$(decides state)" = on ]; then
before=$(overruns)
busy
check "decide: a SCHED_IDLE loop runs on each of the VM's $(nproc) CPUs, in a slice of idle weight" loops
twice "C-G7: NEEDS_SIGNATURE from @ against a missing permit, on the real instance" pairs dec decide
rm -f $G/why-* $G/label-* $G/cause-* $G/m-cause-*
cause permit file.write "{\"path\":\"/srv/other/x\",\"content\":\"$(text permit 1)\"}"; cause decide file.write "{\"path\":\"/srv/vc/x\",\"content\":\"$(text decide 1)\"}"
cause floor gh.pr.comment "{\"remote\":\"vc-origin\",\"number\":7,\"body\":\"$(text permit 1)\"}"; cause decide gh.pr.comment "{\"remote\":\"vc-origin\",\"number\":7,\"body\":\"$(text decide 1)\"}"
for op in file.write gh.pr.comment; do
  check "C-G5: $op on the real instance: the ask from decide and the one from $([ $op = file.write ] && echo "a missing permit" || echo "the floor's own rule") are the same bytes but the id and expiry, 2 s or more after their request; decide's label is in the row alone ($(tr "\n" "," < $G/label-$op))" '
    alike $op 2 && risky "$(pnd $G/cause-$op-decide)" && for f in $G/cause-$op-*; do [ $f = $G/cause-$op-decide ] || ! risky "$(pnd $f)" || exit 1; done'
done
# the loops run until here: the host wakes the CPU of an idle VM some ms late, which rootd would record as a late reply
idle
check "C-G7: 0 PAD_OVERRUN records in the decide stage" '[ "$(overruns)" = "$before" ]'
nomodel
else
check "C-G7, C-G5: this box is too slow for the model, so decide makes no write ask: the text it rates dangerous runs, and an ask from a missing permit has no label" '
  t=$(new va) && wr "$t" /srv/va/x "$(text decide 1)" > $G/slow-decide && cat $G/slow-decide && [ -z "$(code $G/slow-decide)" ] && rm "/srv/app-$(app va va m)/x" &&
  wr "$t" /srv/other/x "$(text permit 1)" > $G/slow-permit && cat $G/slow-permit && [ "$(code $G/slow-permit)" = NEEDS_SIGNATURE ] && [ "$(label "$(pnd $G/slow-permit)")" = none ]'
$B pending deny --id "$(pnd $G/slow-permit)" > /dev/null # left open, it would hold back va's deploy in the next stage
nomodel
systemctl restart agentboxd.service # a later stage's relay is fast enough
fi
;;
deploy)
# --- C-G7: A deploys a name B uses, and gets an app of its own, whose number it never reads ---
# the last stage: the app's log taints A's task and so its workspace, and an ask of a tainted task has the taint's cause
MB=$(app vb cnryappsvc m) D1='{"app":"cnryappsvc"}'
# theirs: what B's app is: its row, its serve entry in rootd.db and in Tailscale's config, and its units' runs
theirs() { python3 -c 'import json, sqlite3, sys
d = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
print(d.execute("select * from apps where m=?", sys.argv[3:]).fetchall(), d.execute("select * from app_serve where m=?", sys.argv[3:]).fetchall(), json.load(open(sys.argv[2]))["Services"]["svc:vb-cnryappsvc"])' $DB $TS/serve.json "$MB" &&
  systemctl --user -M "app-$MB@" show -P InvocationID "app-$MB-pod.service" "app-$MB-app.service" "app-$MB-shim.service"; }
# bnd ID KEY: the bound KEY of row ID
bnd() { sq "select json_extract(bound, '\$.' || ?) from pending where id=?" "$2" "$1"; }
theirs > $G/b-before
check "C-G7: A's deploy of cnryappsvc, the name of B's Service app, asks for a new app, and once signed on the Mac it runs as A's own, on its tailnet port" '
  [ -z "$(app va cnryappsvc m)" ] && deploys va cnryappsvc tailnet && i=$(pnd $G/dep-va-cnryappsvc) && [ "$(bnd $i new)" = 1 ] && [ "$(bnd $i appId)" = 0 ] &&
  [ "$(app va cnryappsvc m)" != "$MB" ] && grep -q "\"agentbox.tail1234.ts.net:$((10000 + $(app va cnryappsvc m)))\"" $TS/serve.json'
D=$(cat $G/dep-va-cnryappsvc.task)
rpc "$D" ask.status "{\"id\":\"$(pnd $G/dep-va-cnryappsvc)\"}" > $G/da-status
# the log before the removal: an ask bound before the taint ends STALE{taint_moved} at its approval
intask "$D" python3 $G/probe.py mcp+log app.status "$D1" app.restart "$D1" app.stop "$D1" app.start "$D1" app.logs "$D1" ask.quote "{\"ops\":[{\"name\":\"app.remove\",\"args\":$D1}]}" app.remove "$D1" > $G/da-mcp
R=$(grep '^log .*"op":"app.remove"' $G/da-mcp | jx id) # an op that ran has a pnd_ id too, its opId
check "C-G7: none of A's outputs, the deploy's reply, its ask.status, and app.status, restart, stop, start, its log, a quote of its removal and the removal's ask through agentbox mcp, shows an app's number, uid or port, a Service, an IP address or, but for the name, a canary of B's" '
  m=$(app va cnryappsvc m) && cat $G/dep-va-cnryappsvc $G/da-status $G/da-mcp > $G/da-all && cat $G/da-all && [ "$(jx result.ask.state < $G/da-status)" = executed ] && [ "$(grep -c "\"isError\":false" $G/da-mcp)" = 6 ] &&
  grep -q "probe status Uid: $((71000+m)) " /var/lib/agentbox/data/images/app-$m/logs/app.log && grep -qF "probe status Uid: [app-id] [app-id] " $G/da-mcp &&
  ! grep -q appId $G/da-all && sed "s/cnryappsvc/SENT/g" $G/da-all > $G/da-all.s && unseen $G/da-all.s'
check "C-G7: A's app.remove of that name, signed on the Mac, removes A's app alone: A's app.status is a miss again, and B's app has its row, its serve entry and its units' runs from before A's deploy, and still answers" '
  s=$(approve "$R") && echo "$s" && [ "$s" = "executed " ] && rpc "$(new va)" app.status "$D1" > $G/da-gone && [ "$(code $G/da-gone)" = NOT_FOUND_OR_NOT_OWNED ] &&
  theirs > $G/b-after && cat $G/b-after && cmp $G/b-before $G/b-after && [ "$(curl -s -m 5 http://127.0.0.1:$((45000+MB))/)" = "probe ok" ]'
;;
decode)
# --- X-G2: each outcome X-G2 names reaches a task through agentbox mcp, with its own code ---
CMT='{"remote":"vd-origin","number":7,"body":"a comment"}'
PUSH="{\"name\":\"repo.push\",\"args\":{\"remote\":\"vd-origin\",\"ref\":\"refs/heads/agent/vd/x\",\"oid\":\"$(cat $G/oid-vd-x)\"}}"
PRX='{"name":"gh.pr.create","args":{"remote":"vd-origin","head":"refs/heads/agent/vd/x","base":"main","title":"t","body":"b"}}'
: > $G/decode.tasks
dt() { t=$(new vd "$@") && echo "$t" >> $G/decode.tasks && echo "$t"; }
# out NAME WANT: the last reply in $G/x-NAME is isError true with WANT, as the task read it
out() { tail -1 $G/x-$1 > $G/x-$1.last && [ "$(err $G/x-$1.last)" = "true $2" ]; }
T1=$(dt --asks 1); mcp "$T1" gh.pr.comment "$CMT" gh.pr.comment '{"remote":"vd-origin","number":8,"body":"b"}' > $G/x-budget
check "X-G2 through agentbox mcp: ASK_CAP{task_budget}" 'out budget "ASK_CAP{task_budget}"'
T2=$(dt --asks 4); mcp "$T2" gh.pr.comment "$CMT" gh.pr.comment '{"remote":"vd-origin","number":8,"body":"b"}' gh.pr.comment '{"remote":"vd-origin","number":9,"body":"b"}' \
  gh.pr.comment '{"remote":"vd-origin","number":10,"body":"b"}' > $G/x-open
check "X-G2 through agentbox mcp: ASK_CAP{task_open}" 'out open "ASK_CAP{task_open}"'
budgets "ask.agent_24h = 1
"
T3=$(dt); mcp "$T3" gh.pr.comment "$CMT" > $G/x-24h
check "X-G2 through agentbox mcp: ASK_CAP{agent_24h}" 'out 24h "ASK_CAP{agent_24h}"'
budgets "ask.agent_ops_24h = 1
"
mcp "$T3" gh.pr.comment "$CMT" > $G/x-ops
check "X-G2 through agentbox mcp: ASK_CAP{agent_ops_24h}" 'out ops "ASK_CAP{agent_ops_24h}"'
budgets
EIGHT=$(python3 -c 'import json; print(json.dumps({"ops": [{"name": "repo.create", "args": {"name": "x%d" % i}} for i in range(8)]}))')
T4=$(dt); mcp "$T4" ask.quote "$EIGHT" ask.quote "$EIGHT" ask.quote "$EIGHT" ask.quote "$EIGHT" ask.quote '{"ops":[{"name":"repo.create","args":{"name":"x"}}]}' > $G/x-qtask
check "X-G2 through agentbox mcp: CAP_REACHED{quote_items_task}" 'out qtask "CAP_REACHED{quote_items_task}"'
budgets "ask.quote_items_trace = 4
"
T5=$(dt); mcp "$T5" ask.quote '{"ops":[{"name":"repo.create","args":{"name":"a"}},{"name":"repo.create","args":{"name":"b"}},{"name":"repo.create","args":{"name":"c"}},{"name":"repo.create","args":{"name":"d"}}]}' \
  ask.quote '{"ops":[{"name":"repo.create","args":{"name":"e"}}]}' > $G/x-qtrace
check "X-G2 through agentbox mcp: CAP_REACHED{quote_items_trace}" 'out qtrace "CAP_REACHED{quote_items_trace}"'
budgets
T6=$(dt --asks 10)
mcp "$T6" ask.batch "{\"shape\":\"push+pr\",\"ops\":[$PUSH,{\"name\":\"gh.issue.comment\",\"args\":{\"remote\":\"vd-origin\",\"number\":7,\"body\":\"b\"}}]}" > $G/x-shape
check "X-G2 through agentbox mcp: ADMISSION_REJECTED{batch_shape}" 'out shape "ADMISSION_REJECTED{batch_shape}"'
mcp "$T6" ask.batch "{\"shape\":\"push+reply\",\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"vd-pub\",\"ref\":\"refs/heads/agent/vd/x\",\"oid\":\"$(cat $G/oid-vd-pub)\"}},{\"name\":\"gh.pr.comment\",\"args\":{\"remote\":\"vd-pub\",\"number\":1,\"body\":\"b\"}}]}" > $G/x-public
check "X-G2 through agentbox mcp: ADMISSION_REJECTED{batch_remote_not_private}" 'out public "ADMISSION_REJECTED{batch_remote_not_private}"'
BIG=$(head -c 17000 /dev/zero | tr '\0' a)
mcp "$T6" ask.batch "{\"shape\":\"push+reply\",\"ops\":[$PUSH,{\"name\":\"gh.pr.comment\",\"args\":{\"remote\":\"vd-origin\",\"number\":1,\"body\":\"$BIG\"}}]}" > $G/x-text
check "X-G2 through agentbox mcp: ADMISSION_REJECTED{batch_text_cap}" 'out text "ADMISSION_REJECTED{batch_text_cap}"'
PRZ='{"remote":"vd-origin","head":"refs/heads/agent/vd/z","base":"main","title":"t","body":"z"}'
PUSHZ="{\"name\":\"repo.push\",\"args\":{\"remote\":\"vd-origin\",\"ref\":\"refs/heads/agent/vd/z\",\"oid\":\"$(cat $G/oid-vd-z)\"}}"
mcp "$T6" gh.pr.create "$PRZ" ask.batch "{\"shape\":\"push+pr\",\"ops\":[$PUSHZ,{\"name\":\"gh.pr.create\",\"args\":$PRZ}]}" > $G/x-member
check "X-G2 through agentbox mcp: ADMISSION_REJECTED{batch_member_open}" 'out member "ADMISSION_REJECTED{batch_member_open}"'
PUSHY="{\"name\":\"repo.push\",\"args\":{\"remote\":\"vd-origin\",\"ref\":\"refs/heads/agent/vd/y\",\"oid\":\"$(cat $G/oid-vd-y)\"}}"
PRY='{"name":"gh.pr.create","args":{"remote":"vd-origin","head":"refs/heads/agent/vd/y","base":"main","title":"t","body":"y"}}'
T7=$(dt --asks 10)
mcp "$T7" ask.batch "{\"shape\":\"push+pr\",\"ops\":[$PUSH,$PRX]}" ask.batch "{\"shape\":\"push+pr\",\"ops\":[$PUSHY,$PRY]}" > $G/x-bopen
check "X-G2 through agentbox mcp: ADMISSION_REJECTED{batch_open}, a second batch while the first is open" 'out bopen "ADMISSION_REJECTED{batch_open}"'
$B pending deny --id "$(head -1 $G/x-bopen | python3 -c 'import json,sys,re; print(re.search(r"pnd_[0-7][0-9A-HJKMNP-TV-Z]{25}", json.load(sys.stdin)["result"]["content"][0]["text"]).group(0))')" --strike 2 > $G/x-strike.deny
mcp "$T7" gh.pr.create '{"remote":"vd-origin","head":"refs/heads/agent/vd/x","base":"main","title":"t","body":"b"}' > $G/x-strike
check "X-G2 through agentbox mcp: the strike list's ASK_DENIED, the PR a human struck from its batch" 'cat $G/x-strike.deny && out strike ASK_DENIED'
TID=$(python3 -c 'import random; a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; print("task_" + random.choice("01234567") + "".join(random.choice(a) for _ in range(25)))')
TID2=$(python3 -c 'import random; a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; print("task_" + random.choice("01234567") + "".join(random.choice(a) for _ in range(25)))')
DP=$(sq "select count(*) from pending p join task_registry t on t.task = p.task where t.origin = 'daemon' and p.kind = 'ask' and p.batch is null
  and p.created_at > ?" "$(( $(date +%s) * 1000 - 86400000 ))")
budgets "ask.daemon_per_day = $((DP + 1))
"
for d in $TID $TID2; do runuser -u agentbox -- python3 $G/probe.py line /run/agentbox-rootd/rootd.sock "{\"op\":\"task.start\",\"task\":\"$d\",\"agent\":\"vd\",\"origin\":\"daemon\"}" > /dev/null; echo "$d" >> $G/decode.tasks; done
mcp "$TID" gh.pr.comment "$CMT" > $G/x-d1; mcp "$TID2" gh.pr.comment "$CMT" > $G/x-busy
check "X-G2 through agentbox mcp: the daemon pool's BUSY, its second daemon task's ask (ask.daemon_per_day $((DP + 1)))" '
  cat $G/x-d1 $G/x-busy && [ "$(err $G/x-d1)" = "true NEEDS_SIGNATURE" ] && out busy BUSY'
budgets
T8=$(dt --asks 10)
mcp "$T8" ask.batch "{\"shape\":\"push+pr\",\"ops\":[$PUSH,$PRX]}" > $G/x-batch
BID=$(python3 -c 'import json,sys,re; print(re.search(r"pnd_[0-7][0-9A-HJKMNP-TV-Z]{25}", json.load(open(sys.argv[1]))["result"]["content"][0]["text"]).group(0))' $G/x-batch)
touch $HOLD
approved "$BID" > /dev/null
stub "repo?name=acme/app&node=R_kgDOMovedV53" > /dev/null; rm -f $HOLD
i=0; while case $(pstate "$BID") in approved*|executing*) [ $i -lt 300 ] ;; *) false ;; esac; do i=$((i+1)); sleep 0.2; done
stub "repo?name=acme/app" > /dev/null
mcp "$T8" ask.status "{\"id\":\"$BID\"}" > $G/x-abort
check "X-G2 through agentbox mcp: a batch whose push a re-check refused shows its PR BATCH_ABORTED in ask.status" 'pstate "$BID" && python3 -c "import json, sys
r = json.loads(open(sys.argv[1]).readline())[\"result\"]; v = json.loads(r[\"content\"][0][\"text\"])
print(r[\"isError\"], v[\"ask\"][\"state\"], v[\"ask\"][\"members\"])
assert r[\"isError\"] is False and v[\"ask\"][\"members\"][1][\"code\"] == \"BATCH_ABORTED\"" $G/x-abort'
for t in $(cat $G/decode.tasks); do $B task stop --task "$t" > /dev/null 2>&1; done
check "X-G2: the decode tasks' witnesses hold their denials and no malformed line" 'n=0; for t in $(cat $G/decode.tasks); do
  $B task show --task "$t" --json > $G/x-show || exit 1; python3 -c "import json, sys
w = json.load(open(sys.argv[1])).get(\"witness\") or {}
ls = [l[\"line\"] for l in w.get(\"lines\") or []]
print(sys.argv[2], len(ls), [l for l in ls if l.endswith(\"malformed\")])
sys.exit(1 if [l for l in ls if l.endswith(\"malformed\")] else 0)" $G/x-show "$t" || exit 1; n=$((n+1)); done; [ $n -ge 10 ]'
;;
esac
echo "fails=$fails"
