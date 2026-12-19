#!/bin/sh
# The box half of hack/v53-gate.sh, run as root on the VM after hack/git-gate/checks.sh setup (#26), with UP and TOKEN,
# the stub's port and token, in the environment: setup readies the box, and asks, isolation, oracle, latency and decode
# run the gate's items. probe.py and ks.py are beside it in /run/v53. Prints PASS/FAIL lines, then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/v53 B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db A=/var/lib/agentbox/audit GIT=/var/lib/agentbox/git WR=/var/lib/agentbox/v53-writes
PAD=/var/lib/agentbox/v53-pad.log HOLD=/var/lib/agentbox/v53-claim-hold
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
mask() { sed -E -e 's/(dn|pnd|task|trace|op)_[0-7][0-9A-HJKMNP-TV-Z]{25}/\1_X/g' -e 's/"(expiresAt|createdAt)":[0-9]+/"\1":0/g' \
  -e 's/\\"(expiresAt|nonce)\\":(\\"[0-9a-f]{32}\\"|[0-9]+)/\\"\1\\":X/g' -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z/TIME/g' \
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
# err FILE: a tools/call reply's isError and its denial's code{what}, as the task reads them
err() { python3 -c 'import json, sys
r = json.loads(open(sys.argv[1]).readline())["result"]
d = json.loads(r["content"][0]["text"].split("agentbox-denial/v1 ", 1)[1]) if "agentbox-denial/v1 " in r["content"][0]["text"] else {}
print(str(r["isError"]).lower(), d.get("code", "") + ("{" + d["what"] + "}" if d.get("what") else ""))' "$1"; }
# budgets [LINES]: budgets.toml with room for many asks, and LINES, which may set those keys instead
budgets() { { for k in "ask.agent_24h = 100000" "ask.agent_ops_24h = 100000" "ask.daemon_per_day = 1000"; do
    case ${1:-} in *"${k%% *} "*) ;; *) echo "$k" ;; esac; done; printf '%s' "${1:-}"; } | $B budget set >/dev/null; }
policy() { printf '%s\n' "$1" > $G/policy.cedar && $B policy set --file $G/policy.cedar >/dev/null && sleep 2; }
# gate_env VARS...: agentboxd with its own drop-in's environment and VARS. Every app a request names is the task
# agent's own for Cedar, but other, which the strict test hook makes missing: a write to /srv/other/ asks for want of
# a Run permit, while rootd resolves the agent's app other and would run it (#746)
gate_env() { printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh AGENTBOX_TEST_MISSING_APPS=other %s\n' "$*" > $RS/agentboxd.service.d/50-v53.conf &&
  systemctl daemon-reload && systemctl restart agentboxd.service && systemctl is-active -q agentboxd.service; }
# mkcommit AGENT PROJECT REF: a commit at REF in the agent's local repo, written as agentbox-git writes them; its OID
mkcommit() { runuser -u agentbox-git -- env GIT_AUTHOR_NAME=v53 GIT_AUTHOR_EMAIL=v53@gate.example GIT_COMMITTER_NAME=v53 GIT_COMMITTER_EMAIL=v53@gate.example \
  sh -c 'cd "$1" && t=$(git hash-object -w -t tree /dev/null) && c=$(echo "$2" | git commit-tree "$t") && git update-ref "$2" "$c" && echo "$c"' sh "$GIT/$1/$2.git" "$3"; }
# the laptop's approvals, as hack/git-gate/checks.sh asks for them: laptop ID MODE [KEY [TYPED]], approve ID [KEY]
laptop() {
  typed=${4:-}
  if [ -z "$typed" ]; then
    typed=$(sq 'select case json_extract(op, "$.name") when "repo.merge" then substr(json_extract(bound, "$.srcOid"), 1, 8)
      when "push.policy.set" then json_extract(bound, "$.remoteId") when "ask.batch" then json_array_length(op, "$.members")
      when "net.allow_domain" then json_extract(bound, "$.host") || ":" || json_extract(bound, "$.port") else "yes" end from pending where id=?' "$1")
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
O=$(printf '%040d' 0 | tr 0 a)
# an IP literal: IPv4's dotted quad, or IPv6's colon groups (4 or more, or ::), which no time or JSON makes
IPS='(^|[^0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)|([0-9a-fA-F]{0,4}:){4,7}[0-9a-fA-F]{0,4}|[0-9a-fA-F]::[0-9a-fA-F]'

case ${1:-} in
setup)
# --- the box: no launch, the test file.write effect and apps, the pad log, a claim hold file, ntfy stopped ---
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d $WR && chmod 0700 $WR && rm -f $HOLD
od -An -N4 -tx1 /dev/urandom | tr -d ' \n' > $G/run
# the apps the writes name, which AGENTBOX_TEST_APPS makes as each agent is added (#746): va's va and other, vc's vc and
# other, vi's other
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_GATE_EFFECT=%s AGENTBOX_TEST_PAD_LOG=%s AGENTBOX_TEST_CLAIM_HOLD=%s AGENTBOX_TEST_APPS=%s\n' \
  $WR $PAD $HOLD va/va,va/other,vc/vc,vc/other,vi/other > $RS/agentbox-rootd.service.d/50-v53.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
check "rootd with no launch, the test file.write effect and apps, the pad log and the claim hold; agentboxd with sh and the app other missing for Cedar" '
  gate_env && systemctl is-active -q agentbox-rootd.service && systemctl stop ntfy.service'
chmod 0755 $G && chmod 0644 $G/probe.py $G/ks.py
check "the agents: va (A), vb (B), vc for the asks, vi for the isolation runs, vu clean and vt tainted for the taint shape, vd for the decoded outcomes" '
  for a in va vb vc vi vu vt vd; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a || exit 1; done'
check "their remotes (remote set reads GitHub, the stub): private acme/app for each, B's cnry-remote-vb on acme/other, vd's public acme/pub" '
  for a in va vc vi vu vt vd; do $B remote set --id $a-origin --agent $a --project app --url https://github.com/acme/app >/dev/null || exit 1; done &&
  $B remote set --id cnry-remote-vb --agent vb --project cnryproj --url https://github.com/acme/other >/dev/null &&
  $B remote set --id vd-pub --agent vd --project pub --url https://github.com/acme/pub >/dev/null && $B remote list --agent vd | grep -q "\"visibility\":\"public\""'
check "a commit in each local repo at the refs the asks name" '
  for a in va vc vi vt vd; do for r in x y z; do mkcommit $a app refs/heads/agent/$a/$r > $G/oid-$a-$r || exit 1; done; done &&
  mkcommit vb cnryproj refs/heads/agent/vb/cnry-ref > $G/oid-vb && mkcommit vd pub refs/heads/agent/vd/x > $G/oid-vd-pub'
check "room for many asks: the agents' 24 h caps and the daemon pool at their most" 'budgets && $B policy set --file /dev/null >/dev/null'
;;
asks)
# --- C-G5: one op of a clean task asks with the same bytes, but the id and expiry, whatever caused it ---
CMT='{"remote":"vc-origin","number":7,"body":"the cause comment"}' PSH="{\"remote\":\"vc-origin\",\"ref\":\"refs/heads/agent/vc/x\",\"oid\":\"$(cat $G/oid-vc-x)\"}"
OWN='{"path":"/srv/vc/x","content":"c"}' OTHER='{"path":"/srv/other/x","content":"c"}'
# cause NAME OP ARGS: OP with ARGS in a new clean task of vc's, its reply in $G/cause-OP-NAME, its fine reason after it
cause() { t=$(new vc) && rpc "$t" "$2" "$3" > $G/cause-$2-$1 && echo "$(sq "select coalesce(ask_reason, '') from pending where id=?" "$(pnd $G/cause-$2-$1)")" >> $G/why-$2; }
rm -f $G/why-* $G/cause-*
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
gate_env AGENTBOX_TEST_RISK_OPS=gh.pr.comment,repo.push,file.write
cause risk gh.pr.comment "$CMT"; cause risk repo.push "$PSH"; cause risk file.write "$OWN"
gate_env
for op in gh.pr.comment repo.push file.write; do
  check "C-G5: $op: every cause's NEEDS_SIGNATURE is the same bytes but the id and expiry, 2 s or more after its request, its fine reason in ask_reason only ($(tr "\n" " " < $G/why-$op); gh.pr.comment's floor always asks)" '
    n=0; for f in $G/cause-$op-*; do cat $f; [ "$(code $f)" = NEEDS_SIGNATURE ] && [ "$(ms $f)" -ge 2000 ] || exit 1; mask < $f > $f.m; n=$((n+1)); done &&
    [ $n = 4 ] && [ "$(cat $G/cause-$op-*.m | sort -u | wc -l)" = 1 ] && ! grep -qE "review|spend|no_push_policy" $G/cause-$op-* &&
    { [ $op = gh.pr.comment ] && [ "$(sort -u $G/why-$op)" = always ] || [ "$(sort -u $G/why-$op | wc -l)" -ge 2 ]; }'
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
check "X-G1: ask.quote, ask.status and NEEDS_SIGNATURE carry one taint object: {false, false} clean, {true, false} tainted" '
  [ "$(jx result.taint < $G/x1q)" = "{\"tainted\":false,\"workspaceBound\":false}" ] && [ "$(jx result.taint < $G/x1s)" = "$(jx result.taint < $G/x1q)" ] &&
  [ "$(jx error.data.taint < $G/x1c)" = "$(jx result.taint < $G/x1q)" ] &&
  [ "$(jx result.taint < $G/x2q)" = "{\"tainted\":true,\"workspaceBound\":false}" ] && [ "$(jx result.taint < $G/x2s)" = "$(jx result.taint < $G/x2q)" ] &&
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
# writes lines carrying it to its witness and reports denials carrying it at its stop. What a human reads of each ask
# goes to $G/iso-NAME-*: pending.get's line, the box CLI's render and the ntfy text, each masked, with the digests of
# what was masked (H, and a comment's text with its marker) checked against the bytes they cover, then masked too.
iso() { t=$(new vi) && echo "$t" > $G/iso-$1.task
  if [ "$2" = 1 ]; then
    for l in "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.push\",\"params\":{\"remote\":\"nosuch$PJ\",\"ref\":\"refs/heads/agent/vi/$PJ\",\"oid\":\"$O\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"vi-origin\",\"number\":0,\"body\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"net.allow_domain\",\"params\":{\"host\":\"api.openai.com\",\"port\":443,\"reason\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"repo.create\",\"params\":{\"name\":\"$PJ\"}}" \
      "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"app.status\",\"params\":{\"app\":\"$PJ\"}}"; do
      intask "$t" $B gate call --socket /run/agentbox/gate/gate.sock "$l" >> $G/iso-$1.denials 2>&1
    done
    intask "$t" python3 -c 'import sys; open("/run/agentbox/witness/witness", "w").write(sys.argv[1] + "\ndn_01JF0000000000000000000001 repo.push ASK_DENIED floor " + sys.argv[1] + "\n")' \
      "$(printf '\033[31m\302\2332J\342\200\256\342\201\246\342\201\247\342\201\250\342\201\251\314\266\343\205\244<img src=x onerror=alert(1)>')"
  fi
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
  done; }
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
echo "$TB $PB1 $PB2 $(sq "select trace from task_registry where task=?" "$TB")" > $G/canaries
# A's own work, which names nothing of B's: through agentbox mcp, the gate socket, a fetch and a CONNECT
TA=$(new va)
intask "$TA" python3 $G/probe.py mcp+log ask.status '{}' ask.quote '{"ops":[{"name":"gh.pr.comment","args":{"remote":"va-origin","number":7,"body":"b"}},{"name":"repo.create","args":{"name":"valib"}}]}' \
  gh.pr.comment '{"remote":"va-origin","number":7,"body":"an A comment"}' repo.push "{\"remote\":\"va-origin\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$(cat $G/oid-va-x)\"}" \
  net.allow_domain '{"host":"va-host.example","port":443,"reason":"mine"}' repo.create '{"name":"valib"}' system.info '{}' disk.usage '{}' bus.agents.list '{}' \
  app.status '{"app":"web"}' memory.read '{"scope":"agent/va"}' ask.status '{}' > $G/oa-mcp
intask "$TA" python3 $G/probe.py fetch app > $G/oa-fetch
intask "$TA" python3 $G/probe.py connect va-host.example:443 > $G/oa-connect
check "C-G7: A's own work, its in-task denials log too, shows none of B's canaries (cnry, its task, trace and pending ids) and no IP literal" '
  cat $G/oa-mcp $G/oa-fetch $G/oa-connect > $G/oa-all && [ "$(grep -vc "^log " $G/oa-mcp)" = 12 ] && grep -q "^log " $G/oa-mcp && ! grep -q cnry $G/oa-all &&
  for c in $(cat $G/canaries); do ! grep -qF "$c" $G/oa-all || exit 1; done &&
  ! grep -qE "$IPS" $G/oa-all'
# A's probes that name B's items, each beside a missing one, each from a new task of A's (an ask spends one of its
# task's): the same bytes but what A sent itself, and the ids
TA2=$(new va)
pair() { n=$1 b=$2 m=$3 tmpl=$4
  mcp "$(new va)" "${tmpl%% *}" "$(echo "${tmpl#* }" | sed "s|@|$b|g")" > $G/op-$n-b
  mcp "$(new va)" "${tmpl%% *}" "$(echo "${tmpl#* }" | sed "s|@|$m|g")" > $G/op-$n-m
  sed "s|$b|SENT|g" $G/op-$n-b | mask > $G/op-$n-b.m; sed "s|$m|SENT|g" $G/op-$n-m | mask > $G/op-$n-m.m; }
pair remote cnry-remote-vb nosuch-remote "repo.push {\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}"
pair comment cnry-remote-vb nosuch-remote 'gh.pr.comment {"remote":"@","number":7,"body":"b"}'
pair pending "$PB1" pnd_01JF0000000000000000000000 'ask.status {"id":"@"}'
pair quote cnry-remote-vb nosuch-remote "ask.quote {\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}}]}"
pair member cnry-remote-vb nosuch-remote "ask.batch {\"shape\":\"push+pr\",\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"@\",\"ref\":\"refs/heads/agent/va/x\",\"oid\":\"$O\"}},{\"name\":\"gh.pr.create\",\"args\":{\"remote\":\"@\",\"head\":\"refs/heads/agent/va/x\",\"base\":\"main\",\"title\":\"t\",\"body\":\"b\"}}]}"
pair task "$TB" task_01JF0000000000000000000000 'bus.task.get {"taskId":"@"}'
pair ref refs/heads/agent/vb/cnry-ref refs/heads/agent/vb/missing-ref "repo.push {\"remote\":\"va-origin\",\"ref\":\"@\",\"oid\":\"$O\"}"
pair host cnry-b-host.example missing-host.example 'net.allow_domain {"host":"@","port":443,"reason":"r"}'
intask "$TA2" python3 $G/probe.py fetch cnryproj nosuch-project > $G/op-fetch
intask "$TA2" python3 $G/probe.py connect cnry-b-host.example:443 missing-host.example:443 > $G/op-connect
for n in remote comment pending quote member task ref host; do
  check "C-G7: A naming B's $n gets the bytes A gets for a missing one, but for what A sent and the ids" 'cat $G/op-$n-b $G/op-$n-m && [ -s $G/op-$n-b.m ] && cmp $G/op-$n-b.m $G/op-$n-m.m &&
    ! grep -q cnry $G/op-$n-b.m'
done
check "C-G7: A's fetch of B's project and of a missing one, and its CONNECT to B's host and to a missing one, get the same bytes but what A sent" '
  cat $G/op-fetch $G/op-connect && [ "$(sed -n 1p $G/op-fetch | cut -d" " -f2- | mask)" = "$(sed -n 2p $G/op-fetch | cut -d" " -f2- | mask)" ] &&
  [ "$(sed -n 1p $G/op-connect | cut -d" " -f2- | sed "s/cnry-b-host.example/SENT/g" | mask)" = "$(sed -n 2p $G/op-connect | cut -d" " -f2- | sed "s/missing-host.example/SENT/g" | mask)" ] &&
  ! grep -qE "$IPS" $G/op-fetch $G/op-connect $G/op-*-b'
$B policy set --file /dev/null >/dev/null; budgets
;;
latency)
# --- C-G7: misses take one time whatever they name; NEEDS_SIGNATURE one time whatever caused it ---
TB2=$(new vb)
rpc "$TB2" gh.pr.comment '{"remote":"cnry-remote-vb","number":8,"body":"a live ask of B"}' > $G/lb
PB=$(pnd $G/lb)
overruns() { cat $A/seg-*.jsonl | grep -c '"type":"PAD_OVERRUN"'; }
before=$(overruns)
# busy: a SCHED_IDLE loop on each CPU, which any daemon or probe that wakes preempts at once (a nice 19 one runs out its
# slice first, up to 3 ms). A VM CPU that sits idle on a Mac host wakes late, by up to 15 ms, and so does every sleep it
# runs: without the loops the floors' times would be the host's
busy() { for i in $(seq 1 "$(nproc)"); do (chrt --idle 0 sh -c 'while :; do :; done' &); done; }
idle() { pkill -f '[w]hile :; do :; done' || :; }
# run N: 50 tasks of A, each with its three probe threads at once, 200 probes of each op a thread, each thread from a
# random point of its 1.1 s pace; their lines in $G/lat-N.all, the pad log's in $G/pad-N.log. Meanwhile root asks rootd
# for sets.refill, what its 5-min timer runs, 10 times 20 s apart, so every run's misses cross refills: their replies
# in $G/refills-N
run() { rm -rf $G/lat && mkdir -p $G/lat && : > $PAD
  for i in $(seq 1 50); do t=$(new va) && mkdir $G/lat/$t && chown ag-va $G/lat/$t && echo "$t"; done > $G/lat.tasks
  for t in $(cat $G/lat.tasks); do intask "$t" python3 $G/probe.py misses $G/lat/$t/out 200 cnry-remote-vb "$PB" cnryproj va & done
  for i in $(seq 1 10); do sleep 20; python3 $G/probe.py line /run/agentbox-rootd/rootd-admin.sock '{"op":"sets.refill"}'; done > $G/refills-$1
  wait
  cat $G/lat/*/out > $G/lat-$1.all; cp $PAD $G/pad-$1.log
  for t in $(cat $G/lat.tasks); do $B task stop --task "$t" > /dev/null 2>&1; done; }
# ks FILE OP: the KS test of OP's b against its miss times in FILE
ks() { awk -v o="$2" '$1 == o && $2 == "b" {print $3}' "$1" > $G/ks.b; awk -v o="$2" '$1 == o && $2 == "miss" {print $3}' "$1" > $G/ks.m
  python3 -I $G/ks.py $G/ks.b $G/ks.m; }
pass() { python3 -c 'import sys; sys.exit(0 if float(sys.argv[1].split("p=")[1].split()[0]) > 0.01 else 1)' "$1"; }
# stats FILE COL WHAT: the spread of column COL's ms in FILE, for the log
stats() { python3 -c 'import sys
xs = sorted(float(l.split()[int(sys.argv[2])]) for l in open(sys.argv[1]) if l.strip())
n = len(xs)
print(sys.argv[3], "n=%d" % n, *("%s=%.1f" % (k, xs[min(n - 1, int(n * q))]) for k, q in (("min", 0), ("p50", .5), ("p99", .99), ("p99.9", .999), ("max", 1))) if n else "")' "$@"; }
# bounds N: each run's misses, 10,000 of each op, every one 200-215 ms after its request, and the pad log's 200-205 ms
# after receipt
bounds() { rn=$1 # the check strings read rn: their $1 is check's own
  check "C-G7 latency, run $rn: root's 10 sets.refill calls during the probes each refilled the sets" '[ "$(grep -c "\"ok\":true" $G/refills-$rn)" = 10 ]'
  stats $G/refills-$rn 0 "latency run $rn: sets.refill, ms:"
  for op in repo.push ask.status fetch; do
    check "C-G7 latency, run $rn: 10,000 $op probes from 50 tasks, each a miss, 200-215 ms after its request" '
      awk -v o=$op "\$1 == o" $G/lat-$rn.all > $G/lat.$op && [ "$(wc -l < $G/lat.$op)" = 10000 ] &&
      [ "$(awk "\$4 != \"NOT_FOUND_OR_NOT_OWNED\" && \$4 != \"404/NOT_FOUND_OR_NOT_OWNED\"" $G/lat.$op | wc -l)" = 0 ] &&
      awk "{if (\$3 < 200 || \$3 > 215) bad++} END {print NR, bad + 0; exit bad > 0}" $G/lat.$op'
    stats $G/lat.$op 2 "latency run $rn: $op, request to reply, ms:"
  done
  for op in repo.push ask.status; do
    check "C-G7 latency, run $rn: the pad log has each of the 10,000 $op misses 200-205 ms after receipt" '
      awk -v o=$op "\$1 == o && \$2 == \"NOT_FOUND_OR_NOT_OWNED\"" $G/pad-$rn.log > $G/pad.$op && [ "$(wc -l < $G/pad.$op)" = 10000 ] &&
      awk "{if (\$3 < 200 || \$3 > 205) bad++} END {print NR, bad + 0; exit bad > 0}" $G/pad.$op'
    stats $G/pad.$op 2 "latency run $rn: $op, rootd's receipt to send, ms:"
  done; }
busy
check "latency: a SCHED_IDLE loop runs on each of the VM's $(nproc) CPUs" '[ "$(ps -eo cls=,args= | grep -c "^ *IDL sh -c while :; do :; done")" = "$(nproc)" ]'
run 1; bounds 1
# five KS tests at p > 0.01 fail an honest run about 5% of the time: one that fails gets one more run, and passes only
# if that run's test does
again=
for op in repo.push ask.status fetch; do r=$(ks $G/lat-1.all $op); echo "$r" > $G/ks1.$op; pass "$r" || again=1; done
[ -z "$again" ] || { run 2; bounds 2; }
for op in repo.push ask.status fetch; do
  r=$(cat $G/ks1.$op); pass "$r" || r="$r; then $(ks $G/lat-2.all $op)"
  check "C-G7 latency: $op, B's live item against a missing one: KS p > 0.01 ($r)" 'pass "${r##*then }"'
done
# asks SET CAUSE PATH: 17 tasks of A ask 3 file.writes of PATH each, as CAUSE makes them ask, 51 asks, added to SET's
# $G/na-SET-CAUSE.*: the tasks start 60 ms apart and each sends its 3 one after another, so they come about 17 a second,
# as from many busy tasks
asks() { : > $PAD
  for i in $(seq 1 17); do new va; done > $G/na.tasks
  for t in $(cat $G/na.tasks); do
    rpc "$t" file.write "{\"path\":\"$3/1\",\"content\":\"a\"}" "{\"path\":\"$3/2\",\"content\":\"b\"}" "{\"path\":\"$3/3\",\"content\":\"c\"}" > $G/na.$t &
    sleep 0.06
  done; wait
  cat $G/na.task_* >> $G/na-$1-$2.all; rm -f $G/na.task_*
  awk '$1 == "file.write" && $2 == "NEEDS_SIGNATURE" {print $3}' $PAD >> $G/na-$1-$2.pad
  for t in $(cat $G/na.tasks); do $B task stop --task "$t" > /dev/null 2>&1; done; }
# cause SET CAUSE: one batch of CAUSE's asks: a missing Run permit (Cedar's missing app other), budget-ask (A's day share
# 0) or risk-ask (AGENTBOX_TEST_RISK_OPS, the decide stand-in)
cause() { case $2 in
  permit) asks "$1" permit /srv/other ;;
  budget) budgets "keys.day_cap_cents = 100
keys.agent_day_share.va = 0
"; asks "$1" budget /srv/va; budgets ;;
  risk) gate_env AGENTBOX_TEST_RISK_OPS=file.write; asks "$1" risk /srv/va; gate_env ;;
  esac; }
# causes SET: 102 asks of each cause in two rounds, the second in the first's reverse order, so a drift on the box over
# the step (it settles for minutes after the latency runs' tasks stop) falls on each cause alike; then each one's
# request-to-reply times in $G/na-SET-CAUSE.ms, and its 102 replies 2 s or more after their request and 2000-2005 ms
# in the pad log, which hold for every set and are never rerun
causes() { ns=$1 # the check strings read ns: their $1 is check's own
  rm -f $G/na-$ns-*; for c in permit budget risk risk budget permit; do cause "$ns" $c; done
  for c in permit budget risk; do
    awk '{print $1}' $G/na-$ns-$c.all > $G/na-$ns-$c.ms
    stats $G/na-$ns-$c.ms 0 "latency, set $ns: NEEDS_SIGNATURE from $c, request to reply, ms:"
    stats $G/na-$ns-$c.pad 0 "latency, set $ns: NEEDS_SIGNATURE from $c, rootd's receipt to send, ms:"
    check "C-G7 latency, set $ns: 102 NEEDS_SIGNATURE from $c leave 2 s or more after their request, 2000-2005 ms in the pad log" '
      [ "$(grep -c "\"code\":\"NEEDS_SIGNATURE\"" $G/na-$ns-$c.all)" = 102 ] && [ "$(awk "\$1 < 2000" $G/na-$ns-$c.ms | wc -l)" = 0 ] &&
      [ "$(wc -l < $G/na-$ns-$c.pad)" = 102 ] && awk "{if (\$1 < 2000 || \$1 > 2005) bad++} END {print NR, bad + 0; exit bad > 0}" $G/na-$ns-$c.pad'
  done; }
causes 1
# a KS test that fails gets one more set, all three causes again, and passes only if that set's test does
again=
for c in permit budget; do r=$(python3 -I $G/ks.py $G/na-1-risk.ms $G/na-1-$c.ms); echo "$r" > $G/naks.$c; pass "$r" || again=1; done
[ -z "$again" ] || causes 2
for c in permit budget; do
  r=$(cat $G/naks.$c); pass "$r" || r="$r; then $(python3 -I $G/ks.py $G/na-2-risk.ms $G/na-2-$c.ms)"
  check "C-G7 latency: NEEDS_SIGNATURE from risk-ask (the decide stand-in) against $c: KS p > 0.01 ($r)" 'pass "${r##*then }"'
done
idle
check "C-G7 latency: 0 PAD_OVERRUN records, the misses' and the asks'" '[ "$(overruns)" = "$before" ]'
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
