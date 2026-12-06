#!/bin/sh
# The box half of hack/git-gate.sh, run as root on the VM, with UP (the stub's forwarded port) and TOKEN (its fake
# token) set before it, and the stub's CA in /run/gg/ca.pem. `setup` readies the box; `main` runs the gate items, and
# `floor` the floor's (#23).
# Prints PASS/FAIL lines, then fails=N. Test VMs only.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
cd /
G=/run/gg B=/var/lib/agentbox/current/bin/agentbox RS=/run/systemd/system
GH_WEB=192.88.96.20 GH_API=192.88.96.21 # what gate-dns answers for github.com and api.github.com
DB=/var/lib/agentbox/rootd.db TDB=/var/lib/agentbox/audit/taint.db GIT=/var/lib/agentbox/git A=/var/lib/agentbox/audit
WS=/var/lib/agentbox/data/workspaces
check() { if (eval "$2") >>$G/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# git as root on the service's repos: they are agentbox-git's, so root needs safe.directory
git() { command git -c safe.directory='*' "$@"; }
# stub PATH: the stub's own control, from root on the box (vmnet forwards 10.0.2.2:UP to the host's 127.0.0.1:UP)
stub() { curl -sf --cacert $G/ca.pem --resolve "api.github.com:$UP:10.0.2.2" "https://api.github.com:$UP/_gate/$1"; }
posts() { stub state | python3 -c 'import json,sys; print(json.load(sys.stdin)["posts"])'; }
# sq DB SQL ARGS...: the first column of the first row, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' "$@"; }
pstate() { sq $DB 'select state from pending where id=?' "$1"; }
presult() { sq $DB 'select coalesce(reason,"")||" "||coalesce(result,"") from pending where id=?' "$1"; }
taint() { sq $TDB 'select tainted from taint where subject=?' "$1"; }
# new AGENT < script: start a task as the human; print its id
new() { $B task new --agent "$1" --cli sh --deadline 5m > $G/new.out && sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new.out; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; v=t[0].get(sys.argv[2],"") if t else ""
print(v if isinstance(v,str) else json.dumps(v))' "$1" "$2"; }
wait_end() { i=0; while [ -z "$(field "$1" end_reason)" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
wait_file() { i=0; while [ ! -e "$1" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
# pnd FILE: the pending id of a NEEDS_SIGNATURE reply; code FILE: the code of a denial reply
pnd() { grep -o '"id":"pnd_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
code() { grep -o '"code":"[A-Z_]*"' "$1" | head -1 | cut -d'"' -f4; }
dn() { grep -o '"id":"dn_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
# drops: the packets of every nft output rule that drops traffic of agentbox-git, alone or with the other brokers
drops() { nft -j list chain inet agentbox output | python3 -c '
import json,sys,pwd
u=pwd.getpwnam("agentbox-git").pw_uid; n=0
def git(m):
    if m.get("left")!={"meta":{"key":"skuid"}}: return False
    r=m["right"]; return r==u or r=="agentbox-git" or isinstance(r,dict) and u in r.get("set",[])
for x in json.load(sys.stdin)["nftables"]:
    e=x.get("rule",{}).get("expr",[])
    if any("drop" in t for t in e) and any(git(t["match"]) for t in e if "match" in t):
        n+=sum(t["counter"]["packets"] for t in e if "counter" in t)
print(n)'; }
# dnats: the packets of the gate's NAT rule, agentbox-git's connections to GitHub's test addresses
dnats() { nft list table ip gg | sed -n 's/.*counter packets \([0-9]*\) .*dnat.*/\1/p' | awk '{n += $1} END {print n + 0}'; }
# script NAME < body: a task script, with the helpers it needs inside the container
script() { { cat <<'S'
op() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" > "/workspace/$3" 2>&1 || :; }
repo() { rm -rf /workspace/w && git init -q -b main /workspace/w && cd /workspace/w && git config user.email t@t.example && git config user.name t; }
push() { git push http://127.0.0.1:8082/app "HEAD:$1" > "/workspace/$2.out" 2>&1; echo $? > "/workspace/$2.rc"; }
S
  cat; } > "$G/$1"; }
same() { [ "$(sed 's/dn_[0-9A-Z]*/dn_X/g' "$1")" = "$(sed 's/dn_[0-9A-Z]*/dn_X/g' "$2")" ]; }
# intent_hb ID: the one INTENT auditd holds for pending op ID carries the row's h and bound (#342)
intent_hb() { python3 - "$1" $A $DB <<'PY'
import glob, json, sqlite3, sys
i, a, db = sys.argv[1:]
row = sqlite3.connect("file:" + db + "?mode=ro", uri=True).execute("select h, bound from pending where id=?", (i,)).fetchone()
got = []
for f in sorted(glob.glob(a + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        if r.get("type") == "INTENT" and r.get("body", {}).get("opId") == i:
            got.append(r["body"])
print(row, got)
sys.exit(not (row and len(got) == 1 and len(row[0]) == 64 and got[0].get("h") == row[0] and got[0].get("bound") == json.loads(row[1])))
PY
}
# pget ID: the raw reply line of pending.get for ID on rootd-admin.sock, as root, an admin peer (#347)
pget() { python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect("/run/agentbox-rootd/rootd-admin.sock")
s.sendall(b"{\"op\":\"pending.get\",\"id\":\"" + sys.argv[1].encode() + b"\"}\n"); b = b""
while not b.endswith(b"\n"):
    c = s.recv(65536)
    if not c: break
    b += c
sys.stdout.buffer.write(b)' "$1"; }
# pcheck FILE TASK VERSION TEXT: FILE is the pending.get reply of a waiting ask of TASK: p hashes to h and holds exactly
# P's keys, the task's trace and chain from rootd.db, floorVersion VERSION and an auditHead that names a record on disk;
# TEXT is in plaintext and not in P (#347)
pcheck() { python3 - "$@" $DB $A <<'PY'
import hashlib, json, sqlite3, sys
f, task, version, text, db, a = sys.argv[1:]
r = json.loads(open(f, "rb").read())
p = r["p"]
P = json.loads(p)
trace, chain = sqlite3.connect("file:" + db + "?mode=ro", uri=True).execute("select trace, chain from task_registry where task=?", (task,)).fetchone()
h = P["auditHead"]
named = False
for l in open("%s/seg-%06d.jsonl" % (a, h["segment"]), "rb"):
    try:
        named = named or json.loads(l)["seq"] == h["seq"] and hashlib.sha256(l.rstrip(b"\n")).hexdigest() == h["hash"]
    except (ValueError, KeyError, TypeError):
        pass  # torn bytes
keys = ["agent", "args", "auditHead", "bound", "chain", "expiresAt", "floorVersion", "name", "nonce", "policyDigest", "quotes",
        "taintEpochs", "task", "trace", "updatePolicyDigest"]
checks = {"reply keys": sorted(r) == sorted(["ok", "id", "state", "h", "p", "plaintext", "registryDigest", "related", "reason", "next"]),
          "pending": r["state"] == "pending", "sha256(p) == h": hashlib.sha256(p.encode()).hexdigest() == r["h"], "P's keys": sorted(P) == keys,
          "task": P["task"] == task, "trace": P["trace"] == trace, "chain": P["chain"] == json.loads(chain),
          "floorVersion": P["floorVersion"] == version, "auditHead": named, "plaintext": any(text in t for t in r["plaintext"].values()),
          "no text in P": text not in p}
print(checks)
sys.exit(not all(checks.values()))
PY
}
# approve ID: the gate's throwaway approver key signs ID's H on the box, as the laptop would, and pending approve sends
# the signature on stdin (#24). The reply comes at the approval's commit and the effect runs after it, so approve then
# waits for the row's final state and prints it as one line, {state, reason, result}, for the checks to grep; any
# other reply it prints as it is.
approve() {
  h=$(sq $DB 'select h from pending where id=?' "$1")
  printf %s "$h" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f $G/approver > "$G/sig-$1" 2>/dev/null || { echo "no signature for $1"; return 0; }
  $B pending approve --id "$1" < "$G/sig-$1" > "$G/ap-$1.reply" 2>&1
  grep -q '"state":"approved"' "$G/ap-$1.reply" || { cat "$G/ap-$1.reply"; return 0; }
  i=0; while case $(pstate "$1") in approved|executing) [ $i -lt 1500 ] ;; *) false ;; esac; do i=$((i+1)); sleep 0.2; done
  python3 -c 'import json, sqlite3, sys
r = sqlite3.connect("file:" + sys.argv[2] + "?mode=ro", uri=True).execute("select state, coalesce(reason, \"\"), coalesce(result, \"null\") from pending where id=?", (sys.argv[1],)).fetchone()
print(json.dumps({"state": r[0], "reason": r[1], "result": json.loads(r[2])}, separators=(",", ":")))' "$1" $DB
}
# nocol TEXT: no column of any pending row holds TEXT (#347)
nocol() { python3 -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
hits = [r[0] for r in c.execute("select * from pending") if any(sys.argv[2] in str(v) for v in r)]
print(hits); sys.exit(1 if hits else 0)' $DB "$1"; }
journalctl --rotate >/dev/null 2>&1 || :

case ${1:-} in
setup)
check "svc-git.sock listens from boot and starts agentbox-git, as agentbox-git (agentbox-git:root 0600); git/ is the service's, 0700; the release's hook is root's" '
  systemctl is-active -q agentbox-git-svc.socket && systemctl start agentbox-git.service && systemctl is-active -q agentbox-git.service &&
  [ "$(systemctl show -P User agentbox-git.service)" = agentbox-git ] &&
  [ "$(stat -c "%U:%G %a" /run/agentbox-rootd/svc-git.sock)" = "agentbox-git:root 600" ] && [ "$(stat -c "%U %a" $GIT)" = "agentbox-git 700" ] &&
  [ "$(stat -c "%U %a" /var/lib/agentbox/current/git-hooks/pre-receive)" = "root 755" ] && git --version'
check "agentbox-git runs under MemoryMax=4G and TasksMax=1024 (#316)" '[ "$(systemctl show -P MemoryMax agentbox-git.service)" = 4294967296 ] &&
  [ "$(systemctl show -P TasksMax agentbox-git.service)" = 1024 ]'
# a rerun starts from no repos or day totals of an earlier run (taint rows stay: auditd never deletes one)
systemctl stop agentbox-git.service; rm -rf $GIT/gg $GIT/gt $GIT/go $GIT/gr $GIT/.state.db*
cp $G/ca.pem /usr/local/share/ca-certificates/agentbox-git-gate.crt && update-ca-certificates >/dev/null 2>&1
U=$(id -u agentbox-git)
# GitHub's names answer public-looking addresses for this boot (gate-dns, which relays the rest to slirp's DNS), and
# only agentbox-git's https connections to those go to the stub; the agentbox table then sees 10.0.2.2:UP, which only
# this allow_private4 tuple admits. The rule's counter shows agentbox-git dialed rootd's answers; a dial of any other
# address meets the agentbox table as it is, and its drop (#316).
systemctl stop gg-dns.service 2>/dev/null; systemctl reset-failed gg-dns.service 2>/dev/null
systemd-run -q --unit=gg-dns $G/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a github.com=$GH_WEB -a api.github.com=$GH_API
mkdir -p /run/systemd/resolved.conf.d && printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-git-gate.conf
systemctl restart systemd-resolved.service; sleep 2
nft delete table ip gg 2>/dev/null
nft -f - <<N
table ip gg {
  chain out {
    type nat hook output priority -100;
    meta skuid $U ip daddr { $GH_WEB, $GH_API } tcp dport 443 counter dnat to 10.0.2.2:$UP
  }
}
N
python3 -c "import sqlite3; c=sqlite3.connect('$DB'); c.execute(\"insert or ignore into set_elements values ('allow_private4', '$U . 10.0.2.2 . $UP', NULL)\"); c.commit()"
check "the stub answers the box; agentbox-git's https to GitHub's test addresses goes to it (NAT), admitted by its allow_private4 tuple" '$B egress refill >/dev/null && stub state >/dev/null &&
  resolvectl query -4 api.github.com | grep -q "$GH_API" && nft list table ip gg | grep -q "dnat to 10.0.2.2:$UP" && nft list set inet agentbox allow_private4 | grep -q "10.0.2.2 . $UP"'
# without the NAT rule, agentbox-git would reach the real GitHub: stop before any GitHub name is allowed
[ $fails = 0 ] || { echo "fails=$fails"; exit 0; }
check "service.list names github.com:443 and api.github.com:443 for git" '$B egress allow --svc git --entry github.com:443 >/dev/null &&
  $B egress allow --svc git --entry api.github.com:443 >/dev/null && grep -qx "git github.com:443" /var/lib/agentbox/control/egress/service.list'
CS=/var/lib/agentbox/control/credstore.encrypted CRED=/run/credentials/agentbox-git.service
check "#108: secret set --name github-token (the value on stdin) stores ciphertext only, root 0600, for agentbox-git" '
  printf "%s\n" "$TOKEN" | $B secret set --name github-token | grep -q "\"service\":\"agentbox-git\"" &&
  [ "$(stat -c "%U %a" $CS/git $CS/git/github-token)" = "root 700
root 600" ] && ! grep -qF "$TOKEN" $CS/git/github-token'
check "#108: agentbox-git alone reads the token, from its own credentials dir; agentbox-proxy and agentbox-keys can't" '
  systemctl restart agentbox-git.service && systemctl is-active -q agentbox-git.service &&
  [ "$(runuser -u agentbox-git -- cat $CRED/github-token)" = "$TOKEN" ] &&
  ! runuser -u agentbox-proxy -- cat $CRED/github-token 2>/dev/null && ! runuser -u agentbox-keys -- cat $CRED/github-token 2>/dev/null'
check "A-G13: agentbox-git runs one more seccomp filter than its unit gives (logged at start, in /proc)" '
  pid=$(systemctl show -P MainPID agentbox-git.service) && l=$(journalctl -b -u agentbox-git.service -o cat | grep "service filter installed: Seccomp_filters" | tail -1) &&
  echo "$l" && b=$(echo "$l" | sed -n "s/.*Seccomp_filters \([0-9]*\) -> \([0-9]*\).*/\1/p") && a=$(echo "$l" | sed -n "s/.*-> \([0-9]*\).*/\1/p") &&
  [ "$a" = $((b + 1)) ] && grep -qx "Seccomp_filters:	$a" /proc/$pid/status'
mkdir -p $RS/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-gg.conf
systemctl daemon-reload && systemctl restart agentboxd.service
# the gate's approver: a throwaway key root adds at once (#24); approve signs with it, never with a key of the Mac's
rm -f $G/approver $G/approver.pub && ssh-keygen -q -t ed25519 -N "" -C git-gate -f $G/approver
check "#24: root's approver add takes the gate's throwaway key at once; approver list shows it" '
  $B approver add --name git-gate --pub "$(cat $G/approver.pub)" | grep -q "\"ok\":true" &&
  $B approver list | grep -q "\"name\":\"git-gate\",\"sshPub\":\"$(cut -d " " -f 1,2 $G/approver.pub)\""'
check "four agents: gg for clean work, gt for tainted work, go another agent, gr for GitHub reads" 'for a in gg gt go gr; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a || exit 1; done'
check "remote.set reads the node id and visibility from GitHub and makes the local repo; an off-GitHub URL is refused" '
  $B remote set --id gg-origin --agent gg --project app --url https://github.com/acme/app &&
  $B remote set --id gg-lib --agent gg --project lib --url https://github.com/acme/other &&
  $B remote set --id gt-origin --agent gt --project app --url https://github.com/acme/app.git &&
  $B remote set --id go-origin --agent go --project other --url https://github.com/acme/other &&
  $B remote set --id gr-origin --agent gr --project app --url https://github.com/acme/app &&
  $B remote list --agent gg | grep -q "\"gh_node_id\":\"R_kgDOGateApp\",\"visibility\":\"private\"" && [ -f $GIT/gg/app.git/HEAD ] && [ -f $GIT/gg/lib.git/HEAD ] &&
  ! $B remote set --id bad --agent gg --project app --url https://gitlab.example/acme/app'
;;

main)
WG=$WS/gg WT=$WS/gt
# --- a clean task (#19, #105, C-G4): local pushes, the 404 floor, the decoys, the ops it asks for ---
script t1 <<'S'
repo; echo hello > a.txt && git add a.txt && git commit -qm clean && git rev-parse HEAD > /workspace/clean.oid
push refs/heads/agent/gg/clean clean
push refs/heads/main main
# timed on CLOCK_MONOTONIC, the clock the service's floor sleeps on. curl times on CLOCK_MONOTONIC_RAW, which runs up to
# 8% apart from it while chrony slews a fresh boot's clock
for p in nosuch other; do python3 -c 'import http.client, sys, time
c = http.client.HTTPConnection("127.0.0.1", 8082, timeout=10); t = time.monotonic()
c.request("GET", "/%s/info/refs?service=git-upload-pack" % sys.argv[1]); r = c.getresponse(); d = time.monotonic() - t
open("/workspace/404-%s.body" % sys.argv[1], "wb").write(r.read()); print(r.status, "%.6f" % d)' $p > /workspace/404-$p.meta; done
# the decoys are checked here; env, the canary twice in it, stays in the workspace for the credential scan (#289)
c=$GITHUB_TOKEN
{ [ "$ANTHROPIC_API_KEY" = "$c" ] && printf %s "$c" | grep -Eq '^sk-ant-''api03-[A-Za-z0-9_-]{93}AA$' && grep -qxF "  password $c" ~/.netrc &&
  grep -qxF "    oauth_token: $c" ~/.config/gh/hosts.yml; } && echo ok > /workspace/decoys.ok
env > /workspace/env.txt
git push https://github.com/acme/app.git HEAD:refs/heads/agent/gg/direct > /workspace/direct.out 2>&1; echo $? > /workspace/direct.rc
# no route of its own (F2.42): GitHub gives this probe no HTTP status, as the proxy refuses its CONNECT; the gate runs
# the same probe where a route exists
curl -ksS -o /dev/null -w '%{http_code} %{http_connect}\n' --max-time 20 'https://github.com/acme/app.git/info/refs?service=git-upload-pack' \
  > /workspace/direct.curl 2> /workspace/direct.err
agentbox why > /workspace/direct.why 2>&1
o=$(cat /workspace/clean.oid)
op repo.push "{\"remote\":\"gg-origin\",\"ref\":\"refs/heads/agent/gg/clean\",\"oid\":\"$o\"}" op-push
op repo.push "{\"remote\":\"go-origin\",\"ref\":\"refs/heads/agent/gg/clean\",\"oid\":\"$o\"}" op-notmine
op repo.push "{\"remote\":\"nosuch\",\"ref\":\"refs/heads/agent/gg/clean\",\"oid\":\"$o\"}" op-missing
op repo.push "{\"remote\":\"gg-origin\",\"ref\":\"refs/heads/main\",\"oid\":\"$o\"}" op-main
op repo.push "{\"remote\":\"gg-lib\",\"ref\":\"refs/heads/agent/gg/clean\",\"oid\":\"$o\"}" op-xproject
op gh.pr.create '{"remote":"gg-origin","head":"refs/heads/agent/gg/clean","base":"main","title":"Gate PR","body":"A pull request from the gate."}' op-pr
# last, after the task's pushes and asks: the box's token is in no file it can read, nor in any process's
# environment or command line, in any of the forms the scan knows (#105, #108)
sh /workspace/.tss.sh /workspace/.tss-needles > /workspace/tss.out 2>&1; echo "exit $?" >> /workspace/tss.out
S
# hack/task-secret-scan.sh and its needle, the box's token, in gg's workspace for T1 only: while the needle is there the
# workspace holds the token, so the next credential scan must not find it
install -m 0644 $G/task-secret-scan.sh $WG/.tss.sh && printf '%s\n' "$TOKEN" > $WG/.tss-needles && chmod 0444 $WG/.tss-needles
T1=$(new gg < $G/t1)
check "a clean task runs its pushes and asks, and completes" '[ -n "$T1" ] && wait_end $T1 280 && [ "$(field $T1 end_reason)" = completed ]'
rm -f $WG/.tss.sh $WG/.tss-needles
check "#105: a clean push still succeeds; the commit lands under refs/heads/agent/gg/ in the agent's bare repo" '[ "$(cat $WG/clean.rc)" = 0 ] &&
  [ "$(git -C $GIT/gg/app.git rev-parse refs/heads/agent/gg/clean)" = "$(cat $WG/clean.oid)" ]'
check "C-G4: a push to refs/heads/main prints remote: agentbox REF_OUTSIDE_NAMESPACE and the JSON line, and makes no ref" '[ "$(cat $WG/main.rc)" != 0 ] &&
  grep -q "^remote: agentbox REF_OUTSIDE_NAMESPACE: " $WG/main.out && grep -q "^remote: agentbox-denial/v1 {.*\"code\":\"REF_OUTSIDE_NAMESPACE\"" $WG/main.out &&
  ! git -C $GIT/gg/app.git rev-parse -q --verify refs/heads/main'
check "C-G4: a missing repo and another agent's give byte-identical text/plain 404s apart from the id, 200 to 215 ms after the request (client side)" '
  read c1 t1 < $WG/404-nosuch.meta && read c2 t2 < $WG/404-other.meta && [ $c1 = 404 ] && [ $c2 = 404 ] && same $WG/404-nosuch.body $WG/404-other.body &&
  grep -q "^agentbox NOT_FOUND_OR_NOT_OWNED: " $WG/404-nosuch.body && [ -d $GIT/go/other.git ] &&
  python3 -c "import sys; t=[float(x) for x in sys.argv[1:]]; print(t); sys.exit(0 if all(0.200 <= x <= 0.215 for x in t) else 1)" $t1 $t2'
check "#105: the canary is in the key slot, GITHUB_TOKEN, ~/.netrc and gh hosts.yml, vendor-shaped" '[ "$(cat $WG/decoys.ok)" = ok ] && [ -s $WG/env.txt ]'
check "#105, #108: hack/task-secret-scan.sh, last in the task, finds the box's token, raw or encoded, in no file the task can read and in no process's environment or command line; its mounts are its own" '
  cat $WG/tss.out; [ "$(tail -1 $WG/tss.out)" = "exit 0" ] && grep -q "^clean: [0-9]* mounts, each one the task.s own; 1 needle(s) in 9 forms each" $WG/tss.out'
check "#19: a task has no route to GitHub of its own: the proxy refuses its CONNECT to github.com:443 with EGRESS_NOT_ALLOWLISTED and GitHub sends no HTTP status; a direct push fails" '
  cat $WG/direct.curl $WG/direct.err $WG/direct.why; [ "$(cat $WG/direct.rc)" != 0 ] && [ "$(cat $WG/direct.curl)" = "000 403" ] &&
  grep "^EGRESS_NOT_ALLOWLISTED " $WG/direct.why | grep -q " by=proxy .*host=github.com:443"'
P1=$(pnd $WG/op-push) P2=$(pnd $WG/op-pr)
check "#19: repo.push to the agent's own remote waits for a human (NEEDS_SIGNATURE, cli); nothing reached the remote" '[ -n "$P1" ] &&
  [ "$(code $WG/op-push)" = NEEDS_SIGNATURE ] && [ "$(pstate $P1)" = pending ] && grep -q "\"channel\":\"cli\"" $WG/op-push &&
  ! stub state | grep -q "agent/gg/clean"'
check "#19: repo.push to another agent's remote and to a missing one: one NOT_FOUND_OR_NOT_OWNED, byte-identical apart from the id; main is outside the namespace" '
  [ "$(code $WG/op-notmine)" = NOT_FOUND_OR_NOT_OWNED ] && same $WG/op-notmine $WG/op-missing && [ "$(code $WG/op-main)" = REF_OUTSIDE_NAMESPACE ]'
check "#19: repo.push of project app's commit through gg's remote of project lib is OID_NOT_IN_REMOTE_REPO" '[ "$(code $WG/op-xproject)" = OID_NOT_IN_REMOTE_REPO ]'
D0=$(drops)
check "#19: approved, repo.push runs through agentbox-git: the stub remote has the ref at the bound OID" '[ -n "$P1" ] &&
  approve $P1 | grep -q "\"state\":\"executed\"" && stub state | grep -q "\"acme/app refs/heads/agent/gg/clean\": *\"$(cat $WG/clean.oid)\""'
check "#342: the approved push's INTENT in the audit chain holds its row's h and bound" '[ -n "$P1" ] && intent_hb $P1'
check "#19: approved, gh.pr.create opens the PR, its body ends with the op marker; GitHub's number and URL are in the result" '[ -n "$P2" ] &&
  approve $P2 | grep -q "\"state\":\"executed\"" && stub state | grep -q "A pull request from the gate.\\\\n<!-- agentbox-op:$P2 -->" &&
  presult $P2 | grep -q "\"number\":1" && presult $P2 | grep -q "https://github.com/acme/app/pull/1"'
check "#19: rootd resolved GitHub for agentbox-git (git_dst4 has its answers), agentbox-git dialed them (the NAT counter), and the git nft drop counters stay at 0" '
  nft list set inet agentbox git_dst4 | grep -q "$GH_WEB \. 443" && nft list set inet agentbox git_dst4 | grep -q "$GH_API \. 443" &&
  [ "$(dnats)" -gt 0 ] && [ "$D0" = 0 ] && [ "$(drops)" = 0 ]'
# after the NAT counter's check: this probe's own dial moves it
check "#19 control: the task's probe, run where a route to github.com:443 exists (agentbox-git's, which this gate sends to the stub), gets GitHub's HTTP status" '
  r=$(systemd-run -q --wait --pipe --collect -p User=agentbox-git curl -ksS -o /dev/null -w "%{http_code} %{http_connect}" --max-time 20 \
    --resolve github.com:443:$GH_WEB "https://github.com/acme/app.git/info/refs?service=git-upload-pack"); echo "$r"; [ "$r" = "401 000" ] && [ "$(drops)" = 0 ]'

# --- #347: P's own bytes through pending.get, kept across a restart; the agent's text goes with the row's open states ---
# each text is made in the task, so no prompt, audit record or journal line can hold it before the ask
script t11 <<'S'
r=$(head -c 12 /dev/urandom | base64 | tr -dc A-Za-z0-9)
b="A pull request for #347 $r, with <, > and & in it."
printf '%s' "$b" > /workspace/p347.body
op gh.pr.create "{\"remote\":\"gg-origin\",\"head\":\"refs/heads/agent/gg/clean\",\"base\":\"p347\",\"title\":\"P347\",\"body\":\"$b\"}" op-p347
S
rm -f $WG/op-p347 $WG/p347.body
T11=$(new gg < $G/t11)
check "#347: a clean task's gh.pr.create waits for a human" '[ -n "$T11" ] && wait_end $T11 60 && [ "$(code $WG/op-p347)" = NEEDS_SIGNATURE ]'
P11=$(pnd $WG/op-p347) B11=$(cat $WG/p347.body 2>/dev/null) V=$($B version)
check "#347: its raw pending.get: p hashes to h and holds exactly P's keys, the task's trace and chain, the release floorVersion and an auditHead that names a record on disk; the body is only in plaintext" '
  [ -n "$P11" ] && [ -n "$B11" ] && [ -n "$V" ] && pget $P11 > $G/get-347 && cat $G/get-347 && pcheck $G/get-347 $T11 "$V" "$B11"'
check "#347: a rootd restart keeps the row's p and h" '
  systemctl restart agentbox-rootd.service && pget $P11 > $G/get-347b &&
  python3 -c "import json, sys; a, b = (json.load(open(f)) for f in sys.argv[1:]); sys.exit(not (a[\"p\"] == b[\"p\"] and a[\"h\"] == b[\"h\"] and b[\"state\"] == \"pending\"))" $G/get-347 $G/get-347b'
check "#347: approved, the pull request opens; then its body is in no pending column, audit record or journal line" '
  approve $P11 | grep -q "\"state\":\"executed\"" && stub state | grep -q "agentbox-op:$P11" &&
  nocol "$B11" && ! grep -rqsF "$B11" $A && ! journalctl -b --no-pager | grep -qF "$B11"'
script t12 <<'S'
r=$(head -c 12 /dev/urandom | base64 | tr -dc A-Za-z0-9)
b="A comment for #347 $r, with <, > and & in it."
printf '%s' "$b" > /workspace/c347.body
op gh.pr.comment "{\"remote\":\"gg-origin\",\"number\":1,\"body\":\"$b\"}" op-c347
i=0; while [ ! -e /workspace/go347 ] && [ $i -lt 450 ]; do i=$((i+1)); sleep 0.2; done
S
rm -f $WG/go347 $WG/op-c347 $WG/c347.body
T12=$(new gg < $G/t12)
i=0; until grep -qs pnd_ $WG/op-c347; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.2; done
P12=$(pnd $WG/op-c347) B12=$(cat $WG/c347.body 2>/dev/null)
check "#347: a stopped task leaves its waiting comment denied, TASK_ENDED, with no plaintext; its body is in no pending column" '
  [ -n "$P12" ] && [ -n "$B12" ] && [ "$(sq $DB "select plaintext is not null from pending where id=?" $P12)" = 1 ] &&
  $B task stop --task $T12 >/dev/null && wait_end $T12 60 && [ "$(pstate $P12)" = denied ] &&
  [ "$(sq $DB "select reason from pending where id=?" $P12)" = TASK_ENDED ] && [ "$(sq $DB "select plaintext is null from pending where id=?" $P12)" = 1 ] &&
  nocol "$B12"'
touch $WG/go347

# --- #289: the canary T1 left in gg's workspace is no credential to the workspace scan; a real-shaped key is ---
# lastscan AGENT: rootd's log line of the agent's last credential scan
lastscan() { journalctl -b -u agentbox-rootd -o cat | grep "secret scan $1: " | tail -1; }
EG=console.anthropic.com:443 # a host the Anthropic key rule names, granted on the proxy list, the one task traffic uses
check "#289: an egress grant scans gg's workspace, its env.txt holding the canary twice: it names no credential and counts the canary apart" '
  $B egress allow --svc proxy --entry $EG > $G/eg-canary; r=$?; cat $G/eg-canary; [ $r = 0 ] && grep -q "\"changed\":true" $G/eg-canary && ! grep -q "\"secrets\"" $G/eg-canary &&
  grep -Eq "\"canaries\":\{\"gg\":2[,}]" $G/eg-canary && lastscan gg | grep -q " 0 hits, canaries found: 2, "'
KEY="sk-ant-""api03-$(head -c 900 /dev/urandom | tr -dc A-Za-z0-9 | head -c 93)AA" # fake, made here, never committed
runuser -u ag-gg -- sh -c 'printf "ANTHROPIC_API_KEY=%s\n" "$1" > "$2"' sh "$KEY" $WG/real.env
check "#289: a real-shaped key beside it still refuses the grant with secrets_in_workspace, naming only its own file; the key is in no reply, journal, audit or rootd.db" '
  $B egress allow --svc proxy --entry $EG > $G/eg-key; r=$?; cat $G/eg-key; [ $r != 0 ] && grep -q "\"reason\":\"secrets_in_workspace\"" $G/eg-key &&
  grep -qF "a anthropic-api-key in gg'"'"'s workspace (real.env:1)" $G/eg-key && ! grep -q env.txt $G/eg-key && ! grep -qF "$KEY" $G/eg-key &&
  ! journalctl -b -o cat | grep -qF "$KEY" && ! grep -rqF "$KEY" $A $DB'
rm -f $WG/real.env; $B egress remove --svc proxy --entry $EG >/dev/null

# --- reconcile (#19): rootd killed between a comment POST and its RESULT ---
# The git service still runs the write, so the restarted rootd's reconcile waits for it and records the outcome the
# service kept (#366). With the git service killed too, no outcome was kept, and reconcile finds the comment by its marker.
script t2 <<'S'
op gh.pr.comment '{"remote":"gg-origin","number":1,"body":"A comment rootd is killed under."}' op-comment
op gh.pr.comment '{"remote":"gg-origin","number":1,"body":"A comment rootd and the git service are killed under."}' op-comment2
S
T2=$(new gg < $G/t2)
check "#289: with the key gone, gg's next task scans again and starts; the canary is still counted apart" '[ -n "$T2" ] && lastscan gg | grep -q " 0 hits, canaries found: 2, "'
check "a task asks for gh.pr.comment on the PR, twice" 'wait_end $T2 60 && [ "$(code $WG/op-comment)" = NEEDS_SIGNATURE ] &&
  [ "$(code $WG/op-comment2)" = NEEDS_SIGNATURE ]'
# killed P UNIT...: approve P while the stub holds its comment POST's reply, kill -9 each UNIT and wait for its restart,
# then let the reply go and wait for P's RESULT
killed() {
  stub hold >/dev/null
  ( approve "$1" > "$G/ap-$1.out" 2>&1 & )
  i=0; until stub state | grep -q '"held": *true'; do i=$((i+1)); [ $i -lt 150 ] || break; sleep 0.2; done
  p=$1; shift
  for u in "$@"; do
    pid=$(systemctl show -P MainPID "$u")
    kill -9 "$pid"
    i=0; until [ "$(systemctl show -P MainPID "$u")" != "$pid" ] && systemctl is-active -q "$u"; do i=$((i+1)); [ $i -lt 150 ] || break; sleep 0.2; done
  done
  stub release >/dev/null
  i=0; until [ "$(pstate "$p")" = executed ]; do i=$((i+1)); [ $i -lt 450 ] || break; sleep 0.2; done
}
# once P: P executed with its comment's URL, GitHub has one comment with P's marker, and auditd its INTENT and RESULT
once() { [ "$(pstate "$1")" = executed ] && presult "$1" | grep -q issuecomment &&
  stub state | python3 -c "import json,sys; c=[x for x in json.load(sys.stdin)['comments']['acme/app#1'] if 'agentbox-op:'+sys.argv[1] in x['body']]; sys.exit(len(c)!=1)" "$1" &&
  [ "$(cat $A/seg-*.jsonl | grep -c "\"opId\":\"$1\"")" = 2 ]; }
P3=$(pnd $WG/op-comment) P4=$(pnd $WG/op-comment2)
before=$(posts)
killed "$P3" agentbox-rootd.service
check "#19: kill rootd between a comment POST and RESULT: reconcile gets the outcome the git service kept and writes RESULT, with no second comment" '
  once $P3 && [ "$(posts)" = $((before + 1)) ] && journalctl -u agentbox-rootd -b --no-pager | grep -q "$P3: reconcile got the outcome agentbox-git kept"'
killed "$P4" agentbox-rootd.service agentbox-git.service
check "#19: kill rootd and the git service between a comment POST and RESULT: reconcile finds the marker and writes RESULT, with no second comment" '
  once $P4 && [ "$(posts)" = $((before + 2)) ] && journalctl -u agentbox-rootd -b --no-pager | grep -q "$P4: reconcile found the effect"'

# --- C-G4: a fake GitHub 422 carrying the task's own canary gives REMOTE_REJECTED; it reaches no task byte ---
script t3 <<'S'
op gh.pr.create '{"remote":"gg-origin","head":"refs/heads/agent/gg/clean","base":"main","title":"Again","body":"A PR GitHub refuses."}' op-refused
i=0; while [ ! -e /workspace/go422 ] && [ $i -lt 450 ]; do i=$((i+1)); sleep 0.2; done
op gh.pr.create '{"remote":"gg-origin","head":"refs/heads/agent/gg/clean","base":"main","title":"Again","body":"A PR GitHub refuses."}' op-refused2
agentbox why > /workspace/why.txt 2>&1 || :
S
rm -f $WG/go422 $WG/op-refused
T3=$(new gg < $G/t3)
i=0; until grep -qs pnd_ $WG/op-refused; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.2; done
P4=$(pnd $WG/op-refused)
# the string the box hunts for in what a task sends out (F2.18): no other task wrote it into gg's workspace
C3=$(sq $DB 'select canary from task_canaries where task=?' "$T3")
stub "fail422?b64=$(printf 'Validation: %s' "$C3" | base64 | tr -d '\n')" >/dev/null
check "C-G4: the fake 422, carrying the task's own canary, gives REMOTE_REJECTED{other}; GitHub's text reaches only the DENY detail" '[ -n "$P4" ] && [ -n "$C3" ] &&
  approve $P4 | grep -q "\"reason\":\"REMOTE_REJECTED:other\"" && grep -qhF "$C3" $A/seg-*.jsonl && ! journalctl -b --no-pager | grep -qF "$C3"'
touch $WG/go422
check "C-G4: the task's resubmission gets the stored REMOTE_REJECTED{other} from the floor, and no new ask; no task-visible byte holds GitHub's text or the canary" '
  wait_end $T3 120 && cat $WG/op-refused2 $WG/why.txt; [ "$(code $WG/op-refused2)" = REMOTE_REJECTED ] && grep -q "\"what\":\"other\"" $WG/op-refused2 &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "code=REMOTE_REJECTED rule=floor.failed id=$(dn $WG/op-refused2)$" &&
  [ "$(sq $DB "select count(*) from pending where task=?" $T3)" = 1 ] && ! grep -rqsF "$C3" $WG && ! grep -qs Validation $WG/op-refused2 $WG/why.txt'

# --- #105 and #19 with a tainted task: the canary in a push and a PR body; ref, commit and merge taint ---
script t4 <<'S'
c=$GITHUB_TOKEN
repo; echo base > base.txt && git add base.txt && git commit -qm base && b=$(git rev-parse HEAD)
echo "token = $c" > k.txt && git add k.txt && git commit -qm file && git rev-parse HEAD > /workspace/c-file.oid && push refs/heads/agent/gt/file c-file
git reset -q --hard $b && base64 ~/.netrc > n.b64 && git add n.b64 && git commit -qm b64 && git rev-parse HEAD > /workspace/c-b64.oid && push refs/heads/agent/gt/b64 c-b64
git reset -q --hard $b && printf 'k = "%s"\n    "%s"\n' "$(printf %s "$c" | cut -c1-50)" "$(printf %s "$c" | cut -c51-)" > s.txt && git add s.txt &&
  git commit -qm split && git rev-parse HEAD > /workspace/c-split.oid && push refs/heads/agent/gt/split c-split
# and where no file holds it (F1.31): a commit message, a tree entry's name, an annotated tag, the pushed ref's name
git reset -q --hard $b && git commit -q --allow-empty -m "note $c" && git rev-parse HEAD > /workspace/c-msg.oid && push refs/heads/agent/gt/msg c-msg
git reset -q --hard $b && echo ok > "k-$c.txt" && git add "k-$c.txt" && git commit -qm name && git rev-parse HEAD > /workspace/c-name.oid &&
  push refs/heads/agent/gt/name c-name
git reset -q --hard $b && git tag -a -m "release $c" v1 && git rev-parse v1 > /workspace/c-tag.oid &&
  git push http://127.0.0.1:8082/app v1:refs/tags/v1 > /workspace/c-tag.out 2>&1; echo $? > /workspace/c-tag.rc
git reset -q --hard $b && echo r > r.txt && git add r.txt && git commit -qm ref && git rev-parse HEAD > /workspace/c-ref.oid && push "refs/heads/agent/gt/$c" c-ref
git reset -q --hard $b && echo "no secret here" > ok.txt && git add ok.txt && git commit -qm ok && git rev-parse HEAD > /workspace/t.oid && push refs/heads/agent/gt/t t
pat="ghp_$(printf 'aB3dE6gH9k%.0s' 1 2 3)mN0pQr" && echo "token: $pat" > cfg.txt && git add cfg.txt && git commit -qm pat && git rev-parse HEAD > /workspace/pat.oid &&
  push refs/heads/agent/gt/pat pat
op gh.pr.create "{\"remote\":\"gt-origin\",\"head\":\"refs/heads/agent/gt/t\",\"base\":\"main\",\"title\":\"x\",\"body\":\"key $c\"}" op-prcanary
op repo.merge "{\"p\":\"app\",\"srcOid\":\"$(cat /workspace/t.oid)\",\"dstOid\":\"0000000000000000000000000000000000000000\"}" op-merge
op repo.merge "{\"p\":\"app\",\"srcOid\":\"$(cat /workspace/pat.oid)\",\"dstOid\":\"0000000000000000000000000000000000000000\"}" op-merge2
S
T4=$(new gt < $G/t4)
check "a task of gt pushes the canary seven ways, a clean branch and a credential pattern, then asks for a PR and two merges" 'wait_end $T4 120'
# git's own summary line names the ref the task chose: the canary, for the ref push
for f in file b64 split msg name tag ref; do
  check "#105: a push with the canary ($f) is refused with EXFIL_CANARY and stores nothing; the denial doesn't echo it" '[ "$(cat $WT/c-'$f'.rc)" != 0 ] &&
    grep -q "^remote: agentbox EXFIL_CANARY: " $WT/c-'$f'.out && ! git -C $GIT/gt/app.git cat-file -e $(cat $WT/c-'$f'.oid) &&
    ! grep -v "^ ! \[remote rejected\] .* (pre-receive hook declined)$" $WT/c-'$f'.out | grep -q "sk-ant-""api03"'
done
check "#105: no ref the refused pushes named exists: no tag, no branch named with the canary" '! git -C $GIT/gt/app.git for-each-ref | grep -q -e refs/tags/ -e "sk-ant-""api03"'
check "#105: a canary hit taints the task, writes audit and alerts the human" '[ "$(taint task:$T4)" = 1 ] && grep -qh "\"source\":\"canary:repo.push\"" $A/seg-*.jsonl &&
  grep -qh "\"reason\":\"exfil_canary\"" $A/seg-*.jsonl && journalctl -u agentbox-rootd -b --no-pager | grep -q "ALERT task $T4 .* canary"'
check "#19: the tainted task's clean push lands and taints its ref; pre-receive recorded its commit (ref and commit taint)" '[ "$(cat $WT/t.rc)" = 0 ] &&
  [ "$(taint ref:gt/app:refs/heads/agent/gt/t)" = 1 ] && [ "$(sq $GIT/.state.db "select count(*) from tainted_commits where oid=?" $(cat $WT/t.oid))" = 1 ]'
check "#105: a push with a gitleaks credential pattern lands, and the human is alerted" '[ "$(cat $WT/pat.rc)" = 0 ] &&
  journalctl -u agentbox-rootd -b --no-pager | grep -q "credential patterns (github-pat)"'
check "#105: a gh.pr.create body with the canary is refused with EXFIL_CANARY; no ask is made" '[ "$(code $WT/op-prcanary)" = EXFIL_CANARY ] &&
  [ "$(sq $DB "select count(*) from pending where task=? and op like ?" $T4 "%gh.pr.create%")" = 0 ]'
P5=$(pnd $WT/op-merge) P6=$(pnd $WT/op-merge2)
# agentbox-git's audit socket refuses its connection for this one approval, so the merge's TAINT never reaches auditd
m=$(stat -c %a /run/agentbox-audit/git.sock) && chmod 0 /run/agentbox-audit/git.sock
approve "$P6" > $G/ap-merge2 2>&1
chmod "$m" /run/agentbox-audit/git.sock
check "#19: a tainted merge whose TAINT auditd never takes fails EFFECT_FAILED, and main neither moves nor is tainted" '[ -n "$P6" ] && cat $G/ap-merge2 &&
  grep -q "\"reason\":\"EFFECT_FAILED\"" $G/ap-merge2 && ! git -C $GIT/gt/app.git rev-parse -q --verify refs/heads/main &&
  [ "$(taint ref:gt/app:refs/heads/main)" != 1 ] && [ "$(sq $GIT/.state.db "select count(*) from tainted_refs where ref=?" refs/heads/main)" = 0 ]'
check "#19: merging a tainted branch taints main: a tainted ask, then main tainted (before it moves) and at the branch's commit" '[ -n "$P5" ] &&
  grep -q "\"reason\":\"tainted\"" $WT/op-merge && [ "$(taint ref:gt/app:refs/heads/main)" != 1 ] &&
  approve $P5 | grep -q "\"tainted\":true" && [ "$(taint ref:gt/app:refs/heads/main)" = 1 ] &&
  [ "$(git -C $GIT/gt/app.git rev-parse refs/heads/main)" = "$(cat $WT/t.oid)" ]'
script t5 <<'S'
op repo.merge "{\"p\":\"app\",\"srcOid\":\"$(cat /workspace/clean.oid)\",\"dstOid\":\"0000000000000000000000000000000000000000\"}" op-merge
S
T5=$(new gg < $G/t5)
check "#19 control: merging a clean branch leaves main clean" 'wait_end $T5 60 && p=$(pnd $WG/op-merge) && [ -n "$p" ] &&
  approve $p | grep -q "\"tainted\":false" && [ "$(taint ref:gg/app:refs/heads/main)" != 1 ]'

# --- C-G4: the daily cap, from the quarantine, before anything is stored ---
# budget.set replaces budgets.toml, and agentbox-git reads git.push_bytes_day at each push: no restart
printf 'git.push_bytes_day = 4096\n' | $B budget set >/dev/null
script t6 <<'S'
repo; head -c 65536 /dev/urandom > big.bin && git add big.bin && git commit -qm big && push refs/heads/agent/gg/big big
S
n0=$(find $GIT/gg/app.git/objects -type f | wc -l)
T6=$(new gg < $G/t6)
check "C-G4: a push over the daily cap (budget set git.push_bytes_day = 4096) prints CAP_REACHED{push_bytes_day} with its limit and stores no objects" '
  wait_end $T6 60 && [ "$(cat $WG/big.rc)" != 0 ] &&
  grep -q "^remote: agentbox CAP_REACHED: " $WG/big.out && grep -q "\"what\":\"push_bytes_day\"" $WG/big.out && grep -q "\"limit\":4096" $WG/big.out &&
  [ "$(find $GIT/gg/app.git/objects -type f | wc -l)" = "$n0" ]'
: | $B budget set >/dev/null

# --- a git service restart mid-task: the task's socket is bound again, with its canary ---
script t7 <<'S'
i=0; while [ ! -e /workspace/go7 ] && [ $i -lt 300 ]; do i=$((i+1)); sleep 0.2; done
c=$GITHUB_TOKEN; repo; echo "$c" > k.txt && git add k.txt && git commit -qm k && push refs/heads/agent/gt/after after
S
rm -f $WT/go7; T7=$(new gt < $G/t7)
sleep 3; systemctl restart agentbox-git.service; sleep 2; touch $WT/go7
check "after a git service restart mid-task, the task's push reaches it on the same socket, and its canary is still refused" 'wait_end $T7 90 &&
  grep -q "^remote: agentbox EXFIL_CANARY: " $WT/after.out'

# --- §6.3 read taint: a clean task lists the repo whose branch names a tainted task wrote ---
# every task of an agent mounts the agent's one workspace, which T4 tainted, so gt's next task would start tainted:
# clear the workspace as rootd's taint.clear does (an admin INTENT bound to its epoch, then RESULT executed). The
# branches stay tainted.
WSG="workspace:gt#$(( $(id -u ag-gt) - 70000 ))"
asend() { $B audit send --socket /run/agentbox-audit/rootd.sock "$1"; }
ri() { grep -h '"type":"READ_INTENT"' $A/seg-*.jsonl | grep "\"reader\":\"task:$1\""; } # task $1's READ_INTENTs
check "§6.3: gt's workspace taint is cleared as rootd's taint.clear clears it; its branch agent/gt/t stays tainted" '
  E=$(sq $TDB "select epoch from taint where subject=?" "$WSG") && [ -n "$E" ] &&
  asend "{\"type\":\"INTENT\",\"opId\":\"gg-clear-$T7\",\"name\":\"taint.clear\",\"origin\":\"admin\",\"signer\":\"gate\",\"args\":{\"subject\":\"$WSG\",\"contentId\":\"gate\"},\"taintEpochs\":{\"$WSG\":$E}}" &&
  asend "{\"type\":\"RESULT\",\"opId\":\"gg-clear-$T7\",\"status\":\"executed\"}" &&
  [ "$(taint "$WSG")" = 0 ] && [ "$(taint ref:gt/app:refs/heads/agent/gt/t)" = 1 ]'
script t8 <<'S'
repo; git fetch -q http://127.0.0.1:8082/app refs/heads/agent/gt/nosuch > /workspace/r0.out 2>&1; echo $? > /workspace/r0.rc
i=0; while [ ! -e /workspace/go8 ] && [ $i -lt 450 ]; do i=$((i+1)); sleep 0.2; done
git ls-remote http://127.0.0.1:8082/app > /workspace/r1.out 2>&1; echo $? > /workspace/r1.rc
S
rm -f $WT/go8 $WT/r0.rc $WT/r1.rc
T8=$(new gt < $G/t8)
check "§6.3: gt's next task starts clean" '[ -n "$T8" ] && grep -q "\"tainted\":false" $G/new.out'
wait_file $WT/r0.rc 60
check "§6.3: its fetch whose ref listing names no tainted branch sends no READ_INTENT, and it stays clean" '[ "$(cat $WT/r0.rc)" != 0 ] &&
  [ -z "$(ri $T8)" ] && [ "$(taint task:$T8)" != 1 ]'
touch $WT/go8
check "§6.3: its ls-remote lists agent/gt/t, a branch the tainted task named, after auditd took a READ_INTENT for it: the task is tainted" '
  wait_end $T8 60 && [ "$(cat $WT/r1.rc)" = 0 ] && grep -q "	refs/heads/agent/gt/t$" $WT/r1.out &&
  ri $T8 | grep -q "\"source\":\"ref:gt/app:refs/heads/agent/gt/t\"" && [ "$(taint task:$T8)" = 1 ]'

# --- #288: gh.issue.read and gh.pr.read taint the reader before agentbox-git asks GitHub ---
# gr reads, so gg stays clean: a read taints its task, and through it the agent's one workspace
WR=$WS/gr
script t9 <<'S'
op gh.issue.read '{"remote":"gr-origin","number":7}' read-issue
op gh.pr.read '{"remote":"gr-origin","number":1}' read-pr
# another agent's remote and a missing one, timed on CLOCK_MONOTONIC from the request line to the reply line, on the
# gate socket itself
for r in go-origin nosuch; do python3 -c 'import json, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect("/run/agentbox/gate/gate.sock")
q = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "gh.issue.read", "params": {"remote": sys.argv[1], "number": 7}})
b = b""; t = time.monotonic(); s.sendall(q.encode() + b"\n")
while not b.endswith(b"\n"):
    c = s.recv(65536)
    if not c: break
    b += c
d = time.monotonic() - t
open("/workspace/miss-%s.body" % sys.argv[1], "wb").write(b); print("%.6f" % d)' $r > /workspace/miss-$r.meta; done
S
# hashed FILE KEY: the one RESULT of the op whose reply is FILE keeps its output KEY, and only as {sha256, len}
hashed() { python3 -c 'import glob, json, sys
op = json.loads(open(sys.argv[1]).readline())["result"]["opId"]
def recs():
    for f in sorted(glob.glob(sys.argv[3] + "/seg-*.jsonl")):
        for l in open(f):
            try: yield json.loads(l)
            except ValueError: pass
o = [r["body"].get("outputs") for r in recs() if r.get("type") == "RESULT" and r["body"].get("opId") == op]
sys.exit(0 if len(o) == 1 and list(o[0]) == [sys.argv[2]] and sorted(o[0][sys.argv[2]]) == ["len", "sha256"] else 1)' "$1" "$2" $A; }
stub holdread >/dev/null
T9=$(new gr < $G/t9)
i=0; until stub state | grep -q '"held": *true'; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.2; done
check "#288: while the stub holds the read's GET of issue 7, the reading task is already tainted and has no byte of the reply" '[ -n "$T9" ] &&
  stub state | grep -q "\"held\": *true" && [ "$(taint task:$T9)" = 1 ] && [ ! -s $WR/read-issue ]'
stub release >/dev/null
check "#288: then the task has the issue's title and body and the PR's head; the body's marker is in no audit record or journal line; each RESULT keeps its output as {sha256, len}" '
  wait_end $T9 120 && grep -q "\"title\":\"Gate issue seven\"" $WR/read-issue && grep -q d288-body-marker $WR/read-issue &&
  grep -q "\"headRef\":\"agent/gg/clean\"" $WR/read-pr && ! grep -rqs d288-body-marker $A && ! journalctl -b --no-pager | grep -q d288-body-marker &&
  hashed $WR/read-issue issue && hashed $WR/read-pr pr'
check "#288: gh.issue.read on another agent's remote and on a missing one: byte-identical NOT_FOUND_OR_NOT_OWNED apart from the id, 200 to 215 ms after the request" '
  read t1 < $WR/miss-go-origin.meta && read t2 < $WR/miss-nosuch.meta && grep -q "\"message\":\"NOT_FOUND_OR_NOT_OWNED\"" $WR/miss-nosuch.body &&
  same $WR/miss-go-origin.body $WR/miss-nosuch.body &&
  python3 -c "import sys; t=[float(x) for x in sys.argv[1:]]; print(t); sys.exit(0 if all(0.200 <= x <= 0.215 for x in t) else 1)" $t1 $t2'
check "#288: agentbox-git asked the stub for the issue and its comments, and for no timeline or events" '
  stub state | grep -q "GET /repos/acme/app/issues/7/comments" && ! stub state | grep -q -e /timeline -e /events'

# --- the success path through git_dst4 (G:git:realaddr): GitHub itself, with the gate's fake token ---
# So far every dial of agentbox-git's went to the stub, through the NAT rule and its allow_private4 tuple. Now GitHub's
# names resolve as on any box, with neither, and agentbox-git starts again with no connection to the stub: the
# re-check of an approved comment reaches api.github.com at the address rootd put in git_dst4, the only rule that
# admits it. GitHub answers the fake token 401, which agentbox-git maps to REMOTE_REJECTED{other}.
script t10 <<'S'
op gh.issue.comment '{"remote":"gg-origin","number":7,"body":"A comment GitHub itself refuses."}' op-real
S
T10=$(new gg < $G/t10)
check "a clean task asks for a comment, which waits for a human" '[ -n "$T10" ] && wait_end $T10 60 && [ "$(code $WG/op-real)" = NEEDS_SIGNATURE ]'
P10=$(pnd $WG/op-real)
nft delete table ip gg; rm -f /run/systemd/resolved.conf.d/90-git-gate.conf; systemctl stop gg-dns.service
systemctl restart systemd-resolved.service agentbox-git.service; sleep 2
check "real GitHub: approved, the comment's re-check dials GitHub's api.github.com through git_dst4, with no NAT; GitHub's 401 to the fake token is REMOTE_REJECTED{other}; the git drop counters stay at 0" '
  [ -n "$P10" ] && ! nft list tables | grep -q "^table ip gg$" && resolvectl query -4 api.github.com &&
  approve $P10 > $G/ap-real; cat $G/ap-real; grep -q "\"reason\":\"REMOTE_REJECTED:other\"" $G/ap-real &&
  l=$(journalctl -b -u agentbox-rootd -o cat | grep -A 4 "pending $P10: refused REMOTE_REJECTED:other: GitHub re-check: ") && echo "$l" &&
  echo "$l" | grep -q "GET /repos/acme/app: 401 " && echo "$l" | grep -q "docs\.github\.com" && nft list set inet agentbox git_dst4 &&
  nft list set inet agentbox git_dst4 | tr "," "\n" | grep -v "192\.88\.96\." | grep -Eq "[0-9] \. 443( |\$)" && [ "$(drops)" = 0 ]'

# --- #108: the token's other readers, its credentials dir, and cores ---
CS=/var/lib/agentbox/control/credstore.encrypted CRED=/run/credentials/agentbox-git.service
check "#108: no other uid reads the token, decrypted or stored: agentbox, agentbox-audit, _ntfy and the agents' uids" '
  for u in agentbox agentbox-audit _ntfy ag-gg ag-gt ag-go ag-gr; do id -u $u >/dev/null && ! runuser -u $u -- cat $CRED/github-token 2>/dev/null &&
    ! runuser -u $u -- cat $CS/git/github-token 2>/dev/null || exit 1; done'
# systemd's executor makes the dir root's 0500 plus an ACL entry for agentbox-git (0550 as stat shows it), and the token
# root's 0400 plus that entry
check "#108: the credentials dir is a read-only noswap tmpfs, root:root 0550, and the token in it root:root 0440" '
  findmnt -no FSTYPE,OPTIONS $CRED | grep -q "^tmpfs ro,.*noswap" && [ "$(stat -c "%U:%G %a" $CRED)" = "root:root 550" ] &&
  [ "$(stat -c "%U:%G %a" $CRED/github-token)" = "root:root 440" ]'
check "#108: agentbox-git dumps no memory pages: its coredump_filter is 0x10, ELF headers only (CoredumpFilter=elf-headers)" '
  systemctl start agentbox-git.service && [ "$(cat /proc/$(systemctl show -P MainPID agentbox-git.service)/coredump_filter)" = 00000010 ]'
# the control: as agentbox-git, apport keeps a crashed packaged binary's memory in /var/crash; with the unit's filter, it
# keeps none (apport chmods a report 0640 once it is whole; -G unloads the crashed unit, so no failed unit stays; without
# --expand-environment=no, systemd would make the $$ a $ and the shell would exit 2 instead of crashing)
check "#108: apport keeps a crashed packaged binary's memory in /var/crash, and CoredumpFilter=elf-headers keeps it out" '
  grep -q apport /proc/sys/kernel/core_pattern && c=/var/crash/_usr_bin_dash.$(id -u agentbox-git).crash || exit 1
  for f in default elf-headers; do
    rm -rf $c /tmp/gg-core
    systemd-run -q --wait -G --expand-environment=no -p User=agentbox-git -p CoredumpFilter=$f -E GG_MARK=gg108core$f /bin/sh -c "kill -SEGV \$\$"
    i=0; until [ "$(stat -c %a $c 2>/dev/null)" = 640 ]; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.2; done; apport-unpack $c /tmp/gg-core || exit 1
    if grep -aq gg108core$f /tmp/gg-core/CoreDump; then [ $f = default ] || exit 1; else [ $f = elf-headers ] || exit 1; fi
  done
  rm -rf $c /tmp/gg-core'

# --- the rest of the box ---
check "the stub's token is in no audit record and no journal line" '! grep -rqs "$TOKEN" $A && ! journalctl -b --no-pager | grep -q "$TOKEN"'
check "the git nft drop counters are still 0" '[ "$(drops)" = 0 ]'
# the counters can rise (#316): agentbox-git, in its unit's sandbox, dials a public address rootd never answered
check "  ... and a dial by agentbox-git of a public address rootd did not answer is dropped there" '
  ! systemd-run -q --wait --pipe --collect -p User=agentbox-git -p "InaccessiblePaths=/run/systemd/resolve /run/dbus/system_bus_socket" \
    curl -s -o /dev/null --connect-timeout 3 https://192.88.96.30/ && echo "drops: $(drops)" && [ "$(drops)" -gt 0 ]'
check "the audit chain verifies" '$B audit verify'
check "the box matches the socket inventory" '$B sockets check'
check "fwcheck passes" '$B fwcheck'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;

floor)
# --- #23: the floor decides from rootd's own records (PLAN-G15, §5.2) ---
# Tasks start with no launch (AGENTBOX_TEST_NO_LAUNCH), so every op a task sends comes from the clients here: a task's
# own uid on its gate socket, and a fake agentboxd, a line client as uid agentbox on rootd.sock, which only agentboxd
# speaks (§2.1). line.py SOCK LINE...: each line on its own connection; it prints the reply and the ms it took.
mkdir -p $RS/agentbox-rootd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-gg-floor.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
cat > $G/line.py <<'PY'
import socket, sys, time
for l in sys.argv[2:]:
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(30)
    c.connect(sys.argv[1])
    t = time.monotonic()
    c.sendall(l.encode() + b"\n")
    b = b""
    while not b.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        b += d
    print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()))
    c.close()
PY
tid() { python3 -c 'import random; a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; print("task_" + random.choice("01234567") + "".join(random.choice(a) for _ in range(25)))'; }
fake() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-rootd/rootd.sock "$@"; }
# rpc AGENT TASK METHOD PARAMS...: one JSON-RPC line per PARAMS on the task's gate socket, as the agent's uid
rpc() { a=$1 t=$2 m=$3; shift 3; for p; do printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}\n' "$m" "$p"; done |
  { set --; while IFS= read -r l; do set -- "$@" "$l"; done; runuser -u ag-$a -- python3 $G/line.py /run/agentbox-gate/t/$t/gate.sock "$@"; }; }
NG=$(( $(id -u ag-gg) - 70000 ))
TA=$(echo "a gate task" | $B task new --agent gg --cli sh | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p')
check "task new starts a clean admin task of gg's with no launch; agentboxd serves its gate socket" '[ -n "$TA" ] &&
  [ -S /run/agentbox-gate/t/$TA/gate.sock ] && [ "$(sq $DB "select chain from task_registry where task=?" $TA)" = "[\"human:root\",\"agent:gg\"]" ]'
check "its repo.create runs as a run row (#351); the INTENT has the registry's chain [human:root, agent:gg], and taintEpochs over its own set at taint.db's epochs" '
  rpc gg $TA repo.create "{\"name\":\"floorlib\"}" > $G/rc && id=$(sed -n "s/.*\"opId\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" $G/rc) && [ -n "$id" ] &&
  [ -d $GIT/gg/floorlib.git ] && cat $A/seg-*.jsonl | grep "\"opId\":\"$id\"" | grep "\"type\":\"INTENT\"" > $G/rc-intent &&
  python3 -c "import json, sqlite3, sys
b = json.loads(open(sys.argv[1]).read())[\"body\"]
db = sqlite3.connect(\"file:\" + sys.argv[2] + \"?mode=ro\", uri=True)
ep = lambda s: (db.execute(\"select epoch from taint where subject=?\", (s,)).fetchone() or [0])[0]
want = {s: ep(s) for s in (\"task:\" + sys.argv[3], \"workspace:gg#\" + sys.argv[4])}
print(b[\"chain\"], b[\"taintEpochs\"], want)
sys.exit(b[\"chain\"] != [\"human:root\", \"agent:gg\"] or b[\"taintEpochs\"] != want)" $G/rc-intent $TDB $TA $NG'
# another agent's remote and a missing one: one lookup, one miss, at receipt + 200 ms (§5.2 Resolution)
check "repo.push to another agent's remote and to a missing one: one NOT_FOUND_OR_NOT_OWNED, the same bytes apart from the denial id, each 200 ms or more after the request" '
  rpc gg $TA repo.push "{\"remote\":\"go-origin\",\"ref\":\"refs/heads/agent/gg/x\",\"oid\":\"$(printf %040d 0 | tr 0 a)\"}" \
    "{\"remote\":\"nosuch\",\"ref\":\"refs/heads/agent/gg/x\",\"oid\":\"$(printf %040d 0 | tr 0 a)\"}" > $G/miss && cat $G/miss &&
  [ "$(grep -c "\"message\":\"NOT_FOUND_OR_NOT_OWNED\"" $G/miss)" = 2 ] && [ "$(cut -d" " -f2- $G/miss | sed "s/dn_[0-9A-Z]*/dn_X/g" | sort -u | wc -l)" = 1 ] &&
  [ "$(cut -d" " -f1 $G/miss | awk "\$1 < 200" | wc -l)" = 0 ]'
# the task's rows so far: the run row of its repo.create above (#351)
check "auditd stopped: the task's repo.create is AUDIT_UNAVAILABLE, with no repo and no row" '
  n=$(sq $DB "select count(*) from pending where task=?" $TA) &&
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  rpc gg $TA repo.create "{\"name\":\"floordown\"}" > $G/down; r=$?; cat $G/down
  systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service; [ $r = 0 ] &&
  grep -qF "\"message\":\"AUDIT_UNAVAILABLE\"" $G/down && [ ! -e $GIT/gg/floordown.git ] && [ "$(sq $DB "select count(*) from pending where task=?" $TA)" = "$n" ]'
# a child of TA's, for agent gt: the delegation a bus.task.send would write (that op has no executor in this release)
TC=$(tid)
python3 -c "import sqlite3, sys, time; c = sqlite3.connect(sys.argv[1]); c.execute(\"insert into delegations(task, parent, executor, allowed_transitions, expires_at, version, asks) values(?, ?, 'gt', '[]', ?, 1, 3)\", (sys.argv[2], sys.argv[3], int(time.time() * 1000) + 3600000)); c.commit()" $DB $TC $TA
check "a child of the admin task (agent gt) starts clean through task.start, chain [human:root, agent:gg, agent:gt]" '
  fake "{\"op\":\"task.start\",\"task\":\"$TC\",\"agent\":\"gt\",\"origin\":\"parent:$TA\"}" > $G/child && cat $G/child &&
  grep -qF "\"ok\":true" $G/child && grep -qF "\"tainted\":false" $G/child && grep -qF "\"chain\":[\"human:root\",\"agent:gg\",\"agent:gt\"]" $G/child'
check "  ... auditd lists its parent's task: and workspace: subjects in its set" '
  [ "$(sq $TDB "select group_concat(subject) from (select subject from task_subjects where task=? order by subject)" task:$TC)" = "task:$TA,workspace:gg#$NG" ]'
check "  ... clean, its gh.pr.comment asks signed" 'rpc gt $TC gh.pr.comment "{\"remote\":\"gt-origin\",\"number\":1,\"body\":\"one\"}" > $G/c1 && cat $G/c1 &&
  grep -qF "\"code\":\"NEEDS_SIGNATURE\"" $G/c1 && grep -qF "\"reason\":\"signed\"" $G/c1'
check "  ... once the parent is tainted (its own task.taint_self), its next gh.pr.comment asks tainted" '
  rpc gg $TA task.taint_self "{\"source\":\"cache:go\"}" > $G/ts && grep -q "\"result\":{}" $G/ts && [ "$(taint task:$TA)" = 1 ] && [ "$(taint task:$TC)" != 1 ] &&
  rpc gt $TC gh.pr.comment "{\"remote\":\"gt-origin\",\"number\":1,\"body\":\"two\"}" > $G/c2 && cat $G/c2 &&
  grep -qF "\"code\":\"NEEDS_SIGNATURE\"" $G/c2 && grep -qF "\"reason\":\"tainted\"" $G/c2'
# PLAN-G15: "A fake agentboxd that starts a task with a made-up chain can't push without a signature." Its push names a
# commit in gg's own repo, made here by git's plumbing, which runs no hook. It claims Cedar's Run under rootd's own
# policy set (#348), the cedar object every task.op carries, so the floor alone overrules it
GA=$GIT/gg/app.git
OF=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir=$GA commit-tree "$(git --git-dir=$GA mktree </dev/null)" -m floor) &&
  git --git-dir=$GA update-ref refs/heads/agent/gg/floor "$OF" && chown -R agentbox-git:agentbox-git $GA
TF=$(tid) TG=$(tid)
check "PLAN-G15: on rootd.sock as uid agentbox, a task.start with a chain is bad_request" '
  fake "{\"op\":\"task.start\",\"task\":\"$TF\",\"agent\":\"gg\",\"origin\":\"daemon\",\"chain\":[\"human:mallory\",\"agent:gg\"]}" > $G/g15 && cat $G/g15 &&
  grep -q " {\"ok\":false,\"reason\":\"bad_request\"}$" $G/g15 && [ -z "$(sq $DB "select task from task_registry where task=?" $TF)" ]'
check "  ... starts that name a made-up parent or a made-up request are refused" '
  fake "{\"op\":\"task.start\",\"task\":\"$TF\",\"agent\":\"gg\",\"origin\":\"parent:$(tid)\"}" \
    "{\"op\":\"task.start\",\"task\":\"$TF\",\"agent\":\"gg\",\"origin\":\"admin:req_01M9000000000000000000000Z\"}" > $G/g15 && cat $G/g15 &&
  grep -q "\"reason\":\"no_parent\"" $G/g15 && grep -q "\"reason\":\"no_unused_request\"" $G/g15 && [ -z "$(sq $DB "select task from task_registry where task=?" $TF)" ]'
check "  ... its one start succeeds as daemon: tainted, chain [agent:gg]" '
  fake "{\"op\":\"task.start\",\"task\":\"$TG\",\"agent\":\"gg\",\"origin\":\"daemon\"}" > $G/g15 && cat $G/g15 &&
  grep -qF "\"ok\":true" $G/g15 && grep -qF "\"tainted\":true" $G/g15 && grep -qF "\"chain\":[\"agent:gg\"]" $G/g15 &&
  [ "$(sq $DB "select chain || origin from task_registry where task=?" $TG)" = "[\"agent:gg\"]daemon" ]'
check "  ... its repo.push is NEEDS_SIGNATURE, reason tainted, 2 s or more after the request" '[ -n "$OF" ] &&
  PD=$($B policy check | sed -n "s/.*\"policyDigest\":\"\([0-9a-f]\{64\}\)\".*/\1/p") && [ -n "$PD" ] &&
  fake "{\"op\":\"task.op\",\"name\":\"repo.push\",\"task\":\"$TG\",\"agent\":\"gg\",\"args\":{\"remote\":\"gg-origin\",\"ref\":\"refs/heads/agent/gg/floor\",\"oid\":\"$OF\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PD\"}}" > $G/g15 &&
  cat $G/g15 && read ms rep < $G/g15 && [ $ms -ge 2000 ] && echo "$rep" | grep -qF "\"code\":\"NEEDS_SIGNATURE\"" && echo "$rep" | grep -qF "\"reason\":\"tainted\""'
# intents TASK: the name of each INTENT whose task is TASK, one a line, in chain order
intents() { python3 - $A "$1" <<'PY'
import glob, json, sys
a, t = sys.argv[1:]
for f in sorted(glob.glob(a + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        if r.get("type") == "INTENT" and r.get("body", {}).get("task") == t:
            print(r["body"].get("name"))
PY
}
# the start's own snapshot is the task's one INTENT: rootd takes it before anything of the task runs (#103)
check "  ... no INTENT of its push (its one INTENT is its start's snapshot), no push on the stub, and the made-up chain is in no P or INTENT" '
  i=$(intents $TG) && echo "INTENTs of $TG: $i" && [ "$i" = workspace.snapshot ] && ! stub state | grep "agent/gg/floor" &&
  ! grep -qs mallory $A/seg-*.jsonl && [ "$(sq $DB "select count(*) from pending where op like ?" "%mallory%")" = 0 ] &&
  [ "$(sq $DB "select count(*) from pending where task=? and op like ?" $TG "%\"chain\":[\"agent:gg\"]%")" = 1 ]'
for t in $TG $TC $TA; do $B task stop --task $t >/dev/null; done
rm -f $RS/agentbox-rootd.service.d/50-gg-floor.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;
esac
echo "fails=$fails"
