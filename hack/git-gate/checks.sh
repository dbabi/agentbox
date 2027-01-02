#!/bin/sh
# The box half of hack/git-gate.sh, run as root on the VM, with UP (the stub's forwarded port) and TOKEN (its fake
# token) set before it, and the stub's CA in /run/gg/ca.pem. `setup` readies the box; `main`, `policy` (#303) and `last`
# run the gate items, `floor` the floor's (#23), `admit` ask.batch admission's (#357), `batch` a batch's approval and
# run (#358), and `import` and `export` the box's half of repo.import (#974) and repo.export (#1127). Every approval is
# the Mac's (laptop, below).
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
# equipped AGENT waits for its copy of the task image; a box that builds none (floor, admit and batch) has nothing to wait for
equipped() { ! $B status | sed -n '/^image$/,/^[^ ]/p' | grep -qx "  state: off" || return 0
  i=0; until $B status | grep -q "^  agents: .*\"$1\""; do i=$((i+1)); [ $i -lt 600 ] || return 1; sleep 1; done; }
# new AGENT < script: start a task as the human; print its id
new() { $B task new --agent "$1" --cli sh --deadline 5m > $G/new.out && sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new.out; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; v=t[0].get(sys.argv[2],"") if t else ""
print(v if isinstance(v,str) else json.dumps(v))' "$1" "$2"; }
wait_end() { i=0; while [ -z "$(field "$1" end_reason)" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
wait_file() { i=0; while [ ! -e "$1" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
# waitst ID STATE SECONDS: row ID reaches STATE within SECONDS
waitst() { i=0; while [ "$(pstate "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt $(( $3 * 5 )) ] || return 1; sleep 0.2; done; }
# pnd FILE: the pending id of a NEEDS_SIGNATURE reply; code FILE: the code of a denial reply
pnd() { grep -o '"id":"pnd_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
code() { grep -o '"code":"[A-Z_]*"' "$1" | head -1 | cut -d'"' -f4; }
dn() { grep -o '"id":"dn_[0-9A-Z]*"' "$1" | head -1 | cut -d'"' -f4; }
# denyrec ID CODE TASK AGENT: the audit chain has a DENY of CODE by git under ID that names TASK and AGENT (#428, #457).
# git sends it unwaited
denyrec() { i=0; until [ -n "$1" ] && grep -h '"type":"DENY"' $A/seg-*.jsonl | grep -F "\"id\":\"$1\"" | grep -F "\"code\":\"$2\"" |
  grep -F '"by":"git"' | grep -F "\"task\":\"$3\"" | grep -qF "\"agent\":\"$4\""; do i=$((i+1)); [ $i -lt 25 ] || return 1; sleep 0.2; done; }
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
# pcheck FILE TASK VERSION TEXT: FILE is the pending.get reply of a waiting ask of clean TASK: p hashes to h and holds
# exactly P's keys, the task's trace and chain from rootd.db, floorVersion VERSION and an auditHead that names a record
# on disk; TEXT is in plaintext and not in P (#347); no label, as this box has no model and so no decide, and tainted
# false (#31)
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
checks = {"reply keys": sorted(r) == sorted(["ok", "id", "state", "h", "p", "plaintext", "registryDigest", "related", "reason", "next", "label",
                                             "tainted"]),
          "no label, clean": r.get("label", 0) is None and r.get("tainted") is False, "pending": r["state"] == "pending", "sha256(p) == h": hashlib.sha256(p.encode()).hexdigest() == r["h"], "P's keys": sorted(P) == keys,
          "task": P["task"] == task, "trace": P["trace"] == trace, "chain": P["chain"] == json.loads(chain),
          "floorVersion": P["floorVersion"] == version, "auditHead": named, "plaintext": any(text in t for t in r["plaintext"].values()),
          "no text in P": text not in p}
print(checks)
sys.exit(not all(checks.values()))
PY
}
# laptop ID MODE [KEY [TYPED]]: the Mac signs row ID's H (#303). With MODE cli, its own agentbox approve, built from this
# checkout, fetches the op over ssh, checks and shows it, and types what the human would, or TYPED: a merge's first 8
# hex digits of the source, a push policy's remote id, a batch's member count and a reply batch's PR number (#358),
# with a comma between the lines, or yes. Any other MODE is ssh-keygen -Y sign under that namespace, sent with pending
# approve. KEY vm, the default, is the VM key, approver #1 boxadmin; any other is a throwaway key the Mac holds. The
# request waits in $G/sign for the Mac's watcher (git-gate.sh signer); this prints the Mac's exit code, then its output.
laptop() {
  typed=${4:-}
  if [ -z "$typed" ]; then
    typed=$(sq $DB 'select case json_extract(op, "$.name") when "repo.merge" then substr(json_extract(bound, "$.srcOid"), 1, 8)
      when "push.policy.set" then json_extract(bound, "$.remoteId") when "ask.batch" then json_array_length(op, "$.members")
      else "yes" end from pending where id=?' "$1")
    # a name of its own: the callers' checks keep theirs, such as n, across this call
    laptop_pr=$(sq $DB 'select json_extract(bound, "$.number") from pending where batch=? and json_extract(op, "$.name") = "gh.pr.comment"' "$1")
    [ -z "$laptop_pr" ] || typed=$typed,$laptop_pr
  fi
  rm -f "$G/sign/$1.rc"
  printf '%s %s %s %s\n' "$2" "${3:-vm}" "$(sq $DB 'select h from pending where id=?' "$1")" "$typed" > "$G/sign/$1.new" && mv "$G/sign/$1.new" "$G/sign/$1.req"
  i=0; until [ -s "$G/sign/$1.rc" ]; do i=$((i+1)); [ $i -lt 900 ] || { printf '1\nno answer from the laptop for %s\n' "$1"; return 0; }; sleep 0.2; done
  cat "$G/sign/$1.rc"
}
# approve ID [KEY]: the laptop CLI approves ID with KEY (laptop ID cli). Its answer comes at the approval's commit and
# the effect runs after it, so approve then waits for the row's final state and prints it as one line, {state, reason,
# result}, for the checks to grep; a refusal it prints as the laptop's output.
approve() {
  laptop "$1" cli "${2:-vm}" > "$G/ap-$1.laptop"
  [ "$(head -1 "$G/ap-$1.laptop")" = 0 ] || { tail -n +2 "$G/ap-$1.laptop"; return 0; }
  i=0; while case $(pstate "$1") in approved|executing) [ $i -lt 1500 ] ;; *) false ;; esac; do i=$((i+1)); sleep 0.2; done
  python3 -c 'import json, sqlite3, sys
r = sqlite3.connect("file:" + sys.argv[2] + "?mode=ro", uri=True).execute("select state, coalesce(reason, \"\"), coalesce(result, \"null\") from pending where id=?", (sys.argv[1],)).fetchone()
print(json.dumps({"state": r[0], "reason": r[1], "result": json.loads(r[2])}, separators=(",", ":")))' "$1" $DB
}
# asend REC: one record on auditd's rootd socket, as rootd sends it
asend() { $B audit send --socket /run/agentbox-audit/rootd.sock "$1"; }
# named FILE ID AGENT TASK [FIELD...]: in FILE, audit who's output (#143), row ID's line names AGENT, TASK, the chain
# [human:root, agent:AGENT], signer boxadmin:ssh with approver #1's fingerprint, the audit log's RESULT executed, and
# each FIELD (key=value); it prints the line, and the first field it lacks
named() { f=$1 id=$2 ag=$3 tk=$4; shift 4; l=$(grep "^$id " "$f") && echo "$l" && fp=$(ssh-keygen -lf /etc/agentbox/approver-1.pub | cut -d " " -f 2) &&
  [ -n "$fp" ] && for w in "agent=$ag" "task=$tk" "chain=human:root,agent:$ag" "signer=boxadmin:ssh" "fingerprint=$fp" "audit=executed" "$@"; do
    case " $l " in *" $w "*) ;; *) echo "no $w"; return 1 ;; esac; done; }
# linepy: line.py SOCK LINE..., each line on its own connection; it prints the reply and the ms it took. A LINE of
# @FILE is that file's one line, past what one argument holds (#357); a reply the server sends while it refuses the rest
# of a line is still read.
linepy() { cat > $G/line.py <<'PY'
import socket, sys, time
for l in sys.argv[2:]:
    if l.startswith("@"):
        l = open(l[1:], encoding="utf-8").read().rstrip("\n")
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(30)
    c.connect(sys.argv[1])
    t = time.monotonic()
    try:
        c.sendall(l.encode() + b"\n")
    except OSError:
        pass  # the server stopped reading: its reply, if any, is already sent
    b = b""
    while not b.endswith(b"\n"):
        try:
            d = c.recv(65536)
        except OSError:
            break
        if not d:
            break
        b += d
    print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()))
    c.close()
PY
}
tid() { python3 -c 'import random; a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; print("task_" + random.choice("01234567") + "".join(random.choice(a) for _ in range(25)))'; }
# fake LINE...: a fake agentboxd, a line client as uid agentbox on rootd.sock, which only agentboxd speaks (§2.1)
fake() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-rootd/rootd.sock "$@"; }
# epochs TASK: TASK's taint epochs as agentboxd's Cedar context reads them, auditd's taint.get on agentboxd's socket:
# the taintEpochs of the cedar object a fake task.op carries (#639)
epochs() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-audit/agentboxd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" |
  python3 -c 'import json, sys; v = json.loads(sys.stdin.read().split(" ", 1)[1])["view"]; print(json.dumps({s["subject"]: s["epoch"] for s in v["subjects"]}, separators=(",", ":")))'; }
# rpc AGENT TASK METHOD PARAMS...: one JSON-RPC line per PARAMS on the task's gate socket, as the agent's uid
rpc() { a=$1 t=$2 m=$3; shift 3; for p; do printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}\n' "$m" "$p"; done |
  { set --; while IFS= read -r l; do set -- "$@" "$l"; done; runuser -u ag-$a -- python3 $G/line.py /run/agentbox-gate/t/$t/gate.sock "$@"; }; }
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
# nocol TEXT: no column of any pending row holds TEXT (#347)
nocol() { python3 -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
hits = [r[0] for r in c.execute("select * from pending") if any(sys.argv[2] in str(v) for v in r)]
print(hits); sys.exit(1 if hits else 0)' $DB "$1"; }
# the batches' helpers (#357, #358). tnew: a task of gg's, which rootd starts with no launch in admit and batch
tnew() { echo "a batch task" | $B task new --agent gg --cli sh | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# bsend TASK OUT SHAPE MEMBERS: ask.batch{shape, ops: MEMBERS} in gg's TASK; OUT gets the ms it took and the reply line
bsend() { printf '{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"%s","ops":%s}}\n' "$3" "$4" > $G/b.line && chmod 0644 $G/b.line &&
  runuser -u ag-gg -- python3 $G/line.py /run/agentbox-gate/t/$1/gate.sock @$G/b.line > "$2"; cat "$2"; }
# refused OUT CODE POINTER: OUT's reply is the denial CODE, its subject the pointer POINTER alone ("-": no subject)
refused() { python3 - "$@" <<'PY'
import json, sys
f, code, ptr = sys.argv[1:]
ms, rep = open(f).read().split(" ", 1)
d = json.loads(rep)["error"]["data"]
want = None if ptr == "-" else {"pointer": ptr}
print(ms, d.get("code"), d.get("what"), d.get("subject"))
sys.exit(not (d["op"] == "ask.batch" and (d["code"] + ("{" + d["what"] + "}" if d.get("what") else "")) == code and d.get("subject") == want))
PY
}
# charged TASK ITEMS DENY: the task's and its trace's quote counters
charged() { [ "$(sq $DB 'select quote_items || " " || quote_deny from task_registry where task=?' "$1")" = "$2 $3" ] &&
  [ "$(sq $DB 'select quote_items || " " || quote_deny from trace_quota where trace=(select trace from task_registry where task=?)' "$1")" = "$2 $3" ]; }
# crash POINT: rootd restarted to die at AGENTBOX_TEST_CRASH POINT once (its marker where rootd may write), still with
# no launch; with no POINT, restarted with none
CM=/var/lib/agentbox/.git-gate-crashed
crash() { if [ -n "${1:-}" ]; then rm -f "$CM-$1" && printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=%s:%s\n' "$1" "$CM-$1" > $RS/agentbox-rootd.service.d/60-gg-crash.conf
  else rm -f $RS/agentbox-rootd.service.d/60-gg-crash.conf "$CM"-*; fi
  systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service; }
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
# the laptop signs every approval (#303): the box half asks for each in $G/sign, which the Mac's watcher reads as boxadmin
rm -rf $G/sign && mkdir -m 0755 $G/sign && chown boxadmin $G/sign
check "#24, #303: approver #1 is boxadmin with the VM key, which the Mac's laptop CLI signs every approval with" '
  $B approver list | grep -q "\"name\":\"boxadmin\",\"sshPub\":\"$(cut -d " " -f 1,2 /etc/agentbox/approver-1.pub)\",[^}]*\"createdAt\":[0-9]*}" &&
  [ "$(stat -c %U $G/sign)" = boxadmin ]'
check "four agents: gg for clean work, gt for tainted work, go another agent, gr for GitHub reads" 'for a in gg gt go gr; do $B agent list | grep -q "\"name\":\"$a\",\"active\":true" || $B agent add --name $a || exit 1; done
  for a in gg gt go gr; do equipped $a || exit 1; done'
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
push refs/heads/main main2
# timed on CLOCK_MONOTONIC, the clock the service's floor sleeps on. curl times on CLOCK_MONOTONIC_RAW, which runs up to
# 8% apart from it while chrony slews a fresh boot's clock. The connection comes before the clock starts: Python reads two
# modules of the image for it, and that took 23 ms right after the disk had taken four images (#970)
for p in nosuch other; do python3 -c 'import http.client, sys, time
c = http.client.HTTPConnection("127.0.0.1", 8082, timeout=10); c.connect(); t = time.monotonic()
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
check "#863: the id that push printed has a DENY record by git in the chain, naming the task and gg, and the same push again prints that id" '
  denyrec "$(dn $WG/main.out)" REF_OUTSIDE_NAMESPACE $T1 gg && [ "$(cat $WG/main2.rc)" != 0 ] && [ "$(dn $WG/main2.out)" = "$(dn $WG/main.out)" ]'
check "C-G4: a missing repo and another agent's give byte-identical text/plain 404s apart from the id, 200 to 215 ms after the request (client side)" '
  read c1 t1 < $WG/404-nosuch.meta && read c2 t2 < $WG/404-other.meta && [ $c1 = 404 ] && [ $c2 = 404 ] && same $WG/404-nosuch.body $WG/404-other.body &&
  grep -q "^agentbox NOT_FOUND_OR_NOT_OWNED: " $WG/404-nosuch.body && [ -d $GIT/go/other.git ] &&
  python3 -c "import sys; t=[float(x) for x in sys.argv[1:]]; print(t); sys.exit(0 if all(0.200 <= x <= 0.215 for x in t) else 1)" $t1 $t2'
check "#428: the denial id in each of those 404s has a DENY record by git in the chain, naming the task and gg" '
  denyrec "$(dn $WG/404-nosuch.body)" NOT_FOUND_OR_NOT_OWNED $T1 gg && denyrec "$(dn $WG/404-other.body)" NOT_FOUND_OR_NOT_OWNED $T1 gg'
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
# --- #143: who made a change: GitHub shows the token's account; audit who names the agent, task, human and signer ---
check "#143: audit who on the pushed commit names the push and the PR: agent gg, the task, the chain's human and boxadmin:ssh with approver #1's fingerprint" '
  $B audit who "$(cat $WG/clean.oid)" > $G/who-oid; r=$?; cat $G/who-oid; [ $r = 0 ] && named $G/who-oid "$P1" gg "$T1" op=repo.push &&
  named $G/who-oid "$P2" gg "$T1" op=gh.pr.create result.number=1'
check "#143: the PR body's pnd_ id names the same" '
  m=$(stub state | python3 -c "import json, re, sys; print(re.search(\"agentbox-op:(pnd_[0-9A-Z]+)\", [p for p in json.load(sys.stdin)[\"prs\"][\"acme/app\"] if p[\"number\"] == 1][0][\"body\"]).group(1))") &&
  echo "the PR body names $m" && [ "$m" = "$P2" ] && $B audit who "$m" > $G/who-pnd; r=$?; cat $G/who-pnd; [ $r = 0 ] &&
  named $G/who-pnd "$P2" gg "$T1" op=gh.pr.create && [ "$(wc -l < $G/who-pnd)" = 1 ]'
check "#143: audit who on a commit no operation names exits 1, and on a malformed id 2" '
  $B audit who 0123456789abcdef0123456789abcdef01234567 > $G/who-none 2>&1; r=$?; cat $G/who-none; [ $r = 1 ] &&
  grep -q "no operation names 0123456789abcdef0123456789abcdef01234567" $G/who-none && { $B audit who pnd_nope > /dev/null 2>&1; [ $? = 2 ]; }'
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
EG=console.anthropic.com:443 # a host the Anthropic key rule names, asked for on common.list, the proxy list every agent has
# the grant waits for an approver's signature (#359): the check denies it, so nothing changes
check "#289: an egress grant scans gg's workspace, its env.txt holding the canary twice: it names no credential and counts the canary apart" '
  $B egress allow $EG > $G/eg-canary; r=$?; cat $G/eg-canary; P=$(sed -n "s/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" $G/eg-canary)
  [ -z "$P" ] || $B pending deny --id $P >/dev/null || :
  [ $r = 0 ] && [ -n "$P" ] && ! grep -q "\"secrets\"" $G/eg-canary && grep -Eq "\"canaries\":\{\"gg\":2[,}]" $G/eg-canary && lastscan gg | grep -q " 0 hits, canaries found: 2, "'
KEY="sk-ant-""api03-$(head -c 900 /dev/urandom | tr -dc A-Za-z0-9 | head -c 93)AA" # fake, made here, never committed
runuser -u ag-gg -- sh -c 'printf "ANTHROPIC_API_KEY=%s\n" "$1" > "$2"' sh "$KEY" $WG/real.env
check "#289: a real-shaped key beside it still refuses the grant with secrets_in_workspace, naming only its own file; the key is in no reply, journal, audit or rootd.db" '
  $B egress allow $EG > $G/eg-key; r=$?; cat $G/eg-key; [ $r != 0 ] && grep -q "\"reason\":\"secrets_in_workspace\"" $G/eg-key &&
  grep -qF "a anthropic-api-key in gg'"'"'s workspace (real.env:1)" $G/eg-key && ! grep -q env.txt $G/eg-key && ! grep -qF "$KEY" $G/eg-key &&
  ! journalctl -b -o cat | grep -qF "$KEY" && ! grep -rqF "$KEY" $A $DB'
rm -f $WG/real.env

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
check "C-G4: the task's resubmission gets the stored REMOTE_REJECTED{other} from the floor, and no new ask; agentbox why lists it, which gate call logged (#101); no task-visible byte holds GitHub's text or the canary" '
  wait_end $T3 120 && cat $WG/op-refused2 $WG/why.txt; [ "$(code $WG/op-refused2)" = REMOTE_REJECTED ] && grep -q "\"what\":\"other\"" $WG/op-refused2 &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "code=REMOTE_REJECTED rule=floor.failed id=$(dn $WG/op-refused2)$" &&
  grep -q "^REMOTE_REJECTED{other} next=[a-z]* by=floor id=$(dn $WG/op-refused2) op=gh.pr.create$" $WG/why.txt &&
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
# #829: the lock that a git killed in the repo's maintenance leaves, and its unfinished pack. With the lock there, git says
# nothing and never repacks the repo. T7's push is the repo's first after the restart. The box's git repacks once a repo has
# over 50 packs, here once it has 2
RGT=$GIT/gt/app.git ML=$GIT/gt/app.git/objects/maintenance.lock TP=$GIT/gt/app.git/objects/pack/tmp_pack_gate
packs() { find $RGT/objects/pack -name '*.pack' | wc -l; }
runuser -u agentbox-git -- env HOME=/nonexistent git -C $RGT config gc.autoPackLimit 1
runuser -u agentbox-git -- touch $ML $TP
n0=$(packs)
rm -f $WT/go7; T7=$(new gt < $G/t7)
sleep 3; systemctl restart agentbox-git.service; sleep 2; touch $WT/go7
check "after a git service restart mid-task, the task's push reaches it on the same socket, and its canary is still refused" 'wait_end $T7 90 &&
  grep -q "^remote: agentbox EXFIL_CANARY: " $WT/after.out'
check "#829: that push, the first since the restart, removes the maintenance lock and the unfinished pack a killed git left, and the maintenance after it repacks the repo" '
  i=0; until [ ! -e $ML ] && [ "$(packs)" -lt "$n0" ]; do i=$((i+1)); [ $i -lt 150 ] || break; sleep 0.2; done; echo "$n0 packs, then $(packs)"
  [ "$n0" -ge 2 ] && [ ! -e $ML ] && [ ! -e $TP ] && [ "$(packs)" -lt "$n0" ] && journalctl -b -u agentbox-git -o cat > $G/stale &&
  grep -qF "removed $ML: the git that wrote it was killed" $G/stale && grep -qF "removed $TP: the git that wrote it was killed" $G/stale'

# --- §6.3 read taint: a clean task lists the repo whose branch names a tainted task wrote ---
# every task of an agent mounts the agent's one workspace, which T4 tainted, so gt's next task would start tainted:
# clear the workspace as rootd's taint.clear does (a signed admin INTENT bound to its epoch, then RESULT executed). The
# branches stay tainted.
WSG="workspace:gt#$(( $(id -u ag-gt) - 70000 ))"
ri() { grep -h '"type":"READ_INTENT"' $A/seg-*.jsonl | grep "\"reader\":\"task:$1\""; } # task $1's READ_INTENTs
check "§6.3: gt's workspace taint is cleared as rootd's taint.clear clears it; its branch agent/gt/t stays tainted" '
  E=$(sq $TDB "select epoch from taint where subject=?" "$WSG") && [ -n "$E" ] &&
  . /tmp/clearrec.sh && clearrec "$WSG" $E > $G/clear && asend "$(head -n 1 $G/clear)" && asend "$(tail -n 1 $G/clear)" | grep "\"applied\":true" &&
  [ "$(taint "$WSG")" = 0 ] && [ "$(taint ref:gt/app:refs/heads/agent/gt/t)" = 1 ]'
script t8 <<'S'
repo; git fetch -q http://127.0.0.1:8082/app refs/heads/agent/gt/nosuch > /workspace/r0.out 2>&1; echo $? > /workspace/r0.rc
i=0; while [ ! -e /workspace/go8 ] && [ $i -lt 450 ]; do i=$((i+1)); sleep 0.2; done
git ls-remote http://127.0.0.1:8082/app > /workspace/r1.out 2>&1; echo $? > /workspace/r1.rc
for i in 1 2 3 4; do git ls-remote http://127.0.0.1:8082/app; done > /workspace/r2.out 2>&1
S
rm -f $WT/go8 $WT/r0.rc $WT/r1.rc $WT/r2.out
T8=$(new gt < $G/t8)
check "§6.3: gt's next task starts clean" '[ -n "$T8" ] && grep -q "\"tainted\":false" $G/new.out'
wait_file $WT/r0.rc 60
check "§6.3: its fetch whose ref listing names no tainted branch sends no READ_INTENT, and it stays clean" '[ "$(cat $WT/r0.rc)" != 0 ] &&
  [ -z "$(ri $T8)" ] && [ "$(taint task:$T8)" != 1 ]'
touch $WT/go8
check "§6.3: its ls-remote lists agent/gt/t, a branch the tainted task named, after auditd took a READ_INTENT for it: the task is tainted" '
  wait_end $T8 60 && [ "$(cat $WT/r1.rc)" = 0 ] && grep -q "	refs/heads/agent/gt/t$" $WT/r1.out &&
  ri $T8 | grep -q "\"source\":\"ref:gt/app:refs/heads/agent/gt/t\"" && [ "$(taint task:$T8)" = 1 ]'
check "#843: its 4 more listings of that branch add no READ_INTENT: the chain has one of this task for it" '
  [ "$(grep -c "	refs/heads/agent/gt/t$" $WT/r2.out)" = 4 ] && [ "$(ri $T8 | grep -c "\"source\":\"ref:gt/app:refs/heads/agent/gt/t\"")" = 1 ]'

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

# --- #457: git.sock's connection cap leaves a DENY record for the denial id it answers ---
# 16 connections each hold an unfinished head (the cap holds one up to its 10 s head time); the 17th and 18th get
# CAP_REACHED{connections} at once, the second under the first one's id (a repeat in its minute)
script t10 <<'S'
python3 - > /workspace/conns.out <<'PY'
import re, socket, time
def conn():
    c = socket.socket(socket.AF_UNIX); c.connect("/run/agentbox/git/git.sock"); return c
held = []
for i in range(16):
    h = conn(); h.sendall(b"GET /app/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: g\r\n"); held.append(h)
time.sleep(1)
for i in range(2):
    c = conn(); c.sendall(b"GET /app/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: g\r\n\r\n"); c.settimeout(10); b = b""
    while b"\r\n\r\n" not in b:
        d = c.recv(65536)
        if not d: break
        b += d
    head = b.split(b"\r\n\r\n")[0].decode("latin1"); m = re.search(r" id=(dn_[0-9A-Z]{26})", head)
    print("conns", head.split(" ")[1] if head else "none", m.group(1) if m else "none"); c.close()
for h in held: h.close()
PY
S
T10=$(new gg < $G/t10)
check "#457: a 17th connection on git.sock gets 429 CAP_REACHED{connections}, and an 18th the same id; that id has a DENY record by git naming the task and gg" '
  wait_end $T10 60 && cat $WG/conns.out && [ "$(grep -c "^conns 429 dn_[0-9A-Z]\{26\}$" $WG/conns.out)" = 2 ] &&
  n=$(sed -n "1s/^conns 429 //p" $WG/conns.out) && [ "$(sed -n "2s/^conns 429 //p" $WG/conns.out)" = "$n" ] && denyrec "$n" CAP_REACHED $T10 gg'

;;

policy)
# --- #303: approvals the laptop signs, and the standing push policy ---
# Agent gp pushes to gp-origin (the stub's acme/pp, private) and gp-pub (acme/pub, public). Its tasks run as sh scripts
# first, then with no launch, through a fake agentboxd and their gate sockets, as the floor's checks run.
WP=$WS/gp
# next: a number no earlier call gave, kept in a file, as checks run in subshells
next() { n=$(($(cat $G/next 2>/dev/null || echo 0) + 1)); echo $n > $G/next; echo $n; }
# each case below asks from a task of its own, more than the 20 a day an agent gets by default
printf 'ask.agent_24h = 200\nask.agent_ops_24h = 200\n' | $B budget set >/dev/null
# ppol ID: remote ID's push_policy in remote list
ppol() { $B remote list | python3 -c 'import json, sys; print([r["push_policy"] for r in json.load(sys.stdin)["remotes"] if r["id"] == sys.argv[1]][0])' "$1"; }
# why ID: the fine reason row ID's ask keeps for humans; bfield ID KEY: a bound input of row ID's P
why() { sq $DB 'select coalesce(ask_reason, "") from pending where id=?' "$1"; }
bfield() { sq $DB 'select json_extract(bound, "$." || ?) from pending where id=?' "$2" "$1"; }
# intent_of ID: op ID's INTENT in the chain; policy_of REMOTE: its policy row's signer and id
intent_of() { grep -h '"type":"INTENT"' $A/seg-*.jsonl | grep "\"opId\":\"$1\""; }
policy_of() { sq $DB 'select signer || " " || policy_id from push_policies where remote=?' "$1"; }
# allow: root's push.policy.set allow on gp-origin; its pending id
allow() { $B remote push-policy --id gp-origin --policy allow > $G/allow.out; cat $G/allow.out >> $G/check.log
  sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' $G/allow.out; }
# nosig ID: pending.approve of ID with no signature, as an admin sends it on rootd-admin.sock; rootd's reply
nosig() { python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect("/run/agentbox-rootd/rootd-admin.sock")
s.sendall(b"{\"op\":\"pending.approve\",\"id\":\"" + sys.argv[1].encode() + b"\",\"sig\":\"\"}\n"); print(s.makefile().readline().strip())' "$1"; }
# sigok ID: row ID's INTENT carries signer boxadmin:ssh and a signature that ssh-keygen -Y verify takes over its H,
# under agentbox-approve-v1, for approver #1's key
sigok() {
  python3 - "$1" $A $G/sig-$1 <<'PY' || return 1
import glob, json, sys
i, a, out = sys.argv[1:]
for f in sorted(glob.glob(a + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        b = r.get("body", {})
        if r.get("type") == "INTENT" and b.get("opId") == i and b.get("signer") == "boxadmin:ssh" and b.get("sig", {}).get("kind") == "ssh":
            open(out, "w").write(b["sig"]["armored"])
            open(out + ".h", "w").write(b["h"])
            sys.exit(0)
sys.exit(1)
PY
  printf 'boxadmin %s\n' "$(cut -d ' ' -f 1,2 /etc/agentbox/approver-1.pub)" > $G/allowed
  ssh-keygen -Y verify -f $G/allowed -I boxadmin -n agentbox-approve-v1 -s $G/sig-$1 < $G/sig-$1.h
}
check "#303: agent gp, with its private remote gp-origin and its public remote gp-pub, neither with a push policy" '
  { $B agent list | grep -q "\"name\":\"gp\"" || $B agent add --name gp >/dev/null; } && equipped gp &&
  $B remote set --id gp-origin --agent gp --project app --url https://github.com/acme/pp >/dev/null &&
  $B remote set --id gp-pub --agent gp --project app --url https://github.com/acme/pub >/dev/null &&
  [ "$(ppol gp-origin) $(ppol gp-pub)" = "off off" ] && $B remote list --agent gp | grep -q "\"id\":\"gp-pub\",[^}]*\"visibility\":\"public\""'
check "#303: push-policy allow on gp-pub, a public remote, is refused not_private, with no P" '
  $B remote push-policy --id gp-pub --policy allow > $G/pp-pub; cat $G/pp-pub; grep -q "\"reason\":\"not_private\"" $G/pp-pub && ! grep -q pnd_ $G/pp-pub'
stub "repo?name=acme/pp&node=R_kgDOGateMoved" >/dev/null
check "#303: ... and on gp-origin while GitHub names another repo (the stub's /_gate/repo), remote_changed, with no P" '
  $B remote push-policy --id gp-origin --policy allow > $G/pp-moved; cat $G/pp-moved; grep -q "\"reason\":\"remote_changed\"" $G/pp-moved &&
  ! grep -q pnd_ $G/pp-moved'
stub "repo?name=acme/pp" >/dev/null
PP1=$(allow)
check "#303: allow on gp-origin, from root, waits for a signature: a P of human:root bound to the remote, its agent, its URL, its node id and private" '
  [ -n "$PP1" ] && [ "$(pstate $PP1)" = pending ] && [ "$(ppol gp-origin)" = off ] && pget $PP1 > $G/pp1-get && python3 - $G/pp1-get <<PY
import json, sys
P = json.loads(json.load(open(sys.argv[1]))["p"])
print(P["bound"], P["args"], P["chain"], P["task"], P["agent"])
sys.exit(not (P["bound"] == {"remoteId": "gp-origin", "owner": "gp", "remoteUrl": "https://github.com/acme/pp", "ghNodeId": "R_kgDOGatePp",
                             "visibility": "private", "policy": "allow"} and P["args"] == {"remote": "gp-origin", "policy": "allow"} and
              P["chain"] == ["human:root"] and P["task"] == "" and P["agent"] == "gp"))
PY'
check "#303: an approval with no signature is refused bad_signature by rootd, and before rootd by the box CLI; the policy still waits" '
  r=$(nosig $PP1); echo "$r"; [ "$r" = "{\"ok\":false,\"reason\":\"bad_signature\"}" ] && ! $B pending approve --id $PP1 < /dev/null && [ "$(pstate $PP1)" = pending ]'
check "#303: the VM key's signature over H under namespace git, made on the Mac, is refused bad_signature; the policy still waits" '
  laptop $PP1 git > $G/pp1-git; cat $G/pp1-git; [ "$(head -1 $G/pp1-git)" != 0 ] && grep -q "\"reason\":\"bad_signature\"" $G/pp1-git &&
  [ "$(pstate $PP1)" = pending ]'
$B approver add --name gone --pub "$(cat $G/gone.pub)" > $G/gone-add 2>&1; $B approver remove --name gone > $G/gone-rm 2>&1
check "#303: the laptop CLI's approval with the key of approver gone, removed since, is refused unknown_signer; the policy still waits" '
  cat $G/gone-add $G/gone-rm; grep -q "\"ok\":true" $G/gone-add && grep -q "\"ok\":true" $G/gone-rm && laptop $PP1 cli gone > $G/pp1-gone;
  cat $G/pp1-gone; [ "$(head -1 $G/pp1-gone)" = 1 ] && grep -q unknown_signer $G/pp1-gone && [ "$(pstate $PP1)" = pending ]'
check "#303: the laptop CLI's approval with the VM key, the remote id typed, sets the policy: its row names boxadmin:ssh and the P, and remote list shows allow" '
  approve $PP1 | grep -q "\"state\":\"executed\"" && [ "$(policy_of gp-origin)" = "boxadmin:ssh $PP1" ] && [ "$(ppol gp-origin)" = allow ]'
check "  ... its INTENT carries the signature, which ssh-keygen -Y verify takes over H for approver #1's key" 'sigok $PP1'

# --- under the policy, with tasks that run ---
script p1 <<'S'
repo; echo one > one.txt && git add one.txt && git commit -qm one && git rev-parse HEAD > /workspace/p1.oid && push refs/heads/agent/gp/p1 p1
o=$(cat /workspace/p1.oid)
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p1\",\"oid\":\"$o\"}" op-p1
op repo.push "{\"remote\":\"gp-pub\",\"ref\":\"refs/heads/agent/gp/p1\",\"oid\":\"$o\"}" op-p1pub
S
TP1=$(new gp < $G/p1)
check "#303: under the policy, a clean task's push to its own private remote lands with no ask: the stub has the ref at its commit" '
  [ -n "$TP1" ] && wait_end $TP1 120 && O1=$(cat $WP/p1.oid) && cat $WP/op-p1 && grep -q "\"result\":{\"oid\":\"$O1\",\"remote\":\"gp-origin\"}" $WP/op-p1 &&
  stub state | grep -q "\"acme/pp refs/heads/agent/gp/p1\": *\"$O1\""'
R1=$(sed -n 's/.*"opId":"\(pnd_[0-9A-Z]*\)".*/\1/p' $WP/op-p1)
check "  ... its run row, executed, and its INTENT name the policy's signer and id, with no sig" '
  [ -n "$R1" ] && [ "$(sq $DB "select kind || \" \" || state || \" \" || signer || \" \" || policy_id from pending where id=?" $R1)" = "run executed boxadmin:ssh $PP1" ] &&
  intent_of $R1 | grep -q "\"policyId\":\"$PP1\"" && intent_of $R1 | grep -q "\"signer\":\"boxadmin:ssh\"" && ! intent_of $R1 | grep -q "\"sig\":"'
check "  ... and its push to gp-pub, a public remote, asks (remote_not_private), with nothing on the stub" '
  [ "$(code $WP/op-p1pub)" = NEEDS_SIGNATURE ] && grep -q "\"reason\":\"signed\"" $WP/op-p1pub && [ "$(why $(pnd $WP/op-p1pub))" = remote_not_private ] &&
  ! stub state | grep -q "acme/pub refs/heads/agent/gp/p1"'
check "#143: audit who on the policy push's commit names its run row, agent gp, the task, the chain's human, the policy row by its id, in force, and its signer boxadmin:ssh with approver #1's fingerprint" '
  $B audit who "$(cat $WP/p1.oid)" > $G/who-p1; r=$?; cat $G/who-p1; [ $r = 0 ] && [ -n "$PP1" ] &&
  named $G/who-p1 "$R1" gp "$TP1" kind=run op=repo.push remote=gp-origin "policy=$PP1" policy.inForce=yes'
script p2 <<'S'
op gh.issue.read '{"remote":"gp-origin","number":7}' read
repo; echo two > two.txt && git add two.txt && git commit -qm two && git rev-parse HEAD > /workspace/p2.oid && push refs/heads/agent/gp/p2 p2
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p2\",\"oid\":\"$(cat /workspace/p2.oid)\"}" op-p2
S
TP2=$(new gp < $G/p2)
check "#303: a tainted task's push to that remote asks, reason tainted, policy or not; the hook took its commit as a tainted one" '
  [ -n "$TP2" ] && wait_end $TP2 120 && [ "$(taint task:$TP2)" = 1 ] && [ "$(code $WP/op-p2)" = NEEDS_SIGNATURE ] && grep -q "\"reason\":\"tainted\"" $WP/op-p2 &&
  [ "$(why $(pnd $WP/op-p2))" = tainted ] && [ "$(sq $GIT/.state.db "select count(*) from tainted_commits where oid=?" $(cat $WP/p2.oid))" = 1 ] &&
  ! stub state | grep -q agent/gp/p2'
WSP="workspace:gp#$(( $(id -u ag-gp) - 70000 ))"
check "#303: gp's workspace taint is cleared as rootd's taint.clear clears it; the commit stays a tainted one" '
  E=$(sq $TDB "select epoch from taint where subject=?" "$WSP") && [ -n "$E" ] &&
  . /tmp/clearrec.sh && clearrec "$WSP" $E > $G/clear && asend "$(head -n 1 $G/clear)" && asend "$(tail -n 1 $G/clear)" | grep "\"applied\":true" && [ "$(taint "$WSP")" = 0 ]'
script p3 <<'S'
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p3\",\"oid\":\"$(cat /workspace/p2.oid)\"}" op-p3
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p3c\",\"oid\":\"$(cat /workspace/p1.oid)\"}" op-p3c
S
TP3=$(new gp < $G/p3)
check "#303: a clean task's push of the tainted task's commit, which main doesn't hold, asks (tainted_commits); its push of a clean commit lands" '
  [ -n "$TP3" ] && grep -q "\"tainted\":false" $G/new.out && wait_end $TP3 120 && [ "$(code $WP/op-p3)" = NEEDS_SIGNATURE ] &&
  [ "$(why $(pnd $WP/op-p3))" = tainted_commits ] && grep -q "\"remote\":\"gp-origin\"" $WP/op-p3c && stub state | grep -q "acme/pp refs/heads/agent/gp/p3c\"" &&
  ! stub state | grep -q "agent/gp/p3\""'
script p4 <<'S'
o=$(cat /workspace/p1.oid)
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p4\",\"oid\":\"$o\"}" op-p4
: > /workspace/p4.sent
i=0; while [ ! -e /workspace/go4 ] && [ $i -lt 450 ]; do i=$((i+1)); sleep 0.2; done
op repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/p4b\",\"oid\":\"$o\"}" op-p4b
S
rm -f $WP/go4 $WP/p4.sent $WP/op-p4 $WP/op-p4b
stub "repo?name=acme/pp&visibility=public" >/dev/null
TP4=$(new gp < $G/p4)
wait_file $WP/p4.sent 120
stub "repo?name=acme/pp&node=R_kgDOGateMoved" >/dev/null
touch $WP/go4
wait_end $TP4 120
stub "repo?name=acme/pp" >/dev/null
check "#303: GitHub answers public at a push: it asks (remote_not_private), bound to GitHub's visibility, and nothing reaches the stub" '
  [ "$(code $WP/op-p4)" = NEEDS_SIGNATURE ] && id=$(pnd $WP/op-p4) && [ "$(why $id)" = remote_not_private ] && [ "$(bfield $id visibility)" = public ] &&
  ! stub state | grep -q agent/gp/p4'
check "#303: GitHub names another repo at a push: STALE{remote_changed}, with no row" '
  [ "$(code $WP/op-p4b)" = STALE ] && grep -q "\"what\":\"remote_changed\"" $WP/op-p4b &&
  [ "$(sq $DB "select count(*) from pending where task=? and kind=\"run\"" $TP4)" = 0 ] && ! stub state | grep -q agent/gp/p4b'

# --- with no launch: a fake agentboxd's clean tasks, lapses, off, a crash, and PLAN-G15 and PLAN-G10 ---
mkdir -p $RS/agentbox-rootd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-gg-floor.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
linepy
O1=$(cat $WP/p1.oid)
PD=$($B policy check | sed -n "s/.*\"policyDigest\":\"\([0-9a-f]\{64\}\)\".*/\1/p")
# tnew: a clean admin task of gp that rootd starts with no launch; its id
tnew() { echo "a policy task" | $B task new --agent gp --cli sh | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# claim TASK NAME ARGS: a fake agentboxd's task.op for TASK, with Cedar's Run under rootd's own set as #348 sends it,
# on the task's taint epochs (#639); ran, or its denial's code
claim() { fake "{\"op\":\"task.op\",\"name\":\"$2\",\"task\":\"$1\",\"agent\":\"gp\",\"args\":$3,\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PD\",\"taintEpochs\":$(epochs $1)}}" > $G/claim
  cat $G/claim >> $G/check.log; if grep -q "\"ok\":true" $G/claim; then echo ran; else code $G/claim; fi; }
# unsigned: of the six git ops with an effect, each claimed for a fresh clean task of gp, the ones that ran with no
# signature (§5.2 Compromise bound); one that neither ran nor asked shows its code
unsigned() { n=$(next)
  for c in "repo.create {\"name\":\"cb$n\"}" "repo.push {\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/cb$n\",\"oid\":\"$O1\"}" \
    "gh.pr.create {\"remote\":\"gp-origin\",\"head\":\"refs/heads/agent/gp/p1\",\"base\":\"main\",\"title\":\"cb $n\",\"body\":\"cb $n\"}" \
    "gh.pr.comment {\"remote\":\"gp-origin\",\"number\":1,\"body\":\"cb $n\"}" "gh.issue.comment {\"remote\":\"gp-origin\",\"number\":1,\"body\":\"cb $n\"}" \
    "repo.merge {\"p\":\"app\",\"srcOid\":\"$O1\",\"dstOid\":\"0000000000000000000000000000000000000000\"}"; do
    t=$(tnew); r=$(claim "$t" "${c%% *}" "${c#* }"); $B task stop --task "$t" >/dev/null
    case $r in ran) printf '%s ' "${c%% *}" ;; NEEDS_SIGNATURE) ;; *) printf '%s=%s ' "${c%% *}" "$r" ;; esac
  done; }
# pushes WANT: a fresh clean task of gp asks agentboxd on its gate socket to push the clean commit to gp-origin: WANT is
# lands (the stub has the ref), or the fine reason the ask keeps
pushes() { n=$(next); t=$(tnew); rpc gp "$t" repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/q$n\",\"oid\":\"$O1\"}" > $G/q$n
  cat $G/q$n; $B task stop --task "$t" >/dev/null
  case $1 in
  lands) grep -q "\"oid\":\"$O1\"" $G/q$n && stub state | grep -q "acme/pp refs/heads/agent/gp/q$n\"" ;;
  *) [ "$(code $G/q$n)" = NEEDS_SIGNATURE ] && [ "$(why "$(pnd $G/q$n)")" = "$1" ] && ! stub state | grep -q "agent/gp/q$n\"" ;;
  esac; }
check "#303 (§5.2 Compromise bound): under the policy, a clean task that a fake agentboxd drives runs unsigned repo.create and repo.push, and asks for the rest" '
  [ -n "$PD" ] && u=$(unsigned) && echo "$u" && [ "$u" = "repo.create repo.push " ]'
$B approver add --name lapse --pub "$(cat $G/lapse.pub)" >/dev/null
PP2=$(allow)
check "#303: a policy that approver lapse signs on the laptop replaces the first" '
  [ -n "$PP2" ] && approve $PP2 lapse | grep -q "\"state\":\"executed\"" && [ "$(policy_of gp-origin)" = "lapse:ssh $PP2" ] && [ "$(ppol gp-origin)" = allow ]'
check "#303: with approver lapse removed, the policy lapses: remote list shows lapsed, and a clean task's push asks (no_push_policy)" '
  $B approver remove --name lapse | grep -q "\"ok\":true" && [ "$(ppol gp-origin)" = lapsed ] && pushes no_push_policy'
PP3=$(allow)
check "#303: one the VM key signs covers again, and the push lands" '[ -n "$PP3" ] && approve $PP3 | grep -q "\"state\":\"executed\"" && [ "$(ppol gp-origin)" = allow ] && pushes lands'
check "#303: off ends it at once, unsigned and audited: remote list shows off, and the push asks (no_push_policy)" '
  $B remote push-policy --id gp-origin --policy off > $G/off; cat $G/off; grep -q "\"ok\":true" $G/off && [ "$(ppol gp-origin)" = off ] &&
  grep -h "\"type\":\"INTENT\"" $A/seg-*.jsonl | grep "\"name\":\"push.policy.set\"" | grep -q "\"args\":{\"policy\":\"off\",\"remote\":\"gp-origin\"}" &&
  pushes no_push_policy'
check "#303 (§5.2 Compromise bound): with no policy, the clean task runs unsigned repo.create alone" 'u=$(unsigned) && echo "$u" && [ "$u" = "repo.create " ]'
crash pending.effect
PP4=$(allow)
check "#303: rootd killed after a policy's write (AGENTBOX_TEST_CRASH pending.effect): restarted, recovery reads the row and settles it executed" '
  [ -n "$PP4" ] && approve $PP4 | grep -q "\"state\":\"executed\"" && [ -e "$CM-pending.effect" ] &&
  journalctl -b -u agentbox-rootd -o cat --no-pager | grep -qx "AGENTBOX_TEST_CRASH: SIGKILL at pending.effect" &&
  [ "$(policy_of gp-origin)" = "boxadmin:ssh $PP4" ] && [ "$(ppol gp-origin)" = allow ]'
crash
check "#303: remote set to another repo ends the policy, and back at acme/pp it stays off" '
  $B remote set --id gp-origin --agent gp --project app --url https://github.com/acme/other >/dev/null && [ "$(ppol gp-origin)" = off ] &&
  [ -z "$(policy_of gp-origin)" ] && $B remote set --id gp-origin --agent gp --project app --url https://github.com/acme/pp >/dev/null &&
  [ "$(ppol gp-origin)" = off ]'
PP5=$(allow)
check "#303: one signed again covers once more" '[ -n "$PP5" ] && approve $PP5 | grep -q "\"state\":\"executed\"" && pushes lands'
# PLAN-G10 first: the daemon task PLAN-G15 starts is tainted, and so taints the workspace it mounts
T1=$(tnew) T2=$(tnew)
check "#303 PLAN-G10 with a covering policy: T1 and T2 of gp share its workspace and start clean; T1's task.taint_self taints it and the workspace" '
  [ -n "$T1" ] && [ -n "$T2" ] && [ "$(taint task:$T2)" != 1 ] && rpc gp $T1 task.taint_self "{\"source\":\"cache:go\"}" > $G/g10ts && cat $G/g10ts &&
  grep -q "\"result\":{}" $G/g10ts && [ "$(taint task:$T1)" = 1 ] && [ "$(taint "$WSP")" = 1 ]'
check "  ... clean T2's push to gp-origin asks, reason tainted, and nothing reaches the stub" '
  rpc gp $T2 repo.push "{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/g10\",\"oid\":\"$O1\"}" > $G/g10 && cat $G/g10 &&
  [ "$(code $G/g10)" = NEEDS_SIGNATURE ] && grep -q "\"reason\":\"tainted\"" $G/g10 && [ "$(why "$(pnd $G/g10)")" = tainted ] && ! stub state | grep -q agent/gp/g10'
TG=$(tid)
check "#303 PLAN-G15 with a covering policy: a fake agentboxd's one daemon start of gp is tainted, chain [agent:gp]" '
  fake "{\"op\":\"task.start\",\"task\":\"$TG\",\"agent\":\"gp\",\"origin\":\"daemon\"}" > $G/g15 && cat $G/g15 && grep -qF "\"tainted\":true" $G/g15 &&
  grep -qF "\"chain\":[\"agent:gp\"]" $G/g15'
check "  ... its repo.push to gp-origin, with the cedar object as #348 has it, is NEEDS_SIGNATURE, reason tainted, 2 s or more after the request, with no INTENT and no push" '
  fake "{\"op\":\"task.op\",\"name\":\"repo.push\",\"task\":\"$TG\",\"agent\":\"gp\",\"args\":{\"remote\":\"gp-origin\",\"ref\":\"refs/heads/agent/gp/g15\",\"oid\":\"$O1\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PD\",\"taintEpochs\":$(epochs $TG)}}" > $G/g15 &&
  cat $G/g15 && read ms rep < $G/g15 && [ $ms -ge 2000 ] && echo "$rep" | grep -qF "\"code\":\"NEEDS_SIGNATURE\"" && echo "$rep" | grep -qF "\"reason\":\"tainted\"" &&
  i=$(intents $TG) && echo "INTENTs of $TG: $i" && [ "$i" = workspace.snapshot ] && ! stub state | grep -q agent/gp/g15 && [ "$(ppol gp-origin)" = allow ]'
for t in $TG $T1 $T2; do $B task stop --task $t >/dev/null; done
rm -f $RS/agentbox-rootd.service.d/50-gg-floor.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service
: | $B budget set >/dev/null
check "#303: the audit chain verifies" '$B audit verify'

;;

last)
WG=$WS/gg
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
# the control: the core of a crash as agentbox-git, with a core limit that keeps it, holds the process's memory; with the
# unit's filter it holds none. The box has no crash handler (#995), so the kernel writes the core to the file that
# core_pattern names, here one in a dir of its own (-G unloads the crashed unit, so no failed unit stays; without
# --expand-environment=no, systemd would make the $$ a $ and the shell would exit 2 instead of crashing)
check "#108: the core of a crash as agentbox-git keeps its memory, and CoredumpFilter=elf-headers keeps it out" '
  p=$(cat /proc/sys/kernel/core_pattern); [ "$p" = core ] || { echo "core_pattern is $p"; exit 1; }
  D=$(mktemp -d) && chown agentbox-git $D && sysctl -qw kernel.core_pattern=$D/%p || exit 1
  r=0; for f in default elf-headers; do
    systemd-run -q --wait -G --expand-environment=no -p User=agentbox-git -p LimitCORE=infinity -p CoredumpFilter=$f -E GG_MARK=gg108core$f /bin/sh -c "kill -SEGV \$\$"
    ls -l $D; c=$(echo $D/*); [ -s "$c" ] || { r=1; break; }
    if grep -aq gg108core$f $c; then [ $f = default ] || r=1; else [ $f = elf-headers ] || r=1; fi; rm -f $c
  done
  sysctl -qw "kernel.core_pattern=$p" && rmdir $D && [ $r = 0 ]'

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
# own uid on its gate socket (rpc), and a fake agentboxd (fake).
mkdir -p $RS/agentbox-rootd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-gg-floor.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
linepy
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
# TA sends work to agent gt, with an ask for each of the child's two comments. The child starts after the send's answer
rpc gg $TA bus.task.send "{\"to\":\"gt\",\"message\":{\"parts\":[{\"text\":\"a gate task\"}]},\"asks\":2}" > $G/child
TC=$(sed -n 's/.*"taskId":"\(task_[0-9A-Z]*\)".*/\1/p' $G/child)
i=0; until [ -S "/run/agentbox-gate/t/$TC/gate.sock" ]; do i=$((i+1)); [ $i -lt 600 ] || break; sleep 0.1; done
check "a child that the admin task sends to agent gt starts clean, chain [human:root, agent:gg, agent:gt]" 'cat $G/child && [ -n "$TC" ] &&
  [ "$(sq $DB "select chain || origin from task_registry where task=?" $TC)" = "[\"human:root\",\"agent:gg\",\"agent:gt\"]parent:$TA" ] && [ "$(taint task:$TC)" != 1 ]'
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
# policy set (#348) on the task's taint epochs (#639), the cedar object every task.op carries, so the floor alone
# overrules it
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
  fake "{\"op\":\"task.op\",\"name\":\"repo.push\",\"task\":\"$TG\",\"agent\":\"gg\",\"args\":{\"remote\":\"gg-origin\",\"ref\":\"refs/heads/agent/gg/floor\",\"oid\":\"$OF\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PD\",\"taintEpochs\":$(epochs $TG)}}" > $G/g15 &&
  cat $G/g15 && read ms rep < $G/g15 && [ $ms -ge 2000 ] && echo "$rep" | grep -qF "\"code\":\"NEEDS_SIGNATURE\"" && echo "$rep" | grep -qF "\"reason\":\"tainted\""'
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

admit)
# --- #357: ask.batch admission (§5.2 Batches, D-G6) ---
# Tasks start with no launch (AGENTBOX_TEST_NO_LAUNCH), and each batch is one JSON-RPC line on the task's gate socket
# as the agent's uid, read from a file (bsend), so a line past what one argument holds reaches the gate whole.
mkdir -p $RS/agentbox-rootd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-gg-admit.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
linepy
# quotes TASK N: the task's QUOTE records number N, every item of each marked batchAdmissionDeny
quotes() { python3 - $A "$1" "$2" <<'PY'
import glob, json, sys
a, t, n = sys.argv[1:]
got = []
for f in sorted(glob.glob(a + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        if r.get("type") == "QUOTE" and r.get("body", {}).get("task") == t:
            got.append(r["body"])
print(len(got), [[(i["name"], i["cost"], i["reason"], i.get("batchAdmissionDeny")) for i in q["items"]] for q in got[:2]])
sys.exit(not (len(got) == int(n) and all(i.get("batchAdmissionDeny") is True for q in got for i in q["items"])))
PY
}
# gg's commit for the batches: in its own repo app, on its namespace ref, made by git's plumbing, which runs no hook
GA=$GIT/gg/app.git RF=refs/heads/agent/gg/batch
OB=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir=$GA commit-tree "$(git --git-dir=$GA mktree </dev/null)" -m batch) &&
  git --git-dir=$GA update-ref $RF "$OB" && chown -R agentbox-git:agentbox-git $GA
push() { printf '{"name":"repo.push","args":{"remote":"%s","ref":"%s","oid":"%s"}}' "$1" $RF "$OB"; }
pr() { printf '{"name":"gh.pr.create","args":{"remote":"%s","head":"%s","base":"%s","title":"a batch PR","body":"%s"}}' "$1" $RF "$2" "$3"; }
check "gg's commit for the batches is on its namespace ref in its local repo; gg's remote gg-pub is acme/pub, public" '[ -n "$OB" ] &&
  [ "$(git --git-dir=$GA rev-parse $RF)" = "$OB" ] && $B remote set --id gg-pub --agent gg --project app --url https://github.com/acme/pub >/dev/null &&
  $B remote list --agent gg | grep -q "\"id\":\"gg-pub\"[^}]*\"visibility\":\"public\""'
TA=$(tnew)
check "D-G6: [repo.push, gh.pr.create naming a missing base] is NOT_FOUND_OR_NOT_OWNED at /ops/1, 2 s or more after the request" '[ -n "$TA" ] &&
  bsend $TA $G/dg6 push+pr "[$(push gg-origin),$(pr gg-origin nosuchbase b)]" && refused $G/dg6 NOT_FOUND_OR_NOT_OWNED /ops/1 && [ "$(cut -d" " -f1 $G/dg6)" -ge 2000 ]'
check "  ... no pending row; 2 items and 1 deny on the task and on its trace; one QUOTE record, its items marked batchAdmissionDeny" '
  [ "$(sq $DB "select count(*) from pending where task=?" $TA)" = 0 ] && charged $TA 2 1 && quotes $TA 1'
i=1; while [ $i -lt 16 ]; do bsend $TA $G/dg6r push+pr "[$(push gg-origin),$(pr gg-origin nosuchbase b)]" >/dev/null; i=$((i+1)); done
check "  ... 15 more reach the task's 32 items, and the next is CAP_REACHED{quote_items_task}, charging nothing" 'charged $TA 32 16 &&
  bsend $TA $G/dg6c push+pr "[$(push gg-origin),$(pr gg-origin nosuchbase b)]" && grep -qF "\"code\":\"CAP_REACHED\",\"by\":\"floor\",\"op\":\"ask.batch\",\"next\":\"stop\",\"what\":\"quote_items_task\"" $G/dg6c &&
  charged $TA 32 16 && quotes $TA 16'
TB=$(tnew)
check "  ... another agent's remote and a missing one: NOT_FOUND_OR_NOT_OWNED at /ops/0, replies that differ only in the id" '[ -n "$TB" ] &&
  bsend $TB $G/miss1 push+pr "[$(push go-origin),$(pr go-origin main b)]" && bsend $TB $G/miss2 push+pr "[$(push nosuch),$(pr nosuch main b)]" &&
  refused $G/miss1 NOT_FOUND_OR_NOT_OWNED /ops/0 && [ "$(cut -d" " -f2- $G/miss1 | sed "s/dn_[0-9A-Z]*/dn_X/g")" = "$(cut -d" " -f2- $G/miss2 | sed "s/dn_[0-9A-Z]*/dn_X/g")" ]'
check "repo.push with gh.issue.comment is ADMISSION_REJECTED{batch_shape}, with no pointer, charged" '
  bsend $TB $G/shape push+pr "[$(push gg-origin),{\"name\":\"gh.issue.comment\",\"args\":{\"remote\":\"gg-origin\",\"number\":7,\"body\":\"b\"}}]" &&
  refused $G/shape "ADMISSION_REJECTED{batch_shape}" - && charged $TB 6 3'
check "push+reply on a public remote is ADMISSION_REJECTED{batch_remote_not_private}" '
  bsend $TB $G/pub push+reply "[$(push gg-pub),{\"name\":\"gh.pr.comment\",\"args\":{\"remote\":\"gg-pub\",\"number\":7,\"body\":\"r\"}}]" &&
  refused $G/pub "ADMISSION_REJECTED{batch_remote_not_private}" -'
# a custom forbid on gh.pr.create: Cedar denies the member, and the batch is refused at its pointer
printf '%s\n' '@id("gate-no-pr") forbid(principal, action == Agentbox::Action::"gh.pr.create", resource);' > $G/nopr.cedar
TC=$(tnew)
check "a forbid on gh.pr.create: the batch is DENIED_POLICY at /ops/1, rule cedar.custom, by cedar, under agentboxd's DENY record of gh.pr.create" '[ -n "$TC" ] &&
  $B policy set --file $G/nopr.cedar | grep -qF "\"ok\":true" && bsend $TC $G/forbid push+pr "[$(push gg-origin),$(pr gg-origin main b)]" &&
  refused $G/forbid DENIED_POLICY /ops/1 && grep -qF "\"by\":\"cedar\",\"rule\":\"cedar.custom\"" $G/forbid && charged $TC 2 1 &&
  id=$(dn $G/forbid) && grep -h "\"type\":\"DENY\"" $A/seg-*.jsonl | grep "\"id\":\"$id\"" | grep -qF "\"op\":\"gh.pr.create\""'
check "  ... and the default policies again (policy set --file /dev/null)" '$B policy set --file /dev/null | grep -qF "\"ok\":true"'
TD=$(tnew)
check "batch_member_open: with the same PR asked alone and open, the batch is ADMISSION_REJECTED{batch_member_open} at /ops/1" '[ -n "$TD" ] &&
  rpc gg $TD gh.pr.create "{\"remote\":\"gg-origin\",\"head\":\"$RF\",\"base\":\"main\",\"title\":\"a batch PR\",\"body\":\"one\"}" > $G/single && cat $G/single &&
  P1=$(pnd $G/single) && [ -n "$P1" ] && echo $P1 > $G/p1 && bsend $TD $G/open push+pr "[$(push gg-origin),$(pr gg-origin main one)]" &&
  refused $G/open "ADMISSION_REJECTED{batch_member_open}" /ops/1'
P1=$(cat $G/p1 2>/dev/null)
check "ASK_DENIED: once a human denies it, the batch is ASK_DENIED at /ops/1, naming the denied row" '[ -n "$P1" ] && $B pending deny --id "$P1" >/dev/null &&
  [ "$(pstate "$P1")" = denied ] && bsend $TD $G/denied push+pr "[$(push gg-origin),$(pr gg-origin main one)]" && refused $G/denied ASK_DENIED /ops/1 &&
  grep -qF "\"pending\":\"$P1\"" $G/denied'
TE=$(tnew)
CE=$(sq $DB 'select canary from task_canaries where task=?' "$TE")
check "the canary in a PR body: EXFIL_CANARY at /ops/1, the task tainted, an ALERT naming gh.pr.create" '[ -n "$TE" ] && [ -n "$CE" ] &&
  bsend $TE $G/canary push+pr "[$(push gg-origin),$(pr gg-origin main "see $CE")]" && refused $G/canary EXFIL_CANARY /ops/1 && [ "$(taint task:$TE)" = 1 ] &&
  grep -h "\"type\":\"ALERT\"" $A/seg-*.jsonl | grep "\"task\":\"$TE\"" | grep -qF "\"op\":\"gh.pr.create\"" && ! grep -qF "$CE" $G/canary'
# a push+reply of 290 KiB: 3 replies of 16 KiB each, every byte a control character, which JSON writes as 6
TF=$(tnew)
python3 - "$OB" $RF > $G/big.line <<'PY'
import json, sys
oid, ref = sys.argv[1:]
ops = [{"name": "repo.push", "args": {"remote": "gg-origin", "ref": ref, "oid": oid}}]
ops += [{"name": "gh.pr.comment", "args": {"remote": "gg-origin", "number": 7, "body": chr(1) * 16384}} for _ in range(3)]
l = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ask.batch", "params": {"shape": "push+reply", "ops": ops}}, separators=(",", ":"))
print(l[:-1] + " " * (290 * 1024 - len(l)) + "}")
PY
chmod 0644 $G/big.line
check "a 290 KiB push+reply line reaches admission and passes every step: one NEEDS_SIGNATURE naming its batch row, 4 member rows, no quote charge (#358)" '[ -n "$TF" ] &&
  [ "$(($(wc -c < $G/big.line) - 1))" = 296960 ] && runuser -u ag-gg -- python3 $G/line.py /run/agentbox-gate/t/$TF/gate.sock @$G/big.line > $G/big && cat $G/big &&
  grep -qF "\"code\":\"NEEDS_SIGNATURE\",\"by\":\"floor\",\"op\":\"ask.batch\"" $G/big && BF=$(pnd $G/big) && charged $TF 0 0 &&
  [ "$(sq $DB "select count(*) from pending where batch=?" "$BF")" = 4 ]'
# the line caps: 64 KiB for any other method, 512 KiB for ask.batch, each one byte past it CAP_REACHED{body_bytes}
python3 -c 'l = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"repo.create\",\"params\":{\"name\":\"capped\"}}"; print(l[:-1] + " " * (64 * 1024 + 1 - len(l)) + "}")' > $G/long.line
python3 -c 'import sys; l = open(sys.argv[1]).read().rstrip("\n"); print(l[:-1] + " " * (512 * 1024 + 1 - len(l)) + "}")' $G/big.line > $G/huge.line
chmod 0644 $G/long.line $G/huge.line
check "a repo.create line of 64 KiB and 1 byte is CAP_REACHED{body_bytes} with limit 65536; an ask.batch line of 512 KiB and 1 byte with limit 524288" '
  runuser -u ag-gg -- python3 $G/line.py /run/agentbox-gate/t/$TF/gate.sock @$G/long.line @$G/huge.line > $G/caps && cat $G/caps &&
  [ "$(grep -c "\"what\":\"body_bytes\"" $G/caps)" = 2 ] && grep -qF "\"limit\":65536" $G/caps && grep -qF "\"limit\":524288" $G/caps &&
  [ ! -d $GIT/gg/capped.git ]'
check "no refused batch made a pending row: the rows are the single the human denied and the 290 KiB batch's 5" '
  [ "$(sq $DB "select count(*) from pending where task in (?,?,?,?,?,?)" $TA $TB $TC $TD $TE $TF)" = 6 ] && [ "$(pstate "$P1")" = denied ] &&
  [ "$(sq $DB "select count(*) from pending where task in (?,?,?,?,?)" $TA $TB $TC $TD $TE)" = 1 ]'
for t in $TA $TB $TC $TD $TE $TF; do $B task stop --task $t >/dev/null; done
rm -f $RS/agentbox-rootd.service.d/50-gg-admit.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;
batch)
# --- #358: ask.batch's approval and ordered run (§5.2 Batches; D-G7, D-G8, D-G10) ---
# Tasks start with no launch, and each ask is one line on the task's gate socket as gg's uid. rootd holds its runner
# before each claim while $G/claim-hold exists (AGENTBOX_TEST_CLAIM_HOLD), and between a batch's members while
# $G/batch-hold exists (AGENTBOX_TEST_BATCH_HOLD). ntfy is stopped, so each alert stays in rootd's outbox. Every
# approval is the laptop CLI's on the Mac, which types the member count and a reply batch's PR number.
rm -f $G/claim-hold $G/batch-hold
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_CLAIM_HOLD=%s AGENTBOX_TEST_BATCH_HOLD=%s\n' $G/claim-hold $G/batch-hold \
  > $RS/agentbox-rootd.service.d/50-gg-batch.conf
systemctl stop ntfy.service
systemctl daemon-reload && systemctl restart agentbox-rootd.service
linepy
printf 'ask.agent_24h = 200\nask.agent_ops_24h = 400\n' | $B budget set >/dev/null
# gg's commit for the batches, in its own repo app, and one namespace ref at it for each batch (ref N)
GA=$GIT/gg/app.git
OB=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir=$GA commit-tree "$(git --git-dir=$GA mktree </dev/null)" -m "batch gate")
ref() { git --git-dir=$GA update-ref refs/heads/agent/gg/b$1 "$OB" && chown -R agentbox-git:agentbox-git $GA && echo refs/heads/agent/gg/b$1; }
bpush() { printf '{"name":"repo.push","args":{"remote":"%s","ref":"%s","oid":"%s"}}' "$1" "$2" "$OB"; }
bpr() { printf '{"name":"gh.pr.create","args":{"remote":"%s","head":"%s","base":"main","title":"a batch PR","body":"%s"}}' "$1" "$2" "$3"; }
breply() { printf '{"name":"gh.pr.comment","args":{"remote":"%s","number":%s,"body":"%s"}}' "$1" "$2" "$3"; }
used() { sq $DB 'select asks_used from task_registry where task=?' "$1"; }
outbox() { sq $DB 'select count(*) from alert_outbox where msg like ?' "%$1%"; }
member() { sq $DB 'select id from pending where batch=? and batch_idx=?' "$1" "$2"; }
nextof() { sq $DB 'select coalesce(next, "") from pending where id=?' "$1"; }
kind() { sq $DB 'select kind from pending where id=?' "$1"; }
nonces() { sq $DB 'select count(*) from used_nonces'; }
intents_of() { grep -h '"type":"INTENT"' $A/seg-*.jsonl | grep -c "\"opId\":\"$1\""; }
# rows ID: batch ID's row, then its members in idx order: each state and reason, | between them
rows() { python3 - $DB "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
r = c.execute("select state, coalesce(reason, '') from pending where id=?", (sys.argv[2],)).fetchall()
r += c.execute("select state, coalesce(reason, '') from pending where batch=? order by batch_idx", (sys.argv[2],)).fetchall()
print("|".join((s + " " + w).strip() for s, w in r))
PY
}
# ph ID: the SHA-256 of batch ID's P and of each member's, and their H
ph() { python3 - $DB "$1" <<'PY'
import hashlib, sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
for op, h in c.execute("select op, h from pending where id=? or batch=? order by coalesce(batch_idx, -1)", (sys.argv[2], sys.argv[2])):
    print(hashlib.sha256(op.encode()).hexdigest(), h)
PY
}
# order ID: in the chain, batch ID's members' INTENTs carry its h, batch {id, idx, n} and their own h; each INTENT comes
# after the RESULT of the member before it; and the batch's signature in them verifies over its h under
# agentbox-approve-batch-v1 with approver #1's key
order() {
  python3 - $DB $A "$1" $G/bsig <<'PY' || return 1
import glob, json, sqlite3, sys
db, a, b, out = sys.argv[1:]
c = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
bh = c.execute("select h from pending where id=?", (b,)).fetchone()[0]
ms = c.execute("select id, h from pending where batch=? order by batch_idx", (b,)).fetchall()
at, pos = {}, 0
for f in sorted(glob.glob(a + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        pos += 1
        body = r.get("body", {})
        if r.get("type") in ("INTENT", "RESULT") and body.get("opId") in dict(ms):
            at[(r["type"], body["opId"])] = (pos, body)
ok = True
for k, (m, h) in enumerate(ms):
    i = at.get(("INTENT", m), (0, {}))
    ok = ok and i[1].get("batchH") == bh and i[1].get("batch") == {"id": b, "idx": k, "n": len(ms)} and i[1].get("h") == h
    ok = ok and (k == 0 or ("RESULT", ms[k - 1][0]) in at and at[("RESULT", ms[k - 1][0])][0] < i[0])
    print(k, m, {t: at.get((t, m), (None,))[0] for t in ("INTENT", "RESULT")})
sig = at.get(("INTENT", ms[0][0]), (0, {}))[1].get("sig", {})
open(out, "w").write(sig.get("armored", ""))
open(out + ".h", "w").write(bh)
sys.exit(0 if ok and len(ms) > 1 else 1)
PY
  printf 'boxadmin %s\n' "$(cut -d ' ' -f 1,2 /etc/agentbox/approver-1.pub)" > $G/allowed
  ssh-keygen -Y verify -f $G/allowed -I boxadmin -n agentbox-approve-batch-v1 -s $G/bsig < $G/bsig.h
}
# executed FILE: FILE's ask.status reply (an rpc line) shows a batch and every member executed, with no PR number
executed() { python3 - "$1" <<'PY'
import json, sys
ms, rep = open(sys.argv[1]).read().split(" ", 1)
a = json.loads(rep)["result"]["ask"]
print(a)
sys.exit(not (a["state"] == "executed" and len(a["members"]) == 2 and all(m["state"] == "executed" for m in a["members"]) and
              "number" not in rep and "pull" not in rep))
PY
}
# phone ID: pending.get of ID on approve.sock, then pending.approve_webauthn of ID with an assertion of the right
# shape, as uid agentbox-approve, as approvald would send them: the two reply lines
phone() { python3 - "$1" > $G/phone.lines <<'PY'
import base64, json, os, sys
b = lambda n: base64.urlsafe_b64encode(os.urandom(n)).decode().rstrip("=")
print(json.dumps({"op": "pending.get", "id": sys.argv[1]}))
print(json.dumps({"op": "pending.approve_webauthn", "id": sys.argv[1], "assertion": {"credentialId": b(16), "authenticatorData": b(37),
      "clientDataJSON": b(32), "signature": b(64)}}))
PY
  for l in 1 2; do sed -n ${l}p $G/phone.lines > $G/phone.$l; chmod 0644 $G/phone.$l; done
  setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups python3 $G/line.py /run/agentbox-rootd-approve/approve.sock @$G/phone.1 @$G/phone.2 |
    cut -d" " -f2-; }
# crashed POINT: rootd died at POINT and systemd started it again, within 60 s
crashed() { i=0; until [ -e "$CM-$1" ] && systemctl is-active -q agentbox-rootd.service &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qx "AGENTBOX_TEST_CRASH: SIGKILL at $1"; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done; }
check "gg's commit for the batches is in its repo app; gg-pub is the stub's acme/pub, public" '[ -n "$OB" ] && [ "$(git --git-dir=$GA cat-file -t "$OB")" = commit ] &&
  { $B remote list --agent gg | grep -q "\"id\":\"gg-pub\"" || $B remote set --id gg-pub --agent gg --project app --url https://github.com/acme/pub >/dev/null; } &&
  $B remote list --agent gg | grep -q "\"id\":\"gg-pub\"[^}]*\"visibility\":\"public\""'

# D-G7 and D-G10's happy path: push+pr on a private remote
T1=$(tnew) R1=$(ref 1)
check "D-G7: push+pr on a private remote is one ask: one NEEDS_SIGNATURE naming its batch row and 2 member rows, 1 of the task's asks, no quote charge, and one ntfy alert" '
  [ -n "$T1" ] && bsend $T1 $G/b1 push+pr "[$(bpush gg-origin $R1),$(bpr gg-origin $R1 "the batch PR")]" &&
  grep -qF "\"code\":\"NEEDS_SIGNATURE\",\"by\":\"floor\",\"op\":\"ask.batch\"" $G/b1 && B1=$(pnd $G/b1) && echo "$B1" > $G/b1.id &&
  [ "$(sq $DB "select count(*) from pending where batch=?" "$B1")" = 2 ] && [ "$(used $T1)" = 1 ] && charged $T1 0 0 && [ "$(outbox "$B1")" = 1 ]'
B1=$(cat $G/b1.id 2>/dev/null) P0=$(posts)
check "D-G7, D-G10: the laptop shows 2 pages and asks the member count alone; signed, the push and then the PR run, one PR on the stub, and the batch ends executed" '
  approve "$B1" > $G/b1.end; cat $G/b1.end; grep -q "^{\"state\":\"executed\"" $G/b1.end && L1=$G/ap-$B1.laptop &&
  grep -qF "[1/2] repo.push, expires " $L1 && grep -qF "[2/2] gh.pr.create, expires " $L1 && grep -qF "Type the number of ops in this batch: " $L1 &&
  ! grep -qF "Type the PR number" $L1 && grep -qx "ordered, not atomic" $L1 && [ "$(rows "$B1")" = "executed|executed|executed" ] && [ "$(posts)" = $((P0 + 1)) ]'
check "D-G10: the push's RESULT comes before the PR's INTENT; both INTENTs carry the batch's H, their own h and place, and the batch's signature, which verifies over its H" 'order "$B1"'
check "D-G10: ask.status shows the batch and both members executed, with no PR number" '
  rpc gg $T1 ask.status "{\"id\":\"$B1\"}" > $G/b1.st && cat $G/b1.st && executed $G/b1.st'

# D-G7: a public remote, and push+reply
T2=$(tnew) R2=$(ref 2)
check "D-G7: push+pr on a public remote is one ask too; the laptop's header flags DELIVERS TO A PUBLIC REMOTE, and a wrong member count signs nothing" '
  [ -n "$T2" ] && bsend $T2 $G/b2 push+pr "[$(bpush gg-pub $R2),$(bpr gg-pub $R2 public)]" && B2=$(pnd $G/b2) && [ "$(used $T2)" = 1 ] &&
  laptop "$B2" cli vm 3 > $G/b2.lap; cat $G/b2.lap; [ "$(head -1 $G/b2.lap)" = 1 ] && grep -qx "DELIVERS TO A PUBLIC REMOTE" $G/b2.lap &&
  grep -qF "typed_mismatch: " $G/b2.lap && [ "$(pstate "$B2")" = pending ]'
T3=$(tnew) R3=$(ref 3)
check "D-G7: push+reply on a private remote is one ask of 3 member rows; the laptop asks the bound PR number, and another number signs nothing" '
  [ -n "$T3" ] && bsend $T3 $G/b3 push+reply "[$(bpush gg-origin $R3),$(breply gg-origin 7 "the first reply"),$(breply gg-origin 7 "the second reply")]" &&
  B3=$(pnd $G/b3) && echo "$B3" > $G/b3.id && [ "$(sq $DB "select count(*) from pending where batch=?" "$B3")" = 3 ] && [ "$(used $T3)" = 1 ] &&
  ph "$B3" > $G/b3.before && laptop "$B3" cli vm 3,8 > $G/b3.lap; cat $G/b3.lap; [ "$(head -1 $G/b3.lap)" = 1 ] &&
  grep -qF "Type the PR number every reply goes to: " $G/b3.lap && grep -qF "typed_mismatch: " $G/b3.lap && [ "$(pstate "$B3")" = pending ]'
B3=$(cat $G/b3.id 2>/dev/null)
check "  ... the bound number signs it, and it runs; P and H, the batch's and each member's, are the bytes they were before anything was typed" '
  approve "$B3" > $G/b3.end; cat $G/b3.end; grep -q "^{\"state\":\"executed\"" $G/b3.end && [ "$(rows "$B3")" = "executed|executed|executed|executed" ] &&
  ph "$B3" | diff $G/b3.before -'
T4=$(tnew) R4=$(ref 4)
X17=$(head -c 17408 /dev/zero | tr "\0" x) X22=$(head -c 22300 /dev/zero | tr "\0" y)
check "D-G7, #357's admission: replies to two PR numbers and a PR whose head is not the pushed ref are ADMISSION_REJECTED{batch_shape}, a 17 KiB reply and a 65 KiB batch {batch_text_cap}" '
  [ -n "$T4" ] && bsend $T4 $G/two push+reply "[$(bpush gg-origin $R4),$(breply gg-origin 7 a),$(breply gg-origin 8 b)]" >/dev/null &&
  refused $G/two "ADMISSION_REJECTED{batch_shape}" - && bsend $T4 $G/head push+pr "[$(bpush gg-origin $R4),$(bpr gg-origin refs/heads/agent/gg/other c)]" >/dev/null &&
  refused $G/head "ADMISSION_REJECTED{batch_shape}" - && bsend $T4 $G/k17 push+reply "[$(bpush gg-origin $R4),$(breply gg-origin 7 "$X17")]" >/dev/null &&
  refused $G/k17 "ADMISSION_REJECTED{batch_text_cap}" - &&
  bsend $T4 $G/k65 push+reply "[$(bpush gg-origin $R4),$(breply gg-origin 7 "$X22"),$(breply gg-origin 7 "$X22"),$(breply gg-origin 7 "$X22")]" >/dev/null &&
  refused $G/k65 "ADMISSION_REJECTED{batch_text_cap}" - && [ "$(sq $DB "select count(*) from pending where task=?" $T4)" = 0 ]'

# D-G8: deny is final, the strike list
T5=$(tnew) R5=$(ref 5)
check "D-G8: a batch's deny with neither --strike nor --all is refused by the CLI, and the batch still waits" '
  [ -n "$T5" ] && bsend $T5 $G/b5 push+pr "[$(bpush gg-origin $R5),$(bpr gg-origin $R5 "the struck PR")]" && B5=$(pnd $G/b5) && echo "$B5" > $G/b5.id &&
  ! $B pending deny --id "$B5" > $G/b5.none 2>&1 && cat $G/b5.none && grep -qF -- "--strike K,..." $G/b5.none && [ "$(pstate "$B5")" = pending ]'
B5=$(cat $G/b5.id 2>/dev/null)
check "D-G8: deny --strike 2 makes the PR a final no (ASK_DENIED), the push batch_denied, audited with its strike list" '
  $B pending deny --id "$B5" --strike 2 && [ "$(rows "$B5")" = "denied ASK_DENIED|denied batch_denied|denied ASK_DENIED" ] &&
  grep -h "\"type\":\"INTENT\"" $A/seg-*.jsonl | grep "\"name\":\"pending.deny\"" | grep -qF "\"args\":{\"id\":\"$B5\",\"strike\":[1]}"'
check "D-G8: the push alone makes one new ask; the same PR body is ASK_DENIED, naming the struck page" '
  rpc gg $T5 repo.push "{\"remote\":\"gg-origin\",\"ref\":\"$R5\",\"oid\":\"$OB\"}" > $G/p5 && cat $G/p5 && [ "$(code $G/p5)" = NEEDS_SIGNATURE ] && [ "$(used $T5)" = 2 ] &&
  rpc gg $T5 gh.pr.create "{\"remote\":\"gg-origin\",\"head\":\"$R5\",\"base\":\"main\",\"title\":\"a batch PR\",\"body\":\"the struck PR\"}" > $G/pr5 && cat $G/pr5 &&
  [ "$(code $G/pr5)" = ASK_DENIED ] && grep -qF "\"pending\":\"$(member "$B5" 1)\"" $G/pr5 && [ "$(used $T5)" = 2 ]'
check "D-G8: a new PR body makes one new ask, whose page names the earlier denial" '
  rpc gg $T5 gh.pr.create "{\"remote\":\"gg-origin\",\"head\":\"$R5\",\"base\":\"main\",\"title\":\"a batch PR\",\"body\":\"a new body\"}" > $G/pr5b && cat $G/pr5b &&
  P5=$(pnd $G/pr5b) && [ -n "$P5" ] && [ "$(used $T5)" = 3 ] && pget "$P5" | grep -qF "\"related\":true" && $B pending get --id "$P5" > $G/pr5b.page &&
  cat $G/pr5b.page && grep -qF "a related gh.pr.create to remote gg-origin, head $R5" $G/pr5b.page'
T6=$(tnew) R6=$(ref 6)
check "D-G8: deny --all makes both final: the push alone and the PR alone are each ASK_DENIED" '
  [ -n "$T6" ] && bsend $T6 $G/b6 push+pr "[$(bpush gg-origin $R6),$(bpr gg-origin $R6 "denied all")]" && B6=$(pnd $G/b6) && $B pending deny --id "$B6" --all &&
  [ "$(rows "$B6")" = "denied ASK_DENIED|denied ASK_DENIED|denied ASK_DENIED" ] &&
  rpc gg $T6 repo.push "{\"remote\":\"gg-origin\",\"ref\":\"$R6\",\"oid\":\"$OB\"}" > $G/p6 && [ "$(code $G/p6)" = ASK_DENIED ] &&
  rpc gg $T6 gh.pr.create "{\"remote\":\"gg-origin\",\"head\":\"$R6\",\"base\":\"main\",\"title\":\"a batch PR\",\"body\":\"denied all\"}" > $G/pr6 &&
  [ "$(code $G/pr6)" = ASK_DENIED ] && [ "$(used $T6)" = 1 ]'

# D-G10: the stops, a restart, a moved epoch and the refused approvals
T7=$(tnew) R7=$(ref 7)
touch $G/batch-hold
check "D-G10: a PR refused at its re-check (GitHub calls the repo public while the runner holds between the members) leaves the push executed, and the batch refused at member 1" '
  [ -n "$T7" ] && bsend $T7 $G/b7 push+pr "[$(bpush gg-origin $R7),$(bpr gg-origin $R7 held)]" && B7=$(pnd $G/b7) && echo "$B7" > $G/b7.id &&
  laptop "$B7" cli > $G/b7.lap && [ "$(head -1 $G/b7.lap)" = 0 ] && waitst "$(member "$B7" 0)" executed 120 &&
  stub "repo?name=acme/app&visibility=public" >/dev/null && rm -f $G/batch-hold && waitst "$B7" refused 120 &&
  [ "$(rows "$B7")" = "refused STALE:remote_changed|executed|refused STALE:remote_changed" ] && [ "$(intents_of "$(member "$B7" 1)")" = 0 ]'
rm -f $G/batch-hold; stub "repo?name=acme/app" >/dev/null
T8=$(tnew) R8=$(ref 8)
crash batch.next
check "D-G10: rootd killed between the members (AGENTBOX_TEST_CRASH batch.next): once systemd starts it again, the push stays executed and the PR is BATCH_ABORTED, never run, and so is the batch" '
  [ -n "$T8" ] && bsend $T8 $G/b8 push+pr "[$(bpush gg-origin $R8),$(bpr gg-origin $R8 crash)]" && B8=$(pnd $G/b8) && echo "$B8" > $G/b8.id &&
  p=$(posts) && echo $p > $G/b8.posts && laptop "$B8" cli > $G/b8.lap && [ "$(head -1 $G/b8.lap)" = 0 ] && crashed batch.next && waitst "$B8" refused 120 &&
  [ "$(rows "$B8")" = "refused BATCH_ABORTED|executed|refused BATCH_ABORTED" ] && [ "$(posts)" = "$p" ] && [ "$(intents_of "$(member "$B8" 1)")" = 0 ]'
crash
B8=$(cat $G/b8.id 2>/dev/null)
check "  ... and another restart runs nothing in it" 'systemctl restart agentbox-rootd.service && sleep 3 &&
  [ "$(rows "$B8")" = "refused BATCH_ABORTED|executed|refused BATCH_ABORTED" ] && [ "$(posts)" = "$(cat $G/b8.posts)" ] && [ "$(intents_of "$(member "$B8" 1)")" = 0 ]'
T9=$(tnew) R9=$(ref 9)
touch $G/claim-hold
check "D-G10: a moved epoch at member 0 (the task tainted while the runner holds before the batch's claim) refuses it STALE{taint_moved} with no INTENT, and re-pends the whole batch as one free batch that uses no ask" '
  [ -n "$T9" ] && bsend $T9 $G/b9 push+pr "[$(bpush gg-origin $R9),$(bpr gg-origin $R9 moved)]" && B9=$(pnd $G/b9) && u=$(used $T9) &&
  laptop "$B9" cli > $G/b9.lap && [ "$(head -1 $G/b9.lap)" = 0 ] && [ "$(pstate "$B9")" = approved ] &&
  asend "{\"type\":\"TAINT\",\"subject\":\"task:$T9\",\"source\":\"connect:example.com:443\"}" && rm -f $G/claim-hold && waitst "$B9" refused 120 &&
  [ "$(rows "$B9")" = "refused STALE:taint_moved|refused STALE:taint_moved|refused BATCH_ABORTED" ] && N9=$(nextof "$B9") && [ -n "$N9" ] &&
  [ "$(rows "$N9")" = "pending|pending|pending" ] && [ "$(kind "$N9")" = free ] && [ "$(used $T9)" = "$u" ] && [ "$(intents_of "$(member "$B9" 0)")" = 0 ]'
rm -f $G/claim-hold
T10=$(tnew) R10=$(ref 10)
check "D-G10: a member approved alone is batch_member, the batch's H signed under agentbox-approve-v1 bad_signature, and approve.sock's pending.get and a phone's approval of it are refused; it still waits, and no nonce is used" '
  [ -n "$T10" ] && bsend $T10 $G/b10 push+pr "[$(bpush gg-origin $R10),$(bpr gg-origin $R10 refused)]" && B10=$(pnd $G/b10) && n=$(nonces) &&
  laptop "$(member "$B10" 0)" agentbox-approve-v1 > $G/m10.lap; cat $G/m10.lap; grep -qF "\"reason\":\"batch_member\"" $G/m10.lap &&
  laptop "$B10" agentbox-approve-v1 > $G/b10.v1; cat $G/b10.v1; grep -qF "\"reason\":\"bad_signature\"" $G/b10.v1 &&
  phone "$B10" > $G/b10.ph; cat $G/b10.ph; [ "$(sed -n 1p $G/b10.ph)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] &&
  [ "$(sed -n 2p $G/b10.ph)" = "{\"ok\":false,\"reason\":\"refused\"}" ] && [ "$(rows "$B10")" = "pending|pending|pending" ] && [ "$(nonces)" = "$n" ]'
for t in $T1 $T2 $T3 $T4 $T5 $T6 $T7 $T8 $T9 $T10; do $B task stop --task $t >/dev/null; done
rm -f $RS/agentbox-rootd.service.d/50-gg-batch.conf $G/claim-hold $G/batch-hold
systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl start ntfy.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;

import)
# --- #974: import first|again ID OID BLOB...: the Mac has signed ID, a branch of a clone that no other place has. OID is
# its commit, and the BLOBs are its files a, b, main (and d), as git hash-object gives them from their bytes ---
WG=$WS/gg W=$GIT/gg/website.git STEP=$2 ID=$3 OID=$4
shift 4; BLOBS=$*
WSG="workspace:gg#$(( $(id -u ag-gg) - 70000 ))"
check "#974: the signed import has run: main of gg/website, a repo of agentbox-git's, is at the Mac's commit, and the INTENT is boxadmin's, with h and bound as signed" '
  waitst "$ID" executed 60; presult "$ID"; [ "$(pstate "$ID")" = executed ] && [ "$(git --git-dir=$W rev-parse refs/heads/main)" = "$OID" ] && intent_hb "$ID" &&
  grep -h "\"type\":\"INTENT\"" $A/seg-*.jsonl | grep "\"opId\":\"$ID\"" | grep -q "\"signer\":\"boxadmin:ssh\"" && [ -z "$(find $W ! -user agentbox-git)" ]'
[ $STEP = again ] || check "#974: remote.set leaves that main as it is, and gg-site, a private remote, gets a standing push policy" '
  $B remote set --id gg-site --agent gg --project website --url https://github.com/acme/app && [ "$(git --git-dir=$W rev-parse refs/heads/main)" = "$OID" ] &&
  id=$($B remote push-policy --id gg-site --policy allow | sed -n "s/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p") && [ -n "$id" ] && approve "$id" | grep "\"state\":\"executed\""'
{ echo "n=$STEP"; cat <<'S'
rm -rf /workspace/$n && git clone http://127.0.0.1:8082/website /workspace/$n > /workspace/$n.out 2>&1
cd /workspace/$n && git rev-parse HEAD > ../$n.oid && git hash-object -- * > ../$n.blobs
[ $n = first ] || exit 0
echo agent > agent.txt && git add agent.txt && git -c user.name=t -c user.email=t@t.example commit -qm agent && git rev-parse HEAD > ../new.oid
git push http://127.0.0.1:8082/website HEAD:refs/heads/agent/gg/site > ../site.out 2>&1
op repo.push "{\"remote\":\"gg-site\",\"ref\":\"refs/heads/agent/gg/site\",\"oid\":\"$(cat ../new.oid)\"}" op-site
S
} | script i-$STEP
rm -f $WG/$STEP.oid $WG/$STEP.blobs
T=$(new gg < $G/i-$STEP)
check "#974: a task clones it, starts clean and ends clean: the clone has the Mac's commit and the bytes of its $# files" '
  [ -n "$T" ] && wait_end $T 120; cat $WG/$STEP.out; [ "$(cat $WG/$STEP.oid)" = "$OID" ] && [ "$(echo $(cat $WG/$STEP.blobs))" = "$BLOBS" ] &&
  grep -q "\"tainted\":false" $G/new.out && [ "$(taint task:$T)" != 1 ] && [ "$(taint "$WSG")" != 1 ]'
[ $STEP = again ] || check "  ... its own commit on top goes to the GitHub stand-in under that policy, with no ask" '
  o=$(cat $WG/new.oid) && cat $WG/site.out $WG/op-site && [ -n "$o" ] && grep -q "\"result\":{\"oid\":\"$o\",\"remote\":\"gg-site\"}" $WG/op-site &&
  stub state | grep -q "\"acme/app refs/heads/agent/gg/site\": *\"$o\"" && [ "$(sq $DB "select count(*) from pending where task=? and kind=\"ask\"" $T)" = 0 ]'
check "#974: git/.incoming is empty after rootd's next sweep, and the refused bundle made no repo" '
  i=0; while [ -n "$(ls -A $GIT/.incoming)" ]; do i=$((i+1)); [ $i -lt 90 ] || { ls -lR $GIT/.incoming; exit 1; }; sleep 1; done; [ ! -e $GIT/gg/shallow.git ]'
[ $STEP = first ] || check "the audit chain verifies, agentbox-git's drop counters are 0, and no unit has failed" '$B audit verify && [ "$(drops)" = 0 ] && [ -z "$(systemctl --failed --no-legend --plain)" ]'
;;

export)
# --- #1127: what the Mac takes back with agentbox repo export, and who took it. merge and read each have a task push a branch of
# gg's website first ---
WG=$WS/gg W=$GIT/gg/website.git
# exports: each repo.export in the audit log: who, the branch, its commit, and how it ended
exports() { python3 - $A <<'PY'
import glob, json, sys
got = {}
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue  # torn bytes
        b = r.get("body", {})
        if r.get("type") == "INTENT" and b.get("name") == "repo.export":
            got[b["opId"]] = [",".join(b["chain"]), b["args"]["branch"], b["args"]["oid"]]
        elif r.get("type") == "RESULT" and b.get("opId") in got:
            got[b["opId"]].append(b["status"])
for v in got.values():
    print(*v)
PY
}
# pushes BRANCH FILE: the rest of a task that commits FILE on top of main and pushes it
pushes() { printf 'b=%s f=%s\n' "$1" "$2"; cat <<'S'
rm -rf /workspace/$b && git clone -q http://127.0.0.1:8082/website /workspace/$b && cd /workspace/$b && main=$(git rev-parse HEAD)
echo "a task's" > $f && git add $f && git -c user.name=t -c user.email=t@t.example commit -qm $f && git rev-parse HEAD > ../$b.oid
git push http://127.0.0.1:8082/website HEAD:refs/heads/agent/gg/$b > ../$b.out 2>&1
S
}
case $2 in
merge)
{ pushes work task; cat <<'S'
op repo.merge "{\"p\":\"website\",\"srcOid\":\"$(cat ../work.oid)\",\"dstOid\":\"$main\"}" op-work
agentbox repo export --agent gg --repo website > ../work.bundle 2> ../work.err; echo $? > ../work.rc
S
} | script x-work
T=$(new gg < $G/x-work)
check "#1127: a clean task's commit becomes main of gg/website by a merge that the Mac signs" '
  [ -n "$T" ] && wait_end $T 120; cat $WG/work.out $WG/op-work; p=$(pnd $WG/op-work) && [ -n "$p" ] && approve $p | grep -q "\"tainted\":false" &&
  [ "$(git --git-dir=$W rev-parse refs/heads/main)" = "$(cat $WG/work.oid)" ]'
check "#1127: agentbox repo export gives neither that task nor its agent's user anything, and the audit log has no export" '
  ! runuser -u ag-gg -- $B repo export --agent gg --repo website > $G/work.bundle 2> $G/work.err; rc=$?; cat $WG/work.err $G/work.err
  [ $rc = 0 ] && [ "$(cat $WG/work.rc)" != 0 ] && grep -q "rootd-admin.sock" $WG/work.err && grep -q "rootd-admin.sock: connect: permission denied" $G/work.err &&
  [ ! -s $WG/work.bundle ] && [ ! -s $G/work.bundle ] && [ -z "$(exports)" ]' ;;
read)
{ printf '%s\n' 'op task.taint_self "{\"source\":\"cache:go\"}" op-read'; pushes read read; } | script x-read
T=$(new gg < $G/x-read)
check "#1127: a task that is tainted pushes a branch of gg/website, which is tainted then" '
  [ -n "$T" ] && wait_end $T 120; cat $WG/op-read $WG/read.out; [ "$(git --git-dir=$W rev-parse refs/heads/agent/gg/read)" = "$(cat $WG/read.oid)" ] &&
  [ "$(taint ref:gg/website:refs/heads/agent/gg/read)" = 1 ]' ;;
took)
check "#1127: the audit log has who took which commit of which branch, and that the one whose ssh ended failed" '
  i=0; while exports > $G/exports; [ "$(grep -c "d$" $G/exports)" -lt 4 ]; do i=$((i+1)); [ $i -lt 60 ] || break; sleep 1; done; cat $G/exports
  [ "$(cat $G/exports)" = "human:boxadmin main '$3' executed
human:boxadmin main '$4' failed
human:boxadmin main '$4' executed
human:boxadmin agent/gg/read '$5' executed" ]'
check "the audit chain verifies, agentbox-git's drop counters are 0, and no unit has failed" '$B audit verify && [ "$(drops)" = 0 ] && [ -z "$(systemctl --failed --no-legend --plain)" ]' ;;
esac
;;
esac
echo "fails=$fails"
