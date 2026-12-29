#!/bin/sh
# The box half of hack/memory-gate.sh: helpers it sources, as root on the VM, before each of its calls. The module caches' and the bus's
# come first, and with them the clear, the pending and the workspace gates'. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
. /run/gc/lib.sh
. /run/bus/lib.sh
CLEAN='"taint":{"tainted":false,"workspaceBound":false} "cost":"run"' BOUND='"taint":{"tainted":true,"workspaceBound":true} "cost":"run"'

# keep NAME VALUE: from here to the end of the stage each call has VALUE as $NAME. It fails if there is no VALUE
keep() { [ -n "$2" ] && printf "%s='%s'\n" "$1" "$2" >> /run/mg/vars && . /run/mg/vars; }
[ ! -e /run/mg/vars ] || . /run/mg/vars
# is WANT GOT: they are equal. It prints both
is() { echo "want: $1"; echo "got:  $2"; [ "$1" = "$2" ]; }
# sha TEXT: its SHA-256; size TEXT: its length in bytes; word: a random one. dirtied SUBJECT: it is tainted
sha() { printf %s "$1" | sha256sum | cut -d ' ' -f 1; }
size() { printf %s "$1" | wc -c; }
word() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }
dirtied() { [ "$(taint "$1")" = 1 ]; }
# budget [LINE...]: budgets.toml has these lines and no other, but for the digest, which is off unless a line gives its interval
budget() { { case $* in *digest_interval_ms*) ;; *) echo 'memory.digest_interval_ms = 0' ;; esac; printf '%s\n' "$@"; } | $B budget set; }

# --- memory.db ---
# mq SQL ARGS...: the rows that memory.db gives, or the file $MDB, read-only, one a line, with - for NULL
mq() {
  python3 -c 'import sqlite3, sys
for r in sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True, timeout=10).execute(sys.argv[2], sys.argv[3:]): print(*["-" if c is None else c for c in r])' "${MDB:-$M/memory/memory.db}" "$@"
}
# home AGENT: the scope of AGENT's own facts as memory.db has it. facts SCOPE: each fact there, in the order of the writes: its title,
# state, taint, and the workspace and the epoch that it is bound to. fact TITLE: the last four of the newest fact with this title.
# factof TITLE: its id. wrote TITLE: the id of the operation that wrote it. text TITLE: its scope and its text. The last four look only
# at the facts since the stage's begin, which are those with a number above $OLD: a project's facts outlive the agents of an earlier run
home() { echo "agent/$(numbered "$1")"; }
facts() { mq 'select title, state, taint, ws_subject, ws_epoch from facts where scope = ? order by n' "$1"; }
newest() { mq "select $1 from facts where title = ? and n > ? order by n desc limit 1" "$2" "${OLD:-0}"; }
fact() { newest 'state, taint, ws_subject, ws_epoch' "$1"; }
factof() { newest id "$1"; }
wrote() { newest "json_extract(meta, '\$.opId')" "$1"; }
text() { newest 'scope, body' "$1"; }
# noteline STATE TITLE BODY: the line that a person sees for the bound fact with this title: hashes and lengths, and no text
noteline() { echo "$(factof "$2") $1 body $(sha "$3") $(size "$3") bytes title $(sha "$2") $(size "$2") bytes"; }
# tally: how many facts are active and how many in quarantine, how many approvals and other operations rootd has, and how many asks all
# tasks have used. grown BEFORE: what has come to each since tally printed BEFORE
tally() {
  echo "$(mq "select count(*) from facts where state = 'active'") $(mq "select count(*) from facts where state = 'quarantined'")" \
    "$(sq 'select count(*) from pending') $(sq 'select coalesce(sum(asks_used), 0) from task_registry')"
}
grown() {
  # shellcheck disable=SC2046,SC2086 # four numbers each
  set -- $1 $(tally)
  [ $# = 8 ] && echo "$(($5 - $1)) $(($6 - $2)) $(($7 - $3)) $(($8 - $4))"
}

# --- calls of a task ---
# through AGENT TASK METHOD < PARAMS: as rpc, but the PARAMS are on no command line of a process that logs, because the journal keeps those
through() {
  { printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":' "$3"; tr -d '\n'; echo '}'; } |
    runuser -u "ag-$1" -- sh -c 'exec python3 "$1" "$2" "$(cat)"' sh $G/line.py "/run/agentbox-gate/t/$2/gate.sock"
}
# said < REPLY: what a memory.write says: the fact's state and whether it is bound, as "active True", or the code of the denial.
# found < REPLY: the titles that a memory.read gives, in its order, with * behind a bound one, or none, or the code of the denial
said() {
  python3 -c 'import json, sys
r = json.load(sys.stdin); f = (r.get("result") or {}).get("result") or {}
print(r["error"]["data"]["code"] if "error" in r else "%s %s" % (f["state"], f["bound"]))'
}
found() {
  python3 -c 'import json, sys
r = json.load(sys.stdin)
print(r["error"]["data"]["code"] if "error" in r else " ".join(f["title"] + "*" * f["bound"] for f in r["result"]["result"]["facts"]) or "none")'
}
# writes AGENT TASK SCOPE TITLE BODY: TASK's memory.write: what it says, and the reply in $G/write.out
writes() {
  python3 -c 'import json, sys; print(json.dumps({"scope": sys.argv[1], "title": sys.argv[2], "body": sys.argv[3]}))' "$3" "$4" "$5" | through "$1" "$2" memory.write > $G/write.out
  said < $G/write.out
}
# finds AGENT TASK SCOPE [MEMBERS]: TASK's memory.read of SCOPE with these members more, as "raise":true: what it finds, and the reply in
# $G/read.out. every AGENT TASK SCOPE WORD: the same if a read with WORD, one without, and both with raise agree, else what each of them
# finds. forgets AGENT TASK ID: ok, or the code and the rule of the denial, and the reply in $G/forget.out
finds() { rpc "$1" "$2" memory.read "{\"scope\":\"$3\"${4:+,$4}}" > $G/read.out; found < $G/read.out; }
every() {
  first=$(finds "$1" "$2" "$3") all=$first
  for more in "\"query\":\"$4\"" '"raise":true' "\"query\":\"$4\",\"raise\":true"; do
    next=$(finds "$1" "$2" "$3" "$more"); [ "$first" = "$next" ] || all="$all / $more: $next"
  done
  echo "$all"
}
forgets() { rpc "$1" "$2" memory.forget "{\"factId\":\"$3\"}" > $G/forget.out; if grep -qF '"result":' $G/forget.out; then echo ok; else echo "$(code $G/forget.out) $(den $G/forget.out rule)"; fi; }
# alike FILE: the reply in FILE without the id of its denial
alike() { sed 's/dn_[0-9A-Z]\{26\}/dn_/g' "$1"; }
# view AGENT TASK: the taint object of ask.status, if ask.quote gives the same, and what the quote says that a note of TASK to its own
# agent costs
view() {
  rpc "$1" "$2" ask.status '{}' > $G/status.out
  rpc "$1" "$2" ask.quote "{\"ops\":[{\"name\":\"memory.write\",\"args\":{\"scope\":\"agent/$1\",\"title\":\"t\",\"body\":\"b\"}}]}" > $G/quote.out
  s=$(grep -o '"taint":{[^}]*}' $G/status.out) q=$(grep -o '"taint":{[^}]*}' $G/quote.out)
  [ "$s" = "$q" ] || s="$s / $q"
  echo "$s $(grep -o '"cost":"[a-z]*"' $G/quote.out)"
}
# readintents TASK: how many READ_INTENTs of TASK the audit log has. since SUBJECT: the ms since SUBJECT became tainted, by auditd's time
readintents() { chain READ_INTENT "reader=task:$1" > $G/chain.out && wc -l < $G/chain.out; }
since() {
  python3 -c 'import sqlite3, sys, time
print(int(time.time() * 1000) - sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("select since from taint where subject = ?", sys.argv[2:]).fetchone()[0])' $TDB "$1"
}

# --- a person ---
# adm ARGS...: agentbox ARGS as the admin, with the rows of a long line joined again; all of it in $G/adm.out too. waiting: the approval
# that it made
adm() {
  runuser -u boxadmin -- $B "$@" </dev/null > $G/adm.raw 2>&1; rc=$?
  awk '/^  \| / {printf "%s", substr($0, 5); next} {if (NR > 1) print ""; printf "%s", $0} END {print ""}' $G/adm.raw | tee $G/adm.out
  return $rc
}
waiting() { grep -o 'pnd_[0-9A-Z]\{26\}' $G/adm.out | head -n 1; }
# removes AGENT...: agentbox agent remove takes each of them, and the next holds. removed AGENT...: agentbox agent list has each of them,
# and none is active; and nothing of them is left to clean up
removes() { r=0; for a; do $B agent remove --name "$a" || r=1; done; removed "$@" && [ $r = 0 ]; }
removed() {
  $B agent list > $G/agents && $B status > $G/box.out || return 1
  for a; do
    is "\"name\":\"$a\",\"active\":false" "$(grep -o "\"name\":\"$a\",\"active\":[a-z]*" $G/agents | sort -u)" &&
      awk -v name="  $a#" '/^[^ ]/ {on = $0 == "cleanup"} on && (index($0, name) == 1 || /^  error: /) {print; left = 1} END {exit left}' $G/box.out || return 1
  done
}
# notes: the part of the review's page about the bound facts, with its heading
notes() { awk '/^(== |-+$)/ {on = /^== facts bound to this epoch: /} on' $RV; }
# hush: from here on the alerts wait in rootd's queue: ntfy is stopped, and so is the health check, which would report that. loud: both run
# again. queued: the alerts that wait there: the title, a tab and the text of each. quiet: none waits
hush() {
  checked() { [ "$(systemctl show -P ActiveState agentbox-health.service)" != activating ]; }
  systemctl stop agentbox-health.timer && within 120 checked && systemctl stop ntfy.service
}
loud() { systemctl start ntfy.service agentbox-health.timer; }
queued() { python3 -c 'import sqlite3, sys
for r in sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True, timeout=10).execute("select title, msg from alert_outbox order by id"): print(*r, sep="\t")' $DB; }
quiet() { [ "$(sq 'select count(*) from alert_outbox')" = 0 ]; }
# digested AGENT: the digests of AGENT's new facts that wait there. digestof AGENT BODY...: the one about facts with these texts
digested() { queued > $G/alerts.now && grep "^agentbox: new facts of $1$(printf '\t')" $G/alerts.now; }
digestof() {
  agent=$1 list=''; shift
  for b; do list="$list${list:+, }$(sha "$b" | cut -c 1-8) $(size "$b") bytes"; done
  printf 'agentbox: new facts of %s\tNew facts from its tainted tasks: %s. By body hash and size: %s. Nothing to approve. On the box: agentbox memory review --bound --agent %s --text\n' \
    "$agent" $# "$list" "$agent"
}
# statusof PART NAME: what agentbox status says of NAME in this part, "" if it doesn't. counts AGENT N: it says that N of 50 facts are bound
# at the epoch of AGENT's workspace
statusof() { $B status > $G/box.out && awk -v part="$1" -v name="  $2: " '!/^ / {on = $0 == part} on && index($0, name) == 1 {print substr($0, length(name) + 1)}' $G/box.out; }
counts() { s=$(statusof memory "$1") && echo "$s" && echo "$s" | grep -qxE "$2 of 50 facts bound at epoch $(epoch "$(wsub "$1")"), [0-9]+ minutes? old"; }

# --- tasks in a container ---
# client AGENT: mcp.py in AGENT's workspace: a client of agentbox mcp that calls one tool and prints the result. told < RESULT: whether
# that is an error, how many blocks it has, and the code of the denial in it or the fact's state and whether it is bound
client() {
  put "$1" mcp.py "$(cat <<'PY'
import json, subprocess, sys
mcp = subprocess.Popen(["agentbox", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(i, method, params):
    mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n")
    mcp.stdin.flush()
    return json.loads(mcp.stdout.readline())["result"]
ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "gate", "version": "1"}})
print(json.dumps(ask(2, "tools/call", {"name": sys.argv[1], "arguments": json.loads(sys.argv[2])})))
PY
)"
}
told() {
  python3 -c 'import json, sys
r = json.load(sys.stdin); text = r["content"][0]["text"]; denial = text.partition("agentbox-denial/v1 ")[2]
print(r["isError"], len(r["content"]), json.loads(denial)["code"] if denial else "%(state)s %(bound)s" % json.loads(text)["result"])'
}
# fetcher AGENT: fetch.sh in AGENT's workspace: a task that runs it fetches example.com/m, with a checksum that it has already, and
# prints the directory that it unpacked it to. fetched: the requests for this module that the fake proxy.golang.org got since the last
# look; it fails if there is none. module AGENT: AGENT's cache has the module's zip
fetcher() {
  put "$1" gosum "$(cat $GC/gosum)" && put "$1" fetch.sh "$(cat <<'S'
mkdir -p /tmp/fetch && cd /tmp/fetch && grep -E '^example.com/m v1.0.0' /workspace/gosum > go.sum && printf 'module example.com/app\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n' > go.mod &&
  go mod download example.com/m && go list -m -f '{{.Dir}}' example.com/m
S
)"
}
fetched() { uplog > $G/uplog && grep -E '^GET /example\.com/m/@v/' $G/uplog | sort -u | grep .; }
module() { python3 -c 'import sqlite3, sys
keys = [r[0] for r in sqlite3.connect("file:" + sys.argv[1] + "/index.db?mode=ro", uri=True).execute("select key from entries")]
print(keys); sys.exit("go:example.com/m@v1.0.0.zip" not in keys)' "$C/$1"; }
# withtext TEXT DIR...: the files below these directories that hold TEXT, also those inside a zip
withtext() {
  python3 - "$@" <<'PY'
import os, sys, zipfile
text, hits, n = sys.argv[1].encode(), [], 0
def broken(err): raise err
for top in sys.argv[2:]:
    for d, _, names in os.walk(top, onerror=broken):
        for p in (os.path.join(d, name) for name in names):
            n += 1
            if text in open(p, "rb").read():
                hits.append(p)
            if zipfile.is_zipfile(p):
                z = zipfile.ZipFile(p)
                hits += [p + ": " + e for e in z.namelist() if text in z.read(e)]
print("\n".join(sorted(hits)))
print("searched", n, "files", file=sys.stderr)
sys.exit(n == 0)
PY
}

# instructed AGENT SCOPE WORD: a new task of AGENT prints what a CLI reads as its instructions, each of the three files after a line
# "its file NAME", into $G/files. The two with a text of their own have WORD, and Claude Code's takes in the first. Then the task reads
# SCOPE with raise: true, and the answer is in $G/look.last. having TEXT: the ones of the three that have TEXT in a line
instructed() {
  run "$1" look <<S && sed '/^its read$/,$d' $G/look.out > $G/files && cat $G/files && last look || return 1
cd /opt/agentbox/exports && for f in INSTRUCTIONS.md CLAUDE.md AGENTS.md; do echo "its file \$f"; cat \$f || exit 1; echo; done; echo "its read"
call memory.read '{"scope":"$2","raise":true}'
S
  is "INSTRUCTIONS.md AGENTS.md " "$(having "$3")" && is "CLAUDE.md " "$(having @/opt/agentbox/exports/INSTRUCTIONS.md)"
}
having() { awk -v text="$1" '/^its file / {name = $3} index($0, text) {print name}' $G/files | tr '\n' ' '; }
# opnames TASK: the name in each INTENT of TASK and of its start snapshot, in order. world M: what the calls of a package
# could change: the files of the app with the number M, what GitHub's stand-in holds and how many posts it took, and the hosts that tasks may reach
opnames() {
  s=$(startsnap "$1") && [ -n "$s" ] && chain INTENT > $G/chain.out && grep -F -e "\"task\": \"$1\"" -e "\"opId\": \"$s\"" $G/chain.out | sed 's/.*"name": "\([^"]*\)".*/\1/' | sort | tr '\n' ' '
}
world() {
  find "/srv/app-$1" -printf '%y %m %U:%G %s %C@ %P\n' > $G/app.now && sort -k 6 $G/app.now && stub state > $G/stub.now && python3 -c 'import json, sys
s = json.load(open(sys.argv[1])); print(json.dumps({k: s[k] for k in ("prs", "refs", "comments", "posts")}, sort_keys=True))' $G/stub.now && cat $M/control/egress/*.list
}

# --- the socket of an attach session ---
# registers AGENT SESSION: agentboxd gives SESSION a gate socket, as rootd has it do that for a task. revokes SESSION: it takes that away,
# and with it the row of a task that has the id of a session
svcgate() { python3 $G/line.py /run/agentbox-rootd/svc-gate.sock "$1" | tee $G/svcgate.out; grep -qF '"ok":true' $G/svcgate.out; }
registers() {
  d=/run/agentbox-gate/t/$2
  mkdir "$d" && chown "agentbox:ag-$1" "$d" && chmod 2750 "$d" &&
    svcgate "{\"call\":\"register\",\"task\":\"$2\",\"agent\":\"$1\",\"chain\":[\"human:boxadmin\",\"agent:$1\"],\"skills\":[],\"deadline\":$(($(date +%s) * 1000 + 900000))}"
}
revokes() {
  svcgate "{\"call\":\"revoke\",\"task\":\"$1\",\"reason\":\"completed\"}" && rmdir "/run/agentbox-gate/t/$1" &&
    runuser -u agentbox -- python3 -c 'import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=30); n = c.execute("delete from tasks where id = ?", sys.argv[2:]).rowcount; c.commit(); sys.exit(n > 1)' $SDB "$1"
}

# --- files ---
# nocow FILE: FILE has the flag C of lsattr, no copy on write. 1 if it has not, 2 if lsattr can't say
nocow() { flags=$(lsattr -d -- "$1") || return 2; echo "$flags"; case ${flags%% *} in *C*) ;; *) return 1 ;; esac; }
# places TEXT: where the box has TEXT, raw or in base64 at any of its three offsets: the databases of agentboxd and rootd with their side
# files, the audit log, its export, and the journal
places() {
  python3 - "$M" "$B" "$1" <<'PY'
import base64, glob, os, subprocess, sys
top, box, text = sys.argv[1], sys.argv[2], sys.argv[3].encode()
forms = [text] + [base64.b64encode(text[i:i + (len(text) - i) // 3 * 3]) for i in range(3)]
files = sorted(f for g in ("memory/memory.db*", "state/state.db*", "rootd.db*", "audit/*") for f in glob.glob(top + "/" + g) if os.path.isfile(f))
def shows(place, data):
    if any(f in data for f in forms):
        print(place)
for f in files:
    shows(f[len(top) + 1:], open(f, "rb").read())
for place, cmd in (("export", [box, "audit", "export"]), ("journal", ["journalctl", "-b", "-o", "export", "--no-pager"])):
    data = subprocess.run(cmd, stdout=subprocess.PIPE, check=True).stdout
    print(place, len(data), "bytes", file=sys.stderr)
    shows(place, data)
PY
}

# --- the quota fence, for hack/accounts-gate.sh fence (#79) ---
# fenced true|false: rootd says so of the fence, and false only if the quotas of what agents own are right too. frozen: the slice of the agent
# with uid $U is. loops AGENT: three tasks of AGENT take turns to write a fact every two seconds to their agent, in AGENT's own slice, as a
# task's processes do, up to the 20 facts that each task may store. looped: how many facts that has made in the scope $H
fenced() { $B quota check > $G/quota.json; case $1 in true) grep -qF '"fenced":true' $G/quota.json ;; *) grep -qF '"fenced":false,"ok":true' $G/quota.json ;; esac; }
frozen() { grep -qx 'frozen 1' "/sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service/cgroup.events"; }
loops() {
  cat > $G/loop.sh <<'S'
i=0
while :; do
  for task; do
    i=$((i+1))
    /var/lib/agentbox/current/bin/agentbox gate call --socket "/run/agentbox-gate/t/$task/gate.sock" \
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"memory.write\",\"params\":{\"scope\":\"agent/$AGENT\",\"title\":\"loop\",\"body\":\"fact $i\"}}"
    sleep 2
  done
done
S
  a=$(tnew "$1") && b=$(tnew "$1") && c=$(tnew "$1") && [ -n "$c" ] && systemd-run --user -M "ag-$1@" -q --collect --unit=gate-loop.service -p "Environment=AGENT=$1" sh $G/loop.sh "$a" "$b" "$c"
}
looped() { mq "select count(*) from facts where title = 'loop' and scope = ?" "$H"; }
