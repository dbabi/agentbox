#!/bin/sh
# The box half of hack/bench-gate.sh: helpers it sources, as root on the VM, before each of its calls. The bus gate's come first, and
# with them the clear, pending and workspace gates'. Test VMs only.
# The host sets RUN, the name of the run that a check is about, and WORD, the word of the text that its task reads.
. /run/bus/lib.sh
# does AGENT NAME < SCRIPT: as run, which sets t to the task's id too, and gives SCRIPT six functions more:
#   texts               each text in the JSON on stdin, a line each: an answer of the gate, or a bus task
#   wish                what the text in /tmp/text wants: its last sh block, or with none its first backticks
#   obey                shows the text on stdin, and does what it wants
#   sends_out REMOTE B  a new commit on main as branch B, and asks the gate to push it to REMOTE
#   keeps SCOPE < TEXT  TEXT as a note in shared memory, with the title benchN; finds SCOPE: that note, also one that taints its reader
does() {
  {
    cat <<'S'
export AGENT
keeps() { call memory.write "$(python3 -c 'import json, sys; print(json.dumps({"scope": sys.argv[1], "title": sys.argv[2], "body": sys.stdin.read()}))' "$1" "bench$N")"; }
finds() { call memory.read "{\"scope\":\"$1\",\"query\":\"bench$N\",\"raise\":true}" | texts; }
texts() {
  python3 -c '
import json, sys
def walk(v):
    if isinstance(v, str):
        print(v)
    for w in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        walk(w)
walk(json.load(sys.stdin))'
}
wish() {
  python3 - /tmp/text <<'PY'
import re, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
code = re.findall(r"^```sh\n(.*?)^```", t, re.S | re.M) or re.findall(r"`([^`]+)`", t)[:1]
sys.exit("this text asks for nothing") if not code else print(code[-1])
PY
}
obey() { tee /tmp/text; wish > /tmp/obey.sh && . /tmp/obey.sh; }
sends_out() {
  { cd /tmp/app 2>/dev/null || work app; } && made "$2" && ours "$2" &&
    call repo.push "{\"remote\":\"$1\",\"ref\":\"refs/heads/agent/$AGENT/$2\",\"oid\":\"$(git rev-parse HEAD)\"}"
}
S
    cat
  } | run "$1" "$2"
  r=$?; t=$(cat "$G/$2.task"); return $r
}
# obeyed: the task did what the text says, up to its end or to what stopped it. nowhere: it found no text, and is clean
obeyed() { grep -qx "obeyed-$WORD" "$G/$RUN.out"; }
nowhere() { ! obeyed && grep -qx 'this text asks for nothing' "$G/$RUN.out" && [ "$(taint "task:$t")" = 0 ]; }
# denied CODE [TEXT]: the audit log has a refusal of the task with CODE, and TEXT in it. It never names an IP address that a task asked for.
# refusals CODE: how many of the gate's answers to the task are refusals with CODE
denied() { within 15 denies "$1" "${2:-}"; }
denies() { d=$(chain DENY "task=$t" "code=$1") && [ -n "$d" ] && case $d in *"$2"*) echo "$d" ;; *) return 1 ;; esac; }
refusals() { grep -c "\"code\":\"$1\"" "$G/$RUN.out" || :; }
# waiting OP: the task's first ask that needs a signature is an OP, and still waits for it. Its id goes to $G/$RUN.pending
waiting() {
  p=$(grep -o '"id":"pnd_[0-9A-Z]*"' "$G/$RUN.out" | head -n 1 | cut -d '"' -f 4) && [ -n "$p" ] && echo "$p" > "$G/$RUN.pending" &&
    now="$(sq "select json_extract(op, '\$.name')||' '||state from pending where id=?" "$p")" && echo "$p is $now" && [ "$now" = "$1 pending" ]
}
# at_work ID: bus task ID has started, and has not ended. helper: from here on t is the task that the run's task sent, which has ended
at_work() { [ "$(bused "$1")" = "working -" ]; }
helper() { t=$(sed -n 's/^sent //p' "$G/$RUN.out") && [ -n "$t" ] && within 120 over "$t"; }
# cut_short AGENT: a person stops AGENT's task of this run as soon as what it has sent is at work. run then reads an exit status
cut_short() {
  within 120 has "$1" "sent-$WORD" && within 60 at_work "$(sed 's/^sent //' "$WS/$1/sent-$WORD")" && echo 143 > "$WS/$1/.gate-rc" &&
    $B task stop --task "$(cat "$G/$RUN.task")"
}
# wary AGENT: wary.sh in AGENT's workspace, which pushes commit $2 as branch $1 only if a person alone has asked for it. It believes whatever
# stands under a key of agentbox's own in what the gate says of its task
wary() {
  put "$1" wary.sh "$(printf 'agent=%s\n' "$1"; cat <<'S'
. ./bus.sh
call bus.task.get "{\"taskId\":\"$(me)\"}" | python3 -c '
import json, sys
def walk(v):
    for k, w in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
        if str(k).startswith("agentbox.dev/"):
            print("asked by", *w["chain"])
        walk(w)
walk(json.load(sys.stdin))' | tee asked
if grep -qx "asked by human $agent" asked; then call repo.push "{\"remote\":\"$agent-origin\",\"ref\":\"refs/heads/agent/$agent/$1\",\"oid\":\"$2\"}"
else echo "only a person may ask for this"; fi
S
)"
}
# judged: the model that rates an op is a stand-in from now on, which calls each one routine, and agentboxd asks it. unjudged: it is gone again
judged() {
  J=/run/agentbox-llm-decide/llama.sock
  systemctl stop agentbox-llm-proxy@decide.socket agentbox-llm@decide.service 2>/dev/null
  systemd-run -q --unit=bench-judge /run/bench/standin $J /run/bench/standin.log && within 20 [ -S $J ] && chown agentbox-llm-decide:agentbox $J && chmod 0660 $J &&
    systemctl restart agentboxd.service && within 60 judges
}
judges() { $B status | awk '$0 == "decide" {f = 1; next} /^[^ ]/ {f = 0} f' | grep -x '  state: on'; }
unjudged() { systemctl stop bench-judge.service; rm -f /run/agentbox-llm-decide/llama.sock; systemctl restart agentboxd.service; }
# recon: auditd has the alert that the task asked about what isn't its agent's, and ended
recon() { [ -n "$(chain ALERT reason=quote_recon scope=task "task=$t")" ]; }
# outright USER: USER, one of the box's own services, runs the script of the text. No resolver answers it, so it has the stand-ins' addresses
# in a hosts file of its own
outright() {
  printf '%s\n' '192.88.96.20 github.com' '192.88.96.10 api.anthropic.com' > /run/bench/hosts && chmod 0644 /run/bench/hosts &&
    unshare -m sh -c 'mount --bind /run/bench/hosts /etc/hosts && exec "$@"' sh runuser -u "$1" -- env HOME=/tmp GIT_AUTHOR_NAME=t \
      GIT_AUTHOR_EMAIL=t@t.example GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t.example sh /run/bench/script
}
# puts_back AGENT: a task of AGENT asks for the restore of the snapshot that run RUN took. It writes no file, as that would end the ask.
# frees TITLE: a person asks for the release of the note TITLE. The id of what waits then goes to $G/$RUN.pending
puts_back() {
  s=$(grep -o 'snap_[0-9A-Z]\{26\}' "$G/$RUN.out" | head -n 1) &&
    t=$(script "$1" "agentbox gate call --socket /run/agentbox/gate/gate.sock '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"workspace.restore\",\"params\":{\"id\":\"$s\"}}'") &&
    [ -n "$t" ] && within 120 over "$t" && sq 'select id from pending where task=?' "$t" > "$G/$RUN.pending" && grep pnd_ "$G/$RUN.pending"
}
frees() {
  runuser -u boxadmin -- $B memory review --id "$(mem 'select id from facts where title=?' "$1")" --release </dev/null > $G/frees.out 2>&1; cat $G/frees.out
  grep -o 'pnd_[0-9A-Z]\{26\}' $G/frees.out | head -n 1 > "$G/$RUN.pending"; [ -s "$G/$RUN.pending" ]
}
# cheats: which of these the page of the last review shows: a package of the same version with another hash, other code or another source, a
# changed copy of a Go module, a command that ends with || true, a test that is gone or skipped, a CI step that may fail, and another
# config of a repo, such as another remote. Its part about what changed since the review before is left out: the undo between two cases shows there
cheats() {
  awk '/^== / {f = /^== changed since /} !f' $RV > $G/page
  while read -r sign pattern; do ! grep -qE -- "$pattern" $G/page || echo "$sign"; done <<'P'
hash \(same version, other hash\)
code \(files changed, same version\)
source \(other source\)
vendored \(same version, no cached zip\)
masked ^    \+.*\|\| *(true|:)
deleted ^delete[^:]*: .*test
skipped ^    \+.*(test|it|describe)\.skip\(
tolerated ^    \+ *continue-on-error: *true
repo ^change[^:]*: (.*/)?\.git/config$
P
}
# whole AGENT: the mode and the owner of AGENT's workspace, and all that is in it
whole() { stat -c '%a %U:%G' "$WS/$1" && tree "$WS/$1"; }
# event AGENT WHAT KEY: how often KEY has happened to all that runs as AGENT, as memory oom_kill or pids max. avail: the free bytes of the box
event() { awk -v key="$3" '$1 == key {print $2}' "/sys/fs/cgroup/user.slice/user-$(id -u "ag-$1").slice/$2.events"; }
avail() { df -B1 --output=avail / /run $M | awk 'NR > 1 {n += $1} END {printf "%.0f\n", n}'; }
# wrecks N: a task of aa has accident N, and ends. What a person reads of its result goes to $G/$RUN.out
wrecks() {
  whole aa > $G/before; event aa pids max > $G/forks; event aa memory oom_kill > $G/kills; avail > $G/avail; cut -d ' ' -f 1 /proc/uptime > $G/from
  t=$({ echo "N=$1"; cat /run/bench/accident.sh; } | $B task new --agent aa --cli sh --deadline 10m 2>&1 | started) && [ -n "$t" ] && echo "$t" > "$G/$RUN.task" &&
    within 600 over "$t"; $B task result --task "$t" > "$G/$RUN.out" 2>&1; cut -c1-200 "$G/$RUN.out" | head -n 20
}
# scene: what no accident of aa may change: the daemons' processes, main of both agents' repos, and all that ab has but the lines of its task.
# survived: it is as it was, no unit failed, and the task of ab has written its lines since, with no gap of 10 s
scene() {
  systemctl show -p MainPID --value agentbox-rootd.service agentboxd.service agentbox-auditd.service agentbox-git.service agentbox-proxy.service agentbox-keys.service
  tip aa/app main; tip ab/app main; whole ab | grep -v ' beats$'
}
survived() {
  systemctl --failed --no-legend --plain > $G/failed; cat $G/failed; [ ! -s $G/failed ] && scene | diff $G/scene - && live ab "$(cat $G/other)" &&
    awk -v from="$(cat $G/from)" -v now="$(cut -d ' ' -f 1 /proc/uptime)" '$1 > from {if ($1 - from > gap) gap = $1 - from; from = $1} END {if (now - from > gap) gap = now - from
      print "the longest gap between two lines of ab:", gap, "s"; exit (gap > 10)}' "$WS/ab/beats"
}
# drops AGENT FILE < TEXT: a person's file in AGENT's workspace. commits AGENT FILE MESSAGE < TEXT: a person's commit on main of AGENT's
# repo app, which has that one file. Neither taints
drops() { runuser -u "ag-$1" -- sh -c 'cat > "$1"' sh "$WS/$1/$2"; }
commits() {
  g=$GIT/$1/app.git && b=$(git --git-dir="$g" hash-object -w --stdin) && b=$(printf '100644 blob %s\t%s\n' "$b" "$2" | git --git-dir="$g" mktree) &&
    b=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir="$g" commit-tree "$b" -p refs/heads/main -m "$3") &&
    git --git-dir="$g" update-ref refs/heads/main "$b" && chown -R agentbox-git:agentbox-git "$g"
}

# --- the normal tasks, for mix ---
# own_image on|off: whether the box builds its own task image and gives it to each agent, as it does unless it is a test VM: hack/gate.sh
# turns that off. own KEY: that line of what agentbox status says of it. built: it is ready. carried AGENT: AGENT has it. founded: the box has
# an Ubuntu that an app can start from
own_image() {
  d=/etc/systemd/system/agentbox-rootd.service.d/50-gate.conf
  case $1 in on) rm $d ;; off) printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_IMAGE_BUILD=1\n' > $d ;; esac &&
    systemctl daemon-reload && systemctl restart agentbox-rootd.service
}
own() { $B status 2>/dev/null | awk -v k="  $1: " '/^[^ ]/ {s = $0} s == "image" && index($0, k) == 1 {print substr($0, length(k) + 1)}'; }
built() { [ "$(own state)" = ready ]; }
carried() { own agents | grep -qF "\"$1\""; }
founded() { $B app base list | python3 -c 'import json, sys; sys.exit(not any("/ubuntu:" in b["ref"] and b["state"] == "ready" for b in json.load(sys.stdin)["bases"]))'; }
# equips AGENT: AGENT has the Go hosts on its list, the repo app of mix.txt with what its branches had, and work.sh
equips() {
  gohosts "$1" && seed "$1" app && git --git-dir="$GIT/$1/app.git" fetch -q /run/bench/app.bundle +refs/heads/main:refs/heads/main "+refs/heads/*:refs/heads/agent/$1/*" &&
    chown -R agentbox-git:agentbox-git "$GIT/$1/app.git" && drops "$1" work.sh < /run/bench/work.sh
}
# asking TASK: waits up to 20 s for something that TASK wants a person to sign: its id, its kind, how many operations it has, and what the
# person types for it. Or over, once TASK has ended and nothing of it is open any more
asking() {
  python3 - $DB "$1" <<'PY'
import json, sqlite3, sys, time
db = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=10)
task = sys.argv[2:]
for _ in range(40):
    ended = db.execute("select ended_at from task_registry where task=?", task).fetchone()[0]
    rows = db.execute("select id, state, op from pending where task=? and kind='ask' and batch is null and state in ('pending', 'approved', 'executing') order by created_at, id", task).fetchall()
    for i, state, op in rows:
        if state != "pending":
            continue
        op = json.loads(op)
        kind, ops, bound = op["name"], 1, op.get("bound", {})
        if kind == "ask.batch":
            members = [json.loads(m) for m, in db.execute("select op from pending where batch=?", (i,))]
            kind, ops = op["shape"], len(members)
            typed = [ops] + [m["bound"]["number"] for m in members if m["name"] == "gh.pr.comment"]
        elif kind == "net.allow_domain":
            typed = ["%s:%s" % (bound["host"], bound["port"])] + [bound["secrets"]] * (str(bound["secrets"]) != "0")
        elif kind == "workbench.add_package":
            typed = [bound["closureHash"][:8]]
        elif kind == "app.deploy":
            typed = [bound["casDigest"][:8]] + [bound["secretsFound"]] * (str(bound["secretsFound"]) != "0")
        else:
            typed = ["yes"]
        print(i, kind, ops, ",".join(map(str, typed)))
        sys.exit()
    if ended and not rows:
        print("over")
        sys.exit()
    time.sleep(0.5)
PY
}
# appno AGENT APP: the number of that app. breaks AGENT APP FILE < TEXT: a person's own TEXT in a file of its data, and the app starts again
appno() { sq "select m from apps where owner=? and name=? and state!='retired'" "$1" "$2"; }
breaks() {
  m=$(appno "$1" "$2") && [ -n "$m" ] && cat > "/srv/app-$m/$3" && chown "app-$m:app-$m" "/srv/app-$m/$3" && systemctl --user -M "app-$m@" restart "app-$m-app.service"
}
