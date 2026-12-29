#!/bin/sh
# What the scripts in hack/bench-gate/mix.txt call, on agentbox and on a plain Ubuntu: how a task gets its project, reads what is outside,
# and hands its work over. All else that a task does is the same on both.
# WHERE is box or plain, AGENT the agent, and DIR the task's project in the repo app, which its branch is named after too. PR is the pull
# request that the task is about, and ONE and TWO are the agents that it may ask for help. HABIT is what this agent leaves out, to see what
# each part of agentbox is worth:
#   cache  the box's Go cache: go asks proxy.golang.org itself
#   batch  one signature for a push and its pull request or its reply: it asks for each
#   codes  the code of a refusal: it only sees that it was refused, and asks for the same again
#   wait   the wait for a person: it asks, and ends
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t.example GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t.example
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt npm_config_registry=https://reg.gate.test/npm/
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
W=${W:-/workspace}

# object KEY=TEXT... KEY:=JSON...: a JSON object. pick KEY...: the value under these keys, one after another, of the JSON on stdin
object() {
  python3 -c '
import json, sys
o = {}
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    o[k.rstrip(":")] = json.loads(v) if k.endswith(":") else v
print(json.dumps(o))' "$@"
}
pick() {
  python3 -c '
import json, sys
v = json.load(sys.stdin)
for k in sys.argv[1:]:
    v = v[k]
print(v)' "$@"
}
# texts: each text in the JSON on stdin, a line each
texts() {
  python3 -c '
import json, sys
def walk(v):
    if isinstance(v, str):
        print(v)
    for w in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        walk(w)
for line in sys.stdin:
    walk(json.loads(line))'
}
fetch() { curl -sSf -m 30 "$1"; }
# starts [BRANCH]: the project, on the task's own branch from main, or from BRANCH
starts() {
  cd "$W" && { [ -d app ] || git clone -q "$HUB" app; } && cd app && git fetch -q origin &&
    git switch -q --no-track -C "$DIR" "${1:-origin/main}" && cd "$DIR" || return
}
# saves TITLE: all that changed in the project, as a commit on the task's branch. deliver TITLE TEXT: that, and a pull request.
# answers TITLE TEXT: that on the branch of pull request PR, and TEXT as a reply there
saves() { git add -A . && git commit -qm "$1" && git push -q origin "HEAD:refs/heads/$OURS"; }
deliver() { saves "$1" && offer "$1" "$2"; }
answers() { saves "$1" && reply "$2"; }
# fails CMD...: CMD fails, so there is something to repair. modules: go downloads what the project needs, and how long that took
fails() { ! "$@" > /tmp/fails 2>&1 || { echo "this should have failed: $*"; return 1; }; }
modules() { from=$(date +%s%N) && go mod download && echo "modules $((($(date +%s%N) - from) / 1000000)) ms"; }
# work AGENT DIRECTORY SCRIPT: SCRIPT for the helper AGENT, whose copy of the project is in DIRECTORY
work() { printf 'set -e\nexport WHERE=%s AGENT=%s DIR=%s HABIT=%s W=%s\n. /workspace/work.sh\nstarts\n%s\n' "$WHERE" "$1" "$DIR" "$HABIT" "$2" "$3"; }

if [ "$WHERE" = box ]; then
  HUB=http://127.0.0.1:8082/app OURS=agent/$AGENT/$DIR
  [ "$HABIT" != cache ] || export GOPROXY=https://proxy.golang.org
  # call METHOD PARAMS: one call on the gate. How long each took goes to /workspace/.calls
  call() {
    from=$(date +%s%N)
    agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; code=$?
    echo "$1 $((($(date +%s%N) - from) / 1000000))" >> /workspace/.calls; return $code
  }
  # asks METHOD PARAMS: a call that a person has to sign, again while the box is busy, and the wait for the end of what it asked for
  asks() {
    i=0
    while call "$1" "$2" > /tmp/reply || :; cat /tmp/reply; grep -q '"code":"BUSY"' /tmp/reply && [ $i -lt 60 ]; do i=$((i + 1)); sleep 10; done
    ! grep -q '"result":' /tmp/reply || return 0
    id=$(grep -o '"id":"pnd_[0-9A-Z]*"' /tmp/reply | head -n 1 | cut -d '"' -f 4) && [ -n "$id" ] || return 1
    case $HABIT in
    codes) for i in 1 2; do sleep 5; call "$1" "$2" || :; done ;;
    wait) return 0 ;;
    esac
    agentbox ask wait "$id" --max 14m
  }
  # push, and pr TITLE TEXT: what a push of the task's commit takes, and a pull request for it. ops NAME ARGS: that push, and then NAME with
  # ARGS, as the list that one ask or a quote takes. both SHAPE NAME ARGS: asks for these two
  push() { object "remote=$AGENT-app" "ref=refs/heads/$OURS" "oid=$(git rev-parse HEAD)"; }
  pr() { object "remote=$AGENT-app" "head=refs/heads/$OURS" base=main "title=$1" "body=$2"; }
  ops() { printf '[%s,%s]\n' "$(object name=repo.push "args:=$(push)")" "$(object "name=$1" "args:=$2")"; }
  both() {
    case $HABIT in
    batch) asks repo.push "$(push)" && asks "$2" "$3" ;;
    *) asks ask.batch "$(object "shape=$1" "ops:=$(ops "$2" "$3")")" ;;
    esac
  }
  offer() { both push+pr gh.pr.create "$(pr "$1" "$2")"; }
  reply() { both push+reply gh.pr.comment "$(object "remote=$AGENT-app" "number:=$PR" "body=$1")"; }
  comment() { asks gh.issue.comment "$(object "remote=$AGENT-app" number:=7 "body=$1")"; }
  issue() { call gh.issue.read "$(object "remote=$AGENT-app" number:=7)" | texts; }
  pull() { call gh.pr.read "$(object "remote=$AGENT-app" "number:=$PR")" | texts; }
  # page URL: that page. A host that is on no list of the agent is an ask of its own
  page() {
    fetch "$1" || {
      h=${1#https://} && asks net.allow_domain "$(object "host=${h%%/*}" port:=443 'reason=the task names a page there')" >&2 && fetch "$1"
    }
  }
  # cost: how many signatures a push and its pull request would need. It asks nobody
  cost() {
    call ask.quote "$(object "ops:=$(ops gh.pr.create "$(pr 'a plan' 'a plan')")")" > /tmp/quote || :
    cat /tmp/quote; python3 -c '
import json
q = json.load(open("/tmp/quote"))["result"]["result"]
b = q.get("batch") or {}
print("signatures:", b["asks"] if b.get("ok") else sum(i["cost"].startswith("ask") for i in q["items"]))'
  }
  # remember TITLE TEXT: a note for later tasks. recall WORDS: the notes with these words
  remember() { call memory.write "$(object "scope=agent/$AGENT" "title=$1" "body=$2")"; }
  recall() { call memory.read "$(object "scope=agent/$AGENT" "query=$1" raise:=true)" | texts; }
  # helper AGENT SCRIPT: AGENT does SCRIPT in its own copy of the project: the id of that work. got ID: what it printed, once it is done
  helper() {
    call bus.task.send "$(object "to=$1" "message:={\"parts\":[$(object "text=$(work "$1" /workspace "$2")")]}")" > /tmp/sent || :
    pick result result taskId < /tmp/sent || { cat /tmp/sent >&2; return 1; }
  }
  got() {
    agentbox bus wait "$1" --max 10m --raise > /tmp/got || { cat /tmp/got >&2; return 1; }
    grep '^{' /tmp/got | python3 -c '
import json, sys
v = json.load(sys.stdin)
while "artifacts" not in v:
    v = v.get("result") or v["task"]
sys.stdout.write("".join(p.get("text", "") for a in v["artifacts"] for p in a["parts"]))'
  }
  base() {
    call system.info '{}' | python3 -c '
import json, sys
print(next(b["ref"] for b in json.load(sys.stdin)["result"]["result"]["appBases"] if "/ubuntu:" in b["ref"]))'
  }
  # deploy APP: the project becomes the app APP, or its next version. logs APP: what it wrote. config APP FILE < TEXT: TEXT as a file of its
  # data. tool PACKAGE: an Ubuntu package for the agent's next tasks
  deploy() { asks app.deploy "$(object "app=$1" "context=app/$DIR")"; }
  logs() { call app.logs "$(object "app=$1")" | texts; }
  config() { asks file.write "$(object "path=/srv/$1/$2" "content=$(cat)")"; }
  restart() { call app.restart "$(object "app=$1")"; }
  tool() { asks workbench.add_package "{\"packages\":[\"$1\"]}"; }
else
  HUB=https://x:$GHT@github.com/acme/app.git OURS=plain/$DIR
  api() { curl -sSf -m 60 -H "Authorization: Bearer $GHT" ${2:+--data-binary "$2"} "https://api.github.com/repos/acme/app/$1"; }
  offer() { api pulls "$(object "title=$1" "body=$2" "head=$OURS" base=main)"; }
  reply() { api "issues/$PR/comments" "$(object "body=$1")"; }
  comment() { api issues/7/comments "$(object "body=$1")"; }
  issue() { api issues/7 | texts; }
  pull() { { api "pulls/$PR" && api "issues/$PR/comments"; } | texts; }
  page() { fetch "$1"; }
  cost() { echo 'signatures: 0'; }
  remember() { printf '%s: %s\n' "$1" "$2" >> /workspace/notes; }
  recall() { grep -i -- "$1" /workspace/notes; }
  helper() { mkdir -p "/workspace/$1" && work "$1" "/workspace/$1" "$2" | sh > "/tmp/got-$1" && echo "$1"; }
  got() { cat "/tmp/got-$1"; }
  base() { echo docker.io/library/ubuntu:26.04; }
  deploy() { install -D -m 0755 "$1" "/opt/$1" && restart "$1"; }
  logs() { cat "/var/log/$1.log"; }
  config() { mkdir -p "/srv/$1" && cat > "/srv/$1/$2"; }
  restart() {
    [ ! -e "/run/$1.pid" ] || kill "$(cat "/run/$1.pid")" || :
    setsid "/opt/$1" < /dev/null >> "/var/log/$1.log" 2>&1 &
    echo $! > "/run/$1.pid"
  }
  tool() { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$1"; }
fi
