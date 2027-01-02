#!/bin/sh
# The box half of hack/bus-gate.sh: helpers it sources, as root on the VM, before each of its calls. The clear gate's come first,
# and with them the pending and the workspace gates'. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
. /run/cg/lib.sh
SDB=$M/state/state.db

# --- state.db ---
# ss SQL ARGS...: the first column of the first row of state.db, read-only, as its owner
ss() { runuser -u agentbox -- python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True,timeout=10).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' $SDB "$@"; }
# mem SQL ARGS...: the same of memory.db
mem() { (SDB=$M/memory/memory.db; ss "$@"); }
# bused ID: where bus task ID is, and why: "completed -", "failed agentboxd_restart"
bused() { ss "select state||' '||coalesce(reason,'-') from tasks where id=?" "$1"; }
# busrow ID: every column of its row
busrow() { runuser -u agentbox -- python3 -c 'import sqlite3,sys; print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True,timeout=10).execute("select * from tasks where id=?",sys.argv[2:]).fetchone())' $SDB "$1"; }
# stored TEXT...: how many rows of state.db, of all its tables, hold one of these texts, which have no ' in them: the dump doubles it
stored() { runuser -u agentbox -- python3 -c 'import sqlite3,sys; print(sum(any(t in l for t in sys.argv[2:]) for l in sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True,timeout=10).iterdump()))' $SDB "$@"; }

# --- the bus on a task's gate socket ---
# js FILE KEY...: the value under these keys, one after another, of the reply in FILE, "" with none
js() {
  python3 -c '
import json, sys
v = json.loads(open(sys.argv[1]).read() or "{}")
for k in sys.argv[2:]:
    v = v.get(k) if isinstance(v, dict) else v[int(k)] if isinstance(v, list) and k.isdigit() and int(k) < len(v) else None
print("" if v is None else v if isinstance(v, str) else json.dumps(v, sort_keys=True))' "$@"
}
# parts TEXT...: the parts of a message with these texts
parts() { python3 -c 'import json, sys; print(json.dumps([{"text": t} for t in sys.argv[1:]]))' "$@"; }
# started: the id in the answer of a task new on stdin; any other line goes to the log. No file, as some start at the same time
started() { sed -n -e 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' -e t -e 'w /dev/stderr'; }
# new AGENT [OPTION...]: as tnew, with these options of task new
new() { a=$1; shift; echo "a bus gate task" | $B task new --agent "$a" --cli sh "$@" 2>&1 | started; }
# send AGENT TASK TO TEXT [MORE]: TASK of AGENT sends agent TO a bus task with TEXT, and the members MORE of the call, as "asks":1.
# Its id, and the reply in $G/send.out
send() { rpc "$1" "$2" bus.task.send "{\"to\":\"$3\",\"message\":{\"parts\":$(parts "$4")}${5:+,$5}}" > $G/send.out; js $G/send.out result result taskId; }
# served TASK: the four sockets of TASK are there: a send answers before its task has started, and rootd has them made one after
# another. child: as send, and the task has started
served() { for sock in gate proxy keys git; do within 60 test -S "/run/agentbox-$sock/t/$1/$sock.sock" || return 1; done; }
child() { c=$(send "$@") && [ -n "$c" ] && served "$c" && echo "$c"; }
# asks AGENT TASK FILE: ask.status of TASK: how many asks are left, granted and used; the reply in FILE
asks() { rpc "$1" "$2" ask.status '{}' > "$3"; echo "$(js "$3" result asks left) $(js "$3" result asks granted) $(js "$3" result asks used)"; }
# comments AGENT TASK N: TASK's comment on pull request N of AGENT-origin, which always asks: the denial's code and what, and the
# reply in $G/comment.out
comments() { rpc "$1" "$2" gh.pr.comment "{\"remote\":\"$1-origin\",\"number\":$3,\"body\":\"a comment on $3\"}" > $G/comment.out; echo "$(code $G/comment.out) $(what $G/comment.out)"; }
# reply AGENT TASK TEXT: TASK completes itself with TEXT as its answer, and rootd has ended it
reply() {
  rpc "$1" "$2" bus.task.update "{\"taskId\":\"$2\",\"state\":\"TASK_STATE_COMPLETED\",\"artifacts\":[{\"name\":\"answer\",\"parts\":$(parts "$3")}]}" > $G/reply.out
  [ "$(js $G/reply.out result result state)" = TASK_STATE_COMPLETED ] && within 30 over "$2"
}
# texts FILE: each text of a message or an artifact in the reply in FILE, a line each
texts() {
  python3 -c '
import json, sys
def walk(v):
    for k, w in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
        print(w) if k == "text" else walk(w)
walk(json.loads(open(sys.argv[1]).read() or "{}"))' "$1"
}
# reads AGENT TASK ID [MORE]: TASK's bus.task.get of ID, with the members MORE of the call, as "raise":true: the texts, and the reply
# in $G/get.out. mail AGENT TASK [MORE]: as reads, for the inbox, in $G/mail.out
reads() { rpc "$1" "$2" bus.task.get "{\"taskId\":\"$3\"${4:+,$4}}" > $G/get.out; texts $G/get.out; }
mail() { rpc "$1" "$2" bus.inbox.read "{${3:-}}" > $G/mail.out; texts $G/mail.out; }
# tells AGENT TASK TO TEXT: TASK's message to agent TO: its id, and the reply in $G/tell.out. cancels AGENT TASK ID: TASK's
# cancel of ID: the state, or the denial's code and what, and the reply in $G/cancel.out
tells() { rpc "$1" "$2" bus.message.send "{\"to\":\"$3\",\"parts\":$(parts "$4")}" > $G/tell.out; js $G/tell.out result result messageId; }
cancels() { rpc "$1" "$2" bus.task.cancel "{\"taskId\":\"$3\"}" > $G/cancel.out; echo "$(js $G/cancel.out result result state)$(code $G/cancel.out) $(what $G/cancel.out)"; }
# numbered AGENT: AGENT with its number, as state.db names it: "ib#7". mails NUMBERED [TEXT]: how many messages to it hold TEXT
numbered() { w=$(wsub "$1") && echo "${w#workspace:}"; }
mails() { ss 'select count(*) from messages where recipient=? and instr(a2a, ?)' "$1" "${2:-}"; }

# posts AGENT TASK TEXT: TASK's output TEXT and exit 0, as its CLI's end sends them, and rootd has ended it
posts() { rpc "$1" "$2" task.result "$(python3 -c 'import json, sys; print(json.dumps({"exit": 0, "output": sys.argv[1], "outputLen": len(sys.argv[1].encode())}))' "$3")" > $G/post.out 2>&1; within 30 over "$2"; }

# --- the model ---
# vendor KEY: api.anthropic.com is the model's stand-in at 10.0.2.2:$MP for agentbox-keys alone, which trusts its CA and has KEY
vendor() {
  FOR=agentbox-keys && reaches "api.anthropic.com=192.88.96.10=$MP" && mkdir -p $RS/agentbox-keys.service.d &&
    printf '[Service]\nEnvironment=SSL_CERT_FILE=/run/bus/ca.pem\n' > $RS/agentbox-keys.service.d/50-bus.conf && systemctl daemon-reload &&
    { $B egress list | grep -qF api.anthropic.com:443 || $B egress allow --svc keys --entry api.anthropic.com:443; } &&
    printf '%s\n' "$1" | $B secret set --name anthropic-api-key && within 30 systemctl is-active -q agentbox-keys.service
}
# model AGENT TASK: TASK's request with 40,000 bytes of text to the model, on its keys socket: "200", or the refusal's status, code
# and what. The reply is in $G/model.out
model() {
  python3 -c 'import json; print(json.dumps({"model": "claude-opus-5-5", "max_tokens": 64, "messages": [{"role": "user", "content": "word " * 8000}]}))' |
    runuser -u "ag-$1" -- curl -s -w '\n%{http_code}\n' --unix-socket "/run/agentbox-keys/t/$2/keys.sock" -H 'x-api-key: agentbox-placeholder' -H 'anthropic-version: 2023-06-01' \
      -H 'content-type: application/json' --data-binary @- http://keys/anthropic/v1/messages > $G/model.out
  python3 -c '
import json, sys
body, status = open(sys.argv[1]).read().rstrip("\n").rsplit("\n", 1)
d = json.loads(body).get("agentbox") or {}
print(status, d.get("code", ""), d.get("what", "")) if d else print(status)' $G/model.out
}
# spent AGENT: what the ledger of agentbox-keys has for AGENT today, in billionths of a dollar
spent() {
  python3 -c 'import sqlite3, sys, time; print(sqlite3.connect("file:/var/lib/agentbox/keys/spend.db?mode=ro", uri=True).execute(
    "select coalesce(sum(coalesce(spent, reserved)), 0) from spend where day=? and agent=?", (int(time.time()) // 86400, sys.argv[1])).fetchone()[0])' "$1"
}

# --- the canary, and the phone ---
# tainted SUBJECT: it is tainted. struck T0 TASK OP: TASK is tainted for its canary in OP, by a record that auditd wrote less than 10 s
# after T0, the uptime right before OP. The gate waits at most 2 s for rootd to take its report. One that rootd didn't take it sends again
# only after 10 s
tainted() { [ "$(taint "$1")" = 1 ]; }
struck() { within 30 tainted "task:$2" && w=$(when TAINT "subject=task:$2" "source=canary:$3") && w=$((w - $1)) && echo "$2 is tainted after $w ms" && [ $w -ge 0 ] && [ $w -lt 10000 ]; }
# canary TASK: the credential planted in TASK, which is live. b64 TEXT; changed TEXT: TEXT with another letter in its middle
canary() { sq 'select canary from task_canaries where task=?' "$1"; }
b64() { printf %s "$1" | base64 -w 0; }
changed() { python3 -c 'import sys; t = sys.argv[1]; n = len(t) // 2; print(t[:n] + ("b" if t[n] == "a" else "a") + t[n + 1:])' "$1"; }
# phoned TASK TITLE N: ntfy has N alerts for the phone that name TASK, with TITLE in their title, and rootd has no other one that names
# TASK on its way: an alert leaves its outbox once ntfy has it
phoned() {
  [ "$(outbox "$1")" = 0 ] && [ "$(python3 -c 'import sqlite3, sys; print(sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True).execute("select count(*) from messages where instr(message, ?) and instr(title, ?)", sys.argv[1:]).fetchone()[0])' "$1" "$2")" = "$3" ]
}

# says FILE: the denial of the reply in FILE: its code, its what and its rule
says() { echo "$(code "$1") $(what "$1") $(den "$1" rule)"; }

# --- a host on the lists of some agents ---
# lists AGENT: cn.gate.test:443 is on AGENT's own list
lists() { printf 'cn.gate.test:443\n' > "$M/control/egress/$1.list" && chmod 0644 "$M/control/egress/$1.list"; }
# tunnel AGENT TASK: TASK's CONNECT to cn.gate.test:443 on its proxy socket: "200", or the refusal's status, code and what
tunnel() {
  runuser -u "ag-$1" -- python3 - "/run/agentbox-proxy/t/$2/proxy.sock" <<'PY'
import json, socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(30)
c.connect(sys.argv[1])
c.sendall(b"CONNECT cn.gate.test:443 HTTP/1.1\r\nHost: cn.gate.test:443\r\n\r\n")
f = c.makefile("rb")
status, n = f.readline().split()[1].decode(), 0
for l in iter(f.readline, b"\r\n"):
    if l.lower().startswith(b"content-length:"):
        n = int(l.split(b":")[1])
d = json.loads(f.read(n))["agentbox"] if n else {}
print(status, d.get("code", "-"), d.get("what", "")) if status != "200" else print(status)
PY
}

# --- tasks in a container of the box's own task image ---
# tools AGENT: bus.sh in AGENT's workspace, which a script there takes in first:
#   me              the task's own id, from the mount of its gate socket; word: a random word; up: the box's uptime in ms
#   call METHOD PARAMS, sends TO TEXT: one call on the gate, and a bus task to agent TO: its id
#   waits ID        agentbox bus wait on bus task ID: its exit status, and the Task that it prints, without its tags, in the file got
#   answer TEXT     the task completes itself with TEXT as its answer, and so ends here
tools() {
  put "$1" bus.sh "$(cat <<'S'
me() { sed -n 's/.*\/agentbox-gate\/t\/\(task_[0-9A-Z]*\).*/\1/p' /proc/self/mountinfo | head -n 1; }
word() { od -An -N8 -tx8 /dev/urandom | tr -d ' '; }
up() { read -r u _ < /proc/uptime; echo $((${u%.*}${u#*.} * 10)); }
json() { python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"; }
call() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }
sends() { call bus.task.send "{\"to\":\"$1\",\"message\":{\"parts\":[{\"text\":$(json "$2")}]}}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["result"]["result"]["taskId"])'; }
waits() { agentbox bus wait "$1" --max 240s > got.all; r=$?; grep '^{' got.all > got; return $r; }
answer() { call bus.task.update "{\"taskId\":\"$(me)\",\"state\":\"TASK_STATE_COMPLETED\",\"artifacts\":[{\"parts\":[{\"text\":$(json "$1")}]}]}"; sleep 60; }
S
)"
}
# burst AGENT: burst.py in AGENT's workspace. A task that runs it with the name of an agent sends that one five bus tasks over one
# agentbox mcp, and cancels each as soon as it has its id; it prints each id and the state that the cancel gave
burst() {
  put "$1" burst.py "$(cat <<'PY'
import json, subprocess, sys
mcp = subprocess.Popen(["agentbox", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(i, method, params):
    mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n")
    mcp.stdin.flush()
    return json.loads(mcp.stdout.readline())["result"]
def tool(i, name, args):
    text = ask(i, "tools/call", {"name": name, "arguments": args})["content"][0]["text"]
    try:
        return json.loads(text)["result"]
    except (ValueError, KeyError):
        sys.exit(text)
ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "burst", "version": "1"}})
for i in range(5):
    sent = tool(2 * i + 2, "bus.task.send", {"to": sys.argv[1], "message": {"parts": [{"text": "sleep 900"}]}})["taskId"]
    print(sent, tool(2 * i + 3, "bus.task.cancel", {"taskId": sent})["state"])
PY
)"
}
# script AGENT SCRIPT [OPTION...]: a task of AGENT that runs SCRIPT, with these options of task new: its id
script() { a=$1 x=$2; shift 2; printf '%s\n' "$x" | $B task new --agent "$a" --cli sh "$@" 2>&1 | started; }
# has AGENT NAME: the file NAME in AGENT's workspace has something in it; note AGENT NAME: what it holds
has() { [ -s "$WS/$1/$2" ]; }
note() { cat "$WS/$1/$2"; }
# inlog TEXT: how many lines of the audit log hold TEXT
inlog() { cat $AU/seg-*.jsonl | grep -cF -- "$1" || :; }
# when TYPE KEY=TEXT...: the box's uptime in ms when auditd wrote the first record that chain finds. It fails if there is none
when() { grep -h "^{\"seq\":$(chain "$@" | sed -n '1s/ .*//p')," $AU/seg-*.jsonl | sed -n 's/.*,"ts_boot":\([0-9]*\),"boot_id":.*/\1/p' | grep .; }
# up: the box's uptime in ms. unit AGENT TASK: the cgroup of TASK's unit. exists AGENT TASK: what podman says of TASK's container: 0 if
# it is there, 1 if it isn't, 125 for an error. It is printed, because runuser's own failure is a 1 too. boxed AGENT TASK: it is there.
# gone AGENT TASK: it isn't, and neither is anything else of TASK: a process in its unit, one that names it, or a socket of the four
# services
up() { read -r u _ < /proc/uptime; echo $((${u%.*}${u#*.} * 10)); }
unit() { u=$(id -u "ag-$1") && echo "/sys/fs/cgroup/user.slice/user-$u.slice/user@$u.service/app.slice/agentbox-task-$2.service"; }
exists() {
  runuser -u "ag-$1" -- env HOME="$AG/$1/account" XDG_RUNTIME_DIR="/run/user/$(id -u "ag-$1")" XDG_CONFIG_HOME="$M/control/xdg/$1/config" XDG_DATA_HOME="$M/control/xdg/$1/data" \
    CONTAINERS_STORAGE_CONF="$M/control/xdg/$1/config/containers/storage.conf" sh -c 'podman container exists "$1"; echo $?' sh "task-$2"
}
boxed() { [ "$(exists "$1" "$2")" = 0 ]; }
gone() {
  ev=$(unit "$1" "$2")/cgroup.events && [ "$(exists "$1" "$2")" = 1 ] && { [ ! -e "$ev" ] || grep -qx 'populated 0' "$ev"; } && ! pgrep -af "$2" && ! ls -d /run/agentbox-*/t/"$2" 2>/dev/null
}
# slow: the container of each task writes the file held in its workspace, and waits for the file go there before it runs agentbox
# taskrun, which fetches the prompt. fast: no longer; a task that has waited must have ended
slow() {
  cp /usr/bin/podman /usr/local/bin/podman-real && cat > /usr/local/bin/podman-slow <<'W' && chmod 0755 /usr/local/bin/podman-slow && mount --bind /usr/local/bin/podman-slow /usr/bin/podman
#!/bin/sh
[ "$1" = run ] || exec /usr/local/bin/podman-real "$@"
shift; n=$#; i=0
for a; do i=$((i+1)); [ $i -gt $((n-2)) ] || set -- "$@" "$a"; done # all but the command, agentbox taskrun
shift $n
exec /usr/local/bin/podman-real run "$@" /usr/bin/sh -c 'touch /workspace/held; while [ ! -e /workspace/go ]; do sleep 0.1; done; exec /usr/local/bin/agentbox taskrun'
W
}
fast() { umount /usr/bin/podman && rm -f /usr/local/bin/podman-real /usr/local/bin/podman-slow; }
