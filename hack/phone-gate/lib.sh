# hack/phone-gate.sh's helpers, run as root on the VM at the top of each check block (sh -s). Not executable alone.
# shellcheck shell=sh disable=SC2034 # the check strings read the variables set for them, in eval
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
M=/var/lib/agentbox
A=$M/current/bin/agentbox
TS=$M/test-tailscale
BOX=agentbox.tail1234.ts.net
G=/run/phone-gate
FRONT=http://127.0.0.1:43200
mkdir -p $G
export BOX TS
# while the disk is busy, journald can be a second behind: this first waits until it has all that was logged (#878)
journalctl() { command journalctl --sync; command journalctl "$@"; }
# tsed FILE CODE: python CODE edits the stand-in's FILE as m; B is the box's tailnet name
tsed() { python3 -c 'import json,os,sys; f=sys.argv[1]; m=json.load(open(f)); B=os.environ["BOX"]; exec(sys.argv[2]); json.dump(m, open(f, "w"), indent=2)' "$TS/$1" "$2"; }
# front_up: the stand-in front (/tmp/front), as root as tailscaled runs, serves what the stand-in tailscale reports on
# 127.0.0.1:8445, and the hostile app for a /x mount on :8099; the hash of its key goes to $G/spki
front_up() {
  install -m 0755 /tmp/front $G/front && rm -f $G/spki || return 1
  systemctl stop phone-gate-front.service 2>/dev/null; systemctl reset-failed phone-gate-front.service 2>/dev/null
  systemd-run -q --unit=phone-gate-front $G/front -serve $TS/serve.json -box $BOX -listen 127.0.0.1:8445 -spki $G/spki -hostile 127.0.0.1:8099
  for _ in $(seq 50); do [ -s $G/spki ] && return 0; sleep 0.2; done; return 1
}
# front ARGS... URL: curl's URL through the stand-in front, as a device on the tailnet gets it
front() { curl -sk -m 10 --connect-to ::127.0.0.1:8445 "$@"; }
# state: phone status's state and reason, "<state> <reason>"
state() { $A phone status 2>/dev/null | python3 -c 'import json,sys; r=json.loads(sys.stdin.readline()); print(r.get("state", ""), r.get("reason", ""))'; }
# err FILE: the error in the rootd reply on FILE's first line, decoded: the reply's JSON writes <, > and & as \u escapes
err() { python3 -c 'import json,sys; print(json.loads(sys.stdin.readline()).get("error", ""))' < "$1"; }
# c ARGS...: curl through the ntfy front, as tailscaled would reach it (root); prints the HTTP status
c() { curl -s -o /dev/null -w '%{http_code}' -m 10 "$@"; }
# healthy: os health reports no phone failure (it prints each failed check on stderr)
healthy() { $A os health 2>$G/h.err; cat $G/h.err; ! grep -q "health: phone" $G/h.err; }
# serve_exact: the stand-in's serve config is exactly approvald on 443 and the ntfy front on 8443
serve_exact() {
  python3 - <<'PY'
import json, os
B = os.environ["BOX"]
m = json.load(open(os.environ["TS"] + "/serve.json"))
want = {"TCP": {"443": {"HTTPS": True}, "8443": {"HTTPS": True}},
        "Web": {B + ":443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:43100"}}},
                B + ":8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:43200"}}}}}
print(json.dumps(m, sort_keys=True))
raise SystemExit(m != want)
PY
}
# phone_token: the phone user's token, read from ntfy's own user.db, the one place that keeps it
phone_token() {
  python3 - <<'PY'
import sqlite3
c = sqlite3.connect("file:/var/lib/ntfy/user.db?mode=ro", uri=True)
r = c.execute("select token from user_token where user_id = (select id from user where user = 'agentbox-phone') and expires = 0").fetchall()
print(r[0][0] if len(r) == 1 else "")
PY
}
# phone_alerts T: ntfy's messages titled "agentbox: phone" on the box's alert topic since Unix time T
phone_alerts() {
  python3 - "$1" <<'PY'
import sqlite3, sys
t = open("/var/lib/agentbox/control/ntfy/alerts.topic").read().strip()
c = sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True)
print(c.execute("select count(*) from messages where topic = ? and title = 'agentbox: phone' and time >= ?", (t, int(sys.argv[1]))).fetchone()[0])
PY
}
# no_health_timer: stop the health timer, and wait out a run of it, so only the gate's os health runs
no_health_timer() {
  systemctl stop agentbox-health.timer
  for _ in $(seq 120); do [ "$(systemctl show -P ActiveState agentbox-health.service)" != activating ] && return; sleep 1; done
}
# front_ns: the ntfy front's pid, uid, gid and agentbox-notify's gid, for running a probe as it, in its namespaces
front_ns() {
  p=$(systemctl show -P MainPID agentbox-ntfy-front.service) u=$(awk '/^Uid:/ {print $2}' /proc/$p/status) g=$(awk '/^Gid:/ {print $2}' /proc/$p/status)
  n=$(getent group agentbox-notify | cut -d: -f3)
}
as_front() { nsenter -t "$p" -m -n -- setpriv --reuid="$u" --regid="$g" --groups="$n" "$@"; }
# say SOCK FILE: one connection to the Unix socket SOCK: each line of FILE, then its reply line on stdout, or "closed"
# once the other end ends the connection. A line @long is a pending.get of 64 KiB and 1 byte. approve FILE is say on
# approve.sock as uid agentbox-approve, as approvald would. Both read FILE as the caller.
cat > $G/say.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect(sys.argv[1])
f = s.makefile("rb")
for a in sys.stdin.read().splitlines():
    if a == "@long":
        a = '{"op":"pending.get","id":"pnd_01M90Q8680Y1Y2C05BDH67YDBZ"}'
        a += " " * (65537 - len(a))
    try:
        s.sendall(a.encode() + b"\n")
        l = f.readline()
    except (BrokenPipeError, ConnectionResetError):
        l = b""
    if not l:
        print("closed")
        break
    sys.stdout.write(l.decode())
PY
say() { python3 $G/say.py "$1" < "$2"; }
APPROVE=/run/agentbox-rootd-approve/approve.sock
approve() { setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups python3 $G/say.py $APPROVE < "$1"; }
# dbstate: rootd.db's rows, table by table, but the firewall's set_elements and clock, which rootd's timers refresh,
# and the alert outbox, which holds an alert only until ntfy takes it
dbstate() {
  python3 - <<'PY'
import hashlib, sqlite3
c = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True)
for (t,) in c.execute("select name from sqlite_master where type = 'table' order by name"):
    if t in ("set_elements", "clock", "alert_outbox"):
        continue
    rows = sorted(repr(r) for r in c.execute('select * from "%s"' % t))
    print(t, len(rows), hashlib.sha256("\n".join(rows).encode()).hexdigest()[:16])
PY
}
# outbox_empty: rootd's alert outbox is empty, within 30 s
outbox_empty() {
  for _ in $(seq 30); do
    [ "$(python3 -c 'import sqlite3; print(sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute("select count(*) from alert_outbox").fetchone()[0])')" = 0 ] && return 0
    sleep 1
  done
  return 1
}
# alerts_since T REASON: the ALERT records of REASON in the audit chain since Unix ms T, one JSON body per line
alerts_since() {
  python3 - "$1" "$2" <<'PY'
import glob, json, sys
t, reason = int(sys.argv[1]), sys.argv[2]
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body", {})
        if r.get("type") == "ALERT" and b.get("reason") == reason and r.get("ts_wall", 0) >= t:
            print(json.dumps(b, sort_keys=True))
PY
}
# ntfy_titled T TITLE: ntfy's messages titled TITLE on the box's alert topic since Unix time T
ntfy_titled() {
  python3 - "$1" "$2" <<'PY'
import sqlite3, sys
t = open("/var/lib/agentbox/control/ntfy/alerts.topic").read().strip()
c = sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True)
print(c.execute("select count(*) from messages where topic = ? and title = ? and time >= ?", (t, sys.argv[2], int(sys.argv[1]))).fetchone()[0])
PY
}
# #353's registration helpers. fin ARGS...: the software authenticator (hack/phone-gate/authn, in $G) as uid
# agentbox-approve, as approvald would. field FILE KEY: KEY of the JSON reply in FILE. pstate REG: the passkey's state
# in passkey list, then " revoked" if it is. rowstate ID: the pending row's state and reason. openwindows: how many
# registration windows are open. pkrec REG EVENT [CHECK]: how many PASSKEY records of REG have EVENT (and CHECK).
# created REG: the passkey's created_at. cg_empty UNIT: UNIT's cgroup has no process, or is gone.
fin() { setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups $G/authn "$@"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }
pstate() {
  $A passkey list | python3 -c 'import json,sys
k = [p for p in json.load(sys.stdin)["passkeys"] if p["id"] == sys.argv[1]]
print(k[0]["state"] + (" revoked" if k[0]["revoked_at"] else "") if k else "")' "$1"
}
rowdb() { python3 -c 'import sqlite3,sys; r = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute(sys.argv[1], sys.argv[2:]).fetchone(); print(" ".join(str(x) for x in r) if r else "")' "$@"; }
rowstate() { rowdb "select state, coalesce(reason, '') from pending where id = ?" "$1"; }
openwindows() { rowdb "select count(*) from reg_windows where state = 'open'"; }
created() { rowdb "select created_at from passkeys where reg_id = ?" "$1"; }
pkrec() {
  python3 - "$@" <<'PY'
import glob, json, sys
n = 0
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body", {})
        if r.get("type") == "PASSKEY" and b.get("regId") == sys.argv[1] and b.get("event") == sys.argv[2] and (len(sys.argv) < 4 or b.get("check") == sys.argv[3]):
            n += 1
print(n)
PY
}
cg_empty() { f=/sys/fs/cgroup/system.slice/$1/cgroup.procs; [ ! -e "$f" ] || [ -z "$(cat "$f")" ]; }
# #25's phone approval helpers. assert ARGS...: the software authenticator's approval of a row, as approvald would
# make it (authn assert, as uid agentbox-approve): the reply line. h ID: the row's H. prow ID: the row's state, reason,
# signer and how many used nonces its P's is, "-" for none. intents ID: the INTENT records of op ID. asum T REASON: the
# counts of the ALERT records of REASON since Unix ms T, added up. credb64 REG and credhash REG: a passkey's credential
# id as unpadded base64url and its hash. ntfy_msgs T TITLE: the texts and Click URLs of ntfy's messages titled TITLE
# since Unix time T, one "<click> <text>" a line. logged TEXT: rootd's journal of this boot has a line holding TEXT,
# within 30 s. backdate ID: the row made and expiring 16 min earlier, so rootd's timer expires it.
assert() { setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups $G/authn assert "$@"; }
h() { rowdb "select h from pending where id=?" "$1"; }
prow() { rowdb "select state||' '||coalesce(reason,'-')||' '||coalesce(signer,'-')||' '||(select count(*) from used_nonces where nonce=json_extract(p.op,'\$.nonce'))
  from pending p where id=?" "$1"; }
intents() {
  python3 - "$1" <<'PY'
import glob, json, sys
n = 0
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        n += r.get("type") == "INTENT" and (r.get("body") or {}).get("opId") == sys.argv[1]
print(n)
PY
}
asum() { alerts_since "$1" "$2" | python3 -c 'import json, sys; print(sum(json.loads(l)["count"] for l in sys.stdin))'; }
credb64() { python3 -c 'import base64, sqlite3, sys
r = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute("select cred_id from passkeys where reg_id = ?", (sys.argv[1],)).fetchone()
print(base64.urlsafe_b64encode(r[0]).decode().rstrip("=") if r else "")' "$1"; }
credhash() { rowdb "select cred_id_hash from passkeys where reg_id=?" "$1"; }
ntfy_msgs() {
  python3 - "$1" "$2" <<'PY'
import sqlite3, sys
t = open("/var/lib/agentbox/control/ntfy/alerts.topic").read().strip()
c = sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True)
for click, msg in c.execute("select click, message from messages where topic = ? and title = ? and time >= ? order by time, rowid", (t, sys.argv[2], int(sys.argv[1]))):
    print(click or "-", msg)
PY
}
logged() { i=0; until journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qF -- "$1"; do i=$((i+1)); [ $i -lt 150 ] || return 1; sleep 0.2; done; }
backdate() { python3 -c 'import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); d.execute("update pending set created_at=created_at-960000, expires_at=expires_at-960000 where id=?", (sys.argv[2],)); d.commit()' \
  /var/lib/agentbox/rootd.db "$1"; }
# #25's task helpers, for agent ph's tasks with no launch (rootd's AGENTBOX_TEST_NO_LAUNCH). task: a new task: its id.
# rpc TASK METHOD PARAMS: one request on its gate socket as ph's uid: the reply. ask TASK METHOD PARAMS: that request's
# NEEDS_SIGNATURE, into $G/ask: its pending id
cat > $G/line.py <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(60)
c.connect(sys.argv[1])
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
sys.stdout.write(b.decode())
PY
task() { echo "a phone gate task" | $A task new --agent ph --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
rpc() { runuser -u ag-ph -- python3 $G/line.py /run/agentbox-gate/t/$1/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}"; }
ask() { rpc "$@" > $G/ask; cat $G/ask >&2; grep -qF '"code":"NEEDS_SIGNATURE"' $G/ask && sed -n 's/.*"id":"\(pnd_[0-9A-Z]*\)".*/\1/p' $G/ask | head -n 1; }
