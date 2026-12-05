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
# tsed FILE CODE: python CODE edits the stand-in's FILE as m; B is the box's tailnet name
tsed() { python3 -c 'import json,os,sys; f=sys.argv[1]; m=json.load(open(f)); B=os.environ["BOX"]; exec(sys.argv[2]); json.dump(m, open(f, "w"), indent=2)' "$TS/$1" "$2"; }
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
