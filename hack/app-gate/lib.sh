#!/bin/sh
# The box half of hack/app-gate.sh: helpers it sources, as root on the VM, before each of its calls. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
M=/var/lib/agentbox B=/var/lib/agentbox/current/bin/agentbox DB=/var/lib/agentbox/rootd.db AU=/var/lib/agentbox/audit
WS=/var/lib/agentbox/data/workspaces CAS=/var/lib/agentbox/cas BL=/var/lib/agentbox/control/apps/bases.list
BD=/var/lib/agentbox/data/images/bases G=/run/ag RS=/run/systemd/system
CM=/var/lib/agentbox/.app-gate-crashed # the crash hook's marker, CM-<point>: rootd can write only under ReadWritePaths
# the planted base system.info lists: no build runs before #748, so its archive is never read
BASE=registry.gate.test/app/base@sha256:$(printf gatebase | sha256sum | cut -c1-64) CFG=sha256:$(printf gatecfg | sha256sum | cut -c1-64)
mkdir -p $G
# while the disk is busy, journald can be a second behind: this first waits until it has all that was logged (#878)
journalctl() { command journalctl --sync; command journalctl "$@"; }
# sq SQL ARGS...: the first column of the first row of rootd.db, read-only
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None or r[0] is None else r[0])' $DB "$@"; }
# bnd ID KEY: the bound KEY of row ID's P, as JSON
bnd() { sq "select json_extract(op, '\$.bound.' || ?) from pending where id=?" "$2" "$1"; }
rows() { sq 'select count(*) from pending'; }
# stored: what cas/ holds, ctx/ and .stage/, one path a line, sorted; nonew BEFORE: nothing stored now that BEFORE, an
# earlier stored, lacks (the store's collect may have taken some since); held: the store's refs and reservations
stored() { find $CAS/ctx $CAS/.stage -mindepth 1 -maxdepth 1 | LC_ALL=C sort; }
nonew() { ! stored | LC_ALL=C comm -13 "$1" - | grep .; }
# collected: the store holds no object, once its collect has taken every one no holder keeps, within 90 s
collected() { i=0; until [ "$(sq 'select count(*) from cas')" = 0 ]; do i=$((i+1)); [ $i -lt 90 ] || return 1; sleep 1; done; }
held() { sq 'select (select count(*) from cas_refs) + (select count(*) from cas_reservations)'; }
# line.py SOCK LINE: LINE on one connection to SOCK; the reply line, after the ms it took
cat > $G/line.py <<'PY'
import socket, sys, time
c = socket.socket(socket.AF_UNIX)
c.settimeout(120)
c.connect(sys.argv[1])
t = time.monotonic()
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()))
PY
# fake LINE: a fake agentboxd, a line client as uid agentbox on rootd.sock, which only agentboxd speaks (§2.1)
fake() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-rootd/rootd.sock "$1"; }
# epochs TASK: TASK's taint epochs as agentboxd's Cedar context reads them, for the cedar object a fake task.op carries
epochs() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-audit/agentboxd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" |
  python3 -c 'import json, sys; v = json.loads(sys.stdin.read().split(" ", 1)[1])["view"]; print(json.dumps({s["subject"]: s["epoch"] for s in v["subjects"]}, separators=(",", ":")))'; }
pd() { $B policy check | sed -n 's/.*"policyDigest":"\([0-9a-f]\{64\}\)".*/\1/p'; }
# tnew AGENT: a new task of AGENT's, which rootd starts with no launch: its id
tnew() { echo "an app gate task" | $B task new --agent "$1" --cli sh --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# op AGENT TASK NAME ARGS [OUT] [ask]: a fake agentboxd's task.op, with Cedar's Run under rootd's own set (a claim of Run),
# or with ask its ask for review, on the task's epochs; the reply line in OUT (default $G/rep)
op() { o=${5:-$G/rep}; fake "{\"op\":\"task.op\",\"name\":\"$3\",\"task\":\"$2\",\"agent\":\"$1\",\"args\":$4,\"cedar\":{\"outcome\":\"${6:-run}\",\"cause\":\"${6:+review}\",\"denial\":null,\"policyDigest\":\"$(pd)\",\"taintEpochs\":$(epochs "$2")}}" > "$o"; cat "$o"; }
# deploy AGENT APP CTX [OUT]: a fresh task of AGENT's deploys APP from CTX, claimed Run
deploy() { t=$(tnew "$1") && op "$1" "$t" app.deploy "{\"app\":\"$2\",\"context\":\"$3\"}" "${4:-$G/rep}"; }
# den FILE KEY: the denial's KEY in a reply; code, what, ptr and pnd the parts the checks read
den() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().split(" ",1)[1]); d=r.get("denial") or {}; v=d.get(sys.argv[2]) if sys.argv[2]!="pointer" else (d.get("subject") or {}).get("pointer"); print("" if v is None else v)' "$1" "$2"; }
code() { den "$1" code; }
what() { den "$1" what; }
ptr() { den "$1" pointer; }
pnd() { [ "$(code "$1")" = NEEDS_SIGNATURE ] && den "$1" id; }
# crowded FILE: the refusal in FILE is for want of room in the store: its DENY record says so, which comes after the reply
crowded() { i=0; until cat $AU/seg-*.jsonl | grep '"type":"DENY"' | grep -F "\"id\":\"$(den "$1" id)\"" | grep -q ' leave no room for '; do i=$((i+1)); [ $i -lt 60 ] || return 1; sleep 1; done; }
# deny ID: a human denies the ask, which frees its agent's one CAS-binding slot (§5.2)
deny() { $B pending deny --id "$1" >/dev/null; }
# ctx AGENT NAME [FILE=TEXT...]: AGENT's context NAME in its workspace, its own files: the manifest, a Containerfile
# FROM the planted base, and run; each FILE=TEXT replaces or adds one, an empty TEXT leaves it out
ctx() { a=$1 d=$WS/$1/$2; shift 2; rm -rf "$d" && mkdir -p "$d" &&
  printf '{"v":1,"port":8000,"exposure":"none","egress":[]}' > "$d/agentbox-app.json" &&
  printf 'FROM %s\nCOPY . /app\nCMD ["/app/run"]\n' "$BASE" > "$d/Containerfile" && printf '#!/bin/sh\n' > "$d/run" && chmod 0755 "$d/run" &&
  for kv; do f=${kv%%=*}; mkdir -p "$(dirname "$d/$f")"; if [ -z "${kv#*=}" ]; then rm -f "$d/$f"; else printf '%s' "${kv#*=}" > "$d/$f"; fi; done &&
  chown -R "ag-$a" "$d"; }
# plant: the base in bases.list, sorted, with an archive and its config digest beside it, as a pull leaves them
plant() { mkdir -p $BD && printf x > "$BD/${BASE##*:}.tar" && printf '%s\n' "$CFG" > "$BD/${BASE##*:}.config" &&
  { cat $BL; echo "$BASE"; } | LC_ALL=C sort -u > $BL.new && mv $BL.new $BL; }
# alerts REASON: the ALERT records of REASON in the audit chain
alerts() { cat $AU/seg-*.jsonl | grep -c "\"type\":\"ALERT\".*\"reason\":\"$1\"" || :; }
# recs ID TYPE: how many of the chain's records for op ID are of TYPE
recs() { cat $AU/seg-*.jsonl | grep "\"opId\":\"$1\"" | grep -c "\"type\":\"$2\"" || :; }
# budget KEY=VALUE...: budgets.toml with just those keys, through budget.set
budget() { for kv; do echo "${kv%%=*} = ${kv#*=}"; done | $B budget set >/dev/null; }

# --- the build and recover stages (#748) ---
# h ID: row ID's H, which approver #1 signs on the Mac; st ID: its state; rsn ID: its reason
h() { sq 'select h from pending where id=?' "$1"; }
st() { sq 'select state from pending where id=?' "$1"; }
rsn() { sq "select coalesce(reason,'') from pending where id=?" "$1"; }
# waitst ID STATE SECS: row ID reaches STATE within SECS seconds
waitst() { i=0; until [ "$(st "$1")" = "$2" ]; do i=$((i+1)); [ $i -lt "$3" ] || { echo "row $1 is $(st "$1") $(rsn "$1") after $3 s"; return 1; }; sleep 1; done; }
# final ID SECS: row ID leaves pending, approved and executing within SECS seconds; its state
final() { i=0; while case $(st "$1") in pending|approved|executing) true ;; *) false ;; esac; do i=$((i+1)); [ $i -lt "$2" ] || break; sleep 1; done; st "$1"; }
# rbase: the release's own base, which rootd pulls at its start (the internet), once system.info lists it ready
rbase() { $B app base list | python3 -c 'import json,sys; b=[x["ref"] for x in json.load(sys.stdin)["bases"] if x["state"]=="ready" and x["ref"].startswith("docker.io/library/ubuntu:")]; print(b[0] if b else "")'; }
# bctx AGENT NAME [FILE=TEXT...]: a build context: the manifest, a Containerfile FROM the release's base that copies the
# context and prints its marker, run, which serves the probe once a deploy starts it, marker (one) and the probe; each
# FILE=TEXT replaces or adds one, empty removes it
bctx() { a=$1 d=$WS/$1/$2; shift 2; rm -rf "$d" && mkdir -p "$d" &&
  printf '{"v":1,"port":8000,"exposure":"none","egress":[]}' > "$d/agentbox-app.json" &&
  printf 'FROM %s\nCOPY . /app\nRUN cat /app/marker && echo\nCMD ["/app/run"]\n' "$(cat $G/rbase)" > "$d/Containerfile" &&
  printf '#!/bin/sh\nexec /app/probe serve 8000 /srv/none\n' > "$d/run" && chmod 0755 "$d/run" && printf 'one\n' > "$d/marker" && cp $G/probe "$d/probe" && chmod 0755 "$d/probe" &&
  for kv; do f=${kv%%=*}; mkdir -p "$(dirname "$d/$f")"; if [ -z "${kv#*=}" ]; then rm -f "$d/$f"; else printf '%s' "${kv#*=}" > "$d/$f"; fi; done &&
  chown -R "ag-$a" "$d"; }
# cf LINES...: a Containerfile FROM the release's base, one instruction an argument
cf() { printf 'FROM %s\n' "$(cat $G/rbase)"; printf '%s\n' "$@"; }
# app AGENT NAME COL: COL of AGENT's live app NAME; ad AGENT NAME: its data/images dir
app() { sq "select $3 from apps where owner=? and name=? and state!='retired'" "$1" "$2"; }
ad() { echo "$M/data/images/app-$(app "$1" "$2" m)"; }
# images AGENT NAME: the image ids in the app's own podman, through its user manager, sorted
images() { systemd-run --user -M "app-$(app "$1" "$2" m)@" --pipe --wait --quiet --collect podman images -q --no-trunc 2>/dev/null | sed 's/^sha256://' | sort; }
# built ID: how many builds rootd started for row ID, in this boot's journal (build.go logs each unit it starts)
built() { journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -c "pending $1: app-[0-9]* builds cas/ctx/[0-9a-f]* in unit agentbox-build-$1\$" || :; }
# okdigest FILE: a reply's result digest, ok true only
okdigest() { python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().split(" ",1)[1]); print((r.get("result") or {}).get("digest","") if r.get("ok") is True else "")' "$1"; }
# denied ID WHAT CODE: the chain holds a DENY by floor of app.deploy, EFFECT_FAILED WHAT ("" for none), for row ID's task,
# whose detail names CODE, and agentbox audit denial shows it to the human
denied() { t=$(sq 'select task from pending where id=?' "$1"); i=$(cat $AU/seg-*.jsonl | python3 -c 'import json,sys
for l in sys.stdin:
    r=json.loads(l); b=r.get("body") or {}
    if r.get("type")=="DENY" and b.get("op")=="app.deploy" and b.get("task")==sys.argv[1] and b.get("code")=="EFFECT_FAILED" and b.get("what","")==sys.argv[2] and b.get("detail","").startswith(sys.argv[3]+":"):
        print(b["id"])' "$t" "$2" "$3" | tail -1) && [ -n "$i" ] && $B audit denial "$i" | tee /dev/stderr | grep -qF -e "detail=\"$3:" -e "detail=$3:"; }

# --- the runtime, ingress, full and reboot stages ---
# actl AGENT NAME ARGS...: systemctl in the app's user manager
actl() { _m=$(app "$1" "$2" m); shift 2; systemctl --user -M "app-$_m@" "$@"; }
# aport AGENT NAME: the app's ingress port, 45000+M; auid: its uid, 71000+M
aport() { echo $((45000 + $(app "$1" "$2" m))); }
auid() { echo $((71000 + $(app "$1" "$2" m))); }
# units AGENT NAME: the ActiveState of the app's pod, app and shim units, on one line, one space apart (systemctl show
# puts a blank line between units); down: none of them is up or on its way up (a stopped app's may read failed: its
# process ended on the stop's SIGTERM with its own status)
units() { _m=$(app "$1" "$2" m); actl "$1" "$2" show -p ActiveState --value "app-$_m-pod.service" "app-$_m-app.service" "app-$_m-shim.service" | tr -s '\n' ' '; }
down() { _u=$(units "$1" "$2") && echo "units: $_u" && ! echo "$_u" | grep -Eqw 'active|activating|deactivating|reloading|refreshing'; }
# alog AGENT NAME: the text of the app's log, logs/app.log, each k8s-file record's time, stream and tag cut
alog() { sed 's/^[^ ]* [^ ]* [^ ]* //' "$(ad "$1" "$2")/logs/app.log"; }
# pctx AGENT APP [EGRESS]: a context for app APP whose command is the probe's serve on port 8000, its data /srv/APP/data,
# and whose manifest's egress list is [EGRESS], empty by default
pctx() { bctx "$1" "$2" "Containerfile=$(cf 'COPY . /app' "CMD [\"/app/probe\",\"serve\",\"8000\",\"/srv/$2/data\"]")" \
  "agentbox-app.json={\"v\":1,\"port\":8000,\"exposure\":\"none\",\"egress\":[${3:-}]}"; }
# get URL [USER]: curl's body of URL within 10 s, as USER if given; curl's exit status on a failure
get() { if [ -n "${2:-}" ]; then runuser -u "$2" -- curl -sS --max-time 10 "$1"; else curl -sS --max-time 10 "$1"; fi; }
# taint TASK: the task tainted, as agentboxd's taint_self records it
taint() { runuser -u agentbox -- $B audit send --timeout 20s --socket /run/agentbox-audit/agentboxd.sock "{\"type\":\"TAINT\",\"subject\":\"task:$1\",\"source\":\"gate\"}" >/dev/null; }
# rejects: the packets the firewall's reset of a new connection to a 127.0.0.1 service port counted (as fw-gate.sh reads it)
rejects() { nft list chain inet agentbox output | grep -F 'ip daddr 127.0.0.1' | grep -F 'reject with tcp reset' | grep -o 'packets [0-9]*' | awk '{print $2}'; }
# usage: 2/0's referenced bytes and its limit, raw
usage() { btrfs qgroup show --raw -re $M | awk '$1 == "2/0" {print $2, $4}'; }

# --- the egress and boot stages (#750) ---
# W holds what the gate copies in for them, across a reboot: gate-dns, the fake registry's CA and env (TOKEN, RP). PUB
# is the public address gate-dns gives reg.gate.test, and the names no app may reach too, so a leak would reach the
# registry.
W=/var/tmp/app-gate PUB=192.88.96.50 E=$M/control/egress
# enet: for this boot only, resolved asks gate-dns, and a NAT table sends PUB:443 on to the registry at 10.0.2.2:RP,
# which an approved tuple lets agentbox-proxy reach (nft NAT runs before the agentbox output chain, as in proxy-gate.sh)
enet() { . $W/env; pu=$(id -u agentbox-proxy) && mkdir -p /run/systemd/resolved.conf.d &&
  printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-app-gate.conf &&
  systemd-run -q --unit=ag-dns $W/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a reg.gate.test=$PUB -a other.gate.test=$PUB \
    -a common.gate.test=$PUB -a owner.gate.test=$PUB && systemctl restart systemd-resolved.service || return 1
  i=0; until resolvectl query -4 reg.gate.test 2>/dev/null | grep -qF $PUB; do i=$((i+1)); [ $i -lt 50 ] || return 1; sleep 0.2; done
  python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute("insert or ignore into set_elements values (\"allow_private4\", ?, NULL)", (sys.argv[2],)); c.commit()' \
    $DB "$pu . 10.0.2.2 . $RP" && $B egress refill >/dev/null && nft list set inet agentbox allow_private4 | grep -qF "10.0.2.2 . $RP" &&
    printf 'table ip appgate {\n chain out { type nat hook output priority dstnat; policy accept; ip daddr %s tcp dport 443 dnat to 10.0.2.2:%s; }\n}\n' $PUB "$RP" | nft -f -; }
# listed LIST ENTRY: ENTRY is on control/egress/LIST.list, written as root with a rename
listed() { grep -qxF "$2" $E/$1.list 2>/dev/null || { install -d -m 0755 $E && { cat $E/$1.list 2>/dev/null; echo "$2"; } > $E/.ag-list && chmod 0644 $E/.ag-list && mv $E/.ag-list $E/$1.list; }; }
# rlog: the registry's log, read as root straight from 10.0.2.2; rmark: its length; rsince MARK KIND: its lines of
# KIND past MARK: conn (a TLS hello), req or closed
rlog() { . $W/env; curl -sS --max-time 20 --cacert $W/ca.pem --resolve "ctl.reg.gate.test:$RP:10.0.2.2" "https://ctl.reg.gate.test:$RP/_log/$TOKEN"; }
rmark() { rlog | wc -l; }
rsince() { rlog | tail -n +$(($1 + 1)) | grep " $2 " || :; }
# fetch AGENT NAME PATH: the app's own GET of the registry's PATH through its proxy; hello: it gets /hello
fetch() { curl -sS --max-time 90 "http://127.0.0.1:$(aport "$1" "$2")/fetch?p=$3"; }
hello() { fetch "$1" "$2" /hello > $G/hello; cat $G/hello; [ "$(cat $G/hello)" = "$(printf '200 OK\nhello from the fake registry\n<nil>')" ]; }
# raw AGENT NAME HEAD: the reply to HEAD, a printf format, on the app's egress listener, as it came
raw() { printf "$3" | curl -sS --max-time 60 --data-binary @- "http://127.0.0.1:$(aport "$1" "$2")/raw"; }
# con AGENT NAME TARGET: the app's CONNECT to TARGET: the reply's status, and a refusal's code, what and next, its id in
# $G/con.id; what is no HTTP reply as it is
con() { raw "$1" "$2" "CONNECT $3 HTTP/1.1\r\nHost: $3\r\n\r\n" > $G/con && python3 - $G/con $G/con.id <<'PY'
import json, sys
b = open(sys.argv[1], "rb").read()
head, _, body = b.partition(b"\r\n\r\n")
d = json.loads(body)["agentbox"] if body else {}
open(sys.argv[2], "w").write(d.get("id", ""))
print(head.split(b" ")[1].decode(), d.get("code", "-"), d.get("what", "-"), d.get("next", "-")) if head.startswith(b"HTTP/1.1 ") else print(b.decode().strip())
PY
}
# arec TYPE M: the bodies of agentbox-proxy's TYPE records for app M in the chain, one a line, keys sorted
arec() { cat $AU/seg-*.jsonl | python3 -c 'import json, sys
for l in sys.stdin:
    r = json.loads(l); b = r.get("body") or {}
    if r.get("type") == sys.argv[1] and r.get("producer") == "proxy" and b.get("app") == int(sys.argv[2]):
        print(json.dumps(b, sort_keys=True))' "$1" "$2"; }
# knock UID GID SOCK: what a process of UID and GID gets from SOCK for a CONNECT the app itself may make: the reply's
# first line, closed for an end with no reply, or the errno of its connect
knock() { setpriv --reuid="$1" --regid="$2" --clear-groups python3 -c 'import errno, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20)
try:
    s.connect(sys.argv[1])
    s.sendall(b"CONNECT reg.gate.test:443 HTTP/1.1\r\nHost: reg.gate.test:443\r\n\r\n")
    print(s.recv(4096).split(b"\r\n")[0].decode() or "closed")
except ConnectionError: print("closed")
except OSError as e: print(errno.errorcode.get(e.errno, e))' "$3"; }
# svcp LINE [USER]: LINE on svc-proxy.sock as USER, root by default; the reply, or nothing for a close
svcp() { runuser -u "${2:-root}" -- python3 $G/line.py /run/agentbox-rootd/svc-proxy.sock "$1" | cut -d' ' -f2-; }
# state0: what an app's /_cache/ request must leave as it was: the module cache's store, taint.db's rows and the number of
# records agentbox-proxy has in the chain
state0() { find $M/data/cache -printf '%p %s %T@ %C@\n' | LC_ALL=C sort; python3 -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
for t in ("taint", "writers", "task_subjects"):
    for r in sorted(map(str, c.execute("select * from " + t))): print(t, r)' $AU/taint.db; cat $AU/seg-*.jsonl | grep -c '"producer":"proxy"' || :; }
# sock AGENT NAME: the app's egress.sock on the host; elist: the entries of its list
sock() { echo "/run/agentbox-apps/$(app "$1" "$2" m)/egress/egress.sock"; }
elist() { grep -v '^#' "$E/app-$(app "$1" "$2" m).list"; }
# pdown: agentbox-proxy is down and can't start, though user@ wants it; pup: it may start again, and does
pdown() { for x in agentbox-proxy.service agentbox-proxy-svc.socket; do mkdir -p $RS/$x.d && printf '[Unit]\nConditionPathExists=/nonexistent\n' > $RS/$x.d/60-app-gate.conf || return 1; done
  systemctl daemon-reload && systemctl stop agentbox-proxy.service agentbox-proxy-svc.socket; }
pup() { rm -f $RS/agentbox-proxy.service.d/60-app-gate.conf $RS/agentbox-proxy-svc.socket.d/60-app-gate.conf && systemctl daemon-reload && systemctl start agentbox-proxy-svc.socket agentbox-proxy.service; }
# --- the exposure stage (#749), which sources hack/phone-gate/lib.sh first ---
# ectx AGENT APP NAME EXPOSURE [MARKER]: context NAME for app APP, whose command is pctx's, with EXPOSURE in its manifest;
# another MARKER makes another context
ectx() { bctx "$1" "$3" "agentbox-app.json={\"v\":1,\"port\":8000,\"exposure\":\"$4\",\"egress\":[]}" "marker=${5:-one}" \
  "Containerfile=$(cf 'COPY . /app' "CMD [\"/app/probe\",\"serve\",\"8000\",\"/srv/$2/data\"]")"; }
# srows: app_serve's rows, "<m> <kind> <service> live|removed", in order, "; " between them
srows() { sq "select group_concat(m || ' ' || kind || ' ' || coalesce(service, '-') || iif(removed_at is null, ' live', ' removed'), '; ') from (select * from app_serve order by rowid)"; }
# psetup: phone setup, its output less the token and the topic
psetup() { $B phone setup > $G/ps.out 2>&1; r=$?; grep -Ev '^(token|topic):|tk_|agentbox-alerts-' $G/ps.out; rm -f $G/ps.out; return $r; }
# samejson A B: the two files hold the same JSON, whatever the order of its keys
samejson() { python3 -c 'import json, sys; a, b = (json.load(open(f)) for f in sys.argv[1:]); print(a, b) if a != b else None; raise SystemExit(a != b)' "$1" "$2"; }
# answers URL: the app's probe answers URL through the stand-in front within 120 s
answers() { i=0; until [ "$(front "$1")" = "probe ok" ]; do i=$((i+1)); [ $i -lt 120 ] || { echo "$1: no answer"; return 1; }; sleep 1; done; }
# nameless FILE M: a reply in FILE, which an agent got, names no port, URL, Service or number of app M
nameless() { ! grep -E "(^|[^0-9])($((10000 + $2))|$((45000 + $2)))([^0-9]|\$)|ts\.net|svc:|app-$2([^0-9]|\$)" "$1"; }
# pwrite NAME TEXT: a tainted task of ra's asks for a file.write of TEXT in web's /srv, which a phone may approve; its id in
# $G/NAME.id
pwrite() { t=$(tnew ra) && taint "$t" && op ra "$t" file.write "{\"path\":\"/srv/web/$1\",\"content\":\"$2\"}" && id=$(pnd $G/rep) && [ -n "$id" ] && [ "$(den $G/rep channel)" = cli_or_phone ] && echo "$id" > "$G/$1.id"; }

# --- the lifecycle stage (#752), which sources hack/phone-gate/lib.sh first ---
# lctx NAME MARKER: context NAME for ra's app shop, on the tailnet: its build prints MARKER, and its command prints it to
# the app's log, then serves the probe with its data in /srv/shop/data
lctx() { bctx ra "$1" 'agentbox-app.json={"v":1,"port":8000,"exposure":"tailnet","egress":[]}' "marker=$2" \
  "run=$(printf '#!/bin/sh\necho "marker $(cat /app/marker)"\nexec /app/probe serve 8000 /srv/shop/data\n')"; }
# shopat: shop's address on the tailnet
shopat() { echo "https://$BOX:$((10000 + $(app ra shop m)))"; }
# runs NAME MARKER: shop answers on the tailnet, and runs the image of $G/NAME.img: by its row, by podman, and by the
# marker its command printed last
runs() { answers "$(shopat)/" && _m=$(app ra shop m) _i=$(cat "$G/$1.img") &&
  _c=$(systemd-run --user -M "app-$_m@" --pipe --wait --quiet --collect podman inspect --format '{{.Image}}' "app-$_m-app") && _l=$(alog ra shop | grep '^marker ' | tail -1) &&
  echo "app-$_m: $(app ra shop state), row $(app ra shop image_digest), container $_c, $_l" &&
  [ "$(app ra shop state) $(app ra shop image_digest) $_c $_l" = "running $_i $_i marker $2" ]; }
# taintof TASK: whether auditd says that TASK, or a subject it carries, is tainted: True or False
taintof() { runuser -u agentbox -- python3 $G/line.py /run/agentbox-audit/agentboxd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" |
  python3 -c 'import json, sys; print(any(s["tainted"] for s in json.loads(sys.stdin.read().split(" ", 1)[1])["view"]["subjects"]))'; }
# loglines FILE: the lines of the app.logs reply in FILE, one a line; nothing for a refusal
loglines() { python3 -c 'import json, sys; r = json.loads(open(sys.argv[1]).read().split(" ", 1)[1]); print("\n".join(r["result"]["log"]) if r["ok"] is True else "")' "$1"; }
# crashat POINT NAME: rootd, restarted, dies at POINT once and leaves $CM-NAME; crashed NAME: it did, within 120 s; nocut
# NAME: rootd runs without the hook again
crashat() { printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=%s:%s\n' "$1" "$CM-$2" > $RS/agentbox-rootd.service.d/70-app-cut.conf && rm -f "$CM-$2" && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service; }
crashed() { i=0; until [ -e "$CM-$1" ]; do i=$((i+1)); [ $i -lt 120 ] || return 1; sleep 1; done; }
nocut() { rm -f $RS/agentbox-rootd.service.d/70-app-cut.conf "$CM-$1"; systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service; }
# gone M: what a removal leaves of app M is its retired row and its two archives, with the build's log in one. It prints
# the first thing that isn't so
gone() { for x in "[ \"\$(sq 'select state from apps where m=?' $1)\" = retired ]" "[ \"\$(sq 'select count(*) from app_teardown')\" = 0 ]" \
  "[ \"\$(sq \"select count(*) from cas_refs where holder in ('app:$1', 'app:$1:prev')\")\" = 0 ]" \
  "[ \"\$(sq \"select count(*) from set_elements where set_name='port_allow' and element like '% . $((45000 + $1))'\")\" = 0 ]" \
  "! nft list set inet agentbox port_allow | grep -qw $((45000 + $1))" "[ -z \"\$(ss -Hltn 'sport = :$((45000 + $1))')\" ]" '$B fwcheck' \
  "! systemctl is-active -q agentbox-ingress@$1.socket agentbox-ingress@$1.service" "! getent passwd app-$1" "! pgrep -U $((71000 + $1))" "[ ! -e /run/agentbox-apps/$1 ]" \
  "! grep -q ':$((10000 + $1))\"' \$TS/serve.json" "[ ! -e /srv/app-$1 ] && [ -d /srv/.archive/app-$1 ]" "[ ! -e \$M/data/images/app-$1 ] && [ -s \$M/data/archive/app-$1/images/logs/build.log ]"; do
  eval "$x" || { echo "app-$1 is not gone: $x"; return 1; }; done; }

# --- the limit stage (#926) ---
# gctx APP [FILE=TEXT...]: a context for rl's app APP: the probe, and a process that takes as many MiB as /srv/APP/grow
# says once it is there; each FILE=TEXT as bctx takes it
gctx() { _a=$1; shift; bctx rl "$_a" "run=$(printf '#!/bin/sh\n{ until [ -s /srv/%s/grow ]; do sleep 1; done; exec perl -e \047push @a, "x" x (1 << 20) . $_ for 1 .. <>; sleep\047 /srv/%s/grow; } &\nexec /app/probe serve 8000 /srv/none\n' "$_a" "$_a")" "$@"; }
# lapps: the names of rl's live apps, on one line; lserve: within 30 s each of them runs and answers; lpids: each with its
# probe's pid, one a line
lapps() { sq "select group_concat(name, ' ') from apps where owner='rl' and state!='retired'"; }
lserve() { for a in $(lapps); do i=0; until [ "$(app rl "$a" state)" = running ] && get "http://127.0.0.1:$(aport rl "$a")/" | grep -qx 'probe ok'; do
  i=$((i+1)); [ $i -lt "${1:-30}" ] || { echo "$a: row $(app rl "$a" state), units $(units rl "$a")"; return 1; }; sleep 1; done; done; }
lpids() { for a in $(lapps); do echo "$a $(pgrep -u "$(auid rl "$a")" -f '^/app/probe serve' | xargs)"; done; }
# parts FILE: FILE of every app's slice, its cgroup, "<uid> <line>" a line; room APP: the MiB its part has left, as rootd
# counts them (appMem)
parts() { for d in /sys/fs/cgroup/user.slice/user-71[0-9][0-9][0-9].slice; do u=${d##*-}; sed "s/^/${u%.slice} /" "$d/$1"; done; }
room() { _u=$(auid rl "$1") && { echo "max $(cat "/sys/fs/cgroup/user.slice/user-$_u.slice/memory.max")"; cat "/sys/fs/cgroup/user.slice/user-$_u.slice/memory.stat"; } |
  awk '{v[$1] = $2} END {print int((v["max"] - v["anon"] - v["shmem"] - v["sock"] - v["kernel"] + v["slab_reclaimable"]) / 1048576)}'; }
# podmanout: the page cache has podman's program, and counts it in no app's part (rootd's ownPodman). It prints the KiB that
# count in each cgroup: /proc/kpagecgroup has the inode of each page's
podmanout() { python3 - <<'EOF'
import ctypes, mmap, os, struct, sys
f = open("/usr/bin/podman", "rb"); n = os.fstat(f.fileno()).st_size; P = mmap.PAGESIZE; m = mmap.mmap(f.fileno(), n, mmap.MAP_PRIVATE)
a = ctypes.addressof(ctypes.c_char.from_buffer(m)); cached = (ctypes.c_ubyte * (n // P + 1))()
if ctypes.CDLL(None).mincore(ctypes.c_void_p(a), ctypes.c_size_t(n), cached): sys.exit("mincore failed")
pagemap, kpagecgroup = (os.open("/proc/" + x, os.O_RDONLY) for x in ("self/pagemap", "kpagecgroup"))
u64 = lambda fd, i: struct.unpack("Q", os.pread(fd, 8, i * 8))[0]
cgroup = {os.stat(d).st_ino: d for d, _, _ in os.walk("/sys/fs/cgroup")}; kib = {}
for i in range(0, n, P):
    if cached[i // P] & 1:
        m[i] # maps the page, so that pagemap has it
        c = cgroup.get(u64(kpagecgroup, u64(pagemap, (a + i) // P) & (1 << 55) - 1), "?"); kib[c] = kib.get(c, 0) + P // 1024
print(kib)
sys.exit(sum(kib.values()) < 30000 or sum(k for c, k in kib.items() if "/user-71" in c) > 1000)
EOF
}
# partfull ID: row ID failed because the kernel ended its podman call: EFFECT_FAILED{memory}, and why in rootd's journal, the
# line's first words in $G/why
partfull() { echo "row $1: $(st "$1") $(rsn "$1")"; journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -F "pending $1: app.deploy: " | tee /dev/stderr |
  grep -E "the kernel ended it, as the app's part of RAM is full \([0-9]+ MiB\)" | sed -n 's/.* app\.deploy: \([^:]*\):.*/\1/p' > $G/why && [ -s $G/why ] && [ "$(st "$1") $(rsn "$1")" = "failed EFFECT_FAILED:memory" ]; }
