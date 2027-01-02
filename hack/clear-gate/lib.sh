#!/bin/sh
# The box half of hack/clear-gate.sh: helpers it sources, as root on the VM, before each of its calls. The pending gate's
# come first (a push to GitHub, the crash points), then the workspace gate's, which win where both have one. Test VMs only.
# shellcheck disable=SC2034 # the gate's calls read these
. /run/pg/lib.sh
. /run/wg/lib.sh
RV=/var/tmp/clear-gate-page REG=reg.gate.test REG4=192.88.96.50
cd / # runuser keeps the working dir, and no agent can enter the admin's home
# within SECONDS CMD...: until CMD is true, at most SECONDS
within() { left=$(($1 * 5)); shift; until "$@"; do left=$((left-1)); [ $left -gt 0 ] || return 1; sleep 0.2; done; }
# renew NAME [OPTION...]: a new agent NAME, in place of one that an earlier run left
renew() {
  { ! $B agent list | grep -q "\"name\":\"$1\",\"active\":true" || $B agent remove --name "$1" >/dev/null; } && $B agent add --name "$@" >/dev/null &&
    [ "$(taint "$(wsub "$1")")" = 0 ] && { [ ! -e /run/gc/ca.pem ] || trusts "$1"; }
}
# dirty AGENT NAME TEXT: a task of AGENT taints itself, and so the workspace, writes TEXT to the file NAME there, and ends
dirty() { t=$(tnew "$1") && [ -n "$t" ] && taintself "$1" "$t" && put "$1" "$2" "$3" && tdone "$1" "$t" && [ "$(taint "$(wsub "$1")")" = 1 ]; }
# live AGENT TASK: TASK of AGENT has not ended, and its gate answers; over TASK: it has ended
live() { [ "$(sq 'select ended_at is null from task_registry where task=?' "$2")" = 1 ] && rpc "$1" "$2" ask.status '{}' | grep -qF '"result":'; }
over() { [ "$(sq 'select ended_at is null from task_registry where task=?' "$1")" = 0 ]; }

# review AGENT|SUBJECT [OPTION]: the admin's agentbox taint review. Its pages go to $RV, with the rows of a long line joined
# again. Prints a line for each clear that is pending then, in the order of the pages: its id, and what the laptop asks for,
# yes or the number of high-risk items, with a comma and the number of those that don't match, if there are any
review() {
  s=$(date +%s); runuser -u boxadmin -- $B taint review "$@" </dev/null > $RV.raw 2> $RV.err; r=$?
  echo $(( $(date +%s) - s )) > $RV.seconds
  awk '/^  \| / {printf "%s", substr($0, 5); next} {if (NR > 1) print ""; printf "%s", $0} END {print ""}' $RV.raw > $RV; rm $RV.raw
  { cat $RV.err; head -c 4000 $RV; echo; echo "... taint review: exit $r after $(cat $RV.seconds) s, a page of $(stat -c %s $RV) bytes that ends with"; tail -n 6 $RV; } >&2
  sed -n 's/^pending \(pnd_[0-9A-Z]*\), expires .*/\1/p' $RV > $RV.ids
  [ ! -s $RV.ids ] || sed -nE "s/^changed control paths: [0-9]+; high-risk items: ([0-9]+)(, ([0-9]+) of them do(es)?n't match what (they|it) should be)?; .*/\\1,\\3/p" $RV |
    sed 's/,$//; s/^0$/yes/' | paste -d ' ' $RV.ids -
}
# shown: the subjects of the pages, in their order; reviewed: the snapshot that the page is about; digest: the one that accepts
# its changed control paths; part: its first part, with the heading
shown() { sed -n 's/^\([^ ]*\) is tainted since .*/\1/p' $RV | tr '\n' ' '; }
reviewed() { sed -n 's/^reviewed snapshot \(snap_[0-9A-Z]*\), .*/\1/p' $RV; }
digest() { sed -n 's/^digest: \([0-9a-f]\{64\}\)$/\1/p' $RV; }
part() { awk '/^== / {n++} /^-+$/ {exit} n == 1' $RV; }
# clears AGENT: the taint.clear rows of AGENT, whatever became of them
clears() { sq "select count(*) from pending where agent=? and json_extract(op, '\$.name')='taint.clear'" "$1"; }
# ended ID: how row ID ended, and its INTENT records: "refused BUSY 0"
ended() { echo "$(rowst "$1") $(reason "$1") $(intents "$1")"; }
# baseline WS SNAP: SNAP is the one clean baseline of workspace subject WS
baseline() { [ "$(sq "select group_concat(id) from workspace_snapshots where workspace=? and kind='clean-baseline'" "$1")" = "$2" ]; }
# chain TYPE KEY=TEXT...: the audit chain's records of TYPE whose KEYs have these texts, one line each. It fails if it finds no log
chain() { python3 - "$AU" "$@" <<'PY'
import glob, json, sys
want = [a.split("=", 1) for a in sys.argv[3:]]
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")) or sys.exit("no log in " + sys.argv[1]):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") == sys.argv[2] and all(b.get(k) == v for k, v in want):
            print(r["seq"], json.dumps(b, sort_keys=True))
PY
}
# recorded ID: the audit chain has the record of denial ID
recorded() { grep -h '"type":"DENY"' $AU/seg-*.jsonl | grep -qF "\"id\":\"$1\""; }
# tidy AGENT: AGENT's workspace has no task block, and no copy of a clear beside it
tidy() { b=$(block "$1") && u=$(find "$WS" -maxdepth 1 -name "$1.undo-*") && [ -z "$b$u" ]; }
# tree DIR: the type, size, inode, owner, mode, change time and path of all that is in DIR, if find could read all of it. sub DIR FIELD:
# FIELD of subvolume DIR, "" if btrfs doesn't say. swapped DIR SNAPSHOT OLD: DIR is made of SNAPSHOT, and isn't the subvolume with the id
# OLD, which was there before
tree() { (cd "$1" && l=$(find . -mindepth 1 -printf '%y %s %i %U:%G %m %C@ %P\n') && printf '%s\n' "$l" | sort -k 7); }
sub() { btrfs subvolume show "$1" | sed -n "s/^[[:space:]]*$2:[[:space:]]*//p"; }
swapped() { n=$(sub "$1" 'Subvolume ID') p=$(sub "$1" 'Parent UUID'); echo "before $3, now $n"; [ -n "$3" ] && [ -n "$n" ] && [ "$n" != "$3" ] && [ -n "$p" ] && [ "$p" = "$(sub "$2" UUID)" ]; }

# opens AGENT: a review of AGENT that nobody answers stays open, in the unit wg-open; its snapshot
opens() {
  cat > $G/open.py <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.connect("/run/agentbox-rootd/rootd-admin.sock")
c.sendall(b'{"op":"taint.review","subject":"%s"}\n' % sys.argv[1].encode())
for l in c.makefile("rb"):
    sys.stdout.write(l.decode())
    sys.stdout.flush()
PY
  rm -f $G/open.out; bg open "python3 \$G/open.py $1 > \$G/open.out" && within 60 grep -qF '"end":true' $G/open.out &&
    python3 -c 'import json, sys; print(json.loads(sys.stdin.readline())["head"]["snapshot"])' < $G/open.out
}
# fill AGENT: 300,000 files of 3,000 bytes in 300 packages below node_modules, written as AGENT. Each one holds the words that
# some credentials start with, so the scan has to look closer: all of them take it minutes, and it has 45 s
fill() {
  runuser -u "ag-$1" -- python3 - "$WS/$1/node_modules" <<'PY'
import os, sys
body = (b"npm_ asia hf_ ghp_ gho_ ghu_ ghr_ glpat- xoxb sk_test aiza dop_v1_ -----begin\n" * 40)[:3000]
for p in range(300):
    d = "%s/pack-%03d" % (sys.argv[1], p)
    os.makedirs(d)
    for f in range(1000):
        with open("%s/f%03d.js" % (d, f), "wb") as w:
            w.write(body)
PY
}
# took ID FROM TO: the seconds between the lines of clear ID in rootd's journal that hold the texts FROM and TO
took() {
  journalctl -b -u agentbox-rootd.service -o short-unix --no-pager | awk -v id="pending $1: " -v from="$2" -v to="$3" \
    '!index($0, id) {next} index($0, from) {a = $1} index($0, to) {b = $1} END {if (a && b) printf "%.1f\n", b - a}'
}

# --- attach ---
# session AGENT: the newest attach session of AGENT, from rootd's journal; newer AGENT SESSION: there is one after SESSION
session() { journalctl -b -u agentbox-rootd.service -o cat --no-pager | sed -n "s/.*agent\.attach $1: session \(ses_[0-9A-Z]*\) on .*/\1/p" | tail -n 1; }
newer() { [ "$(session "$1")" != "$2" ]; }
# visit AGENT [FLAG]: an attach, with FLAG, that only exits: it asked for nothing else, and its scan was clean
visit() {
  last=$(session "$1")
  { within 90 newer "$1" "$last"; sleep 3; echo exit; } | timeout 240 $B attach --agent "$1" --cli bash ${2:+"$2"} > $G/at.out 2>&1; r=$?; cat -v $G/at.out
  [ $r = 0 ] && grep -qF 'token scan: clean, tasks may start; session exited 0' $G/at.out
}
# barred AGENT PATH: an attach is refused because the control path PATH changed
barred() { ! timeout 240 $B attach --agent "$1" --cli bash </dev/null > $G/at.out 2>&1 && cat -v $G/at.out && grep 'control paths changed' $G/at.out | grep -qF "\"$2\""; }
# accepted AGENT: the snapshot of the workspace as a person accepted it last, in an attach or with a clear
accepted() { sq 'select snapshot from attach_baseline where agent=?' "$1"; }
# enter AGENT: an attach that stays open, in the unit wg-session, which types what comes into $G/at.in. answers N: it still
# does what is typed: the answer to a sum, which the echo of what is typed doesn't show. leave: it exits
enter() { : > $G/at.in && last=$(session "$1") && bg session "tail -n +1 -f \$G/at.in | \$B attach --agent $1 --cli bash > \$G/at.out 2>&1" && within 90 newer "$1" "$last"; }
answers() { i=0; until grep -qF "sum-$(($1 + 2))" $G/at.out; do [ $((i % 15)) != 0 ] || echo "echo sum-\$(($1+2))" >> $G/at.in; i=$((i+1)); [ $i -lt 450 ] || return 1; sleep 0.2; done; }
leave() { i=0; while systemctl is-active -q wg-session; do echo exit >> $G/at.in; i=$((i+1)); [ $i -lt 90 ] || return 1; sleep 1; done; cat -v $G/at.out; } # tail ends once it writes to an attach that is gone

# --- the GitHub stand-in ---
# pushes AGENT TASK NAME: TASK's push of a new commit to AGENT-origin's branch agent/AGENT/NAME runs with no signature, and
# the stand-in has it
pushes() {
  o=$(gcommit "$1" "$3") && [ -n "$o" ] && ! push "$1" "$2" "refs/heads/agent/$1/$3" "$o" && cat $G/push.out &&
    grep -qF "\"result\":{\"oid\":\"$o\"" $G/push.out && stub state | grep -qE "\"acme/pp refs/heads/agent/$1/$3\": *\"$o\""
}

# unasked AGENT NAME N BRANCH OID POLICY: the Nth answer of the gate in the output of run NAME is a push of OID that ran with no
# signature. Its INTENT names POLICY, the pending id of the push policy, and the stand-in has OID as agent/AGENT/BRANCH.
# asked FILE: why the ask in FILE needs a signature, as a human sees it
unasked() {
  nth "$2" "$3"; cat "$G/$2.$3"
  grep -qF "\"result\":{\"oid\":\"$5\"" "$G/$2.$3" && [ "$(intent "$(opof "$G/$2.$3")" policyId)" = "\"$6\"" ] && stub state | grep -qE "\"acme/pp refs/heads/agent/$1/$4\": *\"$5\""
}
asked() { sq 'select ask_reason from pending where id=?' "$(pnd "$1")"; }

# --- the agents' repos ---
# seed AGENT PROJECT...: a first commit on main of each local repo PROJECT of AGENT, made by root and so with no taint. A repo that
# isn't there comes with its remote AGENT-PROJECT
seed() {
  a=$1; shift
  for p; do
    g=$GIT/$a/$p.git
    [ -d "$g" ] || $B remote set --id "$a-$p" --agent "$a" --project "$p" --url https://github.com/acme/app >&2 || return 1
    o=$(git -c user.name=gate -c user.email=gate@example.invalid --git-dir="$g" commit-tree "$(git --git-dir="$g" mktree </dev/null)" -m base) &&
      git --git-dir="$g" update-ref refs/heads/main "$o" && chown -R agentbox-git:agentbox-git "$g" || return 1
  done
}
# tip AGENT/PROJECT BRANCH: the commit of that branch
tip() { git --git-dir="$GIT/$1.git" rev-parse -q --verify "refs/heads/$2"; }
# grip AGENT PROJECT BRANCH OID: from its end on, agentbox-git holds that branch at OID for root, as it does for rootd while a clear
# of it runs. ungrip: root hangs up. The unit wg-grip
grip() {
  cat > $G/grip.py <<'PY'
import json, os, socket, sys, time
c = socket.socket(socket.AF_UNIX)
c.connect("/run/agentbox-rootd/svc-git.sock")
c.sendall(json.dumps({"call": "ref.hold", "agent": sys.argv[1], "project": sys.argv[2], "ref": "refs/heads/" + sys.argv[3], "oid": sys.argv[4]}).encode() + b"\n")
sys.stdout.write(c.makefile("rb").readline().decode())
sys.stdout.flush()
while not os.path.exists(sys.argv[5]):
    time.sleep(0.05)
PY
  rm -f $G/grip.out $G/grip.end; bg grip "python3 \$G/grip.py $1 $2 $3 $4 \$G/grip.end > \$G/grip.out" && within 60 test -s $G/grip.out && cat $G/grip.out && grep -qF '"ok":true' $G/grip.out
}
ungrip() { touch $G/grip.end && bgdone grip 10; }

# --- a full disk ---
# qg GROUP FIELD: FIELD of the quota group GROUP
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c 'import json,sys; r=[q for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"]==sys.argv[1]]; print(r[0][sys.argv[2]] if r else "absent")' "$1" "$2"; }
# proxytaint: auditd's reply to a TAINT of a workspace that no agent has, from the proxy
proxytaint() { runuser -u agentbox-proxy -- python3 $G/line.py /run/agentbox-audit/proxy.sock '{"type":"TAINT","subject":"workspace:z","source":"p"}'; }
# full: auditd takes an admin's records alone, btrfs gives the data of all agents one byte, and no quota override is on
full() {
  proxytaint | tee $G/full && l=$(qg 2/0 max_referenced) && o=$(cat /sys/fs/btrfs/*-*/quota_override) && echo "2/0 may hold $l bytes, quota_override $o"
  grep -qF DISK_FULL $G/full && [ "$l" = 1 ] && [ "$o" = 0 ]
}
roomy() { proxytaint | grep -qF '"ok":true'; }

# --- depcheck, for deps (#35) ---
# packages: the page's part about them, up to the project's own files
packages() { sed -n '/^== dependency packages: /,/^== files ==$/p' $RV | head -n 80; }
# trusts AGENT: each container of AGENT trusts the CA of the fake proxy.golang.org too, which taskrun asks from inside a task before the
# proxy's cache may serve a module: AGENT's podman mounts the box's own CA bundle, with that one in it, over the image's. The setting is
# AGENT's alone, since the root of an app's ingress shim has no place for such a mount
trusts() {
  confd=$M/control/xdg/$1/config/containers/containers.conf.d
  cat /etc/ssl/certs/ca-certificates.crt /run/gc/ca.pem > /etc/containers/gate-ca.crt && chmod 0644 /etc/containers/gate-ca.crt && mkdir -p "$confd" &&
    printf '[containers]\nvolumes = ["/etc/containers/gate-ca.crt:/etc/ssl/certs/ca-certificates.crt:ro"]\n' > "$confd/50-clear-gate.conf"
}
# flips AGENT MODULE@VERSION: another bit in the middle of the first file of that module's zip in AGENT's cache. A second call puts it back
flips() { python3 - "$M/data/cache/$1/blobs" "$2" <<'PY'
import os, struct, sys, zipfile
for n in os.listdir(sys.argv[1]):
    p = os.path.join(sys.argv[1], n)
    if not zipfile.is_zipfile(p):
        continue
    e = zipfile.ZipFile(p).infolist()[0]
    if e.filename.startswith(sys.argv[2] + "/"):
        with open(p, "r+b") as f:
            f.seek(e.header_offset + 26)
            at = e.header_offset + 30 + sum(struct.unpack("<HH", f.read(4))) + e.compress_size // 2
            f.seek(at)
            b = f.read(1)[0]
            f.seek(at)
            f.write(bytes([b ^ 1]))
        print(n, "has", b ^ 1, "in place of", b, "at", at)
        sys.exit(0)
sys.exit("no zip of " + sys.argv[2])
PY
}
# catches AGENT [ARG]: a review of AGENT in the unit wg-deps, which writes what review prints to $G/deps.rev, and a SIGSTOP for its depcheck,
# the one with ARG, as soon as that runs. The pid is in $G/deps.pid then. depunit: the unit of the depcheck that runs
catches() {
  rm -f $G/deps.rev
  python3 - "${2:-}" > $G/deps.pid <<'PY' &
import os, signal, sys, time
end = time.monotonic() + 600 # what a review gets for its own walk of the trees, which comes before
while time.monotonic() < end:
    for d in filter(str.isdigit, os.listdir("/proc")):
        try:
            c = open("/proc/%s/cmdline" % d, "rb").read()
        except OSError:
            continue
        if c.startswith(b"/agentbox\0depcheck\0") and sys.argv[1].encode() in c:
            os.kill(int(d), signal.SIGSTOP)
            print(d)
            sys.exit(0)
    time.sleep(0.01)  # it takes over a second
sys.exit("no depcheck ran")
PY
  w=$!
  systemctl reset-failed wg-deps 2>/dev/null
  systemd-run -q --unit=wg-deps --collect sh -c ". /run/cg/lib.sh; review $1 > \$G/deps.rev" && wait $w && echo "depcheck is process $(cat $G/deps.pid), in $(depunit)"
}
depunit() { systemctl list-units 'agentbox-depcheck@*.service' --no-legend --plain | cut -d ' ' -f 1 | grep .; }
# probe PID: what process PID may do and what it sees, a line for each. Of its mounts, disks are those of a block device, the closed
# ones have systemd's own directory for that on them, which CAP_DAC_READ_SEARCH can list, and the writable ones take a write
probe() { python3 - "/proc/$1" <<'PY'
import os, sys
p, root = sys.argv[1], sys.argv[1] + "/root"
shut = os.stat("/run/systemd/inaccessible/dir")
closed = lambda at: os.path.samestat(os.lstat(root + at), shut)
st = dict(l.split(":", 1) for l in open(p + "/status"))
print("CapEff %x" % int(st["CapEff"], 16))
print("NoNewPrivs", st["NoNewPrivs"].strip(), "Seccomp", st["Seccomp"].strip())
print("interfaces", *sorted(l.split(":")[0].strip() for l in open(p + "/net/dev").readlines()[2:]))
print("processes", *sorted(filter(str.isdigit, os.listdir(root + "/proc")), key=int))
print("shared memory", "of the host" if os.readlink(p + "/ns/ipc") == os.readlink("/proc/1/ns/ipc") else "of its own")
top = {n for n in os.listdir(root) if not closed("/" + n)}
empty = {n for n in top if os.path.isdir(root + "/" + n) and not os.listdir(root + "/" + n)}
print("root", *sorted(top - empty))
print("empty", *sorted(empty))
mounts = {"disks": set(), "closed": set(), "writable": set()}
for l in open(p + "/mountinfo", newline="\n"):
    f = l.split(" ")
    at = os.fsdecode(f[4].encode().decode("unicode_escape").encode("latin-1"))  # a space in it is \040
    if f[f.index("-") + 2].startswith("/dev/"):
        mounts["disks"].add(at)
    try:
        if closed(at):
            mounts["closed"].add(at)
        elif not os.statvfs(root + at).f_flag & os.ST_RDONLY:
            mounts["writable"].add(at)
    except FileNotFoundError:  # it was mounted below one that is closed now
        pass
for k, v in mounts.items():
    print(k, *sorted(v))
PY
}
# same FILE FILE: both are one file, or one directory
same() { [ "$(stat -Lc %d:%i "$1")" = "$(stat -Lc %d:%i "$2")" ]; }

# --- the box's own task image, for attach sessions, and for the tasks of deps, npm, npm-push, branches and history ---
# built: the box has it. loads AGENT...: waits until each has its copy, which takes one to two minutes after launches or sessions. If one
# gets none, it shows what rootd says about the copies
built() { $B status | sed -n '/^image$/,/^[^ ]/p' | grep -qx '  state: ready'; }
loads() ( for a; do i=0; until $B status | grep -q "^  agents: .*\"$a\""; do i=$((i+1)); [ $i -lt 900 ] || { copies; exit 1; }; sleep 1; done; done )
copies() { $B status | sed -n '/^image$/,/^[^ ]/p'; journalctl -b -u agentbox-rootd.service -o short-precise --no-pager | grep -e 'task image' -e quota | tail -n 20; }
# launches: until the next setup rootd gives each agent a copy, and starts each task in a container of it
launches() {
  rm -f $RS/agentbox-rootd.service.d/50-workspace.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service
}
# sessions AGENT...: until the next setup rootd gives each agent a copy, for attach sessions, and still starts tasks with no launch
sessions() {
  sed -i 's/ AGENTBOX_TEST_NO_IMAGE_BUILD=1//' $RS/agentbox-rootd.service.d/50-workspace.conf && systemctl daemon-reload &&
    systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service && loads "$@"
}
# reaches NAME=ADDR=PORT...: NAME answers ADDR, which goes to the stand-in at 10.0.2.2:PORT for the user FOR alone (agentbox-proxy),
# admitted by its allow_private4 tuple. The git gate's gate-dns starts again with these names more
reaches() {
  PU=$(id -u "${FOR:-agentbox-proxy}") && systemctl stop gg-dns.service; systemctl reset-failed gg-dns.service 2>/dev/null
  names=; for r; do names="$names -a ${r%=*}"; done
  # shellcheck disable=SC2086 # one -a flag per name
  systemd-run -q --unit=gg-dns $GG/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a github.com=192.88.96.20 -a api.github.com=192.88.96.21 $names || return 1
  for r; do
    p=${r##*=} r=${r%=*}
    nft add rule ip gg out meta skuid "$PU" ip daddr "${r#*=}" tcp dport 443 counter dnat to "10.0.2.2:$p" &&
      python3 -c "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('insert or ignore into set_elements values (?, ?, NULL)', ('allow_private4', sys.argv[2])); c.commit()" \
        $DB "$PU . 10.0.2.2 . $p" && within 30 named "${r%%=*}" "${r#*=}" || return 1
  done
  $B egress refill >/dev/null && install -d -m 0755 $M/control/egress
}
# registry: $REG is the registry stand-in, which every agent may reach. common: that list alone
registry() { reaches "$REG=$REG4=$RP" && common; }
common() {
  { cat $M/control/egress/common.list 2>/dev/null; echo $REG:443; } > $M/control/egress/.gate && chmod 0644 $M/control/egress/.gate &&
    mv $M/control/egress/.gate $M/control/egress/common.list
}
named() { resolvectl flush-caches; resolvectl query -4 "$1" 2>/dev/null | grep -qF "$2"; }
# rlog: the connections and requests in the registry stand-in's log, read as root straight from 10.0.2.2; these reads are not
# in it
rlog() { curl -sSf --cacert /run/cg/reg-ca.pem --resolve "ctl.$REG:$RP:10.0.2.2" "https://ctl.$REG:$RP/_log/$RT" | grep -E '^[^ ]+ (conn|req) '; }
# run AGENT NAME < SCRIPT: a new task of AGENT runs SCRIPT in its container, up to its end. Its output goes to $G/NAME.out, its
# id to $G/NAME.task, and run's exit code is SCRIPT's. SCRIPT has these:
#   call METHOD PARAMS       one call on the gate; own: the task taints itself
#   work PROJECT             a clone of the local repo PROJECT, and it goes there; made NAME: a commit of a new file NAME
#   ours BRANCH              pushes HEAD to agent/AGENT/BRANCH of the local repo
#   theirs BRANCH OID        asks the gate to push OID to that branch on GitHub; merge SRC DST: asks it for a merge into app's main
#   push BRANCH              work app, made, ours and theirs, for a new commit on main
#   pack                     downloads gate-app from the registry stand-in into /tmp, which taints the task
# last NAME: the gate's last answer in that output, in $G/NAME.last; nth NAME N: its Nth one, in $G/NAME.N
last() { grep '"jsonrpc":"2.0"' "$G/$1.out" | tail -n 1 > "$G/$1.last"; }
nth() { grep '"jsonrpc":"2.0"' "$G/$1.out" | sed -n "$2p" > "$G/$1.$2"; }
run() {
  rm -f "$WS/$1/.gate-out" "$WS/$1/.gate-rc"
  {
    printf 'AGENT=%s\n' "$1"
    cat <<'S'
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t.example GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t.example
call() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }
own() { call task.taint_self '{"source":"cache:go"}' | grep -qF '"result":{}'; }
work() { git clone -q "http://127.0.0.1:8082/$1" "/tmp/$1" && cd "/tmp/$1"; }
made() { echo "$1" > "$1" && git add "$1" && git commit -qm "$1"; }
ours() { git push -q origin "HEAD:refs/heads/agent/$AGENT/$1"; }
theirs() { call repo.push "{\"remote\":\"$AGENT-origin\",\"ref\":\"refs/heads/agent/$AGENT/$1\",\"oid\":\"$2\"}"; }
merge() { call repo.merge "{\"p\":\"app\",\"srcOid\":\"$1\",\"dstOid\":\"$2\"}"; }
push() { work app && made "$1" && ours "$1" && theirs "$1" "$(git rev-parse HEAD)"; }
pack() { (cd /tmp && npm pack --silent --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem gate-app); }
(
S
    cat
    printf '\n) </dev/null > /workspace/.gate-out 2>&1; echo $? > /workspace/.gate-rc\n'
  } | $B task new --agent "$1" --cli sh --deadline 15m > "$G/$2.new" 2>&1
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' "$G/$2.new" > "$G/$2.task"
  t=$(cat "$G/$2.task") && [ -n "$t" ] || { cat "$G/$2.new"; return 99; }
  within 900 over "$t" || { echo "task $t did not end"; return 98; }
  cp "$WS/$1/.gate-out" "$G/$2.out" && cat "$G/$2.out" && return "$(cat "$WS/$1/.gate-rc")"
}
