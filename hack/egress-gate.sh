#!/bin/sh
# Egress grants gate (PLAN.md row 9-10; ARCHITECTURE.md §4.2, §5.3, §5.4, §6.2; issue #359) on the local arm64 QEMU
# VM, none mode, through the real rootd, agentboxd and auditd, with the Mac as the laptop that signs.
#   hack/egress-gate.sh [install|release|egress ...]   default: install egress
# install  hack/gate.sh none: the unattended install and the release pipeline, whose CLI for the Mac the laptop runs.
# release  installs this checkout as a new release on the running VM with its own install.sh, and keeps its CLI for the
#          Mac, for iterating on a box that install made.
# egress   rootd launches no task (AGENTBOX_TEST_NO_LAUNCH): the gate drives each task's gate socket as its agent's
#          uid (hack/egress-gate/lib.sh, the box half). agentboxd takes --cli sh. Agents ea and eb. The laptop is the
#          Mac, as in hack/sign-gate.sh laptop: agentbox from the release's CLI archive for the Mac, which minisign
#          verifies, run with env -i, a HOME and an ssh config of the gate's own, /usr/bin/ssh and a logging
#          ssh-keygen, and the VM key, approver #1. Covers:
#          A-G15: a task's net.allow_domain of proxy.golang.org:443 or sum.golang.org:443 is HUMAN_ONLY{deputy_host}
#          with no row; egress allow proxy.golang.org:443 with no --agent is refused as a deputy host, and with --agent
#          on port 80 too; egress allow --agent ea proxy.golang.org:443 and --agent eb sum.golang.org:443 each wait,
#          and the laptop shows the DEPUTY HOST line, byte for byte, right before the host in the fields and in the
#          footer, then asks for the host:port; typed, each runs and lands on its agent's list only. rootd refuses to
#          load a common.list that names a deputy host: egress list fails, naming it.
#          A task of ea asks for Registry.NPMjs.org:443, with control and bidi characters in its reason: the laptop
#          shows no deputy line; a wrong host:port is typed_mismatch, with no ssh-keygen run and the ask still pending;
#          the right one approves it, its INTENT has origin gate and the signer, and the entry lands in ea.list alone;
#          asked again it is alreadyAllowed with no row, and after egress remove --agent ea, a new ask.
#          The grant scan (#208, #222, moved here from hack/tasks-gate.sh): with a GitHub token in eb's workspace,
#          acked for eb's tasks, egress allow github.com:443 is refused, naming the token type, agent and file, never
#          the token, with no list change and no P; one for pypi.org:443 names none and waits; the refused grant kept
#          the ack, so eb's next task starts; with --ack-secrets 1 the grant waits and says running tasks can use the
#          token, the laptop asks for the host:port and then the count, and the grant runs: github.com:443 on
#          common.list; it dropped the ack, so eb's next task is refused, naming the file. A dir chain past the scan's
#          256 levels fails the scan: a grant is refused, naming eb, and eb's next task is refused secret_scan_failed
#          until the chain is gone.
#          A token in ea's workspace, acked at task new: ea's task asks for github.com:443, P binds the count 1, and
#          the laptop asks for it; a second token planted before the signature: the approval is taken, and the grant
#          ends refused STALE:secrets_changed with no INTENT and no list change. No token is in any reply, the journal,
#          the audit chain or rootd.db.
#          --svc keys stays an unsigned edit, audited and at once, and --svc proxy is refused, naming the new forms.
#          Then the audit chain verifies and no unit failed.
# Not covered here: control and bidi characters in a deputy host's reason. A human-started P's reason is "", and an
# agent can't ask for a deputy host, so the renderer's unit test TestDeputyHost covers them.
# PASS/FAIL lines go to .vm/egress-gate.txt, command output to .vm/egress-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install egress
OUT="$VM/egress-gate.txt" LOG="$VM/egress-gate.log"
SSH_PORT=$((2222 + ${AGENTBOX_VM_ID:-0}))
A=/var/lib/agentbox/current/bin/agentbox
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/eg/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() { if { echo ". /run/eg/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# copylib: the box half, in /run/eg
copylib() { { echo 'mkdir -p /run/eg && cat > /run/eg/lib.sh <<"EGEOF"'; cat hack/egress-gate/lib.sh; echo 'EGEOF'; } | root || die "copy the box half"; }
# lap NAME TYPED ARGS...: the laptop's agentbox ARGS with TYPED and a line end on its stdin, under env -i: a logging
# ssh-keygen before /usr/bin on PATH, the gate's own HOME and nothing of the operator's environment; its stdout,
# stderr and exit status in $L/NAME.out, .err and .rc
lap() { lapn=$1; printf '%s\n' "$2" > "$L/$lapn.in"; shift 2
  # in a condition, so set -e doesn't end the gate on a refusal the check expects
  if env -i PATH="$L/bin:/usr/bin:/bin" HOME="$L/home" TERM=dumb "$L/agentbox" "$@" < "$L/$lapn.in" > "$L/$lapn.out" 2> "$L/$lapn.err"; then
    echo 0 > "$L/$lapn.rc"
  else echo $? > "$L/$lapn.rc"; fi; }
# approve NAME TYPED ID: the laptop's agentbox approve of ID through the gate's ssh config, with TYPED at its prompts
approve() { rm -f "$L/keygen"; lap "$1" "$2" approve --box egbox --ssh-config "$L/ssh.conf" --key "$VM/id_vm" "$3"; }
# approved NAME ID: that approve exited 0 with its approval line, after one ssh-keygen run
approved() { cat "$L/$1.out" "$L/$1.err"; [ "$(cat "$L/$1.rc")" = 0 ] && [ "$(wc -l < "$L/keygen")" -eq 1 ] &&
  grep -qF ": $2: approved; ssh egbox $A pending get --id $2 shows how it ends" "$L/$1.out"; }
# typo NAME: that approve exited 1 with typed_mismatch, before any ssh-keygen run
typo() { cat "$L/$1.out" "$L/$1.err"; [ "$(cat "$L/$1.rc")" = 1 ] && grep -q "^agentbox: typed_mismatch: " "$L/$1.err" && [ ! -e "$L/keygen" ]; }
# shown NAME HOST DEPUTY [COUNT]: that approve showed HOST in its fields and its footer, then asked for HOST:443 (and
# the COUNT prompt next); the DEPUTY HOST line, byte for byte, came right before the host in the fields and in the
# footer when DEPUTY is 1, and nowhere when it is 0. Rows the pager wrapped are joined first.
shown() { python3 - "$L/$1.out" "$2" "$3" "${4:-}" <<'PY'
import sys
out, host, deputy, count = sys.argv[1], sys.argv[2], sys.argv[3] == "1", sys.argv[4]
want = "DEPUTY HOST: it fetches from any origin a request names, so data can leave through it, even from a tainted task."
lines = []
for r in open(out, encoding="utf-8").read().split("\n"):
    if r.startswith("  | ") and lines:
        lines[-1] += r[4:]
    else:
        lines.append(r)
d = [i for i, l in enumerate(lines) if "DEPUTY HOST" in l]
h = [i for i, l in enumerate(lines) if l == "host: " + host]
bh = [i for i, l in enumerate(lines) if l == "bound host: " + host]
p = "Type the host:port to allow: "
if count:
    p += "Type the number of workspace credentials that work against this host: "
ps = [i for i, l in enumerate(lines) if l.startswith(p)]
ok = len(h) == 1 and len(bh) == 2 and len(ps) == 1 and ps[0] > bh[1] and (count or "Type the number" not in lines[ps[0]])
if deputy:
    ok = ok and [i + 1 for i in d] == [h[0], bh[1]] and all(lines[i] == want for i in d)
else:
    ok = ok and d == []
print("\n".join(lines))
sys.exit(not ok)
PY
}

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  mkdir -p "$VM/release" && cp "$R"/agentbox-cli-* "$VM/release/" # the laptop takes the CLI of the box's release
  rm -rf "$R"
  echo "sh /tmp/rel/install.sh --from-firstboot && $A reconcile && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
egress)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  L=$(mktemp -d /tmp/agentbox-egress.XXXXXX)
  trap 'rm -rf "${L:?}"' EXIT
  mkdir -p "$L/bin" "$L/home"
  up
  CHECKED=1
  copylib
  vcheck "setup: rootd launches no task, agentboxd takes --cli sh, agents ea and eb, and no proxy list names a test host" <<'EOF'
setup && [ "$(lists ea)$(lists eb)" = "" ] && ! grep -qE '^(github.com|pypi.org|registry.npmjs.org):443$' $E/common.list 2>/dev/null
EOF
  # the laptop: the release's CLI for this host, a logging ssh-keygen first on PATH, and the gate's ssh config
  ver=$(hack/vm.sh ssh 'basename "$(readlink -f /var/lib/agentbox/current)"') os=$(uname -s | tr A-Z a-z) arch=$(uname -m)
  case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  cli=$VM/release/agentbox-cli-$ver-$os-$arch.tar.gz
  hcheck "setup: the release's CLI archive for $os/$arch verifies with the release key, its target in the trusted comment" \
    sh -c "minisign -Vm '$cli' -p '$VM/keys/minisign.pub' | grep -qx 'Trusted comment: agentbox-cli $ver $os/$arch' && tar -xzf '$cli' -C '$L' agentbox"
  [ -x "$L/agentbox" ] || die "no agentbox from $cli"
  printf '#!/bin/sh\necho "ssh-keygen $*" >> "%s/keygen"\nexec /usr/bin/ssh-keygen "$@"\n' "$L" > "$L/bin/ssh-keygen" && chmod 0755 "$L/bin/ssh-keygen"
  { printf 'Host egbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$SSH_PORT" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
  ! grep -q '^[0-9:]* FAIL' "$OUT" || die "the setup failed; see $OUT and $LOG"

  # --- A-G15: deputy hosts are human-only, per agent, and the approval says so ---
  vcheck "A-G15: a task's net.allow_domain of proxy.golang.org:443 and sum.golang.org:443 is HUMAN_ONLY{deputy_host}, and makes no row" <<'EOF'
t=$(tnew ea) || exit 1
for h in proxy.golang.org sum.golang.org; do
  allow ea $t $h 443 "go needs it" && grep -q '"code":"HUMAN_ONLY"' $G/allow.out && grep -q '"what":"deputy_host"' $G/allow.out && [ "$(asks $h)" = 0 ] || exit 1
done; $B task stop --task $t >/dev/null
EOF
  vcheck "A-G15: egress allow proxy.golang.org:443 with no --agent, and with --agent ea on port 80, is refused as a deputy host, with no row" <<'EOF'
$B egress allow proxy.golang.org:443 > $G/d0; r0=$?; $B egress allow --agent ea proxy.golang.org:80 > $G/d80; r80=$?; cat $G/d0 $G/d80
[ $r0 = 1 ] && [ $r80 = 1 ] && grep -q "is a deputy host" $G/d0 && grep -q "is a deputy host" $G/d80 && [ "$(asks proxy.golang.org)" = 0 ]
EOF
  DA=$(box '$B egress allow --agent ea proxy.golang.org:443 > $G/dea; cat $G/dea >&2; pending $G/dea') || :
  DB=$(box '$B egress allow --agent eb sum.golang.org:443 > $G/deb; cat $G/deb >&2; pending $G/deb') || :
  vcheck "A-G15: egress allow --agent ea proxy.golang.org:443 and --agent eb sum.golang.org:443 each wait for a signature, naming the laptop step" <<EOF
[ -n "$DA" ] && [ -n "$DB" ] && grep -qx "$DA waits for an approver's signature: on the laptop, run agentbox approve $DA" \$G/dea &&
  [ "\$(state $DA)" = pending ] && [ "\$(bound $DA agent)" = ea ] && [ "\$(bound $DB agent)" = eb ] && [ "\$(lists ea)\$(lists eb)" = "" ]
EOF
  approve deputy-a proxy.golang.org:443 "$DA"
  hcheck "A-G15: the laptop shows the DEPUTY HOST line, byte for byte, right before proxy.golang.org in the fields and the footer, then asks for it" \
    shown deputy-a proxy.golang.org 1
  hcheck "  ... typed, it approves after one ssh-keygen run" approved deputy-a "$DA"
  approve deputy-b sum.golang.org:443 "$DB"
  hcheck "A-G15: the same for sum.golang.org" shown deputy-b sum.golang.org 1
  hcheck "  ... typed, it approves" approved deputy-b "$DB"
  vcheck "  ... each runs, with its INTENT origin admin and the signer: proxy.golang.org:443 on ea's list alone, sum.golang.org:443 on eb's" <<EOF
waits $DA executed && waits $DB executed && intent $DA admin && intent $DB admin && [ "\$(lists ea)" = "proxy.golang.org:443 " ] &&
  [ "\$(lists eb)" = "sum.golang.org:443 " ] && ! grep -q golang \$E/common.list 2>/dev/null
EOF
  vcheck "A-G15: rootd refuses to load a common.list that names a deputy host: egress list fails, naming it; it loads again once root takes it out" <<'EOF'
cp $E/common.list $G/common.bak 2>/dev/null || : > $G/common.bak
echo proxy.golang.org:443 >> $E/common.list && $B egress list > $G/el 2>&1; r=$?; cp $G/common.bak $E/common.list; cat $G/el
[ $r = 1 ] && grep -qF "common.list names deputy host proxy.golang.org" $G/el && $B egress list >/dev/null
EOF

  # --- an agent's ask, signed on the laptop, lands on its own list alone ---
  vcheck "A task of ea asks for Registry.NPMjs.org:443, with ESC, CSI and U+202E in its reason: it waits for a signature" <<'EOF'
t=$(tnew ea) && echo $t > $G/tn && allow ea $t Registry.NPMjs.org 443 'need it \u001b[2J \u202e x' && pnd $G/allow.out > $G/pn && [ -s $G/pn ] &&
  [ "$(bound $(cat $G/pn) host)" = registry.npmjs.org ] && [ "$(bound $(cat $G/pn) secrets)" = 0 ]
EOF
  PN=$(box 'cat $G/pn') || :
  approve npm-wrong registry.npmjs.org:444 "$PN"
  hcheck "  ... a wrong host:port signs nothing: typed_mismatch, with no ssh-keygen run" typo npm-wrong
  vcheck "  ... and the ask still waits" <<EOF
[ "\$(state $PN)" = pending ] && ! listed ea registry.npmjs.org:443
EOF
  approve npm registry.npmjs.org:443 "$PN"
  hcheck "A-G15: registry.npmjs.org:443 shows no deputy line; the laptop asks for the host:port" shown npm registry.npmjs.org 0
  hcheck "  ... the right one approves it" approved npm "$PN"
  vcheck "  ... it runs, its INTENT origin gate with the signer, and the entry lands on ea's list alone" <<EOF
waits $PN executed && intent $PN gate && [ "\$(lists ea)" = "proxy.golang.org:443 registry.npmjs.org:443 " ] && ! listed eb registry.npmjs.org:443 &&
  ! listed common registry.npmjs.org:443
EOF
  vcheck "  ... asked again, it is alreadyAllowed, with no row" <<'EOF'
n=$(asks registry.npmjs.org) && allow ea "$(cat $G/tn)" registry.npmjs.org 443 again | grep -q '"result":{"alreadyAllowed":true}' && [ "$(asks registry.npmjs.org)" = "$n" ]
EOF
  vcheck "  ... after egress remove --agent ea, the same ask is a new one (denied here)" <<'EOF'
$B egress remove --agent ea registry.npmjs.org:443 | grep -q '"changed":true' && ! listed ea registry.npmjs.org:443 &&
  allow ea "$(cat $G/tn)" registry.npmjs.org 443 again && p=$(pnd $G/allow.out) && [ "$p" != "$(cat $G/pn)" ] &&
  $B pending deny --id $p | grep -q '"ok":true' && $B task stop --task "$(cat $G/tn)" >/dev/null
EOF

  # --- the grant's workspace credential scan (#208, #222), on a common.list grant ---
  vcheck "#222 setup: a GitHub token planted in eb's workspace blocks eb's next task, naming the file; --ack-secrets 1 lets it start" <<'EOF'
plant eb notes/creds.txt && { tnew eb >/dev/null; r=$?; cat $G/new.out; [ $r = 1 ]; } && grep -q '"reason":"secrets_in_workspace"' $G/new.out &&
  grep -qF "notes/creds.txt:2 (github-pat)" $G/new.out && t=$(tnew eb --ack-secrets 1) && $B task stop --task $t >/dev/null
EOF
  vcheck "#222: an egress grant for github.com:443 is refused, naming the token type, agent and file, never the token; no list change and no P" <<'EOF'
n=$(asks github.com); $B egress allow github.com:443 > $G/g1; r=$?; cat $G/g1
[ $r = 1 ] && grep -q '"reason":"secrets_in_workspace"' $G/g1 && grep -qF "a github-pat in eb's workspace (notes/creds.txt:2)" $G/g1 &&
  ! leaks $G/eb.tok $G/g1 && ! listed common github.com:443 && [ "$(asks github.com)" = "$n" ]
EOF
  vcheck "  ... one for pypi.org:443 names none and waits for a signature (denied here)" <<'EOF'
$B egress allow pypi.org:443 > $G/g2; r=$?; cat $G/g2; p=$(pending $G/g2)
[ $r = 0 ] && [ -n "$p" ] && ! grep -q github-pat $G/g2 && $B pending deny --id $p | grep -q '"ok":true' && ! listed common pypi.org:443
EOF
  vcheck "#222: the refused grant kept the ack: eb's next task, with no new --ack-secrets, starts" <<'EOF'
t=$(tnew eb) && $B task stop --task $t >/dev/null
EOF
  PG=$(box '$B egress allow github.com:443 --ack-secrets 1 > $G/g3; cat $G/g3 >&2; pending $G/g3') || :
  vcheck "#222: with --ack-secrets 1 the grant waits for a signature, bound to the count 1, and says running tasks can use the token once it runs" <<EOF
[ -n "$PG" ] && grep -qF "Once the grant runs, tasks running then can use it at once" \$G/g3 && grep -qF "a github-pat in eb's workspace (notes/creds.txt:2)" \$G/g3 &&
  [ "\$(bound $PG secrets)" = 1 ] && [ "\$(bound $PG agent)" = common ] && ! listed common github.com:443
EOF
  approve ack "$(printf 'github.com:443\n1')" "$PG"
  hcheck "  ... the laptop asks for the host:port, then for the count of workspace credentials" shown ack github.com 0 1
  hcheck "  ... both typed, it approves" approved ack "$PG"
  vcheck "  ... the grant runs: github.com:443 on common.list, its INTENT origin admin with the signer" <<EOF
waits $PG executed && listed common github.com:443 && intent $PG admin
EOF
  vcheck "#222: the grant dropped the ack from before it: eb's next task, with no new --ack-secrets, is refused, naming the file" <<'EOF'
tnew eb >/dev/null; r=$?; cat $G/new.out; [ $r = 1 ] && grep -q '"reason":"secrets_in_workspace"' $G/new.out &&
  grep -qF "notes/creds.txt:2 (github-pat)" $G/new.out && ! leaks $G/eb.tok $G/new.out
EOF
  box '$B egress remove github.com:443 >&2; t=$(tnew eb --ack-secrets 1) && $B task stop --task $t >/dev/null' || :
  vcheck "#208: a grant whose scan fails (a dir chain past the scan's 256 levels in eb's workspace) is refused, naming eb; no list change" <<'EOF'
runuser -u ag-eb -- mkdir -p "$WS/eb/$(printf 'd/%.0s' $(seq 260))" && $B egress allow pypi.org:443 > $G/g4; r=$?; cat $G/g4
[ $r = 1 ] && grep -q '"reason":"secret_scan_failed"' $G/g4 && grep -q '"secretScanFailed":\["eb"\]' $G/g4 && ! listed common pypi.org:443
EOF
  vcheck "  ... it left eb's next task to scan again, and that scan's failure blocks it; with the chain gone, the next task starts" <<'EOF'
tnew eb >/dev/null; r=$?; cat $G/new.out; [ $r = 1 ] && grep -q '"reason":"secret_scan_failed"' $G/new.out && rm -rf "$WS/eb/d" &&
  t=$(tnew eb) && $B task stop --task $t >/dev/null
EOF

  # --- STALE{secrets_changed}: a second token planted before the signature ---
  vcheck "secrets_changed: with a GitHub token in ea's workspace, acked at task new, ea's task asks for github.com:443, and P binds the count 1" <<'EOF'
plant ea notes/creds.txt && t=$(tnew ea --ack-secrets 1) && echo $t > $G/ts && allow ea $t github.com 443 "push the docs" && pnd $G/allow.out > $G/ps &&
  [ -s $G/ps ] && [ "$(bound $(cat $G/ps) secrets)" = 1 ] && [ "$(bound $(cat $G/ps) agent)" = ea ]
EOF
  PS=$(box 'cat $G/ps') || :
  box 'plant ea notes/more.txt' || :
  approve stale "$(printf 'github.com:443\n1')" "$PS"
  hcheck "  ... a second token planted before the signature: the laptop asks for the host:port and the count 1" shown stale github.com 0 1
  hcheck "  ... and the approval is taken" approved stale "$PS"
  vcheck "  ... the grant ends refused STALE:secrets_changed, with no INTENT and no list change; no token is in a reply, the journal, the audit chain or rootd.db" <<EOF
waits $PS refused && [ "\$(reason $PS)" = STALE:secrets_changed ] && [ "\$(intents $PS)" = 0 ] && ! listed ea github.com:443 && ! listed common github.com:443 &&
  ! leaks \$G/ea.tok \$G/allow.out \$G/g3 && ! leaks \$G/eb.tok \$G/allow.out && \$B task stop --task "\$(cat \$G/ts)" >/dev/null
EOF

  # --- the brokers' lists stay unsigned edits, and --svc proxy is gone ---
  vcheck "--svc keys stays an unsigned edit: at once, in service.list, with its INTENT and RESULT origin admin and no P" <<'EOF'
n=$(sq "select count(*) from pending"); $B egress allow --svc keys --entry keys.egress.test:443 > $G/k1; r=$?; cat $G/k1
[ $r = 0 ] && grep -q '"changed":true' $G/k1 && grep -qx "keys keys.egress.test:443" $E/service.list && [ "$(sq "select count(*) from pending")" = "$n" ] &&
  adminop egress.allow '{"entry": "keys.egress.test:443", "svc": "keys"}' && $B egress remove --svc keys --entry keys.egress.test:443 | grep -q '"changed":true' &&
  ! grep -q keys.egress.test $E/service.list
EOF
  vcheck "--svc proxy is refused, naming the new forms, and changes nothing" <<'EOF'
s0=$(cat $E/*.list | sha256sum); $B egress allow --svc proxy --entry pypi.org:443 > $G/k2; r=$?; $B egress remove --svc proxy --entry pypi.org:443 > $G/k3; r3=$?
cat $G/k2 $G/k3; [ $r = 1 ] && [ $r3 = 1 ] && grep -qF "agentbox egress allow [--agent A] HOST:PORT [--ack-secrets N]" $G/k2 &&
  grep -qF "agentbox egress remove [--agent A] HOST:PORT" $G/k3 && [ "$(cat $E/*.list | sha256sum)" = "$s0" ]
EOF
  vcheck "the audit chain verifies, and no unit failed" <<'EOF'
$B audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  echo 'journalctl -b -u agentbox-rootd.service -o short-precise --no-pager' | root > "$VM/egress-gate-rootd.txt" 2>&1 || :
  vm_off ;;
*) die "unknown stage $s (install, release, egress)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "egress gate failed; see $OUT and $LOG"
log "egress gate: all checks passed"
