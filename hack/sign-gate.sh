#!/bin/sh
# Signed approvals gate (PLAN.md row 9-10; ARCHITECTURE.md §5.3, §5.4; issue #343) on the local QEMU VM, none
# mode, through the real seed, firstboot, reconcile and sshd.
#   hack/sign-gate.sh [install|release|checks|sshsig|laptop|heads ...]   default: install checks
# install  hack/gate.sh none: the unattended install and the release pipeline, so the seed's approver file, the
#          admin's group and reconcile's sshd drop-in arrive the real way.
# release  installs this checkout as a new release on the running VM with its own install.sh, then runs reconcile
#          and restarts rootd and agentboxd on it, for iterating on a box that install made.
# checks   #343: /etc/agentbox/approver-1.pub is root:root 0644 and holds the VM key (.vm/id_vm.pub) with the comment
#          boxadmin, and ssh-keygen -lf prints the same fingerprint on the Mac and on the box; boxadmin is in
#          agentbox-admin and runs agentbox pending list with no sudo, which nobody can't; the drop-in is root:root 0644,
#          and sshd -T, also for boxadmin's login, shows AllowAgentForwarding no. A throwaway key in an ssh-agent of the
#          gate's own, never the operator's, is forwarded with ssh -A: the box gets no agent, and with the drop-in moved
#          aside and sshd reloaded it does, until reconcile writes the drop-in back. A planted 10- file with
#          AllowAgentForwarding yes, a planted Match User boxadmin block that sets it, a Match Address block that
#          only reconcile's own scan of the config sees, and #565's SSHD_OPTS="-o AllowAgentForwarding=yes" in
#          /etc/default/ssh each fail reconcile, which then reloads nothing: the forwarded agent stays refused. With
#          that SSHD_OPTS and ssh.service restarted, ssh -A gets the agent though sshd -T says no; a reload with the
#          file put back keeps it, and a restart drops it. After a reboot, with the drop-in edited first, reconcile
#          has written it back and the rest still holds.
# sshsig   #24: approver #1 is boxadmin with the VM key, imported as an audited add in rootd's first boot. An admin's
#          approver add waits for a signature: the VM key's -n file, -n git and batch-namespace signatures are
#          bad_signature and leave it pending, and -n agentbox-approve-v1 approves it at commit; the add then runs.
#          Its INTENT carries the signature, and ssh-keygen -Y verify takes the armor over H. A removed key is
#          unknown_signer, and its name and key can't come back, as the admin or as root. Root's add is at once, with
#          an ALERT and one ntfy alert. ssh -A with the gate's agent still gets no agent. The keys are the VM key
#          (approver #1) and throwaways made here, never the operator's.
# laptop   #352: the Mac is the laptop, with its own /usr/bin/ssh. agentbox comes from the release's CLI archive for the
#          Mac, which minisign verifies with the gate's release key and the target in its trusted comment. It runs
#          with stub git, less, more and vi and a logging ssh-keygen before /usr/bin on PATH, PAGER, GIT_PAGER and
#          EDITOR set, HOME a temp dir, the gate's own agent and ssh config, never the operator's. A task of agent sl
#          makes two local repos, pushes a commit to each and asks for two repo.merge. A wrapper bind-mounted over the
#          box CLI notes what each session sees and can edit pending get's reply: each edit (a byte of p or of h, the
#          registryDigest, a re-spaced p with a matching h, an extra plaintext, two lines, the state, the id) refuses
#          with its word before ssh-keygen and saves no heads line, and so does the box's not_found. A wrong srcOid
#          prefix signs nothing; the right one approves the first merge, which runs, after one heads line with P's
#          auditHead. With the box's refusal of agent forwarding moved aside, a hostile ssh config (agent and X11
#          forwarding, a local and a remote forward, a forced tty, a local and a remote command, no session, no stdin,
#          a fork) gives plain ssh an agent, a tty, the forward and its local command, yet the CLI approves the second
#          merge through it as before: its sessions see no agent, tty or forward, and neither command runs. The stubs
#          never run.
# heads    #133: auditd on 4 KiB segments from a drop-in, and the Mac as the laptop with the release's CLI, as in laptop.
#          Two approver adds, each after TAINT records that rootd sends, are approved on the Mac, each after its heads
#          line. The Mac's agentbox audit verify --heads, which fetches the box's audit export over ssh, passes, and so
#          does the box's own audit verify; under another name for the box it fails, as no heads line names it. With
#          auditd stopped, root rewrites the chain, from the same backup each time: a record dropped before the newest
#          head with the chain re-sealed, and the chain cut before it, fail on the Mac while the box's own verify
#          passes; a deleted seg-000001 fails both; a record dropped after the newest head passes both, as a saved head
#          proves only the history before it. audit.head from agentboxd's socket is a violation. The segments come
#          back, and auditd runs on its shipped unit again.
# PASS/FAIL lines go to .vm/sign-gate.txt, command output to .vm/sign-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/sign-gate.txt" LOG="$VM/sign-gate.log"
SSH_PORT=$((2222 + ${AGENTBOX_VM_ID:-0}))
A=/var/lib/agentbox/current/bin/agentbox
D=/etc/ssh/sshd_config.d/50-agentbox.conf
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
settle() { echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# vcheck NAME: stdin runs as root on the VM; PASS if it exits 0
vcheck() { if root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# fwd CMD: CMD as boxadmin over ssh with the gate's own agent forwarded: SSH_AUTH_SOCK names it, and -F /dev/null
# keeps the operator's ssh_config out. OpenSSH 10.5p1's ssh forwarded nothing for ForwardAgent=<socket path>
fwd() { SSH_AUTH_SOCK="$AG/agent.sock" ssh -F /dev/null -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
  -o IdentitiesOnly=yes -o ForwardAgent=yes -i "$VM/id_vm" -p "$SSH_PORT" boxadmin@127.0.0.1 "$1"; }
# refused / forwarded: what a forwarded session sees of the gate's agent
refused() { o=$(fwd 'echo "sock=${SSH_AUTH_SOCK:-unset}"; ssh-add -l; echo "rc=$?"' 2>&1) || :; printf '%s\n' "$o"
  case $o in *sock=unset*rc=2*) ;; *) return 1 ;; esac; }
forwarded() { o=$(fwd 'echo "sock=${SSH_AUTH_SOCK:-unset}"; ssh-add -l; echo "rc=$?"' 2>&1) || :; printf '%s\n' "$o"
  case $o in *sock=/*"$AGFP"*rc=0*) ;; *) return 1 ;; esac; }
# reconcile_fails NAME FILE BODY WANT: with FILE planted, reconcile fails naming WANT, sshd gets no reload, and the
# forwarded agent stays refused; with FILE gone, or put back if it was there, reconcile passes and reloads sshd once
reconcile_fails() {
  # sleep, then t: any earlier reload is in a second before t
  root >>"$LOG" 2>&1 <<EOF || :
sleep 1; t=\$(date +%s); echo "\$t" > /run/sg/t
rm -f /run/sg/kept; [ ! -e $2 ] || cp -p $2 /run/sg/kept
cat > $2 <<'BODY'
$3
BODY
$A reconcile 2>/run/sg/rec.err; echo "rc=\$?" >> /run/sg/rec.err; cat /run/sg/rec.err
EOF
  vcheck "$1: reconcile fails, naming $4, and reloads nothing" <<EOF
grep -qx 'rc=[1-9][0-9]*' /run/sg/rec.err && grep -qF -- '$4' /run/sg/rec.err &&
  [ "\$(journalctl -u ssh.service --since @\$(cat /run/sg/t) -o cat | grep -c '^Reload')" = 0 ]
EOF
  hcheck "  ... the forwarded agent stays refused: sshd runs the config it had" refused
  vcheck "  ... with it gone, reconcile passes and reloads sshd once" <<EOF
if [ -e /run/sg/kept ]; then mv /run/sg/kept $2; else rm $2; fi && sleep 1 && t=\$(date +%s) && $A reconcile || exit 1
for i in \$(seq 20); do [ "\$(journalctl -u ssh.service --since @\$t -o cat | grep -c '^Reloaded')" = 1 ] && exit 0; sleep 0.5; done; exit 1
EOF
}
# agent_up: the gate's own ssh-agent with a throwaway key, once; a short path, since a socket path has at most 104 bytes
# on macOS. AG also holds the gate's other throwaway keys.
agent_up() {
  [ -z "${AG:-}" ] || return 0
  AG=$(mktemp -d /tmp/agentbox-sign.XXXXXX)
  ssh-keygen -q -t ed25519 -N "" -C sign-gate-agent -f "$AG/key"
  AGFP=$(ssh-keygen -lf "$AG/key.pub" | cut -d ' ' -f 2)
  ssh-agent -s -a "$AG/agent.sock" > "$AG/env"
  AGPID=$(sed -n 's/^SSH_AGENT_PID=\([0-9]*\);.*/\1/p' "$AG/env")
  trap 'kill "$AGPID" 2>/dev/null || :; rm -rf "${AG:?}"' EXIT
  SSH_AUTH_SOCK="$AG/agent.sock" ssh-add -q "$AG/key" || die "could not load the gate's key into its agent"
}
# #24's helpers. pstate ID: the pending row's state, read as root. sign NS H [KEY]: KEY's SSHSIG over H, the VM key's by
# default, on stdout, as the laptop makes it. submit ID NS H [KEY]: that signature through pending approve's stdin, as
# the admin; the reply line. waits ID STATE: until the row is in STATE, at most 60 s.
pstate() { echo "python3 -c 'import sqlite3, sys; r = sqlite3.connect(\"file:/var/lib/agentbox/rootd.db?mode=ro\", uri=True).execute(\"select state from pending where id=?\", (sys.argv[1],)).fetchone(); print(r[0] if r else \"\")' $1" | root 2>/dev/null; }
sign() { printf %s "$2" | ssh-keygen -q -Y sign -n "$1" -f "${3:-$VM/id_vm}"; }
submit() { sign "$2" "$3" "${4:-}" | hack/vm.sh ssh "$A pending approve --id $1"; }
waits() { i=0; while [ "$(pstate "$1")" != "$2" ]; do i=$((i+1)); [ $i -lt 200 ] || return 1; sleep 0.3; done; }
# add NAME KEYFILE: an admin's approver add of KEYFILE's line; sg-add.out holds the reply, P and H its pending id and H
add() { hack/vm.sh ssh "$A approver add --name $1 --pub '$(cat "$2")'" > "$VM/sg-add.out" 2>&1 || :
  P=$(sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' "$VM/sg-add.out") H=$(sed -n 's/.*"h":"\([0-9a-f]\{64\}\)".*/\1/p' "$VM/sg-add.out"); }
waiting() { cat "$VM/sg-add.out"; [ -n "$P" ] && [ -n "$H" ] && [ "$(pstate "$P")" = pending ] && ! hack/vm.sh ssh "$A approver list" | grep -q '"name":"gate"'; }
refused_ns() { r=$(submit "$P" "$1" "$H"); echo "$r"; [ "$r" = '{"ok":false,"reason":"bad_signature"}' ] && [ "$(pstate "$P")" = pending ]; }
approved_v1() { r=$(submit "$P" agentbox-approve-v1 "$H"); echo "$r"; [ "$r" = '{"ok":true,"state":"approved"}' ] && waits "$P" executed &&
  hack/vm.sh ssh "$A approver list" | grep -q "\"name\":\"gate\",\"sshPub\":\"$(cut -d ' ' -f 1,2 "$AG/gate.pub")\""; }
removed() { r=$(submit "$P" agentbox-approve-v1 "$H" "$AG/gate"); echo "$r"; [ "$r" = '{"ok":false,"reason":"unknown_signer"}' ] && [ "$(pstate "$P")" = pending ]; }
no_return() {
  for c in "approver add --name gate --pub '$(cat "$AG/bg.pub")'" "approver add --name gate3 --pub '$(cat "$AG/gate.pub")'"; do
    r=$(hack/vm.sh ssh "$A $c") || :; echo "$r"; [ "$r" = '{"ok":false,"reason":"refused"}' ] || return 1
    r=$(echo "$A $c" | root) || :; echo "$r"; [ "$r" = '{"ok":false,"reason":"refused"}' ] || return 1
  done
}
# #352's helpers, the laptop CLI on the Mac. lap NAME TYPED ARGS...: agentbox ARGS with TYPED and a line end on its
# stdin, the gate's PATH, HOME and agent and nothing else of the operator's environment; its stdout, stderr and exit
# status in $L/NAME.out, .err and .rc. Its variable is lapn: hcheck keeps its check's name in n.
lap() { lapn=$1; printf '%s\n' "$2" > "$L/$lapn.in"; shift 2
  env -i PATH="$L/bin:/usr/bin:/bin" HOME="$L/home" SSH_AUTH_SOCK="$AG/agent.sock" PAGER=less GIT_PAGER=less EDITOR=vi TERM=dumb \
    "$L/agentbox" "$@" < "$L/$lapn.in" > "$L/$lapn.out" 2> "$L/$lapn.err"; echo $? > "$L/$lapn.rc"; }
# asked: the task's two merges wait for a signature
asked() { cat "$L/setup.out"; [ -n "$P1" ] && [ -n "$P2" ] && [ ${#O1} = 40 ] && [ ${#O2} = 40 ] && [ "$(pstate "$P1")" = pending ] &&
  [ "$(pstate "$P2")" = pending ]; }
# refuses NAME HOST ID WORD [TYPED]: approving ID through HOST, TYPED (the first merge's prefix) at the prompt, exits 1
# with WORD, ran no ssh-keygen, saved no heads line, and the row still waits
refuses() { rm -f "$L/keygen"; lap "$1" "${5:-$(echo "$O1" | cut -c 1-8)}" approve --box "$2" --ssh-config "$L/ssh.conf" --key "$VM/id_vm" "$3"
  cat "$L/$1.out" "$L/$1.err"; [ "$(cat "$L/$1.rc")" = 1 ] && grep -q "^agentbox: $4: " "$L/$1.err" && [ ! -e "$L/keygen" ] &&
  [ ! -e "$L/home/.agentbox/heads" ] && { [ "$3" = "$NOROW" ] || [ "$(pstate "$3")" = pending ]; }; }
# edited MODE WORD: pending get's reply for the first merge, edited as MODE by the wrapper, refuses with WORD
edited() { hack/vm.sh ssh "echo $1 > /run/sg/l/mode" && refuses "edit-$1" sgbox "$P1" "$2"; }
# mismatch: the first merge with the second's prefix typed, after the prompt, is typed_mismatch
mismatch() { refuses wrong sgbox "$P1" typed_mismatch "$(echo "$O2" | cut -c 1-8)" &&
  grep -q '^Type the first 8 hex digits of the source OID: ' "$L/wrong.out"; }
# approves NAME HOST ID OID PROJECT: approving ID through HOST with OID's first 8 hex digits typed exits 0 with the
# approval line after the prompt, after one ssh-keygen run; the row then runs, and sl/PROJECT's main holds OID
approves() { rm -f "$L/keygen"; lap "$1" "$(echo "$4" | cut -c 1-8)" approve --box "$2" --ssh-config "$L/ssh.conf" --key "$VM/id_vm" "$3"
  cat "$L/$1.out" "$L/$1.err" "$L/keygen"; [ "$(cat "$L/$1.rc")" = 0 ] &&
  grep -qxF "Type the first 8 hex digits of the source OID: $3: approved; ssh $2 $A pending get --id $3 shows how it ends" "$L/$1.out" &&
  [ "$(wc -l < "$L/keygen")" -eq 1 ] && waits "$3" executed &&
  echo "git -c safe.directory='*' -C /var/lib/agentbox/git/sl/$5.git merge-base --is-ancestor $4 refs/heads/main" | root; }
# headline N HOST GET: the heads file has N lines, 0600 in a 0700 dir, and its last is {box, id, h, segment, seq, hash,
# signedAt} for HOST and the row whose pending get reply, saved before the approval, is in GET: its id, h and P's
# auditHead, signed in the last 10 minutes
headline() { python3 - "$L/home/.agentbox/heads" "$@" <<'PY'
import json, os, stat, sys, time
f, n, box, get = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
r = json.load(open(get))
a = json.loads(r["p"])["auditHead"]
lines = open(f).read().splitlines()
last = json.loads(lines[-1])
want = {"box": box, "id": r["id"], "h": r["h"], "segment": a["segment"], "seq": a["seq"], "hash": a["hash"]}
print(lines, want)
sys.exit(not (len(lines) == n and list(last) == ["box", "id", "h", "segment", "seq", "hash", "signedAt"] and
              all(last[k] == v for k, v in want.items()) and 0 <= time.time() * 1000 - last["signedAt"] < 600000 and
              stat.S_IMODE(os.stat(f).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.dirname(f)).st_mode) == 0o700))
PY
}
# lap_cli CHECK HOST...: $L/agentbox from the release's CLI archive for this host, once minisign verifies it, a check
# named CHECK; stubs for git, less, more and vi and a logging ssh-keygen in $L/bin; and $L/ssh.conf with a block for
# each HOST, each the VM as boxadmin with the VM key
lap_cli() {
  ver=$(hack/vm.sh ssh 'basename "$(readlink -f /var/lib/agentbox/current)"') os=$(uname -s | tr A-Z a-z) arch=$(uname -m)
  case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  cli=$VM/release/agentbox-cli-$ver-$os-$arch.tar.gz
  hcheck "$1: the release's CLI archive for $os/$arch verifies with the release key, its target in the trusted comment" \
    sh -c "minisign -Vm '$cli' -p '$VM/keys/minisign.pub' | grep -qx 'Trusted comment: agentbox-cli $ver $os/$arch' && tar -xzf '$cli' -C '$L' agentbox"
  [ -x "$L/agentbox" ] || die "no agentbox from $cli"
  for p in git less more vi; do printf '#!/bin/sh\necho %s >> "%s/ran"\nexit 1\n' "$p" "$L" > "$L/bin/$p"; done
  printf '#!/bin/sh\necho "ssh-keygen $*" >> "%s/keygen"\nexec /usr/bin/ssh-keygen "$@"\n' "$L" > "$L/bin/ssh-keygen"
  chmod 0755 "$L/bin/"*
  shift
  for h; do
    printf 'Host %s\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$h" "$SSH_PORT" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'
  done > "$L/ssh.conf"
}
# raw: /usr/bin/ssh itself with the hostile config, pinning only what lets the box CLI's words run and answer, as the
# control for what the CLI's other pins keep out of a session
raw() { env -i PATH=/usr/bin:/bin HOME="$L/home" SSH_AUTH_SOCK="$AG/agent.sock" /usr/bin/ssh -F "$L/ssh.conf" -o SessionType=default \
  -o RemoteCommand=none -o StdinNull=no -o ForkAfterAuthentication=no sghostile "$A pending get --json --id $P2" < /dev/null; }
# session: what the wrapper noted of each session since clear_session, which also removes the local markers
session() { hack/vm.sh ssh 'cat /run/sg/l/session'; }
clear_session() { hack/vm.sh ssh ': > /run/sg/l/session'; rm -f "$L/local-command" "$L/lf.sock"; }
# hostile_seen: raw's session had an agent, a tty and the remote forward, and its local command ran on the Mac
hostile_seen() { raw; seen=$(session); printf '%s\n' "$seen"; [ -e "$L/local-command" ] && printf '%s\n' "$seen" | grep -q '^agent=/.* tty=/dev/pts/' &&
  printf '%s\n' "$seen" | grep -qx stdin=tty && printf '%s\n' "$seen" | grep -q "127\.0\.0\.1:$RF "; }
# hostile_kept_out: the CLI's two sessions through the hostile config had none of that, and no command of it ran
hostile_kept_out() { seen=$(session); printf '%s\n' "$seen"; [ "$(printf '%s\n' "$seen" | grep -c '^agent=')" = 2 ] &&
  ! printf '%s\n' "$seen" | grep -v '^agent=unset tty=unset$' | grep -q '^agent=' && [ "$(printf '%s\n' "$seen" | grep -cx stdin=notty)" = 2 ] &&
  ! printf '%s\n' "$seen" | grep -q ":$RF " && [ ! -e "$L/local-command" ] && [ ! -e "$L/lf.sock" ] &&
  ! hack/vm.sh ssh 'test -e /run/sg/l/remote-command'; }
# keeps PHASE: what must hold after the install and after every boot
keeps() {
  vcheck "$1: approver-1.pub is root:root 0644 and holds the VM key with the comment boxadmin" <<EOF
[ "\$(stat -c %U:%G:%a /etc/agentbox/approver-1.pub)" = root:root:644 ] && [ "\$(cat /etc/agentbox/approver-1.pub)" = "$KEY boxadmin" ]
EOF
  vcheck "$1: ssh-keygen -lf on the box prints the Mac's fingerprint, $HOSTFP" <<EOF
[ "\$(ssh-keygen -lf /etc/agentbox/approver-1.pub | cut -d ' ' -f 2,3)" = "$HOSTFP boxadmin" ]
EOF
  hcheck "$1: boxadmin is in agentbox-admin and runs agentbox pending list with no sudo" \
    sh -c "hack/vm.sh ssh id -nG | tr ' ' '\n' | grep -qx agentbox-admin && hack/vm.sh ssh $A pending list"
  vcheck "$1: nobody, who is not in agentbox-admin, can't" <<EOF
! runuser -u nobody -- $A pending list
EOF
  vcheck "$1: the drop-in is root:root 0644; sshd -T, also for boxadmin's login, shows AllowAgentForwarding no" <<EOF
[ "\$(stat -c %U:%G:%a $D)" = root:root:644 ] && grep -qx 'AllowAgentForwarding no' $D && sshd -T | grep -qix 'allowagentforwarding no' &&
  sshd -T -C user=boxadmin,host=localhost,addr=127.0.0.1 | grep -qix 'allowagentforwarding no'
EOF
  hcheck "$1: ssh -A with the gate's agent: the box gets no agent" refused
  vcheck "$1: reconcile ran this boot, and no unit failed" <<'EOF'
[ "$(systemctl is-active agentbox-reconcile.service)" = active ] && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
}
# #133's helpers. AS: auditd's producer sockets. taint SUBJECT...: one TAINT record each, as rootd, so the chain holds
# records the rewrites find by subject; with a 512-byte source, ten of them fill more than a 4 KiB segment. approved
# NAME: an admin's approver add of a new throwaway key, NAME, which the Mac's CLI approves with the last 8 characters
# of its fingerprint typed; the add runs.
AS="agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket"
taint() { src=$(printf 'sign-gate-%502s' '' | tr ' ' s); { echo set -e; for t; do
    echo "$A audit send --socket /run/agentbox-audit/rootd.sock '{\"type\":\"TAINT\",\"subject\":\"$t\",\"source\":\"$src\"}'"; done; } | root; }
approved() { ssh-keygen -q -t ed25519 -N "" -C "sign-gate-$1" -f "$AG/$1" < /dev/null && add "$1" "$AG/$1.pub" && cat "$VM/sg-add.out" && [ -n "$P" ] ||
    return 1
  fp=$(ssh-keygen -lf "$AG/$1.pub" | cut -d ' ' -f 2) && fp=${fp#"${fp%????????}"}
  lap "$1" "$fp" approve --box sgbox --ssh-config "$L/ssh.conf" --key "$VM/id_vm" "$P"
  cat "$L/$1.out" "$L/$1.err"; [ "$(cat "$L/$1.rc")" = 0 ] && waits "$P" executed; }
# step NAME PREFIX: TAINT records for PREFIX1 to PREFIX10, then approved NAME
step() { taint $(seq -f "$2%g" 10) && approved "$1"; }
# two_heads: the heads file has two lines for sgbox, the second one's head in a later segment
two_heads() { python3 - "$L/home/.agentbox/heads" <<'PY'
import json, sys
h = [json.loads(line) for line in open(sys.argv[1])]
print(h)
sys.exit(not (len(h) == 2 and all(x["box"] == "sgbox" for x in h) and h[0]["segment"] < h[1]["segment"] and h[0]["seq"] < h[1]["seq"]))
PY
}
# hverify NAME BOX: the Mac's agentbox audit verify --heads of the heads file for BOX, through the gate's ssh config.
# passes NAME: it exits 0, and the chain holds both heads. fails NAME: it exits 1 because the chain fails, or because
# the newest head fails and the other holds.
hverify() { lap "$1" "" audit verify --heads "$L/home/.agentbox/heads" --box "$2" --ssh-config "$L/ssh.conf"; cat "$L/$1.out" "$L/$1.err"; }
passes() { hverify "$1" sgbox; [ "$(cat "$L/$1.rc")" = 0 ] && grep -q '^audit verify: heads: OK: the chain holds the 2 heads saved for sgbox,' "$L/$1.out"; }
fails() { hverify "$1" sgbox; [ "$(cat "$L/$1.rc")" = 1 ] || return 1
  ! grep -q '^agentbox: audit verify: FAILED: ' "$L/$1.err" || return 0
  newest=$(sed -n '2s/^{"box":"sgbox","id":"\(pnd_[0-9A-Z]*\)".*/\1/p' "$L/home/.agentbox/heads")
  grep -qx 'agentbox: audit verify: heads: FAILED: 1 of the 2 heads saved for sgbox' "$L/$1.err" &&
    [ "$(grep -c '^audit verify: the head saved for ' "$L/$1.out")" = 1 ] && grep -q "^audit verify: the head saved for $newest, " "$L/$1.out"; }
# noline: for sgbox2, which no heads line names, it exits 1 before any ssh. no_start: it exits 1, as the chain doesn't
# start at seg-000001
noline() { hverify noline sgbox2; [ "$(cat "$L/noline.rc")" = 1 ] && grep -q ' holds no head saved for sgbox2$' "$L/noline.err"; }
no_start() { hverify no1 sgbox; [ "$(cat "$L/no1.rc")" = 1 ] &&
  grep -qx 'agentbox: audit verify: FAILED: segment seg-000001.jsonl is missing: the chain starts there' "$L/no1.err"; }
# rewritten EDIT: the segments the backup holds put back and sealed as rootd seals them, then rewritten as rewrite.py's
# EDIT says, with auditd stopped
rewritten() { root <<EOF
set -e
D=/var/lib/agentbox/audit
for f in \$D/seg-*.jsonl; do chattr -i -a "\$f"; done
rm -f \$D/seg-*.jsonl
cp -p /run/sg/bak/seg-*.jsonl \$D/
last=\$(ls \$D | grep '^seg-[0-9]*\.jsonl\$' | sort | tail -n 1)
for f in \$(ls \$D | grep '^seg-[0-9]*\.jsonl\$'); do if [ "\$f" = "\$last" ]; then chattr +a "\$D/\$f"; else chattr +i "\$D/\$f"; fi; done
[ -z "$1" ] || python3 /run/sg/rewrite.py \$D $1
EOF
}

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  mkdir -p "$VM/release" && cp "$R"/agentbox-cli-* "$VM/release/" # the laptop stage takes the CLI of the box's release
  rm -rf "$R"
  # install.sh only enables: run the new reconcile, and restart the daemons that pending list talks to on the new binary
  echo "sh /tmp/rel/install.sh --from-firstboot && $A reconcile && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
checks)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  KEY=$(cut -d ' ' -f 1,2 "$VM/id_vm.pub") HOSTFP=$(ssh-keygen -lf "$VM/id_vm.pub" | cut -d ' ' -f 2)
  agent_up
  up
  CHECKED=1
  echo 'mkdir -p /run/sg' | root
  keeps install
  vcheck "with the drop-in moved aside and sshd reloaded..." <<EOF
mv $D /run/sg/dropin && systemctl try-reload-or-restart ssh.service && sshd -T | grep -qix 'allowagentforwarding yes'
EOF
  hcheck "  ... ssh -A gets the gate's agent on the box" forwarded
  vcheck "  ... reconcile writes it back, root:root 0644, and reloads sshd" <<EOF
$A reconcile && cmp $D /run/sg/dropin && [ "\$(stat -c %U:%G:%a $D)" = root:root:644 ] && sshd -T | grep -qix 'allowagentforwarding no'
EOF
  hcheck "  ... and the box gets no agent again" refused
  reconcile_fails "a planted 10- file with AllowAgentForwarding yes" /etc/ssh/sshd_config.d/10-sign-gate.conf \
    'AllowAgentForwarding yes' 'gives AllowAgentForwarding "yes"'
  reconcile_fails "a planted Match User boxadmin block that sets it" /etc/ssh/sshd_config.d/60-sign-gate.conf \
    "$(printf 'Match User boxadmin\n    AllowAgentForwarding yes')" 'user=boxadmin,host=localhost,addr=127.0.0.1 gives AllowAgentForwarding "yes"'
  reconcile_fails "a planted Match Address block, which no sshd -T run here matches" /etc/ssh/sshd_config.d/60-sign-gate.conf \
    "$(printf 'Match Address 192.0.2.0/24\n    AllowAgentForwarding yes')" '60-sign-gate.conf line 2: a Match block sets AllowAgentForwarding'
  # #565: ssh.service runs sshd -D $SSHD_OPTS, with SSHD_OPTS from /etc/default/ssh, and an -o there overrides every
  # config file. sshd only reads its command line when it starts: a reload re-runs it with the one it had.
  reconcile_fails "a planted SSHD_OPTS=\"-o AllowAgentForwarding=yes\" in /etc/default/ssh" /etc/default/ssh \
    'SSHD_OPTS="-o AllowAgentForwarding=yes"' '/etc/default/ssh line 1: SSHD_OPTS must be empty'
  vcheck "with that SSHD_OPTS planted and ssh.service restarted, sshd -T still shows AllowAgentForwarding no..." <<EOF
cp -p /etc/default/ssh /run/sg/default-ssh && echo 'SSHD_OPTS="-o AllowAgentForwarding=yes"' >> /etc/default/ssh &&
  systemctl restart ssh.service && grep -qx 'AllowAgentForwarding no' $D && sshd -T | grep -qix 'allowagentforwarding no'
EOF
  hcheck "  ... yet ssh -A gets the gate's agent on the box" forwarded
  vcheck "  ... with the file put back and sshd reloaded..." <<'EOF'
cp -p /run/sg/default-ssh /etc/default/ssh && sleep 1 && t=$(date +%s) && systemctl reload ssh.service || exit 1
for i in $(seq 20); do journalctl -u ssh.service --since @$t -o cat | grep -q '^Received SIGHUP; restarting' && exit 0; sleep 0.5; done; exit 1
EOF
  hcheck "  ... ssh -A still gets it: the reload kept sshd's command line" forwarded
  vcheck "  ... and once ssh.service restarts..." <<'EOF'
systemctl restart ssh.service
EOF
  hcheck "  ... the box gets no agent again" refused
  # reconcile writes the drop-in at every boot: an edit is gone after the reboot
  echo "cp $D /var/tmp/sign-gate-dropin && echo '# edited' >> $D" | root >>"$LOG" 2>&1 || :
  old=$(bootid)
  echo 'systemctl reboot' | root >/dev/null 2>&1 || :
  wait_boot "$old" 900 || die "no SSH after the reboot"
  settle
  vcheck "after a reboot: reconcile wrote the edited drop-in back" <<EOF
cmp $D /var/tmp/sign-gate-dropin && rm /var/tmp/sign-gate-dropin
EOF
  keeps "after a reboot"
  echo 'journalctl -b -u agentbox-reconcile.service -u ssh.service -o short-precise --no-pager' | root > "$VM/sign-gate-journal.txt" 2>&1 || :
  vm_off ;;
sshsig)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  KEY=$(cut -d ' ' -f 1,2 "$VM/id_vm.pub") HOSTFP=$(ssh-keygen -lf "$VM/id_vm.pub" | cut -d ' ' -f 2)
  agent_up
  for k in gate other bg; do ssh-keygen -q -t ed25519 -N "" -C "sign-gate-$k" -f "$AG/$k" < /dev/null; done
  up
  CHECKED=1
  echo 'mkdir -p /run/sg' | root
  vcheck "#24: approver #1 is boxadmin with the VM key, $HOSTFP, imported once as an audited add, in rootd's first boot" <<EOF
python3 - "$KEY" "$HOSTFP" <<'PY'
import glob, json, sqlite3, subprocess, sys
key, fp = sys.argv[1:]
rows = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute(
    "select name, ssh_pub, fingerprint, revoked_at from approvers order by created_at").fetchall()
out = subprocess.run(["journalctl", "-u", "agentbox-rootd.service", "-o", "json", "--no-pager", "-q"], capture_output=True, text=True).stdout
log = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
line = "approver #1 boxadmin (%s) imported from /etc/agentbox/approver-1.pub" % fp
imported = [e["_BOOT_ID"] for e in log if e.get("MESSAGE", "").endswith(" " + line)]  # after Go's log date
first = log[0]["_BOOT_ID"] if log else ""
intents = []
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body", {})
        if r.get("type") == "INTENT" and b.get("name") == "approver.add" and b.get("args") == {"name": "boxadmin", "sshPub": key}:
            intents.append(b.get("origin"))
checks = {"boxadmin's seed key first": rows[:1] == [("boxadmin", key, fp, None)],
          "imported once, in rootd's first boot": imported == [first] and first != "",
          "an audited add, origin admin": intents == ["admin"]}
print(checks, rows, imported, first)
sys.exit(not all(checks.values()))
PY
EOF
  add gate "$AG/gate.pub"
  hcheck "#24: an admin's approver add makes a P that waits for a signature; gate is no approver yet" waiting
  for ns in file git agentbox-approve-batch-v1; do
    hcheck "PLAN-G5: approver #1's signature under -n $ns is bad_signature, and the row stays pending" refused_ns "$ns"
  done
  hcheck "PLAN-G5: under -n agentbox-approve-v1 it approves at commit; the add runs, and gate is an approver" approved_v1
  vcheck "#24: the approval's INTENT carries signer boxadmin:ssh and the signature; ssh-keygen -Y verify takes its armor over H" <<EOF
python3 - $P > /run/sg/intent.sig <<'PY'
import glob, json, sys
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body", {})
        if r.get("type") == "INTENT" and b.get("opId") == sys.argv[1] and b.get("signer") == "boxadmin:ssh" and b.get("sig", {}).get("kind") == "ssh":
            sys.stdout.write(b["sig"]["armored"])
            sys.exit(0)
sys.exit(1)
PY
echo "boxadmin $KEY" > /run/sg/allowed && printf %s $H | ssh-keygen -Y verify -f /run/sg/allowed -I boxadmin -n agentbox-approve-v1 -s /run/sg/intent.sig
EOF
  add gate2 "$AG/other.pub"
  hcheck "#24: approver remove --name gate, as the admin, revokes it" sh -c "hack/vm.sh ssh '$A approver remove --name gate' | grep -q '\"ok\":true'"
  hcheck "#24: a signature by the removed key is unknown_signer, and the row stays pending" removed
  hcheck "#24: the removed key can't come back: its name and its key are refused, as the admin and as root" no_return
  vcheck "#24: break-glass: root's approver add is at once, with an ALERT in the journal and the audit chain, and one ntfy alert" <<EOF
t=\$(date +%s); sleep 1
r=\$($A approver add --name bg --pub '$(cat "$AG/bg.pub")') && echo "\$r" && echo "\$r" | grep -q '"ok":true' && $A approver list | grep -q '"name":"bg"' || exit 1
python3 - "\$t" <<'PY'
import glob, sqlite3, subprocess, sys, time
msg = "root added approver bg ("
for _ in range(50):
    log = subprocess.run(["journalctl", "-u", "agentbox-rootd.service", "--since", "@" + sys.argv[1], "-o", "cat", "--no-pager"],
                         capture_output=True, text=True).stdout.splitlines()
    sent = [l for l in log if "alert sent: " + msg in l]  # rootd's lines start with Go's log date
    queued = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute(
        "select count(*) from alert_outbox where msg like ?", (msg + "%",)).fetchone()[0]
    alert = [l for l in log if "ALERT " + msg in l]
    chain = any('"reason":"approver_break_glass"' in l and '"name":"bg"' in l for f in glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")
                for l in open(f, errors="replace"))
    if len(alert) == 1 and chain and (len(sent), queued) in ((1, 0), (0, 1)):
        print(alert, sent, queued)
        sys.exit(0)
    time.sleep(0.3)
print(alert, sent, queued, chain)
sys.exit(1)
PY
EOF
  hcheck "#24: ssh -A with the gate's agent: the box gets no agent" refused
  echo 'journalctl -b -u agentbox-rootd.service -o short-precise --no-pager' | root > "$VM/sign-gate-rootd.txt" 2>&1 || :
  vm_off ;;
laptop)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  agent_up
  L=$AG/l RF=$((7950 + ${AGENTBOX_VM_ID:-0})) NOROW=pnd_00000000000000000000000000
  mkdir -p "$L/bin" "$L/home"
  up
  CHECKED=1
  # the box: the wrapper and its edits, a test drop-in that runs tasks as sh, agent sl, and its task that makes two
  # local repos of new names, pushes a commit to each and asks for two merges; it prints each one's repo, pending id
  # and OID. A run that stopped early may have left the wrapper mounted or the drop-in moved aside.
  root > "$L/setup.out" 2>>"$LOG" <<'EOF' || :
set -eu
B=/var/lib/agentbox/current/bin/agentbox WS=/var/lib/agentbox/data/workspaces/sl
install -d -m 0755 /run/sg && install -d -o boxadmin -g "$(id -gn boxadmin)" -m 0700 /run/sg/l
while findmnt -rn "$(readlink -f $B)" >/dev/null 2>&1; do umount $B; done
[ -f /etc/ssh/sshd_config.d/50-agentbox.conf ] || $B reconcile >&2
install -m 0755 $B /run/sg/agentbox.real
cat > /run/sg/agentbox-gate <<'CMD'
#!/bin/sh
# the sign gate's stand-in for the box CLI while it is bind-mounted over it (#352): for the laptop's pending calls it
# notes what the session sees, and it edits pending get's reply as /run/sg/l/mode says; it runs the real CLI
L=/run/sg/l
case "$1 $2" in "pending get"|"pending approve") ;; *) exec /run/sg/agentbox.real "$@" ;; esac
{ echo "agent=${SSH_AUTH_SOCK:-unset} tty=${SSH_TTY:-unset}"; if [ -t 0 ]; then echo stdin=tty; else echo stdin=notty; fi; ss -ltnH; } >> $L/session 2>&1
[ "$2" = get ] || exec /run/sg/agentbox.real "$@"
/run/sg/agentbox.real "$@" > $L/reply; rc=$?
python3 /run/sg/edit.py "$(cat $L/mode)" < $L/reply
exit $rc
CMD
cat > /run/sg/edit.py <<'PY'
# the sign gate's edits of pending get's reply (#352), named by argv[1]; none passes it through
import hashlib, json, sys
mode, raw = sys.argv[1], sys.stdin.buffer.read()
if mode in ("none", "lines"):
    sys.stdout.buffer.write(raw * (2 if mode == "lines" else 1))
    sys.exit(0)
r = json.loads(raw)
p = r["p"]
if mode == "p":  # one byte of the source OID
    i = p.index('"srcOid":"') + 10
    r["p"] = p[:i] + ("1" if p[i] == "0" else "0") + p[i + 1:]
elif mode == "h":
    r["h"] = ("1" if r["h"][0] == "0" else "0") + r["h"][1:]
elif mode == "digest":
    r["registryDigest"] = "0" * 64
elif mode == "spaced":  # the same P, re-spaced, with an h that matches its bytes
    r["p"] = json.dumps(json.loads(p), indent=1)
    r["h"] = hashlib.sha256(r["p"].encode()).hexdigest()
elif mode == "plaintext":
    r["plaintext"]["title"] = "a text P does not hash"
elif mode == "state":
    r["state"] = "approved"
elif mode == "id":
    r["id"] = "pnd_" + "0" * 26
sys.stdout.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
chmod 0755 /run/sg/agentbox-gate && echo none > /run/sg/l/mode && : > /run/sg/l/session && chown boxadmin /run/sg/l/mode /run/sg/l/session
mkdir -p /run/systemd/system/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-sign-gate.conf
systemctl daemon-reload && systemctl restart agentboxd.service
$B agent list | grep -q '"name":"sl"' || $B agent add --name sl >&2
i=0; until $B status | grep -q "^  agents: .*\"sl\""; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done # its copy of the task image
n=$(date +%s) && echo "l${n}a l${n}b" > $WS/repos && chmod 0644 $WS/repos
$B task new --agent sl --cli sh --deadline 5m > /run/sg/new.out <<'S'
op() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" > "/workspace/$3" 2>&1 || :; }
for p in $(cat /workspace/repos); do
  op repo.create "{\"name\":\"$p\"}" create-$p
  cd / && rm -rf /workspace/w && git init -q -b main /workspace/w && cd /workspace/w && git config user.email t@t.example && git config user.name t
  echo "$p" > f.txt && git add f.txt && git commit -qm "$p" && git rev-parse HEAD > /workspace/$p.oid
  git push -q http://127.0.0.1:8082/$p HEAD:refs/heads/agent/sl/$p > /workspace/push-$p.out 2>&1
  op repo.merge "{\"p\":\"$p\",\"srcOid\":\"$(cat /workspace/$p.oid)\",\"dstOid\":\"0000000000000000000000000000000000000000\"}" merge-$p
done
S
cat /run/sg/new.out >&2
t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /run/sg/new.out) i=0
until $B task list | python3 -c 'import json, sys; sys.exit(not [x for x in json.load(sys.stdin)["tasks"] if x["task"] == sys.argv[1] and x.get("end_reason")])' "$t"; do
  i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.3
done
i=0
for p in $(cat $WS/repos); do
  cat $WS/create-$p $WS/push-$p.out $WS/merge-$p >&2 || :
  i=$((i+1)) && echo "$i $p $(grep -o '"id":"pnd_[0-9A-Z]*"' $WS/merge-$p | head -1 | cut -d'"' -f4) $(cat $WS/$p.oid)"
done
EOF
  cat "$L/setup.out" >>"$LOG"
  R1=$(awk '$1 == 1 {print $2}' "$L/setup.out") P1=$(awk '$1 == 1 {print $3}' "$L/setup.out") O1=$(awk '$1 == 1 {print $4}' "$L/setup.out")
  R2=$(awk '$1 == 2 {print $2}' "$L/setup.out") P2=$(awk '$1 == 2 {print $3}' "$L/setup.out") O2=$(awk '$1 == 2 {print $4}' "$L/setup.out")
  hcheck "#352: a task of sl makes two local repos, pushes a commit to each and asks for two merges, which wait for a signature" asked
  [ -n "$P1" ] && [ -n "$P2" ] || die "no merge waits for a signature; see $LOG"
  # the laptop: the release's CLI for the Mac, stubs and a logging ssh-keygen first on PATH, and the gate's ssh config
  lap_cli "#352" sgbox sghostile
  {
    # each option the CLI pins, the other way
    printf 'Host sghostile\n  ForwardAgent yes\n  ForwardX11 yes\n  RemoteForward 127.0.0.1:%s 127.0.0.1:22\n  LocalForward %s 127.0.0.1:22\n' "$RF" "$L/lf.sock"
    printf '  RequestTTY force\n  PermitLocalCommand yes\n  LocalCommand touch %s\n  RemoteCommand touch /run/sg/l/remote-command\n' "$L/local-command"
    printf '  SessionType none\n  StdinNull yes\n  ForkAfterAuthentication yes\n'
  } >> "$L/ssh.conf"
  /usr/bin/ssh -V >>"$LOG" 2>&1
  hack/vm.sh ssh "$A pending get --json --id $P1" > "$L/get1.json" && hack/vm.sh ssh "$A pending get --json --id $P2" > "$L/get2.json" ||
    die "pending get of the merges failed"
  # edited replies, through the wrapper
  echo "mount --bind /run/sg/agentbox-gate $A" | root >>"$LOG" 2>&1 || die "could not bind-mount the wrapper over $A"
  for e in p:hash_mismatch h:hash_mismatch digest:registry_mismatch spaced:not_canonical plaintext:hash_mismatch lines:bad_reply \
    state:approval_stale id:approval_stale; do
    case ${e%%:*} in p) w="a byte of p changed" ;; h) w="a byte of h changed" ;; digest) w="another registryDigest" ;;
      spaced) w="a re-spaced p with a matching h" ;; plaintext) w="an extra plaintext" ;; lines) w="two lines" ;;
      state) w="another state" ;; id) w="another id" ;; esac
    hcheck "#352: pending get's reply with $w refuses with ${e#*:}, before ssh-keygen and with no heads line; the merge still waits" \
      edited "${e%%:*}" "${e#*:}"
  done
  echo "umount $A && echo none > /run/sg/l/mode" | root >>"$LOG" 2>&1 || die "could not unmount the wrapper from $A"
  # the box CLI itself from here, until the hostile config
  hcheck "#352: an id the box has no row for refuses with the box's not_found, before ssh-keygen" refuses notfound sgbox "$NOROW" not_found
  hcheck "#352: a wrong srcOid prefix, another commit's, is typed_mismatch: nothing signed, no heads line, the merge still waits" mismatch
  hcheck "#352: the right prefix approves the first merge after one ssh-keygen run, and the merge runs: sl/$R1's main holds the commit" \
    approves ok sgbox "$P1" "$O1" "$R1"
  hcheck "  ... after one heads line {box, id, h, segment, seq, hash, signedAt} with P's auditHead, 0600 in a 0700 dir" headline 1 sgbox "$L/get1.json"
  vcheck "#352: with the drop-in moved aside and sshd reloaded, only the CLI's pins keep an agent off the box..." <<EOF
mv $D /run/sg/dropin && systemctl try-reload-or-restart ssh.service && sshd -T | grep -qix 'allowagentforwarding yes' && mount --bind /run/sg/agentbox-gate $A
EOF
  clear_session
  hcheck "  ... plain ssh with the hostile config gives its session an agent, a tty and the remote forward, and runs its local command" \
    hostile_seen
  clear_session
  hcheck "#352: the hostile config changes nothing for the CLI: it approves the second merge, which runs" approves hostile sghostile "$P2" "$O2" "$R2"
  hcheck "  ... its sessions saw no agent, no tty and no forward, and neither its local nor its remote command ran" hostile_kept_out
  hcheck "  ... after the second heads line" headline 2 sghostile "$L/get2.json"
  vcheck "  ... reconcile writes the drop-in back and reloads sshd" <<EOF
umount $A && $A reconcile && cmp $D /run/sg/dropin && sshd -T | grep -qix 'allowagentforwarding no'
EOF
  hcheck "  ... and the box gets no agent again" refused
  hcheck "#352: the stub git, less, more and vi never ran" sh -c "[ ! -e '$L/ran' ]"
  vm_off ;;
heads)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  agent_up
  L=$AG/h
  mkdir -p "$L/bin" "$L/home"
  up
  CHECKED=1
  echo 'mkdir -p /run/sg' | root
  hack/vm.sh ssh 'cat > /tmp/sign-gate-rewrite.py' < hack/sign-gate/rewrite.py &&
    echo 'install -m 0755 /tmp/sign-gate-rewrite.py /run/sg/rewrite.py' | root || die "could not put rewrite.py on the box"
  vcheck "#133: auditd runs on 4 KiB segments, from a drop-in" <<EOF
mkdir -p /run/systemd/system/agentbox-auditd.service.d &&
  printf '[Service]\nExecStart=\nExecStart=$A auditd --segment-bytes 4096\n' > /run/systemd/system/agentbox-auditd.service.d/50-sign-gate.conf &&
  systemctl daemon-reload && systemctl restart agentbox-auditd.service && systemctl show -P ExecStart agentbox-auditd.service | grep -q 'segment-bytes 4096'
EOF
  lap_cli "#133" sgbox sgbox2
  hcheck "#133: ten TAINT records as rootd, then an approver add, which the Mac's CLI approves" step sgh1 task:sg-pre
  hcheck "  ... ten more, then a second approver add, approved the same way" step sgh2 task:sg-mid
  hcheck "  ... and ten more after it" taint $(seq -f task:sg-post%g 10)
  hcheck "#133: the heads file has a line for each approval, the second one's head in a later segment" two_heads
  hcheck "#133: an untouched box: the Mac's audit verify --heads, over ssh, passes" passes untouched
  vcheck "  ... and so does the box's own audit verify" <<EOF
$A audit verify
EOF
  hcheck "#133: the same box as sgbox2, a name no heads line has, fails" noline
  vcheck "#133: with auditd and its sockets stopped, the segments go to a backup" <<EOF
systemctl stop agentbox-auditd.service $AS && rm -rf /run/sg/bak && mkdir /run/sg/bak && cp -p /var/lib/agentbox/audit/seg-*.jsonl /run/sg/bak/ &&
  ls -l /run/sg/bak
EOF
  hcheck "#133: root drops a TAINT record before the newest head and re-seals the chain after it..." rewritten "drop task:sg-mid1"
  vcheck "  ... the box's own audit verify passes" <<EOF
$A audit verify
EOF
  hcheck "  ... the Mac's fails, on the newest head alone" fails dropped
  hcheck "#133: root cuts the chain before that record..." rewritten "cut task:sg-mid1"
  vcheck "  ... the box's own audit verify passes" <<EOF
$A audit verify
EOF
  hcheck "  ... the Mac's fails, on the newest head alone" fails cut
  hcheck "#133: root deletes seg-000001..." rewritten del1
  vcheck "  ... the box's own audit verify fails" <<EOF
$A audit verify; [ \$? = 1 ]
EOF
  hcheck "  ... and so does the Mac's, as the chain no longer starts there" no_start
  hcheck "#133: root drops a TAINT record after the newest head and re-seals the chain after it..." rewritten "drop task:sg-post1"
  vcheck "  ... the box's own audit verify passes" <<EOF
$A audit verify
EOF
  hcheck "  ... and so does the Mac's: a saved head proves only the history before it" passes after
  hcheck "#133: the segments back from the backup, as they were" rewritten ""
  vcheck "  ... auditd and its sockets start on them, and the box's own audit verify passes" <<EOF
systemctl start $AS agentbox-auditd.service && $A audit verify
EOF
  vcheck "#133: audit.head on agentboxd's socket is a violation, with no head" <<EOF
r=\$(runuser -u agentbox -- $A audit send --socket /run/agentbox-audit/agentboxd.sock '{"type":"audit.head"}'); echo "\$r"
echo "\$r" | grep -q '"code":"VIOLATION"' && ! echo "\$r" | grep -q '"head"' &&
  grep -h '"type":"violation"' /var/lib/agentbox/audit/seg-*.jsonl | grep -F '"producer":"agentboxd"' | grep -qF '"reason":"audit.head is rootd'
EOF
  vcheck "#133: back on the shipped unit, auditd ACKs, and the box's own audit verify passes" <<EOF
rm -f /run/systemd/system/agentbox-auditd.service.d/50-sign-gate.conf && systemctl daemon-reload && systemctl restart agentbox-auditd.service &&
  $A audit send --socket /run/agentbox-audit/rootd.sock '{"type":"TAINT","subject":"task:sg-end","source":"sign-gate"}' && $A audit verify
EOF
  hcheck "  ... and so does the Mac's" passes end
  echo 'journalctl -b -u agentbox-auditd.service -u agentbox-rootd.service -o short-precise --no-pager' | root > "$VM/sign-gate-heads.txt" 2>&1 || :
  vm_off ;;
*) die "unknown stage $s (install, release, checks, sshsig, laptop, heads)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "sign gate failed; see $OUT and $LOG"
log "sign gate: all checks passed"
