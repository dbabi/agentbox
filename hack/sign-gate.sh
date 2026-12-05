#!/bin/sh
# Signed approvals gate (PLAN.md row 9-10; ARCHITECTURE.md §5.3, §5.4; issue #343) on the local arm64 QEMU VM, none
# mode, through the real seed, firstboot, reconcile and sshd.
#   hack/sign-gate.sh [install|release|checks|sshsig ...]   default: install checks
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
#          AllowAgentForwarding yes, a planted Match User boxadmin block that sets it, and a Match Address block that
#          only reconcile's own scan of the config sees, each fail reconcile, which then reloads nothing: the
#          forwarded agent stays refused. After a reboot, with the drop-in edited first, reconcile has written it
#          back and the rest still holds.
# sshsig   #24: approver #1 is boxadmin with the VM key, imported as an audited add in rootd's first boot. An admin's
#          approver add waits for a signature: the VM key's -n file, -n git and batch-namespace signatures are
#          bad_signature and leave it pending, and -n agentbox-approve-v1 approves it at commit; the add then runs.
#          Its INTENT carries the signature, and ssh-keygen -Y verify takes the armor over H. A removed key is
#          unknown_signer, and its name and key can't come back, as the admin or as root. Root's add is at once, with
#          an ALERT and one ntfy alert. ssh -A with the gate's agent still gets no agent. The keys are the VM key
#          (approver #1) and throwaways made here, never the operator's.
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
refused() { o=$(fwd 'echo "sock=${SSH_AUTH_SOCK:-unset}"; ssh-add -l; echo "rc=$?"' 2>&1) || :; echo "$o"
  case $o in *sock=unset*rc=2*) ;; *) return 1 ;; esac; }
forwarded() { o=$(fwd 'echo "sock=${SSH_AUTH_SOCK:-unset}"; ssh-add -l; echo "rc=$?"' 2>&1) || :; echo "$o"
  case $o in *sock=/*"$AGFP"*rc=0*) ;; *) return 1 ;; esac; }
# reconcile_fails NAME FILE BODY WANT: with FILE planted, reconcile fails naming WANT, sshd gets no reload, and the
# forwarded agent stays refused; with FILE gone, reconcile passes and reloads sshd once
reconcile_fails() {
  # sleep, then t: any earlier reload is in a second before t
  root >>"$LOG" 2>&1 <<EOF || :
sleep 1; t=\$(date +%s); echo "\$t" > /run/sg/t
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
rm $2 && sleep 1 && t=\$(date +%s) && $A reconcile || exit 1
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
*) die "unknown stage $s (install, release, checks, sshsig)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "sign gate failed; see $OUT and $LOG"
log "sign gate: all checks passed"
