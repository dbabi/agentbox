#!/bin/sh
# The export of a box (ARCHITECTURE.md §3.2; issue #117) on the local QEMU VM, none mode, through the real rootd, auditd and btrfs. The
# laptop is the host: it holds the recovery key, runs agentbox export over ssh, signs with its own agentbox approve, and checks the file.
#   hack/export-gate.sh [install|release|export ...]   default: all but release
# install    hack/gate.sh none: the unattended install and the release pipeline.
# release    installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box that
#            install made.
# export     One agent has a workspace of over 300 MB, which something writes to the whole time, a repo and a task that runs. The other
#            one's workspace is tainted. An export waits for a signature, and the wrong start of the key's number signs nothing. Signed,
#            it writes one file. The recovery key opens that, and finds the two agents and the box's own audit log in it. No word of
#            the workspace is readable. On the box one INTENT names the signer, the copies are gone, the disk quotas are consistent and
#            the task still runs. An export ends with its ssh, and then nobody can sign it. It ends with a restart of rootd too. After
#            a kill of rootd, before the signature or right after the record that starts the file, no copy is left and the approval
#            ends without a file.
#            Then a new export runs.
# Not covered: the import of the file, which isn't built yet; an encrypted box, whose recovery key has nothing to do with the export's.
# The stage's tasks have no container (AGENTBOX_TEST_NO_LAUNCH). It shares the clear gate's set-up, so the git gate's GitHub stand-in
# (hack/git-gate/stub) runs on the host's loopback, port 7900+ID.
# PASS/FAIL lines go to .vm/export-gate.txt, command output to .vm/export-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install export
OUT="$VM/export-gate.txt" LOG="$VM/export-gate.log"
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
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# up PORT...: a boot that forwards PORT too
up() { { AGENTBOX_VM_FWD="$*" hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
# shellcheck disable=SC2034 # the host half reads LIB
LIB=/run/eg/lib.sh D="$VM/export-gate"
. hack/clear-gate/host.sh
# begin AGENT...: the stage's new agents, on a box that is ready
begin() {
  ready
  for a; do vcheck "$S: a new agent $a" <<EOF
renew $a
EOF
  done
}
# ready: once per run, the laptop with a new recovery key, the GitHub stand-in, and a new boot that reaches it. SUM is the key's number
ready() {
  [ -z "${CHECKED:-}" ] || return 0
  stands
  SUM=$("$L/agentbox" recovery keygen --out "$L/keys" | sed -n 's/^recovery\.pub SHA-256: \([0-9a-f]\{64\}\) .*/\1/p') && [ -n "$SUM" ] || die "make the recovery key"
  ! running || vm_off
  up "$GH_PORT"
  CHECKED=1
  halves "" pending:pg workspace:wg clear:cg export:eg
  github
  ! failed || die "the box setup failed; see $OUT and $LOG"
}
# exports NAME: the laptop asks the box for an export to $L/NAME, over an ssh of its own, XPID. What it says is in $L/NAME.err. P is the
# approval that it waits for, "" with none, and N what the laptop asks a signer for: the start of the key's number
exports() {
  hack/vm.sh ssh "$A export --to -" < "$L/keys/recovery.pub" > "$L/$1" 2> "$L/$1.err" &
  XPID=$! X=$L/$1 N=$(echo "$SUM" | cut -c 1-8) i=0
  until P=$(sed -n 's/^  agentbox approve \(pnd_[0-9A-Z]*\)$/\1/p' "$X.err") && [ -n "$P" ]; do
    i=$((i+1)); [ $i -lt 600 ] && kill -0 $XPID 2>/dev/null || break
    sleep 0.2
  done
}
# waits: the last export waits for a signature, and said so, with the key's number. torn: it has ended with an error and no whole file
waits() { cat "$X.err"; [ -n "$P" ] && kill -0 $XPID && grep -qxF "encrypting to the recovery.pub with SHA-256 $SUM" "$X.err"; }
torn() { ! wait $XPID && cat "$X.err" && ! grep '^the file is whole' "$X.err" && ! verify; }
# whole: it has ended well, and the recovery key opens its file and finds the agents ea and eb in it. SEQ and LAST are its last audit record's
whole() {
  wait $XPID && tail -n 4 "$X.err" && verify && grep -qx 'agents: ea, eb' "$X.out" &&
    grep -qxF "manifest: SHA-256 $(sed -n 's/^the file is whole\. The SHA-256 of its manifest is //p' "$X.err")" "$X.out"
  r=$?; SEQ='' LAST=''; [ $r != 0 ] || read -r SEQ LAST <<EOF
$(sed -n 's/^audit log: \([0-9]*\) records, the last with SHA-256 \([0-9a-f]*\)$/\1 \2/p' "$X.out")
EOF
  return $r
}
verify() { "$L/agentbox" export verify --key "$L/keys/recovery.key" --in "$X" > "$X.out" 2>&1; r=$?; cat "$X.out"; return $r; }
# signs: the laptop signs P, and shows the whole number of the key first. late: a signature that comes once P is closed signs nothing
signs() { laptop "$P" "$N" && grep -F "$SUM" "$L/out"; }
late() { sign "$P"; r=$(submit "$P"); echo "$r"; case $r in *'"reason":"approval_stale"'*) ;; *) return 1 ;; esac; }
secret() { ! LC_ALL=C grep -a -c "$1" "$X"; }

for S; do case $S in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  running || up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service && systemctl try-restart agentbox-git.service agentbox-proxy.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
export)
  begin ea eb
  WORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  vcheck "export: ea has a task that runs, a file of 300 MB, one with a word of its own and a repo, and something writes to its workspace from now on. eb's workspace is tainted" <<EOF
t=\$(tnew ea) && [ -n "\$t" ] && echo "\$t" > \$G/ea.task && put ea word $WORD && runuser -u ag-ea -- sh -c 'head -c 300000000 /dev/urandom > "\$1"' sh \$WS/ea/big && seed ea app &&
  bg grows ". /run/eg/lib.sh; grows" && within 10 test -s \$WS/ea/grows.2 && dirty eb note tainted && live ea "\$(cat \$G/ea.task)"
EOF
  T=$(date +%s)
  exports one
  hcheck "export: agentbox export over ssh waits for a signature, and names the key that it encrypts to" waits
  T1=$(date +%s)
  hcheck "export: the wrong start of the key's number signs nothing" wrong 00000000
  hcheck "export: the laptop's agentbox approve shows the key's whole number, and signs once its start is typed" signs
  T2=$(date +%s)
  hcheck "  ... the file is whole: the recovery key opens it, and finds the agents ea and eb and the manifest that the box named" whole
  log "the box read its data in $((T1 - T)) s, and wrote $(($(wc -c < "$X") / 1000000)) MB in $(($(date +%s) - T2)) s once that was signed, with the check of the file"
  hcheck "  ... no word of ea's workspace is readable in it" secret "$WORD"
  vcheck "  ... the last audit record in it is record ${SEQ:-?} of the box's log, and the approver signed this manifest" <<EOF
[ -n "$SEQ" ] && follows "$SEQ" "$LAST" && [ "\$(bnd $P manifest)" = "$(sed -n 's/^manifest: SHA-256 //p' "$X.out")" ]
EOF
  vcheck "  ... on the box one INTENT names the signer, the copies are gone, the disk quotas are consistent, no agent was frozen, and ea's task still runs" <<EOF
waits $P executed && [ "\$(intents $P) \$(intent $P signer)" = '1 "boxadmin:ssh"' ] && bare && calm && live ea "\$(cat \$G/ea.task)" && systemctl is-active wg-grows
EOF

  exports two
  hcheck "export: a second one waits for a signature" waits
  kill "$XPID" 2>/dev/null || :
  vcheck "  ... its ssh is killed: the approval is denied and the copies are gone within 10 s" <<EOF
waits $P denied 10 && bare && [ "\$(intents $P)" = 0 ]
EOF
  hcheck "  ... a signature for it signs nothing" late

  exports three
  hcheck "export: a third one waits for a signature right after that" waits
  vcheck "  ... rootd restarts: the approval is denied, and no copy is left" <<EOF
copies && systemctl restart agentbox-rootd.service && waits $P denied 10 && bare
EOF
  hcheck "  ... the export has ended with an error" torn

  exports four
  hcheck "export: a fourth one waits for a signature" waits
  vcheck "  ... rootd is killed: the next one deletes the copies at its start" <<EOF
p=\$(rootd) && copies && kill -9 "\$p" && within 60 again "\$p" && bare && [ "\$(rowst $P)" = pending ]
EOF
  hcheck "  ... the export has ended with an error" torn
  hcheck "  ... the laptop still signs the approval" signs
  vcheck "  ... which is refused: export_ended, with no INTENT" <<EOF
waits $P refused && [ "\$(ended $P)" = "refused export_ended 0" ]
EOF

  vcheck "export: rootd is to die right after the INTENT of the next approval" <<'EOF'
crash pending.intent
EOF
  exports five
  hcheck "  ... a fifth export waits for a signature" waits
  hcheck "  ... the laptop signs it" signs
  hcheck "  ... the export has ended with an error" torn
  vcheck "  ... rootd died, the approval ends failed, and no copy is left" <<EOF
crashed pending.intent && waits $P failed && [ "\$(intents $P)" = 1 ] && bare; r=\$?; crash && exit \$r
EOF

  exports six
  hcheck "export: after all that a sixth one waits for a signature" waits
  hcheck "  ... the laptop signs it" signs
  hcheck "  ... the file is whole" whole
  vcheck "  ... no agent was frozen the whole time, and ea's task still runs" <<EOF
systemctl stop wg-grows; waits $P executed && bare && calm && live ea "\$(cat \$G/ea.task)" && tdone ea "\$(cat \$G/ea.task)"
EOF
  stop ea eb ;;
*) die "unknown stage $S (install, release, export)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'journalctl -b -u agentbox-rootd -u agentbox-auditd -o short-precise --no-pager | tail -n 3000' | root > "$VM/export-gate-journal.txt" 2>&1 || :
! failed || die "export gate failed; see $OUT and $LOG"
log "export gate: all checks passed"
