#!/bin/sh
# The export of a box, and its import on a new one (ARCHITECTURE.md §3.2; issue #117), on the local QEMU VM, none mode
# (AGENTBOX_EXPORT_MODE=tpm2: tpm2), through the real rootd, auditd, agentboxd, agentbox-git and btrfs. The laptop is the host: it holds
# the recovery key, runs agentbox export over ssh, signs with its own agentbox approve, checks the file, and decrypts it for the import.
#   hack/export-gate.sh [install|release|export|import|update ...]   default: install export import
# install    hack/gate.sh none, or tpm2: the unattended install and the release pipeline. For import and update the box then builds its own
#            task image (OWN_IMAGE=1).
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
# import     Two agents work: tasks in containers push a clean and a tainted branch, write facts of each kind, and send each other a task
#            and a message. A task waits for the signature of a merge. One agent holds more than its disk limit. A third one is removed
#            while agentboxd can't delete the fact that it wrote. Then the box is exported and installed again, in tpm2 mode with a new
#            recovery key. The new box refuses the file while it is encrypted, with a changed manifest, with a changed audit record and cut
#            by a byte, and it has nothing of it after each of these, after a kill of rootd in the middle, after an import without
#            agentboxd, and after a power cut right after such a one. Then it takes the file, also with a limit on all agents' data that the
#            file is too large for. All is there as it was: the files with their modes, owners, times and hashes, the branches, the tasks,
#            messages and facts, the agents' numbers, users and limits. All of it is tainted. The fact of the removed agent came along too,
#            and agentbox status says that it is still to delete. Then rootd has agentboxd delete what the removed agent knew. The old
#            approval is unknown. The audit log verifies, with the old box's in it. After a reboot the agent that is over its limit gets a
#            higher one, a review shows the one commit that nobody had reviewed on the old box, and the note of a tainted task, of which the
#            phone got one message. The laptop's clears work, and a new task goes on from that branch and stays clean. It must be the last
#            stage: the new box lacks what the others set up.
# update     Three agents work as in import, on a box with a policy and disk limits of its own. Then agentbox update brings it to a newer
#            release (#1167), with a unit and a user more and a unit less, which adds a column to each database that an update copies,
#            before anything else reads it. The box keeps that one, and all is there as it was: what an export takes, and the
#            settings, the approvals, the snapshots and every subvolume beside it. The policy holds, rootd goes on with the
#            clean-up after the removed agent, and a new task goes on from an older one's branch. At the end an ordinary change of
#            Ubuntu's packages is kept too. No other stage goes after this one: its restarts end what the set-up changed in rootd
#            and agentboxd, and the box that import installs anew has the older release.
# Not covered: the import of a box with more than one earlier box in its past.
# The export stage's tasks have no container (AGENTBOX_TEST_NO_LAUNCH). All three share the clear gate's set-up, so the git gate's GitHub
# stand-in (hack/git-gate/stub) runs on the host's loopback, port 7900+ID. The tasks of import and update run in containers of the task
# image that each box builds itself (#970).
# PASS/FAIL lines go to .vm/export-gate.txt, command output to .vm/export-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install export import
STAGES=" $* " MODE=${AGENTBOX_EXPORT_MODE:-none}
case $MODE in none|tpm2) ;; *) echo "AGENTBOX_EXPORT_MODE is none or tpm2" >&2; exit 2 ;; esac
case $STAGES in *" import "*|*" update "*) export OWN_IMAGE=1 ;; esac # for each install
OUT="$VM/export-gate.txt" LOG="$VM/export-gate.log" NEWER=0.0.2-gate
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
. hack/box-update-gate/host.sh
# begin AGENT...: the stage's new agents, on a box that is ready. libs: the box halves
begin() {
  ready
  WHO=$(echo "$*" | sed 's/ /, /g')
  for a; do vcheck "$S: a new agent $a" <<EOF
renew $a
EOF
  done
}
libs() { halves "" pending:pg workspace:wg clear:cg bus:bus export:eg; }
# ready: once per run, the laptop with a new recovery key, the GitHub stand-in, and a new boot that reaches it. SUM is the key's number
ready() {
  [ -z "${CHECKED:-}" ] || return 0
  stands
  SUM=$("$L/agentbox" recovery keygen --no-passphrase --out "$L/keys" | sed -n 's/^recovery\.pub SHA-256: \([0-9a-f]\{64\}\) .*/\1/p') && [ -n "$SUM" ] || die "make the recovery key"
  ! running || vm_off
  up "$GH_PORT"
  CHECKED=1
  libs
  case $STAGES in *" import "*|*" update "*) image ;; esac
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
# whole: it has ended well, and the recovery key opens its file and finds the stage's agents in it. SEQ and LAST are its last audit record's
whole() {
  wait $XPID && tail -n 4 "$X.err" && verify && grep -qxF "agents: $WHO" "$X.out" &&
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

# plain: the last export's file, decrypted. imports CMD...: the box imports what CMD makes of that; what it says is in $L/imp
plain() { "$L/agentbox" export decrypt --key "$L/keys/recovery.key" --in "$X" 2>>"$LOG"; }
imports() { plain | "$@" | hack/vm.sh ssh "$A import" > "$L/imp" 2>&1; r=$?; cat "$L/imp"; return $r; }
# rejects WHY CMD...: that import fails, and says WHY. bounces WHY CMD...: and the box has nothing of the file then
rejects() { why=$1; shift; ! imports "$@" && grep -F "$why" "$L/imp"; }
bounces() { rejects "$@" && box blank; }
# halting: a CMD that stops in the middle of ia's big file for a while. died: the import IPID ended with rootd
halting() { head -c 50000000; sleep 15; cat; }
died() { ! wait "$IPID" && grep -F 'rootd has ended the call' "$L/imp"; }
unknown() { ! laptop "$1" yes && grep -F not_found "$L/out"; }
# checkout: this checkout as a new release on the running box, with its own install.sh
checkout() {
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service && systemctl try-restart agentbox-git.service agentbox-proxy.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V"
}
# reinstall: the box is installed again, with a new recovery key of its own if it is an encrypted one. No box takes the export of
# a newer release, so after the stage release the new box gets this checkout too
reinstall() {
  vm_off
  rm -f "$VM/keys/recovery.key" "$VM/keys/recovery.pub"
  hack/gate.sh "$MODE" >>"$LOG" 2>&1 || die "the second hack/gate.sh $MODE failed; see $VM/gate-$MODE.txt"
  up "$GH_PORT"
  case $STAGES in *" release "*) checkout ;; esac
  libs
}

# works AGENT...: the stages import and update begin with it, for ia, ib and more: a removed agent of which agentboxd still has to delete something,
# and work of each kind. CHILD is a task of ib that has answered. dirties: then tainted work of ia
works() {
  begin "$@"
  vcheck "$S: one more agent, ix, writes a fact. It is removed while agentboxd can't delete that, and agentbox status says so (#1076)" <<'EOF'
renew ix && t=$(tnew ix) && [ -n "$t" ] && rpc ix "$t" memory.write '{"scope":"agent/ix","title":"gone","body":"what a removed agent knew"}' && tdone ix "$t" && keeps ix &&
  ! $B agent remove --name ix && [ "$(facts)" = "gone active " ] && owes ix
EOF
  vcheck "$S: rootd launches tasks in the box's own task image. ia has the repos app and lib, and ib has one" <<'EOF'
launches && loads ia ib && tools ia && tools ib && seed ia app lib && seed ib app
EOF
  vcheck "$S: a clean task of ia pushes a branch, writes a fact of its own and one for the project, and sends ib a task, which answers, and a message" <<'EOF'
run ia clean <<'S' && [ "$(taint "task:$(cat $G/clean.task)") $(taint "$(wsub ia)")" = "0 0" ] && [ "$(facts)" = "gone active own active shared quarantined " ]
work app && made one && ours clean && cd /workspace && . ./bus.sh || exit 1
call memory.write '{"scope":"agent/ia","title":"own","body":"what a clean task of ia knows"}'
call memory.write '{"scope":"project/app","title":"shared","body":"what the project has to know"}'
b=$(sends ib 'sleep 5; echo the answer is 42') && call bus.message.send '{"to":"ib","parts":[{"text":"a note for ib"}]}' && waits "$b" && grep "the answer is 42" got && echo "child $b"
S
EOF
  CHILD=$(box "sed -n 's/^child //p' \$G/clean.out") || :
  P=$(box "runuser -u boxadmin -- \$B memory review --release --id \$(dbrows agentbox \$MDB \"select id from facts where title = 'shared'\" | tr -d '[]\"') | grep -o 'pnd_[0-9A-Z]*' | head -n 1") || :
  hcheck "$S: the laptop signs the release of the project's fact" laptop "$P" yes
  vcheck "  ... and it is in force" <<EOF
waits $P executed
EOF
}
dirties() {
  vcheck "$S: a further one is tainted, and so are the branch that it pushes on top of the clean one, the fact that it writes, and ia's workspace, which gets files of all sorts" <<'EOF'
run ia dirty <<'S' && [ "$(taint ref:ia/app:refs/heads/agent/ia/dirty) $(taint ref:ia/app:refs/heads/agent/ia/clean) $(taint "$(wsub ia)") $(taint "$(wsub ib)")" = "1 0 1 0" ] && [ "$(facts)" = "gone active later active own active shared active " ] && odd ia
own && work app && git checkout -q origin/agent/ia/clean && made two && ours dirty && call memory.write '{"scope":"agent/ia","title":"later","body":"what a tainted task of ia knows"}'
S
EOF
}
# boots CMD: CMD on the box, which restarts it. Then the box halves are there again
boots() {
  b=$(bootid); box "$1" >>"$LOG" || :
  wait_boot "$b" 900 || die "no SSH after a restart (see $VM/boot-*.log)"
  settle; libs
}
# migrates: in the tree of the newer release, a unit that adds a column to a table of each database. It runs after the release check, which copies
# them in an update, and before anything else opens them. From the second boot on each line fails, as the column is there. same: the
# inventories from before and after the update
migrates() {
  { printf '%s\n' '[Unit]' 'Description=one more column in each database' Requires=agentbox-release.service After=agentbox-release.service Before=agentbox-reconcile.service '[Service]' \
      Type=oneshot RemainAfterExit=yes WorkingDirectory=/var/lib/agentbox
    for table in 'rootd.db ids' 'state/state.db tasks' 'memory/memory.db facts' 'keys/spend.db spend' 'git/.state.db tainted_commits'; do
      echo "ExecStart=-/usr/bin/python3 -I -c 'import sqlite3, sys; sqlite3.connect(sys.argv[1]).execute(\"alter table \" + sys.argv[2] + \" add column of_the_new_release integer\")' $table"
    done
    printf '%s\n' '[Install]' WantedBy=multi-user.target; } > systemd/agentbox-gate-columns.service
}
same() { grep -q 'what a clean task of ia knows' "$L/before" && diff "$L/before" "$L/after"; }

for S; do case $S in
install)
  hack/gate.sh "$MODE" >>"$LOG" 2>&1 || die "hack/gate.sh $MODE failed; see $VM/gate-$MODE.txt"
  log "PASS install: hack/gate.sh $MODE (install, release pipeline, firstboot, no failed units)" ;;
release)
  running || up
  checkout ;;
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
import)
  # --- the old box, with work of each kind ---
  works ia ib
  vcheck "import: a second task of ia asks for a merge, and waits for the signature" <<EOF
o=\$(script ia '. ./bus.sh; git clone -q http://127.0.0.1:8082/app /tmp/app && cd /tmp/app && call repo.merge "{\"p\":\"app\",\"srcOid\":\"\$(git rev-parse origin/agent/ia/clean)\",\"dstOid\":\"\$(git rev-parse origin/main)\"}"; sleep 900') &&
  [ -n "\$o" ] && echo "\$o" > \$G/open && within 60 waiting "\$o"
EOF
  OLD=$(box 'sq "select id from pending where task = ?" "$(cat $G/open)"') || :
  dirties
  vcheck "import: ia gets a disk limit that is below what it holds, as it would have on a smaller disk, and ib one of its own" <<'EOF'
btrfs filesystem sync $M && $B agent add --name ia --disk-bytes 150000000 >/dev/null && $B agent add --name ib --disk-bytes 9000000000 >/dev/null &&
  echo "$(quotaof ia max_exclusive) $(quotaof ib max_exclusive), ia holds $(quotaof ia exclusive)" && [ "$(quotaof ia max_exclusive) $(quotaof ib max_exclusive)" = "150000000 9000000000" ] && [ "$(quotaof ia exclusive)" -gt 200000000 ]
EOF
  box 'inventory ia ib' > "$L/before" || log "FAIL import: the inventory of the old box (see $LOG)"
  exports old
  hcheck "import: an export of the old box waits for a signature" waits
  hcheck "  ... the laptop signs it" signs
  hcheck "  ... the file is whole: the recovery key opens it, and finds the agents ia and ib" whole
  MAN=$(sed -n 's/^manifest: SHA-256 //p' "$X.out") SIZE=$(plain | wc -c | tr -d ' ')

  # --- the machine installed again ---
  reinstall
  vcheck "import: the box is new, and has nothing of the old one" <<'EOF'
setup && blank
EOF
  hcheck "import: the box refuses the file while it is encrypted" bounces 'the file is still encrypted' cat "$X"
  hcheck "import: the box refuses a file whose manifest has another name for an agent than the signed one" bounces "isn't of this manifest" perl -pe 's/"name":"ib"/"name":"ic"/'
  hcheck "import: the box refuses a file with changed records in the audit log" bounces 'its bytes are not the ones that the manifest has' perl -pe 's/"type":"INTENT"/"type":"INTENX"/'
  hcheck "import: the box refuses a file without its last byte" bounces 'it ends too early' head -c $((SIZE - 1))
  imports halting >>"$LOG" 2>&1 &
  IPID=$!
  vcheck "import: rootd is killed while the file comes in: the next one deletes what came" <<'EOF'
p=$(rootd) && within 60 half && kill -9 "$p" && within 60 again "$p" && within 60 blank
EOF
  hcheck "  ... the import has ended with an error" died
  vcheck "import: agentboxd is off" <<'EOF'
systemctl stop agentboxd.service agentboxd-svc-gate.socket
EOF
  hcheck "  ... an import ends with an error" rejects 'import: agentboxd: ' cat
  vcheck "  ... no agent can be added, as what it had restored waits for agentboxd, also when rootd dies. It goes once agentboxd is back" <<'EOF'
test -e $M/.import && ! $B agent add --name late && p=$(rootd) && kill -9 "$p" && within 60 again "$p" && sleep 12 && test -e $M/.import && systemctl start agentboxd-svc-gate.socket agentboxd.service && within 60 blank
EOF
  vcheck "import: agentboxd is off once more" <<'EOF'
systemctl stop agentboxd.service agentboxd-svc-gate.socket
EOF
  hcheck "  ... an import ends with an error" rejects 'import: agentboxd: ' cat
  b=$(bootid)
  hack/vm.sh cut >>"$LOG" 2>&1 || die "vm.sh cut failed"
  wait_boot "$b" 900 || die "no SSH after the power cut (see $VM/boot-*.log)"
  settle; libs
  vcheck "  ... the power is cut right then: the box starts with no failed unit, and what had come goes" <<'EOF'
[ "$(systemctl is-system-running)" = running ] && within 60 blank && setup && $B audit verify
EOF
  vcheck "import: agentboxd can't delete a fact of ix here either, for now" <<'EOF'
keeps ix
EOF
  vcheck "import: the agents' data together are at their limit, as rootd's quota check can leave it while a large file comes in" <<'EOF'
# btrfs frees a deleted subvolume only later, which would make room again
btrfs subvolume sync $M && btrfs filesystem sync $M && o=$(qg 2/0 referenced) && [ "$o" -gt 0 ] && btrfs qgroup limit "$o" 2/0 $M && echo "$o of $(qg 2/0 max_referenced)" && [ "$(qg 2/0 max_referenced)" = "$o" ]
EOF
  T=$(date +%s)
  hcheck "import: the box takes the file as the laptop decrypts it" imports cat
  log "the import of $((SIZE / 1000000)) MB took $(($(date +%s) - T)) s"
  hcheck "  ... and says what it has restored" grep -x 'restored: agents 2, repos 3, tasks 5, messages 1, facts 4' "$L/imp"
  box 'inventory ia ib' > "$L/after" || log "FAIL import: the inventory of the new box (see $LOG)"
  hcheck "  ... all of it is as it was: files, branches, tasks, messages, facts, numbers and users" diff "$L/before" "$L/after"
  vcheck "  ... what ix knew came along too, and agentbox status says that it is still to delete (#1076)" <<'EOF'
[ "$(dbrows agentbox $MDB "select title, body from facts where author like 'ix#%'")" = '["gone", "what a removed agent knew"]' ] && owes ix && frees
EOF
  vcheck "  ... nothing of it counts as clean, the disk quotas are consistent, and no agent was frozen" <<'EOF'
clean ia ib > $G/clean; cat $G/clean; [ ! -s $G/clean ] && calm
EOF
  vcheck "  ... agentbox audit verify reads the old box's log too, which ends as the laptop saw it, and one record names the signed manifest" <<EOF
\$B audit verify > \$G/verify; r=\$?; cat \$G/verify; [ \$r = 0 ] && grep -q '^prior/1: ' \$G/verify && ends "$SEQ" "$LAST" && within 30 imported "$MAN"
EOF
  vcheck "  ... and fails while that log is away" <<'EOF'
mv $AU/prior $M/away; $B audit verify > $G/verify 2>&1; r=$?; mv $M/away $AU/prior; cat $G/verify; [ $r = 1 ] && grep -q 'prior/1: ' $G/verify && $B audit verify
EOF
  vcheck "  ... no approval came with it" <<'EOF'
[ "$(sq 'select count(*) from pending')" = 0 ]
EOF
  hcheck "  ... so the laptop can't sign the merge that waited on the old box" unknown "$OLD"
  hcheck "import: the box takes no second one" rejects 'only a box that never had an agent takes an import' cat
  vcheck "import: rootd has agentboxd delete what ix knew, as soon as that can, and then agentbox status has no part cleanup (#1076)" <<'EOF'
# rootd asks 1, 3 and 7 minutes after the import
within 480 forgot ix && within 20 tidied
EOF

  # --- the agents go on ---
  vm_off
  up "$GH_PORT"
  libs
  vcheck "import: after a reboot ia, which holds more than its limit, can't write, until agentbox agent add gives it a higher one" <<'EOF'
more() { runuser -u ag-ia -- sh -c 'head -c 1000000 /dev/urandom > "$1"' sh $WS/ia/more; }
! more && $B agent add --name ia --disk-bytes 9000000000 >/dev/null && more && rm $WS/ia/more
EOF
  vcheck "import: the audit log verifies, and rootd launches tasks of both agents in this box's own task image" <<'EOF'
setup && $B audit verify && launches && loads ia ib
EOF
  RC=ref:ia/app:refs/heads/agent/ia/clean RD=ref:ia/app:refs/heads/agent/ia/dirty RM=ref:ia/app:refs/heads/main RL=ref:ia/lib:refs/heads/main W=$(box 'wsub ia') || :
  review ia
  vcheck "import: the review of ia shows its four branches, and then its workspace. The branch that was tainted shows the one commit that nobody had reviewed, and the others show none" <<EOF
[ "\$(shown)" = "$RC $RD $RM $RL $W " ] && [ "\$(commits $RC) \$(commits $RD) \$(commits $RM) \$(commits $RL)" = "0 1 0 0" ] && grep -x "commit \$(tip ia/app agent/ia/dirty), which a tainted push brought in" \$RV
EOF
  vcheck "  ... the page of the workspace lists the note of ia's tainted task by hash and size, and counts what ia knew. agentbox status says the same (#963)" <<'EOF'
h() { printf %s "$1" | sha256sum | cut -d ' ' -f 1; }
grep -x '== facts bound to this epoch: 1, and 1 that came with an import ==' $RV && grep -x 'this clear ends this note; to read it: agentbox memory review --bound --agent ia --text' $RV &&
  grep -Ex "fact_[0-9A-Z]{26} active body $(h 'what a tainted task of ia knows') 31 bytes title $(h later) 5 bytes" $RV && $B status | grep -Ex '  ia: 1 of 50 facts bound at epoch [0-9]+, [0-9]+ [a-z]+ old; 1 more came with an import'
EOF
  vcheck "  ... agentbox memory review --bound --text shows that note alone. The phone got one message about it, with no word of it, and none about ib (#963)" <<'EOF'
$B memory review --bound --agent ia --text > $G/notes; r=$?; cat $G/notes; [ $r = 0 ] && grep -qx '    "what a tainted task of ia knows"' $G/notes && ! grep -q 'a clean task of ia' $G/notes || exit 1
h=$(printf %s 'what a tainted task of ia knows' | sha256sum | cut -c 1-8) && within 60 digested && digests && [ "$(digests)" = '["agentbox: new facts of ia", "New facts from its tainted tasks: 1. By body hash and size: '"$h"' 31 bytes. Nothing to approve. On the box: agentbox memory review --bound --agent ia --text"]' ]
EOF
  hcheck "  ... the laptop signs the clears, and all of that is clean" cleans "$RC" "$RD" "$RM" "$RL" "$W"
  vcheck "  ... agentbox says that no fact is bound to ia's workspace any more (#963)" <<'EOF'
$B memory review --bound --agent ia > $G/notes && $B status > $G/status; r=$?; cat $G/notes $G/status
[ $r = 0 ] && grep -qx 'ia: clean, so no fact is bound' $G/notes && grep -qx '  ia: clean' $G/status && ! sed -n '/^memory$/,/^[^ ]/p' $G/status | grep -E '^  (ia: .*(bound|unknown)|error:)'
EOF
  vcheck "  ... a new task goes on from that branch in a container, pushes, and stays clean" <<'EOF'
run ia after <<'S' && [ "$(taint "task:$(cat $G/after.task)") $(taint ref:ia/app:refs/heads/agent/ia/more) $(taint "$(wsub ia)")" = "0 0 0" ]
work app && git checkout -q origin/agent/ia/dirty && [ -e one ] && [ -e two ] && made three && ours more
S
EOF
  vcheck "  ... agentbox memory review names what ia knew, and only counts the note of its tainted task. The project's fact stays, and ib is still tainted" <<'EOF'
$B memory review --agent ia > $G/list; cat $G/list; grep -q ' bytes own$' $G/list && grep -q '^1 fact by ia waits: ' $G/list && grep -q '^1 note of an ended epoch needs nothing' $G/list || exit 1
[ "$(facts)" = "later quarantined own quarantined shared active " ] && [ "$(taint "$(wsub ib)")" = 1 ]
EOF
  vcheck "import: agentbox task result has the answer that a task gave on the old box" <<EOF
\$B task result --task "$CHILD" | grep 'the answer is 42'
EOF
  vcheck "import: the next agent gets a number that no agent had on either box" <<'EOF'
most=$(sq "select max(n) from ids where kind = 'agent'") && renew ic && [ "$(wsub ic)" = "workspace:ic#$((most + 1))" ] && setup && calm
EOF
  stop ia ib ic ;;
update)
  # --- a box with work of each kind ---
  works ia ib ic
  dirties
  vcheck "update: the box has a policy of its own, by which a task of ib can't make a repo, and disk limits of its own. ic has a repo and a file" <<'EOF'
echo '@id("gate-ib-makes-no-repo") forbid(principal == Agentbox::Agent::"ib", action == Agentbox::Action::"repo.create", resource);' > $G/ib.cedar && $B policy set --file $G/ib.cedar && norepo &&
  $B agent add --name ia --disk-bytes 9000000000 >/dev/null && $B agent add --name ic --disk-bytes 8000000000 >/dev/null && loads ic && seed ic app && put ic kept "what ic has"
EOF
  newer $NEWER migrates
  for f in tgz tgz.minisig; do put "$VM/release/agentbox-$NEWER.$f" "/run/eg/new.$f" 0644; done
  vcheck "update: its release has a unit that the newer one lacks, and no database has the column that the newer one adds" <<'EOF'
u=agentbox-gate-old.service; printf '%s\n' '[Service]' Type=oneshot RemainAfterExit=yes ExecStart=/usr/bin/true '[Install]' WantedBy=multi-user.target | tee $M/current/systemd/$u > /etc/systemd/system/$u &&
  systemctl daemon-reload && systemctl enable --now $u && columns && [ "$(columns)" = "0 0 0 0 0" ]
EOF
  box 'inventory ia ib ic; stays ia ib ic' > "$L/before" || log "FAIL update: the inventory before the update (see $LOG)"

  # --- the update ---
  boots '$B update /run/eg/new.tgz --yes > $M/gate-update.out 2>&1'
  vcheck "update: after agentbox update the box runs the newer release, and keeps it. Nothing of the older one is left but the data" <<EOF
cat \$M/gate-update.out; journalctl -b -1 -u update-agentbox.service -o cat --no-pager | tail -n 40
sole $NEWER; r=\$?; journalctl -b -u agentbox-release -u agentbox-health -u 'osbuild-apply@*' -o short-precise --no-pager | tail -n 60; exit \$r
EOF
  vcheck "  ... it has the new unit and the new user, and not the unit that only the older release had" <<'EOF'
systemctl is-active agentbox-gate-new && getent passwd agentbox-gate-new && ! systemctl cat agentbox-gate-old
EOF
  vcheck "  ... each database has the new column" <<'EOF'
columns; [ "$(columns)" = "1 1 1 1 1" ]
EOF
  box 'inventory ia ib ic; stays ia ib ic' > "$L/after" || log "FAIL update: the inventory after the update (see $LOG)"
  hcheck "  ... and all the rest is as it was: files, branches, tasks, messages, facts, users, limits, settings, approvals, snapshots and subvolumes" same

  # --- the agents go on ---
  vcheck "update: rootd launches tasks again in each agent's own copy of the task image, and agentboxd deletes what ix knew once it can" <<'EOF'
owes ix && frees && setup && launches && loads ia ib ic && within 120 forgot ix && within 20 tidied
EOF
  vcheck "  ... agentbox task result has the answer that a task gave before the update, and the box's own policy still holds" <<EOF
\$B task result --task "$CHILD" | grep 'the answer is 42' && norepo
EOF
  vcheck "  ... a new task of ia goes on from an older one's branch in a container, pushes, and reads what that agent knew" <<'EOF'
run ia after <<'S' && grep -F 'what a clean task of ia knows' $G/after.out
work app && git checkout -q origin/agent/ia/dirty && [ -e one ] && [ -e two ] && made three && ours more && call memory.read '{"scope":"agent/ia"}'
S
EOF

  # --- the next change of Ubuntu's packages ---
  vcheck "update: an ordinary change of Ubuntu's packages builds one more system of the new release" <<'EOF'
$B maint | tee /dev/stderr | grep -q '"lists":"refreshed"' && $B os apply --reinstall --install hostname --no-reboot | tee /dev/stderr | grep -q '^built '
EOF
  boots 'findmnt -no FSROOT / > $M/gate-root; systemctl reboot'
  vcheck "  ... which is kept too, and all of agentbox runs there" <<EOF
g=\$(findmnt -no FSROOT / | tr -d /@); echo "\$g after \$(cat \$M/gate-root)"; [ "/@\$g" != "\$(cat \$M/gate-root)" ] && within 420 sh -c "! test -e \$M/os/pending.json" && grep "^agentbox-\$g-" /bootpart/agentbox/committed &&
  [ "\$(cat /etc/agentbox-release) \$(ls \$M/releases)" = "$NEWER $NEWER" ] && [ "\$(systemctl is-system-running)" = running ] && columns && [ "\$(columns)" = "1 1 1 1 1" ]
EOF
  stop ia ib ic ;;
*) die "unknown stage $S (install, release, export, import, update)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'journalctl -b -u agentbox-rootd -u agentbox-auditd -u agentbox-git -u agentboxd -u agentbox-accounts -u agentbox-receive -o short-precise --no-pager | tail -n 3000' | root > "$VM/export-gate-journal.txt" 2>&1 || :
! failed || die "export gate failed; see $OUT and $LOG"
log "export gate: all checks passed"
