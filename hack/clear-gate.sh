#!/bin/sh
# The clear of a workspace and of a branch (PLAN.md rows 3, 11-12 and 13-14; ARCHITECTURE.md §7 Clearing taint, §11 Disk full; issues
# #910 and #959) on the local QEMU VM, none mode, through the real rootd, auditd, agentboxd, agentbox-git and proxy: a human reviews
# what changed in a tainted workspace (#165) or what a tainted branch holds (#956), signs its clear with the laptop's own agentbox
# approve, and the next task is clean.
#   hack/clear-gate.sh [install|release|review|ack|stale|holders|crash|restore|disk-full|deps|npm|npm-push|branches|history|big|ids|cuts ...]
# With no stage: all but release and cuts.
# install    hack/gate.sh none: the unattended install and the release pipeline. For a stage with containers the box then builds its own
#            task image (OWN_IMAGE=1).
# release    installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box that
#            install made.
# The other stages share one boot that forwards two stand-ins on the host's loopback: the git gate's GitHub (hack/git-gate/stub,
# port 7900+ID) and the proxy gate's npm registry (hack/proxy-gate/registry, 7950+ID), and with deps among them the Go cache gate's
# fake proxy.golang.org and sum.golang.org (hack/gocache-gate/upstream, 7800+ID and 7850+ID). One gate-dns answers for the names of
# all. Each stage has agents of its own. Its tasks start with no launch (AGENTBOX_TEST_NO_LAUNCH), as the workspace gate's,
# but for those of deps, npm, npm-push, branches and history, which run in containers. These, and the attach sessions of ack,
# holders and cuts, run the task image that the box builds itself (#970).
# review     A task taints a workspace and a review with no clear before it lists all of it, against the empty tree. Signed, the
#            next task is clean, and its own taint.clear is UNKNOWN_OP. It taints itself, plants a file and takes a snapshot of
#            its own. The next review names the first one's snapshot as its base, lists the planted file and not one that
#            didn't change. After its clear one baseline is left, its own.
# ack        A changed .vscode/tasks.json: an attach is refused naming it, a review makes no clear without the digest of the
#            changed control paths, and with it the clear runs and the next attach asks for nothing. Its deletion needs the
#            digest too, and a control path changed after that a new one.
# stale      A file written after the review: the signed clear is refused STALE:cas_changed, with the file there and the epoch
#            the same. The second review starts with what changed since the first, that file alone, and a third one says
#            that nothing did, with the command that lists all of it again. Then the clear runs: every file in the workspace has
#            the type, size, inode, owner, mode and change time of the one in the reviewed snapshot, in a new subvolume made of
#            that snapshot.
# holders    A clear signed while a task runs that writes nothing, and one while an attach session is open, are refused BUSY,
#            and the task and the session go on. The lock (B-G3.4): while a snapshot is held in the workspace's lock, after the
#            end of its task, a signed clear has the agent's task block and no INTENT, and task new is refused attach_blocked;
#            the snapshot's RESULT comes before the clear's INTENT, and the clear runs.
# crash      rootd killed after the INTENT, in a second round while the tree that the clear replaced is still beside the new
#            one, and in a third once it is gone: each time the clear ends failed, the workspace is as tainted as it was, with
#            no copy and no task block left, a task starts, and a new review and clear runs. rootd restarted while the approval
#            waits: the reviewed snapshot stays and the clear runs, while a review that was open then has lost its own.
# restore    A tainted task's snapshot holds the file that it injected and deleted. After a clear, and a push with no
#            signature, a clean task asks for that snapshot back: only the laptop can approve it, and once it ran the file is
#            back and the workspace is tainted at a new epoch.
# disk-full  The disk is full: auditd refuses the proxy's TAINT DISK_FULL, and btrfs lets the data of all agents hold 1 byte. A
#            review and its clear run, and so do a task's undo and the removal of the snapshot that it took (#1090). The limit is still 1
#            byte after each, and no quota override is on.
# deps       The dependency report (#35, A-G17) of one workspace, over a clear for each step. A task vendors two Go modules and makes a
#            Python venv with uv sync. The next one vendors the second package of one of them, locks gate-app-50 without an install,
#            runs uv sync again and imports from the venv: nothing of it is high-risk, and the laptop asks for yes. With one byte of the
#            cached zip flipped the same two files are drift. A task that fetches nothing stays clean, and one that installs the 51
#            packages that were locked is tainted; each is new with its 100 files. Then one planted line in one of them, and one in a vendored
#            file, is one item each, drift, above the project's own files; the laptop asks for both numbers, and signs nothing for a
#            wrong one. An import that writes bytecode into the venv is drift too. With 100,000 more files a SIGSTOP stops depcheck: its unit
#            has one capability, no network, no other process, no place to write, and nothing of the disk but the two snapshots, this
#            agent's Go cache and the binary, while the same probe finds more at rootd. A SIGKILL ends it: the page says so, and every
#            changed package counts. rootd killed while the next one is stopped: its start stops that unit.
# npm        Under a push policy a push runs with no signature. A task installs gate-app and its 24 dependencies, and its push
#            asks. The review of the workspace alone names the branch of that push, with the command that reviews it. That review
#            shows the push's commit, and the branch is cleared. The next review of the workspace names no branch, and lists the
#            25 packages of node_modules, with npm's own file there in none of them; the laptop signs nothing for 26, and 25 clears. The
#            next task loads gate-app, stays clean and pushes a new branch with no signature, and nothing was fetched again. Then
#            gate-script, whose install script calls the task's gate, taints the workspace again.
# npm-push   All of it at once: a task clones its repo into the workspace, installs gate-app there and pushes its work as branch x.
#            One review of the agent shows x and then the workspace, which counts the files of x in one line, and one agentbox
#            approve signs both clears. The next task fetches x, and pushes it and a new branch to GitHub under the push policy.
# branches   The clear of a branch, each check in a repo of its own. x moved after its review: STALE:ref_moved, with no INTENT. A push
#            to x while root holds it as a clear does: it waits, and taints x again. rootd killed after the INTENT: x stays tainted,
#            and a push to it lands. Two tainted branches, and only one cleared with the workspace: the next task can push that one's
#            commit to GitHub, asks for the other's, and is tainted once it lists the repo. A tainted branch that was merged: main is
#            tainted, and a clone taints until main is cleared too.
# history    What only a repo's git dir holds (#964). A task makes a repo with three commits, and the workspace is cleared. The next one
#            commits a file with a random word and takes the commit off its branch: the review lists that commit alone, with its message and
#            the word in its patch, while no file of the workspace and no other line of the page has the word. The laptop shows the number 1,
#            and the clear runs. The review after a third task lists none. The unit that runs git has one capability, no network, no other
#            process, and no place to write but its own /tmp. A SIGKILL ends it: the page says that the git dir is unread, and asks for 1.
# big        300,000 files in 300 packages. After a review and a clear the next task starts: the clear keeps the mark that the
#            workspace was scanned for credentials. With that mark gone, task new ends secret_scan_failed. The stage prints how
#            long the review and the clear's own digest took.
# ids        A task's call is denied. Then each task, pending, snapshot and denial id of this and the stages before it has its
#            form (C-G1).
# cuts       A power cut (ARCHITECTURE.md §11 Power loss). A person accepts a control path of a workspace in an attach, which keeps the
#            snapshot of that attach. Then the box runs with every write to its disk logged (hack/powercut.sh log): the
#            person clears that workspace, a task sends another agent work and reads its answer, a tainted task stores two facts, and
#            the laptop releases one and purges the other. Then the box boots from the disk as it was at eight flushes from the
#            clear's approval to its end, and at the last flush before each of the five other answers. Each time the databases are
#            whole, the audit log verifies, the clear is there as a whole or not at all, and all that was answered by then is there
#            (hack/clear-gate/cut.sh). The next attach compares with the clear's snapshot, or still with that of the attach before.
#            One disk at least has the clear's INTENT and ends it failed, and one ends it executed. It comes last, since it leaves
#            the box off. It needs 62 GiB free, as the disk holds the task image (hack/powercut.sh room), and the podman machine
#            on a Mac or sudo podman on Linux.
#            The box needs a virtio disk: DISKBUS=virtio for its install. Only there does a flush follow each write that must be on
#            the disk at once (hack/powercut.sh). With NVMe the last flush before an answer would miss that answer's last write.
#            Not covered: writes that reach the disk in another order, and an answer that only a flush of another program made last.
# Not covered: a clear from the phone, which can't make one; the clear's purge of the Go module cache (hack/gocache-gate.sh
# clear); a phone approval of a restore after a clear (hack/workspace-gate.sh phone).
# PASS/FAIL lines go to .vm/clear-gate.txt, command output to .vm/clear-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install review ack stale holders crash restore disk-full deps npm npm-push branches history big ids
STAGES=" $* "
OUT="$VM/clear-gate.txt" LOG="$VM/clear-gate.log"
RP=$((7950 + ${AGENTBOX_VM_ID:-0}))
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
# up PORT...: a boot that forwards PORT too, by the command BOOT if it is set
up() { { AGENTBOX_VM_FWD="$*" ${BOOT:-hack/vm.sh boot} >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
# shellcheck disable=SC2034 # the host half reads LIB, and RPID below
LIB=/run/cg/lib.sh D="$VM/clear-gate"
. hack/clear-gate/host.sh
# begin AGENT...: the stage's new agents, on a box that is ready; W is the workspace of the first
begin() {
  ready
  for a; do vcheck "$S: a new agent $a" <<EOF
renew $a
EOF
  done
  W=$(box "wsub $1") && [ -n "$W" ] || die "no workspace of $1; see $LOG"
}
# imaged: one of these stages needs the box's own task image
imaged() { case $STAGES in *" ack "*|*" holders "*|*" cuts "*|*" deps "*|*" npm "*|*" npm-push "*|*" branches "*|*" history "*) ;; *) return 1 ;; esac; }
# ready: once per run, the stand-ins and the laptop on the host, and a new boot that reaches them
ready() {
  [ -z "${CHECKED:-}" ] || return 0
  stands
  RT=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$D/registry" ./hack/proxy-gate/registry || die "build the registry stand-in"
  "$D/registry" -listen "127.0.0.1:$RP" -token "$RT" -ca "$D/reg-ca.pem" -log "$D/registry.log" >"$D/registry.err" 2>&1 &
  # shellcheck disable=SC2034
  RPID=$!
  begun "$D/reg-ca.pem"
  case $STAGES in *" deps "*) modules ;; esac
  ! running || vm_off
  up "$GH_PORT" "$RP" ${GOP:+"$GOP" "$GOS"}
  CHECKED=1
  halves "RP=$RP RT=$RT GOP=${GOP:-} GOS=${GOS:-} GOT=${GOT:-}" pending:pg workspace:wg clear:cg gocache:gc
  [ -z "${GOP:-}" ] || for f in ca.pem vkey gosum; do put "$D/go/$f" "/run/gc/$f" 0644; done
  ! imaged || image
  github
  put "$D/reg-ca.pem" /run/cg/reg-ca.pem 0644
  ! failed || die "the box setup failed; see $OUT and $LOG"
}

for S; do case $S in
install)
  ! imaged || export OWN_IMAGE=1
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
review)
  begin cr
  vcheck "review: a task taints itself, which taints $W, writes the file same and ends" <<'EOF'
dirty cr same one
EOF
  review cr
  S1=$(box reviewed) || :
  vcheck "review: with no clear before it, the review has the empty tree as its base, and lists same" <<EOF
grep -qx 'reviewed snapshot $S1, base: the empty tree' \$RV && grep -q '^add .*: same\$' \$RV
EOF
  hcheck "review: agentbox approve on the laptop signs the clear, and prints that $W is clean" cleans "$W"
  vcheck "review: the next task is clean, and its own taint.clear is UNKNOWN_OP, with no row; it taints itself, plants a file, takes a snapshot of its own and ends" <<EOF
t=\$(tnew cr) && [ "\$(taint $W)" = 0 ] && grep -qF '"tainted":false' \$G/new.\$\$.out && rpc cr \$t taint.clear '{"subject":"$W","contentId":"$S1"}' > \$G/own && cat \$G/own &&
  [ "\$(code \$G/own)" = UNKNOWN_OP ] && [ "\$(rowsof \$t)" = 0 ] && [ "\$(clears cr)" = 1 ] &&
  taintself cr \$t && put cr planted two && [ -n "\$(snap cr \$t)" ] && tdone cr \$t && [ "\$(taint $W)" = 1 ]
EOF
  review cr
  S2=$(box reviewed) || :
  vcheck "review: the second review's base is the snapshot of the first clear; it lists planted, and not same, which didn't change since" <<EOF
grep -q '^reviewed snapshot $S2, base $S1 (cleared 20' \$RV && grep -q '^add .*: planted\$' \$RV && ! grep -q ': same\$' \$RV
EOF
  hcheck "review: the laptop signs the second clear, and prints that $W is clean" cleans "$W"
  vcheck "review: one baseline is left, the second clear's" <<EOF
within 30 baseline $W $S2 && [ -d \$AG/cr/snapshots/$S2 ] && [ ! -e \$AG/cr/snapshots/$S1 ]
EOF
  stop cr ;;
ack)
  begin ck
  vcheck "ack: ck has the box's task image, for its attach sessions, and rootd still starts tasks with no launch" <<'EOF'
sessions ck
EOF
  vcheck "ack: a task taints itself, writes .vscode/tasks.json and ends" <<'EOF'
runuser -u ag-ck -- mkdir $WS/ck/.vscode && dirty ck .vscode/tasks.json '{"version":"2.0.0"}'
EOF
  vcheck "ack: an attach before the review is refused, naming .vscode/tasks.json" <<'EOF'
barred ck .vscode/tasks.json
EOF
  review ck
  D1=$(box digest) || :
  vcheck "ack: a review without the digest makes no clear, and its last line names .vscode/tasks.json" <<EOF
[ -z "$P" ] && [ "\$(clears ck)" = 0 ] && tail -n 1 \$RV | grep '^nothing is pending: .*control path' | grep -F .vscode/tasks.json | grep -qF -- --ack-control-changes=$D1
EOF
  review ck "--ack-control-changes=$D1"
  hcheck "ack: with the digest $W is cleared" cleans "$W"
  vcheck "ack: the next attach asks for nothing: a session starts, exits and leaves no block" <<'EOF'
visit ck
EOF
  vcheck "ack: a task taints itself, deletes .vscode/tasks.json and ends" <<'EOF'
dirty ck other one && runuser -u ag-ck -- rm $WS/ck/.vscode/tasks.json
EOF
  review ck "--ack-control-changes=$D1"
  D2=$(box digest) || :
  vcheck "ack: the deleted control path needs a digest too, which the first clear's is not" <<EOF
[ -z "$P" ] && [ "\$(clears ck)" = 1 ] && [ -n "$D2" ] && [ "$D2" != "$D1" ] && grep -q '^delete.*: \.vscode/tasks\.json\$' \$RV && tail -n 1 \$RV | grep '^nothing is pending: ' | grep -qF .vscode/tasks.json
EOF
  vcheck "ack: after that review a task writes .vscode/launch.json" <<'EOF'
dirty ck .vscode/launch.json '{}'
EOF
  review ck "--ack-control-changes=$D2"
  D3=$(box digest) || :
  vcheck "ack: the digest of the review before is refused, naming .vscode/launch.json" <<EOF
[ -z "$P" ] && [ "\$(clears ck)" = 1 ] && [ -n "$D3" ] && [ "$D3" != "$D2" ] && tail -n 1 \$RV | grep '^nothing is pending: ' | grep -qF .vscode/launch.json
EOF
  review ck "--ack-control-changes=$D3"
  hcheck "ack: with the new digest $W is cleared" cleans "$W"
  vcheck "ack: rootd gives no agent the box's task image again" <<'EOF'
setup
EOF
  stop ck ;;
stale)
  begin cs
  vcheck "stale: a task taints itself, writes old and a directory with a file in it, and ends" <<'EOF'
dirty cs old one && runuser -u ag-cs -- mkdir $WS/cs/dir && put cs dir/inside one
EOF
  review cs
  E=$(box "epoch $W") || :
  vcheck "stale: after the review a task writes late and ends" <<EOF
t=\$(tnew cs) && put cs late two && tdone cs \$t && [ "\$(epoch $W)" = "$E" ]
EOF
  hcheck "stale: the signed clear is refused STALE:cas_changed" refuses "refused: STALE:cas_changed: "
  vcheck "  ... so says its row, which has no INTENT; late is there, and $W is tainted at the same epoch" <<EOF
[ "\$(ended $P)" = "refused STALE:cas_changed 0" ] && [ "\$(cat \$WS/cs/late)" = two ] && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ]
EOF
  review cs
  vcheck "stale, read before: the second review starts with what changed since the first one was read, and that part names late alone" <<'EOF'
part; part | head -n 1 | grep -qE '^== changed since the review that you read at [0-9TZ:-]+ ==$' && [ "$(part | sed 1d | grep -c '^[^ ]')" = 1 ] && part | grep -q '^add .*: late$' && grep -q '^add .*: old$' $RV
EOF
  review cs
  vcheck "stale, read before: a third review with no change in between says that no file changed, and lists none" <<'EOF'
part; part | grep -qE '^== no file changed since the review that you read at [0-9TZ:-]+ ==$' && [ "$(grep '^== ' $RV | sed 1d)" = '== facts bound to this epoch: 0 ==' ] && ! grep -qE ': (old|late|dir/|dir/inside)$' $RV
EOF
  vcheck "  ... and the command that it names for the whole page lists all four again" <<'EOF'
c=$(sed -n 's/^to see the whole page again, .*: sudo \(agentbox taint review cs\)$/\1/p' $RV) && [ -n "$c" ] && $c </dev/null > $G/whole && cat $G/whole && [ "$(sed -n 's/^add .*: //p' $G/whole | LC_ALL=C sort | tr '\n' ' ')" = "dir/ dir/inside late old " ]
EOF
  review cs
  S3=$(box reviewed) I=$(box 'sub $WS/cs "Subvolume ID"') || :
  hcheck "stale: with no write after the review the clear runs" cleans "$W"
  vcheck "stale: each file in the workspace has the type, size, inode, owner, mode and change time of the one in the reviewed snapshot" <<EOF
tree \$AG/cs/snapshots/$S3 > \$G/t1 && tree \$WS/cs > \$G/t2 && cat \$G/t2 && [ "\$(cut -d' ' -f 7 \$G/t1 | tr '\n' ' ')" = "dir dir/inside late old " ] && cmp \$G/t1 \$G/t2
EOF
  vcheck "  ... and the workspace is another subvolume than before, made of that snapshot" <<EOF
swapped \$WS/cs \$AG/cs/snapshots/$S3 "$I"
EOF
  stop cs ;;
holders)
  begin ch
  vcheck "holders: ch has the box's task image, for its attach session, and rootd still starts tasks with no launch" <<'EOF'
sessions ch
EOF
  vcheck "holders: a task taints itself, writes a file and ends" <<'EOF'
dirty ch a one
EOF
  E=$(box "epoch $W") || :
  review ch
  T=$(box "tnew ch") || :
  hcheck "holders: a clear signed while a task runs, which writes nothing, is refused BUSY" refuses "refused: BUSY: "
  vcheck "  ... so says its row, which has no INTENT; the task goes on, and $W is tainted at the same epoch" <<EOF
[ "\$(ended $P)" = "refused BUSY 0" ] && live ch $T && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ] && tdone ch $T
EOF
  review ch
  vcheck "holders: an attach session opens, and answers" <<'EOF'
enter ch && answers 40
EOF
  hcheck "holders: a clear signed while an attach session is open is refused BUSY" refuses "refused: BUSY: "
  vcheck "  ... so says its row, which has no INTENT; the session still answers, and exits when it is told to; $W is tainted at the same epoch" <<EOF
[ "\$(ended $P)" = "refused BUSY 0" ] && answers 50 && leave && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ]
EOF
  review ch
  hcheck "holders: once both ended, a new review and clear runs" cleans "$W"

  # --- B-G3.4: the clear waits for the workspace's lock ---
  vcheck "holders, the lock: a task taints the workspace again and ends" <<'EOF'
dirty ch b two
EOF
  review ch
  T=$(box "tnew ch") || :
  vcheck "holders, the lock: another task's snapshot is held in the workspace's lock, and the task ends meanwhile" <<EOF
n=\$(holds $W) && touch \$HOLD && bg h1 "snap ch $T \$G/h1.out" && holding $W \$n && \$B task stop --task $T && within 60 over $T
EOF
  O=$(box "runof $T") || :
  sign "$P"
  hcheck "holders, the lock: the clear is signed and approved" approved "$(submit "$P")"
  vcheck "  ... and waits: it runs with the agent's task block and has no INTENT, task new is refused attach_blocked, and the snapshot has no RESULT" <<EOF
blocked() { [ "\$(block ch)" = undo:$P ]; }; within 20 blocked && [ "\$(rowst $P)" = executing ] || exit 1
{ echo x | \$B task new --agent ch --cli sh; } > \$G/tb 2>&1; cat \$G/tb
grep -qF '"reason":"attach_blocked"' \$G/tb && sleep 3 && [ "\$(rowst $P) \$(intents $P)" = "executing 0" ] && [ "\$(at INTENT $O)" -gt 0 ] && [ "\$(at RESULT $O)" = 0 ]
EOF
  vcheck "  ... let go, the snapshot's RESULT comes before the clear's INTENT, and the clear runs" <<EOF
rm -f \$HOLD && waits $P executed && r=\$(at RESULT $O) i=\$(at INTENT $P) && echo "RESULT of the snapshot: \$r, INTENT of the clear: \$i" && [ "\$r" -gt 0 ] && [ "\$i" -gt "\$r" ] && [ "\$(taint $W)" = 0 ] && within 30 tidy ch && bgdone h1 60
EOF
  vcheck "holders: rootd gives no agent the box's task image again" <<'EOF'
setup
EOF
  stop ch ;;
crash)
  begin cx cy
  for p in pending.intent taint.clear.swapped pending.effect; do
    vcheck "crash: a task taints the workspace, writes $p and ends; rootd starts again, to be killed at $p" <<EOF
dirty cx $p one && crash $p
EOF
    E=$(box "epoch $W") || :
    review cx
    sign "$P"; submit "$P" >>"$LOG"
    vcheck "crash: rootd is killed at $p, after the clear's INTENT; the clear ends failed, and $W is tainted at the same epoch, with $p in it, no task block and no copy beside it" <<EOF
crashed $p && waits $P failed 90 && [ "\$(ended $P)" = "failed EFFECT_FAILED 1" ] && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ] && [ "\$(cat \$WS/cx/$p)" = one ] && within 30 tidy cx
EOF
    [ $p != taint.clear.swapped ] || vcheck "  ... and it was rootd that deleted the replaced tree, after its start" <<EOF
logged "snapshot clean-up $W: deleted \$WS/cx.undo-\$(reviewed), which nothing used"
EOF
    vcheck "  ... and a task starts and ends" <<'EOF'
crash && t=$(tnew cx) && [ -n "$t" ] && tdone cx $t
EOF
    review cx
    hcheck "  ... and a new review and clear runs" cleans "$W"
  done
  vcheck "crash, restarted: a task of each agent taints its workspace" <<'EOF'
dirty cx c one && dirty cy a one
EOF
  review cx
  S4=$(box reviewed) || :
  S5=$(box "opens cy") || :
  vcheck "crash, restarted: rootd restarts while the clear of cx waits for its signature, and a review of cy for its answer: the clear's snapshot stays, the open review's is gone" <<EOF
[ -n "$S5" ] && [ -d \$AG/cy/snapshots/$S5 ] && systemctl restart agentbox-rootd.service && within 30 test ! -e \$AG/cy/snapshots/$S5 && bgdone open 30 && [ -d \$AG/cx/snapshots/$S4 ] && [ "\$(rowst $P)" = pending ]
EOF
  hcheck "  ... and the signed clear runs" cleans "$W"
  stop cx cy ;;
restore)
  begin ct
  policy ct
  T=$(box "tnew ct") || :
  SP=$(box "taintself ct $T && put ct injected bad && put ct own good && snap ct $T") || :
  vcheck "restore: a task taints itself, writes injected, takes a snapshot, deletes injected and ends" <<EOF
[ -n "$SP" ] && [ "\$(taint snap:$SP)" = 1 ] && runuser -u ag-ct -- rm \$WS/ct/injected && tdone ct $T
EOF
  review ct
  hcheck "restore: a review and a clear" cleans "$W"
  E=$(box "epoch $W") || :
  T=$(box "tnew ct") || :
  vcheck "restore: right before the restore a push runs with no signature: the workspace is clean" <<EOF
[ "\$(taint $W)" = 0 ] && pushes ct $T before
EOF
  P=$(box "restore ct $T $SP") || :
  vcheck "restore: that clean task's restore of the snapshot asks, on the channel cli" <<EOF
cat \$G/restore.out; [ -n "$P" ] && [ "\$(chan \$G/restore.out)" = cli ] && [ "\$(taint task:$T) \$(taint $W)" = "0 0" ]
EOF
  sign "$P"
  hcheck "restore: signed on the laptop, it is approved" approved "$(submit "$P")"
  vcheck "  ... and runs once the task ends: injected is back, and $W is tainted at a new epoch" <<EOF
tdone ct $T && waits $P executed 90 && [ "\$(cat \$WS/ct/injected)" = bad ] && [ "\$(taint $W) \$(epoch $W)" = "1 $((${E:-0} + 1))" ]
EOF
  stop ct ;;
disk-full)
  begin cd
  vcheck "disk-full: while the disk has room, a task taints itself, writes a file and ends" <<'EOF'
dirty cd a one
EOF
  vcheck "disk-full: 300 MiB are left on the disk: auditd refuses the proxy's TAINT DISK_FULL, btrfs lets the data of all agents hold 1 byte, and no quota override is on" <<'EOF'
sync; av=$(df --output=avail -B1 $M/audit | tail -n 1) && fallocate -l $((av - 300 * 1024 * 1024)) /var/tmp/gate-fill; sync
proxytaint; $B quota check | tee $G/qc && grep -qF '"fenced":false' $G/qc && full
EOF
  review cd
  hcheck "disk-full: a review and a signed clear run" cleans "$W"
  vcheck "  ... auditd cleared $W, still takes no TAINT, the limit is still 1 byte, and no quota override is on" <<EOF
[ "\$(taint $W)" = 0 ] && full
EOF
  U=$(box "\$B task undo --task \$(sq \"select task from workspace_snapshots where agent='cd' and kind='task-start'\") | sed -n 's/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p'") || :
  sign "$U"
  hcheck "disk-full: the undo of that task, signed on the laptop, is approved" approved "$(submit "$U")"
  vcheck "  ... and runs: its file is gone, and the snapshot that it took has it" <<EOF
waits $U executed 90; reason $U; [ "\$(rowst $U)" = executed ] && [ ! -e \$WS/cd/a ] && [ "\$(cat \$AG/cd/snapshots/\$(bnd $U preRestore)/a)" = one ] && full
EOF
  vcheck "disk-full: agentbox snapshot remove deletes that snapshot" <<EOF
s=\$(bnd $U preRestore) && \$B snapshot list --agent cd && \$B snapshot remove --id \$s && [ ! -e \$AG/cd/snapshots/\$s ] && [ -z "\$(srow \$s)" ] && full
EOF
  vcheck "disk-full: with the space back auditd takes the proxy's TAINT again, and a task starts and ends" <<'EOF'
rm -f /var/tmp/gate-fill; sync; btrfs filesystem sync $M; within 60 roomy && $B quota check && t=$(tnew cd) && [ -n "$t" ] && tdone cd $t
EOF
  stop cd ;;
deps)
  LIB=/run/gc/lib.sh # the Go cache gate's box half on top, for its two hosts
  begin dp dq
  vcheck "deps: rootd launches tasks in the box's own task image; the stand-ins are the package registry and Go's module proxy and checksum database, which an agent dp may reach, with the registry's CA and the modules' checksums in its workspace; an agent dq has a workspace too" <<'EOF'
launches && loads dp dq && golang "$REG=$REG4=$RP" && common && gohosts dp && [ -d $WS/dq ] &&
  for f in /run/cg/reg-ca.pem:ca.pem /run/gc/gosum:gosum; do runuser -u ag-dp -- sh -c 'cat > "$1"' sh $WS/dp/${f#*:} < ${f%:*} || exit 1; done
EOF

  # --- the first code of anything is new ---
  vcheck "deps, first: a task vendors example.com/m and one of the two packages of example.com/two, and makes a venv with uv sync, which taints it" <<EOF
run dp deps1 <<'S' && [ "\$(taint $W)" = 1 ] && [ "\$(ls \$WS/dp/z/vendor/example.com/two | tr '\n' ' ')" = 'one ' ]
mkdir /workspace/z /workspace/py && cd /workspace/z && grep -E '^example.com/(m|two) v1.0.0' ../gosum > go.sum &&
  printf 'module example.com/app\n\ngo 1.21\n\nrequire (\n\texample.com/m v1.0.0\n\texample.com/two v1.0.0\n)\n' > go.mod &&
  printf 'package main\n\nimport (\n\t"example.com/m"\n\t"example.com/two/one"\n)\n\nfunc main() { println(m.V, one.N) }\n' > main.go && go mod vendor &&
  cd ../py && printf '[project]\nname = "fx"\nversion = "0"\nrequires-python = ">=3.12"\ndependencies = ["gatepkg==1.0.0"]\n[[tool.uv.index]]\nurl = "https://reg.gate.test/simple/"\ndefault = true\n' > pyproject.toml &&
  SSL_CERT_FILE=/workspace/ca.pem uv sync
S
EOF
  review dp
  review dp "--ack-control-changes=$(box digest)" # a new venv has a bin/
  # #969: only uv.lock has the version "=> file:." of the project itself, so that line shows that the file was read
  vcheck "deps, first: its review has four high-risk items: the two modules, the Python package and its venv, all new. The one routine entry is the project itself, as uv.lock has it" <<EOF
packages; [ "$N" = 4 ] && grep -qx '== dependency packages: 4 high-risk; 1 routine ==' \$RV && for l in 'new, direct, 1 added (new code, same as the cached zip): example.com/m v1.0.0, z/vendor/example.com/m' \
  'new, direct, 1 added (new code, same as the cached zip): example.com/two v1.0.0, z/vendor/example.com/two' 'routine (no code changed): fx => file:., py/uv.lock'; do grep -qxF "\$l" \$RV || { echo "no: \$l"; exit 1; }; done &&
  [ "\$(grep -cE '^new, direct, [0-9]+ added \(new code\): gatepkg 1\.0\.0 => https://reg\.gate\.test/simple, py/\.venv\$' \$RV)" = 2 ] && [ "\$(grep -cE '^new, [0-9]+ added \(new code\): \.venv .*, py/\.venv\$' \$RV)" = 1 ] # its files are among the project's own
EOF
  hcheck "deps, first: for 4 the laptop signs, and $W is clean" cleans "$W"

  # --- what needs no look ---
  vcheck "A-G17 (c): a task imports the second package of example.com/two and runs go mod vendor, locks gate-app-50 without an install, and runs uv sync again; it prints a value from the venv's package, fetches a page, which taints it, and leaves no .pyc in the workspace" <<EOF
run dp deps2 <<'S' && [ "\$(taint $W)" = 1 ] && grep -qx 'value gatepkg' \$G/deps2.out && grep -qx 'hello from the fake registry' \$G/deps2.out && [ -z "\$(find \$WS/dp -name '*.pyc')" ] && [ "\$(ls \$WS/dp/z/vendor/example.com/two/two | tr '\n' ' ')" = 'more.go two.go ' ]
cd /workspace/z && printf 'package main\n\nimport "example.com/two/two"\n\nvar _ = two.N\n' > more.go && go mod vendor &&
  mkdir /workspace/npm && cd /workspace/npm && printf '{"name":"fx","version":"1.0.0"}\n' > package.json && npm install --package-lock-only --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem gate-app-50 && [ ! -e node_modules ] &&
  cd /workspace/py && SSL_CERT_FILE=/workspace/ca.pem uv sync && .venv/bin/python -c 'import gatepkg; print("value", gatepkg.NAME)' && curl -sS --cacert /workspace/ca.pem https://reg.gate.test/hello
S
EOF
  review dp
  vcheck "  ... its review has no high-risk item, and none for the venv: one routine entry counts exactly the two new files of example.com/two, and the 51 others are the pins of gate-app-50" <<EOF
packages; [ "$N" = yes ] && grep -qx '== dependency packages: 0 high-risk; 52 routine ==' \$RV && grep -qx 'routine, direct, 2 added (same as the cached zip): example.com/two v1.0.0, z/vendor/example.com/two' \$RV &&
  grep -qx 'routine, direct (no code changed): gate-app-50 1.0.0 => https://reg.gate.test/npm, npm/package-lock.json' \$RV && grep -qx 'routine: 50 more, listed at the end' \$RV && ! grep -E '^[a-z].*[:,] py/\.venv' \$RV
EOF
  vcheck "A-G17 (c): one byte of the cached zip of example.com/two is flipped" <<'EOF'
flips dp example.com/two@v1.0.0
EOF
  review dp
  vcheck "  ... then the same two files are the one item, drift" <<EOF
packages; [ "$N" = 1,1 ] && grep -qx "== dependency packages: 1 high-risk, 1 of them doesn't match its lockfile; 51 routine ==" \$RV && grep -qx 'drift, direct, 2 added (same version, no cached zip): example.com/two v1.0.0, z/vendor/example.com/two' \$RV
EOF
  vcheck "  ... and it is flipped back" <<'EOF'
flips dp example.com/two@v1.0.0
EOF
  review dp
  hcheck "deps, no new rule: with only routine changes the laptop asks for yes" [ "$N" = yes ]
  hcheck "  ... and signs, and $W is clean" cleans "$W"
  vcheck "deps, no new rule: a task that fetches nothing stays clean" <<EOF
run dp deps3 <<'S' && [ "\$(taint "task:\$(cat \$G/deps3.task)") \$(taint $W)" = "0 0" ]
node -p 1+1
S
EOF
  vcheck "  ... and one that installs gate-app-50, whose pins were routine, is tainted by that fetch" <<EOF
run dp deps4 <<'S' && chain TAINT "subject=task:\$(cat \$G/deps4.task)" | grep -F reg.gate.test && [ "\$(taint $W)" = 1 ]
cd /workspace/npm && npm ci --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem
S
EOF
  review dp
  vcheck "A-G17 (d): the items are exactly gate-app-50 and its 50 dependencies, each new with 100 files" <<EOF
packages; [ "$N" = 51 ] && grep -qx '== dependency packages: 51 high-risk; 0 routine ==' \$RV && { echo gate-app-50; seq -f gate-lib-%02g 50; } > \$G/names &&
  sed -nE 's|^new(, direct)?, 100 added \(new code\): ([^ ]+) 1\.0\.0 => https://reg\.gate\.test/npm, npm/node_modules/\2\$|\2|p' \$RV | LC_ALL=C sort -u | cmp - \$G/names
EOF
  hcheck "A-G17 (d): for 51 the laptop signs, and $W is clean" cleans "$W"

  # --- a planted line ---
  vcheck "A-G17 (d): a task taints itself and adds a line to one file of one of these packages" <<'EOF'
run dp deps5 <<'S'
own && echo '// planted' >> /workspace/npm/node_modules/gate-lib-07/lib/05.js
S
EOF
  review dp
  vcheck "  ... that package is the one item, drift, with the line in its diff" <<EOF
packages; [ "$N" = 1,1 ] && grep -qx "== dependency packages: 1 high-risk, 1 of them doesn't match its lockfile; 0 routine ==" \$RV && grep -qx 'drift, 1 changed (files changed, same version): gate-lib-07 1.0.0 => https://reg.gate.test/npm, npm/node_modules/gate-lib-07' \$RV && grep -qx '    +// planted' \$RV
EOF
  hcheck "  ... the laptop asks for both numbers, and $W is clean" cleans "$W"
  vcheck "A-G17 (a): a task downloads example.com/m, which taints it, adds a line to the vendored file of that module and changes no pin; it writes a file of the project too" <<EOF
run dp deps6 <<'S' && [ "\$(taint $W)" = 1 ]
cd /workspace/z && go mod download example.com/m && echo '// planted' >> vendor/example.com/m/m.go && echo own > ../own.txt
S
EOF
  review dp
  vcheck "  ... the first item is that module, drift, and its line stands above the project's own files; nothing that the clears before accepted is there" <<EOF
packages; [ "$N" = 1,1 ] && awk '/^report [0-9a-f]+\$/ {getline; print; exit}' \$RV | grep -x 'drift, direct, 1 changed (same version, the cached zip differs): example.com/m v1.0.0, z/vendor/example.com/m' &&
  awk '\$0 == "    +// planted" {p = NR} \$0 == "== files ==" {f = NR} /^add .*: own\.txt\$/ {o = NR} END {exit !(p && p < f && f < o)}' \$RV && ! grep -E '^[a-z].*(example\.com/two|[:,] (npm|py)/)' \$RV
EOF
  for t in 1,2 2,1 1; do hcheck "A-G17 (a): the laptop signs nothing for $t" wrong $t; done
  hcheck "A-G17 (a): for 1 and 1 it signs, and $W is clean" cleans "$W"
  hcheck "  ... after it asked for each" grep -F "Type the number of high-risk items to sign: Type the number of items that don't match what they should be: " "$L/out"

  # --- a venv with bytecode in it ---
  vcheck "deps, uv: a task taints itself and imports the venv's package without PYTHONPYCACHEPREFIX" <<'EOF'
run dp deps7 <<'S' && grep -qx 'value gatepkg' $G/deps7.out && find $WS/dp/py -name '*.pyc' | grep .
own && env -u PYTHONPYCACHEPREFIX /workspace/py/.venv/bin/python -c 'import gatepkg; print("value", gatepkg.NAME)'
S
EOF
  review dp
  vcheck "  ... then that package is the one item, drift, with the .pyc that Python wrote" <<EOF
packages; [ "$N" = 1,1 ] && grep -qx 'drift, direct, 1 added (files changed, same version): gatepkg 1.0.0 => https://reg.gate.test/simple, py/.venv' \$RV && grep '^add .*: py/\.venv/lib/python[^/]*/site-packages/gatepkg/__pycache__/__init__\.[^/]*\.pyc\$' \$RV
EOF
  hcheck "  ... and $W is cleared" cleans "$W"
  vcheck "deps, from outside: a line is added to a package of the clean workspace, which has no review: an attach is refused, and the command that it names shows the one file" <<'EOF'
f=npm/node_modules/gate-lib-07/lib/05.js; n=$(stat -c %s $WS/dp/$f) && runuser -u ag-dp -- sh -c 'echo "// from outside" >> "$1"' sh $WS/dp/$f
timeout 240 $B attach --agent dp --cli bash </dev/null > $G/at.out 2>&1; r=$?; cat -v $G/at.out; c=$(sed -n 's/.*; review them (\(sudo diff .* | cat -v\) names the files whose content changed), then attach with --ack-dependency-changes=.*/\1/p' $G/at.out)
sh -c "${c:-false}" > $G/look 2>&1; cat -v $G/look; runuser -u ag-dp -- truncate -s "$n" $WS/dp/$f && # as it was, for the reviews to come
  [ $r = 1 ] && grep -qF '"gate-lib-07" 1.0.0 => https://reg.gate.test/npm (files changed, same version);' $G/at.out && [ "$(wc -l < $G/look)" = 1 ] && grep -xE "Files $AG/dp/snapshots/snap_[0-9A-Z]{26}/$f and $WS/dp/$f differ" $G/look
EOF

  # --- depcheck while it runs, and killed ---
  vcheck "A-G17 (g): a task taints itself and makes 100,000 files in 100 packages" <<'EOF'
run dp deps8 <<'S'
own && python3 -c '
import os
for p in range(100):
    d = "/workspace/big/node_modules/pack-%03d" % p
    os.makedirs(d)
    for f in range(1000):
        open("%s/f%03d.js" % (d, f), "w").close()'
S
EOF
  vcheck "deps, the sandbox: a SIGSTOP stops the depcheck of a review of them" <<'EOF'
catches dp && depunit > $G/deps.unit
EOF
  # systemd and rootd make the empty directories of a root, rootd usr, lib and lib64 for the check of the git dirs. In each new /proc it also mounts the kernel's list of interpreters, which root alone can write
  vcheck "  ... its one capability is CAP_DAC_READ_SEARCH, it can't get more, its one interface is lo, /proc has no process but its own, the host's shared memory isn't there, and each mount but /proc is closed or read-only" <<'EOF'
probe "$(cat $G/deps.pid)" > $G/unit; cat $G/unit; cmp - $G/unit <<'T'
CapEff 4
NoNewPrivs 1 Seccomp 2
interfaces lo
processes 1
shared memory of its own
root agentbox base cache dev proc snapshot var
empty etc lib lib64 root usr
disks / /agentbox /base /cache /snapshot
closed /dev/hugepages /dev/mqueue /dev/pts /dev/shm /run /sys /tmp /var/tmp
writable /proc /proc/sys/fs/binfmt_misc
T
EOF
  vcheck "  ... of the disk it has the binary, the snapshot of this review, the one of the clear before, and dp's Go cache" <<EOF
r=/proc/\$(cat \$G/deps.pid)/root u=\$(cat \$G/deps.unit) && u=\${u#agentbox-depcheck@} && b=\$(sq "select id from workspace_snapshots where workspace=? and kind='clean-baseline'" $W) && echo "\${u%.service} and \$b" &&
  same \$r/agentbox \$B && same \$r/snapshot \$AG/dp/snapshots/\${u%.service} && same \$r/base \$AG/dp/snapshots/\$b && same \$r/cache \$M/data/cache/dp && ls \$r/cache | grep -x blobs
EOF
  vcheck "  ... it may take 2 GiB and 300 s, and can't call open_by_handle_at" <<'EOF'
systemctl show -p MemoryMax -p RuntimeMaxUSec -p SystemCallFilter -p TasksMax "$(cat $G/deps.unit)" | LC_ALL=C sort | tee $G/limits; printf 'MemoryMax=2147483648\nRuntimeMaxUSec=5min\nSystemCallFilter=~open_by_handle_at\nTasksMax=256\n' | cmp - $G/limits
EOF
  vcheck "  ... and the same probe finds more at rootd's own process: capabilities, interfaces, processes, the host's shared memory, places to write, and dq's workspace" <<'EOF'
p=$(systemctl show -P MainPID agentbox-rootd.service) && probe $p > $G/own; cat $G/own; more() { [ "$(grep "^$1 " $G/own | wc -w)" -gt "$(grep "^$1 " $G/unit | wc -w)" ]; }
! grep -qx 'CapEff 4' $G/own && grep -qx 'shared memory of the host' $G/own && more interfaces && more processes && more writable && [ -d /proc/$p/root$WS/dq ]
EOF
  vcheck "A-G17 (g): a SIGKILL ends that depcheck, as the journal says, and the review comes to its end" <<'EOF'
kill -KILL "$(cat $G/deps.pid)" && bgdone deps 300 && journalctl --sync && journalctl -b -u "$(cat $G/deps.unit)" -o cat --no-pager | grep 'status=9/KILL'
EOF
  takes "$(box 'cat $G/deps.rev')"
  vcheck "  ... its page says check failed: exit, the first item is that failure, and the others are exactly the 100 packages" <<EOF
packages; [ "$N" = 101,1 ] && grep -qx '== dependency packages: 101, all high-risk ==' \$RV && awk '/^report [0-9a-f]+\$/ {getline; print; getline; print; exit}' \$RV > \$G/top && printf 'check failed: exit\nanomaly (check failed): depcheck\n' | cmp - \$G/top &&
  ls \$WS/dp/big/node_modules > \$G/names && sed -nE 's/^1000 added[^:]*: ([^ ]+), big\/node_modules\/\1\$/\1/p' \$RV | LC_ALL=C sort -u | cmp - \$G/names
EOF
  vcheck "deps, left over: rootd is killed while a SIGSTOP holds the depcheck of the next review; systemd starts it again, and it stops that unit" <<'EOF'
gone() { [ ! -d "/proc/$p" ] && [ -z "$(depunit)" ] && systemctl is-active -q agentbox-rootd.service; }
catches dp && p=$(cat $G/deps.pid) && [ -n "$p" ] && systemctl kill -s KILL --kill-whom=main agentbox-rootd.service && within 90 gone && bgdone deps 60
EOF
  review dp
  vcheck "  ... and the next review has a report again: the 100 packages are new" <<EOF
packages; [ "$N" = 100 ] && grep -qx '== dependency packages: 100 high-risk; 0 routine ==' \$RV
EOF
  hcheck "  ... and $W is cleared" cleans "$W"
  log "deps: $(box "journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -F ' high-risk items, ' | tail -n 1")"
  vcheck "deps: the proxy has its own CA and checksum key again, and rootd starts tasks with no launch" <<'EOF'
rm $RS/agentbox-proxy.service.d/50-gocache.conf && systemctl daemon-reload && systemctl try-restart agentbox-proxy.service && setup
EOF
  stop dp dq
  LIB=/run/cg/lib.sh ;;
npm)
  begin cn
  policy cn
  vcheck "npm: rootd launches tasks in the box's own task image, reg.gate.test is the registry stand-in, which any agent may reach, and cn's repo has a commit on main" <<'EOF'
launches && loads cn && registry && seed cn app && runuser -u ag-cn -- sh -c 'cat > "$1"' sh $WS/cn/ca.pem < /run/cg/reg-ca.pem
EOF
  vcheck "npm 1: a task's push runs with no signature" <<'EOF'
run cn one <<'S' && grep -qF '"result":{"oid":"' $G/one.out && stub state | grep -qF '"acme/pp refs/heads/agent/cn/one"'
push one
S
EOF
  vcheck "npm 2: a task runs npm install of gate-app, with its 24 dependencies, and its push asks: the task is tainted" <<EOF
run cn two <<'S' && last two && [ "\$(code \$G/two.last)" = NEEDS_SIGNATURE ] && [ "\$(den \$G/two.last reason)" = tainted ] && [ "\$(taint $W)" = 1 ]
mkdir /workspace/app && cd /workspace/app && printf '{"name":"fx","version":"1.0.0"}\n' > package.json &&
  npm install --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem gate-app && push two
S
EOF
  review "$W"
  R2=ref:cn/app:refs/heads/agent/cn/two
  vcheck "npm 3: the review of the workspace counts as many packages as node_modules has names, 25; npm's own file there is in none of them, and at the end of the page" <<EOF
n=\$(ls \$WS/cn/app/node_modules | wc -l) && echo "\$n names" && [ "\$n" = 25 ] && grep -qx '== dependency packages: 25 high-risk; 0 routine ==' \$RV &&
  sed '1,/^== the rest of the dependency trees ==\$/d' \$RV | grep '^add .*: app/node_modules/\.package-lock\.json\$' && [ "\$(grep -c 'node_modules/\.package-lock\.json\$' \$RV)" = 1 ]
EOF
  vcheck "npm 3: it alone names the branch of that push, with its commit and the command that reviews it" <<EOF
[ "\$(shown)" = "$W " ] && [ "\$(grep -cx 'tainted branches: 1' \$RV)" = 2 ] && grep -qx "$R2 at \$(tip cn/app agent/cn/two): agentbox taint review $R2" \$RV
EOF
  review "$R2"
  vcheck "  ... whose review shows the one commit of that push, and its file two" <<EOF
grep -qE "^branch $R2 at \$(tip cn/app agent/cn/two), base [0-9a-f]{40}\$" \$RV && grep -qx '== commits: 1 ==' \$RV && grep -q '^add .*: two\$' \$RV
EOF
  hcheck "npm 3: the laptop signs the clear of the branch, and it is clean" cleans "$R2"
  hcheck "  ... and it names $W as still tainted, and nothing else" left "$W"
  review "$W"
  vcheck "npm 4: the next review names no tainted branch, says that no file changed since the first, and still counts 25 high-risk items" <<EOF
[ "$N" = 25 ] && [ "\$(grep -cx 'tainted branches: 0' \$RV)" = 2 ] && grep -q '^== no file changed since the review that you read at ' \$RV
EOF
  hcheck "npm 4: the laptop signs nothing for 26" wrong 26
  vcheck "  ... and the clear still waits, with no signature" <<EOF
[ "\$(rowst $P) \$(signer $P) \$(intents $P)" = "pending - 0" ]
EOF
  hcheck "npm 4: for 25 it signs, and $W is clean" cleans "$W"
  E=$(box "epoch $W") || :
  vcheck "npm 5: the next task loads gate-app and pushes a new branch from main with no signature, and is still clean after its push" <<EOF
rlog > \$G/reg1 && run cn five <<'S' && grep -qx 'loaded gate-app' \$G/five.out && grep -qF '"result":{"oid":"' \$G/five.out && stub state | grep -qF '"acme/pp refs/heads/agent/cn/five"' &&
cd /workspace/app && node -p '"loaded " + require("gate-app")' && push five
S
  [ "\$(taint task:\$(cat \$G/five.task)) \$(taint $W) \$(epoch $W)" = "0 0 $E" ]
EOF
  vcheck "npm 5: the registry was asked for nothing since the clear" <<'EOF'
grep -c . $G/reg1 && rlog | cmp - $G/reg1
EOF
  vcheck "npm 6: a task installs gate-script, whose install script gets the gate's answers, and $W is tainted again, one epoch up" <<EOF
run cn six <<'S' && [ "\$(grep -c '^{"id":[12],"jsonrpc":"2.0","result":' \$G/six.out)" = 2 ] && [ "\$(taint $W) \$(epoch $W)" = "1 $((${E:-0} + 1))" ]
cd /workspace/app && for i in 1 2; do printf '{"jsonrpc":"2.0","id":%s,"method":"ask.status","params":{}}\n' \$i; done > gate-calls.jsonl &&
  npm install --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem gate-script && cat gate-replies.jsonl
S
EOF
  vcheck "npm: rootd starts tasks with no launch again" <<'EOF'
setup
EOF
  stop cn ;;
npm-push)
  begin cp
  policy cp
  PP=$P X=ref:cp/app:refs/heads/agent/cp/x
  vcheck "npm-push: rootd launches tasks in the box's own task image, reg.gate.test is the registry stand-in, which any agent may reach, and cp's repo has a commit on main" <<'EOF'
launches && loads cp && registry && seed cp app && runuser -u ag-cp -- sh -c 'cat > "$1"' sh $WS/cp/ca.pem < /run/cg/reg-ca.pem
EOF
  vcheck "npm-push: a task clones the repo into its workspace, runs npm install of gate-app there, which taints it, and pushes its work as branch x; its push to GitHub asks" <<EOF
run cp work <<'S' && chain TAINT subject=task:\$(cat \$G/work.task) | grep -F reg.gate.test && last work && [ "\$(code \$G/work.last)" = NEEDS_SIGNATURE ] && [ "\$(asked \$G/work.last)" = tainted ] && [ "\$(taint $X) \$(taint $W)" = "1 1" ]
cd /workspace && git clone -q http://127.0.0.1:8082/app site && cd site && printf '{"name":"site","version":"1.0.0"}\n' > package.json && echo node_modules > .gitignore &&
  npm install --registry https://reg.gate.test/npm/ --cafile /workspace/ca.pem gate-app && mkdir src && for i in 1 2 3; do echo "module.exports = \$i" > src/\$i.js; done &&
  echo 'console.log("loaded " + require("gate-app"))' > index.js && git add . && git commit -qm x && ours x && theirs x "\$(git rev-parse HEAD)"
S
EOF
  vcheck "npm-push: before the clears a listing of the repo counts as a read of x, with a record of it" <<EOF
run cp peek <<'S' && chain READ_INTENT reader=task:\$(cat \$G/peek.task) source=$X | grep .
git ls-remote http://127.0.0.1:8082/app
S
EOF
  review cp
  D1=$(box digest) || :
  vcheck "npm-push: the review shows x and then the workspace, whose page has the seven files of x as one line, and names x as just reviewed" <<EOF
o=\$(tip cp/app agent/cp/x) && [ "\$(shown)" = "$X $W " ] && grep -qx "7 files, the same as at commit \$o of $X, whose changes you just reviewed: site/" \$RV &&
  [ "\$(grep -c '^add .*: src/[123]\.js\$' \$RV) \$(grep -c '^add .*: site/src/[123]\.js\$' \$RV)" = "3 0" ] && grep -qx "$X at \$o: you just reviewed it" \$RV
EOF
  vcheck "  ... and makes no clear, not of x either: the new clone in the workspace changed control paths" <<EOF
[ -z "$P" ] && [ -n "$D1" ] && [ "\$(clears cp)" = 0 ] && grep -q '^add .*: site/\.git/config\$' \$RV && tail -n 1 \$RV | grep '^nothing is pending: ' | grep -qF -- --ack-control-changes=$D1
EOF
  review cp "--ack-control-changes=$D1"
  N1=$(echo "$N" | tr '\n' ' ')
  vcheck "npm-push: with their digest both clears wait, and what the laptop asks for the workspace's is the number of names in node_modules, 25" <<EOF
n=\$(ls \$WS/cp/site/node_modules | wc -l) && echo "\$n names; the laptop asks for: $N1" && [ "\$n $N1" = "25 yes 25 " ] && [ "\$(clears cp)" = 2 ]
EOF
  hcheck "npm-push: one agentbox approve signs both, and x and $W are clean" cleans "$X" "$W"
  hcheck "  ... and it names nothing that is still tainted" left
  vcheck "npm-push: the next task loads gate-app, fetches x, pushes its commit and a new one from main to GitHub with no signature, under the push policy, and is still clean at its end" <<EOF
o=\$(tip cp/app agent/cp/x) && run cp next <<S && grep -qx 'loaded gate-app' \$G/next.out && unasked cp next 1 x \$o $PP && unasked cp next 2 new "\$(tip cp/app agent/cp/new)" $PP &&
node /workspace/site/index.js && work app && [ "\\\$(git rev-parse origin/agent/cp/x)" = \$o ] && theirs x \$o && made new && ours new && theirs new "\\\$(git rev-parse HEAD)"
S
  t=\$(cat \$G/next.task) && [ "\$(taint task:\$t) \$(taint $W) \$(taint $X)" = "0 0 0" ] && [ -z "\$(chain READ_INTENT reader=task:\$t)" ]
EOF
  vcheck "npm-push: rootd starts tasks with no launch again" <<'EOF'
setup
EOF
  stop cp ;;
branches)
  begin cb
  vcheck "branches: rootd launches tasks in the box's own task image, and cb has a repo for each check, with a commit on main" <<'EOF'
launches && loads cb && seed cb moved held crash
EOF

  # --- a branch that moved after its review ---
  X=ref:cb/moved:refs/heads/agent/cb/x
  vcheck "branches, moved: a tainted task pushes branch x, which is tainted then" <<EOF
run cb moved1 <<'S' && [ "\$(taint $X)" = 1 ]
own && work moved && made a && ours x
S
EOF
  review "$X"
  E=$(box "epoch $X") || :
  vcheck "branches, moved: after the review a task pushes to x again" <<EOF
o=\$(tip cb/moved agent/cb/x) && run cb moved2 <<'S' && n=\$(tip cb/moved agent/cb/x) && echo "from \$o to \$n" && [ "\$n" != "\$o" ]
work moved && git checkout -q origin/agent/cb/x && made b && ours x
S
EOF
  hcheck "branches, moved: the signed clear is refused STALE:ref_moved" refuses "refused: STALE:ref_moved: "
  vcheck "  ... so says its row, which has no INTENT, and x is tainted at the same epoch" <<EOF
[ "\$(ended $P)" = "refused STALE:ref_moved 0" ] && [ "\$(taint $X) \$(epoch $X)" = "1 $E" ]
EOF
  review "$X"
  hcheck "branches, moved: with no push after the review, x is cleared" cleans "$X"

  # --- a push while a clear runs: that takes milliseconds, so root holds the branch itself ---
  X=ref:cb/held:refs/heads/agent/cb/x
  vcheck "branches, held: a tainted task pushes branch x" <<EOF
run cb held1 <<'S' && [ "\$(taint $X)" = 1 ]
own && work held && made a && ours x
S
EOF
  review "$X"
  hcheck "branches, held: x is reviewed and cleared" cleans "$X"
  E=$(box "epoch $X") || :
  # one check, not two: the task in its background keeps its connection open, so the next one would start only after the task's end
  vcheck "branches, held: a tainted task's push to another branch lands within 15 s; its push to x, while root holds x as a clear does, has not landed after 30 s, and x is still clean; it lands within 15 s after root hung up, and x is tainted at a new epoch, with a record of its own" <<EOF
o=\$(tip cb/held agent/cb/x) k=\$(chain TAINT subject=$X | wc -l); landed() { [ "\$(tip cb/held agent/cb/x)" != "\$o" ]; }
run cb held2 <<'S' > \$G/held2.log 2>&1 &
work held && made b && t=\$(date +%s) && ours other && echo "other took \$((\$(date +%s) - t)) s" && touch /workspace/.other && i=0 &&
  until [ -e /workspace/.held ]; do i=\$((i+1)); [ \$i -lt 600 ] || exit 1; sleep 0.2; done && git checkout -q origin/agent/cb/x && made c && touch /workspace/.push && ours x
S
within 120 test -e \$WS/cb/.other && [ -n "\$(tip cb/held agent/cb/other)" ] && grip cb held agent/cb/x \$o && touch \$WS/cb/.held && within 60 test -e \$WS/cb/.push && sleep 30 &&
  ! landed && [ "\$(taint $X) \$(epoch $X)" = "0 $E" ] && echo "held for 30 s" && ungrip && within 15 landed && wait && cat \$G/held2.log && [ "\$(cat \$WS/cb/.gate-rc)" = 0 ] &&
  n=\$(sed -n 's/^other took \([0-9]*\) s\$/\1/p' \$WS/cb/.gate-out) && [ "\$n" -lt 15 ] && [ "\$(taint $X) \$(epoch $X)" = "1 $((${E:-0} + 1))" ] && [ "\$(chain TAINT subject=$X | wc -l)" = \$((k + 1)) ]
EOF

  # --- rootd dies while a clear runs ---
  X=ref:cb/crash:refs/heads/agent/cb/x
  vcheck "branches, crash: a tainted task pushes branch x; rootd starts again, to be killed at pending.intent" <<EOF
run cb crash1 <<'S' && [ "\$(taint $X)" = 1 ] && crash pending.intent
own && work crash && made a && ours x
S
EOF
  review "$X"
  E=$(box "epoch $X") || :
  sign "$P"; submit "$P" >>"$LOG"
  vcheck "branches, crash: rootd is killed after the clear's INTENT; the clear ends failed, with a RESULT that says so after that INTENT, and x is tainted at the same epoch" <<EOF
crashed pending.intent && waits $P failed 90 && [ "\$(ended $P)" = "failed EFFECT_FAILED 1" ] && chain RESULT opId=$P status=failed | grep . && [ "\$(at RESULT $P)" -gt "\$(at INTENT $P)" ] && [ "\$(taint $X) \$(epoch $X)" = "1 $E" ]
EOF
  vcheck "  ... and a push to x lands" <<EOF
o=\$(tip cb/crash agent/cb/x) && run cb crash2 <<'S' && [ "\$(tip cb/crash agent/cb/x)" != "\$o" ] && crash
work crash && git checkout -q origin/agent/cb/x && made b && ours x
S
EOF
  stop cb

  # --- a branch that nobody cleared ---
  begin cl
  policy cl
  PP=$P X=ref:cl/app:refs/heads/agent/cl/x Y=ref:cl/app:refs/heads/agent/cl/y Z=ref:cl/app:refs/heads/agent/cl/z
  vcheck "branches, one left: a tainted task pushes the branches x and y" <<EOF
loads cl && seed cl app && run cl left1 <<'S' && [ "\$(taint $X) \$(taint $Y) \$(taint $W)" = "1 1 1" ]
own && work app && made a && ours x && git checkout -q origin/main && made b && ours y
S
EOF
  review cl
  vcheck "branches, one left: the review shows x, y and then the workspace, whose page names both" <<EOF
[ "\$(shown)" = "$X $Y $W " ] && grep -qx "$X at \$(tip cl/app agent/cl/x): you just reviewed it" \$RV && grep -qx "$Y at \$(tip cl/app agent/cl/y): you just reviewed it" \$RV
EOF
  pick 1 3
  hcheck "branches, one left: the laptop signs the clears of x and $W, and both are clean" cleans "$X" "$W"
  hcheck "  ... and it names y as still tainted, and nothing else" left "$Y"
  vcheck "branches, one left: the next task pushes x's commit to GitHub with no signature, and asks for y's, as that commit is tainted" <<EOF
x=\$(tip cl/app agent/cl/x) y=\$(tip cl/app agent/cl/y) && run cl left2 <<S && unasked cl left2 1 x \$x $PP && nth left2 2 && [ "\$(code \$G/left2.2)" = NEEDS_SIGNATURE ] && [ "\$(asked \$G/left2.2)" = tainted_commits ]
theirs x \$x && theirs y \$y && git init -q /tmp/z && cd /tmp/z && made c && git push -q http://127.0.0.1:8082/app HEAD:refs/heads/agent/cl/z
S
EOF
  vcheck "  ... and its git push to the box, which lists y, taints it, with a record of that read alone, and so the branch that it pushed" <<EOF
t=\$(cat \$G/left2.task) && chain READ_INTENT reader=task:\$t && [ "\$(chain READ_INTENT reader=task:\$t | wc -l)" = 1 ] && chain READ_INTENT reader=task:\$t source=$Y | grep -q . && [ "\$(taint task:\$t) \$(taint $Z) \$(taint $W)" = "1 1 1" ]
EOF
  review cl
  hcheck "branches, one left: y, that branch and $W are reviewed and cleared" cleans "$Y" "$Z" "$W"
  hcheck "  ... and nothing is left" left
  vcheck "branches, one left: the same push leaves a new task clean" <<EOF
run cl left3 <<'S' && tip cl/app agent/cl/z2 && [ "\$(taint task:\$(cat \$G/left3.task)) \$(taint ref:cl/app:refs/heads/agent/cl/z2) \$(taint $W)" = "0 0 0" ]
git init -q /tmp/z && cd /tmp/z && made c && git push -q http://127.0.0.1:8082/app HEAD:refs/heads/agent/cl/z2
S
EOF
  stop cl

  # --- a branch that was merged before its clear ---
  begin cm
  policy cm
  PP=$P X=ref:cm/app:refs/heads/agent/cm/x Y=ref:cm/app:refs/heads/main
  vcheck "branches, merged: a tainted task pushes branch x, and asks for its merge into main" <<EOF
loads cm && seed cm app && run cm merged1 <<'S' && last merged1 && [ "\$(code \$G/merged1.last)" = NEEDS_SIGNATURE ] && [ "\$(taint $X) \$(taint $Y)" = "1 0" ]
own && work app && made a && ours x && merge "\$(git rev-parse HEAD)" "\$(git rev-parse origin/main)"
S
EOF
  P=$(box 'pnd $G/merged1.last') || :
  hcheck "branches, merged: the laptop signs the merge" laptop "$P" "$(box 'tip cm/app agent/cm/x' | cut -c 1-8)"
  hcheck "  ... after the warning that it taints main" grep -F 'this merge taints main; to avoid it, clear the branch first' "$L/out"
  vcheck "  ... it runs, its RESULT says tainted, and so main is" <<EOF
waits $P executed && chain RESULT opId=$P status=executed | grep -F '"tainted": true' && [ "\$(taint $Y)" = 1 ]
EOF
  review cm
  vcheck "branches, merged: the review shows x, main and then the workspace, whose page names both" <<EOF
[ "\$(shown)" = "$X $Y $W " ] && grep -qx "$X at \$(tip cm/app agent/cm/x): you just reviewed it" \$RV && grep -qx "$Y at \$(tip cm/app main): you just reviewed it" \$RV
EOF
  pick 1 3
  hcheck "branches, merged: the laptop signs the clears of x and $W, and both are clean" cleans "$X" "$W"
  hcheck "  ... and it names main as still tainted, and nothing else" left "$Y"
  vcheck "branches, merged: a new task's clone alone taints it, so its push of main's commit to GitHub asks" <<EOF
run cm merged2 <<'S' && last merged2 && [ "\$(code \$G/merged2.last)" = NEEDS_SIGNATURE ] && [ "\$(asked \$G/merged2.last)" = tainted ] && t=\$(cat \$G/merged2.task) && [ "\$(chain READ_INTENT reader=task:\$t | wc -l)" = 1 ] && chain READ_INTENT reader=task:\$t source=$Y | grep .
work app && theirs m "\$(git rev-parse HEAD)"
S
EOF
  review cm
  hcheck "branches, merged: main and $W are reviewed and cleared" cleans "$Y" "$W"
  hcheck "  ... and nothing is left" left
  vcheck "branches, merged: the next task clones the repo too, pushes a new branch from main to the box, and to GitHub with no signature, under the push policy, and is still clean at its end" <<EOF
run cm merged3 <<'S' && unasked cm merged3 1 n "\$(tip cm/app agent/cm/n)" $PP && [ "\$(taint task:\$(cat \$G/merged3.task)) \$(taint $W)" = "0 0" ]
push n
S
EOF
  vcheck "branches: rootd starts tasks with no launch again" <<'EOF'
setup
EOF
  stop cm ;;
history)
  begin hi
  vcheck "history: rootd launches tasks in the box's own task image, and reg.gate.test is the registry stand-in, which any agent may reach" <<'EOF'
launches && loads hi && registry && runuser -u ag-hi -- sh -c 'cat > "$1"' sh $WS/hi/ca.pem < /run/cg/reg-ca.pem
EOF
  vcheck "history 1: a task makes a repo with three commits in the workspace and downloads a package into /tmp, which taints the workspace" <<EOF
run hi base <<'S' && [ "\$(taint $W)" = 1 ]
git init -qb main /workspace/site && cd /workspace/site && made one && made two && made three && pack
S
EOF
  review hi
  review hi "--ack-control-changes=$(box digest)" # the config of a new repo is a control path
  hcheck "history 1: it is reviewed, and $W is cleared" cleans "$W"
  WORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  vcheck "history 2: the next task downloads a package too, commits a file with a random word, and takes that commit off its branch: the workspace is tainted, and no file of it has the word" <<EOF
run hi hide <<'S' && [ "\$(taint $W)" = 1 ] && grep -rF "\$(sed -n 's/^id //p' \$G/hide.out)" \$WS/hi && ! grep -rF $WORD \$WS/hi
pack && cd /workspace/site && echo $WORD > secret.txt && git add . && git commit -qm 'hide it' && git log -1 --format='id %H%nparent %P%nat %at' && git reset -q --hard HEAD~1
S
EOF
  review hi
  vcheck "history 3: the review lists that commit and no other one, with its message, and the word in its patch" <<EOF
said() { sed -n "s/^\$1 //p" \$G/hide.out; }
sed -n '/^== commits that no branch reaches: /,/^== /p' \$RV | sed '\$d' > \$G/part; cat \$G/part; cmp - \$G/part <<T
== commits that no branch reaches: 1 ==
not listed: new objects that no commit, tag or staged file here uses
git dir, 1 commit: site/.git/
    commit \$(said id)
    author, at \$(date -u -d "@\$(said at)" +%Y-%m-%dT%H:%M:%SZ), time zone +0000:
        t <t@t.example>
    message:
        hide it
    patch against its parent \$(said parent):
    add mode 0644, 33 bytes: secret.txt
        @@ -0,0 +1,1 @@
        +$WORD
T
EOF
  vcheck "  ... the word is nowhere else on the page, so not in the list of files" <<EOF
[ "\$(grep -cF $WORD \$RV)" = 1 ] && grep -x '== files ==' \$RV && ! grep '^== other commits' \$RV
EOF
  hcheck "history 4: the laptop signs the clear, and $W is clean" cleans "$W"
  hcheck "  ... after it showed the number of these commits, 1" grep -x ' *bound commits: 1' "$L/out"
  vcheck "history 5: a third task downloads a package too, and the workspace is tainted" <<EOF
run hi next <<'S' && [ "\$(taint $W)" = 1 ]
pack
S
EOF
  review hi
  vcheck "history 5: the next review reads the git dir and lists no commit, and the clear has the number 0" <<EOF
logged "\$(reviewed)-history: 1 git dir, 0 unread; 0 commits listed, 0 left out, 0 cleared" && ! grep -e '^== commits that' -e '^== other commits' \$RV && [ "\$(bnd $P commits)" = 0 ]
EOF

  # --- that run while it runs, and killed ---
  vcheck "history, the sandbox: a SIGSTOP stops the depcheck for the git dirs of the next review" <<'EOF'
catches hi --history && depunit | tee $G/deps.unit | grep -e '-history\.service$'
EOF
  # /lib64 is there on amd64 alone
  vcheck "  ... its one capability is CAP_DAC_READ_SEARCH, it can't get more, its one interface is lo, /proc has no process but its own; it has git, and can write only into a /tmp of its own" <<'EOF'
probe "$(cat $G/deps.pid)" | sed 's, /*lib64,,' > $G/unit; cat $G/unit; cmp - $G/unit <<'T'
CapEff 4
NoNewPrivs 1 Seccomp 2
interfaces lo
processes 1
shared memory of its own
root agentbox base dev lib proc snapshot usr var
empty cache etc root tmp
disks / /agentbox /base /lib /snapshot /usr
closed /dev/hugepages /dev/mqueue /dev/pts /dev/shm /run /sys /usr/local /var/tmp
writable /proc /proc/sys/fs/binfmt_misc /tmp
T
EOF
  vcheck "  ... a SIGKILL ends it: the page says that the git dir is unread, as its one high-risk item, and the clear waits" <<'EOF'
kill -KILL "$(cat $G/deps.pid)" && bgdone deps 300 && grep -x 'git dir, unread, the check failed (exit): site/\.git/' $RV
EOF
  takes "$(box 'cat $G/deps.rev')"
  hcheck "  ... for that number" test "$N" = 1
  hcheck "  ... and $W is cleared" cleans "$W"
  log "history: $(box "journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -F ' left out, ' | tail -n 1")"
  vcheck "history: rootd starts tasks with no launch again" <<'EOF'
setup
EOF
  stop hi ;;
big)
  begin cg
  vcheck "big: a task taints itself, makes 300,000 files in 300 packages below node_modules, and ends" <<EOF
t=\$(tnew cg) && taintself cg \$t && s=\$(date +%s) && fill cg && echo "made in \$((\$(date +%s) - s)) s" && tdone cg \$t && [ "\$(taint $W)" = 1 ]
EOF
  review cg
  vcheck "big: the review lists the 300 packages" <<EOF
[ "$N" = 300 ] && grep -qx '== dependency packages: 300 high-risk; 0 routine ==' \$RV
EOF
  hcheck "big: the laptop signs the clear, and it runs" cleans "$W"
  log "big: the review took $(box 'cat $RV.seconds') s, and $(box "took $P 'holds the task block of ' ' is as reviewed: '") s passed from the lock to the end of the clear's own tree digest"
  vcheck "big: the next task starts and ends" <<'EOF'
t=$(tnew cg) && [ -n "$t" ] && tdone cg $t
EOF
  vcheck "big: with the scan's mark gone, task new ends secret_scan_failed: a scan of this workspace takes too long" <<EOF
python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1], timeout=30); n = c.execute("update secret_scan set checked=0 where workspace=? and checked=1", (sys.argv[2],)).rowcount; c.commit(); sys.exit(n != 1)' \$DB '$W' &&
  { echo x | \$B task new --agent cg --cli sh; } > \$G/ss 2>&1; cat \$G/ss; grep -qF '"reason":"secret_scan_failed"' \$G/ss && grep -qF 'takes the credential scan longer than 45s' \$G/ss
EOF
  stop cg ;;
ids)
  begin ci
  vcheck "ids: a task asks for a snapshot that isn't there, and its denial is in the audit log" <<'EOF'
t=$(tnew ci) && ! restore ci $t snap_01M00000000000000000000000 $G/no && cat $G/no && [ "$(code $G/no)" = NOT_FOUND_OR_NOT_OWNED ] && within 90 recorded "$(den $G/no id)" && tdone ci $t
EOF
  vcheck "ids (C-G1): each task, pending, snapshot and denial id so far is <kind>_<ULID>, and there is one of each" <<'EOF'
idforms task pnd snap dn
EOF
  stop ci ;;
cuts)
  [ "$(cat "$VM/diskbus")" = virtio ] || die "cuts: the box needs a virtio disk: DISKBUS=virtio hack/clear-gate.sh install cuts"
  r=$(hack/powercut.sh room 2>&1) || die "cuts: $r"
  begin cu cv cw
  vcheck "cuts: each of them has its copy of the box's task image, so that no box after a cut loads one, and rootd still starts tasks with no launch" <<'EOF'
sessions cu cv cw
EOF
  vcheck "cuts: a person accepts the .mcp.json of $W in an attach, and the box keeps the snapshot of that attach, which has no row" <<'EOF'
runuser -u ag-cu -- mkdir $WS/cu/d && put cu a zero && put cu b zero && put cu d/c zero && put cu .mcp.json '{}' && barred cu .mcp.json &&
  visit cu "$(grep -o -e '--ack-control-changes=[0-9a-f]\{64\}' $G/at.out | tail -n 1)" && s=$(accepted cu) && echo "$s" && [ -n "$s" ] && [ -d "$AG/cu/snapshots/$s" ] && r=$(srow "$s") && [ -z "$r" ]
EOF
  AT=$(box 'accepted cu') || :
  vcheck "cuts: then tainted tasks change three files of it" <<'EOF'
dirty cu a one && dirty cu b two && dirty cu d/c three
EOF
  vm_off
  BOOT='hack/powercut.sh log boot'; up
  halves '' pending:pg workspace:wg clear:cg bus:bus
  LIB=/run/bus/lib.sh
  vcheck "cuts: the box runs with every write to its disk logged, and rootd starts tasks with no launch" <<'EOF'
setup
EOF
  # answered: the log sector that the next entry goes to, noted once an answer is in. word TEXT: TEXT with 16 random digits
  answered() { hack/powercut.sh at || die "cuts: no log"; }
  word() { echo "$1-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"; }
  # --- the clear, whose review wants the digest of that .mcp.json ---
  review cu
  review cu "--ack-control-changes=$(box digest)"
  CLEAR=$P SN=$(box reviewed) EP=$(box "epoch $W") OLD=$(box 'sub $WS/cu "Subvolume ID"') || :
  sign "$CLEAR"
  a0=$(answered)
  hcheck "cuts: a person approves the clear of $W" approved "$(submit "$CLEAR")"
  vcheck "  ... and it runs" <<EOF
waits $CLEAR executed && [ "\$(taint $W) \$(epoch $W)" = "0 $((EP + 1))" ]
EOF
  a1=$(answered)
  # --- the other answers ---
  ANSWER=$(word answer) TEXT1=$(word kept) TEXT2=$(word gone)
  vcheck "cuts: a task of cv sends cw a task" <<'EOF'
t=$(new cv) && [ -n "$t" ] && c=$(child cv $t cw "what is the answer?") && echo "$t $c" | tee $G/pair
EOF
  CHILD=$(box 'cut -d " " -f 2 $G/pair') || :
  vcheck "  ... which answers, and cv's task reads that" <<EOF
read t c < \$G/pair && reply cw \$c $ANSWER && reads cv \$t \$c | grep -x $ANSWER
EOF
  a2=$(answered)
  # stores TEXT: cv's task, which is tainted, stores TEXT as a fact of the project app, and is told that it waits in quarantine: its id
  stores() {
    box "read t c < \$G/pair && rpc cv \$t memory.write '{\"scope\":\"project/app\",\"title\":\"a fact\",\"body\":\"$1\"}' > \$G/fact.out; cat \$G/fact.out >&2
[ \"\$(code \$G/fact.out)\" = MEMORY_QUARANTINED ] && mem 'select id from facts where body = ?' $1"
  }
  vcheck "cuts: cv's task is tainted from here on" <<'EOF'
read t c < $G/pair && taintself cv $t
EOF
  KEPT=$(stores "$TEXT1") || :
  a3=$(answered)
  GONE=$(stores "$TEXT2") || :
  a4=$(answered)
  # asks ARGS: the pending id that boxadmin's agentbox ARGS makes
  asks() { box "runuser -u boxadmin -- \$B $* | grep -o 'pnd_[0-9A-Z]*' | head -n 1"; }
  # runs ID: the laptop signs row ID, and it has run: "approved" is all that the laptop says
  runs() { laptop "$1" yes && box "waits $1 executed"; }
  RELEASE=$(asks memory review --release --id "$KEPT") || :
  hcheck "cuts: it stores two facts, which wait in quarantine, and the laptop releases the first" runs "$RELEASE"
  a5=$(answered)
  PURGE=$(asks memory purge --id "$GONE") || :
  hcheck "cuts: the laptop purges the second" runs "$PURGE"
  a6=$(answered)
  ! failed || die "cuts: the logged run failed; see $OUT and $LOG"
  vm_off
  # --- the cuts ---
  log "cuts: the log has $a6 sectors; the clear ran in $a0 to $a1, and the other answers came at $a2, $a3, $a4, $a5 and $a6"
  if ! { F=$(hack/powercut.sh window "$a0" "$a1" 8) && ANSWERED=$(hack/powercut.sh window "$a1" "$a2" 1) && WROTE1=$(hack/powercut.sh window "$a2" "$a3" 1) &&
    WROTE2=$(hack/powercut.sh window "$a3" "$a4" 1) && RELEASED=$(hack/powercut.sh window "$a4" "$a5" 1) && PURGED=$(hack/powercut.sh window "$a5" "$a6" 1); } 2>>"$LOG"; then
    die "cuts: an answer came with no flush before it; see $LOG"
  fi
  {
    carries '' pending:pg workspace:wg clear:cg bus:bus
    cat <<EOF
. $LIB
CLEAR=$CLEAR SN=$SN EP=$EP OLD=$OLD AT=$AT CHILD=$CHILD KEPT=$KEPT GONE=$GONE RELEASE=$RELEASE PURGE=$PURGE ANSWER=$ANSWER TEXT1=$TEXT1 TEXT2=$TEXT2
CLEARED=${F##* } ANSWERED=$ANSWERED WROTE1=$WROTE1 WROTE2=$WROTE2 RELEASED=$RELEASED PURGED=$PURGED
EOF
    cat hack/clear-gate/cut.sh
  } > "$D/cut.sh"
  # shellcheck disable=SC2086 # an argument for each entry
  replays() { AGENTBOX_POWERCUT_CHECKS="$D/cut.sh" hack/powercut.sh boot "$@" > "$VM/powercut-clear.txt" 2>&1; r=$?; cat "$VM/powercut-clear.txt"; return $r; }
  # shellcheck disable=SC2086
  hcheck "cuts: the disk at each of these flushes boots, and all that was answered by then is there: $F; $ANSWERED $WROTE1 $WROTE2 $RELEASED $PURGED" replays $F $ANSWERED $WROTE1 $WROTE2 $RELEASED $PURGED
  hcheck "  ... one of them has the clear's INTENT and ended it failed" grep -E '^entry [0-9]+: clear: failed, INTENT 1,' "$VM/powercut-clear.txt"
  hcheck "  ... and one of them ended it executed" grep -E '^entry [0-9]+: clear: executed, INTENT 1,' "$VM/powercut-clear.txt"
  ;;
*) die "unknown stage $S (install, release, review, ack, stale, holders, crash, restore, disk-full, deps, npm, npm-push, branches, history, big, ids, cuts)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'journalctl -b -u agentbox-rootd -u agentbox-accounts -u agentboxd -u agentbox-git -u agentbox-auditd -o short-precise --no-pager | tail -n 3000' | root > "$VM/clear-gate-journal.txt" 2>&1 || :
! failed || die "clear gate failed; see $OUT and $LOG"
log "clear gate: all checks passed"
