#!/bin/sh
# Git service gate (PLAN.md row 7-8; ARCHITECTURE.md §5.2, §5.3, §6.3; issues #19 and #105, and the git items of
# PROPOSALS-v5.3 C-G4) on the local QEMU VM, none mode, through the real rootd, agentboxd, auditd, agentbox-git
# and rootless podman.
#   hack/git-gate.sh [install|release|checks|floor|admit|batch|import ...]   default: install checks
# install  hack/gate.sh none: the unattended install and the release pipeline, so agentbox-git, its units, the hook
#          and git arrive the real way.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# checks   a stub GitHub on the host (hack/git-gate/stub: TLS for github.com and api.github.com from a throwaway CA,
#          git smart HTTP over bare repos and the REST calls agentbox-git makes) on 127.0.0.1:7900+ID, which vm.sh
#          forwards to the guest as 10.0.2.2 for this boot only (AGENTBOX_VM_FWD). On the box (hack/git-gate/checks.sh):
#          the CA in the system store; hack/gate-dns answering github.com and api.github.com with public-looking
#          addresses, a NAT rule with a counter that sends only agentbox-git's https connections to those addresses to
#          the stub, and an allow_private4 tuple for it in rootd.db; github.com:443 and api.github.com:443 on
#          service.list; the stub's
#          fake token through secret set; agents gg (with a second project, lib), gt, go and gr and their remotes
#          (remote.set); hack/task-secret-scan.sh in /run/gg. Tasks run as sh
#          scripts (AGENTBOX_TEST_CLI=sh) and talk to the real git.sock through the in-task forwarder on :8082 and to
#          the gate with `agentbox gate call`. Every approval is the laptop's (#303): the Mac's own agentbox, built from
#          this checkout, runs agentbox approve over ssh with the VM key, approver #1 boxadmin, and types what a human
#          would; the box half asks for each one in /run/gg/sign and waits for the row's final state. Covers:
#          #19: remote writes only through registry ops and only to the agent's own remotes (the proxy refuses a task's
#          CONNECT to github.com:443, so GitHub sends it no HTTP status, while the same probe from agentbox-git, which
#          the gate routes to the stub, gets one; a direct push fails; a
#          local push reaches no remote, another agent's remote and a missing one are one NOT_FOUND_OR_NOT_OWNED,
#          project app's commit through the agent's remote of project lib is OID_NOT_IN_REMOTE_REPO,
#          nothing reaches the stub before an approval); repo.push and gh.pr.create succeed once approved, the PR body
#          ends with the op marker, agentbox-git dialed only rootd's answers, and the git nft drop counters stay at 0
#          and rise for a dial of another address; rootd killed between a comment POST and
#          its RESULT: reconcile writes RESULT from the outcome the git service kept, and with the git service killed
#          too it finds the marker, either way with no second comment; a tainted task's push
#          taints its ref and its commit; a tainted merge whose TAINT auditd can't take fails and leaves main as it
#          was; merging the tainted branch taints main, merging a clean one doesn't; last, with the NAT rule and
#          gate-dns gone, an approved comment's re-check reaches api.github.com itself through git_dst4, and GitHub's
#          401 to the fake token is REMOTE_REJECTED{other}, with no git drop.
#          #105: the canary in the key slot, GITHUB_TOKEN, ~/.netrc and gh hosts.yml; hack/task-secret-scan.sh in a
#          task finds the box's token in no file the task can read and in no process's environment or command line,
#          raw or encoded; a push with the canary in a file, base64-encoded, split across two lines, in a commit
#          message, a tree entry's name, an annotated tag or the pushed ref's name is refused with EXFIL_CANARY and
#          stores nothing, taints the task,
#          writes audit and alerts; a gh.pr.create body with it is refused; a clean push still succeeds; a gitleaks
#          credential pattern in a push alerts; a git service restart mid-task keeps the task's socket and canary, and the
#          repo's first push after it removes a maintenance lock and an unfinished pack that a killed git left, so git
#          repacks the repo (#829).
#          #289: a task's env, its canary twice in it, stays in the workspace: the next egress grant's credential scan
#          names no credential and counts the canary apart, a real-shaped key beside it still refuses the grant, and
#          with that key gone the agent's next task starts.
#          C-G4: a push to refs/heads/main prints REF_OUTSIDE_NAMESPACE and the JSON line; a push over the daily cap
#          (budget set git.push_bytes_day) prints CAP_REACHED{push_bytes_day} and stores no objects; a missing repo and another agent's give
#          byte-identical 404s 200 ms or more after receipt; a fake 422 that carries the task's own canary gives
#          REMOTE_REJECTED{other}, the task's resubmission gets it again with no new ask, agentbox why lists it (gate
#          call logged it, #101), and neither GitHub's text nor the canary reaches a task byte or the journal. #108:
#          the token is ciphertext at rest, and only agentbox-git reads it: not the other brokers' uids, agentbox,
#          agentbox-audit, _ntfy or an agent's; its credentials dir is
#          a read-only noswap tmpfs, root 0550 with agentbox-git's ACL entry; agentbox-git's coredump_filter is 0x10
#          (ELF headers only), and a control crash shows that a core keeps the process's memory with the default filter and
#          none with elf-headers. A-G13: agentbox-git
#          installs the service seccomp filter. §6.3 read taint: with gt's workspace taint cleared as rootd's
#          taint.clear does (every task of an agent mounts its one workspace), gt's next task starts clean; its fetch
#          whose ref listing names no tainted branch leaves it clean, and its ls-remote, which lists the tainted task's
#          branch, taints it first (READ_INTENT). #288: gr's task that reads issue 7 is tainted while the stub still
#          holds the read's GET of it, and has no byte of the reply; then it has the issue and gh.pr.read's PR, the
#          body's marker is in no audit record or journal line, and each RESULT keeps its output as {sha256, len};
#          gh.issue.read on another agent's remote and a missing one give byte-identical NOT_FOUND_OR_NOT_OWNED 200 to
#          215 ms after the request; the stub was asked for no timeline or events. #342: the approved push's INTENT
#          holds its pending row's h and bound. #143: agentbox audit who on the pushed commit, and on the pnd_ id the PR
#          body ends with, names agent gg, the task, the chain's human root and boxadmin:ssh with approver #1's
#          fingerprint, and the audit log agrees; an unknown commit exits 1. Then: the stub's token in no audit record
#          or journal line, the audit chain, sockets, fwcheck, no failed units. #347: a waiting gh.pr.create's raw
#          pending.get has p hashing to h, exactly P's keys, the task's trace and chain, the release floorVersion and an
#          auditHead naming a record on disk, with the body only in plaintext; a rootd restart keeps p and h; once
#          approved, the body is in no pending column, audit segment or journal line; a stopped task leaves its waiting
#          comment denied with no plaintext.
#          #303, after those, for agent gp, its private remote gp-origin (acme/pp) and public gp-pub (acme/pub): allow on
#          gp-pub, and on gp-origin while the stub says GitHub moved it, are refused; root's allow on gp-origin waits for
#          a signature, a P bound to the remote, agent, URL, node id and private. An approval with no signature, one the
#          Mac signs with the VM key under namespace git, and the laptop CLI's with a removed approver's key are each
#          refused, and the policy still waits; the laptop CLI's with the VM key approves it, and its INTENT's signature
#          verifies over H. Under the policy a clean task's push to gp-origin lands with no ask, its run row and INTENT
#          naming the policy's signer and id with no sig, and audit who on its commit naming the policy row and its
#          signer (#143); its push to gp-pub asks; a tainted task's push asks; a clean task's push of the tainted task's
#          commit asks (tainted_commits) while its push of a clean one lands; with the stub answering public the push
#          asks bound to public, and with another node id it is STALE{remote_changed}. Then rootd launches no task
#          (AGENTBOX_TEST_NO_LAUNCH): a fake agentboxd's clean task runs unsigned repo.create and repo.push and asks for
#          the four other git ops (§5.2 Compromise bound); a policy signed by an approver since removed lapses, off ends
#          it (audited, unsigned) and remote set to another repo ends it, each then asking; with no policy the task runs
#          repo.create alone; rootd killed after the policy's write (AGENTBOX_TEST_CRASH pending.effect) reconciles it to
#          executed. With a covering policy, PLAN-G15's fake agentboxd daemon task, sending the cedar object as #348 has
#          it, gets NEEDS_SIGNATURE, and PLAN-G10's clean T2 sharing a workspace that T1 tainted asks tainted. On the
#          Mac: every approval was the laptop CLI's, one heads line each.
# floor    the same stub and box setup as checks, then the floor's own items (#23), with tasks that rootd starts with no
#          launch (AGENTBOX_TEST_NO_LAUNCH): a clean admin task's repo.create INTENT has the registry's chain and the
#          taint epochs of its own set; another agent's remote and a missing one give one NOT_FOUND_OR_NOT_OWNED 200 ms
#          or more after the request; with auditd stopped its repo.create is AUDIT_UNAVAILABLE; a child that it sends to
#          another agent (bus.task.send) lists its parent's task: and workspace: subjects, and asks tainted once the parent
#          tainted itself. PLAN-G15: a fake agentboxd, a line client on rootd.sock as uid agentbox, gets bad_request for
#          a start with a chain, a refusal for a made-up parent or request, then one daemon start, tainted, chain
#          [agent:gg]; that task's repo.push, which claims Cedar's Run under rootd's own policy set (#348), is
#          NEEDS_SIGNATURE, reason tainted, 2 s or more after the request, with no INTENT (the task's one INTENT is its
#          start's snapshot) and no push on the stub, and the made-up chain is in no P or INTENT.
# admit    the same stub and box setup as checks, then ask.batch admission (#357), with tasks that rootd starts with no
#          launch, each batch one line on the task's gate socket as gg's uid. D-G6: [repo.push, gh.pr.create naming a
#          missing base] is NOT_FOUND_OR_NOT_OWNED at /ops/1 2 s or more after the request, with no pending row, 2 items
#          and 1 deny on the task and its trace, and a QUOTE record whose items are marked batchAdmissionDeny; the 17th
#          such batch is CAP_REACHED{quote_items_task}; another agent's remote and a missing one are NOT_FOUND_OR_NOT_OWNED
#          at /ops/0 in replies that differ only in the id. repo.push with gh.issue.comment is batch_shape, push+reply
#          on a public remote batch_remote_not_private; a custom forbid on gh.pr.create is DENIED_POLICY at /ops/1 under
#          agentboxd's DENY record; the PR asked alone and open is batch_member_open, and once a human denies it
#          ASK_DENIED; the task's canary in a PR body is EXFIL_CANARY, the task tainted and an ALERT; a 290 KiB
#          push+reply line, its replies' text escaped, reaches admission and passes every step: one NEEDS_SIGNATURE
#          naming its batch row and its 4 members' rows, with no quote charge (#358); a repo.create line past 64 KiB and
#          an ask.batch line past 512 KiB are CAP_REACHED{body_bytes}.
# batch    the same stub and box setup as checks, then a batch's approval and run (#358), with tasks that rootd starts
#          with no launch, each ask one line on the task's gate socket as gg's uid, ntfy stopped and rootd's runner held
#          while a file exists (AGENTBOX_TEST_CLAIM_HOLD before each claim, AGENTBOX_TEST_BATCH_HOLD between a batch's
#          members). Every approval is the laptop CLI's, which types the member count and a reply batch's PR number.
#          D-G7: push+pr on the private remote is one ask, one NEEDS_SIGNATURE naming its batch row and 2 member rows,
#          with no quote charge; the laptop shows 2 pages and asks the count alone. On the public acme/pub it is one ask
#          too, its header DELIVERS TO A PUBLIC REMOTE, and a wrong count signs nothing. push+reply asks the bound PR
#          number: another signs nothing, the bound one signs it, and P and H are the bytes they were before. Replies
#          to two PRs and a PR on another head are batch_shape, a 17 KiB reply and a 65 KiB batch batch_text_cap.
#          D-G8: a deny with no --strike or --all is refused by the CLI; --strike 2 makes the PR ASK_DENIED and the push
#          batch_denied, audited with the list; the push alone asks again, the same PR is ASK_DENIED naming the struck
#          page, a new body asks with its page naming the denial; --all makes both final. D-G10: the signed push+pr
#          runs the push, then the PR, one PR on the stub, one ntfy alert; the push's RESULT comes before the PR's
#          INTENT, both INTENTs carry the batch's H and a signature that verifies over it, and ask.status shows both
#          executed with no PR number. The PR refused at its re-check (the stub calls the repo public while the runner
#          holds between the members) leaves the push executed and the batch refused STALE:remote_changed; rootd killed
#          between the members (AGENTBOX_TEST_CRASH batch.next) leaves the push executed and the PR BATCH_ABORTED, never
#          run, through two restarts; the task tainted while the runner holds before the claim refuses member 0
#          STALE{taint_moved} with no INTENT and re-pends the whole batch, free; a member alone is batch_member, the
#          batch's H under agentbox-approve-v1 bad_signature, and approve.sock's get and a phone's approval refused. On
#          the Mac: each batch the laptop approved has one heads line.
# import   the same stub and box setup as checks, then a private project that only the Mac has (#974): a clone with three
#          commits, no remote and a file with the name of its branch. The Mac sends main of it with the wiki's own command,
#          git bundle create - refs/heads/main | ssh BOX agentbox repo import. A shallow clone of it is refused with the
#          command that gets the rest. agentbox approve
#          on the Mac shows the whole commit id; its first 8 digits sign nothing, and what git rev-parse prints in the
#          clone signs it. Then main of gg's new repo website is at that commit, by boxadmin's signature, and
#          git/.incoming is empty after rootd's next sweep. A task clones it: it has the Mac's commit and the bytes of the
#          files, and stays clean. The task's own commit goes to the stub under a standing push policy with no ask. Then
#          the Mac commits once more, sends and signs again, and the next task's clone has that commit too. The same
#          command once more finds nothing to do. Then the way back (#1127): a task's commit becomes main by a signed
#          merge, and the Mac commits too, so the box refuses the clone's main and names agentbox repo export. That
#          command, git fetch and git merge bring the task's commit into the clone, and git clone makes a new one of the
#          same file. The merged branch goes in as before. An export whose ssh ends in the middle leaves a file that git
#          refuses, the clone as it was and RESULT failed, and the next one is whole. Of a branch that a tainted task
#          pushed, the command says so and names its review. A branch that isn't there gets the list of those that are. A
#          task and its agent's user get nothing. The audit log has who took each commit.
# Not covered: a real GitHub repo and token: the one request to GitHub itself carries the stub's fake token.
# PASS/FAIL lines go to .vm/git-gate.txt, command output to .vm/git-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/git-gate.txt" LOG="$VM/git-gate.log"
UP_PORT=$((7900 + ${AGENTBOX_VM_ID:-0})) SSH_PORT=$((2222 + ${AGENTBOX_VM_ID:-0}))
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
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# up: a boot with the stub's port forwarded; a VM already up with it stays
up() { [ -f "$VM/git-gate.fwd" ] && running && return 0; ! running || vm_off; rm -f "$VM/git-gate.fwd"
  { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :
  touch "$VM/git-gate.fwd"; }
# journal: the services' journals, the check output and the stub's log, for the evidence
journal() { echo 'journalctl -b -u agentbox-git -u agentbox-rootd -o short-precise --no-pager | tail -600; cat /run/gg/check.log' | root > "$VM/git-gate-journal.txt" 2>&1 || :
  cp "$VM/git-gate/stub.log" "$VM/git-gate-stub.txt" 2>/dev/null || :; }
# guest PHASE [ARG...]: run checks.sh PHASE on the box with the stub's port and token
guest() {
  { printf 'mkdir -p /run/gg && cat > /run/gg/checks.sh <<"GGEOF"\nUP=%s TOKEN=%s\n' "$UP_PORT" "$TOKEN"; cat hack/git-gate/checks.sh; printf 'GGEOF\nsh /run/gg/checks.sh %s\n' "$*"; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the $1 block on the VM did not finish (see $LOG)"
}
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# signer: the laptop, for each approval the box half asks for while it runs (laptop in checks.sh, #303). A watcher
# session lists each request once: the row, the mode, the key and what the human types. Mode cli is the Mac's own
# agentbox approve, which fetches the op over ssh, checks and shows it, and signs its H; any other mode is ssh-keygen
# -Y sign under that namespace, sent with pending approve. Key vm is the VM key, approver #1 boxadmin; any other is a
# throwaway key in $L. The exit code and the output go back to the box. The watcher writes a line each pass, so it
# ends once this side stops reading, and a new one first ends any an earlier run left. A refusal is an answer like any
# other, so a command that fails ends nothing (set +e, in this background job only).
signer() {
  set +e
  hack/vm.sh ssh 'pkill -u boxadmin -f "[c]d /run/gg/sign" || :'
  hack/vm.sh ssh 'cd /run/gg/sign || exit 1; while echo; do for f in *.req; do
    [ -e "$f" ] || continue; i=${f%.req}; mv "$f" "$i.taken" && echo "$i $(cat "$i.taken")"; done; sleep 0.2; done' |
  while read -r id mode key h typed; do
    [ -n "$id" ] || continue
    case $key in vm) k=$VM/id_vm ;; *) k=$L/$key ;; esac
    if [ "$mode" = cli ]; then
      printf '%s\n' "$typed" | tr , '\n' | env -i PATH=/usr/bin:/bin HOME="$L/home" TERM=dumb "$L/agentbox" approve --box ggbox --ssh-config "$L/ssh.conf" \
        --key "$k" "$id" > "$L/$id.out" 2>&1
    else
      printf %s "$h" | ssh-keygen -q -Y sign -n "$mode" -f "$k" > "$L/$id.sig" 2>"$L/$id.out" && hack/vm.sh ssh "$A pending approve --id $id" < "$L/$id.sig" > "$L/$id.out" 2>&1
    fi
    rc=$?
    { echo "laptop $id $mode $key: exit $rc"; cat "$L/$id.out"; } >>"$LOG"
    [ "$mode" != cli ] || [ $rc != 0 ] || echo "$id $key" >>"$L/approved"
    { echo $rc; cat "$L/$id.out"; } | hack/vm.sh ssh "cat > /run/gg/sign/$id.rc.tmp && mv /run/gg/sign/$id.rc.tmp /run/gg/sign/$id.rc"
  done
}
# heads: the laptop CLI approved 14 or more rows with the VM key and one with approver lapse's, and each saved its heads
# line, naming its row, before it went to the box
heads() { cat "$L/approved"; [ "$(grep -c ' vm$' "$L/approved")" -ge 14 ] && [ "$(grep -c ' lapse$' "$L/approved")" = 1 ] || return 1
  while read -r id _; do grep -q "\"id\":\"$id\"" "$L/home/.agentbox/heads" || return 1; done < "$L/approved"; }
# bheads: the laptop CLI approved 5 batches with the VM key (batch in checks.sh), and the heads file has one line for
# each, naming its row
bheads() { cat "$L/approved"; [ "$(grep -c ' vm$' "$L/approved")" = 5 ] || return 1
  while read -r id _; do [ "$(grep -c "\"id\":\"$id\"" "$L/home/.agentbox/heads")" = 1 ] || return 1; done < "$L/approved"; }
# The import stage's half on the Mac (#974). $W is a clone that no other place has. made FILE [BYTES]: a commit of FILE in it
made() { head -c "${2:-100000}" /dev/urandom > "$W/$1" && git -C "$W" add "$1" && git -C "$W" -c user.name=t -c user.email=t@example.com commit -qm "$1"; }
tip() { git -C "$W" rev-parse refs/heads/main; }
# sends CLONE REPO: main of CLONE goes to the box as gg's REPO by the wiki's command; $L/import.out has what it printed
sends() { git -C "$1" bundle create - refs/heads/main | ssh -F "$L/ssh.conf" ggbox agentbox repo import --agent gg --repo "$2" > "$L/import.out" 2>&1; rc=$?
  cat "$L/import.out"; return $rc; }
shallow() { git clone -q --depth 1 "file://$W" "$L/shallow" && ! sends "$L/shallow" shallow && grep -qF "git fetch --unshallow" "$L/import.out" &&
  ! grep -q pnd_ "$L/import.out"; }
# asks COMMITS FILES: main of $W waits for a signature as row $P, with COMMITS new commits and then FILES files
asks() { sends "$W" website && P=$(sed -n 's/^\(pnd_[0-9A-Z]*\) waits for .*/\1/p' "$L/import.out") && [ -n "$P" ] &&
  grep -qxF "refs/heads/main of your clone is at $(tip)" "$L/import.out" &&
  grep -qF "new commits for main of gg/website: $1. Files in it afterwards: $2. " "$L/import.out"; }
# types TEXT: the Mac's agentbox approve of $P, with TEXT typed at its question; $L/$P.out has what it printed
types() { printf '%s\n' "$1" | env -i PATH=/usr/bin:/bin HOME="$L/home" TERM=dumb "$L/agentbox" approve --box ggbox --ssh-config "$L/ssh.conf" \
    --key "$VM/id_vm" "$P" > "$L/$P.out" 2>&1; rc=$?; cat "$L/$P.out"; return $rc; }
short() { ! types "$(tip | cut -c 1-8)" && grep -qF "$(tip)" "$L/$P.out" && grep -qF "git rev-parse refs/heads/main in your own clone must print the same id" "$L/$P.out"; }
same() { sends "$W" website && grep -qF "main of gg/website has $(tip) already, " "$L/import.out" && ! grep -q pnd_ "$L/import.out"; }
# The way back (#1127). takes [--branch B]: main of gg's website, or B, comes as $L/website.bundle by the wiki's command.
# $L/export.out has what it printed
takes() { ssh -F "$L/ssh.conf" ggbox agentbox repo export --agent gg --repo website "$@" > "$L/website.bundle" 2> "$L/export.out"; rc=$?
  cat "$L/export.out"; return $rc; }
# fetches DIR BRANCH OID: the wiki's git fetch takes BRANCH at OID from that file into the clone DIR, as from-box. DIR must lack that commit:
# git reads only the file's head if it has it
fetches() { grep -qxF "$2 of gg/website is at $3" "$L/export.out" &&
  grep -qF "the box has sent the whole file, $(($(wc -c < "$L/website.bundle"))) bytes. " "$L/export.out" && grep -qxF "  git fetch FILE $2:from-box" "$L/export.out" &&
  ! git -C "$1" cat-file -e "$3" 2> /dev/null && git -C "$1" fetch -q "$L/website.bundle" "$2:from-box" && [ "$(git -C "$1" rev-parse from-box)" = "$3" ]; }
lacks() { ! sends "$W" website && grep -qF "Get main with agentbox repo export --agent gg --repo website, merge it into your branch" "$L/import.out" &&
  ! grep -q pnd_ "$L/import.out"; }
merges() { takes && fetches "$W" main "$1" && ! grep -q tainted "$L/export.out" && [ ! -e "$W/task" ] &&
  git -C "$W" -c user.name=t -c user.email=t@example.com merge -q -m merge from-box && [ "$(cat "$W/task")" = "a task's" ] && git -C "$W" branch -q -d from-box; }
anew() { git clone -q -b main "$L/website.bundle" "$L/new" && [ "$(git -C "$L/new" rev-parse HEAD)" = "$1" ] && [ "$(cat "$L/new/task")" = "a task's" ]; }
# halves: the ssh of an export ends after 1 MB of it, and the new clone, which lacks the Mac's big file, gets nothing
halves() { refs=$(git -C "$L/new" for-each-ref)
  ssh -F "$L/ssh.conf" ggbox agentbox repo export --agent gg --repo website | head -c 1000000 > "$L/half.bundle"
  [ "$(wc -c < "$L/half.bundle")" -eq 1000000 ] && ! git -C "$L/new" fetch -q "$L/half.bundle" main && [ "$(git -C "$L/new" for-each-ref)" = "$refs" ]; }
whole() { takes && fetches "$L/new" main "$(tip)"; }
reads() { takes --branch agent/gg/read && fetches "$W" agent/gg/read "$1" && grep -qF "a tainted task wrote a part of it, and nobody has reviewed that. " "$L/export.out" &&
  grep -qxF "  agentbox taint review ref:gg/website:refs/heads/agent/gg/read" "$L/export.out"; }
nosuch() { ! takes --branch trunk && [ ! -s "$L/website.bundle" ] && grep -qF "gg/website has no branch trunk. It has: agent/gg/read, agent/gg/site, agent/gg/work, main" "$L/export.out"; }
# tipof BRANCH: its commit in gg's website on the box
tipof() { echo "git -c safe.directory='*' -C /var/lib/agentbox/git/gg/website.git rev-parse 'refs/heads/$1'" | root; }
imports() {
  W="$L/website" P=
  git init -q -b main "$W" && made a && made b && made main || die "make the Mac's clone"
  hcheck "#974: main of a shallow clone is refused with the command that gets the rest, and nothing waits" shallow
  hcheck "#974: git bundle create - refs/heads/main | ssh BOX agentbox repo import, in a clone that only the Mac has, with a file named main: the box names its commit, 3 new commits and 3 files, and waits for a signature" asks 3 3
  hcheck "  ... agentbox approve on the Mac shows the whole id and the git rev-parse to compare it with; its first 8 digits sign nothing" short
  hcheck "  ... what git rev-parse prints in the clone signs it" types "$(tip)"
  guest import first "$P" "$(tip)" "$(cd "$W" && git hash-object -- * | tr '\n' ' ')"
  made d || die "one more commit in the Mac's clone"
  hcheck "#974: after one more commit that only the Mac has, the same command brings that one" asks 1 4
  hcheck "  ... and what git rev-parse prints now signs it" types "$(tip)"
  guest import again "$P" "$(tip)" "$(cd "$W" && git hash-object -- * | tr '\n' ' ')"
  hcheck "  ... the same command once more: main is there already, and nothing waits" same

  guest export merge
  m=$(tipof main) && made e 30000000 || die "one more commit in the Mac's clone, and main on the box"
  hcheck "#1127: with a commit of a task in main on the box, and one of the Mac's in the clone, the box refuses the clone's main and names the command that gets its own" lacks
  hcheck "#1127: ssh BOX agentbox repo export > website.bundle, git fetch and git merge bring the task's commit and its file into the clone" merges "$m"
  hcheck "  ... git clone makes a new clone of that file" anew "$m"
  hcheck "  ... and now the box takes the clone's main: its commit and the merge are new" asks 2 6
  hcheck "  ... what git rev-parse prints signs it" types "$(tip)"
  guest import again "$P" "$(tip)" "$(cd "$W" && git hash-object -- * | tr '\n' ' ')"
  hcheck "#1127: an export whose ssh ends in the middle leaves a file that git fetch refuses, and the new clone as it was" halves
  hcheck "  ... the next one is whole, and the new clone gets the merge from it" whole
  guest export read
  r=$(tipof agent/gg/read) || die "the tainted branch on the box"
  hcheck "#1127: with --branch a tainted branch comes too, and the command says that nobody has reviewed it, and how to" reads "$r"
  hcheck "  ... a branch that isn't there gets the names of those that are, and no file" nosuch
  guest export took "$m" "$(tip)" "$r"
}
# laptop: in $L, the Mac's agentbox, built from this checkout (so its registry is the box's), an ssh config with the VM
# key, a HOME of its own for the heads file, and the throwaway keys the box half adds as approvers, never the operator's
laptop() {
  mkdir -p "$L/home"
  go build -o "$L/agentbox" ./cmd/agentbox || die "build the Mac's agentbox"
  { printf 'Host ggbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$SSH_PORT" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
  for k in gone lapse; do ssh-keygen -q -t ed25519 -N "" -C "git-gate-$k" -f "$L/$k" < /dev/null; done
}

for s; do case $s in
install)
  rm -f "$VM/git-gate.fwd"
  case " $* " in *" checks "*|*" import "*) export OWN_IMAGE=1 ;; esac # the tasks of the other stages start no container
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  # install.sh only enables: start the new sockets, restart the services on the new binary, and do reconcile's git/ step
  echo 'sh /tmp/rel/install.sh --from-firstboot && chown agentbox-git:agentbox-git /var/lib/agentbox/git && chmod 0700 /var/lib/agentbox/git &&
    systemctl restart agentbox-rootd.service agentboxd.service && systemctl start agentbox-git-svc.socket && systemctl restart agentbox-git.service' |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
checks|floor|admit|batch|import)
  K="$VM/git-gate"
  rm -rf "$K" && mkdir -p "$K/stub"
  TOKEN=gatetoken-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$K/stub-bin" ./hack/git-gate/stub || die "build the stub"
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$K/gate-dns" ./hack/gate-dns || die "build gate-dns"
  "$K/stub-bin" -listen "127.0.0.1:$UP_PORT" -dir "$K/stub" -token "$TOKEN" >"$K/stub.log" 2>&1 &
  SPID=$!
  L=$(mktemp -d /tmp/agentbox-git-gate.XXXXXX)
  trap '[ -z "${WPID:-}" ] || pkill -P "$WPID" 2>/dev/null || :; kill $SPID ${WPID:-} 2>/dev/null || :; rm -rf "$L"' EXIT
  laptop
  i=0; until [ -f "$K/stub/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the stub did not start (see $K/stub.log)"; sleep 0.2; done
  up
  { echo x; cat "$K/stub/ca.pem"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "mkdir -p /run/gg && cat > /run/gg/ca.pem"' || die "copy the CA"
  # by rename, as a stage before this one may still run it (cat over a running binary is ETXTBSY)
  { echo x; cat "$K/gate-dns"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "cat > /run/gg/gate-dns.new && chmod 0755 /run/gg/gate-dns.new && mv /run/gg/gate-dns.new /run/gg/gate-dns"' ||
    die "copy gate-dns"
  { echo x; cat hack/task-secret-scan.sh; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "cat > /run/gg/task-secret-scan.sh"' || die "copy the task secret scan"
  sed -n '/^clearrec() {/,/^}/p' hack/pending-gate/lib.sh | hack/vm.sh ssh 'cat > /tmp/clearrec.sh' || die "copy clearrec"
  for k in gone lapse; do
    { echo x; cat "$L/$k.pub"; } | hack/vm.sh ssh "sudo -S -p '' sh -c 'cat > /run/gg/$k.pub'" || die "copy the $k key"
  done
  CHECKED=1
  guest setup
  ! grep -q '^[0-9:]* FAIL' "$OUT" || { journal; die "the box setup failed; see $OUT and $VM/git-gate-journal.txt"; }
  signer >>"$LOG" 2>&1 &
  WPID=$!
  case $s in checks) guest main; guest policy; guest last ;; import) imports ;; *) guest "$s" ;; esac
  pkill -P $WPID 2>/dev/null || :; kill $WPID 2>/dev/null || :
  [ "$s" != checks ] || hcheck "#303: every approval was the laptop CLI's, by approver #1's VM key but for approver lapse's one, each with its heads line" heads
  [ "$s" != batch ] || hcheck "#358: the laptop CLI approved 5 batches, each with one heads line, written before it sent the signature" bheads
  journal
  # the next stage starts its own stub on the same port, with a token and CA of its own
  kill $SPID 2>/dev/null || :; wait $SPID 2>/dev/null || :; rm -rf "$L" ;;
*) die "unknown stage $s (install, release, checks, floor, admit, batch, import)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "git gate failed; see $OUT and $LOG"
log "git gate: all checks passed"
