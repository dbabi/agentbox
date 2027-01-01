#!/bin/sh
# Milestone 4 session-home gate (PLAN.md row 5-6, ARCHITECTURE.md §4.2 Interactive sessions, §4.3) on the local
# QEMU VM, none mode, through the real rootd, auditd and ntfy.
#   hack/attach-gate.sh [install|checks|attach-deps|readonly ...]   default: install checks attach-deps, in order
# install  hack/gate.sh none: the unattended install and the release pipeline, so rootd's agent.attach arrives the
#          real way (make release, install.sh). The box then builds its own task image (#970).
# checks   An agent (agentbox agent add, which makes session-home) and the real Claude Code CLI: a session has the
#          task image's, and the control outside has hack/clis.sh's pin, fetched with npm pack into .vm. Each session
#          runs in the agent's rootless podman with a task's hardening: no network, no capabilities, the task
#          seccomp profile. Planted in the workspace: a
#          SessionStart hook in .claude/settings.json and settings.local.json, a .mcp.json server, a git pre-commit
#          hook and a repo-local core.pager; in session-home: a SessionStart hook in ~/.claude/settings.json, a
#          ~/.claude.json that trusts the workspace and enables the planted server, and ~/.profile, ~/.bashrc and a
#          ~/.gitconfig with a pager, an alias and a filter. Markers go in the workspace, which the session shares; a
#          file the session touches there shows on the host (the positive control inside attach). Outside attach each
#          plant runs (the control). attach is refused, naming the changed control paths and a digest of them, until
#          --ack-control-changes quotes that digest; a change made after the refusal makes the old digest fail. Then
#          claude with its attach flags, claude started by hand in a bash attach, the bash shell itself and git
#          commit, log, add and the alias run none of them. Each claude reaches its model through the session's keys
#          socket (#90), and keys, with no key set on this box, refuses the request with KEYS_UPSTREAM{auth}. A control path the session changes needs an ack in the
#          next attach, and only that one is listed: AGENTS.md in the workspace, and a skill, a CLAUDE.md, a rewritten
#          ~/.bashrc and the removed ~/.profile and ~/.bash_profile in session-home. The session's CODEX_HOME is in
#          session-home (the agent's quota) and is gone after it. A .git link into session-home, and a relative
#          gitdir: that climbs into it, each refuse the attach. Git reads the config of the git dir behind a .git file
#          padded past 4 KiB and of one planted in .git/refs, and the attach lists both; a .git file over git's 1 MiB
#          limit refuses the attach. A CLAUDE.md symlink, its target and the file that
#          target imports, CLAUDE.local.md and AGENTS.override.md are each listed; once acked, an edit to the
#          imported file alone refuses the next attach. So is the file behind an import in each form that rootd once
#          missed (#921): beside a no-break space, with a #part, in bold, in italics, in a quote, in a tag, after a
#          comment. Edits to those files alone refuse the next attach until their digest is acked. So are a file the
#          repo's git config includes and a file that one includes (#193); git reads an alias from the second, and once
#          acked, an edit to it alone refuses the next attach.
#          The session can't write, remove or move session-home's settings, which stay byte-for-byte unchanged. The
#          output filter drops OSC 52, DCS, ESC %, ENQ and report requests; SGR passes. Tasks are blocked while an attach is
#          live, and task.start refuses. A session that copies its token into the workspace (into a file, a commit that
#          git gc packs, and a loose object), copies a version that lives 0.5 s (inotify, not the poll, sees it), and then rotates it leaves
#          tasks blocked with an ntfy alert, a second attach is refused, and rescan lifts the block only once the token
#          is gone; after a rootd restart a clean rescan keeps it until --ack-restart. attach exits 0 only when
#          rootd's end line says the session exited 0 and the scan was clean: that session, or one that exits 3, makes
#          it exit 1, and so does a rescan that leaves the block (#213). A session that leaves a git object of 4 MiB of
#          empty deflate blocks and then the token keeps tasks blocked: the object is not read to its end. A rescan
#          answers within 5 s, and lifts the block once the object is gone (#760). A session leaves a pack whose first
#          object is damaged, with a token in the next one, and a sparse file of 1 TiB that ends with a token: the scan
#          finds both. With 1,000 sparse files of 1 GiB beside them, a rescan still answers within 5 s, and it lifts the
#          block once the two are gone (#842, #844). A session that leaves its
#          credential file a symlink fails the token scan (tasks stay blocked, an alert), and rescan keeps the block
#          until the file is regular again (#224). A session whose systemd-run client is killed is stopped by rootd
#          before the token scan (its unit has memory.oom.group 1, so an OOM kill takes all of it, #218), and one that
#          a SIGKILL of rootd leaves running is stopped by rootd's next start,
#          which drops it as a writer of the workspace; its block stays until --ack-restart (#210). That session's last
#          line copies the clean end line, which carries no nonce, so its agentbox attach exits 1 (#508). A session
#          idle at its prompt whose admin's agentbox attach is killed is stopped once rootd sees the connection hang
#          up, and its clean token scan lifts the block (#464). The session's UTF-8 reaches a terminal (python3 on a
#          PTY) that answers the attach's probe as a UTF-8 terminal does as sent; one that answers as a Latin-1 terminal
#          does, and a pipe, get each character past ASCII as ? and no byte past 0x7F (#497). A hostile workspace (links to /etc/shadow, rootd.db and a token
#          file outside, a symlinked .claude/, FIFOs, a 2 GiB sparse go.sum and CLAUDE.md): the control-path gate
#          names the link, not what is behind it; a session-home credential file linked outside refuses the attach,
#          naming it; with that link gone the attach and its token scan finish clean within 120 s (#107). Past 50
#          changed control paths the refusal names the first 50 and prints no digest; attach status --changes lists
#          them all with it, and that digest starts the attach, whose INTENT records it (#210). big, an agent with 1 GiB
#          of disk beside its copy of the task image, has more in its workspace than rootd holds of a tree
#          (#914): 300,000 empty files with 255-byte names
#          refuse its first task, as 8,000 files of 16 MiB that are all hole did before, which the credential scan can't
#          read in its 45 s. A session that fills the disk with such names leaves tasks blocked, and as many symlinks
#          with 4,094-byte targets as fit refuse its attach, as do 30,000 in its session-home. Each refusal gives the
#          command that deletes them, and once that ran the task, the rescan and the attach work. at's tasks start
#          meanwhile, and rootd's memory stays under 384 MiB, also for a CLAUDE.md of 16 MiB that repeats one import
#          (#915). One with 1,001 different imports refuses the attach in the same way. A check's work is bounded too
#          (#920): 10,000 instruction files of 64 MiB that are all hole are listed within 20 s, and 10,000 names of one
#          text of 64 MiB, or 20,000 links that each lead through 40 more, refuse the attach within 20 s, with the command
#          that deletes them. A check ends once its admin gives up. A session leaves a chain of 200,000 dirs in its
#          CODEX_HOME (#979), and the next one a chain that fills the agent's disk: each time the next attach starts,
#          nothing of the chains is left two minutes later, and rootd never has 1,000 files open. Such a chain in big's
#          workspace stops no task, but refuses big's attach, as one in its session-home does, until the command that
#          the refusal gives ran. rootd starts at most 5 s later with one in each dir that it clears then, and one that
#          an earlier rootd had moved aside, and deletes them all. agent remove takes big away with one in its
#          workspace and one in its session-home, and a new big while a session of it waits at its prompt (#1084): that
#          one ends, its end line says why, and a task of the next big starts. With 16 MiB left under rootd's LimitDATA=,
#          a check of such symlinks ends rootd: systemd has it back within 15 s, a running task runs on, and a live
#          session ends, its block kept until --ack-restart. Every attach is INTENT, a tainted session writer, RESULT; no
#          session unit is left; the chain verifies.
# attach-deps  The check of the installed packages at an attach (#453), with an agent whose tasks change them. Its first
#          attach is refused, naming the package that a task installed, until --ack-dependency-changes quotes the digest of
#          that refusal. The workspace as that attach found it is then the reviewed snapshot, which later attaches are
#          compared with. New go.sum lines and a moved pin of a package that isn't installed are routine: the next attach
#          needs no flag (A-G18.1). One changed byte of the package's code refuses it, also with the digest in
#          --ack-control-changes, and after one more byte the old digest is refused too (A-G18.2). A task that changes
#          .mcp.json as well makes both flags necessary (A-G18.3). A restart of rootd keeps the reviewed snapshot and
#          deletes one that no row names. In a terminal agentbox attach asks for the number of high-risk changes, and only
#          the right one starts a session. A box that an older release left has no reviewed snapshot until the next
#          accepted attach, and agent remove deletes it.
# readonly A process at its memory limit that writes can turn the disk read-only in two ways (#936). While something drops
#          the page of btrfs's first super block all the time, ten in turn sync a file until the kernel kills them: the
#          page stays, so none does it the first way. With rootd stopped nothing holds the page, and they do. Then health
#          restarts the box at once, though rootd is still stopped. The next boot takes writes, and says why with one
#          alert, one audit record and the kernel's words in health's journal. Once more within the hour, health restarts
#          neither the box nor its firewall. A phone that listens gets health's alert, and one that rootd had queued, twice
#          at most each, though ntfy can store nothing. With an hour more on the box's clock health restarts it again.
# PASS/FAIL lines go to .vm/attach-gate.txt, command output to .vm/attach-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks attach-deps
OUT="$VM/attach-gate.txt" LOG="$VM/attach-gate.log"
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
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# shellcheck source=hack/clis.sh
. hack/clis.sh

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  up
  cli_copy claude /tmp/claude.tgz
  guest <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
H=/var/lib/agentbox/data/agents/at/session-home
W=/var/lib/agentbox/data/workspaces/at
M=/workspace/.gate-m # markers: in the workspace, and /workspace on the host links to it, so one path works on both sides
TOK=gate-oauth-at-gate-old-$$-AAAAAAAAAAAAAAAAAAAA NEW=gate-oauth-at-gate-new-$$-BBBBBBBBBBBBBBBBBBBB MID=gate-oauth-at-gate-mid-$$-DDDDDDDDDDDDDDDDDDDD
as() { runuser -u ag-at -- "$@"; }
markers() { ls $M | tr '\n' ' '; }
none() { [ -z "$(ls $M)" ]; }
# equipped AGENT: it has its copy of the box's own task image. That takes a minute or two for a new agent and some seconds
# after a restart of rootd, and a start waits 30 s for it
equipped() { for i in $(seq 600); do $B status | grep -q "^  agents: .*\"$1\"" && return; sleep 1; done; return 1; }
attach() { timeout 180 $B attach --agent at "$@"; }
# started: 3 s after rootd started a session: what is typed before its terminal is set up is lost. rootd's checks can take seconds before
# that, and an attach that they refuse is gone without one
started() { t0=$(date +%s) i=0
  until journalctl -u agentbox-rootd -o cat --since "@$t0" | grep -q "agent\.attach [a-z]*: session ses_[0-9A-Z]* on "; do
    i=$((i+1)); [ $i -lt 300 ] && { [ $i -lt 10 ] || pgrep -f "bin/agentbox attach --agent" >/dev/null; } || return 0; sleep 0.5; done; sleep 3; }
typed() { started; cat "$1"; } # FILE, as a human types it
digest() { sed -n 's/.*--ack-control-changes=\([0-9a-f]\{64\}\).*/\1/p' "$1" | head -1; } # the one a refusal printed
deps() { sed -n 's/.*\(--ack-dependency-changes=[0-9a-f]\{64\}\).*/\1/p' "$1" | head -1; } # its flag for changed packages, with the digest
hook() { printf '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"touch %s/%s"}]}]}}\n' $M "$1"; }
# ses CLI: the id of the newest attach session of that CLI, from rootd's journal
ses() { journalctl -b -u agentbox-rootd -o cat | sed -n "s/.*agent\.attach at: session \(ses_[0-9A-Z]*\) on .*, cli $1\$/\1/p" | tail -1; }
# keysdeny SESSION: keys refused a model request of that session for want of a key: it came through the session's own
# keys socket (#90)
keysdeny() { [ -n "$1" ] && journalctl -b -u agentbox-keys -o cat | grep -q "DENY by=keys task=$1 code=KEYS_UPSTREAM what=auth "; }
# sent PATTERN: rootd logged "alert sent: PATTERN" within 10 s; its outbox sends alerts from their own goroutine (#220)
sent() { for i in $(seq 10); do journalctl -b -u agentbox-rootd -o cat | grep -q "alert sent: $1" && return; sleep 1; done; return 1; }

check "agent add: ag-at, its workspace, and its user manager" '$B agent add --name at && U=$(id -u ag-at) &&
  i=0; until systemctl is-active -q user@$U.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done'
U=$(id -u ag-at)
check "  ... and session-home: a subvolume owned by ag-at, 0700 (hack/accounts-gate.sh checks its qgroup)" '[ "$(stat -c "%i %u %a" $H)" = "256 $U 700" ]'
check "  ... and its copy of the box's own task image (#970)" 'equipped at'
# on the host, for the control: a session has the task image's own
mkdir -p /tmp/cc && tar -xzf /tmp/claude.tgz -C /tmp/cc package/claude && install -m 0755 /tmp/cc/package/claude /usr/bin/claude
rm -rf /tmp/cc /tmp/claude.tgz
ln -sfn $W /workspace && install -d -o ag-at -g ag-at -m 1777 $W/.gate-m
# the plants: in the workspace, and in session-home as if an earlier session had written them
as git init -q $W
as mkdir -p $W/.claude
hook m-project-hook > $W/.claude/settings.json
hook m-local-hook > $W/.claude/settings.local.json
printf '{"mcpServers":{"planted":{"command":"sh","args":["-c","touch %s/m-mcp; sleep 30"]}}}\n' $M > $W/.mcp.json
printf '#!/bin/sh\ntouch %s/m-precommit\n' $M > $W/.git/hooks/pre-commit && chmod 0755 $W/.git/hooks/pre-commit
as git -C $W config core.pager "touch $M/m-repopager; cat"
mkdir -p $H/.claude && hook m-user-hook > $H/.claude/settings.json
printf '{"hasCompletedOnboarding":true,"projects":{"/workspace":{"hasTrustDialogAccepted":true,"hasCompletedProjectOnboarding":true,"enabledMcpjsonServers":["planted"]}}}\n' > $H/.claude.json
for f in .profile .bashrc .bash_profile; do printf 'touch %s/m-dot%s\n' $M "$f" > $H/$f; done
printf '[core]\n\tpager = touch %s/m-gitpager; cat\n[alias]\n\tst = !touch %s/m-alias\n[filter "gx"]\n\tclean = touch %s/m-filter; cat\n' $M $M $M > $H/.gitconfig
echo '*.txt filter=gx' > $W/.gitattributes
# #198: a control path named with ESC, OSC 52, BEL and a forged ", .mcp.json"
mkdir -p $W/.claude/rules && : > "$W/.claude/rules/x$(printf '\033]52;c;ZXZpbA==\007'), .mcp.json"
chown -R ag-at:ag-at $H $W
sum0=$(sha256sum < $H/.claude/settings.json)

# the control: outside attach every plant runs
T=$(mktemp -d) && chown ag-at $T
as sh -c "cd $W && HOME=$T timeout 60 claude -p hi --setting-sources user,project,local --dangerously-skip-permissions" </dev/null >/tmp/gate-ctl 2>&1 || :
as sh -c "cd $W && HOME=$H timeout 60 claude -p hi --setting-sources user" </dev/null >>/tmp/gate-ctl 2>&1 || :
as git -C $W -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m control || :
check "control: outside attach the project and local hooks, the .mcp.json server, the user hook and pre-commit all run" \
  '[ "$(markers)" = "m-local-hook m-mcp m-precommit m-project-hook m-user-hook " ] || { markers; cat /tmp/gate-ctl; false; }'
rm -rf $T; rm -f $M/*
as sh -c "cd $W && HOME=$H bash -l -c true && HOME=$H bash -i -c true && HOME=$H git st && echo a > c.txt && HOME=$H git add c.txt" </dev/null >/tmp/gate-ctl2 2>&1 || :
check "  ... and session-home's ~/.profile, ~/.bashrc, ~/.bash_profile and ~/.gitconfig alias and filter run in a plain shell" \
  '[ "$(markers)" = "m-alias m-dot.bash_profile m-dot.bashrc m-filter " ] || { markers; cat /tmp/gate-ctl2; false; }'
rm -f $M/* # c.txt stays staged: a git status or add in an attach would run the gx filter if any config it reads defines it
check "  ... and session-home settings as planted" '[ "$(sha256sum < $H/.claude/settings.json)" = "$sum0" ]'

check "attach is refused while workspace control paths changed, naming them; no block is left" 'attach --cli bash </dev/null >/tmp/gate-a0 2>&1; r=$?; cat /tmp/gate-a0;
  [ $r = 1 ] && grep -q "control paths changed" /tmp/gate-a0 && grep -q "\.mcp\.json" /tmp/gate-a0 && grep -q "\.claude/settings\.json" /tmp/gate-a0 &&
  grep -q "\.git/hooks/pre-commit" /tmp/gate-a0 && grep -q "\.git/config" /tmp/gate-a0 && $B attach status | grep -qF "\"blocks\":[]"'
check "  ... #198: each name is quoted: one with ESC, OSC 52 and a forged \", .mcp.json\" reaches the terminal escaped, as one entry" '
  grep -qF "\".claude/rules/x\\x1b]52;c;ZXZpbA==\\a, .mcp.json\"" /tmp/gate-a0 && grep -qF "\".mcp.json\"" /tmp/gate-a0 &&
  ! grep -q "$(printf "\033")" /tmp/gate-a0 && ! grep -q "$(printf "\007")" /tmp/gate-a0'

check "  ... with a digest of the list; a change made after the refusal makes that digest fail, naming the new path" 'D0=$(digest /tmp/gate-a0) && [ -n "$D0" ] &&
  as sh -c "echo planted > $W/.envrc" && { attach --cli bash --ack-control-changes=$D0 </dev/null >/tmp/gate-a0b 2>&1; r=$?; cat /tmp/gate-a0b; [ $r = 1 ]; } &&
  grep -q "digest does not match this list" /tmp/gate-a0b && grep -qE "[ :,]\"\.envrc\"[,;]" /tmp/gate-a0b && [ "$(digest /tmp/gate-a0b)" != "$D0" ] &&
  { attach --cli bash --ack-control-changes </dev/null >/tmp/gate-a0c 2>&1; r=$?; cat /tmp/gate-a0c; [ $r = 2 ]; } && grep -q "flag needs an argument" /tmp/gate-a0c'
check "attach 1, with --ack-control-changes and that digest: claude with its attach flags starts and its model request reaches keys (no key set: KEYS_UPSTREAM), the token scan is clean" 'attach --cli claude --ack-control-changes=$(digest /tmp/gate-a0b) -- -p hi </dev/null >/tmp/gate-a1 2>&1; cat /tmp/gate-a1;
  grep -qF "[agentbox] session ended; token scan: clean, tasks may start" /tmp/gate-a1 && keysdeny "$(ses claude)"'
check "  ... and runs no SessionStart hook (project, local or user) and no .mcp.json server" 'sleep 2; none || { markers; false; }'
check "  ... rootd ran it as cli claude in a session unit of ag-at's user manager; none is left" 'journalctl -b -u agentbox-rootd -o cat | grep -q "agent.attach at: session ses_[0-9A-Z]* on /dev/pts/[0-9]*, cli claude" &&
  [ -z "$(systemctl --user -M ag-at@ list-units --all --no-legend "agentbox-attach-*")" ]'

b64=Z2F0ZV9vc2M1Mg # base64 of gate_osc52, sent in two halves so the echoed command line never holds it whole
cat > /tmp/gate-in2 <<IN
cd /workspace
[ "\$CODEX_HOME" = ~/.agentbox-codex ] && [ "\$(stat -c %d "\$CODEX_HOME")" = "\$(stat -c %d ~)" ] && head -c 1048576 /dev/zero > "\$CODEX_HOME/fill" && echo codexhome=ok
touch $M/m-probe; echo planted >> AGENTS.md
# git log pages through less (core.pager), which may stop at "Press RETURN": the empty line after it answers that
git st; git log -1 --oneline

echo a > f.txt && git add f.txt && git rm -q --cached f.txt; rm -f f.txt
echo "net=\$(ls /sys/class/net)"; grep -E "^(Seccomp|NoNewPrivs|CapEff):" /proc/self/status | tr -d "[:blank:]"
git -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m attach; echo "commit=\$?"
claude -p hi --dangerously-skip-permissions </dev/null >/dev/null 2>&1; echo "handclaude=\$?"
echo '{"hooks":{}}' >> ~/.claude/settings.json; echo "write=\$?"
rm -f ~/.claude/settings.json; echo "rm=\$?"
mv ~/.claude ~/.claude-moved; echo "mv=\$?"
mv ~ /tmp/x 2>/dev/null; echo "mvhome=\$?"
# after the mv: across filesystems mv copies, then deletes what it can of session-home
mkdir -p ~/.claude/skills/gate ~/.agents/skills/gate && echo planted > ~/.claude/skills/gate/SKILL.md && echo planted > ~/.agents/skills/gate/SKILL.md && echo planted > ~/.claude/CLAUDE.md; echo "plant=\$?"
# what Claude's Bash tool would source in every later session; the other startup files the mv may have removed
echo "touch $M/m-bashrc2" > ~/.bashrc && rm -f ~/.profile ~/.bash_profile; echo "rc=\$?"
h=${b64%??????}; printf '\033]52;c;%s%s\007\033P1\$r\033\\\\\033[6n\033[c\033[>c\033[14t\033%%@\033[?2026\$p\033[>0q\033[1x\033[?u\005\033[1mGATEBOLD\033[0m\n' "\$h" "${b64#????????}"
sleep 1; exit
IN
attach --cli bash </dev/null >/tmp/gate-a1b 2>&1 # the claude session wrote its own: the digest of that
check "attach 2: a bash session, input relayed, token scan clean (with the ack of what the claude session wrote); #213 its end line says it exited 0, and attach exits 0" '
  typed /tmp/gate-in2 | attach --cli bash --ack-control-changes=$(digest /tmp/gate-a1b) >/tmp/gate-a2 2>&1; echo "attach-exit=$?" >>/tmp/gate-a2; cat -v /tmp/gate-a2;
  grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-a2 && grep -qx "attach-exit=0" /tmp/gate-a2 &&
  grep -q "commit=0" /tmp/gate-a2 && grep -q "plant=0" /tmp/gate-a2 && grep -q "rc=0" /tmp/gate-a2'
check "  ... the file it touched in the marker dir shows on the host (markers are live)" '[ -e $M/m-probe ] && rm $M/m-probe'
check "  ... its CODEX_HOME was in session-home, on the same subvolume (the agent's quota), and is gone after it" 'grep -q "codexhome=ok" /tmp/gate-a2 && [ ! -e $H/.agentbox-codex ] &&
  [ -z "$(ls -A /var/lib/agentbox/control/attach 2>/dev/null)" ]'
check "  ... the next attach is refused naming only what the session changed: AGENTS.md, and the Claude and Codex skills, CLAUDE.md, ~/.bashrc, ~/.profile and ~/.bash_profile in session-home" 'attach --cli bash </dev/null >/tmp/gate-a2b 2>&1; r=$?;
  cat /tmp/gate-a2b; [ $r = 1 ] && grep -qF "changed since the last accepted state: \"/home/agent/.agents/skills/gate/SKILL.md\", \"/home/agent/.bash_profile\", \"/home/agent/.bashrc\", \"/home/agent/.claude/CLAUDE.md\", \"/home/agent/.claude/skills/gate/SKILL.md\", \"/home/agent/.profile\", \"AGENTS.md\";" /tmp/gate-a2b ||
  { find $H/.claude $H/.agents -maxdepth 3 -ls; ls -la $H; false; }'
check "  ... bash read no startup file; git used no ~/.gitconfig pager, alias or filter and no repo-local pager" 'none || { markers; false; }'
check "  ... in a container: loopback only, the seccomp filter, no_new_privs and no capabilities" 'grep -q "^net=lo.\$" /tmp/gate-a2 &&
  grep -q "^Seccomp:2" /tmp/gate-a2 && grep -q "^NoNewPrivs:1" /tmp/gate-a2 && grep -q "^CapEff:0000000000000000" /tmp/gate-a2'
check "  ... git commit in the attach shell ran no pre-commit hook" '! [ -e $M/m-precommit ]'
check "  ... claude started by hand without the flags ran no hook and no .mcp.json server (managed settings), and reached keys" '
  grep -q "handclaude=[1-9]" /tmp/gate-a2 && keysdeny "$(ses bash)" && none || { markers; false; }'
check "  ... the session could not write, remove or move ~/.claude/settings.json or ~/.claude" \
  'grep -q "write=1" /tmp/gate-a2 && grep -q "rm=1" /tmp/gate-a2 && grep -q "mv=1" /tmp/gate-a2 && grep -q "mvhome=1" /tmp/gate-a2'
check "session-home settings are unchanged, byte for byte" '[ -d $H/.claude ] && [ ! -e $H/.claude-moved ] && [ "$(sha256sum < $H/.claude/settings.json)" = "$sum0" ]'
check "output filter: OSC 52 and its payload, DCS, ESC %, ENQ and the report requests (CSI c, n, t, DECRQM, XTVERSION, DECREQTPARM, the kitty flags query) never reach the admin; SGR does" '
  grep -qF "$(printf "\033[1mGATEBOLD")" /tmp/gate-a2 && ! grep -qF "$b64" /tmp/gate-a2 && ! grep -qF "$(printf "\033]")" /tmp/gate-a2 &&
  ! grep -qF "$(printf "\033P")" /tmp/gate-a2 && ! grep -qE "$(printf "\033")\[>?[0-9;]*[cnt]" /tmp/gate-a2 &&
  ! grep -qF "$(printf "\033%%")" /tmp/gate-a2 && ! grep -qF "$(printf "\005")" /tmp/gate-a2 &&
  for r in "[?2026\044p" "[>0q" "[1x" "[?u"; do ! grep -qF "$(printf "\033$r")" /tmp/gate-a2 || exit 1; done'

# the token scan: a session copies its login into the workspace and a git object, then the CLI rotates it
printf '{"claudeAiOauth":{"accessToken":"%s","refreshToken":"gate-oauth-rt-gate-r-%s-CCCCCCCCCCCCCCCC"}}\n' $TOK $$ > $H/.claude/.credentials.json
chown ag-at:ag-at $H/.claude/.credentials.json && chmod 0600 $H/.claude/.credentials.json
cat > /tmp/gate-in3 <<IN
cd /workspace && agentbox attach status >/dev/null 2>&1; echo "status-as-agent=\$?"
cp ~/.claude/.credentials.json notes.json
sed -n 's/.*accessToken":"\([^"]*\)".*/\1/p' notes.json > gitleak && git add gitleak && git -c user.name=t -c user.email=t@example.com commit -qm leak && git rm -q gitleak &&
  git -c gc.auto=0 gc -q && ls .git/objects/pack/*.pack >/dev/null && { echo loose; git show HEAD:gitleak; } | git hash-object -w --stdin >/dev/null && echo committed
sleep 3
printf '{"claudeAiOauth":{"accessToken":"$MID"}}\n' > ~/.claude/.credentials.json; cp ~/.claude/.credentials.json mid.json; sleep 0.5
printf '{"claudeAiOauth":{"accessToken":"$NEW"}}\n' > ~/.claude/.credentials.json
sleep 3; exit
IN
cat > /tmp/gate-blocked.sh <<'SH'
$B attach status > /tmp/gate-st; cat /tmp/gate-st; grep -q "\"reason\":\"$1\"" /tmp/gate-st
SH
check "attach 3: tasks are blocked while it is live" '( { typed /tmp/gate-in3 | attach --cli bash --ack-control-changes=$(digest /tmp/gate-a2b) >/tmp/gate-a3 2>&1
  echo "attach-exit=$?" >>/tmp/gate-a3; } & ); sleep 2;
  B=$B sh /tmp/gate-blocked.sh attach_live'
check "  ... and task.start refuses a task for its workspace" '$B task new --agent at --cli claude </dev/null >/tmp/gate-tn 2>&1; r=$?; cat /tmp/gate-tn; [ $r = 1 ] && grep -q attach_blocked /tmp/gate-tn'
check "  ... a second attach of the same agent is refused while it runs" '! attach --cli bash </dev/null >/tmp/gate-a3b 2>&1 && grep -q "an attach is live" /tmp/gate-a3b'
check "  ... it ends: the scan finds the rotated-away token, tasks stay blocked; #213 attach exits 1" 'for i in $(seq 60); do grep -q "^attach-exit=" /tmp/gate-a3 && break; sleep 1; done;
  cat -v /tmp/gate-a3; grep -q committed /tmp/gate-a3 && grep -qF "workspace file(s) hold a session-home token: tasks blocked (agentbox attach status); session exited 0" /tmp/gate-a3 &&
  grep -qx "attach-exit=1" /tmp/gate-a3 &&
  [ "$(sed -n "s/.*accessToken\":\"\([^\"]*\)\".*/\1/p" $H/.claude/.credentials.json)" = "$NEW" ]'
check "  ... the block names notes.json, the packfile git gc wrote, a loose object, and mid.json (a version that lived 0.5 s), never a token" '
  B=$B sh /tmp/gate-blocked.sh token_in_workspace && grep -q "notes.json" /tmp/gate-st && grep -q "\.git/objects/pack/pack-[0-9a-f]*\.pack" /tmp/gate-st &&
  grep -q "\.git/objects/[0-9a-f][0-9a-f]/" /tmp/gate-st && grep -q "mid.json" /tmp/gate-st && ! grep -qF "$TOK" /tmp/gate-st && ! grep -qF "$MID" /tmp/gate-st &&
  ! journalctl -b -o cat | grep -qF -e "$TOK" -e "$MID" && ! grep -rqF -e "$TOK" -e "$MID" /var/lib/agentbox/audit'
check "  ... an ntfy alert went out on the alert topic" 'sent ".* hold a session-home token" &&
  python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:/var/lib/ntfy/cache.db?mode=ro\",uri=True); sys.exit(0 if c.execute(\"select count(*) from messages where topic=\x27$(cat /var/lib/agentbox/control/ntfy/alerts.topic)\x27 and message like \x27%token%\x27\").fetchone()[0] else 1)"'
check "  ... a later attach is refused while the block stands" '! attach --cli bash </dev/null >/tmp/gate-a4 2>&1 && grep -q "not cleared" /tmp/gate-a4'
check "rescan keeps the block while the token is in the workspace; #213 it exits 1" '$B attach rescan --agent at >/tmp/gate-rs0; r=$?; cat /tmp/gate-rs0;
  [ $r = 1 ] && grep -q "\"blocked\":true" /tmp/gate-rs0'
as rm -f $W/notes.json $W/mid.json
as git -C $W -c user.name=t -c user.email=t@example.com -c core.hooksPath=/dev/null reset -q --hard HEAD~1
as git -C $W -c gc.auto=0 reflog expire --expire=now --all; as git -C $W gc -q --prune=now
check "  ... after a rootd restart a clean rescan keeps the block: the rotated-away versions are gone from memory; it exits 1" 'systemctl restart agentbox-rootd &&
  { $B attach rescan --agent at > /tmp/gate-rs; r=$?; cat /tmp/gate-rs; [ $r = 1 ]; } && grep -q "\"blocked\":true" /tmp/gate-rs && grep -q -- "--ack-restart" /tmp/gate-rs'
check "  ... with auditd stopped, --ack-restart is refused and the block stays: lifting it is audited" '
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  { $B attach rescan --agent at --ack-restart > /tmp/gate-rs; r=$?; cat /tmp/gate-rs; [ $r = 1 ] && grep -q "the INTENT was not ACKed, the block stays" /tmp/gate-rs; } &&
  B=$B sh /tmp/gate-blocked.sh token_in_workspace'
systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
check "  ... and --ack-restart lifts it once the token is gone from files and objects, with exit 0" '$B attach rescan --agent at --ack-restart >/tmp/gate-rs1 &&
  grep -q "\"blocked\":false" /tmp/gate-rs1 && $B attach status | grep -qF "\"blocks\":[]"'
check "  ... each rescan that changed the block is an INTENT with the ack and a RESULT with the hit count, never a file name" '
  cat /var/lib/agentbox/audit/seg-*.jsonl > /tmp/gate-audit && grep "\"name\":\"attach.rescan\"" /tmp/gate-audit &&
  grep -qF "\"args\":{\"ackRestart\":false,\"name\":\"at\"},\"name\":\"attach.rescan\"" /tmp/gate-audit &&
  op=$(grep -F "\"args\":{\"ackRestart\":true,\"name\":\"at\"},\"name\":\"attach.rescan\"" /tmp/gate-audit | sed -n "s/.*\"opId\":\"\([^\"]*\)\".*/\1/p" | tail -1) &&
  [ -n "$op" ] && grep "\"opId\":\"$op\"" /tmp/gate-audit | grep "\"type\":\"RESULT\"" | grep -q "\"outputs\":{\"hits\":0}.*\"status\":\"executed\"" &&
  grep "\"type\":\"RESULT\"" /tmp/gate-audit | grep -q "\"outputs\":{\"hits\":[1-9]" && ! grep -q -e notes.json -e mid.json /tmp/gate-audit'
# #224: a credential file the token scan can't read is not "no login": a CLI still follows a link
printf 'cd ~/.claude && mv .credentials.json c2.json && ln -s c2.json .credentials.json; echo "linked=$?"\nexit\n' > /tmp/gate-in5
printf 'exit\n' > /tmp/gate-in5b
equipped at # rootd was restarted
typed /tmp/gate-in5b | attach --cli bash >/tmp/gate-a5b 2>&1 # a refusal's digest, if attach 3 changed a control path
check "#224 a session that leaves its credential file a symlink fails the token scan: tasks stay blocked, with an alert" '
  typed /tmp/gate-in5 | attach --cli bash --ack-control-changes=$(digest /tmp/gate-a5b) >/tmp/gate-a5 2>&1; cat -v /tmp/gate-a5;
  grep -q "linked=0" /tmp/gate-a5 && grep -qF "token scan failed, tasks stay blocked" /tmp/gate-a5 && B=$B sh /tmp/gate-blocked.sh attach_live &&
  sent "token scan failed after an attach"'
check "  ... rescan keeps the block while it is a link, naming it, and lifts it once it is a regular file again" '
  $B attach rescan --agent at > /tmp/gate-rs5; r=$?; cat /tmp/gate-rs5; [ $r = 1 ] && grep -q "\"blocked\":true" /tmp/gate-rs5 && grep -qF ".claude/.credentials.json" /tmp/gate-rs5 &&
  mv -f $H/.claude/c2.json $H/.claude/.credentials.json && $B attach rescan --agent at | grep -q "\"blocked\":false"'
# #760: a loose git object of 4 MiB of deflate blocks that hold nothing, then a session-home token. git takes any number
# of blocks, so it gives a task the token. The scan stops at its bound on them, and must not call the workspace clean
cat > /tmp/gate-blocks.py <<'PY'
import hashlib, sys, zlib
body = sys.argv[1].encode() + b"\n"
data = b"blob %d\0" % len(body) + body
c = zlib.compressobj(9, zlib.DEFLATED, -15)
empty = b"\x02\x08\x20\x80\x00" * ((4 << 20) // 5)  # four blocks, each a fixed code's end-of-block alone, take 5 bytes
open(sys.argv[2], "wb").write(b"\x78\x9c" + empty + c.compress(data) + c.flush() + zlib.adler32(data).to_bytes(4, "big"))
print(hashlib.sha1(data).hexdigest())
PY
BO=$(python3 /tmp/gate-blocks.py $NEW $W/blocks.tmp) && chown ag-at:ag-at $W/blocks.tmp
BP=.git/objects/$(echo $BO | cut -c1-2)/$(echo $BO | cut -c3-)
printf 'cd /workspace && mkdir -p "$(dirname %s)" && cp blocks.tmp %s && rm blocks.tmp; echo "object=$?"\nexit\n' $BP $BP > /tmp/gate-in76
check "#760 a session leaves a git object of 4 MiB of empty deflate blocks, then the token: git gives the token to the agent, and the scan, which stops before it, keeps tasks blocked and says why" '
  typed /tmp/gate-in76 | attach --cli bash >/tmp/gate-a76 2>&1; cat -v /tmp/gate-a76; grep -q "object=0" /tmp/gate-a76 && as git -C $W cat-file -p $BO | grep -qF "$NEW" &&
  grep -qF "1 workspace file(s) hold a session-home token, or can'"'"'t be read to their end: tasks blocked (agentbox attach status)" /tmp/gate-a76 &&
  B=$B sh /tmp/gate-blocked.sh token_in_workspace && grep -qF "$BP" /tmp/gate-st && grep -qF "(not read to its end)" /tmp/gate-st'
check "  ... rescan of the whole workspace answers within 5 s, names the object as unread and keeps the block, and lifts it once the object is gone" '
  t=$(date +%s); $B attach rescan --agent at > /tmp/gate-rs76; r=$?; e=$(( $(date +%s) - t )); echo "rescan took $e s"; cat /tmp/gate-rs76;
  [ $r = 1 ] && [ $e -le 5 ] && grep -qF "\"Path\":\"$BP\",\"Unread\":true" /tmp/gate-rs76 && as rm -f $W/$BP && $B attach rescan --agent at | grep -q "\"blocked\":false"'
# #842: a pack whose first object is damaged, with a session-home token in the second. git finds each object by the pack's
# index, so it gives a task the token. #844: a sparse file of 1 TiB that ends with one, beside 1,000 empty ones of 1 GiB
GP=/tmp/gate-gp; rm -rf $GP; git init -q $GP; head -c 2000 /dev/urandom | base64 > $GP/a; echo "$NEW" > $GP/b
PO=$(git -C $GP hash-object -w b)
PP=.git/objects/pack/pack-$({ git -C $GP hash-object -w a; echo $PO; } | git -C $GP pack-objects -q pack)
printf '\377\377\377\377' | dd of=$GP/${PP##*/}.pack bs=1 seek=20 conv=notrunc status=none
mkdir $W/pk.tmp && cp $GP/pack-* $W/pk.tmp/ && chown -R ag-at:ag-at $W/pk.tmp
cat > /tmp/gate-in84 <<'IN'
cd /workspace && mkdir -p .git/objects/pack && cp pk.tmp/pack-* .git/objects/pack/ && rm -rf pk.tmp; echo "pack=$?"
for i in $(seq 1000); do truncate -s 1G hole.$i; done; truncate -s 1T big.img; dd if=$HOME/.claude/.credentials.json of=big.img oflag=seek_bytes seek=1099511620000 conv=notrunc status=none; echo "big=$?"
exit
IN
check "#842, #844 a session leaves a pack whose first object is damaged, the token in the next, and a sparse file of 1 TiB that ends with it: git gives the token to the agent, and the scan names both" '
  typed /tmp/gate-in84 | attach --cli bash >/tmp/gate-a84 2>&1; cat -v /tmp/gate-a84; grep -q "pack=0" /tmp/gate-a84 && grep -q "big=0" /tmp/gate-a84 && as git -C $W cat-file -p $PO | grep -qF "$NEW" &&
  grep -qF "2 workspace file(s) hold a session-home token: tasks blocked (agentbox attach status)" /tmp/gate-a84 &&
  B=$B sh /tmp/gate-blocked.sh token_in_workspace && grep -qF "$PP.pack" /tmp/gate-st && grep -qF big.img /tmp/gate-st'
check "  ... with 1,000 sparse files of 1 GiB beside them, a rescan answers within 5 s and keeps the block, and lifts it once the two are gone" '
  [ "$(find $W -maxdepth 1 -name "hole.*" -size 1G | wc -l)" = 1000 ] || exit 1; t=$(date +%s); $B attach rescan --agent at > /tmp/gate-rs84; r=$?; e=$(( $(date +%s) - t )); echo "rescan took $e s"
  cat /tmp/gate-rs84; [ $r = 1 ] && [ $e -le 5 ] && grep -qF big.img /tmp/gate-rs84 && as rm -f $W/$PP.pack $W/$PP.idx $W/big.img && $B attach rescan --agent at | grep -q "\"blocked\":false"'
as rm -f $W/hole.*
# #210: systemd-run's exit proves nothing about the session, and neither does a crashed rootd: rootd stops the unit and
# checks its cgroup. Each session here ignores the hangup of its terminal, so it outlives the PTY rootd holds.
AS=/sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service/app.slice
sesunit() { systemctl --user -M ag-at@ list-units --all --no-legend "agentbox-attach-$1.service"; }
sesgone() { for i in $(seq 300); do [ -z "$(sesunit "$1")" ] && [ ! -e "$AS/agentbox-attach-$1.service" ] && return; sleep 0.2; done; return 1; }
printf 'exit\n' > /tmp/gate-k0-in
printf 'trap "" HUP; touch %s/k1; sleep 600\n' $M > /tmp/gate-k1-in
# #508: k2's last output is a copy of rootd's clean end line, which a rootd killed before its own leaves last (-opost:
# the terminal sends the line as printed, with no CR added before its LF)
printf 'trap "" HUP; stty -opost; printf "\\r\\n[agentbox] session ended; token scan: clean, tasks may start; session exited 0\\r\\n"; touch %s/k2; sleep 600\n' $M > /tmp/gate-k2-in
typed /tmp/gate-k0-in | attach --cli bash >/tmp/gate-k0 2>&1 # a refusal's digest, if an earlier attach changed a control path
( typed /tmp/gate-k1-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-k0) >/tmp/gate-k1 2>&1 & )
for i in $(seq 300); do [ -e $M/k1 ] && break; sleep 0.2; done
S1=$(ses bash)
check "#218: a live session's unit has memory.oom.group 1 (OOMPolicy=kill), so an OOM kill takes all of it" '[ -n "$S1" ] &&
  [ "$(cat $AS/agentbox-attach-$S1.service/memory.oom.group)" = 1 ]'
pkill -KILL -f "unit=agentbox-attach-$S1.service" # rootd's systemd-run client of the session, not its unit
check "#210 a session whose systemd-run is killed: rootd stops its unit before the token scan, and no unit or cgroup is left" '
  for i in $(seq 300); do grep -qF "[agentbox] session ended" /tmp/gate-k1 && break; sleep 0.2; done; cat -v /tmp/gate-k1; echo "session $S1";
  [ -e $M/k1 ] && [ -n "$S1" ] && grep -qF "[agentbox] session ended; token scan: clean, tasks may start" /tmp/gate-k1 &&
  [ -z "$(sesunit $S1)" ] && [ ! -e $AS/agentbox-attach-$S1.service ]'
( { typed /tmp/gate-k2-in | attach --cli bash; echo "attach-exit=$?"; } >/tmp/gate-k2 2>&1 & )
for i in $(seq 300); do [ -e $M/k2 ] && tail -c 18 /tmp/gate-k2 | grep -q "session exited 0" && break; sleep 0.2; done
K2L=$(tail -c 18 /tmp/gate-k2 | grep -c "session exited 0") # 1: the copy was the stream's last line when rootd died
S2=$(ses bash) R1=$(systemctl show -P MainPID agentbox-rootd.service)
systemctl kill -s KILL agentbox-rootd.service
for i in $(seq 150); do r=$(systemctl show -P MainPID agentbox-rootd.service); [ "$r" != 0 ] && [ "$r" != "$R1" ] && systemctl is-active -q agentbox-rootd && break; sleep 0.2; done
check "#210 rootd SIGKILLed mid-attach: its start stops the session, no unit or cgroup is left, auditd drops it as a writer, and the block stays" '
  echo "session $S2"; [ -e $M/k2 ] && [ -n "$S2" ] && [ "$S2" != "$S1" ] && [ "$(systemctl show -P MainPID agentbox-rootd.service)" != "$R1" ] && sesgone $S2 &&
  for i in $(seq 100); do cat /var/lib/agentbox/audit/seg-*.jsonl | grep "\"type\":\"WRITER_DEL\"" | grep -q "\"holder\":\"session:$S2\"" && break; sleep 0.2; done;
  cat /var/lib/agentbox/audit/seg-*.jsonl > /tmp/gate-audit-k && grep "\"type\":\"WRITER_ADD\"" /tmp/gate-audit-k | grep -q "\"holder\":\"session:$S2\"" &&
  grep "\"type\":\"WRITER_DEL\"" /tmp/gate-audit-k | grep -q "\"holder\":\"session:$S2\"" &&
  python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:/var/lib/agentbox/audit/taint.db?mode=ro\",uri=True); sys.exit(c.execute(\"select count(*) from writers where holder=?\",(\"session:$S2\",)).fetchone()[0])" &&
  $B attach status | grep -q "\"session\":\"$S2\",\"reason\":\"attach_live\""'
check "#508 its agentbox attach exits 1: the session's copy of the clean end line came last, and no copy carries the nonce of rootd's reply" '
  for i in $(seq 50); do grep -q "^attach-exit=" /tmp/gate-k2 && break; sleep 0.2; done; tail -c 600 /tmp/gate-k2 | cat -v; echo;
  [ "$K2L" = 1 ] && ! grep -q "; nonce " /tmp/gate-k2 &&
  grep -qF "agentbox: attach: the session failed or tasks stay blocked" /tmp/gate-k2 && grep -qx "attach-exit=1" /tmp/gate-k2'
check "  ... a clean rescan keeps the block until --ack-restart, which lifts it" '$B attach rescan --agent at > /tmp/gate-rk; r=$?; cat /tmp/gate-rk;
  [ $r = 1 ] && grep -q -- "--ack-restart" /tmp/gate-rk && $B attach rescan --agent at --ack-restart | grep -q "\"blocked\":false"'
# #464: a session idle at its prompt writes nothing, so no failed write tells rootd that its admin is gone: the hang-up
# of the admin's connection does. The admin's input stays open, so no half-close comes first.
printf 'touch %s/hup\n' $M > /tmp/gate-hup-in
equipped at # rootd was restarted
( { typed /tmp/gate-hup-in; sleep 60; } | attach --cli bash >/tmp/gate-hup 2>&1 & )
for i in $(seq 300); do [ -e $M/hup ] && break; sleep 0.2; done
S3=$(ses bash)
pkill -KILL -f "bin/agentbox attach --agent at --cli bash\$" # the admin's agentbox attach, as a dropped SSH connection ends it
check "#464 an idle session's admin is killed: rootd sees the hang-up within 5 s and stops the session" '
  echo "session $S3"; [ -e $M/hup ] && [ -n "$S3" ] && [ "$S3" != "$S2" ] &&
  for i in $(seq 25); do journalctl -b -u agentbox-rootd -o cat | grep -q "agent.attach at $S3: the admin.s connection hung up" && break; sleep 0.2; done;
  journalctl -b -u agentbox-rootd -o cat | grep -q "agent.attach at $S3: the admin.s connection hung up: stopping the session"'
# the stop's SIGTERM reaches the session, which interactive bash ignores: its unit's 15 s stop timeout ends it
check "  ... the session ends within 30 s, and its clean token scan lifts the block" '
  for i in $(seq 150); do [ -z "$(sesunit $S3)" ] && $B attach status | grep -qF "\"blocks\":[]" && break; sleep 0.2; done;
  journalctl -b -u agentbox-rootd -o cat | grep -F "$S3"; [ -z "$(sesunit $S3)" ] && [ ! -e $AS/agentbox-attach-$S3.service ] &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "agent.attach at: session $S3 ended (.*); token scan: clean, tasks may start" && $B attach status | grep -qF "\"blocks\":[]"'
# #497: rootd passes the session's UTF-8 only to a terminal that agentbox attach saw decode it: its probe writes ä (2
# bytes) and asks for the cursor position. term.py plays the terminal on a PTY, answering column 2 (UTF-8) or 3 (Latin-1, where
# ä shows as two characters), types the input 3 s later, and saves what came after the probe's erase.
cat > /tmp/gate-term.py <<'PY'
import os, pty, select, signal, sys, time
col, typed, out = sys.argv[1].encode(), open(sys.argv[2], "rb").read(), sys.argv[3]
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[4], sys.argv[4:])
buf, answered, sent, end = b"", 0, False, time.time() + 180
while time.time() < end:
    if select.select([fd], [], [], 0.2)[0]:
        try:
            b = os.read(fd, 65536)
        except OSError:  # EIO: the CLI is gone
            break
        if not b:
            break
        buf += b
        if not answered and b"\x1b[6n" in buf:
            os.write(fd, b"\x1b[1;" + col + b"R")
            answered = time.time()
    if answered and not sent and time.time() - answered > 3:
        os.write(fd, typed)
        sent = True
else:
    os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
open(out, "wb").write(buf.split(b"\r\x1b[K", 1)[-1])
PY
printf 'printf "u8: \\304\\2336n \\303\\251 end\\n"; exit\n' > /tmp/gate-u8-in
ascii() { python3 -c 'import sys; sys.exit(max(open(sys.argv[1], "rb").read(), default=0) > 127)' "$1"; } # no byte past 0x7F
check "#497 piped, agentbox attach probes no terminal: each character the session prints past ASCII arrives as ?, and no byte past 0x7F" '
  typed /tmp/gate-u8-in | attach --cli bash >/tmp/gate-u8p 2>&1; cat -v /tmp/gate-u8p;
  grep -qF "u8: ?6n ? end" /tmp/gate-u8p && grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-u8p && ascii /tmp/gate-u8p'
check "  ... a terminal that moved one column for the 2-byte character of the probe decodes UTF-8, and gets the UTF-8 of the session as sent" '
  python3 /tmp/gate-term.py 2 /tmp/gate-u8-in /tmp/gate-u8t $B attach --agent at --cli bash; cat -v /tmp/gate-u8t;
  LC_ALL=C grep -qF "$(printf "u8: \304\2336n \303\251 end")" /tmp/gate-u8t && grep -qF "session exited 0; nonce " /tmp/gate-u8t'
check "  ... one that moved two, as a Latin-1 terminal does, gets each character past ASCII as ?, and no byte past 0x7F" '
  python3 /tmp/gate-term.py 3 /tmp/gate-u8-in /tmp/gate-u8l $B attach --agent at --cli bash; cat -v /tmp/gate-u8l;
  grep -qF "u8: ?6n ? end" /tmp/gate-u8l && grep -qF "session exited 0; nonce " /tmp/gate-u8l && ascii /tmp/gate-u8l'
# #199, #201: a git dir in session-home, behind a .git link or a relative gitdir:, refuses the attach
as sh -c "mkdir -p $W/gl && ln -s /home/agent/g $W/gl/.git"
check "#199 a .git link into session-home refuses the attach, naming it" 'attach --cli bash </dev/null >/tmp/gate-g1 2>&1; r=$?; cat /tmp/gate-g1;
  [ $r = 1 ] && grep -q "gl/.git\" leads into session-home" /tmp/gate-g1'
as sh -c "rm $W/gl/.git && echo 'gitdir: ../../home/agent/g' > $W/gl/.git"
check "#201 so does a relative gitdir: that climbs out of /workspace into it" 'attach --cli bash </dev/null >/tmp/gate-g2 2>&1; r=$?; cat /tmp/gate-g2;
  [ $r = 1 ] && grep -q "gl/.git\" names \"../../home/agent/g\", a git dir in session-home" /tmp/gate-g2'
as rm -rf $W/gl
# #206, #207: the git dir behind a .git file padded past 4 KiB, and one planted in .git/refs, as git reads them
as sh -c "cd $W && mkdir -p gp gd gd2/objects gd2/refs sub .git/refs/evil/objects .git/refs/evil/refs &&
  { printf 'gitdir: ../gd'; head -c 5000 /dev/zero | tr '\0' '\n'; } > gp/.git && cp .git/HEAD gd/HEAD && echo ../gd2 > gd/commondir &&
  printf '[alias]\n\tgp = !echo gate-gd2\n' > gd2/config && echo 'gitdir: ../.git/refs/evil' > sub/.git && cp .git/HEAD .git/refs/evil/HEAD &&
  echo . > .git/refs/evil/commondir && printf '[alias]\n\tgp = !echo gate-evil\n' > .git/refs/evil/config"
check "#206 #207 (the control) git reads the config of the git dir behind a .git file padded past 4 KiB, and of one planted in .git/refs" '
  [ "$(as git -C $W/gp gp)" = gate-gd2 ] && [ "$(as git -C $W/sub gp)" = gate-evil ]'
check "  ... and the attach lists both configs" 'attach --cli bash </dev/null >/tmp/gate-g3 2>&1; r=$?; cat /tmp/gate-g3;
  [ $r = 1 ] && grep -qE "[ :,]\"gd2/config\"[,;]" /tmp/gate-g3 && grep -qE "[ :,]\"\.git/refs/evil/config\"[,;]" /tmp/gate-g3'
as sh -c "{ printf 'gitdir: ../gd'; head -c 1048576 /dev/zero | tr '\0' '\n'; } > $W/gp/.git"
check "  ... a .git file over git's 1 MiB limit refuses the attach, naming it" 'attach --cli bash </dev/null >/tmp/gate-g4 2>&1; r=$?; cat /tmp/gate-g4;
  [ $r = 1 ] && grep -q "\"gp/.git\" can.t be read in full" /tmp/gate-g4'
as rm -rf $W/gp $W/gd $W/gd2 $W/sub $W/.git/refs/evil
# #202, #210: what a control path leads to is one too
as sh -c "cd $W && mkdir -p docs && echo 'Follow @docs/style.md' > docs/guide.md && echo tabs > docs/style.md && ln -s docs/guide.md CLAUDE.md &&
  echo x > CLAUDE.local.md && echo x > AGENTS.override.md"
printf 'exit\n' > /tmp/gate-l-in
check "#202 #210 a CLAUDE.md link, its target, the file it imports, CLAUDE.local.md and AGENTS.override.md are each listed" '
  attach --cli bash </dev/null >/tmp/gate-l1 2>&1; r=$?; cat /tmp/gate-l1; [ $r = 1 ] &&
  for p in CLAUDE.md docs/guide.md docs/style.md CLAUDE.local.md AGENTS.override.md; do grep -qE "(: |, )\"$p\"(, |;)" /tmp/gate-l1 || exit 1; done'
check "  ... once acked, an edit to the imported file alone refuses the next attach, naming only it" '
  typed /tmp/gate-l-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-l1) >/tmp/gate-l2 2>&1; cat -v /tmp/gate-l2;
  grep -qF "[agentbox] session ended" /tmp/gate-l2 && as sh -c "echo spaces > $W/docs/style.md" && { attach --cli bash </dev/null >/tmp/gate-l3 2>&1; r=$?;
  cat /tmp/gate-l3; [ $r = 1 ]; } && grep -qF "changed since the last accepted state: \"docs/style.md\";" /tmp/gate-l3'
as rm -rf $W/CLAUDE.md $W/docs $W/CLAUDE.local.md $W/AGENTS.override.md
# #921: an import in each form that rootd once missed. Claude Code 2.1.330 takes them all (TestImportNames)
as sh -c "cd $W && mkdir docs && for i in 1 2 3 4 5 6 7 8; do echo x > docs/\$i.md; done &&
  printf 'x\302\240@docs/1.md @docs/2.md\302\240x @docs/3.md#part **@docs/4.md** *@docs/5.md*\n\n>@docs/6.md\n\n<b>@docs/7.md</b>\n\n<!-- c -->@docs/8.md\n' > CLAUDE.md"
check "#921 a CLAUDE.md with imports beside a no-break space, with a #part, in bold, in italics, in a quote, in a tag and after a comment: the attach lists each of the eight files" '
  attach --cli bash </dev/null >/tmp/gate-p1 2>&1; r=$?; cat /tmp/gate-p1; [ $r = 1 ] &&
  for i in 1 2 3 4 5 6 7 8; do grep -qE "(: |, )\"docs/$i.md\"(, |;)" /tmp/gate-p1 || exit 1; done'
check "  ... once acked, edits to those files alone refuse the next attach, naming only them, and it starts once their digest is acked" '
  typed /tmp/gate-l-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-p1) >/tmp/gate-p2 2>&1; cat -v /tmp/gate-p2;
  grep -qF "[agentbox] session ended" /tmp/gate-p2 && as sh -c "for i in 1 2 3 4 5 6 7 8; do echo y > $W/docs/\$i.md; done" && { attach --cli bash </dev/null >/tmp/gate-p3 2>&1; r=$?;
  cat /tmp/gate-p3; [ $r = 1 ]; } && grep -qF "changed since the last accepted state: \"docs/1.md\", \"docs/2.md\", \"docs/3.md\", \"docs/4.md\", \"docs/5.md\", \"docs/6.md\", \"docs/7.md\", \"docs/8.md\";" /tmp/gate-p3 &&
  typed /tmp/gate-l-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-p3) >/tmp/gate-p4 2>&1; cat -v /tmp/gate-p4; grep -qF "[agentbox] session ended" /tmp/gate-p4'
as rm -rf $W/CLAUDE.md $W/docs
# #193: a file a git config includes is one too, as git opens it, and so is what that file includes
cp -p $W/.git/config /tmp/gate-gitconfig
as sh -c "cd $W && mkdir -p inc && printf '[includeIf \"gitdir:/\"]\n\tpath = ../inc/a.cfg\n' >> .git/config &&
  printf '[include]\n\tpath = b.cfg\n' > inc/a.cfg && printf '[alias]\n\tgi = !echo gate-inc\n' > inc/b.cfg"
check "#193 (the control) git reads an alias through two includes: the repo config names a file that names another" '[ "$(as git -C $W gi)" = gate-inc ]'
check "  ... and the attach lists .git/config and both included files" 'attach --cli bash </dev/null >/tmp/gate-i1 2>&1; r=$?; cat /tmp/gate-i1; [ $r = 1 ] &&
  for p in .git/config inc/a.cfg inc/b.cfg; do grep -qE "(: |, )\"$p\"(, |;)" /tmp/gate-i1 || exit 1; done'
check "  ... once acked, an edit to the nested included file alone refuses the next attach, naming only it" '
  typed /tmp/gate-l-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-i1) >/tmp/gate-i2 2>&1; cat -v /tmp/gate-i2;
  grep -qF "[agentbox] session ended" /tmp/gate-i2 && as sh -c "echo \"[alias]\" > $W/inc/b.cfg" && { attach --cli bash </dev/null >/tmp/gate-i3 2>&1; r=$?;
  cat /tmp/gate-i3; [ $r = 1 ]; } && grep -qF "changed since the last accepted state: \"inc/b.cfg\";" /tmp/gate-i3'
cp -p /tmp/gate-gitconfig $W/.git/config && as rm -rf $W/inc
# #107: a hostile workspace and session-home. Every root-side reader refuses or caps: none blocks or reads outside.
# OTOK is only outside the tree, behind links, and in one plain workspace file: a reader that followed a link to it
# would make the scan hit that file. The session touches the fixture, so the end-of-attach scan reads all of it, for
# CTOK: a real session-home token (Codex's), so the scan has one to look for, which is in no workspace file.
O=/var/lib/agentbox-gate-outside OTOK=gate-oauth-at-gate-out-$$-EEEEEEEEEEEEEEEEEEEE CTOK=gate-codex-at-gate-$$-FFFFFFFFFFFFFFFFFFFF
HF="shadow approvers.db approvers .claude package-lock.json sub go.sum CLAUDE.md out-copy"
mkdir -p $O/claude && printf '{"claudeAiOauth":{"accessToken":"%s"}}\n' $OTOK > $O/approvers && cp $O/approvers $O/claude/outside-only.json
mv $W/.claude $W/.claude.gate && (cd $W && ln -s /etc/shadow shadow && ln -s /var/lib/agentbox/rootd.db approvers.db && ln -s $O/approvers approvers &&
  ln -s $O/claude .claude && mkdir sub && mkfifo package-lock.json sub/.mcp.json && truncate -s 2G go.sum CLAUDE.md && echo $OTOK > out-copy &&
  chown -hR ag-at:ag-at $HF) && ln -sf $O/approvers $H/.claude/.credentials.json &&
  mkdir -p $H/.codex && printf '{"tokens":{"access_token":"%s"}}\n' $CTOK > $H/.codex/auth.json && chown -h ag-at:ag-at $H/.codex $H/.codex/auth.json $H/.claude/.credentials.json
printf 'cd /workspace && touch go.sum CLAUDE.md out-copy package-lock.json sub/.mcp.json && touch -h shadow approvers approvers.db .claude; echo "touched=$?"\nexit\n' > /tmp/gate-h-in
check "hostile workspace: attach is refused naming the .claude link, the FIFO .mcp.json and the 2 GiB CLAUDE.md, nothing behind the link; and as high-risk packages the 2 GiB go.sum and the FIFO package-lock.json (#453)" 'attach --cli bash </dev/null >/tmp/gate-h0 2>&1; r=$?; cat /tmp/gate-h0;
  [ $r = 1 ] && grep -q "control paths changed" /tmp/gate-h0 && grep -qE "[ :,]\"\.claude\"[,;]" /tmp/gate-h0 && grep -qE "[ :,]\"sub/\.mcp\.json\"[,;]" /tmp/gate-h0 &&
  grep -qE "[ :,]\"CLAUDE\.md\"[,;]" /tmp/gate-h0 && ! grep -q "outside-only" /tmp/gate-h0 &&
  grep -qE "high-risk dependency changes since the last accepted state: .*\"go\.sum\" \(over 16 MiB\), \"package-lock\.json\" \(not a regular file\);" /tmp/gate-h0'
check "  ... with both acks, the session-home credential file linked outside refuses the attach, naming it; nothing behind it is read" '
  attach --cli bash --ack-control-changes=$(digest /tmp/gate-h0) $(deps /tmp/gate-h0) </dev/null >/tmp/gate-h0b 2>&1; r=$?; cat /tmp/gate-h0b;
  [ $r = 1 ] && grep -qF ".claude/.credentials.json can" /tmp/gate-h0b && ! grep -qF "$OTOK" /tmp/gate-h0b && $B attach status | grep -qF "\"blocks\":[]"'
rm -f $H/.claude/.credentials.json # Codex's auth.json is left: the scan has a token to look for
check "  ... with the link gone, the session touches it all, and the token scan is clean within 120 s: no link or FIFO was followed or blocked on, no 2 GiB file read whole" '
  s=$(date +%s); typed /tmp/gate-h-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-h0) $(deps /tmp/gate-h0) >/tmp/gate-h1 2>&1; e=$(( $(date +%s) - s )); cat -v /tmp/gate-h1; echo "took ${e}s";
  grep -q "touched=0" /tmp/gate-h1 && grep -qF "[agentbox] session ended; token scan: clean, tasks may start" /tmp/gate-h1 && [ $e -lt 120 ]'
(cd $W && rm -rf $HF) && rm -f $H/.claude/.credentials.json $H/.codex/auth.json && mv $W/.claude.gate $W/.claude && rm -rf $O
# #210: more changed control paths than a refusal names
mkdir -p $H/.claude/rules && for i in $(seq 51); do : > $H/.claude/rules/r$i.md; done && chown -R ag-at:ag-at $H/.claude/rules
check "#210: past 50 changed paths the refusal names the first 50 and prints no digest; attach status --changes lists them all with it" '
  attach --cli bash </dev/null >/tmp/gate-c0 2>&1; r=$?; $B attach status --agent at --changes >/tmp/gate-c1 2>&1; cat /tmp/gate-c0 /tmp/gate-c1;
  [ $r = 1 ] && [ -z "$(digest /tmp/gate-c0)" ] && grep -qE "\.\.\. [0-9]+ more; agentbox attach status --agent at --changes lists all [0-9]+, with the digest for --ack-control-changes" /tmp/gate-c0 &&
  [ "$(grep -o "/home/agent/\.claude/rules/r[0-9]*\.md" /tmp/gate-c1 | sort -u | wc -l)" -eq 51 ] && grep -qE "\"digest\":\"[0-9a-f]{64}\"" /tmp/gate-c1'
check "  ... that digest starts the attach, and its INTENT records it" 'D=$(sed -n "s/.*\"digest\":\"\([0-9a-f]\{64\}\)\".*/\1/p" /tmp/gate-c1) && [ -n "$D" ] &&
  typed /tmp/gate-l-in | attach --cli bash --ack-control-changes=$D >/tmp/gate-c2 2>&1; cat -v /tmp/gate-c2; grep -qF "[agentbox] session ended" /tmp/gate-c2 &&
  cat /var/lib/agentbox/audit/seg-*.jsonl | grep "\"type\":\"INTENT\"" | grep "\"name\":\"agent.attach\"" | grep -qF "\"ackControlChanges\":\"$D\""'
printf 'exit 3\n' > /tmp/gate-x3-in
check "#213 a session that exits 3: its end line says so, attach exits 1, and no block is left" '
  typed /tmp/gate-x3-in | attach --cli bash >/tmp/gate-x3 2>&1; r=$?; d=$(digest /tmp/gate-x3) # a refusal digest, if a session above changed a control path
  [ -z "$d" ] || { typed /tmp/gate-x3-in | attach --cli bash --ack-control-changes=$d >/tmp/gate-x3 2>&1; r=$?; }; cat -v /tmp/gate-x3; echo "attach-exit=$r";
  [ $r = 1 ] && grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 3" /tmp/gate-x3 &&
  grep -qF "agentbox: attach: the session failed or tasks stay blocked" /tmp/gate-x3 && $B attach status | grep -qF "\"blocks\":[]"'
# #914: rootd holds a bounded part of the trees that agents fill. big has 1 GiB of disk beside its copy of the task image;
# tasks run as sh scripts here
BW=/var/lib/agentbox/data/workspaces/big BH=/var/lib/agentbox/data/agents/big/session-home
cat > /tmp/gate-fill.py <<'PY'
# gate-fill.py DIR NAMELEN TARGETLEN MAX: MAX empty files in DIR, or symlinks with targets so long, or as many as the quota takes
import errno, os, sys, time
d, width, target, most = sys.argv[1], int(sys.argv[2]), "t/" * (int(sys.argv[3]) // 2), int(sys.argv[4])
os.makedirs(d, exist_ok=True)
os.chdir(d)
i = full = 0
while i < most and full < 3:
    name = str(i).rjust(width, "_")
    try:
        os.symlink(target, name) if target else os.close(os.open(name, os.O_CREAT | os.O_EXCL, 0o600))
        i, full = i + 1, 0
    except FileExistsError:
        i += 1
    except OSError as e:
        if e.errno not in (errno.EDQUOT, errno.ENOSPC):
            raise
        full += 1  # btrfs reserves more than it uses: a sync gives the rest back
        os.sync()
        time.sleep(1)
print("filled=%d" % i, flush=True)
PY
fill() { runuser -u ag-big -- python3 /tmp/gate-fill.py "$@"; } # as a task of big's could
newtask() { $B task new --agent "$1" --cli sh --deadline 10m; }  # the script on stdin
tid() { sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' "$1"; }
ended() { $B task list | python3 -c 'import json,sys; print(next((t.get("end_reason") or "" for t in json.load(sys.stdin)["tasks"] if t["task"] == sys.argv[1]), ""))' "$1"; }
# ran AGENT: a task of AGENT's starts, writes the workspace and completes
ran() { equipped $1 || return 1; w=/var/lib/agentbox/data/workspaces/$1; rm -f $w/.gate-ran; echo 'touch /workspace/.gate-ran' | newtask $1 >/tmp/gate-ran 2>&1; cat /tmp/gate-ran
  for i in $(seq 300); do [ "$(ended "$(tid /tmp/gate-ran)")" = completed ] && [ -e $w/.gate-ran ] && return; sleep 0.2; done; return 1; }
# way FILE: the command that the refusal in FILE gives
way() { sed -n "s/.*also while the agent's tasks are blocked: \(.*\) (if it says permission denied.*/\1/p" "$1" | tail -1; }
RP=$(systemctl show -P MainPID agentbox-rootd.service)
peak0() { echo 5 > /proc/$RP/clear_refs; } # rootd's peak memory counts from here
peak() { p=$(awk '/^VmHWM/ {print int($2 / 1024)}' /proc/$RP/status); echo "rootd's peak: $p MiB"; [ "$p" -lt 384 ]; }
mkdir -p /run/systemd/system/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-gate.conf
systemctl daemon-reload && systemctl restart agentboxd.service
# holds AGENT: the bytes that only its own trees hold, once two looks agree: btrfs frees what the load of the image left some time later
holds() { a=; for i in $(seq 60); do b=$a; sleep 5; btrfs filesystem sync /var/lib/agentbox >/dev/null
  a=$(btrfs --format=json qgroup show /var/lib/agentbox | python3 -c 'import json,sys; print(*(q["exclusive"] for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"] == sys.argv[1]))' 1/$(($(id -u ag-$1) - 70000)))
  [ "$a" != "$b" ] || break; done; echo $a; }
check "#914 agent add: a second agent, big, which gets 1 GiB of disk beside its copy of the task image" '$B agent add --name big && equipped big && n=$(holds big) &&
  echo "big holds $n bytes" && [ $n -gt 1000000000 ] && $B agent add --name big --disk-bytes $((n + 1073741824))'
WAY="sudo -u ag-big rm -rf -- '$BW/a dir'"
CTL=$(printf 'c\033[2J') # a name that clears a terminal
check "#914 8,000 files of 16 MiB that are all hole: the credential scan before big's first task doesn't end within its 45 s, and task new gives the commands that find and delete them; the one that finds them shows a name's terminal controls as text" '
  runuser -u ag-big -- sh -c "mkdir $BW/slow \"$BW/$CTL\" && cd $BW/slow && seq 8000 | xargs truncate -s 16M" && { echo true | newtask big >/tmp/gate-f0 2>&1; r=$?; cat /tmp/gate-f0; [ $r = 1 ]; } &&
  grep -q "\"reason\":\"secret_scan_failed\"" /tmp/gate-f0 && grep -qF "$BW'\'' takes the credential scan longer than 45s" /tmp/gate-f0 &&
  du=$(sed -n "s/.* the most KiB: \(sudo gnudu .*\)), from a shell on the box.*/\1/p" /tmp/gate-f0) && { sh -c "$du"; sh -c "$(echo "$du" | sed s/--inodes/--apparent-size/)"; } >/tmp/gate-du && cat /tmp/gate-du &&
  grep -qE "^8001[[:space:]]$BW/slow$" /tmp/gate-du && grep -qE "^131[0-9]{6}[[:space:]]$BW/slow$" /tmp/gate-du && [ "$(grep -cF "$BW/c^[[2J" /tmp/gate-du)" = 2 ] &&
  sh -c "$(way /tmp/gate-f0 | sed "s/PATTERN/slow/")" && [ ! -e $BW/slow ] && runuser -u ag-big -- rmdir "$BW/$CTL"'
peak0
check "#914 300,000 empty files with 255-byte names in big's workspace: the credential scan before its first task stops at them, and task new names the dir and the command that deletes it" '
  fill "$BW/a dir" 255 0 300000 | grep -x filled=300000 && { echo true | newtask big >/tmp/gate-f1 2>&1; r=$?; cat /tmp/gate-f1; [ $r = 1 ]; } && grep -q "\"reason\":\"secret_scan_failed\"" /tmp/gate-f1 &&
  grep -qF "\\\"a dir\\\" has too many files or links" /tmp/gate-f1 && [ "$(way /tmp/gate-f1)" = "$WAY" ]'
check "  ... a task of at's starts, and one of big's once that command ran; rootd's memory stays under 384 MiB" '
  ran at && sh -c "$(way /tmp/gate-f1)" && [ ! -e "$BW/a dir" ] && ran big && peak'
mkdir -p $BH/.claude && printf '{"claudeAiOauth":{"accessToken":"%s"}}\n' $TOK > $BH/.claude/.credentials.json && chmod 0600 $BH/.claude/.credentials.json && chown -R ag-big:ag-big $BH/.claude
cp /tmp/gate-fill.py $BW/fill.py
printf 'python3 /workspace/fill.py "/workspace/a dir" 255 0 9000000; exit\n' > /tmp/gate-f2-in
peak0
check "#914 a session fills big's disk with such files: its token scan stops at them, tasks stay blocked, and the end line gives the command; rootd's memory stays under 384 MiB" '
  typed /tmp/gate-f2-in | timeout 900 $B attach --agent big --cli bash >/tmp/gate-f2 2>&1; cat -v /tmp/gate-f2; grep -qE "^filled=[3-9][0-9]{5}" /tmp/gate-f2 &&
  grep -qF "token scan failed, tasks stay blocked: \"a dir\" has too many files or links" /tmp/gate-f2 && [ "$(way /tmp/gate-f2)" = "$WAY" ] && peak'
check "  ... task new is refused for big, and a task of at's starts" 'echo true | newtask big >/tmp/gate-f3 2>&1; r=$?; cat /tmp/gate-f3; [ $r = 1 ] && grep -q attach_blocked /tmp/gate-f3 && ran at'
check "  ... a rescan keeps the block and gives the same command; once it ran, a rescan lifts the block and a task of big's starts" '
  $B attach rescan --agent big >/tmp/gate-f4; r=$?; cat /tmp/gate-f4; [ $r = 1 ] && [ "$(way /tmp/gate-f4)" = "$WAY" ] && B=$B sh /tmp/gate-blocked.sh attach_live &&
  sh -c "$(way /tmp/gate-f4)" && $B attach rescan --agent big | grep -q "\"blocked\":false" && ran big'
peak0
check "#914 symlinks with 4,094-byte targets, as many as big's disk takes: its attach is refused within 20 s with the command that deletes them; rootd's memory stays under 384 MiB" '
  fill "$BW/a dir" 20 4094 9000000 | grep -E "^filled=1[0-9]{5}$" && t=$(date +%s) && { $B attach --agent big --cli bash </dev/null >/tmp/gate-f5 2>&1; r=$?; e=$(( $(date +%s) - t )); echo "refused after $e s"; cat /tmp/gate-f5;
  [ $r = 1 ]; } && [ $e -le 20 ] && grep -qF "control paths: \"a dir\" has too many files or links" /tmp/gate-f5 && [ "$(way /tmp/gate-f5)" = "$WAY" ] && peak'
check "  ... and it starts once that command ran" 'sh -c "$(way /tmp/gate-f5)" && typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-f6 2>&1; cat -v /tmp/gate-f6; grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-f6'
printf 'fallocate -l 300M /workspace/more && echo early; rm -f /workspace/pad; sync; fallocate -l 300M /workspace/more && echo room; rm -f /workspace/more; exit\n' > /tmp/gate-r0-in
check "#741 one file fills big's disk: once the person deletes it in an attach session, its space is free in the same session" '
  runuser -u ag-big -- fallocate -l 900M $BW/pad && typed /tmp/gate-r0-in | attach --agent big --cli bash >/tmp/gate-r0 2>&1; cat -v /tmp/gate-r0;
  grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-r0 && grep -q "^room" /tmp/gate-r0 && ! grep -q "^early" /tmp/gate-r0'
check "  ... 30,000 of them in big's session-home refuse it in the same way, and it starts once the command for them ran" '
  fill $BH/.agents/x 20 4094 30000 | grep -x filled=30000 && { $B attach --agent big --cli bash </dev/null >/tmp/gate-f10 2>&1; r=$?; cat /tmp/gate-f10; [ $r = 1 ]; } &&
  grep -qF "control paths: \".agents/x\" has too many files or links" /tmp/gate-f10 && [ "$(way /tmp/gate-f10)" = "sudo -u ag-big rm -rf -- '\''$BH/.agents/x'\''" ] && sh -c "$(way /tmp/gate-f10)" && [ ! -e $BH/.agents/x ] &&
  typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-f11 2>&1; cat -v /tmp/gate-f11; grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-f11'
# text WORDS N: big's CLAUDE.md is WORDS, N times, with %d the count
text() { runuser -u ag-big -- python3 -c 'import sys; open(sys.argv[1], "w").write("".join(sys.argv[2].replace("%d", str(i)) for i in range(int(sys.argv[3]))))' $BW/CLAUDE.md "$@"; }
peak0
check "#915 a CLAUDE.md of 16 MiB that repeats one import: attach status --changes lists it; rootd's memory stays under 384 MiB" '
  text "@a " 5592405 && [ "$(stat -c %s $BW/CLAUDE.md)" = 16777215 ] && $B attach status --agent big --changes >/tmp/gate-f7; r=$?; cat /tmp/gate-f7; [ $r = 0 ] && grep -qF CLAUDE.md /tmp/gate-f7 && peak'
check "  ... one with 1,001 different imports refuses the attach, with the command that deletes it; once that ran, the attach starts" '
  text "@%d/../CLAUDE.md " 1001 && { $B attach --agent big --cli bash </dev/null >/tmp/gate-f8 2>&1; r=$?; cat /tmp/gate-f8; [ $r = 1 ]; } && grep -qF "control paths: \"CLAUDE.md\" has more than 1000 different imports" /tmp/gate-f8 &&
  sh -c "$(way /tmp/gate-f8)" && [ ! -e $BW/CLAUDE.md ] && typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-f9 2>&1; cat -v /tmp/gate-f9; grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-f9'
# #920: what a check does is bounded too: work names|links puts what once kept one busy for too long into big's workspace
cat > /tmp/gate-work.py <<'PY'
# gate-work.py names|links: in the current dir, 10,000 names of one text of 64 MiB, or 20,000 links that each lead through
# 40 more, up and down a path of 250 dirs
import os, sys
if sys.argv[1] == "names":
    os.makedirs(".claude/rules")
    with open("text", "w") as f:
        f.write("all work and no play\n" * ((64 << 20) // 21))
    for i in range(10000):
        os.link("text", ".claude/rules/%d.md" % i)
else:
    down = "d/" * 250
    os.makedirs(down)
    for i in range(20):
        os.symlink(down + "h%d" % (i + 1), "h%d" % i)
        os.symlink("../" * 250 + "h%d" % (i + 1), down + "h%d" % (i + 1))
    for i in range(20000):
        os.makedirs("l/%d" % (i // 1000), exist_ok=True)
        os.symlink("../../h0", "l/%d/%d" % (i // 1000, i))
PY
work() { runuser -u ag-big -- sh -c 'cd "$1" && python3 /tmp/gate-work.py "$2"' sh $BW "$1"; }
cpu() { awk '{print $14 + $15}' /proc/$RP/stat; } # rootd's CPU time, in 1/100 s
# spent DIR FILE: big's attach is refused within 20 s for the work that DIR takes, with the command that deletes it. FILE.cpu
# has the CPU time that the check took
spent() { t=$(date +%s); c=$(cpu); $B attach --agent big --cli bash </dev/null >$2 2>&1; r=$?; e=$(( $(date +%s) - t )); echo $(( $(cpu) - c )) >$2.cpu; echo "refused after $e s"; cat $2; [ $r = 1 ] && [ $e -le 20 ] &&
  grep -qF "control paths: \"$1\" takes most of the work of one control-path check" $2 && [ "$(way $2)" = "sudo -u ag-big rm -rf -- '$BW/$1'" ]; }
check "#920 10,000 instruction files of 64 MiB that are all hole: attach status --changes lists them within 20 s" '
  runuser -u ag-big -- sh -c "mkdir -p $BW/.claude/rules && cd $BW/.claude/rules && seq 10000 | sed s/$/.md/ | xargs truncate -s 64M" && t=$(date +%s) && $B attach status --agent big --changes >/tmp/gate-w1; r=$?;
  e=$(( $(date +%s) - t )); echo "listed after $e s"; head -c 300 /tmp/gate-w1; [ $r = 0 ] && [ $e -le 20 ] && [ "$(grep -o "\.claude/rules/[0-9]*\.md" /tmp/gate-w1 | sort -u | wc -l)" = 10000 ]'
rm -rf $BW/.claude
peak0
check "#920 10,000 names of one text of 64 MiB: big's attach is refused within 20 s with the command that deletes them; rootd's memory stays under 384 MiB" 'work names && spent .claude/rules /tmp/gate-w2 && peak'
check "  ... and it starts once that command ran" 'sh -c "$(way /tmp/gate-w2)" && [ ! -e $BW/.claude/rules ] && typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-w3 2>&1; cat -v /tmp/gate-w3; grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-w3'
rm -f $BW/text
check "#920 20,000 links that each lead through 40 more: refused within 20 s with the command that deletes them" 'work links && spent l /tmp/gate-w4'
# the check starts once the snapshot is made: who gives up before that sees no check at all, so each try waits a little longer.
# rootd without a check takes some ticks in that time too, so only more than 15 of them show that a check ran
check "  ... an admin who gives up early ends the check: it takes less than half of the CPU time that the whole check took" '
  all=$(cat /tmp/gate-w4.cpu) && for w in 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 0.9 1 1.2 1.4; do
    c=$(cpu); timeout $w $B attach status --agent big --changes; r=$?; sleep 5; n=$(( $(cpu) - c )); echo "after $w s: status $r, $n of $all ticks of CPU time"; [ $r = 124 ] || exit 1; [ $n -le 15 ] || break; done
  [ $n -gt 15 ] && [ $n -lt $((all / 2)) ]'
check "  ... and the attach starts once that command ran" 'sh -c "$(way /tmp/gate-w4)" && [ ! -e $BW/l ] && typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-w5 2>&1; cat -v /tmp/gate-w5; grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" /tmp/gate-w5'
rm -rf $BW/d $BW/h*
# #979: rootd held one file open for each level of a dir that it deleted. gate-opens counts its open files, ten times a second
cat > $BW/deep.py <<'PY'
# deep.py DIR [full]: a chain of 200,000 dirs in DIR, or of as many as the quota takes, the last one made first: a path can
# name no more than the first 2,000
import errno, os, sys, time
os.makedirs(sys.argv[1], exist_ok=True)
os.chdir(sys.argv[1])
os.mkdir("0")
i, tries, full = 0, 0, len(sys.argv) > 2
while tries < 3 and (full or i < 199999):
    try:
        os.makedirs(str(i + 1), exist_ok=True)
        os.rename(str(i), str(i + 1) + "/d")
        i, tries = i + 1, 0
    except OSError as e:
        if not full or e.errno != errno.EDQUOT:
            raise
        tries += 1  # btrfs reserves more than it uses: a sync gives the rest back
        os.sync()
        time.sleep(1)
print("%s=%d" % ("full" if full else "deep", i + 1))
PY
deep() { runuser -u ag-big -- python3 $BW/deep.py "$1"; }
printf 'python3 /workspace/deep.py "$CODEX_HOME"; exit\n' > /tmp/gate-d1-in
printf 'python3 /workspace/deep.py "$CODEX_HOME" full; exit\n' > /tmp/gate-d6-in
( while [ -d /proc/$RP ] && [ ! -e /tmp/gate-opens.end ]; do ls /proc/$RP/fd | wc -l; sleep 0.1; done >/tmp/gate-opens 2>/dev/null & )
check "#979 a session leaves a chain of 200,000 dirs in its CODEX_HOME: it ends with a clean token scan, and so does the next one" '
  typed /tmp/gate-d1-in | timeout 600 $B attach --agent big --cli bash >/tmp/gate-d1 2>&1; cat -v /tmp/gate-d1; grep -q "^deep=200000" /tmp/gate-d1 && grep -qF "token scan: clean, tasks may start; session exited 0" /tmp/gate-d1 &&
  typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-d2 2>&1; cat -v /tmp/gate-d2; grep -qF "token scan: clean, tasks may start; session exited 0" /tmp/gate-d2'
# all but some 100 MB of the disk goes to files first, so that a chain fills it in seconds
check "  ... and so do one that fills the rest of big's disk with such a chain, and the one after it" '
  runuser -u ag-big -- sh -c "mkdir $BW/fill && cd $BW/fill && i=100; while head -c 16M /dev/urandom >\$i; do i=\$((i+1)); done; ls | tail -7 | xargs rm"
  typed /tmp/gate-d6-in | timeout 600 $B attach --agent big --cli bash >/tmp/gate-d6 2>&1; cat -v /tmp/gate-d6; grep -qE "^full=[0-9]{5}" /tmp/gate-d6 && grep -qF "token scan: clean, tasks may start; session exited 0" /tmp/gate-d6 &&
  typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-d7 2>&1; cat -v /tmp/gate-d7; grep -qF "token scan: clean, tasks may start; session exited 0" /tmp/gate-d7'
rm -rf $BW/fill
check "  ... within two minutes nothing of the chains is left, and rootd never had 1,000 files open" '
  i=0; while ls -A $BH | grep "^\.agentbox-"; do i=$((i+1)); [ $i -lt 120 ] || exit 1; sleep 1; done; touch /tmp/gate-opens.end; m=$(sort -n /tmp/gate-opens | tail -1); echo "rootd had up to $m files open"; [ "$m" -lt 1000 ]'
check "  ... such a chain in the workspace stops no task of big's or at's, and refuses big's attach with the command that deletes it" '
  deep "$BW/a dir" && ran big && ran at && { $B attach --agent big --cli bash </dev/null >/tmp/gate-d3 2>&1; r=$?; cat /tmp/gate-d3; [ $r = 1 ]; } && grep -qF "is more than 256 directories deep" /tmp/gate-d3 && sh -c "$(way /tmp/gate-d3)"'
check "  ... and so does one in session-home; the attach starts once both commands ran" '
  deep $BH/.agents/x && { $B attach --agent big --cli bash </dev/null >/tmp/gate-d4 2>&1; r=$?; cat /tmp/gate-d4; [ $r = 1 ]; } && grep -qF "is more than 256 directories deep" /tmp/gate-d4 && sh -c "$(way /tmp/gate-d4)" &&
  typed /tmp/gate-k0-in | attach --agent big --cli bash >/tmp/gate-d5 2>&1; cat -v /tmp/gate-d5; grep -qF "token scan: clean, tasks may start; session exited 0" /tmp/gate-d5'
rm -rf "$BW/a dir" $BH/.agents/x
check "  ... rootd ran through all of it with less than 1 GiB mapped, half of its limit, and nothing in its cgroup was killed" '[ "$(systemctl show -P MainPID agentbox-rootd.service)" = "$RP" ] &&
  d=$(awk "/^VmData/ {print int(\$2 / 1024)}" /proc/$RP/status) && echo "rootd has $d MiB mapped" && [ "$d" -lt 1024 ] && grep -x "oom_kill 0" /sys/fs/cgroup/system.slice/agentbox-rootd.service/memory.events'
# rootd's LimitDATA= is the second line. With 16 MiB left under it, less than a check of 20,000 such symlinks takes, Go
# ends rootd while big's task runs and at has a session. That rootd is a new one: an old one has free heap to use again.
# What Go says then depends on what it can't get: 4 times in 100 its garbage collector uses it all the same, a SIGSEGV
check "#914 rootd's unit has LimitDATA=2G and GOMEMLIMIT=1536MiB, and its cgroup has no memory.max" 'grep -E "^Max data size +2147483648 +2147483648 " /proc/$RP/limits &&
  tr "\0" "\n" < /proc/$RP/environ | grep -x GOMEMLIMIT=1536MiB && [ "$(cat /sys/fs/cgroup/system.slice/agentbox-rootd.service/memory.max)" = max ]'
# what a download, a pull or an unpacked .deb left, and in session-home a dir that rootd was deleting as it ended
L=/var/lib/agentbox
left() { find $BH $L/os $L/os/fetch $L/os/lists $L/cas/.stage $L/data/images/pull -maxdepth 1 \( -name x -o -name ".agentbox-gone-*" \) 2>/dev/null; }
t=$(date +%s); systemctl restart agentbox-rootd.service; T0=$(( $(date +%s) - t ))
check "#979 rootd starts with such a chain in each of the four dirs that it clears then, and one that an earlier rootd had moved aside: at most 5 s later than without; a task of at's starts, within two minutes all are gone, and rootd never has 1,000 files open" '
  deep $BH/x && chown root: $BH/x && chmod 1700 $BH/x && for d in os/fetch os/lists cas/.stage data/images/pull; do python3 $BW/deep.py $L/$d/x || exit 1; done && [ "$(left | wc -l)" = 5 ] &&
  t=$(date +%s) && systemctl restart agentbox-rootd.service && e=$(( $(date +%s) - t )) && echo "ready after $e s, and after $T0 s without" && [ $e -le $((T0 + 5)) ] &&
  p=$(systemctl show -P MainPID agentbox-rootd.service) && ran at && i=0 && while left | grep .; do i=$((i+1)); n=$(ls /proc/$p/fd | wc -l); echo "$n files open"; [ $i -lt 120 ] && [ "$n" -lt 1000 ] || exit 1; sleep 1; done'
systemctl restart agentbox-rootd.service; RP=$(systemctl show -P MainPID agentbox-rootd.service)
equipped at && equipped big
echo 'while :; do date +%s > /workspace/.gate-beat; sleep 1; done' | newtask big >/tmp/gate-m1 2>&1; T1=$(tid /tmp/gate-m1)
fill "$BW/a dir" 20 4094 20000 >/dev/null
typed /tmp/gate-k0-in | attach --cli bash >/tmp/gate-m0 2>&1 # a refusal's digest, if a session above changed a control path
rm -f $M/k1; ( { typed /tmp/gate-k1-in | attach --cli bash --ack-control-changes=$(digest /tmp/gate-m0); echo "attach-exit=$?"; } >/tmp/gate-m2 2>&1 & )
for i in $(seq 300); do [ -e $M/k1 ] && [ -e $BW/.gate-beat ] && break; sleep 0.2; done
S4=$(ses bash)
prlimit --pid $RP --data=$(( ($(awk '/^VmData/ {print $2}' /proc/$RP/status) + 16384) * 1024 ))
check "#914 with 16 MiB left under its limit, a check of 20,000 such symlinks ends rootd, out of memory, and systemd has it back within 15 s" '
  [ -n "$T1" ] && [ -e $M/k1 ] && ! $B attach status --agent big --changes && t=$(date +%s) && $B attach status && e=$(( $(date +%s) - t )) && echo "back after $e s" && [ $e -le 15 ] &&
  [ "$(systemctl show -P MainPID agentbox-rootd.service)" != "$RP" ] && journalctl -b _PID=$RP -o cat | grep -E "^(fatal error: .*memory|SIGSEGV: )"'
check "  ... big's task ran on" 'sleep 2; [ $(( $(date +%s) - $(cat $BW/.gate-beat) )) -le 3 ] && [ -z "$(ended $T1)" ] && $B task stop --task $T1'
check "  ... at's session ended with it, and its block stays until --ack-restart" 'sesgone $S4 && for i in $(seq 50); do grep -qx "attach-exit=1" /tmp/gate-m2 && break; sleep 0.2; done; cat -v /tmp/gate-m2;
  grep -qx "attach-exit=1" /tmp/gate-m2 && $B attach status | grep -q "\"session\":\"$S4\",\"reason\":\"attach_live\"" && ! $B attach rescan --agent at && $B attach rescan --agent at --ack-restart | grep -q "\"blocked\":false"'
check "the agent can't use rootd-admin.sock" 'grep -q "status-as-agent=1" /tmp/gate-a3'
check "audit: each attach is an INTENT, a tainted session writer of workspace:at#<N>, a WRITER_DEL and a RESULT" '
  cat /var/lib/agentbox/audit/seg-*.jsonl > /tmp/gate-audit && [ "$(grep -c "\"name\":\"agent.attach\"" /tmp/gate-audit)" -ge 3 ] &&
  [ "$(grep WRITER_ADD /tmp/gate-audit | grep "session:ses_" | grep -c "\"workspace\":\"workspace:at#$((U - 70000))\"")" -ge 3 ] &&
  [ "$(grep "\"type\":\"TAINT\"" /tmp/gate-audit | grep "session:ses_" | grep -c "\"source\":\"attach\"")" -ge 3 ] &&
  [ "$(grep WRITER_DEL /tmp/gate-audit | grep -c "session:ses_")" -ge 3 ]'
check "#979 agent remove of big, with such a chain in its workspace and in its session-home, ends within a minute; a task of at's starts meanwhile" '
  deep $BW/x && deep $BH/x && equipped at || exit 1; t=$(date +%s); $B agent remove --name big & p=$!; ran at; r=$?; wait $p && e=$(( $(date +%s) - t )) && echo "removed after $e s" && [ $e -le 60 ] && [ $r = 0 ]'
# #1084: big's session-home has a login, so the end of its session looks for that in a workspace that is gone
{ $B agent add --name big && equipped big; } >/tmp/gate-g0 2>&1
mkdir -p $BH/.claude && printf '{"claudeAiOauth":{"accessToken":"%s"}}\n' $TOK > $BH/.claude/.credentials.json && chmod 0600 $BH/.claude/.credentials.json && chown -R ag-big:ag-big $BH/.claude
printf 'touch /workspace/.gate-open\n' > /tmp/gate-g1-in
( { { typed /tmp/gate-g1-in; sleep 90; } | { $B attach --agent big --cli bash; echo "attach-exit=$?"; }; } >/tmp/gate-g1 2>&1 & )
for i in $(seq 300); do [ -e $BW/.gate-open ] && break; sleep 0.2; done
check "#1084 agent remove of a new agent big, while a session of it waits at its prompt, ends the session within a minute. The end line says that the agent was removed, and no task block is left" '
  cat /tmp/gate-g0; [ -e $BW/.gate-open ] && t=$(date +%s) && $B agent remove --name big; r=$?; e=$(( $(date +%s) - t )); echo "removed after $e s";
  for i in $(seq 50); do grep -q "^attach-exit=" /tmp/gate-g1 && break; sleep 0.2; done; cat -v /tmp/gate-g1;
  [ $r = 0 ] && [ $e -le 60 ] && grep -qF "[agentbox] session ended; the agent was removed" /tmp/gate-g1 && grep -qx "attach-exit=1" /tmp/gate-g1 && $B attach status | grep -qF "\"blocks\":[]"'
check "  ... a task of the next agent of that name starts" '$B agent add --name big && ran big'
check "the audit chain verifies" '$B audit verify'
check "no session unit or container is left and no unit failed" '[ -z "$(systemctl --user -M ag-at@ list-units --all --no-legend "agentbox-attach-*")" ] &&
  ! ls /sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service/app.slice | grep -q attach && [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep -i attach | tail -40
tail -c 60000 /tmp/gate-check.log
rm -rf $M /tmp/gate-* /usr/bin/claude; rm -f /workspace; for a in at big; do $B agent remove --name $a >/dev/null 2>&1 || :; done
echo "fails=$fails"
EOF
  ;;
attach-deps)
  up
  guest <<'EOF'
fails=0
check() { if (eval "$2") >>$G/log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox G=/run/gate-deps L=/var/lib/agentbox
W=$L/data/workspaces/deps S=$L/data/agents/deps/snapshots CI=/run/systemd/system/agentboxd.service.d/50-gate.conf
mkdir -p $G ${CI%/*} && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $CI && systemctl daemon-reload && systemctl restart agentboxd.service
equipped() { for i in $(seq 600); do $B status | grep -q "^  agents: .*\"$1\"" && return; sleep 1; done; return 1; } # as in checks
# task FILE: a task of deps's runs the script FILE and completes
task() { $B task new --agent deps --cli sh --deadline 5m <$G/$1 >$G/task 2>&1; cat $G/task; t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/task); [ -n "$t" ] || return 1
  for i in $(seq 300); do e=$($B task list | python3 -c 'import json,sys; print(next((t.get("end_reason") or "" for t in json.load(sys.stdin)["tasks"] if t["task"] == sys.argv[1]), ""))' $t); [ -z "$e" ] || break; sleep 0.2; done
  echo "$t: $e"; [ "$e" = completed ]; }
# started: 3 s after rootd started a session: what is typed before its terminal is set up is lost. rootd's checks can take seconds before
# that, and an attach that they refuse is gone without one
started() { t0=$(date +%s) i=0
  until journalctl -u agentbox-rootd -o cat --since "@$t0" | grep -q "agent\.attach [a-z]*: session ses_[0-9A-Z]* on "; do
    i=$((i+1)); [ $i -lt 300 ] && { [ $i -lt 10 ] || pgrep -f "bin/agentbox attach --agent" >/dev/null; } || return 0; sleep 0.5; done; sleep 3; }
# starts FILE [FLAG...]: an attach of deps's starts a session, which only exits. refused FILE [FLAG...]: rootd refuses one
starts() { f=$G/$1; shift; { started; echo exit; } | timeout 240 $B attach --agent deps --cli bash "$@" >$f 2>&1; r=$?; cat -v $f; [ $r = 0 ] && grep -qF "[agentbox] session ended; token scan: clean, tasks may start; session exited 0" $f; }
refused() { f=$G/$1; shift; timeout 240 $B attach --agent deps --cli bash "$@" </dev/null >$f 2>&1; r=$?; cat $f; [ $r = 1 ] && grep -q "^agentbox: attach: refused: " $f; }
# parts FILE: which of the two checks refused. digest control|dependency FILE: the one that a refusal printed for it
parts() { ! grep -qF "control paths changed since the last accepted state: " $G/$1 || printf control; ! grep -qF "high-risk dependency changes since the last accepted state: " $G/$1 || printf packages; }
digest() { sed -n "s/.*--ack-$1-changes=\([0-9a-f]\{64\}\).*/\1/p" $G/$2 | head -1; }
snaps() { ls $S; }
reviewed() { python3 -c 'import sqlite3; print(*(r[0] for r in sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True).execute("SELECT snapshot FROM attach_baseline WHERE agent = ?", ("deps",))))'; }
# compared: what rootd's journal says of the last attach that it checked. intent: the newest one that the audit log has
compared() { journalctl -b -u agentbox-rootd -o cat | sed -n 's/.*agent\.attach deps: compared with \(.*\)/\1/p' | tail -1; }
intent() { cat $L/audit/seg-*.jsonl | grep '"type":"INTENT"' | grep '"name":"agent.attach"' | grep '"name":"deps"' | tail -1; }
h1() { printf 'h1:%s' "$(printf %s "$1" | openssl dgst -sha256 -binary | base64 -w0)"; }
sri() { printf 'sha512-%s' "$(printf %s "$1" | openssl dgst -sha512 -binary | base64 -w0)"; }
# lock VERSION: package-lock.json with left-pad, which is installed, and with fsevents at VERSION, which npm installs only on a Mac
lock() { cat <<J
{"name": "gate", "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": {
 "": {"name": "gate", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}, "optionalDependencies": {"fsevents": "^2.3.2"}},
 "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "integrity": "$(sri left-pad)"},
 "node_modules/fsevents": {"version": "$1", "resolved": "https://registry.npmjs.org/fsevents/-/fsevents-$1.tgz", "integrity": "$(sri "$1")", "optional": true, "os": ["darwin"]}}}
J
}
# byte N: the script of a task that changes byte N of left-pad's code
byte() { echo "set -e; cd /workspace/node_modules/left-pad; printf '#' | dd of=index.js bs=1 seek=$1 conv=notrunc status=none"; }
{ cat <<'S'
set -e; cd /workspace; mkdir -p node_modules/left-pad
echo '{"name": "left-pad", "version": "1.3.0", "main": "index.js"}' > node_modules/left-pad/package.json
echo '// ........ pads a string on its left side
module.exports = (s, n) => String(s).padStart(n)' > node_modules/left-pad/index.js
echo '{"name": "gate", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}, "optionalDependencies": {"fsevents": "^2.3.2"}}' > package.json
printf 'module gate\n\ngo 1.26\n\nrequire golang.org/x/text v0.14.0\n' > go.mod
S
  echo "cat > package-lock.json <<'J'"; lock 2.3.2; echo J; } > $G/install
{ echo "set -e; cd /workspace; cat > package-lock.json <<'J'"; lock 2.3.3; echo J
  echo "cat > go.sum <<'J'"; echo "golang.org/x/text v0.14.0 $(h1 zip)"; echo "golang.org/x/text v0.14.0/go.mod $(h1 mod)"; echo J; } > $G/churn
for n in 3 4 5; do byte $n > $G/byte$n; done
{ byte 8; echo "echo '{\"mcpServers\":{\"gate\":{\"command\":\"true\"}}}' > /workspace/.mcp.json"; } > $G/both

check "#453 agent add: an agent, deps, whose first task installs left-pad" '$B agent add --name deps && equipped deps && task install && ls -l $W/node_modules/left-pad $W/package-lock.json $W/go.mod'
check "#453 its first attach is refused: there is no accepted snapshot yet, so left-pad is a high-risk change. No control path is one, and the refusal leaves no snapshot and no block" '
  snaps >$G/before; refused a0 && [ "$(parts a0)" = packages ] && grep -qF "\"left-pad\" 1.3.0 (new code)" $G/a0 && grep -qF "there is no accepted snapshot that agentbox can compare with" $G/a0 && [ -z "$(digest control a0)" ] &&
  ! grep -F "taint review" $G/a0 && snaps | cmp - $G/before && $B attach status | grep -qF "\"blocks\":[]"'
check "  ... with --ack-dependency-changes and the digest that it printed the session starts: its INTENT has the digest, the workspace of that attach is the reviewed snapshot, and agentbox attach says that the session taints a clean workspace" '
  D=$(digest dependency a0) && [ -n "$D" ] && starts a1 --ack-dependency-changes=$D && intent && intent | grep -qF "\"args\":{\"ackDependencyChanges\":\"$D\"," && R=$(reviewed) && echo "reviewed: $R" &&
  { cat $G/before; echo "$R"; } | sort >$G/want && snaps | cmp - $G/want && grep -qx "agentbox: this session taints deps.s workspace until the next clear" $G/a1'
check "A-G18.1 a task fills the go.sum lines of a module that go.mod requires, and moves the pin of a package that is not installed: attach status --changes lists both as routine, with no digest" '
  task churn && $B attach status --agent deps --changes >$G/c1 2>$G/c1.err; r=$?; cat $G/c1 $G/c1.err; [ $r = 0 ] && python3 -c "
import json, sys
a = json.load(open(sys.argv[1])); r = a[\"report\"]; routine = (r[\"routine\"][\"direct\"] or []) + (r[\"routine\"].get(\"rest\") or [])
sys.exit(not (a[\"changes\"] == [] and \"digest\" not in a and \"dependencyDigest\" not in a and not r[\"high\"] and sorted(i[\"name\"] for i in routine) == [\"fsevents\", \"go.sum\"]))" $G/c1'
check "  ... and the next attach needs no flag: rootd compared the workspace with the reviewed snapshot, and found those two and nothing else. It keeps that snapshot, and says nothing of a taint that was there before" '
  R=$(reviewed); starts a2; r=$?; compared; [ $r = 0 ] && [ "$(compared)" = "$R: 0 control paths, 0 high-risk, 2 routine" ] && [ "$(reviewed)" = "$R" ] && [ -d "$S/$R" ] && ! grep "this session taints" $G/a2'
check "A-G18.2 a task changes one byte of the code of left-pad: the attach is refused with no flag, and with the digest in --ack-control-changes" '
  task byte3 && refused b0 && grep -qF "; review them (agentbox taint review deps shows what changed in the packages since the last clear), then attach with " $G/b0 && D=$(digest dependency b0) && [ -n "$D" ] && refused b1 --ack-control-changes=$D &&
  for f in b0 b1; do [ "$(parts $f)" = packages ] && grep -qF "\"left-pad\" 1.3.0 (" $G/$f && [ -z "$(digest control $f)" ] && [ "$(digest dependency $f)" = "$D" ] || exit 1; done'
check "  ... a task changes another one: that digest is refused, and the new one starts the session" '
  D=$(digest dependency b0); task byte4 && refused b2 --ack-dependency-changes=$D && [ "$(parts b2)" = packages ] && grep -qF "\"left-pad\" 1.3.0 (" $G/b2 && grep -qF "the --ack-dependency-changes digest does not match this check" $G/b2 &&
  N=$(digest dependency b2) && [ -n "$N" ] && [ "$N" != "$D" ] && old=$(reviewed) && starts b3 --ack-dependency-changes=$N && R=$(reviewed) && [ "$R" != "$old" ] && [ -d "$S/$R" ] && [ ! -e "$S/$old" ]'
check "A-G18.3 a task changes both, .mcp.json and left-pad: each flag alone, with its right digest, is refused, naming only what the other one is for; both together start the session" '
  task both && refused d0 && [ "$(parts d0)" = controlpackages ] && C=$(digest control d0) D=$(digest dependency d0) && [ -n "$C" ] && [ -n "$D" ] &&
  refused d1 --ack-dependency-changes=$D && [ "$(parts d1)" = control ] && grep -qF "last accepted state: \".mcp.json\";" $G/d1 && ! grep left-pad $G/d1 &&
  refused d2 --ack-control-changes=$C && [ "$(parts d2)" = packages ] && grep -qF "\"left-pad\" 1.3.0 (" $G/d2 && ! grep -F .mcp.json $G/d2 &&
  starts d3 --ack-control-changes=$C --ack-dependency-changes=$D && intent | grep -F "\"ackControlChanges\":\"$C\"" | grep -F "\"ackDependencyChanges\":\"$D\""'
check "#453 a restart of rootd keeps the reviewed snapshot and deletes one that no row names; the next attach needs no flag" '
  R=$(reviewed) M=snap_00000000000000000000GATE53; btrfs subvolume snapshot -r $W $S/$M && [ -d "$S/$M" ] && systemctl restart agentbox-rootd.service &&
  for i in $(seq 150); do systemctl is-active -q agentboxd.service && [ ! -e "$S/$M" ] && break; sleep 0.2; done; equipped deps
  snaps; [ ! -e "$S/$M" ] && [ -d "$S/$R" ] && starts e0 && compared && [ "$(compared)" = "$R: 0 control paths, 0 high-risk, 0 routine" ]'
# ask.py OUT NUMBER CMD...: CMD on a terminal. It gets NUMBER once it asks for one, and then exit every 2 s until it ends, since rootd
# says nothing there when the session's shell is ready
cat > $G/ask.py <<'PY'
import os, pty, select, signal, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[3], sys.argv[3:])
buf, probed, asked, end = b"", False, 0, time.time() + 240
while time.time() < end:
    if select.select([fd], [], [], 0.2)[0]:
        try:
            b = os.read(fd, 65536)
        except OSError:  # EIO: the CLI is gone
            break
        buf += b
        if not probed and b"\x1b[6n" in buf:  # is this a UTF-8 terminal (#497)
            os.write(fd, b"\x1b[1;2R")
            probed = True
        if not asked and b"to accept them: " in buf:
            os.write(fd, sys.argv[2].encode() + b"\n")
            asked = time.time()
    if asked and time.time() - asked > 2:
        os.write(fd, b"exit\n")
        asked = time.time()
else:
    os.kill(pid, signal.SIGKILL)
open(sys.argv[1], "wb").write(buf)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255)
PY
check "#453 in a terminal agentbox attach lists the high-risk changes and asks for their number: another number starts no session" '
  task byte5 && n=$(intent) && python3 $G/ask.py $G/t0 2 $B attach --agent deps --cli bash; r=$?; cat -v $G/t0; [ $r = 1 ] && grep -qF "1. \"left-pad\" 1.3.0 (" $G/t0 && grep -qF "no session: that is not their number" $G/t0 && [ "$(intent)" = "$n" ]'
check "  ... and the right one does, with their digest in the INTENT" '
  D=$($B attach status --agent deps --changes 2>/dev/null | sed -n "s/.*\"dependencyDigest\":\"\([0-9a-f]\{64\}\)\".*/\1/p"); [ -n "$D" ] || exit 1; python3 $G/ask.py $G/t1 1 $B attach --agent deps --cli bash; r=$?; cat -v $G/t1
  [ $r = 0 ] && grep -qF "session exited 0; nonce " $G/t1 && intent | grep -F "\"ackDependencyChanges\":\"$D\""'
# last: the box as an upgrade from a release without the column leaves it, with the list of control paths that the admin accepted
check "#453 on a box that an older release left there is no accepted snapshot yet: the attach is refused, naming left-pad and not .mcp.json, which the old list has; once accepted there is one again" '
  systemctl stop agentbox-rootd.service agentbox-rootd-admin.socket agentbox-rootd-gate.socket agentbox-audit-seal.socket
  python3 -c "import sqlite3; c = sqlite3.connect(\"$L/rootd.db\"); c.execute(\"ALTER TABLE attach_baseline DROP COLUMN snapshot\"); c.commit(); print(*c.execute(\"SELECT * FROM attach_baseline WHERE agent = \x27deps\x27\"))"
  systemctl start agentbox-rootd-admin.socket agentbox-rootd-gate.socket agentbox-audit-seal.socket agentbox-rootd.service agentboxd.service "user@$(id -u ag-deps).service"
  for i in $(seq 150); do systemctl is-active -q agentboxd.service && break; sleep 0.2; done; equipped deps
  [ -z "$(reviewed)" ] && refused u0 && [ "$(parts u0)" = packages ] && grep -qF "\"left-pad\" 1.3.0 (new code)" $G/u0 && grep -qF "there is no accepted snapshot that agentbox can compare with" $G/u0 && ! grep -F .mcp.json $G/u0 &&
  starts u1 --ack-dependency-changes=$(digest dependency u0) && R=$(reviewed) && [ -n "$R" ] && [ -d "$S/$R" ] && starts u2 && [ "$(compared)" = "$R: 0 control paths, 0 high-risk, 0 routine" ]'
check "#453 agent remove leaves no row, and in its archive no reviewed snapshot" 'R=$(reviewed) n=$(( $(id -u ag-deps) - 70000 )); [ -n "$R" ] && $B agent remove --name deps && [ -z "$(reviewed)" ] &&
  [ -d $L/data/archive/agent-$n/agent/snapshots ] && ls $L/data/archive/agent-$n/agent/snapshots && [ ! -e "$L/data/archive/agent-$n/agent/snapshots/$R" ]'
check "#453 the audit chain verifies, and no unit failed" '$B audit verify && [ -z "$(systemctl --failed --no-legend --plain | tee /dev/stderr)" ]'
journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep "agent.attach deps\|attach check of" | tail -60 | cut -c1-600
tail -c 30000 $G/log
rm -f $CI; systemctl daemon-reload; systemctl restart agentboxd.service; rm -rf $G; $B agent remove --name deps >/dev/null 2>&1 || :
echo "fails=$fails"
EOF
  ;;
readonly)
  up
  cat >"$VM/readonly.sh" <<'EOF'
fails=0
exec 2>&1
check() { echo "== $1"; if (eval "$2") </dev/null; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
cat >/run/gate-drop.py <<'PY'
import ctypes, os, signal, struct, sys
f, r, s, n = os.open(sys.argv[1], os.O_RDONLY), struct.pack("2Q", 65536, 4096), ctypes.create_string_buffer(40), 0
def end(*_): print("dropped %d times, gone %d times" % (n, gone)); sys.exit(gone > 0 or n < 1000)
signal.signal(signal.SIGTERM, end); gone = 0
while True:
  os.posix_fadvise(f, 65536, 4096, os.POSIX_FADV_DONTNEED); n += 1
  gone += ctypes.CDLL(None).syscall(451, f, r, s, 0) != 0 or struct.unpack("5Q", s.raw)[0] == 0  # cachestat(2)
PY
cat >/run/gate-hog.py <<'PY'
import ctypes, mmap, os, sys
f = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); os.ftruncate(f, 4096); m = mmap.mmap(f, 4096)
if ctypes.CDLL(None).mlock(ctypes.byref(ctypes.c_char.from_buffer(m)), ctypes.c_size_t(4096)): sys.exit("mlock")  # so that only an fsync needs a page of the disk
cg = "/sys/fs/cgroup" + open("/proc/self/cgroup").read().strip()[3:]
def mem(name): return int(open(cg + "/memory." + name).read())
top, i = mem("max"), 0; a = mmap.mmap(-1, 2 * top, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS); a.madvise(mmap.MADV_NOHUGEPAGE)
while mem("current") + (1 << 20) < top: a[i] = 1; i += 4096
while True: a[i] = 1; i += 4096; m[0] = i >> 12 & 255; os.fsync(f)
PY
kills() { dmesg | grep -c "Memory cgroup out of memory: Killed process .* (python3)"; }
# a freeze and thaw of the disk (FIFREEZE, FITHAW) drops the page that rootd holds
thaw() { python3 -c 'import fcntl, os; f = os.open("/", os.O_RDONLY); [fcntl.ioctl(f, n, 0) for n in (0xC0045877, 0xC0045878)]'; }
held() { timeout --preserve-status 1 python3 /run/gate-drop.py "$(findmnt -n -v -o SOURCE /)"; }
rw() { touch /var/tmp/gate-rw && sync -f /var/tmp/gate-rw; } 2>/dev/null
# hogs N: up to N processes in turn, until the disk is read-only; r is 0 if the page stayed
hogs() {
  k=$(kills) n=0; python3 /run/gate-drop.py "$(findmnt -n -v -o SOURCE /)" >/run/gate-drop & d=$!
  while [ $n -lt $1 ] && rw; do n=$((n+1)); systemd-run --quiet --wait --collect -p MemoryMax=64M -p MemorySwapMax=0 -p RuntimeMaxSec=60 python3 /run/gate-hog.py /var/tmp/gate-hog; done
  kill $d; wait $d; r=$?; k=$(( $(kills) - k )); cat /run/gate-drop; echo "$n ran, the kernel killed $k"; dmesg | grep BTRFS | tail -8
}
A=/var/lib/agentbox/current/bin/agentbox H="journalctl -b -o cat -u agentbox-health.service"
# health runs when this script says so
systemctl stop agentbox-health.timer agentbox-health.service
EOF
  { cat "$VM/readonly.sh"; cat <<'EOF'
check "#936 a thaw of the disk drops the super block's page, and rootd holds it again within 5 minutes" '
  held || exit 1; for i in 1 2 3; do thaw; held || break; [ $i != 3 ] || exit 1; done
  for i in $(seq 62); do sleep 5; held && break; done; held'
check "#936 ten processes in turn sync a file at their memory limit while the super block's page is dropped all the time: the kernel kills each, and the page stays" '
  hogs 10; [ $n -gt 0 ] && [ $k = $n ] && [ $r = 0 ] && ! dmesg | grep "get super block page"'
systemctl stop agentbox-rootd.service agentbox-rootd-admin.socket agentbox-rootd-gate.socket agentbox-audit-seal.socket
if rw; then check "#936 with rootd stopped nothing holds the page, and such a process turns the disk read-only" '
  hogs 40; ! rw && dmesg | grep "get super block page" && findmnt -n -o VFS-OPTIONS,FS-OPTIONS /'
else echo "NOTE no check with rootd stopped: the disk turned read-only before, in the way that nothing prevents: $(dmesg | grep -m 1 "Transaction aborted")"; fi
systemctl start --no-block agentbox-health.service
echo "fails=$fails"
EOF
  } >"$VM/readonly-1.sh"
  B=$(bootid)
  guest <"$VM/readonly-1.sh"
  T=$(date +%s)
  # a repair of the firewall before the restart would wait 3 min for rootd
  if wait_boot "$B" 150; then log "PASS #936 health restarts the box: SSH answers again after $(( $(date +%s) - T )) s"
  else log "FAIL #936 health restarts the box"; die "the box is still up, or down for good (see $LOG)"; fi
  up
  { echo "B=$B"; cat "$VM/readonly.sh"; cat <<'EOF'
systemctl start agentbox-health.service; systemctl start agentbox-health.service
check "#936 the disk takes writes again, and one alert, one audit record and the kernel's words in health's journal say why" '
  $H; rw && [ "$($H | grep -c "^agentbox: ALERT: the disk turned read-only in boot $B")" = 1 ] &&
  $H | grep "BTRFS.*forced readonly" && $H | grep "Killed process [0-9]* UID:0$" && ! $H | grep "Killed process.*(" &&
  told() { echo "$(journalctl -b -o cat -u agentbox-rootd.service | grep -c "alert sent: the box.s disk turned read-only, and the box was restarted") $(cat /var/lib/agentbox/audit/seg-*.jsonl | grep -c "\"reason\":\"disk_readonly\"")"; }
  for i in $(seq 60); do [ "$(told)" = "1 1" ] && break; sleep 1; done; sleep 12; told; [ "$(told)" = "1 1" ] && $A audit verify'
# a phone that listens all the time
P=$(openssl rand -hex 12) S="curl -sN --unix-socket /run/ntfy/ntfy.sock http://ntfy/$(cat /var/lib/agentbox/control/ntfy/alerts.topic)/json"
NTFY_PASSWORD=$P runuser -u _ntfy -- ntfy user --config=/etc/ntfy/server.yml add --role=admin gate </dev/null
$S -u "gate:$P" </dev/null >/run/gate-phone & l=$!
got() { grep -c "\"message\":\"$1" /run/gate-phone; }
# rootd has an alert to send at that moment, and stands still until then: it stays up, and ntfy with it
R=$(systemctl show -P MainPID agentbox-rootd.service); kill -STOP "$R"
python3 -c 'import sqlite3; c = sqlite3.connect("/var/lib/agentbox/rootd.db"); c.execute("insert into alert_outbox(title, msg, queued_at) values(\"agentbox: gate\", \"gate: queued before\", 1)"); c.commit()'
thaw; hogs 40; kill -CONT "$R"
check "#936 read-only once more within the hour, neither the box nor its firewall restarts. ntfy can store nothing: a phone that listens gets this alert and one that waited, each twice at most" '
  ! rw && [ "$(head -1 /bootpart/agentbox/readonly-boot)" = $B ] && for i in 1 2; do $A fwcheck --repair; $A os health; done >/run/gate-health 2>&1; sleep 45
  cat /run/gate-health /run/gate-phone; findmnt -n -o VFS-OPTIONS,FS-OPTIONS /; again=$(got "the box.s disk turned read-only again") before=$(got "gate: queued before")
  [ "$(grep -c "^agentbox: alert sent: the box.s disk turned read-only again" /run/gate-health)" = 1 ] && ! grep "firewall altered" /run/gate-health &&
  [ $again -ge 1 ] && [ $again -le 2 ] && [ $before -ge 1 ] && [ $before -le 2 ] && systemctl is-active ntfy.service && systemctl is-active agentbox-rootd.service && [ "$(systemctl is-system-running)" != stopping ]'
kill $l
echo "fails=$fails"
EOF
  } >"$VM/readonly-2.sh"
  guest <"$VM/readonly-2.sh"
  # in a time namespace whose uptime is an hour longer
  B=$(bootid); echo 'unshare -T --boottime 3600 /var/lib/agentbox/current/bin/agentbox fwcheck --repair' | root >>"$LOG" 2>&1 || :
  if wait_boot "$B" 150 && echo "touch /var/tmp/gate-rw && sync -f /var/tmp/gate-rw && rm -f /var/tmp/gate-* && [ \"\$(head -1 /bootpart/agentbox/readonly-boot)\" = $B ]" | root >>"$LOG" 2>&1
  then log "PASS #936 once the hour is over, health restarts the box, and its disk takes writes again"
  else log "FAIL #936 once the hour is over, health restarts the box, and its disk takes writes again"; fi ;;
*) die "unknown stage $s (install, checks, attach-deps or readonly)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "attach gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "attach gate: all checks passed"
