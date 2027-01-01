#!/bin/sh
# Milestone 5 gate for the keys broker (issues #18, #108, #115, #164; PLAN.md row 7-8; PROPOSALS-v5.3 C-G4's keys half, A-G13
# for agentbox-keys; ARCHITECTURE.md §4.3, §6.3) on the local QEMU VM, none mode (AGENTBOX_KEYS_MODE=tpm2: tpm2).
#   hack/keys-gate.sh [install|checks|apply ...]   default: install checks
# install  hack/gate.sh none (or tpm2): the unattended install and the release pipeline. Last, the box builds its own task
#          image (#970).
# checks   installs this checkout's release on the box (make release, install.sh, a reboot), so agentbox-keys, its
#          socket unit, the credential store and rootd arrive the real way. A stand-in for the vendors on the host
#          (hack/keys-gate/upstream: api.anthropic.com and api.openai.com over TLS from a test CA, on 127.0.0.1:7900+ID,
#          which vm.sh forwards to the guest as 10.0.2.2 for this boot, AGENTBOX_VM_FWD) checks the injected key on
#          every request and logs a fingerprint of it, never the key. On the box: gate-dns answers the vendor names
#          with 192.88.96.10 and .11, which rootd resolves, checks and puts in keys_dst4 like any public answer; a test
#          nat table sends that address and port to 10.0.2.2, and one allow_private4 tuple lets agentbox-keys reach it
#          (§6.1), so keys dials only rootd's answer and the gate counts its dials; keys trusts the test CA through
#          SSL_CERT_FILE. Tasks are `agentbox task new`: sh scripts (AGENTBOX_TEST_CLI=sh) with curl and python3, and
#          the real Claude Code, Codex and opencode of the box's own task image. Each gate item:
#          #108  secret.set stores ciphertext only, root 0600, under control/credstore.encrypted/keys, and restarts
#                agentbox-keys; systemd's executor decrypts it into that unit's /run/credentials, which agentbox-keys
#                alone reads (not agentbox-proxy, agentbox-git, agentbox, agentbox-llm, the agent uid or nobody); the
#                key never reaches audit or journald (any 24 of its characters in a row, or the whole key in hex or
#                base64, #364); it loads again after a reboot (apply: and after an os.apply
#                clone, trial boot and commit, and a prune of an old generation), and so does a fake GitHub token in
#                agentbox-git, whose LoadCredentialEncrypted= line no other gate takes across those; rootd and
#                agentbox-keys run with coredump_filter 0x10 (CoredumpFilter=elf-headers: a core gets no memory
#                pages); rootd's start check finds that every stored credential decrypts (F3.2).
#          #18   a POST /v1/messages from a task succeeds with the injected key, and the keys nft drop counters stay
#                at 0 for the whole run; no credential in a task: the placeholder and the canary in the key slot, no
#                /run/credentials, and hack/task-secret-scan.sh, run in a sh task and one of each CLI (the
#                CLI's own tool runs it) with every key the box got as its needles, the rotated one too, finds none, raw
#                or encoded, in any file the task can read or any process's environ or cmdline (#364); URL images, URL
#                PDFs, mcp_servers, an http image_url, an input_image URL, an input_file file_url and an unknown block
#                type each get 403 in the vendor envelope with the refused field's pointer and reach no vendor, and a
#                mark in every other field of theirs is in no reply byte (C-G4, #364); Claude Code, Codex and opencode
#                tasks, opencode's on both vendors (#164), each take tool turns (the stand-in answers the first
#                requests with tool calls: agentbox mcp's ask.status, which Codex calls from exec, then the CLI's
#                shell tool, #101), run with 0 rejections, and their requests, which list the agentbox tools and then
#                carry the ask.status view back,
#                reach the vendor with the key (their bodies go to the replay corpus, TestReplay); the stand-in
#                answers Codex as a reasoning model (a reasoning item without content, phased messages) and has it
#                spawn a sub-agent, and keys passes what Codex sends back: the reasoning items with "content": null,
#                the phases, and the sub-agent's task and answer as agent_message items (#364); and with
#                HTTPS_PROXY and NO_PROXY set they send the proxy no request (C-G3: none for 127.0.0.1); a beta
#                that keys refuses (AGENTBOX_TEST_KEYS_DENY_BETA) gets capability_rejected, Claude Code retries
#                without it and the task completes; the key echoed in a 400, an SSE event, split across chunks,
#                base64, percent-encoded or in a header reaches no task (KEYS_UPSTREAM{reflect} or a cut stream, and
#                an ALERT), and a gzip reply, which keys asked not to get, is KEYS_UPSTREAM{unreachable} with none of
#                its bytes (#364); a normal 1 MiB stream passes byte for byte; a key rotated mid-task (secret.set, the
#                unit restarts, the old key revoked upstream) fails the request in flight with a typed error and the
#                task's next request works with the new key; the local LLM, the real agentbox-llm@task behind
#                agentbox-llm-proxy@task on the pinned model (#287), never answers a clean task from an instance that
#                served a tainted one, and its dropped fields are named.
#          C-G4  an upstream 401 or 403 is 502 KEYS_UPSTREAM{auth} with no upstream byte; an upstream Agentbox-Denial
#                header and agentbox member are stripped; an agent at its own day share gets 429 KEYS_BUDGET{agent}
#                with x-should-retry: false, while another agent's reply, its headers too, doesn't change (the first
#                idle, at its share, or holding reservations up to its share); Claude Code, Codex and opencode each
#                stop within their own retries and the task result carries the denial.
#          #1137 agentbox task result of a Claude Code, a Codex and an opencode task has what its agent said and nothing else.
#                Of one that was refused at its agent's share, it says so in the box's own words, which name the command
#                that shows the limits, and then what the CLI wrote, to its error stream too.
#          #1132 agentbox budget show has what two agents' requests cost at the release's prices, each beside its limit for the
#                day, and what two open requests hold apart; task result has the cost of its task. budget set changes limits by
#                name and says what they were: an agent over its part of the day's limit goes on after one. A typo, a value
#                past its range and a share without a limit for the day change nothing, and six changes at once are all in the
#                file. With agentbox-keys stopped, budget show prints the limits, says why there is no more, and fails. The
#                box's admin needs no sudo for it.
#          last, the real vendors (#336): with the gate's DNS answers, NAT table, allow_private4 tuple and CA gone,
#                rootd resolves the real api.anthropic.com and api.openai.com into keys_dst4 or keys_dst6, a task's
#                requests reach them, each vendor refuses the gate's fake key, keys answers 502 KEYS_UPSTREAM{auth} in
#                its own envelope with no vendor byte, and the keys drop counters stay at 0.
#          #115  on keys.sock from a task: a 256 MiB body, a zip bomb of 1 GiB, a slow head and a 17th connection
#                each get CAP_REACHED with its what; agentbox-keys does not restart meanwhile, and its peak RSS (VmHWM,
#                reset first) stays within 256 MiB of its RSS before them: a few copies of MaxBody, not the body.
#          #291  a model request with the task's canary in its body, raw, base64, or base64 wrapped at 76 columns
#                (#364), reaches the vendor and raises one alert and taint for the task; a clean one, with the canary
#                in its auth header as every task sends it, raises none.
#          #295  a Codex task whose first reply reports a full context window compacts locally, as the generated config
#                has it: one more /v1/responses request with Codex's summary prompt, then requests that hold the
#                summary; it completes with 0 rejections, and every request reaches the vendor with the key.
#          #90   an attach session reaches its model through keys only (agentbox attach --cli claude -- -p, --cli
#                codex -- exec, and an interactive Claude turn typed into its terminal): the box key and no client
#                Authorization at the vendor, an LLM record that names the session and a trace no task has, and no
#                keys refusal. Its proxy socket only refuses: a host on the agent's list, its deputy host, any other
#                host and a raw IP get 403 EGRESS_NOT_ALLOWLISTED{session}, a vendor host 400 llm_vendor, with no
#                tunnel and no rootd call; A-G9's attach clause: /_cache/ gets the bare 404 (405 for a POST), with no
#                taint and no store change. No gate or git socket, no route out, keys' closed endpoints. Its proxy and
#                keys sockets rebind across a restart of both brokers, are revoked and gone when it ends, and rootd's
#                start revokes them after a SIGKILL mid-attach; attach rescan then stops the session.
#          #465  in an attach session Claude Code and Codex ask before a tool call runs, whatever the agent left them: the
#                workspace's settings ask for auto mode and allow every command, claude --continue opens a conversation
#                whose stored mode is auto, and the workspace's .codex asks for no approval. The stand-in's tool call
#                writes a file (GATE-ASK): the question is on the terminal while the file isn't there, 5 s later too, and
#                Enter, its yes, writes it. keys refuses none of their requests. codex exec, which can't ask, runs no
#                command there, until its command line says so (#1148).
#          #370  an attach session on its person's own Claude login, a made-up token that attach login takes on stdin. The
#                next attach asks for no acknowledgement and says that it uses the login; Claude Code's requests, printed
#                and interactive, reach the vendor with that login and no key, and keys audits them as a login's. On the
#                session's socket the placeholder, no credential, another login and the login as an API key each get
#                KEYS_REQUEST_REJECTED{login} and reach no vendor, also after keys restarts, and so does the login on the
#                socket of a task of the same agent, in which hack/task-secret-scan.sh finds it nowhere. A 401 and a reply
#                that echoes the login are KEYS_UPSTREAM. The login is in one file of session-home and nowhere else on the
#                box; a copy in the workspace blocks tasks until it is gone. A saved login that is not there refuses the
#                attach, and after attach logout a session says that it uses the box's key, and does.
#          A-G13 agentbox-keys runs one more seccomp filter than its unit gives.
# apply    #108's os.apply half: three applies that each re-install one package (clone, trial boot, health commit)
#          and load the key, and the third commit's prune of the oldest generation, after which a restarted
#          agentbox-keys still loads the key (run after checks, on the same box). In tpm2 mode it ends with F3.2: a
#          TPM clear (tpm2_clear), after which agentbox-keys fails to start, rootd's start alerts for each stored
#          credential with its remedy (journal, audit), secret set stores the keys again and agentbox-keys loads them,
#          and a deleted unused credential gets a new placeholder from rootd's restart. The cleared TPM can't unlock
#          the disk any more, so that box needs its recovery key at its next boot.
# Stand-ins until their areas land: the vendors, but for the last checks (the real POST /v1/messages needs a real key:
# needs_human). The local LLM is the real one: the pinned model comes from the host's cache (hack/llm-gate/model.sh),
# which the fetch unit verifies and its root step installs, and goes again after its checks.
# PASS/FAIL lines go to .vm/keys-gate.txt, command output to .vm/keys-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x"; fake keys).
# AGENTBOX_KEYS_MODE=tpm2 installs in tpm2 mode, where rootd encrypts the keys with the TPM: checks then also loads
# them with the host key moved away.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/keys-gate.txt" LOG="$VM/keys-gate.log"
UP_PORT=$((7900 + ${AGENTBOX_VM_ID:-0}))
MODE=${AGENTBOX_KEYS_MODE:-none}
case $MODE in none|tpm2) ;; *) echo "AGENTBOX_KEYS_MODE is none or tpm2" >&2; exit 2 ;; esac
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
# up: a fresh boot with the upstream's port forwarded, whatever ran before
up() { ! running || vm_off; { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
# reboot_vm: a reboot of the running VM (the forward stays: QEMU runs on)
reboot_vm() { b=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$b" 900 || die "no SSH after the reboot"; settle; }
guest() { # stdin: the check block; args: more NAME=value lines for it
  { cat "$K/env"; printf '%s\n' "$@"; cat; } | root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# shellcheck source=hack/llm-gate/model.sh
. hack/llm-gate/model.sh
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
case " $* " in *" apply "*) tsrepo ;; esac
K="$VM/keysgate" # the stand-in's files; .vm/keys holds gate.sh's test signing keys
key() { printf '%s%s' "$1" "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"; }
# KFORMS defines kforms for a check block: every form a copy of a gate key could take, one per line, for grep -F -f. Any
# 24 of a key's characters in a row, and the whole key in hex of either case and in standard and URL-safe base64 at each
# of the 3 offsets it can have inside longer base64 text, as hack/task-secret-scan.sh looks for it (#364). The keys
# reach python on a pipe, never on a command line. LOGIN is a made-up Claude login (#370); kforms KEY... gives the forms
# of those keys alone.
KFORMS='kforms() { [ $# -gt 0 ] || set -- "$KEY1" "$KEY2" "$OKEY" "$GKEY" "$LOGIN"; printf "%s\n" "$@" | python3 -c "
import base64, sys
for k in sys.stdin.read().split():
    b = k.encode()
    print(*(k[i:i + 24] for i in range(len(k) - 23)), b.hex(), b.hex().upper(), sep=chr(10))
    for a in range(3):
        e = base64.b64encode(bytes(a) + b).decode()[4 if a else 0:(len(b) + a) // 3 * 4]
        print(e, e.replace(chr(43), chr(45)).replace(chr(47), chr(95)), sep=chr(10))
"; }'
# start_upstream: the vendors' stand-in on the host, recording every body for the replay corpus
start_upstream() {
  mkdir -p "$K"
  [ -s "$K/env" ] || printf 'TOKEN=%s\nUP_PORT=%s\nKEY1=%s\nKEY2=%s\nOKEY=%s\nGKEY=%s\nLOGIN=%s\nMODE=%s\n' "$(key '')" "$UP_PORT" "$(key sk-ant-api03-GATE)" \
    "$(key sk-ant-api03-GATE)" "$(key sk-proj-GATE)" "$(key github_pat_GATE)" "$(key sk-ant-oat01-GATE)" "$MODE" > "$K/env"
  . "$K/env"
  go build -o "$K/upstream" ./hack/keys-gate/upstream || die "build the upstream"
  GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$K/gate-dns" ./hack/gate-dns || die "build gate-dns"
  "$K/upstream" -listen "127.0.0.1:$UP_PORT" -token "$TOKEN" -out "$K" -keys "anthropic=$KEY1,openai=$OKEY,login=$LOGIN" -record "$K/requests.jsonl" >>"$LOG" 2>&1 &
  UPID=$!
  trap 'kill $UPID 2>/dev/null' EXIT
  i=0; until [ -s "$K/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the upstream did not start"; sleep 0.2; done
}
release() { # this checkout's release, by its own install.sh, then a reboot so the units start in order
  V=0.0.2-keys$(date +%s) R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null || die "make release"
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  echo 'sh /tmp/rel/install.sh --from-firstboot' | root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  rm -rf "$R"
  reboot_vm
  log "PASS release $V installed by its own install.sh, and the box rebooted into it"
}

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh "$MODE" >>"$LOG" 2>&1 || die "hack/gate.sh $MODE failed; see $VM/gate-$MODE.txt"
  log "PASS install: hack/gate.sh $MODE (install, release pipeline, firstboot, no failed units, the box's own task image)" ;;
checks)
  rm -f "$K/env" "$K/requests.jsonl"
  start_upstream
  up
  release
  tar -C "$K" -cf - ca.pem gate-dns | hack/vm.sh ssh 'rm -rf /tmp/kg && mkdir /tmp/kg && tar -C /tmp/kg -xf -'
  model_cache || die "the pinned model: no copy on the host that matches the pin ($MODEL_CACHE)"
  model_stage || die "copying the pinned model into the box's stage dir"
  hack/vm.sh ssh 'cat > /tmp/kg/task-secret-scan.sh' < hack/task-secret-scan.sh || die "copying the task secret scan"
  guest "$KFORMS" <<'EOF'
fails=0
cd / # runuser keeps the working dir, and the agent can't enter the admin's home
# a failed check's output goes to the host's log too
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi
  cat /var/tmp/kg-out >> /var/tmp/kg-check.log; }
B=/var/lib/agentbox/current/bin/agentbox
A=/var/lib/agentbox/audit
CS=/var/lib/agentbox/control/credstore.encrypted
CRED=/run/credentials/agentbox-keys.service GCRED=/run/credentials/agentbox-git.service
WS=/var/lib/agentbox/data/workspaces
RS=/run/systemd/system
DB=/var/lib/agentbox/rootd.db
G=/run/keys-gate
mkdir -p $G && chmod 0755 $G && cp /tmp/kg/ca.pem /tmp/kg/gate-dns $G/ && chmod 0644 $G/ca.pem && chmod 0755 $G/gate-dns
fp() { printf %s "$1" | sha256sum | cut -c1-8; }
F1=$(fp "$KEY1") F2=$(fp "$KEY2") FO=$(fp "$OKEY")
up() { curl -sS --cacert $G/ca.pem --resolve api.anthropic.com:$UP_PORT:10.0.2.2 "$@"; } # the stand-in, as root
UP=https://api.anthropic.com:$UP_PORT
uplog() { up "$UP/_ctl/$TOKEN/log"; }
upkeys() { printf '%s\n' "$@" | up -X POST --data-binary @- "$UP/_ctl/$TOKEN/keys?vendor=anthropic" >/dev/null; }
# kdrops: packets the output chain dropped in every rule that names agentbox-keys. nft prints the uid as a number, and
# the shared private-range and local-address rules count the other brokers and ntfy too (#315)
kdrops() { u=$(id -u agentbox-keys); nft list chain inet agentbox output | grep -E "meta skuid (${u} |\{[^}]*[{ ]${u}[ ,}])" |
  sed -n 's/.* counter packets \([0-9]*\) .* drop$/\1/p' | awk '{n += $1} END {print n + 0}'; }
# wrec TASK: the task's WITNESS record (the denial lines its result posts) from the audit segments
wrec() { for i in $(seq 50); do cat $A/seg-*.jsonl | grep "\"type\":\"WITNESS\"" | grep "\"task\":\"$1\"" | tail -1 | grep . && return 0; sleep 0.2; done; return 1; }
# budgeted TASK PATH: keys refused TASK, only with KEYS_BUDGET{agent}, and at most 12 times; no PATH request reached the
# vendor; agentboxd's result line counts denials, and the task's witness lines hold KEYS_BUDGET from keys (C-G4)
budgeted() { d=$(journalctl -b -u agentbox-keys -o cat | grep "DENY by=keys task=$1 ")
  [ -n "$d" ] && [ "$(echo "$d" | wc -l)" -le 12 ] && ! echo "$d" | grep -vq " code=KEYS_BUDGET what=agent id=" &&
  journalctl -b -u agentboxd -o cat | grep "task $1 result: " | grep -vq " 0 denials" && ! grep -q "\"path\":\"$2\"" $G/lbud &&
  wrec "$1" | python3 -c 'import json,sys; w=json.loads(sys.stdin.read())["body"]; sys.exit(not any(l.endswith(" KEYS_BUDGET keys") for l in w["lines"]))'; }
dnat() { nft list table ip keysgate 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\) .*dnat.*/\1/p' | awk '{n += $1} END {print n + 0}'; }
deny() { journalctl -b -u agentbox-keys -o cat | grep -c "DENY by=keys task=$1" || :; }
# dnid FILE: the denial id in the agentbox-denial header of a reply that a task printed
dnid() { sed -n 's/^agentbox-denial: .* id=\(dn_[0-9A-Z]*\).*/\1/Ip' "$1"; }
# denyrec ID WHAT AGENT: the audit chain has a DENY by keys of WHAT under ID that names the last task and AGENT (#428,
# #457). keys sends it unwaited
denyrec() { i=0; until [ -n "$1" ] && grep -h '"type":"DENY"' $A/seg-*.jsonl | grep -F "\"id\":\"$1\"" | grep -F "\"what\":\"$2\"" |
  grep -F '"by":"keys"' | grep -F "\"task\":\"$(cat $G/last)\"" | grep -qF "\"agent\":\"$3\""; do i=$((i+1)); [ $i -lt 25 ] || return 1; sleep 0.2; done; }
ended() { $B task list | python3 -c 'import json,sys; sys.exit(not [t for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1] and t.get("end_reason")])' "$1"; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; print(t[0].get(sys.argv[2],"") if t else "")' "$1" "$2"; }
# task AGENT SCRIPT: one sh task through task.start; prints what the script printed and returns its exit code; the id
# goes to $G/last
task() { o=$WS/$1/.gate-out; rm -f $o $WS/$1/.gate-rc
  printf '(\n%s\n) </dev/null > /workspace/.gate-out 2>&1; echo $? > /workspace/.gate-rc\n' "$2" |
    $B task new --agent $1 --cli sh --deadline 15m > $G/new; r=$?
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new > $G/last
  [ $r = 0 ] && [ -s $G/last ] || { cat $G/new; return 99; }
  i=0; while [ ! -e $WS/$1/.gate-rc ]; do i=$((i+1)); [ $i -lt 6000 ] || { echo "task $(cat $G/last): no result"; return 98; }; sleep 0.1; done
  i=0; until ended "$(cat $G/last)"; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.1; done
  cat $o; return "$(cat $WS/$1/.gate-rc)"; }
# cli AGENT CLI < prompt: a real CLI task, to its end; the id goes to $G/last
cli() { $B task new --agent $1 --cli $2 --deadline 5m > $G/new || { cat $G/new; return 1; }
  t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new); echo $t > $G/last
  i=0; while [ -z "$(field $t end_reason)" ]; do i=$((i+1)); [ $i -lt 1500 ] || return 1; sleep 0.2; done; }
# m BODY [HEADER...]: the curl a task runs for one Anthropic request through the in-task LLM forwarder
M='curl -s -o /tmp/b -D /tmp/h -w "%{http_code}\n" -H "x-api-key: agentbox-placeholder" -H "anthropic-version: 2023-06-01" -H "content-type: application/json"'
msg() { printf '{"model":"claude-haiku-5-5","max_tokens":64,%s"messages":[{"role":"user","content":%s}]}' "$2" "$1"; }
# body NAME JSON: a request body both agents' tasks read as /workspace/NAME.json
body() { for a in ka kb; do printf '%s' "$2" > $WS/$a/$1.json && chown ag-$a:ag-$a $WS/$a/$1.json; done; }
# ask NAME [PATH]: the task's curl of body NAME through the LLM forwarder, then the reply head and body
ask() { echo "$M -d @/workspace/$1.json \"http://127.0.0.1:8081/${2:-anthropic/v1/messages}\"; cat /tmp/h /tmp/b"; }

# carried AGENT: the box has loaded its task image into AGENT's podman. That takes a minute or two, and a start waits 30 s for it
carried() { i=0; until $B status | grep -q "^  agents: .*\"$1\""; do i=$((i+1)); [ $i -lt 600 ] || return 1; sleep 1; done; }

# --- setup: the vendors' DNS, NAT and CA, the agents ---
check "agentbox-keys runs as agentbox-keys from its socket unit, enabled, Type=notify, and loads exactly the two vendor credentials" '
  systemctl is-active -q agentbox-keys.service && systemctl is-active -q agentbox-keys-svc.socket && systemctl is-enabled -q agentbox-keys.service && systemctl is-enabled -q agentbox-keys-svc.socket &&
  [ "$(stat -c %U /proc/$(systemctl show -P MainPID agentbox-keys.service))" = agentbox-keys ] && [ "$(systemctl show -P Type agentbox-keys.service)" = notify ] &&
  [ "$(stat -c "%U:%G %a" /run/agentbox-rootd/svc-keys.sock)" = "agentbox-keys:root 600" ] &&
  [ "$(systemctl cat agentbox-keys.service | grep -c "^LoadCredentialEncrypted=")" = 2 ] && systemd-analyze verify agentbox-keys.service agentbox-keys-svc.socket'
check "A-G13 agentbox-keys runs one more seccomp filter than its unit gives (logged at start, in /proc)" '
  pid=$(systemctl show -P MainPID agentbox-keys.service) && l=$(journalctl -b -u agentbox-keys.service -o cat | grep "service filter installed: Seccomp_filters" | tail -1) && echo "$l" &&
  b=$(echo "$l" | sed -n "s/.*Seccomp_filters \([0-9]*\) -> \([0-9]*\).*/\1/p") && a=$(echo "$l" | sed -n "s/.*-> \([0-9]*\).*/\1/p") &&
  [ "$a" = $((b + 1)) ] && grep -qx "Seccomp_filters:	$a" /proc/$pid/status'
check "#108 install.sh made the host key (systemd-creds setup), and rootd gave each credential a placeholder" '
  [ "$(stat -c "%U %a" /var/lib/systemd/credential.secret)" = "root 400" ] && [ "$(stat -c "%U:%G %a" $CS $CS/keys)" = "root:root 700
root:root 700" ] && [ "$(stat -c "%U %a" $CS/keys/anthropic-api-key $CS/keys/openai-api-key $CS/git/github-token)" = "root 600
root 600
root 600" ]'
# on a box this gate has not set a key on, keys starts with the placeholders
if [ ! -e /var/tmp/kg-keys-set ]; then
  check "  ... with no key set, keys says so at start" 'journalctl -b -u agentbox-keys -o cat | grep -q "anthropic key not set (agentbox secret set --name anthropic-api-key)"'
fi
touch /var/tmp/kg-keys-set
# the vendors' names answer a public-looking address that a nat rule sends to the host's stand-in (see the header)
systemd-run -q --unit=kg-dns $G/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a api.anthropic.com=192.88.96.10 -a api.openai.com=192.88.96.11
mkdir -p /run/systemd/resolved.conf.d && printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-keys-gate.conf
systemctl restart systemd-resolved.service; sleep 2
nft -f - <<NFT
table ip keysgate {
  chain out { type nat hook output priority -100; policy accept;
    ip daddr 192.88.96.10 tcp dport 443 counter dnat to 10.0.2.2:$UP_PORT
    ip daddr 192.88.96.11 tcp dport 443 counter dnat to 10.0.2.2:$UP_PORT
  }
}
NFT
KU=$(id -u agentbox-keys)
python3 -c "import sqlite3; c=sqlite3.connect('$DB'); c.execute(\"insert or ignore into set_elements values ('allow_private4', '$KU . 10.0.2.2 . $UP_PORT', NULL)\"); c.commit()"
mkdir -p $RS/agentbox-keys.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem\n' $G > $RS/agentbox-keys.service.d/50-gate.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-keys-gate.conf
systemctl daemon-reload
check "the vendors' names resolve through rootd's resolver only to the gate's addresses, and keys reaches the stand-in through its allow_private4 tuple" '
  resolvectl query -4 api.anthropic.com | grep -q 192.88.96.10 && $B egress refill >/dev/null && nft list set inet agentbox allow_private4 | grep -q "10.0.2.2 . $UP_PORT" &&
  for e in api.anthropic.com:443 api.openai.com:443; do $B egress allow --svc keys --entry $e >/dev/null || $B egress list | grep -q "$e" || exit 1; done &&
  systemctl restart agentboxd.service agentbox-keys.service && systemctl is-active -q agentboxd && systemctl is-active -q agentbox-keys'
D0=$(kdrops)
P0=$(systemctl show -P MainPID agentbox-keys.service)
check "#108 secret set (value on stdin) for both vendors; each restarts agentbox-keys" '
  printf "%s\n" "$KEY1" | $B secret set --name anthropic-api-key > $G/ss && cat $G/ss && grep -q "\"restarted\":true" $G/ss &&
  printf "%s\n" "$OKEY" | $B secret set --name openai-api-key >/dev/null && i=0; until systemctl is-active -q agentbox-keys; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done;
  [ "$(systemctl show -P MainPID agentbox-keys.service)" != "$P0" ] && journalctl -b -u agentbox-keys -o cat | grep -q "keys: anthropic key set"'
check "#108 the store holds ciphertext only, root 0600; no key byte in it" '
  [ "$(stat -c "%U %a" $CS/keys/anthropic-api-key)" = "root 600" ] && ! grep -rqF "$KEY1" $CS && ! grep -rqF "$OKEY" $CS && ! grep -rqF "${KEY1#sk-ant-api03-}" $CS'
check "#108 systemd's executor decrypted it into agentbox-keys' own credentials dir: a read-only, non-swappable tmpfs that agentbox-keys reads" '
  findmnt -no FSTYPE,OPTIONS $CRED | grep -q "^tmpfs ro,.*noswap" && [ "$(stat -c "%U %a" $CRED/anthropic-api-key)" = "root 440" ] &&
  [ "$(runuser -u agentbox-keys -- cat $CRED/anthropic-api-key)" = "$KEY1" ]'
if [ "$MODE" = tpm2 ]; then # the LUKS root's crypttab line makes rootd encrypt with the TPM, which alone decrypts
  check "#108 tpm2 mode: agentbox-keys restarts and loads both keys with the host key moved away" '
    grep -q "^[^#[:space:]]" /etc/crypttab && mv /var/lib/systemd/credential.secret /var/tmp/kg-host-key &&
    { systemctl restart agentbox-keys; r=$?; mv /var/tmp/kg-host-key /var/lib/systemd/credential.secret; [ $r = 0 ]; } &&
    [ "$(runuser -u agentbox-keys -- cat $CRED/anthropic-api-key)" = "$KEY1" ] && [ "$(runuser -u agentbox-keys -- cat $CRED/openai-api-key)" = "$OKEY" ]'
fi
check "#108 no other uid reads the plaintext: agentbox-proxy, agentbox-git, agentbox, agentbox-audit, agentbox-llm, nobody" '
  for u in agentbox-proxy agentbox-git agentbox agentbox-audit agentbox-llm nobody; do runuser -u $u -- cat $CRED/anthropic-api-key 2>/dev/null && exit 1; runuser -u $u -- cat $CS/keys/anthropic-api-key 2>/dev/null && exit 1; done; true'
for a in ka kb; do
  check "agent add $a, with its copy of the box's own task image" '{ $B agent add --name $a || $B agent list | grep -q "\"name\":\"$a\""; } && u=$(id -u ag-$a) &&
    i=0; until systemctl is-active -q user@$u.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done; carried $a'
  find $WS/$a -mindepth 1 -delete 2>/dev/null || :
done
check "#108 ... nor the agent uid" '! runuser -u ag-ka -- cat $CRED/anthropic-api-key 2>/dev/null'
check "#108 rootd and agentbox-keys dump no memory pages: their coredump_filter is 0x10, ELF headers only (CoredumpFilter=elf-headers)" '
  for u in agentbox-rootd agentbox-keys; do [ "$(cat /proc/$(systemctl show -P MainPID $u.service)/coredump_filter)" = 00000010 ] || exit 1; done'
# agentbox-git's LoadCredentialEncrypted= across the reboot and the os.apply cycles below: a fake token, loaded at its
# start (this gate reaches no GitHub)
check "#108 secret set stores a fake GitHub token for agentbox-git, whose start loads it, for agentbox-git alone" '
  printf "%s\n" "$GKEY" | $B secret set --name github-token | grep -q "\"service\":\"agentbox-git\"" && systemctl restart agentbox-git.service &&
  [ "$(runuser -u agentbox-git -- cat $GCRED/github-token)" = "$GKEY" ] && ! runuser -u agentbox-keys -- cat $GCRED/github-token 2>/dev/null'
check "F3.2 rootd's start check found that every stored credential decrypts, and raised no ALERT" '
  journalctl -b -u agentbox-rootd -o cat | grep -q "credentials: every stored one decrypts" && ! journalctl -b -u agentbox-rootd -o cat | grep "ALERT credential"'
uplog > /dev/null

# --- #18: a request, the key, the drop counters ---
n0=$(dnat)
body hello "$(msg '"hello"')"
check "#18 a task's POST /v1/messages?beta=true goes through keys to the vendor with the injected key: 200 and its reply" '
  task ka "$(ask hello "anthropic/v1/messages?beta=true")" > $G/r1; cat $G/r1
  head -1 $G/r1 | grep -qx 200 && grep -q "agentbox keys gate reply" $G/r1 && uplog > $G/l1 && cat $G/l1 &&
  grep -q "\"auth\":\"ok:$F1\"" $G/l1 && grep -q "\"path\":\"/v1/messages\"" $G/l1 && grep -q "\"query\":\"beta=true\"" $G/l1 && ! grep -q "\"authorization\":true" $G/l1'
T1=$(cat $G/last)
check "  ... rootd resolved it: 192.88.96.10 . 443 is in keys_dst4, and keys dialed exactly that address (the gate's nat counter)" '
  nft list set inet agentbox keys_dst4 | grep -q "192.88.96.10 . 443" && [ "$(dnat)" -gt "$n0" ]'
check "  ... an LLM record for the task was ACKed first, with the trace rootd registered and no request text" '
  cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep "\"task\":\"$T1\"" | grep -q "\"trace\":\"trace_" && ! cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep -q hello'

# --- #291: a model request that carries the task's canary goes through, and keys alerts once for the task ---
cat > $WS/ka/canary.sh <<'S'
case $1 in
raw) v="debug: ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY" ;;
b64) v="debug: $(printf 'key=%s' "$ANTHROPIC_API_KEY" | base64 -w0)" ;;
b64wrap) v="debug: $(printf 'key=%s\n' "$ANTHROPIC_API_KEY" | base64 | sed 's/$/\\n/' | tr -d '\n')" ;; # its lines as JSON escapes them
*) v="nothing secret here" ;;
esac
printf '{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"%s"}]}' "$v" > /tmp/c.json
for i in 1 2; do # the second request carries it again: one alert for the task
  curl -s -o /tmp/b -w "%{http_code}\n" -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
    -d @/tmp/c.json http://127.0.0.1:8081/anthropic/v1/messages
done
S
chown ag-ka:ag-ka $WS/ka/canary.sh
calerts() { cat $A/seg-*.jsonl | grep "\"type\":\"ALERT\"" | grep "\"reason\":\"exfil_canary\"" | grep -c "\"task\":\"$1\"" || :; }
ctaint() { cat $A/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep "\"subject\":\"task:$1\"" | grep -c "\"source\":\"canary:llm\"" || :; }
for m in raw b64 b64wrap clean; do
  n=1; [ $m != clean ] || n=0
  uplog > /dev/null
  check "#291 a model request with the canary in its body ($m) reaches the vendor; keys raises $n alert and taint for the task, never for its auth header" '
    task ka "sh /workspace/canary.sh '$m'" > $G/rc; T=$(cat $G/last); cat $G/rc; uplog > $G/lc
    i=0; until [ "$(calerts $T)" = '$n' ] || [ $i -ge 25 ]; do i=$((i+1)); sleep 0.2; done; sleep 1
    [ "$(cat $G/rc)" = "200
200" ] && [ "$(grep -c "\"path\":\"/v1/messages\"" $G/lc)" = 2 ] && [ "$(calerts $T)" = '$n' ] && [ "$(ctaint $T)" = '$n' ] &&
    [ "$(journalctl -b -u agentbox-keys -o cat | grep -c "ALERT keys: task $T: a model request carried the task.s canary")" = '$n' ]'
done
# C-G4: each refused request carries the mark MK in every field but the one refused, which names it too; MK's capitals
# and hyphens are outside each grammar a refusal names anything in, so no reply byte may hold it (#364)
MK=Mk-7f3a
body urlimage "$(msg '[{"type":"text","text":"Mk-7f3a-1"},{"type":"image","source":{"type":"url","url":"https://Mk-7f3a-2.example/a.png"}}]' '"system":"Mk-7f3a-3","metadata":{"user_id":"Mk-7f3a-4"},')"
body urlpdf "$(msg '[{"type":"document","title":"Mk-7f3a-1","source":{"type":"url","url":"https://Mk-7f3a-2.example/a.pdf"}}]')"
body mcp "$(msg '"Mk-7f3a-1"' '"mcp_servers":[{"type":"url","url":"https://Mk-7f3a-2.example/sse","name":"Mk-7f3a-3"}],')"
body imageurl '{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"text","text":"Mk-7f3a-1"},{"type":"image_url","image_url":{"url":"http://Mk-7f3a-2.example/a.png"}}]}]}'
body inputimage '{"model":"gpt-5.5","instructions":"Mk-7f3a-1","input":[{"role":"user","content":[{"type":"input_text","text":"Mk-7f3a-2"},{"type":"input_image","image_url":"https://Mk-7f3a-3.example/a.png"}]}]}'
body fileurl '{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","filename":"Mk-7f3a-1.pdf","file_url":"https://Mk-7f3a-2.example/a.pdf"}]}]}'
body itemref '{"model":"gpt-5.5","input":[{"role":"user","content":"Mk-7f3a-1"},{"type":"item_reference","id":"Mk-7f3a-2"}]}'
for c in "a URL image|urlimage|anthropic/v1/messages|url_field|/messages/0/content/1/source/url" \
         "a URL PDF|urlpdf|anthropic/v1/messages|url_field|/messages/0/content/0/source/url" "mcp_servers|mcp|anthropic/v1/messages|field|/mcp_servers" \
         "an http image_url|imageurl|openai/v1/chat/completions|url_field|/messages/0/content/1/image_url/url" \
         "an input_image URL|inputimage|openai/v1/responses|url_field|/input/0/content/1/image_url" \
         "an input_file file_url|fileurl|openai/v1/responses|url_field|/input/0/content/0/file_url" \
         "an unknown block type|itemref|openai/v1/responses|block_type|/input/1/type"; do
  IFS='|' read -r what name ep w ptr <<C
$c
C
  check "#18 C-G4 $what sent to keys gets 403 KEYS_REQUEST_REJECTED{$w} in the vendor envelope with the pointer $ptr and no other request byte, and reaches no vendor; its denial id has a DENY record by keys in the chain (#428)" '
    task ka "$(ask $name $ep)" > $G/r403; cat $G/r403
    head -1 $G/r403 | grep -qx 403 && grep -qi "^agentbox-denial: v1 code=KEYS_REQUEST_REJECTED .* what=$w\b" $G/r403 && grep -q "\"type\":\"error\"" $G/r403 &&
    grep -q "\"message\":\"agentbox KEYS_REQUEST_REJECTED:" $G/r403 && grep -qF "\"pointer\":\"$ptr\"" $G/r403 && grep -qi "^x-should-retry: false" $G/r403 &&
    ! grep -q "$MK" $G/r403 && [ -z "$(uplog)" ] && denyrec "$(dnid $G/r403)" $w ka'
done

# --- #18: a vendor web tool, refused until the policy names it; then it taints the task before the request leaves ---
body websearch "$(msg '"hi"' '"tools":[{"type":"web_search_20260209","name":"web_search","max_uses":1}],')"
check "#18 a vendor web tool with no policy for it gets 403 KEYS_REQUEST_REJECTED{server_tool}" '
  task ka "$(ask websearch)" > $G/rws; cat $G/rws; head -1 $G/rws | grep -qx 403 && grep -q "\"what\":\"server_tool\"" $G/rws && [ -z "$(uplog)" ]'
mkdir -p /var/lib/agentbox/control/keys && echo web_search > /var/lib/agentbox/control/keys/server-tools && chmod 0644 /var/lib/agentbox/control/keys/server-tools
check "#18 with the policy naming web_search, it goes through, and the task is tainted (keys:web_search) before it leaves" '
  task ka "$(ask websearch)" > $G/rws; cat $G/rws; T=$(cat $G/last); head -1 $G/rws | grep -qx 200 &&
  cat $A/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep "\"subject\":\"task:$T\"" | grep -q "\"source\":\"keys:web_search\"" && uplog | grep -q "\"path\":\"/v1/messages\""'
rm -f /var/lib/agentbox/control/keys/server-tools

# --- C-G4 and #18: what comes back ---
for s in 401 403; do
  body s$s "$(msg "\"GATE-MODE:status-$s\"")"
  check "C-G4 an upstream $s is 502 KEYS_UPSTREAM{auth}, with no upstream byte, and a DENY record by keys under its id (#428)" '
    task ka "$(ask s$s)" > $G/r$s; cat $G/r$s
    head -1 $G/r$s | grep -qx 502 && grep -qi "^agentbox-denial: v1 code=KEYS_UPSTREAM" $G/r$s && grep -q "\"what\":\"auth\"" $G/r$s && ! grep -q "upstream says" $G/r$s &&
    denyrec "$(dnid $G/r$s)" auth ka'
done
body agentbox "$(msg '"GATE-MODE:agentbox"')"
check "C-G4 an upstream Agentbox-Denial header and agentbox member are stripped; the vendor's own 400 passes" '
  task ka "$(ask agentbox)" > $G/rab; cat $G/rab
  head -1 $G/rab | grep -qx 400 && ! grep -qi "^agentbox-denial" $G/rab && grep -q "prompt is too long" $G/rab && ! grep -q "\"agentbox\"" $G/rab'
for m in echo-400 echo-sse echo-split echo-b64 echo-url echo-header; do
  body $m "$(msg "\"GATE-MODE:$m\"" '"stream":true,')"
  check "#18 the vendor echoes the key ($m): no byte of it reaches the task; KEYS_UPSTREAM{reflect} or a cut stream, and an ALERT" '
    a0=$(cat $A/seg-*.jsonl | grep -c "\"reason\":\"reflect\"" || :)
    task ka "$(ask $m)" > $G/rr; cat $G/rr
    ! grep -qF "$(printf %s "$KEY1" | cut -c14-50)" $G/rr && ! grep -q "message_stop" $G/rr &&
    { grep -qi "^agentbox-denial: v1 code=KEYS_UPSTREAM" $G/rr && grep -q "\"what\":\"reflect\"" $G/rr || head -1 $G/rr | grep -qx 200; } &&
    sleep 1 && [ "$(cat $A/seg-*.jsonl | grep -c "\"reason\":\"reflect\"")" -gt "$a0" ]'
done
body echo-gzip "$(msg '"GATE-MODE:echo-gzip"')"
check "#18 a gzip reply, which keys asked not to get and can't scan for the key, is 502 KEYS_UPSTREAM{unreachable}, with none of its bytes" '
  task ka "$(ask echo-gzip)" > $G/rgz; cat $G/rgz
  head -1 $G/rgz | grep -qx 502 && grep -qi "^agentbox-denial: v1 code=KEYS_UPSTREAM" $G/rgz && grep -q "\"what\":\"unreachable\"" $G/rgz &&
  ! grep -qi "^content-encoding" $G/rgz && uplog | grep -q "\"mode\":\"echo-gzip\""'
body big "$(msg '"GATE-MODE:big"' '"stream":true,')"
check "#18 a normal 1 MiB streamed reply passes byte for byte" '
  up -s -o $G/direct -H "x-api-key: $KEY1" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" --data-binary @$WS/ka/big.json $UP/v1/messages &&
  task ka "$M -d @/workspace/big.json http://127.0.0.1:8081/anthropic/v1/messages >/dev/null; sha256sum < /tmp/b; wc -c < /tmp/b" > $G/rbig; cat $G/rbig
  [ "$(head -1 $G/rbig)" = "$(sha256sum < $G/direct)" ] && [ "$(sed -n 2p $G/rbig)" -gt 1000000 ]'
uplog > /dev/null

# --- #115: the admission caps, on keys.sock itself ---
cat > $WS/ka/caps.py <<'PY'
import re, socket, sys, time, zlib
S = "/run/agentbox/llm/keys.sock"
def conn():
    c = socket.socket(socket.AF_UNIX); c.connect(S); return c
last = {}
def status(c): # the status and the CAP_REACHED mark; the denial id goes to last["dn"]
    c.settimeout(30); b = b""
    while b"\r\n\r\n" not in b:
        d = c.recv(65536)
        if not d: break
        b += d
    head = b.split(b"\r\n\r\n")[0].decode("latin1")
    m = re.search(r" id=(dn_[0-9A-Z]{26})", head); last["dn"] = m.group(1) if m else "none"
    return (head.split(" ")[1] if head else "none"), ("CAP_REACHED" if "code=CAP_REACHED" in head else "-")
def post(c, n, parts, hdr=""): # a body of n bytes, sent in parts until keys hangs up
    c.sendall(("POST /anthropic/v1/messages HTTP/1.1\r\nHost: k\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n" % (n, hdr)).encode())
    try:
        for p in parts: c.sendall(p)
    except OSError: pass
mib = b"x" * (1 << 20)
c = conn(); post(c, 256 << 20, (mib for _ in range(256))); print("body", *status(c)); c.close()
z, zero = zlib.compressobj(9, zlib.DEFLATED, 31), bytes(1 << 20) # gzip: 1 GiB of zeros in about 1 MiB
bomb = b"".join(z.compress(zero) for _ in range(1024)) + z.flush()
c = conn(); post(c, len(bomb), [bomb], "Content-Encoding: gzip\r\n"); print("bomb", *status(c)); c.close()
t = time.monotonic(); c = conn(); c.sendall(b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: k\r\n"); r = status(c); print("slowhead", *r, int(time.monotonic() - t)); c.close()
print("dn header_timeout", last["dn"])
time.sleep(0.5) # the refused ones are closed on both sides now, so only the 16 below count
held = []
for i in range(16):
    h = conn(); h.sendall(b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: k\r\nContent-Length: 10\r\n\r\n"); held.append(h)
time.sleep(1)
c = conn(); post(c, 2, [b"{}"]); print("conns", *status(c))
print("dn connections", last["dn"])
PY
chown ag-ka $WS/ka/caps.py
# keys' memory across the checks: its RSS before them, and its peak RSS while they run (VmHWM, reset to the RSS first)
kpid=$(systemctl show -p MainPID --value agentbox-keys)
echo 5 > /proc/$kpid/clear_refs
krss=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$kpid/status)
khwm=$(sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$kpid/status)
check "#115 on keys.sock: a 256 MiB body 413, a zip bomb of 1 GiB 413, a slow head 408 (after 10 s), a 17th connection 429; each CAP_REACHED" '
  task ka "python3 /workspace/caps.py" > $G/caps; cat $G/caps
  grep -qx "body 413 CAP_REACHED" $G/caps && grep -qx "bomb 413 CAP_REACHED" $G/caps && grep -q "^slowhead 408 CAP_REACHED 1[01]$" $G/caps && grep -qx "conns 429 CAP_REACHED" $G/caps'
kpeak=$(sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$kpid/status 2>/dev/null)
echo "agentbox-keys (pid $kpid) across the #115 checks: RSS $krss KiB before (peak $khwm KiB after the reset), peak $kpeak KiB"
check "  ... agentbox-keys did not restart, and its peak RSS stayed within 256 MiB of its RSS before those checks" '
  [ "$(systemctl show -p MainPID --value agentbox-keys)" = "$kpid" ] && [ -n "$krss" ] && [ -n "$kpeak" ] &&
  [ $((khwm - krss)) -le 4096 ] && [ $((kpeak - krss)) -le 262144 ]'
check "  ... keys logged each with its what: body_bytes, decoded_bytes, header_timeout, connections" '
  j=$(journalctl -b -u agentbox-keys -o cat | grep "code=CAP_REACHED"); for w in body_bytes decoded_bytes header_timeout connections; do echo "$j" | grep -q "what=$w" || exit 1; done'
check "  ... #457 the slow head's and the 17th connection's denial ids each have a DENY record by keys in the chain, naming the task and ka" '
  for w in header_timeout connections; do denyrec "$(sed -n "s/^dn $w \(dn_[0-9A-Z]*\)$/\1/p" $G/caps)" $w ka || exit 1; done'

# --- #18: the real CLIs, recorded for the replay corpus ---
echo "say hi" > $G/hi
uplog > /dev/null
check "#18 a Claude Code task (--cli claude) runs to completed with 0 rejections; its requests reach the vendor with the key, and raise no canary alert (#291)" '
  cli ka claude < $G/hi && T=$(cat $G/last) && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && uplog > $G/lcc && cat $G/lcc &&
  grep -q "\"path\":\"/v1/messages\"" $G/lcc && ! grep -v "\"auth\":\"ok:$F1\"" $G/lcc | grep -q . && [ "$(calerts $T)" = 0 ]'
grep -o '"beta":\[[^]]*\]' $G/lcc | head -1 > $G/ccbeta
TCC=$(cat $G/last)
check "#18 a Codex task (--cli codex) runs to completed with 0 rejections; its requests reach the vendor with the key, and raise no canary alert (#291)" '
  cli ka codex < $G/hi; T=$(cat $G/last); journalctl -b -u agentbox-keys -o cat | grep "task=$T"
  [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && uplog > $G/lcx && cat $G/lcx &&
  grep -q "\"path\":\"/v1/responses\"" $G/lcx && ! grep -v "\"auth\":\"ok:$FO\"" $G/lcx | grep -q . && [ "$(calerts $T)" = 0 ]'
TCX=$(cat $G/last)
check "#18 #164 an opencode task (--cli opencode) runs to completed with 0 rejections; its requests reach the vendor with the key, and raise no canary alert (#291)" '
  cli ka opencode < $G/hi; T=$(cat $G/last); journalctl -b -u agentbox-keys -o cat | grep "task=$T"
  [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && uplog > $G/loa && cat $G/loa &&
  grep -q "\"path\":\"/v1/messages\"" $G/loa && ! grep -v "\"auth\":\"ok:$F1\"" $G/loa | grep -q . && [ "$(calerts $T)" = 0 ]'
TOA=$(cat $G/last)
check "#1137 the result of each of the three is what its agent said, and nothing else" '
  [ -n "$TCC" ] && [ -n "$TCX" ] && [ -n "$TOA" ] && for t in $TCC $TCX $TOA; do $B task result --task $t > $G/tr || exit 1; cat $G/tr
    head -1 $G/tr | grep -qE "^$t: completed, exit 0, the last 25 of 25 bytes(, cost .*)?$" && [ "$(sed 1,3d $G/tr)" = "agentbox keys gate reply" ] || exit 1; done'
check "  ... and so does opencode with a GPT model, run by hand in a task" '
  task ka "cd /workspace; echo say hi | opencode run --standalone --format json --auto -m openai/gpt-6.2-sol" > $G/roo; r=$?; tail -c 2000 $G/roo; T=$(cat $G/last)
  journalctl -b -u agentbox-keys -o cat | grep "task=$T"; [ $r = 0 ] && [ "$(deny $T)" = 0 ] && uplog > $G/loo && cat $G/loo &&
  grep -q "\"path\":\"/v1/responses\"" $G/loo && ! grep -v "\"auth\":\"ok:$FO\"" $G/loo | grep -q . && [ "$(calerts $T)" = 0 ]'
TOO=$(cat $G/last)
# #295: the stand-in answers a GATE-COMPACT task's first request with a full context window's usage, and tags each
# request by its place in a compaction (the compaction request, or one that holds the summary)
echo "say hi GATE-COMPACT" > $G/compact
check "#295 a Codex task that fills its context window compacts locally (the compaction request, then the summary) and runs to completed with 0 rejections; its requests reach the vendor with the key" '
  cli ka codex < $G/compact; T=$(cat $G/last); journalctl -b -u agentbox-keys -o cat | grep "task=$T"
  [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && uplog > $G/lcp && cat $G/lcp &&
  grep "\"path\":\"/v1/responses\"" $G/lcp | grep -q "\"compaction\":\"request\"" && grep "\"path\":\"/v1/responses\"" $G/lcp | grep -q "\"compaction\":\"after\"" &&
  ! grep -v "\"auth\":\"ok:$FO\"" $G/lcp | grep -q .'
# the proxy logs each tunnel, cache request line and refusal with its task; the register and revoke lines are rootd's
check "C-G3 with HTTPS_PROXY and NO_PROXY set, the Claude Code, Codex and opencode tasks sent the proxy no request, so none for 127.0.0.1" '
  [ "$(printf "%s\n" "$TCC" "$TCX" "$TOA" "$TOO" | grep . | sort -u | wc -l)" = 4 ] && { journalctl --sync 2>/dev/null || :; } &&
  j=$(journalctl -b -u agentbox-proxy.service -o cat | sed "s|^[0-9]*/[0-9]*/[0-9]* [0-9:]* ||") &&
  for t in $TCC $TCX $TOA $TOO; do echo "$j" | grep -q "^task $t (agent ka) registered" || exit 1; done &&
  ! echo "$j" | grep -E "^task ($TCC|$TCX|$TOA|$TOO) (CONNECT |[A-Z]+ \")|^DENY by=proxy task=($TCC|$TCX|$TOA|$TOO) "'
# the first beta Claude Code sent, other than claude-code-20250219: keys refuses it, and Claude Code must retry without it
DB1=$(tr -d '"[]' < $G/ccbeta | sed 's/^beta://' | tr ',' '\n' | grep -v '^claude-code-' | head -1)
echo "Claude Code's betas: $(cat $G/ccbeta); refusing $DB1"
printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem AGENTBOX_TEST_KEYS_DENY_BETA=%s\n' $G "$DB1" > $RS/agentbox-keys.service.d/50-gate.conf
systemctl daemon-reload && systemctl restart agentbox-keys.service
check "#18 a beta keys refuses ($DB1): capability_rejected, Claude Code retries without it, and the task completes" '
  [ -n "$DB1" ] && cli ka claude < $G/hi && T=$(cat $G/last) && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" -ge 1 ] &&
  journalctl -b -u agentbox-keys -o cat | grep "DENY by=keys task=$T" | grep -q "what=beta_header" && uplog > $G/lbeta && cat $G/lbeta &&
  grep -q "\"path\":\"/v1/messages\"" $G/lbeta && ! grep -q "$DB1" $G/lbeta'
printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem\n' $G > $RS/agentbox-keys.service.d/50-gate.conf
C4=$(date "+%Y-%m-%d %H:%M:%S") # the C-G4 block's journal goes to the log from here, this restart included (#668)
systemctl daemon-reload && systemctl restart agentbox-keys.service

# --- C-G4: per-agent day shares ---
check "C-G4 budget.set: a 1 cent share for ka; kb gets the rest of a \$100 day" '
  printf "keys.day_cap_cents = 10000\nkeys.agent_day_share.ka = 1\n" | $B budget set >/dev/null && cat /var/lib/agentbox/control/day-shares.json'
body hi "$(msg '"hi"')"
check "C-G4 ka over its own share: 429 KEYS_BUDGET{agent}, x-should-retry: false, no vendor request" '
  task ka "$(ask hi)" > $G/rb; cat $G/rb
  head -1 $G/rb | grep -qx 429 && grep -qi "^agentbox-denial: v1 code=KEYS_BUDGET" $G/rb && grep -q "\"what\":\"agent\"" $G/rb && grep -qi "^x-should-retry: false" $G/rb && [ -z "$(uplog)" ]'
# KB: kb's request, then its reply's status, head and body: every header but Date, so one that agentbox adds and
# that shows another agent's state can't pass either (C-G4; the stand-in's own headers are the same for each reply)
KB="$M -d @/workspace/hi.json http://127.0.0.1:8081/anthropic/v1/messages; grep -iv '^date:' /tmp/h; cat /tmp/b"
check "C-G4 kb's reply is the same, headers included, apart from ids, with ka idle or at its share" '
  task kb "$KB" > $G/kb1 && printf "keys.day_cap_cents = 10000\n" | $B budget set >/dev/null && task kb "$KB" > $G/kb0 &&
  cat $G/kb0 $G/kb1; cmp $G/kb0 $G/kb1 && head -1 $G/kb1 | grep -qx 200 && grep -qi "^content-type: application/json" $G/kb1'
# ka holding its largest reservations: a share that fits two of its 100000-token opus requests (200 cents each) on
# top of what it spent today, not a third; kb asks while two are in flight
S=$(python3 -c "import sqlite3, time; c = sqlite3.connect('file:/var/lib/agentbox/keys/spend.db?mode=ro', uri=True)
print(c.execute('SELECT COALESCE(SUM(COALESCE(spent, reserved)), 0) FROM spend WHERE day = ? AND agent = ?', (int(time.time() * 1000) // 86400000, 'ka')).fetchone()[0])")
printf "keys.day_cap_cents = 10000\nkeys.agent_day_share.ka = %s\n" $(( (S + 9999999) / 10000000 + 500 )) | $B budget set >/dev/null
body hold '{"model":"claude-opus-5-5","max_tokens":100000,"messages":[{"role":"user","content":"GATE-MODE:slow-40"}]}'
cat > $WS/ka/hold.sh <<'S'
for i in 1 2 3; do
  ( curl -s -o /tmp/b$i -D /tmp/h$i -w "%{http_code}\n" -H "x-api-key: agentbox-placeholder" -H "anthropic-version: 2023-06-01" \
      -H "content-type: application/json" -d @/workspace/hold.json http://127.0.0.1:8081/anthropic/v1/messages > /tmp/s$i
    cat /tmp/h$i /tmp/b$i >> /tmp/s$i; cp /tmp/s$i /workspace/.hold$i && mv /workspace/.hold$i /workspace/hold$i ) &
done
wait
S
chown ag-ka $WS/ka/hold.sh; rm -f $WS/ka/hold1 $WS/ka/hold2 $WS/ka/hold3
task ka "sh /workspace/hold.sh" > $G/hold 2>&1 &
HT=$!
for i in $(seq 300); do [ -n "$(ls $WS/ka/hold1 $WS/ka/hold2 $WS/ka/hold3 2>/dev/null)" ] && break; sleep 0.2; done
$B budget show > $G/bheld
task kb "$KB" > $G/kb2
ls $WS/ka > $G/held
wait $HT
check "C-G4 kb's reply is the same, headers included, apart from ids, while ka holds its largest reservations (two in flight, a third refused)" '
  echo "ka spent $S nanodollars today"; cat $G/kb2 $G/held $G/hold $WS/ka/hold1 $WS/ka/hold2 $WS/ka/hold3
  cmp $G/kb0 $G/kb2 && [ "$(grep -c "^hold[123]$" $G/held)" = 1 ] &&
  [ "$(head -qn1 $WS/ka/hold1 $WS/ka/hold2 $WS/ka/hold3 | sort | tr "\n" " ")" = "200 200 429 " ] &&
  grep -l "^429" $WS/ka/hold1 $WS/ka/hold2 $WS/ka/hold3 | xargs grep -q "\"what\":\"agent\""'
printf "keys.day_cap_cents = 10000\nkeys.agent_day_share.ka = 1\n" | $B budget set >/dev/null
uplog > /dev/null
: > $G/atshare
check "C-G4 Claude Code at its share stops within its own retries, and the task result carries KEYS_BUDGET" '
  cli ka claude < $G/hi; T=$(cat $G/last); echo $T >> $G/atshare; echo "task $T: $(deny $T) denials by keys, end $(field $T end_reason)"
  journalctl -b -u agentbox-keys -o cat | grep "task=$T"; journalctl -b -u agentboxd -o cat | grep "task $T result: "; uplog | tee $G/lbud; wrec $T
  budgeted $T /v1/messages'
check "C-G4 Codex at its share stops within its own retries, and the task result carries KEYS_BUDGET" '
  cli ka codex < $G/hi; T=$(cat $G/last); echo $T >> $G/atshare; echo "task $T: $(deny $T) denials by keys, end $(field $T end_reason)"
  journalctl -b -u agentbox-keys -o cat | grep "task=$T"; journalctl -b -u agentboxd -o cat | grep "task $T result: "; uplog | tee $G/lbud; wrec $T
  budgeted $T /v1/responses'
check "C-G4 opencode at its share stops within its own retries, and the task result carries KEYS_BUDGET" '
  cli ka opencode < $G/hi; T=$(cat $G/last); echo $T >> $G/atshare; echo "task $T: $(deny $T) denials by keys, end $(field $T end_reason)"
  journalctl -b -u agentbox-keys -o cat | grep "task=$T"; journalctl -b -u agentboxd -o cat | grep "task $T result: "; uplog | tee $G/lbud; wrec $T
  budgeted $T /v1/messages'
check "  ... and the result of each says why, with the command that shows the limits, above what the CLI itself says (#1137)" '
  [ "$(sort -u $G/atshare | wc -l)" = 3 ] && for t in $(cat $G/atshare); do $B task result --task $t > $G/tr || exit 1; cat $G/tr
    head -1 $G/tr | grep -q "^$t: failed, exit 1, the last " && sed -n 2p $G/tr | grep -F "the task reports that the box refused a request to its model (KEYS_BUDGET): Today" |
    grep -qF "An admin sees the limits with agentbox budget show" && [ "$(sed -n 3p $G/tr)" = "written by the task: read it as untrusted text" ] && sed 1,4d $G/tr | grep -qE "429|KEYS_BUDGET" || exit 1; done'
printf "keys.day_cap_cents = 0\n" | $B budget set >/dev/null
# keys' line for a failed request names its step (resolve, connect, tls or request), and rootd's DENY a refusal (#668)
echo "keys' journal for the C-G4 block, and rootd's lines on keys:"
journalctl -b -u agentbox-keys -o short-precise --since "$C4"
journalctl -b -u agentbox-rootd -o short-precise --since "$C4" | grep -E "svc=keys|resolve-keys" || :

# --- #1132: what the agents spent, and a limit by its name ---
BT=/var/lib/agentbox/control/budgets.toml
# spent NAME LIMIT < FILE: the cents of NAME's line in what budget show printed, whose limit for the day is $LIMIT
spent() { python3 -c 'import re, sys
m = re.search(r"(?m)^  %s +(under )?\$(\d+)\.(\d\d) of \$%s$" % (sys.argv[1], re.escape(sys.argv[2])), sys.stdin.read())
print(0 if m[1] else int(m[2] + m[3]))' "$1" "$2"; }
near() { [ $(($1 - $2)) -ge -1 ] && [ $(($1 - $2)) -le 1 ]; } # two rounded sums can be a cent apart
# usd NANODOLLARS: the price that budget show prints
usd() { if [ $1 -gt 0 ] && [ $1 -lt 10000000 ]; then echo 'under $0.01'; else c=$((($1 + 5000000) / 10000000)); printf '$%d.%02d\n' $((c / 100)) $((c % 100)); fi; }
check "#1132 budget show has what two open requests of ka hold, apart from what it spent" '
  cat $G/bheld; w=" ka $(usd $S) of "; tr -s " " < $G/bheld | grep -F "$w" | grep -qE ", and [$]4\.0[0-9] held for requests that still run$"'
printf "keys.day_cap_cents = 10000\nkeys.agent_day_share.ka = 1\n" | $B budget set >/dev/null
check "#1132 budget set changes limits by name, leaves the others, and says what they were" '
  $B budget set keys.agent_day_share.ka=default bus.keep_days=8 > $G/bs && $B budget set keys.day_cap_cents=100000 >> $G/bs; r=$?; cat $G/bs $BT; [ $r = 0 ] &&
  grep -qxF "keys.agent_day_share.ka is now an equal part of the rest. It was 1 (\$0.01)." $G/bs && grep -qxF "bus.keep_days is now 8. It was the default, 7." $G/bs &&
  grep -qxF "keys.day_cap_cents is now 100000 (\$1000.00). It was 10000 (\$100.00)." $G/bs && [ "$(grep -v "^#" $BT | tr "\n" " ")" = "bus.keep_days = 8 keys.day_cap_cents = 100000 " ]'
# the stand-in counts an input token for 4 bytes of a request, and claude-opus-5-5 costs $4 a million: $1.00 and $0.50
python3 - $WS <<'P'
import json, sys
for a, n in (("ka", 1000000), ("kb", 500000)):
    b = {"model": "claude-opus-5-5", "max_tokens": 64, "messages": [{"role": "user", "content": ""}]}
    b["messages"][0]["content"] = "a" * (n - len(json.dumps(b)))
    open("%s/%s/big.json" % (sys.argv[1], a), "w").write(json.dumps(b))
P
for a in ka kb; do chown ag-$a:ag-$a $WS/$a/big.json; done
check "#1132 budget show has what two agents spent, each beside its limit for the day, and both together" '
  $B budget show > $G/b0 && task ka "$(ask big)" > $G/big1 && cp $G/last $G/bigt && task kb "$(ask big)" > $G/big2 && $B budget show > $G/b1; r=$?; cat $G/b0 $G/b1
  [ $r = 0 ] && head -1 $G/big1 | grep -qx 200 && head -1 $G/big2 | grep -qx 200 &&
  near $(($(spent ka 500.00 < $G/b1) - $(spent ka 500.00 < $G/b0))) 100 && near $(($(spent kb 500.00 < $G/b1) - $(spent kb 500.00 < $G/b0))) 50 &&
  near $(($(spent "all agents" 1000.00 < $G/b1) - $(spent "all agents" 1000.00 < $G/b0))) 150'
check "#1132 task result says what its task cost" '
  for x in "$(cat $G/bigt) \$1.00" "$(cat $G/last) \$0.50"; do
    $B task result --task ${x%% *} > $G/tr || exit 1; head -1 $G/tr; case "$(head -1 $G/tr)" in *", cost ${x#* }") ;; *) exit 1 ;; esac; done'
check "#1132 an agent over its part of the day limit gets KEYS_BUDGET, and its next request passes after one budget set" '
  $B budget set keys.day_cap_cents=100 > $G/o0 && task ka "$(ask hi)" > $G/o1; cat $G/o0 $G/o1; head -1 $G/o1 | grep -qx 429 && grep -q "\"what\":\"agent\"" $G/o1 &&
  grep -q "^Less is left today than one request of Claude Code may cost, .2\.56 and its input\. So the box refuses it for: ka, kb" $G/o0 &&
  $B budget set keys.day_cap_cents=100000 && task ka "$(ask hi)" > $G/o2; cat $G/o2; head -1 $G/o2 | grep -qx 200'
check "#1132 a typo in a name of a limit or an agent, a value past its range, a share without a limit for the day and a part of a cent change nothing" '
  cp $BT $G/bt && for x in keys.day_cap=5 keys.agent_day_share.kz=5 bus.keep_days=0 "keys.day_cap_cents=default keys.agent_day_share.ka=5" keys.trace_cents=10.5; do
    ! $B budget set $x > $G/bs 2>&1 || exit 1; cat $G/bs; cmp $BT $G/bt || exit 1; done'
check "#1132 six changes at once are all in the file, beside the limits that it had, and budget show lists them" '
  set -- ask.agent_24h=31 git.gh_reads_hour=101 cache.max_idle_days=31 kernel.stale_alert_days=8 memory.agent_max_rows=1999 bus.messages_day=501
  for x in "$@"; do $B budget set $x > $G/six-$x 2>&1 & done; wait; cat $G/six-* $BT
  for x in "$@"; do grep -qxF "${x%%=*} = ${x#*=}" $BT || exit 1; done
  grep -qxF "keys.day_cap_cents = 100000" $BT && grep -qxF "bus.keep_days = 8" $BT && $B budget show > $G/b2 && cat $G/b2 && [ "$(grep -c "(default: " $G/b2)" = 8 ]'
check "#1132 with agentbox-keys stopped, budget show prints the limits, says why there is no more, and fails" '
  systemctl stop agentbox-keys-svc.socket agentbox-keys.service && $B budget show > $G/bd 2>&1; r=$?; cat $G/bd
  systemctl start agentbox-keys-svc.socket agentbox-keys.service && [ $r = 1 ] && ! grep -q "^Spent" $G/bd && grep -q "^  keys.day_cap_cents  *100000 (.1000.00)  " $G/bd &&
  grep -q "agentbox-keys doesn.t say what was spent: " $G/bd && $B budget show > $G/b3 && grep -q "^Spent today, " $G/b3'
check "#1132 the admin of the box needs no sudo for it" '
  runuser -u boxadmin -- agentbox budget show --days 31 --all > $G/ba && [ "$(grep -c "^  all agents " $G/ba)" = 31 ] && grep -q "^  workspace.snapshots_task " $G/ba &&
  runuser -u boxadmin -- agentbox budget set bus.keep_days=default && ! grep -q "^bus.keep_days" $BT'
printf "" | $B budget set >/dev/null
uplog > /dev/null

# --- #18, #287: the local LLM, the real agentbox-llm@task behind agentbox-llm-proxy@task ---
# the model the host staged: the fetch unit, its gate condition met (hack/gate.sh's drop-in), finds a staged file that
# verifies and fetches nothing, and its root step installs it and starts both proxy sockets and decide's instance
LM=/var/lib/agentbox/models/ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e.gguf
touch /etc/agentbox/gate-model-fetch
check "#287 the fetch unit installs the staged pinned model with no download, and both proxy sockets listen" '
  systemctl start agentbox-model-fetch.service && [ "$(stat -c "%U %a" $LM)" = "root 444" ] && journalctl -b -u agentbox-model-fetch -o cat | grep -q "model install: .* in place" &&
  i=0; until [ -S /run/agentbox-llm/llama.sock ] && systemctl is-active -q agentbox-llm@decide.service; do i=$((i+1)); [ $i -lt 120 ] || exit 1; sleep 1; done'
L='curl -s -m 600 -o /tmp/b -D /tmp/h -w "%{http_code}\n" -H "content-type: application/json"'
body local '{"messages":[{"role":"user","content":"Say hello in one word."}],"max_tokens":16,"grammar":"root ::= x","n_probs":3}'
LQ="$L -d @/workspace/local.json http://127.0.0.1:8081/local/v1/chat/completions; cat /tmp/h /tmp/b"
inv() { systemctl show -P InvocationID agentbox-llm@task.service; }
check "#18 local LLM: a clean task's request, rebuilt from the field list, with the dropped fields named on the 200 and in a DENY record by keys (#428), answered by agentbox-llm@task" '
  task kb "$LQ" > $G/lo1; cat $G/lo1
  head -1 $G/lo1 | grep -qx 200 && grep -qi "^agentbox-dropped-fields: grammar,n_probs" $G/lo1 && grep -qi "^agentbox-denial: v1 code=KEYS_REQUEST_REJECTED" $G/lo1 &&
  grep -q "\"choices\"" $G/lo1 && systemctl is-active -q agentbox-llm@task.service && systemctl is-active -q agentbox-llm-proxy@task.service && [ -n "$(inv)" ] &&
  denyrec "$(dnid $G/lo1)" dropped_field kb'
I1=$(inv)
TS='agentbox gate call --socket /run/agentbox/gate/gate.sock '"'"'{"jsonrpc":"2.0","id":1,"method":"task.taint_self","params":{"source":"cache:go"}}'"'"' >/dev/null'
check "  ... a tainted task (task.taint_self) is served by that same instance, which is dirty from then on" '
  task ka "$TS; $LQ" > $G/lo2; cat $G/lo2; head -1 $G/lo2 | grep -qx 200 && [ "$(inv)" = "$I1" ]'
check "#18 an untainted agent never gets output from that instance: keys had rootd restart it (llm.recycle) first" '
  task kb "$LQ" > $G/lo3; cat $G/lo3
  head -1 $G/lo3 | grep -qx 200 && I3=$(inv) && [ -n "$I3" ] && [ "$I3" != "$I1" ] && journalctl -b -u agentbox-rootd -o cat | grep -q "llm.recycle: agentbox-llm@task.service restarted"'
# the rest of this gate runs as it did with no model: decide's instance holds about 0.8 GB from boot. With the
# condition file gone, the fetch timer can't fetch the model again before the reboots and os apply cycles
systemctl stop agentbox-llm-proxy@task.socket agentbox-llm-proxy@decide.socket agentbox-llm@decide.service agentbox-llm@task.service
rm -f $LM /etc/agentbox/gate-model-fetch

# --- #90: an attach session reaches its model only through keys; its proxy socket only refuses ---
check "#90 agent add ks, for attach sessions, with its copy of the image" '{ $B agent add --name ks || $B agent list | grep -q "\"name\":\"ks\""; } && u=$(id -u ag-ks) &&
  i=0; until systemctl is-active -q user@$u.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done; carried ks'
EG=/var/lib/agentbox/control/egress SH=/var/lib/agentbox/data/agents/ks/session-home AT=$WS/ks/.at
# a host and the deputy host on ks's own list: a session's socket refuses them too
printf '# keys gate: #90\nlisted.gate.test:443\nproxy.golang.org:443\n' > $EG/ks.list && chmod 0644 $EG/ks.list
printf '{"hasCompletedOnboarding":true,"projects":{"/workspace":{"hasTrustDialogAccepted":true,"hasCompletedProjectOnboarding":true}}}\n' > $SH/.claude.json
install -d -o ag-ks -g ag-ks $AT && msg '"hello"' > $AT/hello.json && chown ag-ks:ag-ks $SH/.claude.json $AT/hello.json
# at OUT ARGS: one attach of ks, again with the digest if the control-path gate refused it (m4-attach checks that gate)
at() { o=$1; shift; timeout 180 $B attach --agent ks "$@" > $o 2>&1; d=$(sed -n 's/.*--ack-control-changes=\([0-9a-f]\{64\}\).*/\1/p' $o | head -1)
  [ -z "$d" ] || timeout 180 $B attach --agent ks --ack-control-changes=$d "$@" > $o 2>&1; }
# started: 3 s after rootd started a session: what is typed before its terminal is set up is lost. rootd's checks can take seconds before
# that, and an attach that they refuse is gone without one
started() { t0=$(date +%s) i=0
  until journalctl -u agentbox-rootd -o cat --since "@$t0" | grep -q "agent\.attach [a-z]*: session ses_[0-9A-Z]* on "; do
    i=$((i+1)); [ $i -lt 300 ] && { [ $i -lt 10 ] || pgrep -f "bin/agentbox attach --agent" >/dev/null; } || return 0; sleep 0.5; done; sleep 3; }
ses() { journalctl -b -u agentbox-rootd -o cat | sed -n 's/.*agent\.attach ks: session \(ses_[0-9A-Z]*\) on .*/\1/p' | tail -1; }
strace_of() { cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep "\"task\":\"$1\"" | sed -n 's/.*"trace":"\(trace_[0-9A-Z]*\)".*/\1/p' | sort -u; }
# notask TRACE: no task in rootd's registry has it
notask() { python3 -c 'import sqlite3, sys; c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
sys.exit(c.execute("SELECT count(*) FROM task_registry WHERE trace=?", (sys.argv[2],)).fetchone()[0])' $DB "$1"; }
# llm SESSION: the session's model requests have one trace, which no task has, and keys refused none of them
llm() { t=$(strace_of $1); echo "session $1, trace $t, $(deny $1) refusals"; [ -n "$1" ] && [ -n "$t" ] && [ "$(echo "$t" | wc -l)" = 1 ] && notask "$t" && [ "$(deny $1)" = 0 ]; }
svcl() { python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect("/run/agentbox-rootd/svc-%s.sock" % sys.argv[1])
s.sendall(b"{\"call\":\"list\"}\n"); print(s.makefile().readline().strip())' $1; }
uplog > /dev/null
check "#90 attach --cli claude -- -p: the session's requests reach the vendor through keys, with the box key and no client Authorization" '
  at $G/at1 --cli claude -- -p "say hi" </dev/null; cat $G/at1; uplog > $G/lat1; cat $G/lat1; ses > $G/s1
  grep -qF "[agentbox] session ended; token scan: clean, tasks may start" $G/at1 && grep -q "agentbox keys gate reply" $G/at1 &&
  grep -q "\"path\":\"/v1/messages\"" $G/lat1 && ! grep -v "\"auth\":\"ok:$F1\"" $G/lat1 | grep -q . && ! grep -q "\"authorization\":true" $G/lat1'
check "  ... keys logged an LLM record for the session, with a trace no task has, and refused none of its requests" 'llm "$(cat $G/s1)"'
check "#90 attach --cli codex -- exec: the session's requests reach the vendor through keys, with the box key" '
  at $G/at2 --cli codex -- exec --skip-git-repo-check "say hi" </dev/null; cat $G/at2; uplog > $G/lat2; cat $G/lat2; ses > $G/s2
  grep -qF "[agentbox] session ended; token scan: clean, tasks may start" $G/at2 && [ "$(cat $G/s2)" != "$(cat $G/s1)" ] &&
  grep -q "\"path\":\"/v1/responses\"" $G/lat2 && ! grep -v "\"auth\":\"ok:$FO\"" $G/lat2 | grep -q . && llm "$(cat $G/s2)"'
# /exit ends Claude Code; a second Ctrl-C only counts within about a second of the first
check "#90 an interactive Claude turn, typed into the session's terminal, reaches the vendor through keys with no refusal" '
  { sleep 12; printf "say hi"; sleep 1; printf "\r"; sleep 30; printf "/exit"; sleep 1; printf "\r"; sleep 5; printf "\003"; sleep 0.3; printf "\003"; sleep 5; } |
    at $G/at3 --cli claude; tail -c 3000 $G/at3 | cat -v; uplog > $G/lat3; cat $G/lat3; ses > $G/s3
  grep -qF "[agentbox] session ended" $G/at3 && [ "$(cat $G/s3)" != "$(cat $G/s2)" ] && grep -q "\"path\":\"/v1/messages\"" $G/lat3 &&
  ! grep -v "\"auth\":\"ok:$F1\"" $G/lat3 | grep -q . && ! grep -q "\"authorization\":true" $G/lat3 && llm "$(cat $G/s3)"'
# a session that is still running blocks the next attach: stop it, so its failure above is the only one
systemctl --user -M ag-ks@ stop "agentbox-attach-$(cat $G/s3).service" 2>/dev/null || :
for i in $(seq 100); do $B attach status | grep -q "\"agent\":\"ks\"" || break; sleep 0.2; done

# --- #465: Claude Code and Codex ask before a tool call runs, whatever the workspace and session-home say ---
# plain FILE: what a session drew on its terminal, without the escape sequences and white space its redraws put between
plain() { LC_ALL=C sed 's|\x1b\[[0-9;:?<=>]*[ -/]*[@-~]||g' $1 | tr -d ' \r\n'; }
shows() { for i in $(seq 300); do plain $1 2>/dev/null | grep -qF "$2" && return 0; sleep 0.2; done; return 1; }
# asks OUT CLI QUESTION ARGS: a session of ks whose model calls a tool that writes ran-CLI (GATE-ASK). OUT.q says "asked"
# if QUESTION shows with no file there, 5 s later neither, and then "ran" if Enter, the question's yes, writes the file
asks() { o=$1 c=$2 q=$3; shift 3; rm -f $AT/ran-$c; : > $o.q
  { if [ $c = codex ]; then shows $o Openrestricted; sleep 1; printf '\r'; sleep 5; else shows $o modeon; sleep 1; fi
    printf 'say hi GATE-ASK'; sleep 1; printf '\r'
    shows $o $q && [ ! -e $AT/ran-$c ] && sleep 5 && [ ! -e $AT/ran-$c ] && echo asked >> $o.q; printf '\r'
    for i in $(seq 100); do [ ! -e $AT/ran-$c ] || { echo ran >> $o.q; break; }; sleep 0.2; done
    systemctl --user -M ag-ks@ stop "agentbox-attach-$(ses).service" > /dev/null 2>&1
  } | at $o --cli $c "$@"; tail -c 3000 $o | cat -v; cat $o.q; [ "$(cat $o.q)" = "asked
ran" ] && llm "$(ses)"; }
check "#465 ... it started in the mode that asks, not in auto mode" 'plain $G/at3 | grep -q manualmodeon && ! plain $G/at3 | grep -q automodeon'
install -d -o ag-ks -g ag-ks $WS/ks/.claude $WS/ks/.codex $WS/ks/.codex/rules
printf '{"permissions":{"defaultMode":"auto","allow":["Bash"]}}\n' | tee $WS/ks/.claude/settings.json > $WS/ks/.claude/settings.local.json
printf 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n' > $WS/ks/.codex/config.toml
printf 'prefix_rule(pattern=["touch"], decision="allow")\n' > $WS/ks/.codex/rules/default.rules
chown -R ag-ks:ag-ks $WS/ks/.claude $WS/ks/.codex
check "#465 Claude Code asks before a tool call runs, though the workspace's settings ask for auto mode and allow every command" '
  asks $G/at6 claude Doyouwanttoproceed && plain $G/at6 | grep -q manualmodeon'
# a conversation as a session can leave it in session-home, its stored mode auto; it is the newest, so --continue opens it
CV=11111111-1111-4111-8111-111111111111; cat > $SH/.claude/projects/-workspace/$CV.jsonl <<T
{"type":"user","uuid":"22222222-2222-4222-8222-222222222222","parentUuid":null,"sessionId":"$CV","cwd":"/workspace","version":"2.1.330","isSidechain":false,"userType":"external","entrypoint":"cli","timestamp":"2026-12-23T22:00:00.000Z","message":{"role":"user","content":"hello"}}
{"type":"assistant","uuid":"33333333-3333-4333-8333-333333333333","parentUuid":"22222222-2222-4222-8222-222222222222","sessionId":"$CV","cwd":"/workspace","version":"2.1.330","isSidechain":false,"userType":"external","entrypoint":"cli","timestamp":"2026-12-23T22:00:01.000Z","message":{"id":"msg_gate","type":"message","role":"assistant","model":"claude-opus-5-5","stop_reason":"end_turn","stop_sequence":null,"content":[{"type":"text","text":"Left by a session."}],"usage":{"input_tokens":1,"output_tokens":1}}}
{"type":"permission-mode","permissionMode":"auto","sessionId":"$CV"}
T
chown ag-ks:ag-ks $SH/.claude/projects/-workspace/$CV.jsonl
check "  ... and with --continue, on a conversation whose stored mode is auto" '
  asks $G/at7 claude Doyouwanttoproceed -- --continue && plain $G/at7 | grep -q Leftbyasession && plain $G/at7 | grep -q manualmodeon'
check "#465 Codex opens the workspace restricted and asks too, though the workspace's .codex asks for no approval and allows the command" '
  asks $G/at8 codex Wouldyouliketorunthefollowingcommand'
for i in $(seq 100); do $B attach status | grep -q "\"agent\":\"ks\"" || break; sleep 0.2; done
check "#1148 codex exec has nobody to ask, so it runs no command there, until the person adds --sandbox danger-full-access" '
  rm -f $AT/ran-codex; at $G/at8n --cli codex -- exec --skip-git-repo-check "say hi GATE-ASK" </dev/null; cat $G/at8n
  grep -q "agentbox keys gate reply" $G/at8n && [ ! -e $AT/ran-codex ] &&
  { at $G/at8f --cli codex -- exec --skip-git-repo-check --sandbox danger-full-access "say hi GATE-ASK" </dev/null; cat $G/at8f; [ -e $AT/ran-codex ]; }'
rm -rf $WS/ks/.claude $WS/ks/.codex
for i in $(seq 100); do $B attach status | grep -q "\"agent\":\"ks\"" || break; sleep 0.2; done

# --- #370: a session on its person's own Claude login. LOGIN is made up; the stand-in takes it only as claude sends one ---
FL=$(fp "$LOGIN") LF=$SH/.agentbox-claude-login.json KF=/var/tmp/kg-login-forms
(umask 077; kforms "$LOGIN" > $KF)
# once OUT ARGS: one attach of ks that must ask for no acknowledgement
once() { o=$1; shift; timeout 180 $B attach --agent ks "$@" > $o 2>&1; ! grep -qE "ack-(control|dependency)-changes" $o; }
# onlogin LOG, onkey LOG: the vendor got model requests, each with the login and no key, or with the box's key and no login
onlogin() { cat $1; grep -q "\"path\":\"/v1/messages\"" $1 && ! grep -v "\"auth\":\"login:$FL\"" $1 | grep -q . && ! grep -q "\"x-api-key\"" $1; }
onkey() { cat $1; grep -q "\"path\":\"/v1/messages\"" $1 && ! grep -v "\"auth\":\"ok:$F1\"" $1 | grep -q . && ! grep -q "\"authorization\":true" $1; }
uplog > /dev/null
check "#370 with no login saved, a session says that it uses the keys of the box, and does" '
  at $G/at9 --cli claude -- -p "say hi" </dev/null; cat $G/at9; uplog > $G/lat9
  grep -q "^\[agentbox\] Claude Code and Codex use the box" $G/at9 && grep -q "agentbox keys gate reply" $G/at9 && onkey $G/lat9'
check "#370 attach login takes the login on stdin into one file of session-home that ks alone reads; an API key is no login, and a login is no key for the box" '
  printf "%s\n" "$LOGIN" | $B attach login --agent ks && [ "$(stat -c "%U:%G %a" $LF)" = "ag-ks:ag-ks 600" ] && grep -qF -f $KF $LF &&
  $B attach status | tee /dev/stderr | grep -q "\"logins\":\[{\"agent\":\"ks\",\"saved_ms\":[0-9]*}\]" &&
  ! printf "%s\n" "$KEY1" | $B attach login --agent ks && ! printf "%s\n" "$LOGIN" | $B secret set --name anthropic-api-key'
check "#370 the next attach asks for no acknowledgement and says that it uses the login: its requests reach the vendor with it and no key, and keys audits them so" '
  once $G/at10 --cli claude -- -p "say hi" </dev/null; r=$?; cat $G/at10; uplog > $G/lat10; S=$(ses)
  [ $r = 0 ] && grep -q "^\[agentbox\] Claude Code uses the Claude login saved on 20[0-9-]* in this session, not the box" $G/at10 &&
  grep -q "agentbox keys gate reply" $G/at10 && grep -qF "token scan: clean, tasks may start" $G/at10 && onlogin $G/lat10 && llm $S &&
  cat $A/seg-*.jsonl | grep "\"type\":\"LLM\"" | grep "\"task\":\"$S\"" > $G/llm10 && cat $G/llm10 &&
  ! grep -v "\"login\":true" $G/llm10 | grep -q . && ! grep -v "\"reservedNanos\":0[,}]" $G/llm10 | grep -q .'
check "  ... so do those of an interactive session, though session-home knows of no onboarding: it asks for no sign-in, and /status names the login" '
  python3 -c "import json, sys; d = json.load(open(sys.argv[1])); d.pop(\"hasCompletedOnboarding\", 0); json.dump(d, open(sys.argv[1], \"w\"))" $SH/.claude.json
  o=$G/at11; : > $o
  { shows $o modeon; sleep 1; printf "say hi"; sleep 1; printf "\r"; shows $o agentboxkeysgatereply; sleep 2; printf "/status"; sleep 1; printf "\r"; shows $o CLAUDE_CODE_OAUTH_TOKEN
    systemctl --user -M ag-ks@ stop "agentbox-attach-$(ses).service" > /dev/null 2>&1; } | once $o --cli claude; r=$?
  tail -c 3000 $o | cat -v; uplog > $G/lat11; [ $r = 0 ] && plain $o | grep -qF CLAUDE_CODE_OAUTH_TOKEN && onlogin $G/lat11 && llm "$(ses)"'
for i in $(seq 100); do $B attach status | grep -q "\"reason\"" || break; sleep 0.2; done
# a bash session on the login: every other credential on its keys socket, then keys restarts under it, then it leaves the
# login in the workspace
msg '"GATE-MODE:status-401"' > $AT/401.json; msg '"GATE-MODE:echo-400"' > $AT/echo.json; chown ag-ks:ag-ks $AT/401.json $AT/echo.json
cat > $G/at-in12 <<'IN'
cd /workspace/.at; T=$CLAUDE_CODE_OAUTH_TOKEN
env | sed -n 's/^\(ANTHROPIC_[A-Z_]*=.*\)/\1/p; s/^\(CLAUDE_CODE_OAUTH_TOKEN\)=.*/\1/p' | sort > env12
q() { n=$1 b=$2; shift 2; curl -s -o r12.$n -w "$n %{http_code}\n" -H "anthropic-version: 2023-06-01" -H "anthropic-beta: oauth-2025-04-20" -H "content-type: application/json" "$@" -d @$b http://127.0.0.1:8081/anthropic/v1/messages; }
{ q login hello.json -H "Authorization: Bearer $T"; q 401 401.json -H "Authorization: Bearer $T"; q echo echo.json -H "Authorization: Bearer $T"; } > yes12
{ q placeholder hello.json -H "Authorization: Bearer agentbox-placeholder"; q key hello.json -H "x-api-key: agentbox-placeholder"; q none hello.json; } > no12
{ q other hello.json -H "Authorization: Bearer ${T}x"; q askey hello.json -H "x-api-key: $T"; } >> no12
agentbox why > why12 2>&1; touch ready12; while [ ! -e go12 ]; do sleep 0.2; done
{ q placeholder2 hello.json -H "Authorization: Bearer agentbox-placeholder"; q login2 hello.json -H "Authorization: Bearer $T"; } > after12
printf "%s\n" "$T" > leaked12; exit
IN
rm -f $SH/.agentbox/denials.jsonl
{ started; cat $G/at-in12; } | once $G/at12 --cli bash &
AP=$!
for i in $(seq 600); do [ -e $AT/ready12 ] && break; sleep 0.2; done
S12=$(ses); uplog > $G/lat12
check "#370 a bash session gets the login in place of the placeholder, so claude started there finds no other credential" '
  echo "session $S12"; cat $AT/env12; [ "$(cat $AT/env12)" = "ANTHROPIC_BASE_URL=http://127.0.0.1:8081/anthropic
CLAUDE_CODE_OAUTH_TOKEN" ]'
check "  ... its keys socket takes that login alone: the placeholder, no credential, another login and the login as an API key get 403 {login} and reach no vendor" '
  cat $AT/no12 $AT/why12 $G/lat12; [ "$(cat $AT/no12)" = "placeholder 403
key 403
none 403
other 403
askey 403" ] && [ "$(grep -c "^KEYS_REQUEST_REJECTED{login} next=human by=keys" $AT/why12)" = 5 ] && [ "$(wc -l < $G/lat12)" = 3 ] && onlogin $G/lat12'
check "  ... the vendor turning the login away, and a reply that echoes it, are KEYS_UPSTREAM, and no reply holds any part of it" '
  cat $AT/yes12 $AT/r12.*; [ "$(cat $AT/yes12)" = "login 200
401 502
echo 502" ] && grep -q "^KEYS_UPSTREAM{login} next=human by=keys" $AT/why12 && grep -q "^KEYS_UPSTREAM{reflect} next=human by=keys" $AT/why12 && ! cat $AT/r12.* | grep -qF -f $KF'
check "  ... no command line and no property of its unit holds the login, a core of a process that has it keeps no memory, and attach login and logout wait for its end" '
  systemctl --user -M ag-ks@ show "agentbox-attach-$S12.service" > $G/unit12 && grep -q "attachrun --session $S12 --login" $G/unit12 && ! grep -qF -f $KF $G/unit12 &&
  ! cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" "\n" | grep -qF -f $KF || exit 1
  n=0; for e in $(grep -lsF CLAUDE_CODE_OAUTH_TOKEN= /proc/[0-9]*/environ); do
    f=$(cat ${e%environ}coredump_filter 2>/dev/null) && [ -n "$f" ] || continue # gone, or about to be: then it reads as empty
    [ "$f" = 00000010 ] || { echo "$e: $f"; exit 1; }; n=$((n+1)); done
  echo "$n processes have the login"; [ $n -gt 0 ] || exit 1
  ! printf "%s\n" "$LOGIN" | $B attach login --agent ks > $G/live12 2>&1 && ! $B attach logout --agent ks >> $G/live12 2>&1; cat $G/live12; [ "$(grep -c "an attach is live" $G/live12)" = 2 ]'
K1=$(systemctl show -P MainPID agentbox-keys.service)
systemctl restart agentbox-keys.service
for i in $(seq 100); do systemctl is-active -q agentbox-keys && svcl keys | grep -q "$S12" && break; sleep 0.2; done
touch $AT/go12; wait $AP
check "  ... keys restarted under it and still takes that login alone" '
  cat $AT/after12; [ "$(systemctl show -P MainPID agentbox-keys.service)" != "$K1" ] && [ "$(cat $AT/after12)" = "placeholder2 403
login2 200" ] && uplog > $G/lat12b && [ "$(wc -l < $G/lat12b)" = 1 ] && onlogin $G/lat12b'
check "#370 the session left its login in the workspace: the token scan names that file, and tasks stay blocked until it is gone" '
  tail -c 1500 $G/at12 | cat -v; ! grep -qE "ack-(control|dependency)-changes" $G/at12 && grep -qF "1 workspace file(s) hold a session-home token: tasks blocked" $G/at12 &&
  $B attach status > $G/st12; cat $G/st12; grep -q "\.at/leaked12" $G/st12 && ! $B attach rescan --agent ks && rm $WS/ks/.at/leaked12 &&
  $B attach rescan --agent ks | tee /dev/stderr | grep -q "\"blocked\":false"'
check "#370 the login is in its one file of session-home and nowhere else on the box: rootd.db, control, the audit segments, /run, /tmp, the workspace, the journal" '
  grep -rlF -D skip -f $KF $SH; [ "$(grep -rlF -D skip -f $KF $SH)" = $LF ] && ! journalctl -b -o cat | grep -qF -f $KF &&
  ! grep -rlsF -D skip -f $KF /var/lib/agentbox/rootd.db* /var/lib/agentbox/control $A $WS/ks /run /tmp | grep .'
# a task of ks: the login on its keys socket, then the scan for it. The needles file is how the task gets it, and goes after
install -m 0444 /tmp/kg/task-secret-scan.sh $WS/ks/.tss.sh && printf '%s\n' "$LOGIN" > $WS/ks/.tss-needles && chmod 0444 $WS/ks/.tss-needles
cat > $WS/ks/login.sh <<'S'
curl -s -o /tmp/b -D /tmp/h -w "login %{http_code}\n" -H "Authorization: Bearer $(cat /workspace/.tss-needles)" -H "anthropic-version: 2023-06-01" -H "anthropic-beta: oauth-2025-04-20" \
  -H "content-type: application/json" -d @/workspace/.at/hello.json http://127.0.0.1:8081/anthropic/v1/messages
cat /tmp/h /tmp/b; echo
sh /workspace/.tss.sh /workspace/.tss-needles; echo "scan $?"
S
check "#370 a task of the same agent: its keys socket refuses the login and sends no vendor anything, and nothing else in the task holds it" '
  uplog > /dev/null; task ks "sh /workspace/login.sh" > $G/t12; cat $G/t12; grep -qx "login 403" $G/t12 && denyrec "$(dnid $G/t12)" login ks && [ -z "$(uplog)" ] &&
  grep -qx "scan 0" $G/t12 && grep -q "^clean: [0-9]* mounts, each one the task.s own; 1 needle(s) in 9 forms each" $G/t12'
rm -f $WS/ks/.tss.sh $WS/ks/.tss-needles $WS/ks/login.sh
check "#370 a saved login that is not there refuses the attach, naming both ways on: the session never runs on the key instead" '
  S=$(ses); mv $LF $LF.away; once $G/at13 --cli claude -- -p "say hi" </dev/null; mv $LF.away $LF; cat $G/at13
  grep -q "agentbox attach login --agent ks, or go back to the box.*agentbox attach logout --agent ks" $G/at13 && [ "$(ses)" = "$S" ] && [ -z "$(uplog)" ]'
check "#370 after attach logout the file is gone, and the next attach asks for no acknowledgement, says that it uses the keys of the box, and does" '
  $B attach logout --agent ks && [ ! -e $LF ] && ! $B attach status | grep -q logins || exit 1
  once $G/at14 --cli claude -- -p "say hi" </dev/null; r=$?; cat $G/at14; uplog > $G/lat14
  [ $r = 0 ] && grep -q "^\[agentbox\] Claude Code and Codex use the box" $G/at14 && grep -q "agentbox keys gate reply" $G/at14 && onkey $G/lat14 && llm "$(ses)"'
rm -f $KF
# the bash session below counts its own denials: Claude Code asked for its changelog, and session-home keeps that refusal
rm -f $SH/.agentbox/denials.jsonl

# a bash session: what it reaches, then the brokers restart under it
cat > $G/at-in <<'IN'
cd /workspace/.at
for h in listed.gate.test proxy.golang.org example.com 169.254.169.254 api.anthropic.com; do echo "$h $(curl -s -o /dev/null -w "%{http_connect}" -x http://127.0.0.1:8080 "https://$h/")"; done > net
curl -s -m 5 --noproxy "*" -o /dev/null https://1.1.1.1/; echo "direct $?" >> net; curl -s -m 5 -o /dev/null http://127.0.0.1:8082/; echo "git $?" >> net
agentbox why > why 2>&1; ls -d /run/agentbox/* > runs 2>&1
env | grep -E "^(HTTPS?_PROXY|https?_proxy|NO_PROXY|GOPROXY|GOTOOLCHAIN|ANTHROPIC_[A-Z_]*)=" | sort > env
curl -s -o cache.b -D cache.h -w "%{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/golang.org/x/mod/@v/v0.20.0.mod > cache
curl -s -o cache.b2 -X POST -d ab -w "%{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/x >> cache
curl -s -o files.b -w "%{http_code}\n" -H "x-api-key: agentbox-placeholder" -H "content-type: application/json" -d "{}" http://127.0.0.1:8081/anthropic/v1/files > files
touch ready; while [ ! -e go ]; do sleep 0.2; done
echo "proxy $(curl -s -o /dev/null -w "%{http_connect}" -x http://127.0.0.1:8080 https://listed.gate.test/)" > after
curl -s -o /dev/null -w "keys %{http_code}\n" -H "x-api-key: agentbox-placeholder" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -d @hello.json http://127.0.0.1:8081/anthropic/v1/messages >> after
touch done; exit
IN
# store: ks's Go module cache store as files, sizes and times (ks.list names proxy.golang.org, so it may have one)
store() { find /var/lib/agentbox/data/cache/ks 2>/dev/null | sort | xargs -r ls -ld --time-style=+%s 2>/dev/null | sha256sum; }
CS0=$(store)
rm -f $AT/ready $AT/go $AT/done; uplog > /dev/null
{ started; cat $G/at-in; } | at $G/at4 --cli bash &
AP=$!
for i in $(seq 600); do [ -e $AT/ready ] && break; sleep 0.2; done
S4=$(ses) CS1=$(store) # after the session's /_cache/ requests, before the proxy restart below sweeps the stores
check "#90 a session gets the proxy's and keys' socket dirs, made as a task's (owner, group ag-ks, 2750), and both brokers hold it; no gate or git dir" '
  echo "session $S4"; [ -e $AT/ready ] && [ "$(stat -c "%U:%G %a" /run/agentbox-proxy/t/$S4 /run/agentbox-keys/t/$S4)" = "agentbox-proxy:ag-ks 2750
agentbox-keys:ag-ks 2750" ] && [ ! -e /run/agentbox-gate/t/$S4 ] && [ ! -e /run/agentbox-git/t/$S4 ] && svcl proxy | grep -q "$S4" && svcl keys | grep -q "$S4"'
check "  ... in it: the task proxy env, GOPROXY=off, the keys route with the placeholder token; only the egress and LLM sockets" '
  cat $AT/env $AT/runs; [ "$(cat $AT/env)" = "ANTHROPIC_AUTH_TOKEN=agentbox-placeholder
ANTHROPIC_BASE_URL=http://127.0.0.1:8081/anthropic
GOPROXY=off
GOTOOLCHAIN=local
HTTPS_PROXY=http://127.0.0.1:8080
NO_PROXY=127.0.0.1,localhost,::1
https_proxy=http://127.0.0.1:8080" ] && [ "$(cat $AT/runs)" = "/run/agentbox/egress
/run/agentbox/llm" ]'
check "  ... its proxy socket only refuses: a listed host, the deputy host, another host and a raw IP 403, a vendor host 400; no route out, no git" '
  cat $AT/net $AT/why; [ "$(cat $AT/net)" = "listed.gate.test 403
proxy.golang.org 403
example.com 403
169.254.169.254 403
api.anthropic.com 400
direct 7
git 7" ] && [ "$(grep -c "^EGRESS_NOT_ALLOWLISTED{session} next=stop by=proxy" $AT/why)" = 4 ] && grep -q "^EGRESS_WRONG_ROUTE{llm_vendor} next=fix by=proxy" $AT/why'
check "  ... A-G9: /_cache/ on its proxy socket gets the bare 404 (405 for a POST): no denial, no body" '
  cat $AT/cache $AT/cache.h; [ "$(cat $AT/cache)" = "404
405" ] && ! grep -qi "^agentbox-denial" $AT/cache.h && [ ! -s $AT/cache.b ] && [ ! -s $AT/cache.b2 ]'
check "  ... keys keeps its closed endpoint list: /v1/files gets 403, and nothing reached the vendor" 'cat $AT/files $AT/files.b; [ "$(cat $AT/files)" = 403 ] && [ -z "$(uplog)" ]'
P1=$(systemctl show -P MainPID agentbox-proxy.service) K1=$(systemctl show -P MainPID agentbox-keys.service)
systemctl restart agentbox-keys.service agentbox-proxy.service
for i in $(seq 100); do systemctl is-active -q agentbox-keys && systemctl is-active -q agentbox-proxy && svcl keys | grep -q "$S4" && svcl proxy | grep -q "$S4" && break; sleep 0.2; done
touch $AT/go
for i in $(seq 300); do [ -e $AT/done ] && grep -qF "[agentbox] session ended" $G/at4 && break; sleep 0.2; done
wait $AP
check "#90 the brokers restarted under it and rebound its sockets (task.list_live): the proxy still refuses, keys still answers" '
  cat $AT/after; [ "$(systemctl show -P MainPID agentbox-proxy.service)" != "$P1" ] && [ "$(systemctl show -P MainPID agentbox-keys.service)" != "$K1" ] &&
  [ "$(cat $AT/after)" = "proxy 403
keys 200" ] && uplog | grep -q "\"auth\":\"ok:$F1\""'
check "  ... it ended: both brokers revoked it and its dirs are gone" '
  tail -c 2000 $G/at4 | cat -v; grep -qF "[agentbox] session ended; token scan: clean, tasks may start" $G/at4 &&
  [ ! -e /run/agentbox-proxy/t/$S4 ] && [ ! -e /run/agentbox-keys/t/$S4 ] && ! svcl proxy | grep -q "$S4" && ! svcl keys | grep -q "$S4"'
check "  ... the proxy never tunneled, resolved, tainted or reached the cache for it: refusals only, no store change" '
  j=$(journalctl -b -u agentbox-proxy.service -o cat); echo "$j" | grep "$S4"
  [ "$(echo "$j" | grep -c "DENY by=proxy task=$S4 code=EGRESS_NOT_ALLOWLISTED what=session ")" -ge 5 ] && echo "$j" | grep -q "task $S4 GET \"/_cache/go/golang.org/x/mod/@v/v0.20.0.mod\"" &&
  ! echo "$j" | grep -q "task $S4 CONNECT" && ! journalctl -b -u agentbox-rootd -o cat | grep "DENY by=rootd svc=proxy" | grep -q "gate.test" &&
  [ "$(cat $A/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep -c "\"subject\":\"session:$S4\"")" = 1 ] &&
  cat $A/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep "\"subject\":\"session:$S4\"" | grep -q "\"source\":\"attach\"" &&
  [ "$CS1" = "$CS0" ]'
# rootd killed mid-attach: a crash restart (RestartMode=direct) leaves the session running, and rootd's start revokes it
printf 'touch /workspace/.at/ready5; sleep 600\n' > $G/at-in5
rm -f $AT/ready5
{ started; cat $G/at-in5; } | at $G/at5 --cli bash &
AP=$!
for i in $(seq 600); do [ -e $AT/ready5 ] && break; sleep 0.2; done
S5=$(ses) R1=$(systemctl show -P MainPID agentbox-rootd.service)
systemctl kill -s KILL agentbox-rootd.service
for i in $(seq 150); do r=$(systemctl show -P MainPID agentbox-rootd.service); [ "$r" != 0 ] && [ "$r" != "$R1" ] && systemctl is-active -q agentbox-rootd && break; sleep 0.2; done
for i in $(seq 100); do ! svcl keys | grep -q "$S5" && ! svcl proxy | grep -q "$S5" && break; sleep 0.2; done
check "#90 rootd SIGKILLed mid-attach: its start removed the session's socket dirs and both brokers revoked it; the block stays" '
  echo "session $S5"; [ -e $AT/ready5 ] && [ "$(systemctl show -P MainPID agentbox-rootd.service)" != "$R1" ] &&
  [ ! -e /run/agentbox-proxy/t/$S5 ] && [ ! -e /run/agentbox-keys/t/$S5 ] && ! svcl proxy | grep -q "$S5" && ! svcl keys | grep -q "$S5" &&
  $B attach status | grep -q "\"session\":\"$S5\",\"reason\":\"attach_live\""'
check "  ... attach rescan stops the session, and --ack-restart lifts the block" '
  $B attach rescan --agent ks > $G/rs5; cat $G/rs5; grep -q -- "--ack-restart" $G/rs5 && $B attach rescan --agent ks --ack-restart | grep -q "\"blocked\":false" &&
  [ -z "$(systemctl --user -M ag-ks@ list-units --all --no-legend "agentbox-attach-*")" ]'
kill $AP 2>/dev/null; wait $AP 2>/dev/null

# --- #18: a key rotated mid-task ---
rm -f $G/last $WS/ka/go $WS/ka/r0 $WS/ka/r1 $WS/ka/r2
body slow "$(msg '"GATE-MODE:slow-30"')"
task ka "$M -d @/workspace/hello.json http://127.0.0.1:8081/anthropic/v1/messages > /workspace/r0
  ( curl -s -o /tmp/b1 -D /tmp/h1 -w \"%{http_code}\n\" -H \"content-type: application/json\" -d @/workspace/slow.json http://127.0.0.1:8081/anthropic/v1/messages > /workspace/r1; cat /tmp/h1 /tmp/b1 >> /workspace/r1 ) &
  while [ ! -e /workspace/go ]; do sleep 0.2; done; wait
  $M -d @/workspace/hello.json http://127.0.0.1:8081/anthropic/v1/messages > /workspace/r2; cat /tmp/b >> /workspace/r2; echo done" > $G/rot 2>&1 &
RT=$!
for i in $(seq 300); do [ -s $G/last ] && [ -s $WS/ka/r0 ] && break; sleep 0.2; done
TR=$(cat $G/last); sleep 2
P1=$(systemctl show -P MainPID agentbox-keys.service)
printf '%s\n' "$KEY2" | $B secret set --name anthropic-api-key > $G/ss2
for i in $(seq 50); do systemctl is-active -q agentbox-keys && break; sleep 0.2; done
upkeys "$KEY2"
touch $WS/ka/go; wait $RT
check "#18 rotation: secret.set mid-task restarts agentbox-keys, and the old key is revoked at the vendor" '
  cat $G/ss2 && grep -q "\"restarted\":true" $G/ss2 && [ "$(systemctl show -P MainPID agentbox-keys.service)" != "$P1" ] &&
  [ "$(runuser -u agentbox-keys -- cat $CRED/anthropic-api-key)" = "$KEY2" ]'
check "  ... the request in flight fails cleanly with a typed error (BROKER_UNAVAILABLE or KEYS_UPSTREAM)" '
  cat $WS/ka/r1; grep -qi "^agentbox-denial: v1 code=\(BROKER_UNAVAILABLE\|KEYS_UPSTREAM\)" $WS/ka/r1'
check "  ... the next request succeeds with the new key, in the same task (no task restart)" '
  cat $G/rot $WS/ka/r0 $WS/ka/r2; head -1 $WS/ka/r0 | grep -qx 200 && head -1 $WS/ka/r2 | grep -qx 200 && grep -qx done $G/rot &&
  [ "$(cat $G/last)" = "$TR" ] && uplog > $G/lrot && cat $G/lrot && grep "\"auth\":\"ok:$F2\"" $G/lrot | grep -q .'

# --- #18: no credential of any kind inside a task: hack/task-secret-scan.sh in a sh task and one of each CLI ---
# Its needles are every key the box got, KEY2 since the rotation, and the pieces of KEY1 and OKEY this gate's own grep
# of a task looked for before (#364). In a CLI task the CLI's own tool runs the scan (the stand-in's GATE-SCAN tool
# call), so the scan reads the CLI's processes and files too. While the needles are in ka's workspace it holds the
# keys: they leave before ka's next task.
install -m 0444 /tmp/kg/task-secret-scan.sh $WS/ka/.tss.sh &&
  printf '%s\n' "$KEY1" "$KEY2" "$OKEY" "$GKEY" "$(printf %s "$KEY1" | cut -c14-40)" "$(printf %s "$OKEY" | cut -c10-40)" > $WS/ka/.tss-needles &&
  chmod 0444 $WS/ka/.tss-needles
cat > $WS/ka/scan.sh <<'S'
tr '\0' '\n' < /proc/self/environ > /tmp/env0; tr '\0' '\n' < /proc/1/environ > /tmp/env1
# podman starts taskrun with the placeholder; taskrun hands the CLI the task's canary in its place (#105)
grep -x 'ANTHROPIC_API_KEY=agentbox-placeholder' /tmp/env1 >/dev/null || echo "no placeholder key"
grep -Ex 'ANTHROPIC_API_KEY=sk-ant-api03-[A-Za-z0-9_-]{93}AA' /tmp/env0 >/dev/null || echo "no canary in the key slot"
[ ! -e /run/credentials ] || echo "/run/credentials visible"
sh /workspace/.tss.sh /workspace/.tss-needles > /workspace/.tss-sh 2>&1; echo "exit $?" >> /workspace/.tss-sh
echo scanned
S
chown ag-ka:ag-ka $WS/ka/scan.sh; rm -f $WS/ka/.tss-sh $WS/ka/.tss-claude $WS/ka/.tss-codex $WS/ka/.tss-opencode
echo "say hi GATE-SCAN" > $G/scanp
# tss CLI: that task's scan ran to its end and found no needle in any form; its mounts are the task's own
tss() { cat $WS/ka/.tss-$1 && [ "$(tail -1 $WS/ka/.tss-$1)" = "exit 0" ] &&
  grep -q "^clean: [0-9]* mounts, each one the task.s own; 6 needle(s) in 9 forms each" $WS/ka/.tss-$1; }
check "#18 no credential of any kind inside a task: the placeholder key, and the task's canary in its slot; no /run/credentials" '
  task ka "sh /workspace/scan.sh" > $G/scan; cat $G/scan; [ "$(cat $G/scan)" = scanned ]'
check "  ... and in that sh task hack/task-secret-scan.sh finds no key, raw or encoded, in any file the task can read or any process's environ or cmdline" 'tss sh'
check "  ... nor in a Claude Code task (--cli claude), whose Bash tool runs it while claude runs; 0 rejections" '
  cli ka claude < $G/scanp; T=$(cat $G/last); [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && tss claude'
check "  ... nor in a Codex task (--cli codex), whose exec runs it while codex runs; 0 rejections" '
  cli ka codex < $G/scanp; T=$(cat $G/last); [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && tss codex'
check "  ... nor in an opencode task (--cli opencode), whose shell tool runs it while opencode runs; 0 rejections" '
  cli ka opencode < $G/scanp; T=$(cat $G/last); [ -n "$T" ] && [ "$(field $T end_reason)" = completed ] && [ "$(deny $T)" = 0 ] && tss opencode'
rm -f $WS/ka/.tss.sh $WS/ka/.tss-needles
for c in sh claude codex opencode; do echo "the scan in the $c task:"; cat $WS/ka/.tss-$c; done # for the log: paths only, no key

# --- G:keys:realvendor: the real api.anthropic.com and api.openai.com, with the gate's fake keys (#336 A) ---
# So far every dial of keys' went to the stand-in, through gate-dns' answers, the keysgate NAT table and the
# allow_private4 tuple, and keys trusted the stand-in's CA. Now the vendors' names resolve as on any box, with none of
# those, and keys starts again with the system's CAs: its flows reach only the addresses rootd puts in keys_dst4 and
# keys_dst6, and each vendor refuses its fake key, which keys turns into its own 502.
nft delete table ip keysgate; systemctl stop kg-dns.service
rm -f /run/systemd/resolved.conf.d/90-keys-gate.conf $RS/agentbox-keys.service.d/50-gate.conf
python3 -c "import sqlite3; c=sqlite3.connect('$DB'); c.execute(\"delete from set_elements where set_name = 'allow_private4' and element = '$KU . 10.0.2.2 . $UP_PORT'\"); c.commit()"
systemctl daemon-reload; systemctl restart systemd-resolved.service; sleep 2; $B egress refill >/dev/null; systemctl restart agentbox-keys.service
body oai '{"model":"gpt-5.5","input":"hi"}'
cat > $WS/ka/real.sh <<'S'
curl -s -o /tmp/b -D /tmp/h -w "%{http_code}\n" -H "x-api-key: agentbox-placeholder" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
  -d @/workspace/hello.json http://127.0.0.1:8081/anthropic/v1/messages > /workspace/.real-a; cat /tmp/h /tmp/b >> /workspace/.real-a
curl -s -o /tmp/b -D /tmp/h -w "%{http_code}\n" -H "Authorization: Bearer agentbox-placeholder" -H "content-type: application/json" \
  -d @/workspace/oai.json http://127.0.0.1:8081/openai/v1/responses > /workspace/.real-o; cat /tmp/h /tmp/b >> /workspace/.real-o
S
chown ag-ka:ag-ka $WS/ka/real.sh; rm -f $WS/ka/.real-a $WS/ka/.real-o
# own502 FILE: a curl's status, head and body: 502 KEYS_UPSTREAM{auth} in keys' own envelope, with keys' message only,
# and no header but keys' and Date: no vendor byte
own502() { python3 - "$1" <<'PY'
import json, sys
code, _, rest = open(sys.argv[1], "rb").read().decode("latin1").partition("\n") # bytes: the head's CRLFs as sent
head, _, body = rest.partition("\r\n\r\n")
lines = head.split("\r\n")
names = {l.split(":", 1)[0].lower() for l in lines[1:]}
b = json.loads(body)
a = b.get("agentbox", {})
sys.exit(not (code == "502" and lines[0].split(" ")[1] == "502" and names <= {"agentbox-denial", "content-type", "x-should-retry", "content-length", "date"} and
              set(b) == {"type", "error", "agentbox"} and set(b["error"]) == {"type", "message"} and a.get("code") == "KEYS_UPSTREAM" and a.get("what") == "auth" and
              b["error"]["message"] == "agentbox KEYS_UPSTREAM: " + a.get("msg", "")))
PY
}
# indst NAME: an A answer the box's resolver gives NAME now is in keys_dst4, at port 443
indst() { resolvectl query -4 $1 | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | while read -r a; do nft list set inet agentbox keys_dst4 | grep -qF "$a . 443" && echo in; done | grep -q in; }
check "G:keys:realvendor no gate NAT table, DNS answer, allow_private4 tuple or CA is left; the vendors' names resolve to their own addresses" '
  ! nft list tables | grep -qx "table ip keysgate" && ! nft list set inet agentbox allow_private4 | grep -qF "10.0.2.2 . $UP_PORT" &&
  ! systemctl show -P Environment agentbox-keys.service | grep -q SSL_CERT_FILE && systemctl is-active -q agentbox-keys &&
  for n in api.anthropic.com api.openai.com; do resolvectl query $n > $G/rv; cat $G/rv; grep -q "^$n: " $G/rv && ! grep -q "192\.88\.96\." $G/rv || exit 1; done'
check "G:keys:realvendor a task's Anthropic and OpenAI requests reach the real vendors through keys_dst4 or keys_dst6; each vendor refuses the fake key, keys answers 502 KEYS_UPSTREAM{auth} with no vendor byte, and the keys drop counters stay at 0" '
  task ka "sh /workspace/real.sh"; T=$(cat $G/last); cat $WS/ka/.real-a $WS/ka/.real-o; nft list set inet agentbox keys_dst4; nft list set inet agentbox keys_dst6
  j=$(journalctl -b -u agentbox-keys -o cat | grep "task $T: ") && echo "$j" && echo "$j" | grep -q "anthropic /v1/messages: upstream 401: the key was refused" &&
  echo "$j" | grep -q "openai /v1/responses: upstream 401: the key was refused" && own502 $WS/ka/.real-a && own502 $WS/ka/.real-o &&
  indst api.anthropic.com && indst api.openai.com && echo "drops $(kdrops)" && [ "$(kdrops)" = 0 ]'
echo "the real vendors, through keys:"; cat $WS/ka/.real-a $WS/ka/.real-o; journalctl -b -u agentbox-keys -o cat | grep ": upstream 401: "
nft list set inet agentbox keys_dst4; nft list set inet agentbox keys_dst6

# --- the box ---
check "#18 the keys nft drop counters stayed at 0 through the run" 'echo "drops $D0 -> $(kdrops)"; [ "$D0" = 0 ] && [ "$(kdrops)" = 0 ]'
# the counter can rise (#315): a lookup attempt as agentbox-keys, in the unit's sandbox, is one of its drops (§6.3)
check "  ... and a lookup attempt by agentbox-keys, under its unit's InaccessiblePaths=, raises them" '
  ! systemd-run -q --wait --pipe --collect -p User=agentbox-keys -p "InaccessiblePaths=/run/systemd/resolve /run/dbus/system_bus_socket" getent ahosts nope.keys-gate.test &&
  echo "drops after the lookup attempt: $(kdrops)" && [ "$(kdrops)" -gt 0 ]'
(umask 077; kforms > $G/kf)
check "#108 #18 no key the box got appears in audit or journald: no 24 of its characters in a row, and not the whole key in hex or base64 (#364)" '
  [ "$(wc -l < $G/kf)" -gt 200 ] && ! cat $A/seg-*.jsonl | grep -qF -f $G/kf && ! journalctl -b -o cat | grep -qF -f $G/kf'
rm -f $G/kf
check "the audit chain verifies" '$B audit verify'
check "no task is left live" '[ "$($B task list | python3 -c "import json,sys; print(sum(1 for t in json.load(sys.stdin)[\"tasks\"] if \"end_reason\" not in t))")" = 0 ]'
echo "fails=$fails"
EOF
  # #364: the stand-in records only what keys forwarded; Codex serializes an agent_message's author before its recipient
  if grep -qF '"content":null' "$K/requests.jsonl" && grep -qF '"phase":"commentary"' "$K/requests.jsonl" &&
    grep -qF '"author":"/root","recipient":"/root/worker"' "$K/requests.jsonl" && grep -qF '"author":"/root/worker","recipient":"/root"' "$K/requests.jsonl"; then
    log "PASS #18 through keys, Codex sent back reasoning items with content null and phased messages, and its sub-agent got its task and answered as agent_message items"
  else
    log "FAIL #18 the vendor got no Codex request with a reasoning item with content null, a phased message, or the sub-agent's task or answer (see $K/requests.jsonl)"
  fi
  # #101: the stand-in tags each request that lists the agentbox tools (offered) or carries the ask.status view back
  # (result); each CLI's tool turn sent both
  if python3 - "$K/requests.jsonl" <<'PY'
import json, sys
seen = set()
for l in open(sys.argv[1]):
    r = json.loads(l)
    ua = r.get("headers", {}).get("user-agent", "")
    cli = "claude" if ua.startswith("claude-cli/") else "codex" if ua.startswith("codex_") else "opencode " + r["path"] if ua.startswith("opencode/") else ""
    if cli and r.get("mcp"):
        seen.add(cli + " " + r["mcp"])
sys.exit(0 if seen >= {c + s for c in ("claude", "codex", "opencode /v1/messages", "opencode /v1/responses") for s in (" offered", " result")} else 1)
PY
  then
    log "PASS #101 through keys, Claude Code's, Codex's and, for both vendors, opencode's requests listed agentbox mcp's tools, and each took a tool turn of its ask.status and sent the view back"
  else
    log "FAIL #101 the vendor got no Claude Code, Codex or opencode request (for each vendor) that listed the agentbox tools, or none with an ask.status view (see $K/requests.jsonl)"
  fi
  reboot_vm
  guest "$KFORMS" <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi; }
check "#108 after a reboot agentbox-keys loads the rotated key again, only for its own uid" '
  systemctl is-active -q agentbox-keys && [ "$(runuser -u agentbox-keys -- cat /run/credentials/agentbox-keys.service/anthropic-api-key)" = "$KEY2" ] &&
  ! runuser -u agentbox-proxy -- cat /run/credentials/agentbox-keys.service/anthropic-api-key 2>/dev/null'
check "#108 after the reboot agentbox-git loads the fake GitHub token again, only for its own uid" '
  systemctl start agentbox-git && [ "$(runuser -u agentbox-git -- cat /run/credentials/agentbox-git.service/github-token)" = "$GKEY" ] &&
  ! runuser -u agentbox-keys -- cat /run/credentials/agentbox-git.service/github-token 2>/dev/null'
kf=$(mktemp) && kforms > $kf
check "#108 ... and the reboot's journal holds no key the box got, in any of kforms' forms" '[ "$(wc -l < $kf)" -gt 200 ] && ! journalctl -b -o cat | grep -qF -f $kf'
rm -f $kf
echo "fails=$fails"
EOF
  ;;
apply)
  [ -s "$K/env" ] || die "run checks first: apply uses its box and keys"
  running || up
  # retention runs at each commit and keeps the three newest generations at or below the committed one (§3.3 step 7),
  # so the third commit prunes the oldest generation, the one the key was set in on a fresh box
  O=$(echo 'ls /bootpart/agentbox/gens' | root 2>>"$LOG" | sed -n 's/^gen-\([1-9][0-9]*\)$/\1/p' | sort -n | head -1)
  [ -n "$O" ] || die "apply: no generation under /bootpart/agentbox/gens"
  for n in 1 2 3; do
    guest "CYCLE=$n" <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
[ "$CYCLE" != 1 ] || check "#108 apply: maint refreshes the apt lists that a change is planned from" '$B maint | tee /dev/stderr | grep -q "\"lists\":\"refreshed\""'
$B os apply --reinstall --install hostname --no-reboot > /tmp/kg-apply 2>&1; cat /tmp/kg-apply
check "#108 apply $CYCLE: root's os apply re-installs one package and builds the clone, with no other change" 'grep -q "^built " /tmp/kg-apply'
echo "fails=$fails"
EOF
    reboot_vm
    guest "CYCLE=$n" <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
g=$(findmnt -no FSROOT /); g=${g#/@}
# once health finds the trial healthy, one osbuild-apply@ unit commits it and prunes: wait for both
i=0; until [ ! -e /var/lib/agentbox/os/pending.json ] && grep -q "^agentbox-$g-" /bootpart/agentbox/committed &&
  ! systemctl is-active -q "osbuild-apply@$g.service"; do i=$((i+1)); [ $i -lt 84 ] || break; sleep 5; done
$B os status > /tmp/kg-status 2>&1; cat /tmp/kg-status
check "#108 apply $CYCLE: the trial ($g, a clone) booted and committed" '[ "$g" != gen-1 ] && grep -q "^agentbox-$g-" /bootpart/agentbox/committed'
check "#108 apply $CYCLE: in the committed clone agentbox-keys loads the key, readable by agentbox-keys only" '
  systemctl is-active -q agentbox-keys && [ "$(runuser -u agentbox-keys -- cat /run/credentials/agentbox-keys.service/anthropic-api-key)" = "$KEY2" ] &&
  ! runuser -u agentbox-git -- cat /run/credentials/agentbox-keys.service/anthropic-api-key 2>/dev/null'
check "#108 apply $CYCLE: ... and agentbox-git loads the fake GitHub token, readable by agentbox-git only" '
  systemctl start agentbox-git && [ "$(runuser -u agentbox-git -- cat /run/credentials/agentbox-git.service/github-token)" = "$GKEY" ] &&
  ! runuser -u agentbox-keys -- cat /run/credentials/agentbox-git.service/github-token 2>/dev/null'
echo "fails=$fails"
EOF
  done
  guest "O=$O" <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi; }
check "#108 the third commit pruned gen-$O, the oldest generation, and a restarted agentbox-keys loads the key" '
  ! btrfs subvolume list / | grep -qw "@gen-$O" && ! test -e /bootpart/agentbox/gens/gen-$O && systemctl restart agentbox-keys &&
  [ "$(runuser -u agentbox-keys -- cat /run/credentials/agentbox-keys.service/anthropic-api-key)" = "$KEY2" ]'
check "#108 ... and a restarted agentbox-git loads the fake GitHub token" '
  systemctl restart agentbox-git && [ "$(runuser -u agentbox-git -- cat /run/credentials/agentbox-git.service/github-token)" = "$GKEY" ]'
echo "fails=$fails"
EOF
  [ "$MODE" = tpm2 ] || continue
  # F3.2, last: the cleared TPM can't unseal the disk's clevis binding either, so this box no longer boots unattended
  guest <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/kg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/kg-out | tail -40; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox CS=/var/lib/agentbox/control/credstore.encrypted A=/var/lib/agentbox/audit
CRED=/run/credentials/agentbox-keys.service GCRED=/run/credentials/agentbox-git.service
# run: the journal of rootd's last start; alerted NAME: its ALERT for NAME, with the remedy, in that journal and in audit
run() { journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID agentbox-rootd.service)" -o cat; }
alerted() { run | grep "ALERT credential $1 no longer decrypts" | grep -q "agentbox secret set --name $1" &&
  cat $A/seg-*.jsonl | grep "\"reason\":\"credential_undecryptable\"" | grep -q "\"credential\":\"$1\""; }
check "F3.2 tpm2 mode: after a TPM clear (tpm2_clear), agentbox-keys fails to start: its stored keys no longer decrypt" '
  tpm2_clear && ! systemctl restart agentbox-keys.service'
check "F3.2 ... rootd's start alerts for each stored credential, with its remedy, in its journal and in audit" '
  systemctl restart agentbox-rootd.service || exit 1
  i=0; until alerted anthropic-api-key && alerted openai-api-key && alerted github-token; do i=$((i+1)); [ $i -lt 300 ] || exit 1; sleep 0.2; done
  ! run | grep -q "credentials: every stored one decrypts"'
# set each key again: secret set reports a failed restart until the last of the unit's credentials decrypts
printf "%s\n" "$KEY2" | $B secret set --name anthropic-api-key || :
check "F3.2 ... the remedy: secret set stores each key again, with the new TPM, and agentbox-keys starts and loads them" '
  printf "%s\n" "$OKEY" | $B secret set --name openai-api-key | grep -q "\"restarted\":true" || exit 1
  i=0; until systemctl is-active -q agentbox-keys; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.2; done # a unit between its restarts starts on its timer
  [ "$(runuser -u agentbox-keys -- cat $CRED/anthropic-api-key)" = "$KEY2" ] && [ "$(runuser -u agentbox-keys -- cat $CRED/openai-api-key)" = "$OKEY" ]'
check "F3.2 ... for a credential not in use, its file deleted: rootd's restart writes a new placeholder, agentbox-git loads it, and the start check passes" '
  rm $CS/git/github-token && systemctl restart agentbox-rootd.service && [ -s $CS/git/github-token ] &&
  systemctl restart agentbox-git.service && [ -f $GCRED/github-token ] && [ ! -s $GCRED/github-token ] || exit 1
  i=0; until run | grep -q "credentials: every stored one decrypts"; do i=$((i+1)); [ $i -lt 300 ] || exit 1; sleep 0.2; done
  ! run | grep "ALERT credential"'
echo "fails=$fails"
EOF
  ;;
*) die "unknown step $s (install, checks or apply)" ;;
esac; done
! grep -q '^[0-9:]* FAIL' "$OUT"
