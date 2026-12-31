#!/bin/sh
# The host half that hack/clear-gate.sh and the stage clear of hack/gocache-gate.sh share: a command and a check on the box, the
# laptop's signature and its own agentbox approve, a review, a push policy, and a box that reaches the git gate's GitHub
# stand-in. The gate that sources it has VM, OUT, LOG, log, die and root. It sets LIB, the box half that its checks source, D, a
# directory for the stand-ins, and S, the name that starts the checks made here.
# shellcheck disable=SC2034 # the gates read these
GH_PORT=$((7900 + ${AGENTBOX_VM_ID:-0})) SSH_PORT=$((2222 + ${AGENTBOX_VM_ID:-0})) A=/var/lib/agentbox/current/bin/agentbox
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". $LIB"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() { if { echo ". $LIB"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
# hcheck NAME CMD...: CMD runs on the host; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
failed() { grep -q '^[0-9:]* FAIL' "$OUT"; }
# sign ID: the VM key's SSHSIG over row ID's H; submit ID: it through pending approve's stdin, as the admin: the reply line, or
# "" with none. For a check that looks at the box while the row waits or runs, where the laptop's command waits for the end
sign() { printf %s "$(box "h $1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$L/$1.sig"; }
submit() { hack/vm.sh ssh "$A pending approve --id $1" < "$L/$1.sig" 2>>"$LOG" || :; }
approved() { echo "$1"; [ "$1" = '{"ok":true,"state":"approved"}' ]; }
# laptop "ID..." TYPED: the laptop's own agentbox approve of these rows, with the lines TYPED at its prompts, one for each; a comma in one
# of them is a line end too. Its exit code, and its output in $L/out too
laptop() {
  # shellcheck disable=SC2086 # an argument per id
  printf '%s\n' "$2" | tr , '\n' | env -i PATH=/usr/bin:/bin HOME="$L/home" TERM=dumb "$L/agentbox" approve --box clearbox --ssh-config "$L/ssh.conf" --key "$VM/id_vm" $1 > "$L/out" 2>&1
  r=$?; cat "$L/out"; return $r
}
# cleans SUBJECT...: the laptop signs the clears P, and says of each SUBJECT that it is clean. left [SUBJECT...]: what it named after
# that as still tainted, in this order. refuses WHY: it signs P, exits 1, and its last line starts with WHY. wrong TYPED: for TYPED it
# exits 1 and signs nothing
cleans() { laptop "$P" "$N" || return 1; for subject; do grep -qxF "done: $subject is clean" "$L/out" || return 1; done; }
left() { ! grep -F "couldn't tell for everything" "$L/out" && [ "$(sed -n '/^still tainted:$/,$s/^  //p' "$L/out")" = "$(printf '%s\n' "$@")" ]; }
refuses() { ! laptop "$P" "$N" && case $(tail -n 1 "$L/out") in "$1"*) ;; *) return 1 ;; esac; }
wrong() { ! laptop "$P" "$1" && grep 'typed_mismatch: ' "$L/out" | grep -q 'nothing was signed$'; }
# review AGENT|SUBJECT [OPTION]: taint review on the box. P is the pending clears that it made, in the order of their pages, "" for
# none, and N what the laptop asks for, a line for each. takes LINES: P and N, from what the box half's review printed. pick N...: P and
# N are the Nth of them alone
review() { takes "$(box "review $*")"; }
takes() { P=$(printf '%s\n' "$1" | cut -d ' ' -f 1 | tr '\n' ' ') N=$(printf '%s\n' "$1" | cut -s -d ' ' -f 2); P=${P% }; }
pick() {
  p='' typed=''
  for i; do p="$p $(echo "$P" | cut -d ' ' -f "$i")" typed="$typed$(echo "$N" | sed -n "${i}p")
"; done
  P=${p# } N=${typed%?}
}
# policy AGENT: the remote AGENT-origin of AGENT's repo app, the stand-in's private acme/pp, with a push policy that the laptop signed
policy() {
  P=$(box "\$B remote set --id $1-origin --agent $1 --project app --url https://github.com/acme/pp >&2 && \$B remote push-policy --id $1-origin --policy allow |
    sed -n 's/.*\"pending\":\"\\(pnd_[0-9A-Z]*\\)\".*/\\1/p'") || :
  hcheck "$S: a push policy for the private remote of $1, signed on the laptop" laptop "$P" "$1-origin"
  vcheck "  ... is in force" <<EOF
waits $P executed && \$B remote list --agent $1 | grep -qF '"push_policy":"allow"'
EOF
}
# stop AGENT...: what these agents left: the audit chain verifies and no unit failed; then they go, for the memory of the next
stop() {
  vcheck "$S: the audit chain verifies, and no unit failed" <<'EOF'
$B audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  for a; do box "\$B agent remove --name $a >&2" || log "agent $a was not removed (see $LOG)"; done
}
# put FILE DEST MODE: FILE of the host in DEST on the box
put() { { echo x; cat "$1"; } | hack/vm.sh ssh "sudo -S -p '' sh -c 'cat > $2 && chmod $3 $2'" || die "copy $2"; }
# halves VARS DIR:NAME...: the box half hack/DIR-gate/lib.sh of each gate as /run/NAME/lib.sh on the box, after the assignments VARS and
# UP, the port of the GitHub stand-in. carries, with the same arguments: the script that puts them there
halves() { carries "$@" | root || die "copy the box halves"; }
carries() {
  v="UP=$GH_PORT $1"; shift
  for h; do printf 'mkdir -p /run/%s && cat > /run/%s/lib.sh <<"LIBEOF"\n%s\n' "${h#*:}" "${h#*:}" "$v"; cat "hack/${h%:*}-gate/lib.sh"; echo LIBEOF; done
}
# stands: the laptop, in a new directory L of the host, and the GitHub stand-in. A gate names its own stand-ins RPID and UPID: all of
# them end with the script
ended() { for p in ${SPID:-} ${RPID:-} ${UPID:-}; do kill "$p" 2>/dev/null || :; done; rm -rf "${L:?}"; }
stands() {
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  L=$(mktemp -d /tmp/agentbox-clear.XXXXXX)
  trap ended EXIT
  rm -rf "$D" && mkdir -p "$D/stub" "$L/home"
  { go build -o "$L/agentbox" ./cmd/agentbox && go build -o "$D/stub-bin" ./hack/git-gate/stub &&
    GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$D/gate-dns" ./hack/gate-dns; } || die "build the laptop's agentbox, the GitHub stand-in and gate-dns"
  { printf 'Host clearbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$SSH_PORT" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
  GHT=gatetoken-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  "$D/stub-bin" -listen "127.0.0.1:$GH_PORT" -dir "$D/stub" -token "$GHT" >"$D/stub.log" 2>&1 &
  SPID=$!
  begun "$D/stub/ca.pem"
}
# begun FILE: a stand-in has written its CA to FILE, so it has started
begun() { i=0; until [ -s "$1" ]; do i=$((i+1)); [ $i -lt 100 ] || die "a stand-in did not start: no $1"; sleep 0.2; done; }
# modules: the Go cache gate's fake proxy.golang.org and sum.golang.org, with their files in $D/go
modules() {
  GOP=$((7800 + ${AGENTBOX_VM_ID:-0})) GOS=$((7850 + ${AGENTBOX_VM_ID:-0})) GOT=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$D/upstream" ./hack/gocache-gate/upstream || die "build the stand-in of the Go hosts"
  "$D/upstream" -listen "127.0.0.1:$GOP" -sum "127.0.0.1:$GOS" -token "$GOT" -out "$D/go" >"$D/upstream.log" 2>&1 &
  UPID=$!
  for f in ca.pem vkey gosum; do begun "$D/go/$f"; done
}
# github: on a box that forwards GH_PORT and has the box halves: GitHub's names, its token and its CA, by the git gate's own box
# setup, whose agents go again; and rootd starts tasks with no launch
github() {
  echo 'mkdir -p /run/gg' | root || die "make /run/gg"
  put "$D/stub/ca.pem" /run/gg/ca.pem 0644
  put "$D/gate-dns" /run/gg/gate-dns 0755
  { printf 'cat > /run/gg/checks.sh <<"GGEOF"\nUP=%s TOKEN=%s\n' "$GH_PORT" "$GHT"; cat hack/git-gate/checks.sh; printf 'GGEOF\nsh /run/gg/checks.sh setup\n'; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "${l%% *} setup (git gate): ${l#* }" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=0$' "$VM/guest.out" || die "the git gate's box setup failed; see $OUT and $LOG"
  vcheck "setup: rootd starts tasks with no launch, and holds a snapshot while the hold file exists; the git gate's agents are gone" <<'EOF'
setup && for a in gg gt go gr; do $B agent remove --name $a >/dev/null || exit 1; done
EOF
}
# image: hack/gate-image, which has git, node, npm, Go and uv, built on the box with the box's own resolver, and once more after a failed
# try. With deps it trusts the CA of the fake proxy.golang.org
image() {
  tar -cf - -C "$ROOT/image" task -C "$ROOT/hack" gate-image | hack/vm.sh ssh 'rm -rf /tmp/cg-image && mkdir /tmp/cg-image && tar -C /tmp/cg-image -xf -' || die "copy the image's files"
  vcheck "setup: the gate's task image, with git, node, npm, Go and uv, builds on the box" <<'EOF'
build() { podman build -q --network=host -t $IMG -f /tmp/cg-image/gate-image/Containerfile /tmp/cg-image/task </dev/null; }
within 60 getent hosts registry-1.docker.io && { build || { sleep 10; build; }; } && { [ ! -e /run/gc/ca.pem ] || trusts; } && rm -f $TAR && podman save -o $TAR $IMG && chmod 0644 $TAR
EOF
}
# vendors: the model's stand-in of the keys gate on port MP of the host, and K, a key for it, which agentbox-keys gets. It needs the bus
# gate's box half
vendors() {
  rm -f "$D/model/ca.pem" # an earlier run's: begun waits for the new one
  mkdir -p "$D/model" && go build -o "$D/upstream" ./hack/keys-gate/upstream || die "build the model's stand-in"
  K=sk-ant-api03-GATE$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
  "$D/upstream" -listen "127.0.0.1:$MP" -token "$K" -out "$D/model" -keys "anthropic=$K" >"$D/upstream.log" 2>&1 &
  UPID=$!
  begun "$D/model/ca.pem"
  put "$D/model/ca.pem" /run/bus/ca.pem 0644
  vcheck "$S: api.anthropic.com is the model's stand-in for agentbox-keys alone, which has a key for it" <<EOF
vendor $K
EOF
}
