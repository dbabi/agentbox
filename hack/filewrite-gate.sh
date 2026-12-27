#!/bin/sh
# file.write gate (PLAN.md row 11-12; ARCHITECTURE.md §5.2, §5.3, §5.4; issue #28) on the local QEMU VM, none
# mode, through the real rootd, auditd and agentboxd: a write under an agent's own app's store.
#   hack/filewrite-gate.sh [install|release|checks|races|recover ...]   default: install checks races recover
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# checks   rootd starts tasks with no launch (AGENTBOX_TEST_NO_LAUNCH) and makes the apps fw/web, ft/web, fz/site and
#          fp1/web to fp3/web as a first deploy's Alloc does (AGENTBOX_TEST_APPS); file.write runs its own executor,
#          with no test effect. fw's tasks stay clean, and each task of ft and fp1 to fp3 is tainted, as a tainted
#          task taints its agent's workspace. Covers: a clean task's write through agentboxd runs at once, with its
#          INTENT and RESULT, the file the content's, the app's, its mode kept, no temp left and the replaced bytes
#          kept in CAS under file:<M>:<sha256 of path>; a path with NUL, LF, .., // or a space is INVALID_ARGS at
#          /path, from agentboxd and from rootd's own check; another agent's app and a missing one are the same
#          NOT_FOUND_OR_NOT_OWNED bytes, each 200-215 ms after the request and 200-205 ms from rootd's receipt to its
#          send in its pad log (AGENTBOX_TEST_PAD_LOG), timed as m6-v53 times them, with a SCHED_IDLE loop on each
#          VM CPU (an idle one on a Mac host wakes up to 15 ms late); a tainted task's write asks on
#          cli_or_phone, its P a line diff; a tainted creation asks on cli, approve.sock's pending.get is not_found
#          and its approve_webauthn refused, with an ALERT phone_ineligible; a second name added after the bind
#          refuses the approved write STALE{cas_changed}, with no INTENT; agentbox file revert, signed on the Mac,
#          puts the replaced bytes back.
# races    PLAN-1, symlink and hardlink races fail: 1,000 writes of a clean task against each racer, run as the app in
#          its store: a dir swapped for a link out of the store, the file for a link out or a FIFO, a second name of
#          the file, the file for a second name of a canary in the store, and one that takes delegations on the store
#          and the file, which would hold each write 45 s or more: rootd turned leases off, so it gets none and every
#          write lands. Then 1,000 tainted writes of three agents, each approval signed on the Mac after the temp's
#          name was planted. Each write runs or is refused, none waits more than 10 s, no byte outside the app's store
#          changes, the canary is never written or kept in CAS, a planted temp fails its write with EFFECT_FAILED and
#          stays, and no temp is left.
# recover  rootd dies (AGENTBOX_TEST_CRASH) at pending.intent, file.write.temp and pending.effect of an approved
#          write: at its restart each row settles, failed, failed and executed, by the file's hash, with no temp left.
#          Then it dies at file.write.temp, stays down, and the VM is power-cut (vm.sh cut): the boot's rootd settles
#          the row failed and unlinks the temp, whatever device number btrfs gives the app's store at that boot.
# PASS/FAIL lines go to .vm/filewrite-gate.txt, command output to .vm/filewrite-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh; RACES sets the writes per racer (1000).
# Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks races recover
N=${RACES:-1000}
OUT="$VM/filewrite-gate.txt" LOG="$VM/filewrite-gate.log"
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
# vcheck NAME: stdin runs as root on the VM, after the box half's helpers; PASS if it exits 0
vcheck() { if { echo ". /run/fw/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
copylib() { { echo 'mkdir -p /run/fw && cat > /run/fw/lib.sh <<"FWEOF"'; cat hack/filewrite-gate/lib.sh; echo 'FWEOF'; } | root || die "copy the box half"; }
failed() { grep -q '^[0-9:]* FAIL' "$OUT"; }
B=/var/lib/agentbox/current/bin/agentbox
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/fw/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# sign ID: approver #1's SSHSIG over row ID's H, made on the Mac with the VM key, as the laptop makes it
sign() { printf %s "$(box "h $1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm"; }
# approve NAME ID: ID approved with sign's signature through pending approve's stdin as the admin; PASS line NAME if
# rootd answers approved
approve() { sig=$(mktemp "$VM/sig.XXXXXX") && sign "$2" > "$sig" && r=$(hack/vm.sh ssh "$B pending approve --id $2" < "$sig" 2>>"$LOG" || :); rm -f "$sig"
  echo "approve $2: $r" >> "$LOG"; if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS $1"; else log "FAIL $1"; fi; }
# rowid NAME: the id a check stored as $G/NAME.id
rowid() { box "cat \$G/$1.id"; }
# prep: once a boot, rootd starts tasks with no launch and makes the gate's apps, agentboxd takes the sh CLI, file.write
# has no test effect, the agents are there, the ask caps a race needs are raised, and the store outside the apps holds
# its canary
prep() {
  copylib
  [ "$(box '[ -e $G/prepped ] && echo yes')" = yes ] && return 0
  vcheck "setup: rootd starts tasks with no launch and makes fw/web, ft/web, fz/site and fp1/web to fp3/web; agentboxd takes the sh CLI; no file.write test effect" <<'EOF'
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=fw/web,ft/web,fz/site,fp1/web,fp2/web,fp3/web AGENTBOX_TEST_PAD_LOG=/var/lib/agentbox/.fw-pad.log\n' > $RS/agentbox-rootd.service.d/50-filewrite.conf &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-filewrite.conf &&
  ! systemctl show -P Environment agentbox-rootd.service | grep -q AGENTBOX_TEST_GATE_EFFECT &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service &&
  for a in fw ft fz fp1 fp2 fp3; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a >/dev/null || exit 1; done &&
  for a in fw:web ft:web fz:site fp1:web fp2:web fp3:web; do m=$(app ${a%:*} ${a#*:}) && [ -n "$m" ] && [ -d /srv/app-$m ] && id app-$m >/dev/null || exit 1; done &&
  budget ask.agent_24h=100000 ask.agent_ops_24h=100000 &&
  rm -rf $OUT && mkdir -p $OUT/dir && printf 'outside\n' > $OUT/canary && printf 'outside too\n' > $OUT/dir/canary && chmod -R a+rX $OUT &&
  touch $G/prepped
EOF
  failed && die "the box setup failed; see $OUT and $LOG"
  return 0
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
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
checks)
  up
  prep
  vcheck "a clean task's write through agentboxd runs at once with its INTENT and RESULT: the content, the app's owner, the mode kept, no temp, the replaced bytes kept in CAS under file:<M>:<sha256 of path>" <<'EOF'
put fw web index.html 'old
' 0604 && t=$(tnew fw) && rpc fw $t file.write '{"path":"/srv/web/index.html","content":"new\n"}' && id=$(opid $G/rep) && echo "$id" > $G/land.id &&
  [ -n "$id" ] && [ "$(recs $id INTENT)" = 1 ] && cat $AU/seg-*.jsonl | grep "\"opId\":\"$id\"" | grep '"type":"RESULT"' | grep -q '"status":"executed"' &&
  d=$(srv fw web) && [ "$(cat $d/index.html)" = new ] && [ "$(stat -c '%U %a' $d/index.html)" = "app-${d##*-} 604" ] && [ -z "$(temps fw web)" ] &&
  p=$(printf 'old\n' | sha256sum | cut -c1-64) && [ "$(cat $CAS/files/$p)" = old ] && [ "$(stat -c '%U %a' $CAS/files/$p)" = "root 444" ] &&
  [ "$(sq "select count(*) from cas_refs where kind='file' and digest=? and holder=?" $p "file:${d##*-}:$(printf %s /srv/web/index.html | sha256sum | cut -c1-64)")" = 1 ] &&
  [ "$(sq 'select kept from file_writes where id=?' $id)" = 1 ]
EOF
  vcheck "a path with NUL, LF, .., // or a space is INVALID_ARGS at /path, from agentboxd's schema check and from rootd's own, with no P" <<'EOF'
t=$(tnew fw) && n=$(sq 'select count(*) from pending') &&
  for p in '/srv/web/a\u0000b' '/srv/web/a\nb' '/srv/web/../x' '/srv/web//x' '/srv/web/a b'; do
    rpc fw $t file.write "{\"path\":\"$p\",\"content\":\"x\"}" >/dev/null && [ "$(code $G/rep)" = INVALID_ARGS ] && [ "$(den $G/rep pointer)" = /path ] &&
      write fw $t "$p" x >/dev/null && [ "$(code $G/rep)" = INVALID_ARGS ] && [ "$(den $G/rep pointer)" = /path ] && [ "$(den $G/rep by)" = floor ] || { echo "$p: $(cat $G/rep)"; exit 1; }
  done && [ "$(sq 'select count(*) from pending')" = "$n" ]
EOF
  vcheck "another agent's app and a missing one get the same NOT_FOUND_OR_NOT_OWNED bytes, each 200-215 ms after the request and 200-205 ms from rootd's receipt to its send (the pad log), with a SCHED_IDLE loop on each VM CPU" <<'EOF'
trap idle EXIT && busy && sleep 1 && echo "SCHED_IDLE loops: $(busyn) of $(nproc) CPUs" && [ "$(busyn)" = "$(nproc)" ] &&
  t=$(tnew fw) && : > $PAD && : > $G/miss && for i in 1 2 3 4 5; do
    for p in site nope; do write fw $t "/srv/$p/x" x >/dev/null && [ "$(code $G/rep)" = NOT_FOUND_OR_NOT_OWNED ] || exit 1
      echo "$p $(ms $G/rep) $(cut -d' ' -f2- $G/rep | python3 -c 'import json,sys; r=json.load(sys.stdin); r["denial"].pop("id"); print(json.dumps(r, sort_keys=True))')" >> $G/miss; done; done &&
  cat $G/miss $PAD && [ "$(cut -d' ' -f3- $G/miss | sort -u | wc -l)" = 1 ] && [ "$(awk '$2 < 200 || $2 > 215' $G/miss | wc -l)" = 0 ] &&
  awk '$1 == "file.write" && $2 == "NOT_FOUND_OR_NOT_OWNED" {n++; if ($3 < 200 || $3 > 205) bad++} END {exit n != 10 || bad > 0}' $PAD
EOF
  vcheck "a tainted task's write asks, reason tainted, on cli_or_phone; its P binds the file's digest and a line diff; a human denies it" <<'EOF'
denyall ft && put ft web conf 'new
' && t=$(tnew ft) && taint $t && write ft $t /srv/web/conf 'newer\n' >/dev/null && id=$(pnd $G/rep) && [ -n "$id" ] &&
  [ "$(den $G/rep reason)" = tainted ] && [ "$(den $G/rep channel)" = cli_or_phone ] &&
  [ "$(bnd $id previousSha256)" = "$(printf 'new\n' | sha256sum | cut -c1-64)" ] && [ "$(pl $id diff)" = "$(printf '@@ -1,1 +1,1 @@\n-new\n+newer')" ] &&
  $B pending deny --id $id >/dev/null
EOF
  vcheck "a tainted task's creation asks on cli; approve.sock's pending.get is not_found, a phone approval is refused with an ALERT phone_ineligible, and the file is not made" <<'EOF'
denyall ft && t=$(tnew ft) && taint $t && write ft $t /srv/web/created.txt 'x' >/dev/null && id=$(pnd $G/rep) && [ -n "$id" ] && [ "$(den $G/rep channel)" = cli ] &&
  [ "$(bnd $id previousSha256)" = absent ] &&
  printf '{"op":"pending.get","id":"%s"}\n' $id | phone | tee /dev/stderr | grep -qF '"reason":"not_found"' &&
  a=$(python3 -c 'import base64; b=lambda n: base64.urlsafe_b64encode(b"x"*n).decode().rstrip("="); print("""{"credentialId":"%s","authenticatorData":"%s","clientDataJSON":"%s","signature":"%s","userHandle":"%s"}""" % (b(16), b(37), b(120), b(70), b(16)))') &&
  printf '{"op":"pending.approve_webauthn","id":"%s","assertion":%s}\n' $id "$a" | phone | tee /dev/stderr | grep -qF '"reason":"refused"' &&
  sleep 2 && alerted phone_ineligible $id && [ "$(st $id)" = pending ] && [ ! -e $(srv ft web)/created.txt ] && $B pending deny --id $id >/dev/null
EOF
  vcheck "a tainted write's ask, the file given a second name by the app before the approval: the approved write is refused STALE{cas_changed}, with no INTENT" <<'EOF'
denyall ft && put ft web linked 'one
' && t=$(tnew ft) && taint $t && write ft $t /srv/web/linked 'two\n' >/dev/null && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/linked.id &&
  as ft web ln linked linked.second
EOF
  approve "  ... a human approves it on the Mac" "$(rowid linked)"
  vcheck "  ... rootd refuses it STALE{cas_changed} before its INTENT, and the file keeps its bytes" <<'EOF'
id=$(cat $G/linked.id) && f=$(final $id 150) && echo "$f" && [ "$f" = "refused STALE:cas_changed" ] && [ "$(recs $id INTENT)" = 0 ] &&
  [ "$(cat $(srv ft web)/linked)" = one ] && rm -f $(srv ft web)/linked.second
EOF
  vcheck "agentbox file revert of the first write makes a human-started P, the laptop's alone: task none, the file it replaces now kept, a line diff back" <<'EOF'
land=$(cat $G/land.id) && r=$($B file revert $land) && echo "$r" && id=$(echo "$r" | sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' | head -1) && [ -n "$id" ] &&
  echo $id > $G/revert.id && [ "$(sq 'select task from pending where id=?' $id)" = "" ] && [ "$(sq 'select human from pending where id=?' $id)" != "" ] &&
  [ "$(bnd $id previousSha256)" = "$(printf 'new\n' | sha256sum | cut -c1-64)" ] && [ "$(pl $id diff)" = "$(printf '@@ -1,1 +1,1 @@\n-new\n+old')" ] &&
  printf '{"op":"pending.get","id":"%s"}\n' $id | phone | grep -qF '"reason":"not_found"'
EOF
  approve "  ... a human approves the revert on the Mac" "$(rowid revert)"
  vcheck "  ... the revert runs: the old bytes are back, with the app's owner and mode" <<'EOF'
id=$(cat $G/revert.id) && f=$(final $id 150) && echo "$f" && [ "$f" = executed ] && d=$(srv fw web) && [ "$(cat $d/index.html)" = old ] &&
  [ "$(stat -c '%U %a' $d/index.html)" = "app-${d##*-} 604" ] && [ -z "$(temps fw web)" ]
EOF
  failed && exit 1
  log "file.write gate checks: all checks passed" ;;
races)
  up
  prep
  for mode in dir link fifo hardlink canary lease; do
    p=/srv/web/f
    [ $mode != dir ] || p=/srv/web/d/f
    lands='c.get("ok", 0) > 0' # each racer leaves a write a way through, so each run meets it at the rename too
    [ $mode != lease ] || lands='c == {"ok": int(sys.argv[2])} and open(sys.argv[3]).read() == "0\n"'
    vcheck "PLAN-1 race $mode: $N writes of a clean task while the app's racer runs: each runs or is refused, none waits 10 s, nothing outside the store changes, no temp is left" <<EOF
d=\$(srv fw web) && t=\$(tnew fw) && m=\${d##*-} && other=\$(srv fz site) && rm -rf \$d/d \$d/d.real \$d/f \$d/.canary \$d/f.second && mkdir -p \$d/d &&
  printf 'start\n' > \$d/d/f && printf 'start\n' > \$d/f && printf 'the app keeps this\n' > \$d/.canary && chown -R app-\$m: \$d && chmod 0600 \$d/.canary &&
  tree \$OUT > \$G/out.before && tree \$other > \$G/other.before && rm -f \$G/stop &&
  { runuser -u app-\$m -- python3 \$G/racer.py $mode \$d \$OUT \$G/stop > \$G/racer.out 2>&1 & } && sleep 1 &&
  runuser -u agentbox -- python3 \$G/writer.py /run/agentbox-rootd/rootd.sock fw \$t "\$(pd)" "\$(epochs \$t)" $p $N $mode > \$G/race.$mode &&
  touch \$G/stop && sleep 2 && cat \$G/race.$mode && echo "racer swaps: \$(cat \$G/racer.out)" &&
  python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); c=s["counts"]; bad=[k for k in c if k not in ("ok","INVALID_ARGS","STALE:cas_changed","EFFECT_FAILED")]; sys.exit(1 if bad or sum(c.values()) != int(sys.argv[2]) or s["slowestMs"] >= 10000 or not ($lands) else 0)' \$G/race.$mode $N \$G/racer.out &&
  tree \$OUT | diff \$G/out.before - && tree \$other | diff \$G/other.before - && [ -z "\$(temps fw web)" ] && systemctl is-active -q agentbox-rootd.service &&
  [ "\$(cat \$d/.canary)" = "the app keeps this" ] && [ "\$(stat -c %h \$d/.canary)" = 1 ] &&
  for c in \$OUT/canary \$OUT/dir/canary \$d/.canary; do s=\$(sha256sum < \$c | cut -c1-64) && [ ! -e \$CAS/files/\$s ] && [ "\$(sq 'select count(*) from cas where digest=?' \$s)" = 0 ] && [ "\$(replaced \$s)" = 0 ] || exit 1; done
EOF
  done
  # planted: three agents, one tainted ask each a round (the box holds 3 CAS-binding asks, an agent 1), each temp
  # name planted by the app before the approval the Mac signs; each approved write fails, its planted file kept
  vcheck "PLAN-1 race planted: the three agents' stores hold their target" <<'EOF'
for a in fp1 fp2 fp3; do put $a web f 'kept
' || exit 1; done && rm -f $G/planted.*
EOF
  i=0
  while [ $i -lt "$N" ] && ! failed; do
    rows=$(box "plant $i") || :
    if [ "$(echo "$rows" | grep -c ' pnd_')" != 3 ]; then log "FAIL PLAN-1 race planted: round $i made no 3 asks; see $LOG"; echo "$rows" >> "$LOG"; break; fi
    args=""
    while read -r a id hh; do
      args="$args $a $id $(printf %s "$hh" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" | base64 | tr -d '\n')"
    done <<ROWS
$rows
ROWS
    r=$(box "planted $args") || r="the box call failed"
    if [ -n "$r" ]; then log "FAIL PLAN-1 race planted: round $i: $r"; break; fi
    i=$((i + 3))
  done
  failed || log "PASS PLAN-1 race planted: $i tainted writes, each approved on the Mac after its temp name was planted, each failed EFFECT_FAILED with the planted file kept and the target unchanged"
  failed && exit 1
  log "file.write gate races: all checks passed" ;;
recover)
  up
  prep
  for pt in pending.intent file.write.temp pending.effect; do
    n=$(echo $pt | tr . -)
    vcheck "recover $pt: rootd will die there once; a tainted task's write asks" <<EOF
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=fw/web,ft/web,fz/site,fp1/web,fp2/web,fp3/web AGENTBOX_TEST_PAD_LOG=/var/lib/agentbox/.fw-pad.log AGENTBOX_TEST_CRASH=%s:%s\n' $pt \$CM-$n > \$RS/agentbox-rootd.service.d/50-filewrite.conf &&
  rm -f \$CM-$n && systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service &&
  denyall ft && put ft web $n 'old
' && t=\$(tnew ft) && taint \$t && write ft \$t /srv/web/$n 'new\n' >/dev/null && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/$n.id
EOF
    approve "  ... a human approves it on the Mac" "$(rowid "$n")"
    want=failed file=old
    [ $pt = pending.effect ] && want=executed file=new
    vcheck "  ... rootd dies at $pt; at its restart the row settles $want by the file's hash, the file holds $file, no temp is left" <<EOF
id=\$(cat \$G/$n.id) && i=0; until [ -e \$CM-$n ]; do i=\$((i+1)); [ \$i -lt 300 ] || exit 1; sleep 1; done && echo "crashed after \$i s" &&
  f=\$(final \$id 300) && echo "\$f" && case "\$f" in $want*) ;; *) exit 1 ;; esac && [ "\$(cat \$(srv ft web)/$n)" = $file ] && [ -z "\$(temps ft web)" ] &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q 'AGENTBOX_TEST_CRASH: SIGKILL at $pt' &&
  { [ $pt != file.write.temp ] || journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q "pending \$id: removed the temp"; }
EOF
  done
  vcheck "recover: rootd without the crash hook" <<'EOF'
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=fw/web,ft/web,fz/site,fp1/web,fp2/web,fp3/web AGENTBOX_TEST_PAD_LOG=/var/lib/agentbox/.fw-pad.log\n' > $RS/agentbox-rootd.service.d/50-filewrite.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service
EOF
  # the drop-in is in /run, so only this boot's rootd has the hook, and once its marker is made it can't start again. The
  # app's file is synced, or the cut would take it too and leave the row indeterminate
  vcheck "recover power cut: rootd will die at file.write.temp and stay down; a tainted task's write asks" <<'EOF'
printf '[Service]\nExecStartPre=/bin/sh -c "[ ! -e %s ]"\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=fw/web,ft/web,fz/site,fp1/web,fp2/web,fp3/web AGENTBOX_TEST_CRASH=file.write.temp:%s\n' $CM-cut $CM-cut > $RS/agentbox-rootd.service.d/50-filewrite.conf &&
  rm -f $CM-cut && systemctl daemon-reload && systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service &&
  denyall ft && put ft web cut 'old
' && sync && t=$(tnew ft) && taint $t && write ft $t /srv/web/cut 'new\n' >/dev/null && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/cut.id
EOF
  id=$(rowid cut)
  approve "  ... a human approves it on the Mac" "$id"
  vcheck "  ... rootd dies at file.write.temp with the temp written, and stays down" <<EOF
i=0; until [ -e \$CM-cut ]; do i=\$((i+1)); [ \$i -lt 300 ] || exit 1; sleep 1; done; sleep 5
! systemctl is-active -q agentbox-rootd.service && d=\$(srv ft web) && [ "\$(temps ft web)" = "\$d/.agentbox-$id.tmp" ] && echo "the store is device \$(stat -c %d \$d)"
EOF
  failed && exit 1
  old=$(bootid)
  hack/vm.sh cut >>"$LOG" 2>&1 || die "vm.sh cut failed"
  wait_boot "$old" 900 || die "no SSH after the power cut (see $VM/boot-*.log)"
  settle; copylib
  vcheck "  ... the VM is power-cut: at its boot the row settles failed by the file's hash, the file holds old, and the temp is gone" <<EOF
f=\$(final $id 300) && d=\$(srv ft web) && echo "\$f; the store is device \$(stat -c %d \$d)" && [ "\$f" = "failed EFFECT_FAILED" ] && [ "\$(cat \$d/cut)" = old ] && [ -z "\$(temps ft web)" ] &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q "pending $id: removed the temp"
EOF
  failed && exit 1
  log "file.write gate recover: all checks passed" ;;
*) die "unknown stage $s" ;;
esac; done
