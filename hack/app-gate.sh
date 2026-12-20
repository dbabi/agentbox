#!/bin/sh
# App gate (PLAN.md row 11-12; ARCHITECTURE.md §5.2, §5.3, §5.4; issue #747) on the local arm64 QEMU VM, none mode,
# through the real rootd and auditd, with a fake agentboxd: app.deploy's bind.
#   hack/app-gate.sh [install|release|deploy ...]   default: install deploy
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# deploy   rootd starts tasks with no launch (AGENTBOX_TEST_NO_LAUNCH) and makes agent da's apps s0 to s6 as a first
#          deploy's Alloc does (AGENTBOX_TEST_APPS); agents da, db, dc, dd, fa, fb, fc and dz; a base planted in bases.list with its
#          archive and config digest, as a pull leaves them (no build reads it before #748). Every deploy comes from a
#          fake agentboxd that claims Cedar's Run. Covers: a new app's deploy asks, and its P binds the copy,
#          cas/ctx/<casDigest>, root-owned with the store's modes and the context's bytes, the manifest's JCS hash, the
#          Containerfile's digest and its render FROM the base's config digest; each signed field changed against the
#          app's row (CAS, Containerfile and base digests, port, exposure, egress) asks, and a deploy that changes none
#          runs unsigned, its effect EFFECT_FAILED until #748, with its INTENT and RESULT; a second deploy while the first
#          asks is ADMISSION_REJECTED{own_cas_pending}; a context past deploy.ctx_max_bytes, 65,536 entries or depth 64
#          is ADMISSION_REJECTED{context_too_large}; a link, USER and tailnet:443 refuse; each refusal with no P and no
#          new file under cas/; a quote writes nothing; a manifest swapped during the walk changes neither the bound port
#          nor manifestHash. Then three fresh agents fill a 40 MiB store: the deploy that doesn't fit is BUSY, with one ALERT
#          cas_full, while a taint.clear INTENT sent to auditd every 2 s is ACKed within 1 s and agent remove executes
#          (taint.clear's execution reruns in milestone 8); and a context of a million empty files is refused while rootd
#          keeps answering.
# PASS/FAIL lines go to .vm/app-gate.txt, command output to .vm/app-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install deploy
OUT="$VM/app-gate.txt" LOG="$VM/app-gate.log"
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
vcheck() { if { echo ". /run/ag/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
copylib() { { echo 'mkdir -p /run/ag && cat > /run/ag/lib.sh <<"AGEOF"'; cat hack/app-gate/lib.sh; echo 'AGEOF'; } | root || die "copy the box half"; }
failed() { grep -q '^[0-9:]* FAIL' "$OUT"; }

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
deploy)
  up
  copylib
  vcheck "setup: rootd starts tasks with no launch and makes da's apps s0 to s6, agentboxd takes the sh CLI; agents da to dd, fa to fc and dz; the planted base in bases.list" <<'EOF'
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=da/s0,da/s1,da/s2,da/s3,da/s4,da/s5,da/s6\n' > $RS/agentbox-rootd.service.d/50-app-gate.conf &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-app-gate.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service agentboxd.service &&
  for a in da db dc dd fa fb fc; do $B agent add --name $a >/dev/null || exit 1; done && $B agent add --name dz --disk-bytes 8589934592 >/dev/null &&
  plant && grep -qxF "$BASE" $BL && [ "$(sq "select count(*) from apps where owner='da' and state='stopped'")" = 7 ]
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  # --- the bind ---
  vcheck "a new app's deploy, claimed Run, asks; its P binds cas/ctx/<casDigest>, root 0555 with files 0444 and run 0555 and the context's bytes, the manifest's JCS hash, the Containerfile's digest and its render FROM the base's config digest" <<'EOF'
ctx da web && deploy da web web && id=$(pnd $G/rep) && d=$(bnd $id casDigest) && o=$CAS/ctx/$d && echo "$id $d" &&
  [ "$(bnd $id new)" = 1 ] && [ "$(bnd $id appId)" = 0 ] && [ "$(stat -c '%U %a' $o)" = "root 555" ] &&
  [ "$(stat -c %a $o/agentbox-app.json $o/Containerfile $o/run | tr '\n' ' ')" = "444 444 555 " ] && diff -r $o $WS/da/web &&
  [ "$(bnd $id manifestHash)" = "$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True,separators=(",",":")).encode()).hexdigest())' $o/agentbox-app.json)" ] &&
  [ "$(bnd $id containerfileDigest)" = "$(sha256sum < $o/Containerfile | cut -c1-64)" ] &&
  [ "$(sq "select json_extract(plaintext, '\$.containerfile') from pending where id=?" $id)" = "$(printf 'FROM %s\nCOPY . /app\nCMD ["/app/run"]' $CFG)" ] &&
  [ "$(sq "select json_extract(plaintext, '\$.diff') from pending where id=?" $id)" = "$(printf 'add Containerfile\nadd agentbox-app.json\nadd run')" ] &&
  deny $id
EOF
  vcheck "the sign rule, first: each of s0 to s6, with no deploy recorded, asks; a human denies each" <<'EOF'
for s in s0 s1 s2 s3 s4 s5 s6; do deploy da $s web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] || exit 1
  echo "$(bnd $id casDigest) $(bnd $id containerfileDigest) $(bnd $id baseDigest)" > $G/sign.$s; deny $id; done
  [ "$(sort -u $G/sign.s* | wc -l)" = 1 ]
EOF
  vcheck "the sign rule: rows that record that deploy, but for one signed field each: s1 another CAS digest, s2 Containerfile digest, s3 base digest, s4 port, s5 exposure, s6 egress; s0 none" <<'EOF'
systemctl stop agentboxd.service agentbox-rootd.service && read -r c f b < $G/sign.s0 && python3 - $DB "$c" "$f" "$b" <<'PY'
import sqlite3, sys
db, c, f, b = sys.argv[1:]
o = "f" * 64
d = sqlite3.connect(db)
for name, (cc, ff, bb, port, exp, eg) in {"s0": (c, f, b, 8000, "none", "[]"), "s1": (o, f, b, 8000, "none", "[]"), "s2": (c, o, b, 8000, "none", "[]"),
        "s3": (c, f, o, 8000, "none", "[]"), "s4": (c, f, b, 9000, "none", "[]"), "s5": (c, f, b, 8000, "tailnet", "[]"),
        "s6": (c, f, b, 8000, "none", '["api.example.com:443"]')}.items():
    d.execute("update apps set ctx_digest=?, containerfile_digest=?, base_digest=?, port=?, exposure=?, egress=? where owner='da' and name=?",
              (cc, ff, bb, port, exp, eg, name))
d.commit()
PY
r=$?; systemctl start agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service agentboxd.service && exit $r
EOF
  vcheck "  ... claimed Run, s1 to s6 each ask, and s0, which changes no signed field, runs unsigned: its effect is EFFECT_FAILED until #748, its run row failed with its INTENT and RESULT" <<'EOF'
for s in s1 s2 s3 s4 s5 s6; do deploy da $s web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] || { echo "$s did not ask"; exit 1; }; deny $id; done
  deploy da s0 web && [ "$(code $G/rep)" = EFFECT_FAILED ] && r=$(sq "select id from pending where task=? and kind='run'" "$t") && [ -n "$r" ] &&
  [ "$(sq 'select state from pending where id=?' $r)" = failed ] && [ "$(recs $r INTENT)" = 1 ] && [ "$(recs $r RESULT)" = 1 ]
EOF
  vcheck "a second deploy while the first asks is ADMISSION_REJECTED{own_cas_pending}, with no new file under cas/" <<'EOF'
deploy da web web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] && stored > $G/before && ctx da web2 x=2 && deploy da web2 web2 &&
  [ "$(code $G/rep) $(what $G/rep)" = "ADMISSION_REJECTED own_cas_pending" ] && nonew $G/before && deny $id
EOF
  vcheck "past deploy.ctx_max_bytes (1 MiB here), 65,536 entries or depth 64: ADMISSION_REJECTED{context_too_large} with each limit, no P and no new file under cas/" <<'EOF'
budget deploy.ctx_max_bytes=1048576 && ctx da c1 && head -c 1048577 /dev/zero > $WS/da/c1/big &&
  ctx da c2 && python3 -c 'import os,sys; [open(os.path.join(sys.argv[1], "f%05d" % i), "w").close() for i in range(65534)]' $WS/da/c2 &&
  ctx da c3 && mkdir -p "$WS/da/c3/$(seq -s/ 1 64 | sed 's/[0-9]*/d/g')" && touch "$WS/da/c3/$(seq -s/ 1 64 | sed 's/[0-9]*/d/g')/f" &&
  n=$(rows) && stored > $G/before &&
  for c in c1:1048576 c2:65536 c3:64; do deploy da web ${c%:*} || exit 1
    [ "$(code $G/rep) $(what $G/rep) $(den $G/rep limit)" = "ADMISSION_REJECTED context_too_large ${c#*:}" ] || exit 1; done &&
  [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]; r=$?; budget; exit $r
EOF
  vcheck "a link, a USER and tailnet:443 refuse: INVALID_ARGS at /context and /context/USER, FLOOR_NEVER{exposure_443}, each with no P and no new file under cas/" <<'EOF'
ctx da l1 && ln -s /etc/shadow $WS/da/l1/x && ctx da u1 "Containerfile=FROM $BASE
USER app
" && ctx da e1 'agentbox-app.json={"v":1,"port":443,"exposure":"tailnet","egress":[]}' && n=$(rows) && stored > $G/before &&
  deploy da web l1 && [ "$(code $G/rep) $(ptr $G/rep)" = "INVALID_ARGS /context" ] &&
  deploy da web u1 && [ "$(code $G/rep) $(ptr $G/rep)" = "INVALID_ARGS /context/USER" ] &&
  deploy da web e1 && [ "$(code $G/rep) $(what $G/rep)" = "FLOOR_NEVER exposure_443" ] &&
  [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]
EOF
  vcheck "a quote of a deploy reads and writes nothing: a signed CLI ask, inexact, no row, no file under cas/, no reservation" <<'EOF'
n=$(rows) && stored > $G/before && t=$(tnew da) &&
  fake "{\"op\":\"task.op\",\"name\":\"ask.quote\",\"task\":\"$t\",\"agent\":\"da\",\"args\":{\"ops\":[{\"name\":\"app.deploy\",\"args\":{\"app\":\"web\",\"context\":\"web\"}}]},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$(pd)\",\"taintEpochs\":$(epochs $t)},\"itemsCedar\":[{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null}]}" > $G/rep &&
  cat $G/rep && grep -qF '"items":[{"cost":"ask_cli","reason":"signed","exact":false' $G/rep && [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]
EOF
  vcheck "a manifest swapped between ports 8000 and 9000 during the walk changes neither the bound port nor manifestHash: each is the stored copy's" <<'EOF'
ctx da race && python3 -c 'import os,sys; [open(os.path.join(sys.argv[1], "f%04d" % i), "wb").write(b"x" * 4096) for i in range(2000)]' $WS/da/race &&
  rm -f $G/stop
( d=$WS/da/race; while [ ! -e $G/stop ]; do for p in 8000 9000; do printf '{"v":1,"port":%s,"exposure":"none","egress":[]}' $p > $d/.m && mv $d/.m $d/agentbox-app.json; done; done ) &
ok=0; for i in 1 2 3 4 5 6 7 8; do deploy da web race > /dev/null; id=$(pnd $G/rep) || continue
    o=$CAS/ctx/$(bnd $id casDigest); p=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' $o/agentbox-app.json)
    h=$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True,separators=(",",":")).encode()).hexdigest())' $o/agentbox-app.json)
    echo "bound $(bnd $id port) $(bnd $id manifestHash); stored $p $h"; [ "$(bnd $id port)" = "$p" ] && [ "$(bnd $id manifestHash)" = "$h" ] || { touch $G/stop; exit 1; }
    ok=$((ok+1)); deny $id; done; touch $G/stop; wait; [ $ok -ge 1 ]
EOF
  # --- a full store, and a context of a million names ---
  vcheck "three agents fill a 40 MiB store: fa and fb ask, fc's deploy that doesn't fit is BUSY twice, with one ALERT cas_full; meanwhile a taint.clear INTENT sent to auditd every 2 s is ACKed within 1 s, and agent remove of dd executes" <<'EOF'
collected && budget cas.max_bytes=41943040 && for a in fa fb fc; do ctx $a fill && head -c 16777216 /dev/urandom > $WS/$a/fill/blob && chown ag-$a $WS/$a/fill/blob; done &&
  a0=$(alerts cas_full); rm -f $G/stop $G/acks
( i=0; while [ ! -e $G/stop ]; do i=$((i+1)); s=$(date +%s%N)
      $B audit send --timeout 10s --socket /run/agentbox-audit/rootd.sock "{\"type\":\"INTENT\",\"opId\":\"gate-clear-$i\",\"name\":\"taint.clear\",\"origin\":\"admin\",\"signer\":\"gate\",\"args\":{\"subject\":\"workspace:zz#99\",\"contentId\":\"c\"},\"taintEpochs\":{\"workspace:zz#99\":0}}" > /dev/null &&
      echo $(( ($(date +%s%N) - s) / 1000000 )) >> $G/acks || echo fail >> $G/acks; sleep 2; done ) &
  deploy fa web fill > $G/a1 && deploy fb web fill > $G/b1 && deploy fc web fill > $G/c1 && deploy fc web fill > $G/c2 &&
  $B agent remove --name dd && sleep 6; touch $G/stop; wait
  cat $G/acks; echo "$(code $G/a1) $(code $G/b1) $(code $G/c1) $(code $G/c2) alerts $(( $(alerts cas_full) - a0 ))"
  cat $AU/seg-*.jsonl | grep '"type":"DENY"' | grep '"op":"app.deploy"' | tail -4; sq "select group_concat(kind || ' ' || size, ', ') from cas"
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -E 'DENY by=floor op=app.deploy|cas' | tail -8
  [ "$(code $G/a1) $(code $G/b1) $(code $G/c1) $(code $G/c2)" = "NEEDS_SIGNATURE NEEDS_SIGNATURE BUSY BUSY" ] && [ $(( $(alerts cas_full) - a0 )) = 1 ] &&
  [ "$(grep -c . $G/acks)" -ge 3 ] && ! grep -qv '^[0-9]*$' $G/acks && [ "$(sort -n $G/acks | tail -1)" -lt 1000 ] &&
  [ "$(sq "select state from ids where kind='agent' and name='dd'")" = retired ]; r=$?
  deny "$(pnd $G/a1)"; deny "$(pnd $G/b1)"; budget; exit $r
EOF
  vcheck "a context of a million empty files is ADMISSION_REJECTED{context_too_large} at 65,536 entries, while rootd answers a probe every half second within 2 s" <<'EOF'
c0=$(date +%s) && ctx dz m && mkdir -p $WS/dz/m/f && python3 -c 'import os,sys
d = os.open(sys.argv[1], os.O_RDONLY)
for i in range(1000000):
    os.close(os.open("%07d" % i, os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=d))' $WS/dz/m/f && [ "$(ls -f $WS/dz/m/f | wc -l)" -ge 1000000 ] &&
  echo "a million files in $(( $(date +%s) - c0 )) s" &&
  t2=$(tnew dz) && [ -n "$t2" ] || exit 1
rm -f $G/stop $G/probes; s=$(date +%s)
( while [ ! -e $G/stop ]; do op dz $t2 system.info '{}' $G/probe > /dev/null; cut -d' ' -f1 $G/probe >> $G/probes; sleep 0.5; done ) &
  deploy dz app m; e=$(date +%s); sleep 1; touch $G/stop; wait
  echo "the deploy took $((e - s)) s; probes $(sort -n $G/probes | tr '\n' ' ')"
  [ "$(code $G/rep) $(what $G/rep) $(den $G/rep limit)" = "ADMISSION_REJECTED context_too_large 65536" ] &&
  [ "$(grep -c . $G/probes)" -ge 1 ] && [ "$(sort -n $G/probes | tail -1)" -lt 2000 ] && [ "$(held)" = 0 ]
EOF
  rm -f /run/systemd/system/agentbox-rootd.service.d/50-app-gate.conf 2>/dev/null || :
  failed && exit 1
  log "app gate: all checks passed" ;;
*) die "unknown stage $s" ;;
esac; done
