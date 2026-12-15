#!/bin/sh
# Cedar policy gate (PLAN.md row 9-10; ARCHITECTURE.md §5.2, Appendix D; issue #345) on the local QEMU VM, arm64 UEFI,
# none mode, through the real install and release pipeline.
#   hack/policy-gate.sh [uefi|bios] [install|release|checks ...]   default: install checks
# uefi (default) is the arm64 VM, bios the amd64 one (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline, so both daemons reach the box the real
#          way, with Appendix D in their binary and no policy file.
# release  installs this checkout as a new release on the running VM with its own install.sh and restarts rootd and
#          agentboxd on it, for iterating on a box that install made.
# checks   rootd and agentboxd each log Appendix D's digest at start, the one policy check --file /dev/null prints with
#          no daemon. policy set of a custom forbid answers one new digest; both daemons log it, agentboxd from a
#          reload in the same process; custom.cedar is the file, root:root 0644 in a 0755 dir; policy check shows the
#          digest; the audit INTENT holds the policy only as {sha256, len}, its RESULT the digest, and no segment holds
#          its text. Each bad candidate (a permit, @id("tainted-ask"), a misspelled context key, U+202E, 32 KiB + 1) is
#          refused with its problems and changes nothing: the file, both digests and the audit's policy.set INTENTs.
#          policy set --file /dev/null restores Appendix D's digest in both. Then by hand: a custom.cedar with a permit,
#          one with a missing and a repeated @id, a symlink and a group-writable file each stop rootd (status 78, never
#          restarted) and agentboxd, each naming the problem and the fix, and policy check --file names a policy's
#          problem with rootd down. With the file gone, both start again on Appendix D and no unit is failed.
# PASS/FAIL lines go to .vm/policy-gate.txt, command output to .vm/policy-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install checks
OUT="$VM/policy-gate.txt" LOG="$VM/policy-gate.log"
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

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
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
  CHECKED=1
  guest <<'EOF'
fails=0
check() { if (eval "$2") >/var/tmp/pg-out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' /var/tmp/pg-out | tail -40; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox P=/var/lib/agentbox/control/policy/custom.cedar AU=/var/lib/agentbox/audit
R=agentbox-rootd.service D=agentboxd.service T=/var/tmp/policy-gate
rm -rf $T && mkdir -p $T
# j KEY: KEY of the JSON object on stdin; a list prints one item a line
j() { python3 -c 'import json,sys; v=json.load(sys.stdin).get(sys.argv[1]); print("\n".join(v) if isinstance(v,list) else v)' "$1"; }
# run U: U's journal since its current start
run() { journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID "$1")" -o cat; }
# loaded U DIGEST N: U's start loaded Appendix D and N custom policies with DIGEST
loaded() { run "$1" | grep -qF "policy set loaded from $P: 26 Appendix D and $3 custom policies, policyDigest $2"; }
# intents: the policy.set INTENTs in audit, one line each
intents() { python3 -c '
import glob, json, sys
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f):
        r = json.loads(l); b = r.get("body") or {}
        if r.get("type") == "INTENT" and b.get("name") == "policy.set": print(b["opId"])' $AU; }
# audited SHA LEN DIGEST: the last policy.set INTENT holds the policy as exactly {sha256, len}, from rootd's admin
# socket, and its one RESULT executed with DIGEST
audited() { python3 -c '
import glob, json, sys
au, sha, n, dig = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
recs = [json.loads(l) for f in sorted(glob.glob(au + "/seg-*.jsonl")) for l in open(f)]
i = [r for r in recs if r.get("type") == "INTENT" and (r.get("body") or {}).get("name") == "policy.set"][-1]
b = i["body"]
assert i["producer"] == "rootd" and b.get("origin") == "admin" and b["args"] == {"policy": {"sha256": sha, "len": n}}, i
res = [r for r in recs if r.get("type") == "RESULT" and (r.get("body") or {}).get("opId") == b["opId"]]
assert len(res) == 1 and res[0]["body"]["status"] == "executed" and res[0]["body"]["outputs"] == {"policyDigest": dig}, res' $AU "$@"; }
DEF=$($B policy check --file /dev/null | j policyDigest)
check "policy check --file /dev/null, with no daemon, prints Appendix D's digest" 'echo "$DEF" | grep -qxE "[0-9a-f]{64}"'
check "a new box has no custom.cedar" '[ ! -e $P ]'
check "rootd logged Appendix D's digest at start" 'loaded $R $DEF 0'
check "agentboxd logged Appendix D's digest at start" 'loaded $D $DEF 0'
check "policy check through rootd: ok, with that digest" '$B policy check > $T/c && [ "$(j ok < $T/c)" = True ] && [ "$(j policyDigest < $T/c)" = "$DEF" ]'
cat > $T/forbid.cedar <<'X'
// the policy gate's custom forbid
@id("gate-no-tainted-push") forbid(principal, action == Agentbox::Action::"repo.push", resource)
  when { context.tainted };
X
NEW=$($B policy check --file $T/forbid.cedar | j policyDigest) DI=$(systemctl show -P InvocationID $D)
SHA=$(sha256sum < $T/forbid.cedar | cut -d " " -f 1) LEN=$(wc -c < $T/forbid.cedar)
check "policy set of a forbid answers a new digest, the one policy check --file gives" '
  $B policy set --file $T/forbid.cedar > $T/s && [ "$(j ok < $T/s)" = True ] && [ "$(j policyDigest < $T/s)" = "$NEW" ] && [ "$NEW" != "$DEF" ]'
check "  ... rootd logged it" 'run $R | grep -F " policy.set dn_" | grep -qF ": 26 Appendix D and 1 custom policies, policyDigest $NEW"'
check "  ... agentboxd reloaded it, in the same process" '
  run $D | grep -qF "policy.reload: 26 Appendix D and 1 custom policies, policyDigest $NEW" && [ "$(systemctl show -P InvocationID $D)" = "$DI" ]'
check "  ... custom.cedar is the file, root:root 0644 in a root:root 0755 dir" '
  cmp $T/forbid.cedar $P && [ "$(stat -c %U:%G:%a $P)" = root:root:644 ] && [ "$(stat -c %U:%G:%a ${P%/*})" = root:root:755 ]'
check "  ... policy check through rootd shows the one new digest, ok" '$B policy check > $T/c && [ "$(j ok < $T/c)" = True ] && [ "$(j policyDigest < $T/c)" = "$NEW" ]'
check "  ... the audit INTENT holds the policy only as {sha256, len}, and its RESULT the digest" 'audited $SHA $LEN $NEW'
check "  ... no audit segment holds the policy text" '! grep -rqF gate-no-tainted-push $AU'
check "  ... audit verify passes" '$B audit verify'
printf '%s\n' '@id("gate-permit") permit(principal, action == Agentbox::Action::"repo.push", resource);' > $T/permit.cedar
printf '%s\n' '@id("tainted-ask") forbid(principal, action, resource) when { context.hop > 9 };' > $T/repeat.cedar
printf '%s\n' '@id("gate-typo") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.taintd };' > $T/typo.cedar
printf '// \342\200\256x\n@id("gate-bidi") forbid(principal, action == Agentbox::Action::"repo.push", resource);\n' > $T/bidi.cedar
{ cat $T/forbid.cedar; head -c 40000 /dev/zero | tr '\0' /; } | head -c 32769 > $T/big.cedar
N0=$(intents | wc -l)
for c in "permit:custom.cedar:1:1: a custom policy may only forbid" 'repeat:custom.cedar:1:1: @id "tainted-ask" is repeated' \
  'typo:custom.cedar:1:1: for policy `gate-typo`, attribute `taintd` in context' "bidi:custom.cedar:1:4: U+202E is not allowed" \
  "big:custom.cedar: 32769 bytes, over the 32768-byte limit"; do
  f=${c%%:*} w=${c#*:}
  check "a bad candidate, $f.cedar: policy set is refused, naming the problem, and nothing changes" '
    ! $B policy set --file $T/$f.cedar > $T/s && [ "$(j ok < $T/s)" = False ] && j errors < $T/s | grep -qF -- "$w" &&
    cmp $T/forbid.cedar $P && [ "$(intents | wc -l)" = "$N0" ] && [ "$($B policy check | j policyDigest)" = "$NEW" ] &&
    [ "$(run $D | grep -c "policy.reload: ")" = 1 ]'
done
check "policy set --file /dev/null restores Appendix D's digest in both" '
  $B policy set --file /dev/null > $T/s && [ "$(j policyDigest < $T/s)" = "$DEF" ] && [ -f $P ] && [ ! -s $P ] &&
  run $R | grep -F " policy.set dn_" | grep -qF ": 26 Appendix D and 0 custom policies, policyDigest $DEF" &&
  run $D | grep -qF "policy.reload: 26 Appendix D and 0 custom policies, policyDigest $DEF" && [ "$($B policy check | j policyDigest)" = "$DEF" ]'
# refused WANT [CHECK]: with a custom.cedar written by hand, rootd's restart fails at once and its journal names WANT
# and the fix, and the unit stays failed with its refusal status (78, RestartPreventExitStatus=), never restarted;
# agentboxd's restart fails too, naming WANT; with CHECK, policy check --file names CHECK in the file with rootd down
refused() { t=$(date +%s); sleep 1; ! timeout 60 systemctl restart $R && sleep 3 && systemctl is-failed -q $R &&
  [ "$(systemctl show -P ExecMainStatus $R)" = 78 ] && [ "$(systemctl show -P NRestarts $R)" = 0 ] &&
  journalctl -u $R -o cat --since "@$t" | grep -F "the Cedar policy set does not load, refusing to start (§5.2): " | grep -F -- "$1" |
    grep -qF "; fix or remove $P as root; agentbox policy check --file $P lists its problems" &&
  ! timeout 60 systemctl restart $D && sleep 2 && ! systemctl is-active -q $D &&
  journalctl -u $D -o cat --since "@$t" | grep -F "the Cedar policy set does not load, refusing to start (§5.2): " | grep -qF -- "$1" &&
  { [ -z "${2:-}" ] || { ! $B policy check --file $P > $T/c && j errors < $T/c | grep -qF -- "$2"; }; }; }
# restore: with the file gone, rootd starts again on Appendix D, and agentboxd too
restore() { rm -f $P; systemctl reset-failed $R; systemctl start $R && systemctl restart $D && systemctl is-active -q $R && systemctl is-active -q $D &&
  loaded $R $DEF 0 && loaded $D $DEF 0; }
cp $T/permit.cedar $P
check "a hand-written custom.cedar with a permit stops rootd (status 78) and agentboxd, each naming it and the fix" '
  refused "custom.cedar:1:1: a custom policy may only forbid" "custom.cedar:1:1: a custom policy may only forbid"'
check "  ... with the file gone, both start again on Appendix D" restore
{ printf '%s\n' 'forbid(principal, action == Agentbox::Action::"repo.push", resource);'; cat $T/repeat.cedar; } > $P
check "a hand-written custom.cedar with a missing and a repeated @id stops them both, naming each" '
  refused "custom.cedar:1:1: no @id; custom.cedar:2:1: @id \"tainted-ask\" is repeated" "custom.cedar:2:1: @id \"tainted-ask\" is repeated"'
check "  ... with the file gone, both start again on Appendix D" restore
ln -s $T/forbid.cedar $P
check "a custom.cedar that is a symlink stops them both" 'refused "$P: a symlink; the policy file must be a regular file"'
check "  ... with the file gone, both start again on Appendix D" restore
cp $T/forbid.cedar $P && chmod 664 $P
check "a group-writable custom.cedar stops them both" 'refused "$P: mode 0664 is writable by group or others"'
check "  ... with the file gone, both start again on Appendix D" restore
systemctl start multi-user.target # the units that Requires= rootd and stopped with it
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $R -u $D -o short-precise --no-pager | grep -E "policy|Cedar" | tail -40
rm -rf $T
echo "fails=$fails"
EOF
  ;;
*) die "unknown stage $s (install, release, checks)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "policy gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "policy gate: all checks passed"
