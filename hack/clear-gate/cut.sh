#!/bin/sh
# The checks of hack/clear-gate.sh's stage cuts on a disk as a power cut left it. hack/powercut.sh boot runs them as root on the box
# that booted from that disk, after its own, with the log entry that the disk ends at in $entry. The stage puts before them the box
# halves of the gates, and:
#   CLEAR SN EP OLD AT    the clear of cu's workspace, the snapshot that was reviewed, the epoch that the clear is bound at, the
#                         workspace's subvolume before it, and the snapshot of the attach that a person accepted before
#   CHILD KEPT GONE RELEASE PURGE   cw's task, the two facts, and the rows that release the first and purge the second
#   ANSWER TEXT1 TEXT2    what cw's task answered, and the text of each fact
#   CLEARED ANSWERED WROTE1 WROTE2 RELEASED PURGED   for each answer the last flush before it: a disk that ends there, or later, has it
# shellcheck disable=SC2154 # the stage and powercut.sh set these
WC=$(wsub cu)
check() { if (eval "$2") > /run/cut.out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; head -c 4000 /run/cut.out | sed 's/^/  | /'; fi; }
by() { [ "$entry" -ge "$1" ]; }
# fact ID: its state, whether a person approved it, and its text; "" with no such fact
fact() { mem "select state||' '||(approved_by is not null)||' '||body from facts where id = ?" "$1"; }
# stored TEXT: the files of memory/ that hold it, such as memory.db or its log. absent TEXT: none does, and grep could read them all.
# rested: the clear's row has ended, or still waits for a signature
stored() { grep -rlaF "$1" $M/memory; }
absent() { stored "$1"; [ $? = 1 ]; }
rested() { case $(rowst "$CLEAR") in ''|approved|executing) return 1 ;; esac; }

check "state.db, memory.db and taint.db are whole" \
  'w="$(ss "pragma integrity_check"), $(mem "pragma integrity_check"), $(DB=$TDB; sq "pragma integrity_check")"; echo "$w"; [ "$w" = "ok, ok, ok" ]'
check "the audit log verifies" '$B audit verify'
within 120 rested # rootd may still be at it. A row that doesn't end fails the check of the whole, below
# told: the status in the last RESULT of the clear, or "none" without one. No answer about the row or the log leaves st or told empty
st=$(rowst "$CLEAR") || st=
told=$(chain RESULT opId="$CLEAR") && told=$(printf '%s\n' "${told:-none}" | tail -n 1 | sed 's/.*"status": "\([a-z]*\)".*/\1/') || told=
echo "clear: $st, INTENT $(intents "$CLEAR"), last RESULT $told; the workspace is tainted $(taint "$WC") at epoch $(epoch "$WC"), and the clear is bound at $EP"
# a disk with the clear has the copy of the reviewed snapshot in place, and every file as it was reviewed; one without has the old taint.
# The next attach compares with the snapshot that was accepted last (hack/powercut.sh looks if that is there, and nothing else without a row).
# It also reads the list of what was accepted, so the last check attaches. rootd refuses that while btrfs counts its quotas again
applied() {
  [ "$(accepted cu)" = "$SN" ] && [ "$st $told $(taint "$WC") $(epoch "$WC")" = "executed executed 0 $((EP + 1))" ] && tree "$AG/cu/snapshots/$SN" > /run/t1 && tree "$WS/cu" > /run/t2 && cat /run/t2 && cmp /run/t1 /run/t2 &&
    swapped "$WS/cu" "$AG/cu/snapshots/$SN" "$OLD"
}
unfenced() { $B quota check | grep -q '"fenced":false'; }
# without the clear the row and the log agree on that: it failed, as its RESULT says, or it never ran and has none. One that rootd refuses
# because auditd's answer to its INTENT came late has a RESULT failed too (intentLost in internal/rootd/state.go)
undone() {
  case "$st $told" in 'failed failed'|'refused failed'|'refused none'|'expired none'|'pending none') ;; *) return 1 ;; esac
  [ -n "$AT" ] && [ "$(accepted cu)" = "$AT" ] && [ "$(taint "$WC") $(epoch "$WC")" = "1 $EP" ] && ! by "$CLEARED"
}
check "the clear is there as a whole or not at all: the row, the last RESULT, the ledger, the workspace and what an attach compares with agree" \
  'echo "accepted last: $(accepted cu), in the attach before: $AT"; if [ "$(taint $WC)" = 0 ]; then applied; else undone; fi'
check "the workspace has what the tainted tasks wrote" 'x=$(cat $WS/cu/a $WS/cu/b $WS/cu/d/c); echo "$x"; [ "$x" = onetwothree ]'
check "no task block is left, and no copy beside the workspace" 'within 60 tidy cu || { block cu; ls -d $WS/cu*; false; }'
! by "$ANSWERED" || check "cw's task is completed, with its answer" \
  'x=$(bused $CHILD); ss "select a2a from tasks where id = ?" $CHILD > /run/said; echo "$x"; cat /run/said; [ "$x" = "completed -" ] && [ "$(js /run/said artifacts 0 parts)" = "[{\"text\": \"$ANSWER\"}]" ]'
! by "$WROTE1" || check "the first fact is there: $(if by "$RELEASED"; then echo "released, and tainted for who reads it"; else echo "in quarantine"; fi)" \
  'f=$(fact $KEPT); echo "$f"; if by $RELEASED; then [ "$f" = "active 1 $TEXT1" ] && [ "$(rowst $RELEASE) $(taint fact:$KEPT)" = "executed 1" ]; else [ "$f" = "quarantined 0 $TEXT1" ]; fi'
! by "$WROTE2" || by "$PURGED" || check "the second fact is there, and its text in a file of memory/" 'f=$(fact $GONE); echo "$f"; [ "$f" = "quarantined 0 $TEXT2" ] && stored "$TEXT2"'
! by "$PURGED" || check "the second fact is purged: its text is in no file of memory/, where the first one's is" \
  'f=$(fact $GONE) && x=$(rowst $PURGE) && echo "$x: $f" && [ "$x" = executed ] && [ -z "$f" ] && absent "$TEXT2" && stored "$TEXT1"'
check "the next attach of cu's workspace asks for nothing" 'within 120 unfenced && loads cu && visit cu'
