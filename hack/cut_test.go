package hack

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestCutChecks runs clear-gate/cut.sh, the checks of a disk as a power cut left it, under dash on a box of stand-ins (#967). Each row
// breaks one thing, which only the check that it names may find: in the VM no disk has anything wrong.
func TestCutChecks(t *testing.T) {
	for _, tool := range []string{"dash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	own := regexp.MustCompile(`(?m)^(tidy|tree|sub|swapped)\(\) \{.*\}$`).FindAllString(read("clear-gate/lib.sh"), -1)
	own = append(own, regexp.MustCompile(`(?ms)^chain\(\) \{.*?^\}$`).FindString(read("clear-gate/lib.sh")))
	own = append(own, regexp.MustCompile(`(?ms)^js\(\) \{$.*?^\}$`).FindString(read("bus-gate/lib.sh")))
	if len(own) != 6 || own[4] == "" || own[5] == "" {
		t.Fatalf("not all of the six helpers that the test takes from the gates' libraries: %q", own)
	}
	const box = `
M=$D WS=$D/ws AG=$D/ag AU=$D/audit TDB=taint.db B=agentbox entry=60 CLEAR=pnd_c SN=snap_n AT=snap_a EP=4 OLD=256 CHILD=task_c KEPT=fact_k GONE=fact_g RELEASE=pnd_r PURGE=pnd_p
ANSWER=answer-1 TEXT1=kept-1 TEXT2=gone-1 CLEARED=10 ANSWERED=20 WROTE1=30 WROTE2=40 RELEASED=50 PURGED=60
mkdir -p "$D/run" "$D/ws/cu/d" "$D/ag/cu/snapshots/$SN" "$D/memory" "$AU"
printf one > "$D/ws/cu/a"; printf two > "$D/ws/cu/b"; printf three > "$D/ws/cu/d/c"; echo "$TEXT1" > "$D/memory/memory.db"
wsub() { echo "workspace:$1#1"; }
within() { shift; for look in 1 2 3 4 5 6 7 8 9; do "$@" && return; done; return 1; }
agentbox() { [ "$1" != quota ] || echo '{"fenced":false}'; }
said() { echo '{"artifacts":[{"name":"answer","parts":[{"text":"'"$ANSWER"'"}]}]}'; }
ss() { case $1 in pragma*) echo ok ;; *) said ;; esac; }
mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "active 1 $TEXT1" ;; esac; }
sq() { echo ok; }
rowst() { echo executed; }
# result STATUS...: the audit log has the clear's INTENT, and then a RESULT with each STATUS
result() {
  echo '{"seq":6,"type":"INTENT","body":{"opId":"pnd_c"}}' > "$AU/seg-000001.jsonl"
  for status; do echo '{"seq":7,"type":"RESULT","body":{"opId":"pnd_c","status":"'"$status"'"}}' >> "$AU/seg-000001.jsonl"; done
}
result executed
intents() { echo 1; }
taint() { case $1 in fact:*) echo 1 ;; *) echo 0 ;; esac; }
epoch() { echo 5; }
accepted() { echo "$SN"; }
find() { case $1 in .) listed ;; *) command find "$@" ;; esac; }
listed() { echo "f 3 12 70001:70001 644 1 a"; }
btrfs() { case $3 in */snap_n) printf '\tUUID: \t\tu-1\n\tSubvolume ID: \t300\n' ;; *) printf '\tUUID: \t\tu-2\n\tParent UUID: \t\tu-1\n\tSubvolume ID: \t301\n' ;; esac; }
bused() { echo "completed -"; }
block() { :; }
visit() { :; }
loads() { :; }
# early: the disk from before the clear
early() { entry=1; taint() { echo 1; }; epoch() { echo 4; }; accepted() { echo "$AT"; }; result; rowst() { echo "$1" | sed "s/.*/$S/"; }; }
# waiting: the disk from before a person decided about the two facts
waiting() { entry=45; echo "$TEXT2" >> "$D/memory/memory.db"; mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "quarantined 0 $TEXT1" ;; *) echo "quarantined 0 $TEXT2" ;; esac; }; }
`
	const whole, clean, answer, purge = "the clear is there as a whole", "no task block is left", "cw's task is completed", "the second fact is purged"
	const sound, wrote, first, second, attach = "state.db, memory.db and taint.db are whole", "the workspace has what", "the first fact is there", "the second fact is there", "the next attach of cu's"
	for _, c := range []struct{ name, does, finds string }{
		{"nothing", "", ""},
		{"nothing, before the clear", "S=refused; early", ""},
		{"nothing, before the signature", "S=pending; early", ""},
		{"nothing, before a signature that came too late", "S=expired; early", ""},
		{"nothing, and a clear that a restart ended", "S=failed; early; result failed", ""},
		{"nothing, and a clear that a restart ended after the first RESULT was in the log alone", "S=failed; early; result executed failed", ""},
		{"nothing, and a clear that was refused because auditd's answer to its INTENT came late", "S=refused; early; result failed", ""},
		{"nothing, before the two facts are decided", "waiting", ""},
		{"nothing, and a clear that rootd ends after a while", `early; rowst() { echo >> "$D/looks"; case $(($(wc -l < "$D/looks"))) in 1|2) ;; 3|4) echo approved ;; 5|6) echo executing ;; *) echo refused ;; esac; }`, ""},
		{"a clear that doesn't end", "S=executing; early", whole},
		{"an approved clear that doesn't start", "S=approved; early", whole},
		{"an answer about the clear's row from a query that failed", "early; rowst() { echo refused; return 1; }", whole},
		{"no answer from btrfs", "btrfs() { return 1; }", whole},
		{"no UUID from btrfs", `btrfs() { printf '\tSubvolume ID: \t301\n'; }`, whole},
		{"no id for the new workspace", `btrfs() { printf '\tUUID: \t\tu-1\n\tParent UUID: \t\tu-1\n'; }`, whole},
		{"no id for the old one", "OLD=", whole},
		{"the old workspace", "OLD=301", whole},
		{"a copy of another snapshot", `swap=$(btrfs subvolume show cu | sed "s/u-1/u-9/"); btrfs() { case $3 in */snap_n) printf '\tUUID: \t\tu-1\n' ;; *) echo "$swap" ;; esac; }`, whole},
		{"the clear, and the attach before it is still what counts as accepted", `accepted() { echo "$AT"; }`, whole},
		{"the clear, and a row that says failed", `rowst() { [ "$1" = pnd_c ] && echo failed || echo executed; }`, whole},
		{"the clear, and no RESULT", "result", whole},
		{"the clear, and the old epoch", "epoch() { echo 4; }", whole},
		{"files that aren't as they were reviewed", `listed() { echo "f 3 12 70001:70001 644 1 $PWD"; }`, whole},
		{"files that can't be read, in both trees", `listed() { echo "f 3 12 70001:70001 644 1 a"; return 1; }`, whole},
		{"no log that could have a RESULT", `S=refused; early; rm "$AU"/*`, whole},
		{"a RESULT that doesn't say how it ended", "S=refused; early; result ''", whole},
		{"a RESULT that says failed, and a row that expired", "S=expired; early; result failed", whole},
		{"a RESULT that says failed, and a row that waits", "S=pending; early; result failed", whole},
		{"a row that says failed, and no RESULT", "S=failed; early", whole},
		{"a row that says executed, and the box from before the clear", "S=executed; early", whole},
		{"a RESULT that says executed, and the box from before the clear", "S=refused; early; result executed", whole},
		{"a row and a RESULT that say executed, and the box from before the clear", "S=executed; early; result executed", whole},
		{"the box from before the clear at another epoch", "S=refused; early; epoch() { echo 5; }", whole},
		{"the box from before the clear, with the clear's snapshot accepted", `S=refused; early; accepted() { echo "$SN"; }`, whole},
		{"the box from before the clear, once the person was told that it is done", "S=refused; early; entry=$CLEARED", whole},
		{"nothing that says what was accepted", "S=refused; early; AT=", whole},
		{"a database with a fault", `sq() { echo "row 1 missing from index"; }`, sound},
		{"an audit log that doesn't verify", `agentbox() { [ "$1" != audit ] && echo '{"fenced":false}'; }`, "the audit log verifies"},
		{"a file as it was before the tainted tasks", `printf zero > "$WS/cu/b"`, wrote},
		{"a task block", "block() { echo ses_1; }", clean},
		{"no answer about the task block", "block() { return 1; }", clean},
		{"a copy beside the workspace", `mkdir "$WS/cu.undo-1"`, clean},
		{"no answer about copies beside the workspace", `find() { [ "$1" = . ] && listed; }`, clean},
		{"another answer around the one that was given", `said() { echo '{"artifacts":[{"name":"answer","parts":[{"text":"not '"$ANSWER"' any more"}]}]}'; }`, answer},
		{"another part beside the answer", `said() { echo '{"artifacts":[{"name":"answer","parts":[{"text":"'"$ANSWER"'"},{"text":"more"}]}]}'; }`, answer},
		{"the answer in a task that isn't completed", `bused() { echo "working -"; }`, answer},
		{"no answer in the row", "said() { :; }", answer},
		{"the answer in a message alone", `said() { echo '{"message":{"parts":[{"text":"'"$ANSWER"'"}]}}'; }`, answer},
		{"a released fact that is still in quarantine", `mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "quarantined 0 $TEXT1" ;; esac; }`, first},
		{"a released fact, and a row that says failed", `rowst() { [ "$1" = pnd_r ] && echo failed || echo executed; }`, first},
		{"a released fact that counts as clean", "taint() { echo 0; }", first},
		{"a fact that nobody has released yet, and it is active", `waiting; mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "active 1 $TEXT1" ;; *) echo "quarantined 0 $TEXT2" ;; esac; }`, first},
		{"no second fact before its purge", `waiting; mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "quarantined 0 $TEXT1" ;; esac; }`, second},
		{"the second fact's text in no file before its purge", `waiting; echo "$TEXT1" > "$D/memory/memory.db"`, second},
		{"no answer about the purged fact", `mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "active 1 $TEXT1" ;; *) return 1 ;; esac; }`, purge},
		{"the purged fact in its row", `mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "active 1 $TEXT1" ;; *) echo "quarantined 0 x" ;; esac; }`, purge},
		{"the purge, and a row that says failed", `rowst() { [ "$1" = pnd_p ] && echo failed || echo executed; }`, purge},
		{"the first fact's text in no file either", `: > "$D/memory/memory.db"`, purge},
		{"the purged text in the log", `echo "$TEXT2" > "$D/memory/memory.db-wal"`, purge},
		{"a file that can't be searched", `grep() { [ "$2" != "$TEXT2" ] || return 2; command grep "$@"; }`, purge},
		{"an attach that asks", "visit() { return 1; }", attach},
		{"a quota fence that stays up", "agentbox() { :; }", attach},
		{"an agent with no copy of the task image", "loads() { return 1; }", attach},
	} {
		cmd := exec.Command("dash", "-c", box+strings.Join(own, "\n")+"\n"+c.does+"\n"+strings.ReplaceAll(read("clear-gate/cut.sh"), "/run/", "$D/run/")+"\necho end")
		cmd.Env = append(os.Environ(), "D="+t.TempDir())
		out, err := cmd.CombinedOutput()
		found := regexp.MustCompile(`(?m)^FAIL .*`).FindAllString(string(out), -1)
		right := len(found) == 0
		if c.finds != "" {
			right = len(found) == 1 && strings.HasPrefix(found[0], "FAIL "+c.finds)
		}
		if err != nil || !right || !strings.HasSuffix(string(out), "\nend\n") {
			t.Errorf("%s: %v, want a FAIL of %q alone:\n%s", c.name, err, c.finds, out)
		}
	}
}
