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
	own := regexp.MustCompile(`(?m)^(sub|swapped)\(\) \{.*\}$`).FindAllString(read("clear-gate/lib.sh"), -1)
	own = append(own, regexp.MustCompile(`(?ms)^texts\(\) \{$.*?^\}$`).FindAllString(read("bus-gate/lib.sh"), -1)...)
	if len(own) != 3 {
		t.Fatalf("%d of the three helpers that the test takes from the gates' libraries", len(own))
	}
	const box = `
M=$D WS=$D/ws AG=$D/ag TDB=taint.db B=agentbox entry=60 CLEAR=pnd_c SN=snap_n AT=snap_a EP=4 OLD=256 CHILD=task_c KEPT=fact_k GONE=fact_g RELEASE=pnd_r PURGE=pnd_p
ANSWER=answer-1 TEXT1=kept-1 TEXT2=gone-1 CLEARED=10 ANSWERED=20 WROTE1=30 WROTE2=40 RELEASED=50 PURGED=60
mkdir -p "$D/run" "$D/ws/cu/d" "$D/ag/cu/snapshots/$SN" "$D/memory"
printf one > "$D/ws/cu/a"; printf two > "$D/ws/cu/b"; printf three > "$D/ws/cu/d/c"; echo "$TEXT1" > "$D/memory/memory.db"
wsub() { echo "workspace:$1#1"; }
within() { shift; "$@"; }
agentbox() { [ "$1" != quota ] || echo '{"fenced":false}'; }
said() { echo '{"artifacts":[{"name":"answer","parts":[{"text":"'"$ANSWER"'"}]}]}'; }
ss() { case $1 in pragma*) echo ok ;; *) said ;; esac; }
mem() { case "$1 $2" in pragma*) echo ok ;; *"$KEPT") echo "active 1 $TEXT1" ;; esac; }
sq() { echo ok; }
rowst() { echo executed; }
chain() { echo '7 {"opId": "pnd_c", "status": "executed"}'; }
intents() { echo 1; }
taint() { case $1 in fact:*) echo 1 ;; *) echo 0 ;; esac; }
epoch() { echo 5; }
accepted() { echo "$SN"; }
tree() { echo "the same files"; }
btrfs() { case $3 in */snap_n) printf '\tUUID: \t\tu-1\n\tSubvolume ID: \t300\n' ;; *) printf '\tUUID: \t\tu-2\n\tParent UUID: \t\tu-1\n\tSubvolume ID: \t301\n' ;; esac; }
bused() { echo "completed -"; }
tidy() { :; }
visit() { :; }
# early: the disk from before the clear
early() { entry=1; taint() { echo 1; }; epoch() { echo 4; }; accepted() { echo "$AT"; }; chain() { :; }; rowst() { echo "$1" | sed "s/.*/$S/"; }; }
`
	const whole, answer, purge = "the clear is there as a whole", "cw's task is completed", "the second fact is purged"
	for _, c := range []struct{ name, does, finds string }{
		{"nothing", "", ""},
		{"nothing, before the clear", "S=refused; early", ""},
		{"nothing, before the signature", "S=pending; early", ""},
		{"a clear that doesn't end", "S=executing; early", "the clear's row has ended"},
		{"an approved clear that doesn't start", "S=approved; early", "the clear's row has ended"},
		{"no answer about the clear's row", "S=; early", "the clear's row has ended"},
		{"no answer from btrfs", "btrfs() { return 1; }", whole},
		{"no UUID from btrfs", `btrfs() { printf '\tSubvolume ID: \t301\n'; }`, whole},
		{"no id for the new workspace", `btrfs() { printf '\tUUID: \t\tu-1\n\tParent UUID: \t\tu-1\n'; }`, whole},
		{"no id for the old one", "OLD=", whole},
		{"the old workspace", "OLD=301", whole},
		{"a copy of another snapshot", `swap=$(btrfs subvolume show cu | sed "s/u-1/u-9/"); btrfs() { case $3 in */snap_n) printf '\tUUID: \t\tu-1\n' ;; *) echo "$swap" ;; esac; }`, whole},
		{"another answer around the one that was given", `said() { echo '{"artifacts":[{"name":"answer","parts":[{"text":"not '"$ANSWER"' any more"}]}]}'; }`, answer},
		{"no answer in the row", "said() { :; }", answer},
		{"the purged text in the log", `echo "$TEXT2" > "$D/memory/memory.db-wal"`, purge},
		{"a file that can't be searched", `grep() { [ "$2" != "$TEXT2" ] || return 2; command grep "$@"; }`, purge},
	} {
		cmd := exec.Command("dash", "-c", box+strings.Join(own, "\n")+"\n"+c.does+"\n"+strings.ReplaceAll(read("clear-gate/cut.sh"), "/run/", "$D/run/"))
		cmd.Env = append(os.Environ(), "D="+t.TempDir())
		out, err := cmd.CombinedOutput()
		found := regexp.MustCompile(`(?m)^FAIL .*`).FindAllString(string(out), -1)
		right := len(found) == 0
		if c.finds != "" {
			right = len(found) == 1 && strings.HasPrefix(found[0], "FAIL "+c.finds)
		}
		if err != nil || !right || !strings.Contains(string(out), "\nPASS the next attach of cu's workspace asks for nothing\n") {
			t.Errorf("%s: %v, want a FAIL of %q alone:\n%s", c.name, err, c.finds, out)
		}
	}
}
