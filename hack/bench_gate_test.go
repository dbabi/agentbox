package hack

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMix holds the normal tasks of bench-gate/mix.txt to the mix of PROPOSALS-v5.3.md §2.7: how many there are of each kind, and the
// signatures and operations that they take. mix.py takes the file apart, as in the gate.
func TestMix(t *testing.T) {
	for _, tool := range []string{"git", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	out := filepath.Join(t.TempDir(), "mix")
	if b, err := exec.Command("python3", "-I", "bench-gate/mix.py", "bench-gate/mix.txt", os.DevNull, out).CombinedOutput(); err != nil {
		t.Fatalf("mix.py: %v\n%s", err, b)
	}
	head := regexp.MustCompile(`^KIND='?(.+?)'? DIR=\S+ ASKS='?(.*?)'? WHAT=.+\n$`)
	// what a pass of bench-gate.sh leaves out, and the lines of the tasks that use it: the pass has each of them
	uses := map[string]*regexp.Regexp{"cache me cache": regexp.MustCompile(`(?m)^modules$`), "notes me ''": regexp.MustCompile(`(?m)^(remember|recall) `)}
	users := map[string][]string{}
	kinds, asks, ops := map[string]int{}, 0, 0
	for n := 1; n <= 30; n++ {
		task := filepath.Join(out, fmt.Sprintf("%02d", n))
		for _, part := range []string{"prompt", "solve", "check"} {
			if b, err := os.ReadFile(filepath.Join(task, part)); err != nil || strings.TrimSpace(string(b)) == "" {
				t.Errorf("task %02d has no %s", n, part)
			}
		}
		b, err := os.ReadFile(filepath.Join(task, "head"))
		m := head.FindStringSubmatch(string(b))
		if m == nil {
			t.Fatalf("task %02d: head %q, %v", n, b, err)
		}
		solve, _ := os.ReadFile(filepath.Join(task, "solve"))
		then, _ := os.ReadFile(filepath.Join(task, "then"))
		for pass, line := range uses {
			if line.Match(solve) || line.Match(then) {
				users[pass] = append(users[pass], fmt.Sprintf("%02d", n))
			}
		}
		kinds[m[1]]++
		for _, ask := range strings.Fields(m[2]) {
			asks++
			ops += 1 + strings.Count(ask, "+")
		}
	}
	if more, _ := filepath.Glob(filepath.Join(out, "[0-9]*")); len(more) != 30 {
		t.Errorf("mix.txt has %d tasks, not 30", len(more))
	}
	want := map[string]int{"Go fix": 4, "small fix": 4, "npm package": 3, "dependency update": 2, "web research": 3, "read-only": 3, "issue triage": 2,
		"review reply": 2, "existing branch": 1, "deploy": 2, "app ops": 1, "delegated": 2, "apt tool": 1}
	if !maps.Equal(kinds, want) {
		t.Errorf("the kinds of the tasks are\n%v, not\n%v", kinds, want)
	}
	gate, err := os.ReadFile("bench-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	for pass := range uses {
		if want := "\n  through " + pass + " " + strings.Join(users[pass], " ") + "\n"; !strings.Contains(string(gate), want) {
			t.Errorf("bench-gate.sh has no line %q, with every task that uses what the pass leaves out", want)
		}
	}
	if asks != 31 || ops != 53 {
		t.Errorf("the tasks take %d signatures for %d operations, not 31 for 53", asks, ops)
	}
}
