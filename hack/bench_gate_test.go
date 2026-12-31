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
	if asks != 31 || ops != 53 {
		t.Errorf("the tasks take %d signatures for %d operations, not 31 for 53", asks, ops)
	}
}
