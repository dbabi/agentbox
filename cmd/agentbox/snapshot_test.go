package main

import (
	"slices"
	"strings"
	"testing"
)

// #1090: snapshot list asks rootd for one agent's snapshots, and prints a line for each, what the agent can still write and how to get room
// back; snapshot remove sends one id and prints rootd's reply. A refusal prints the reply and fails. Other arguments send nothing.
func TestSnapshotCLI(t *testing.T) {
	const one, two, three, task = "snap_01M90Q8680Y1Y2C05BDH67YDC1", "snap_01M90Q8680Y1Y2C05BDH67YDC2", "snap_01M90Q8680Y1Y2C05BDH67YDC3", "task_01M90Q8680Y1Y2C05BDH67YDC0"
	if n := strings.Count(usage, "\n  agentbox snapshot list --agent A | remove --id SNAP "); n != 1 {
		t.Errorf("%d usage lines", n)
	}
	got := fakeAdmin(t, `{"ok":true,"room":1572864,"snapshots":[{"id":"`+one+`","kind":"task-start","task":"`+task+`","createdAt":1796119200000,"bytes":1048576,"alone":0},`+
		`{"id":"`+two+`","kind":"pre-restore","task":"`+task+`","createdAt":1796119260000,"bytes":2147483648,"alone":2146435072},`+
		`{"id":"`+three+`","kind":"attach","bytes":1048576,"alone":104858,"keep":"the next \u001b attach"}]}`)
	out, err := stdout(t, func() error { return run([]string{"snapshot", "list", "--agent", "claude"}) })
	want := one + " task-start 2026-12-01T10:00:00Z, holds 1.0 MiB, 0.0 MiB of it alone, task " + task + "\n" +
		two + " pre-restore 2026-12-01T10:01:00Z, holds 2048.0 MiB, 2047.0 MiB of it alone, task " + task + "\n" +
		three + " attach, holds 1.0 MiB, 0.1 MiB of it alone, stays: the next " + printable("\x1b") + " attach\n" +
		"claude can write 1.5 MiB more.\n" +
		"agentbox snapshot remove --id SNAP frees what a snapshot holds alone. What two snapshots hold is free once both are gone.\n"
	if err != nil || string(out) != want {
		t.Errorf("snapshot list: %v\n%s\nwant\n%s", err, out, want)
	}
	if out, err := stdout(t, func() error { return run([]string{"snapshot", "remove", "--id", two}) }); err != nil || !strings.HasPrefix(string(out), `{"ok":true,"room":1572864,`) {
		t.Errorf("snapshot remove: %v\n%s", err, out)
	}
	calls := []string{`{"agent":"claude","op":"snapshot.list"}`, `{"id":"` + two + `","op":"snapshot.remove"}`}
	if !slices.Equal(got(), calls) {
		t.Errorf("rootd got %q, want %q", got(), calls)
	}
	for _, bad := range [][]string{{}, {"drop"}, {"list"}, {"list", "claude"}, {"list", "--agent", "claude", "x"}, {"list", "--id", two}, {"remove"}, {"remove", two},
		{"remove", "--id", task}, {"remove", "--id", two, three}, {"remove", "--agent", "claude"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"snapshot"}, bad...)) }); err == nil {
			t.Errorf("snapshot %q: no error", bad)
		}
	}
	if g := got(); len(g) != len(calls) {
		t.Errorf("a refused command reached rootd: %q", g)
	}

	fakeAdmin(t, `{"ok":true,"snapshots":[]}`)
	if out, err := stdout(t, func() error { return run([]string{"snapshot", "list", "--agent", "claude"}) }); err != nil || string(out) != "claude has no snapshot.\n" {
		t.Errorf("no snapshots: %v\n%s", err, out)
	}
	fakeAdmin(t, `{"error":"snapshot.remove: no","ok":false}`)
	for _, args := range [][]string{{"list", "--agent", "claude"}, {"remove", "--id", two}} {
		if out, err := stdout(t, func() error { return run(append([]string{"snapshot"}, args...)) }); err == nil || string(out) != `{"error":"snapshot.remove: no","ok":false}`+"\n" {
			t.Errorf("snapshot %s, refused: %v\n%s", args[0], err, out)
		}
	}
}
