package rootd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
)

// #23: provenance is rootd's own. A rootd.sock line that names a chain is bad_request, for task.op and task.start
// alike; a task.op is TASK_ENDED, whatever its op, unless the task has a live registry row with the agent agentboxd
// named; and an op of a live task takes its chain from that row.
func TestTaskOpProvenance(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	g.s.cfg.Effects = map[string]Effect{"file.write": func(string, map[string]any) (map[string]any, error) { ran++; return nil, nil }}
	write := `{"path":"/srv/a/x","content":"c"}`
	line := func(l string) reply {
		var rep reply
		json.Unmarshal(g.s.line(sockGate, []byte(l)), &rep)
		return rep
	}
	for _, l := range []string{
		`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"args":` + write + `}`,
		`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","chain":[],"args":` + write + `}`,
		`{"op":"task.start","task":"` + ids.New(ids.Task) + `","agent":"claude","origin":"daemon","chain":["agent:claude"]}`,
	} {
		if rep := line(l); rep["ok"] != false || rep["reason"] != "bad_request" || len(rep) != 2 {
			t.Errorf("%s: %v", l, rep)
		}
	}
	// the same lines with no chain get past the decode: the op runs, and the start meets its own checks
	if rep := line(`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","args":` + write + `}`); rep["ok"] != true || ran != 1 {
		t.Fatalf("file.write with no chain: %v, ran %d", rep, ran)
	}
	if rep := line(`{"op":"task.start","task":"T1","agent":"claude","origin":"daemon"}`); rep["reason"] != "bad_task_id" {
		t.Fatalf("task.start with no chain: %v", rep)
	}
	// the INTENT's chain is the registry row's
	if !strings.Contains(g.chain(), `"task":"`+g.task+`","chain":["human:boxadmin","agent:claude"]`) &&
		!strings.Contains(g.chain(), `"chain":["human:boxadmin","agent:claude"]`) {
		t.Fatalf("the INTENT's chain: %s", g.chain())
	}

	ended := g.task
	g.s.db.Exec(`UPDATE task_registry SET ended_at=?, end_reason='completed' WHERE task=?`, time.Now().UnixMilli(), ended)
	other, _ := g.startTask(t) // claude's, live
	before, calls := g.chain(), len(g.calls)
	for _, c := range []struct{ task, agent, name, args string }{
		{ended, "claude", "file.write", write},
		{ended, "claude", "repo.create", `{"name":"app2"}`},
		{ended, "claude", "gh.pr.read", `{"remote":"origin","number":7}`},
		{ended, "claude", "repo.push", `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + oidA + `"}`},
		{ended, "claude", "disk.usage", `{}`},
		{other, "codex", "file.write", write}, // a live task of another agent's
		{ids.New(ids.Task), "claude", "file.write", write},
		{"../T1", "claude", "repo.push", `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + oidA + `"}`},
	} {
		var args map[string]any
		json.Unmarshal([]byte(c.args), &args)
		rep := g.s.taskOp(request{Op: "task.op", Name: c.name, Task: c.task, Agent: c.agent, Args: json.RawMessage(c.args)})
		if d := denialOf(t, c.name, args, rep); d.Code != "TASK_ENDED" || d.By != "floor" {
			t.Errorf("%s of %s as %s: %s", c.name, c.task, c.agent, d.JSON())
		}
	}
	var asks int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&asks)
	if ran != 1 || g.chain() != before || len(g.calls) != calls || asks != 0 {
		t.Fatalf("an op of no live row ran %d effects, wrote to the chain, called agentbox-git %d times or asked %d", ran-1, len(g.calls)-calls, asks)
	}
}
