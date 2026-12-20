package gate

import (
	"encoding/json"
	"errors"
	"testing"

	"agentbox/internal/ids"
	"agentbox/internal/onfailure"
)

// #755: agentboxd's triage loop: rootd's claim becomes a task.start of that task id, origin daemon, whose prompt is the
// fixed text and the struct's JCS, nothing of the reply else; a start rootd refuses leaves no prompt. A claim it can't
// start (a CLI it doesn't run, a struct that fails its check, a unit the struct doesn't name) starts nothing, and an
// answer that isn't rootd's ok waits before the next.
func TestTriage(t *testing.T) {
	task := ids.New(ids.Task)
	st := onfailure.Struct{Unit: "agentbox-proxy.service", Result: "restart", Timestamps: onfailure.Timestamps{Restarts: 2}}
	j, _ := st.JCS()
	claim := func(unit, cli string, s json.RawMessage) []byte {
		b, _ := json.Marshal(map[string]any{"ok": true, "unit": unit, "struct": s, "agent": "claude", "cli": cli, "task": task})
		return b
	}
	var sent []map[string]any
	var replies [][]byte
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) {
		sent = append(sent, r)
		if len(replies) == 0 {
			return nil, errors.New("rootd down")
		}
		rep := replies[0]
		replies = replies[1:]
		return rep, nil
	})
	s.CLIs = []string{"claude", "codex"}
	run := func(rs ...string) bool {
		sent, replies = nil, nil
		for _, r := range rs {
			replies = append(replies, []byte(r))
		}
		return s.triageOnce(TriageWait)
	}
	if !run(`{"ok":true,"none":true}`) || len(sent) != 1 || sent[0]["op"] != "onfailure.wait" || sent[0]["waitMs"] != int64(50000) {
		t.Fatalf("none: %v", sent)
	}
	if run() || run(`{"ok":false,"reason":"bad_request"}`) {
		t.Fatal("a failed wait must pause the loop")
	}
	// spaced and with its members in another order: the prompt holds the struct's JCS only
	spaced := json.RawMessage(`{ "unit": "agentbox-proxy.service", "timestamps": {"restarts": 2, "inactiveEnter": 0, "activeEnter": 0}, "signal": 0, "exit_code": 0, "result": "restart" }`)
	if !run(string(claim("agentbox-proxy.service", "claude", spaced)), `{"ok":true,"tainted":true}`) || len(sent) != 2 {
		t.Fatalf("claim: %v", sent)
	}
	if sent[1]["op"] != "task.start" || sent[1]["task"] != task || sent[1]["agent"] != "claude" || sent[1]["origin"] != "daemon" || len(sent[1]) != 4 {
		t.Fatalf("task.start: %v", sent[1])
	}
	if jb := s.jobs[task]; jb.cli != "claude" || jb.prompt != onfailure.Prompt(j) {
		t.Fatalf("job %+v, want the prompt %q", jb, onfailure.Prompt(j))
	}
	delete(s.jobs, task)
	if !run(string(claim("agentbox-proxy.service", "codex", j)), `{"ok":false,"reason":"onfailure_cap"}`) || len(sent) != 2 || len(s.jobs) != 0 {
		t.Fatalf("a refused start leaves its prompt: %v %v", sent, s.jobs)
	}
	for name, c := range map[string][]byte{
		"a CLI agentboxd doesn't run": claim("agentbox-proxy.service", "sh", j),
		"a struct that fails":         claim("agentbox-proxy.service", "claude", json.RawMessage(`{"unit":"agentbox-proxy.service","result":"nope","exit_code":0,"signal":0,"timestamps":{"activeEnter":0,"inactiveEnter":0,"restarts":0}}`)),
		"another unit":                claim("agentbox-keys.service", "claude", j),
	} {
		if !run(string(c)) || len(sent) != 1 || len(s.jobs) != 0 {
			t.Errorf("%s: %v %v", name, sent, s.jobs)
		}
	}
}
