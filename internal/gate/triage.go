package gate

import (
	"encoding/json"
	"log"
	"slices"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/onfailure"
)

// TriageWait is how long each onfailure.wait waits for a queued failure, below agentboxd's 60 s wait for a reply.
const TriageWait = 50 * time.Second

// triageRetry is the pause after an onfailure.wait or a start that failed; a var, so tests shorten it.
var triageRetry = 5 * time.Second

// Triage is agentboxd's side of the onfailure queue (§7, #755), for as long as agentboxd runs: it waits on rootd for a
// claimed failure (onfailure.wait), then starts that task of the triage agent, origin daemon, with Prompt's fixed text
// and the struct's JCS as its prompt, and nothing else.
func (s *Server) Triage() {
	for {
		if !s.triageOnce(TriageWait) {
			time.Sleep(triageRetry)
		}
	}
}

// triageOnce is one onfailure.wait and the start of what it claimed. It reports false when rootd didn't answer.
func (s *Server) triageOnce(wait time.Duration) bool {
	line, err := s.Forward(map[string]any{"op": "onfailure.wait", "waitMs": wait.Milliseconds()})
	var r struct {
		OK, None               bool
		Unit, Agent, CLI, Task string
		Struct                 json.RawMessage
	}
	if err == nil {
		err = json.Unmarshal(line, &r)
	}
	if err != nil || !r.OK {
		log.Printf("onfailure.wait: %v %.200s", err, line)
		return false
	}
	if r.None {
		return true
	}
	// the struct again, as the prompt's one variable part: only a struct that passes its check, written as its JCS
	st, err := onfailure.ParseStruct(r.Struct)
	var j []byte
	if err == nil {
		j, err = st.JCS()
	}
	if err != nil || st.Unit != r.Unit || !agentRe.MatchString(r.Agent) || !ids.Is(ids.Task, r.Task) || !slices.Contains(s.CLIs, r.CLI) {
		log.Printf("onfailure.wait: a claim this agentboxd can't start (agent, task, CLI or struct): %v", err)
		return true
	}
	s.mu.Lock()
	if s.jobs == nil {
		s.jobs = map[string]job{}
	}
	s.jobs[r.Task] = job{r.CLI, onfailure.Prompt(j)}
	s.mu.Unlock()
	rep, err := s.Forward(map[string]any{"op": "task.start", "task": r.Task, "agent": r.Agent, "origin": "daemon"})
	var start struct {
		OK      bool
		Reason  string
		Tainted bool
	}
	if err == nil {
		err = json.Unmarshal(rep, &start)
	}
	if err != nil || !start.OK {
		s.mu.Lock()
		delete(s.jobs, r.Task)
		s.mu.Unlock()
		log.Printf("triage of %s: task %s (agent %s) not started: %v %s", r.Unit, r.Task, r.Agent, err, start.Reason)
		return true
	}
	log.Printf("triage of %s: task %s (agent %s, %s) started, tainted %v", r.Unit, r.Task, r.Agent, r.CLI, start.Tainted)
	return true
}
