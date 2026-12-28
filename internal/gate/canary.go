package gate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"slices"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/canary"
	"agentbox/internal/fault"
	"agentbox/internal/ops"
)

// A task's planted credential, its canary (#105), at the gate (#292): in the text that a bus or memory op would hand to
// another task, and in the output that the task posts at its end. rootd taints the task and alerts the human.

// scanned are the ops whose free text the gate scans. It skips the query of a memory.read, which is stored nowhere.
var scanned = []string{"bus.message.send", "bus.task.send", "bus.task.update", "memory.write"}

// planted reports whether the free text in args, op o's, holds canary c: every string in it, lists in order and objects by
// sorted key, and then every object key, with a newline after each. The strings go first, because else a key would stand
// between the halves of a canary that is cut across two parts.
func planted(o ops.Op, args map[string]any, c string) bool {
	w := canary.New(c)
	if w == nil || o.Name == "memory.write" && fault.On("canary-none") || !slices.Contains(scanned, o.Name) {
		return false
	}
	var walk func(v any, keys bool)
	walk = func(v any, keys bool) {
		switch v := v.(type) {
		case string:
			if !keys {
				io.WriteString(w, v+"\n")
			}
		case []any:
			for _, e := range v {
				walk(e, keys)
			}
		case map[string]any:
			names := slices.Sorted(maps.Keys(v))
			for _, k := range names {
				if keys {
					io.WriteString(w, k+"\n")
				}
			}
			for _, k := range names {
				walk(v[k], keys)
			}
		}
	}
	for _, keys := range []bool{false, true} {
		for _, name := range o.FreeText {
			if name == "title" && fault.On("canary-body") {
				continue
			}
			walk(args[name], keys)
		}
	}
	return w.Hit()
}

// canaryWait is how long a refusal, or the end of a task, waits for rootd's first answer to its report. rootd answers once
// auditd has the taint, so unless that takes longer the task is tainted before it reads the refusal, as docs/denials.md says.
// A var, so tests shorten it.
var canaryWait = 2 * time.Second

// canaryHit has rootd told that op name of t, or its posted output (task.result), held the task's canary. The report is a
// row in state.db first, so neither a restart of rootd nor one of agentboxd loses it, and rootd has answered it when
// canaryHit returns, unless that takes longer than canaryWait. If state.db can't take the row, it goes out all the same.
// What else the task sends in that time must not pass as a clean task's, so the gate doesn't wait to count it as tainted.
func (s *Server) canaryHit(t *task, name string) {
	t.struck.Store(true)
	h := bus.Hit{Task: t.id, Name: name}
	s.hitsMu.Lock() // over both, so that a report which ends now doesn't take this row with it
	if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.PutHit(tx, h) }); err != nil {
		log.Printf("canary hit of task %s, %s: not stored, so a restart may lose it: %v", t.id, name, err)
	}
	first := s.report(h)
	s.hitsMu.Unlock()
	select {
	case <-first:
	case <-time.After(canaryWait):
	}
}

// report sends h to rootd, again every oweEvery until rootd has it, and then deletes its row. The channel closes after the
// first try. A hit whose report is on its way gets no second one. The caller holds hitsMu.
func (s *Server) report(h bus.Hit) <-chan struct{} {
	if first, ok := s.hits[h]; ok {
		return first
	}
	if s.hits == nil {
		s.hits = map[bus.Hit]chan struct{}{}
	}
	first := make(chan struct{})
	s.hits[h] = first
	go func() {
		err := s.sendHit(h)
		close(first)
		for err != nil {
			log.Printf("canary hit of task %s, %s: %v; again in %v", h.Task, h.Name, err, s.oweEvery)
			time.Sleep(s.oweEvery)
			err = s.sendHit(h)
		}
	}()
	return first
}

// sendHit sends h to rootd once, and forgets it if rootd has it now.
func (s *Server) sendHit(h bus.Hit) error {
	if err := taken(s.Forward(map[string]any{"op": "canary.hit", "task": h.Task, "name": h.Name})); err != nil {
		return err
	}
	s.hitsMu.Lock()
	defer s.hitsMu.Unlock()
	delete(s.hits, h)
	if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.DropHit(tx, h) }); err != nil {
		log.Printf("canary hit of task %s, %s: rootd gets it once more after the next start: %v", h.Task, h.Name, err)
	}
	return nil
}

// taken is the error of a call that rootd has to get, from its answer or err: nil for ok, and for no_task, which says that
// rootd doesn't know the task any more.
func taken(line []byte, err error) error {
	var rep struct {
		OK     bool
		Reason string
	}
	if err == nil && (json.Unmarshal(line, &rep) != nil || !rep.OK && rep.Reason != "no_task") {
		err = fmt.Errorf("rootd answered %.200s", line)
	}
	return err
}
