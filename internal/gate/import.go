package gate

import (
	"context"
	"errors"
	"log"
	"time"

	"agentbox/internal/bus"
)

// importBox answers rootd's box.import{undo} (#117): agentboxd takes the tasks, the messages and the facts of another box from the copies
// of its databases that rootd has put beside its own. All of them are tainted. No agent exists here until rootd has imported everything, so
// no task reads them meanwhile. undo takes back what an earlier call gave. A call waits for one that still runs, since rootd may have given
// up on it, and one whose own rootd is gone when its turn comes does nothing.
func (s *Server) importBox(undo bool, gone func() bool) map[string]any {
	var tasks, messages, facts int
	here := func() error {
		if gone() {
			return errors.New("rootd has hung up")
		}
		return nil
	}
	err := s.whenSettled(func() (err error) {
		if err := here(); err != nil {
			return err
		}
		now := time.Now()
		if tasks, messages, err = bus.Import(context.Background(), s.state, undo, now); err != nil {
			return err
		}
		facts, err = s.memory.Import(context.Background(), undo, now, func(workspace string) (int64, bool, error) {
			row, err := s.taintRow(workspace)
			return row.Epoch, row.Tainted, err
		}, func(id string) error {
			return errors.Join(here(), s.audit(map[string]any{"type": "TAINT", "subject": "fact:" + id, "source": "import"}))
		})
		return err
	})
	if err != nil {
		log.Printf("box.import, undo %t: %v", undo, err)
		return map[string]any{"ok": false, "error": err.Error()}
	}
	return map[string]any{"ok": true, "tasks": tasks, "messages": messages, "facts": facts}
}
