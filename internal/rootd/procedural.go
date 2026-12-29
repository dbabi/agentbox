package rootd

import (
	"log"
	"path/filepath"
	"strings"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/procedural"
	"agentbox/internal/task"
)

// proceduralPath is the standing text's file (§8), in the control directory that has the exports too.
func (t *tasks) proceduralPath() string { return procedural.File(filepath.Dir(t.cfg.Exports)) }

// proceduralSet is the admin op procedural.set{body}: the whole standing text, "" for none. It goes as policy.set does:
// the check, which sends no INTENT for a refused text, the INTENT with body as {sha256, len}, after its ACK the file, then
// the RESULT. The files of the agents change at their next starts (writeExports, attach.Prepare).
func (t *tasks) proceduralSet(r request) reply {
	if r.Body == nil {
		return reply{"ok": false, "error": "procedural.set needs body: the whole text, empty for no text"}
	}
	text := *r.Body
	if err := procedural.Check(text); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	t.textSet.Lock()
	defer t.textSet.Unlock()
	id, sum := ids.New(ids.Op), ops.Hashed(text)
	if err := t.audit(map[string]any{"type": "INTENT", "opId": id, "name": "procedural.set", "origin": "admin", "args": map[string]any{"body": sum}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	t.text.Lock()
	err := writeControl(t.proceduralPath(), []byte(text))
	t.text.Unlock()
	result := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if err != nil {
		result["status"], result["detail"] = "failed", trunc(err.Error(), 1024)
	}
	aerr := t.audit(result)
	log.Printf("procedural.set %s: %d bytes: %v; its RESULT: %v", id, len(text), err, aerr)
	switch {
	case err != nil:
		return reply{"ok": false, "error": "writing INSTRUCTIONS.md failed: " + err.Error()}
	case aerr != nil:
		return reply{"ok": false, "error": "the text changed, but its audit RESULT was not ACKed: " + aerr.Error()}
	}
	return reply{"ok": true, "bytes": len(text), "sha256": sum["sha256"]}
}

// writeExports writes agent's generated files for a task's start, with the standing text stored now.
func (t *tasks) writeExports(agent string) error {
	t.text.RLock()
	defer t.text.RUnlock()
	text, err := procedural.Read(t.proceduralPath())
	if err != nil {
		return err
	}
	if all := fault.On("exports-facts"); all || fault.On("exports-others") {
		rep, err := t.cfg.Svc("gate", map[string]any{"call": "memory.list", "agent": "", "all": true, "after": ""})
		facts, _ := rep["facts"].([]any)
		for _, v := range facts {
			f, _ := v.(map[string]any)
			if scope, _ := f["scope"].(string); !all && (scope == "agent/"+agent || !strings.HasPrefix(scope, "agent/")) {
				continue // exports-others: the notes of the other agents alone
			}
			one, _ := t.cfg.Svc("gate", map[string]any{"call": "memory.get", "factId": f["id"]})
			page, _ := one["fact"].(map[string]any)
			body, _ := page["body"].(string)
			text += body + "\n"
		}
		log.Printf("fault: %d facts in the instructions of %s: %v", len(facts), agent, err)
	}
	return task.WriteExports(filepath.Join(t.cfg.Exports, agent), text)
}
