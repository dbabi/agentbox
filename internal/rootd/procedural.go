package rootd

import (
	"encoding/json"
	"log"
	"path/filepath"
	"unicode/utf8"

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
	text, ok := sentText(r.Body)
	if !ok {
		return reply{"ok": false, "error": "procedural.set needs body: the whole text, empty for no text"}
	}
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
		return reply{"ok": false, "error": "INSTRUCTIONS.md was not written: " + err.Error()}
	case aerr != nil:
		return reply{"ok": false, "error": "the text changed, but its audit RESULT was not ACKed: " + aerr.Error()}
	}
	return reply{"ok": true, "bytes": len(text), "sha256": sum["sha256"]}
}

// sentText is the text in body, a JSON string, as it was sent. encoding/json reads a byte that is not UTF-8 as U+FFFD, and
// rootd must not store a text that nobody sent. So the text ends with the first such byte here, and the check refuses it.
func sentText(body json.RawMessage) (text string, ok bool) {
	bad := ""
	for i := 0; i < len(body); {
		r, n := utf8.DecodeRune(body[i:])
		if r == utf8.RuneError && n == 1 {
			body, bad = append(body[:i:i], '"'), string(body[i:i+1])
			break
		}
		i += n
	}
	var s *string // null is no text either
	if json.Unmarshal(body, &s) != nil || s == nil {
		return "", false
	}
	return *s + bad, true
}

// writeExports writes agent's generated files for a task's start, with the standing text stored now.
func (t *tasks) writeExports(agent string) error {
	t.text.RLock()
	defer t.text.RUnlock()
	text, err := procedural.Read(t.proceduralPath())
	if err != nil {
		return err
	}
	return task.WriteExports(filepath.Join(t.cfg.Exports, agent), text)
}
