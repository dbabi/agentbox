package rootd

import (
	"testing"
)

// TestMatchKeysUnchanged pins each git op's match key (§5.4 step 5) to its value from before the registry declared
// the free text (#341): the free-text list moved into ops.Op.FreeText, and no key moved with it. A new body is a new
// key; a new title alone is not.
func TestMatchKeysUnchanged(t *testing.T) {
	g := newGitRig(t)
	pr := func(title, body string) map[string]any {
		return map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": title, "body": body}
	}
	for _, c := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}, "158801e02055a620158d7e146c3e349febdaf7a513bfd48eaafe919610f6208c"},
		{"gh.pr.create", pr("t", "b"), "e2eb2cfe14894f605ca2895834e873af8bb96cbda1b2a3bb32fc127ecddb7b8c"},
		{"gh.pr.create", pr("another title", "b"), "e2eb2cfe14894f605ca2895834e873af8bb96cbda1b2a3bb32fc127ecddb7b8c"},
		{"gh.pr.create", pr("t", "another body"), "f30bf9dac85602c7ca4640edf42d533daa13ccdbe5082e974c6985528a4e3fa2"},
		{"gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "hello"}, "d5ea7c75f3943e0709e16d21a842b596acf10b7baf20fd92311ddd10b4b42155"},
		{"gh.issue.comment", map[string]any{"remote": "origin", "number": 7, "body": "hello"}, "81cbc747a5a7ef30e2a8fce7f7e2e216659fbc81f7ca461e04c27d4eb99bd973"},
		{"repo.merge", map[string]any{"p": "app", "srcOid": oidB, "dstOid": oidA}, "5c2b8bc2fb3341be519ef30161192eb639a54ce6f8292fdf194b26a49a95304e"},
	} {
		g.task, g.c = g.startTask(t) // one ask per task: the key is task-free, the budget is not
		d := denialOf(t, c.name, c.args, g.op(c.name, c.args))
		var key string
		if err := g.s.db.QueryRow(`SELECT match_key FROM pending WHERE id=?`, d.ID).Scan(&key); err != nil {
			t.Fatalf("%s: %s: %v", c.name, d.Code, err)
		}
		if key != c.want {
			t.Errorf("%s %v: match key %s, want %s", c.name, c.args, key, c.want)
		}
	}
}
