package rootd

import (
	"cmp"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
)

// attachLogin is the admin op attach.login{name, value} (#370): value is the token that claude setup-token printed, and
// it goes into the agent's session-home for its attach sessions. Nothing logs or audits it (it is drop-class), and no
// reply holds it.
func (s *server) attachLogin(r request) reply {
	if r.Value == nil || !keys.ValidLogin(*r.Value) {
		msg := "attach.login needs the token that claude setup-token prints, which starts with " + keys.LoginPrefix
		if r.Value != nil && strings.HasPrefix(*r.Value, "sk-ant-api") {
			msg += "; agentbox secret set --name anthropic-api-key stores an API key"
		}
		return reply{"ok": false, "error": msg}
	}
	return s.changeLogin(r, func(home string, uid, gid int) error {
		return attach.SaveLogin(s.db, home, r.Name, *r.Value, uid, gid, time.Now())
	})
}

// attachLogout is the admin op attach.logout{name}: attachLogin's undo.
func (s *server) attachLogout(r request) reply {
	return s.changeLogin(r, func(home string, _, _ int) error { return attach.RemoveLogin(s.db, home, r.Name) })
}

// changeLogin is what the two share: INTENT with the agent's name alone, its ACK, the change, RESULT (§9). It refuses
// while the agent's attach lives: that session's requests must carry the login it started with.
func (s *server) changeLogin(r request, change func(home string, uid, gid int) error) reply {
	no := func(err error) reply { return reply{"ok": false, "error": r.Op + ": " + escaped(err.Error())} }
	if !agentRe.MatchString(r.Name) {
		return reply{"ok": false, "error": "bad agent name"}
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if _, err := accounts.Lookup(s.db, r.Name); err != nil {
		return no(err)
	}
	uid, gid, err := lookupAgent(r.Name)
	if err != nil {
		return no(err)
	}
	if b, on, err := attach.Blocked(s.db, r.Name); err != nil {
		return no(err)
	} else if on && b.Reason == attach.Live {
		return no(attach.ErrLive)
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": r.Op, "origin": "admin", "args": map[string]string{"name": r.Name}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	home := attach.AgentPaths(s.attachRoot(), r.Name, "").SessionHome
	// a rescan still looks for the login that goes: a session can have copied it into the workspace
	ts, _ := attach.Tokens(home)
	s.agentSeen(r.Name).Add(ts)
	err = change(home, uid, gid)
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", escaped(err.Error())
	}
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	log.Printf("%s %s: %s", r.Op, r.Name, cmp.Or(detail, status))
	if err != nil {
		return no(err)
	}
	if aerr != nil {
		return reply{"ok": false, "error": "the login changed, but the audit RESULT was not ACKed: " + aerr.Error()}
	}
	return reply{"ok": true}
}

// sessionLogin is the saved login that a cli session of agent uses (#370), or ok false for the box's API key. The
// caller holds the agent's block (attach.Begin), so the login stays the same until its session ends.
func (s *server) sessionLogin(agent, cli, home string) (l attach.LoginRow, ok bool, err error) {
	if !slices.Contains(attach.LoginCLIs, cli) {
		return l, false, nil
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	return attach.SavedLogin(s.db, home, agent)
}

// credentialLine tells the person which credential their session's model requests use, before its first byte (#370).
func credentialLine(l attach.LoginRow, login bool) string {
	if !login {
		return "[agentbox] Claude Code and Codex use the box's API keys in this session\r\n"
	}
	return fmt.Sprintf("[agentbox] Claude Code uses the Claude login saved on %s in this session, not the box's API key: "+
		"agentbox can't limit what it spends. Codex uses the box's API key\r\n", time.UnixMilli(l.Saved).UTC().Format(time.DateOnly))
}
