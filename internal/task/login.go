package task

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"agentbox/internal/keys"
)

// LoginFile is the one file that holds an agent's saved Claude login (#370), in session-home. rootd writes it at
// attach.login, attachrun reads it in the session, and the token scan takes the login from it (attach.CredFiles).
const LoginFile = ".agentbox-claude-login.json"

// Login is LoginFile's content. Its key is one the token scan takes a value from.
type Login struct {
	Token string `json:"token"`
}

// ParseLogin is the login in b, LoginFile's bytes. Its error holds no byte of them.
func ParseLogin(b []byte) (string, error) {
	var l Login
	if json.Unmarshal(b, &l) != nil || !keys.ValidLogin(l.Token) {
		return "", errors.New("it holds no Claude login")
	}
	return l.Token, nil
}

// useLogin readies home for a session on its agent's saved login and returns the variable that gives Claude Code the
// login: the one `claude setup-token` makes a token for (#370; code.claude.com/docs/en/authentication).
func useLogin(home string) (string, error) {
	token := ""
	b, err := os.ReadFile(filepath.Join(home, LoginFile))
	if err == nil {
		token, err = ParseLogin(b)
	}
	if err != nil {
		return "", fmt.Errorf("the saved Claude login, ~/%s: %w", LoginFile, err)
	}
	if err := onboarded(filepath.Join(home, ".claude.json")); err != nil {
		return "", fmt.Errorf("the state of Claude Code, ~/.claude.json: %w", err)
	}
	return "CLAUDE_CODE_OAUTH_TOKEN=" + token, nil
}

// onboarded notes in Claude Code's state file p that its very first start is over. That start, with a login, asks
// Anthropic's own sites whether it can reach them before it sends keys anything, and ends when it can't: a session
// never can. Everything else in p stays, and a p that is no JSON object is Claude Code's to deal with.
func onboarded(p string) error {
	state := map[string]json.RawMessage{}
	b, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && (json.Unmarshal(b, &state) != nil || state == nil || string(state["hasCompletedOnboarding"]) == "true") {
		return nil
	}
	state["hasCompletedOnboarding"] = json.RawMessage("true")
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // the env map keeps its bytes: it is a control path, and another spelling is a change (#465)
	enc.SetIndent("", "  ")
	if err := enc.Encode(state); err != nil {
		return err
	}
	if err := os.WriteFile(p+".agentbox", out.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(p+".agentbox", p) // whole or not at all: it is the state of every later session too
}
