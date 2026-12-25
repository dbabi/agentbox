package task

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const madeUpLogin = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz"

// #370: attachrun takes the login from its one file in session-home and gives it to the CLI in the variable that
// Claude Code documents. A file it can't take one from ends the session with an error that holds none of its bytes.
func TestUseLogin(t *testing.T) {
	home := t.TempDir()
	if v, err := useLogin(home); err == nil || v != "" || !strings.Contains(err.Error(), LoginFile) {
		t.Errorf("no file: %q %v", v, err)
	}
	for _, bad := range []string{"", madeUpLogin, `{"token":"sk-ant-api03-MADEUP-0123456789abcdefghijklmnop"}`, `{"token":"` + madeUpLogin + `\n"}`,
		`{"token":"` + madeUpLogin + ` x"}`, `{"token":["` + madeUpLogin + `"]}`, `{"token":"` + madeUpLogin + `"} x`} {
		os.WriteFile(filepath.Join(home, LoginFile), []byte(bad), 0o600)
		if v, err := useLogin(home); err == nil || v != "" || strings.Contains(err.Error(), "MADEUP") {
			t.Errorf("%q: %q %v", bad, v, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(home, ".claude.json")); err == nil {
		t.Error("a session that has no login changed Claude Code's state")
	}
	b, _ := json.Marshal(Login{Token: madeUpLogin})
	os.WriteFile(filepath.Join(home, LoginFile), b, 0o600)
	if v, err := useLogin(home); err != nil || v != "CLAUDE_CODE_OAUTH_TOKEN="+madeUpLogin {
		t.Errorf("%q %v", v, err)
	}
	if b, err := os.ReadFile(filepath.Join(home, ".claude.json")); err != nil || string(compact(b)) != `{"hasCompletedOnboarding":true}` {
		t.Errorf("Claude Code's first start is still to come: %s %v", b, err)
	}
}

// #370: a session on a login never meets Claude Code's first start, which would end it. Only that one member of its
// state changes, once: the env map stays as it was, so the next attach has no change of it to ask about (#465).
func TestOnboarded(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".claude.json")
	for _, c := range []struct{ name, before, after string }{
		{"no file", "", `{"hasCompletedOnboarding":true}`},
		{"an earlier session's", `{"numStartups":3,"env":{"B":"1","A":"<x>"},"big":12345678901234567890}`,
			`{"big":12345678901234567890,"env":{"B":"1","A":"<x>"},"hasCompletedOnboarding":true,"numStartups":3}`},
		{"not over", `{"hasCompletedOnboarding":false}`, `{"hasCompletedOnboarding":true}`},
		{"over", `{ "hasCompletedOnboarding": true, "z": 1, "a": 2 }`, `{ "hasCompletedOnboarding": true, "z": 1, "a": 2 }`},
		{"no JSON", `{"a":`, `{"a":`},
		{"no object", `null`, `null`},
	} {
		os.Remove(p)
		if c.before != "" {
			os.WriteFile(p, []byte(c.before), 0o600)
		}
		if err := onboarded(p); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		got, _ := os.ReadFile(p)
		if c.before != c.after {
			got = compact(got)
		}
		if string(got) != c.after {
			t.Errorf("%s: %s", c.name, got)
		}
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	if err := onboarded(filepath.Join(p, "x")); err == nil {
		t.Error("a state file that can't be read passes")
	}
}

func compact(b []byte) []byte {
	var out bytes.Buffer
	json.Compact(&out, b)
	return out.Bytes()
}
