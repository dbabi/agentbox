package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/onfailure"
)

// #755: the health check's unit step. Each new failure or restart goes to rootd once, and units.json moves on only
// once rootd took or refused every one: with rootd down, or rootd answering an error, a run leaves the file as it was,
// byte for byte, and the next run sends the same struct again. A new boot starts the counts again, and a run with
// nothing new writes nothing.
func TestCheckUnits(t *testing.T) {
	saved := unitsBox
	defer func() { unitsBox = saved }()
	dir := t.TempDir()
	state := filepath.Join(dir, "units.json")
	show := "Id=agentbox-proxy.service\nActiveState=active\nResult=success\nNRestarts=%d\nExecMainCode=0\nExecMainStatus=0\n" +
		"ActiveEnterTimestamp=Sat 2026-12-19 10:00:01.250000 UTC\nInactiveEnterTimestamp=\n\n" +
		"Id=agentbox-git.service\nActiveState=failed\nResult=exit-code\nNRestarts=0\nExecMainCode=1\nExecMainStatus=3\n" +
		"ActiveEnterTimestamp=\nInactiveEnterTimestamp=Sat 2026-12-19 09:00:00.000001 UTC\n"
	restarts, boot := 1, "b1"
	var sent []onfailure.Struct
	answer := `{"ok":true,"queued":false}`
	unitsBox.units = func() ([]string, error) { return []string{"agentbox-proxy.service", "agentbox-git.service"}, nil }
	unitsBox.show = func(u []string) ([]byte, error) {
		return []byte(strings.Replace(show, "%d", string(rune('0'+restarts)), 1)), nil
	}
	unitsBox.boot = func() (string, error) { return boot, nil }
	unitsBox.send = func(s onfailure.Struct) ([]byte, error) {
		sent = append(sent, s)
		if answer == "" {
			return nil, errors.New("rootd down")
		}
		return []byte(answer + "\n"), nil
	}
	unitsBox.state = state
	checkUnits()
	if len(sent) != 2 || sent[0].Unit != "agentbox-proxy.service" || sent[0].Result != "restart" || sent[1].Result != "exit-code" || sent[1].ExitCode != 3 {
		t.Fatalf("first run sent %+v", sent)
	}
	first, err := os.ReadFile(state)
	if fi, _ := os.Stat(state); err != nil || fi.Mode().Perm() != 0o600 || !strings.Contains(string(first), `"agentbox-proxy.service":{"restarts":1`) {
		t.Fatalf("units.json %s %v", first, err)
	}
	sent = nil
	checkUnits()
	if len(sent) != 0 {
		t.Fatalf("nothing new, but %+v", sent)
	}
	restarts, answer = 2, ""
	checkUnits() // rootd down
	if b, _ := os.ReadFile(state); !bytes.Equal(b, first) || len(sent) != 1 {
		t.Fatalf("rootd down: units.json %s, sent %+v", b, sent)
	}
	answer = `{"ok":false,"error":"audit: the ALERT was not ACKed"}`
	checkUnits()
	if b, _ := os.ReadFile(state); !bytes.Equal(b, first) || len(sent) != 2 || sent[1] != sent[0] {
		t.Fatalf("rootd's error: units.json %s, sent %+v", b, sent)
	}
	answer = `{"ok":false,"reason":"refused","error":"unit.failed: x"}`
	checkUnits()
	if b, _ := os.ReadFile(state); bytes.Equal(b, first) || !strings.Contains(string(b), `"restarts":2`) {
		t.Fatalf("a refusal is final: units.json %s", b)
	}
	sent, answer, boot = nil, `{"ok":true}`, "b2"
	checkUnits()
	if len(sent) != 2 {
		t.Fatalf("a new boot: %+v", sent)
	}
	unitsBox.show = func([]string) ([]byte, error) { return []byte("Id=x\n"), nil }
	sent = nil
	checkUnits()
	if len(sent) != 0 {
		t.Fatalf("output that doesn't parse sent %+v", sent)
	}
}

// onfailure set takes --agent with --cli, or --off alone, and nothing else.
func TestOnfailureSetCLI(t *testing.T) {
	for _, args := range [][]string{{}, {"set"}, {"get"}, {"set", "--off", "--agent", "a"}, {"set", "--off", "--cli", "codex"}, {"set", "--cli", "codex"},
		{"set", "a"}} {
		if err := run(append([]string{"onfailure"}, args...)); err == nil {
			t.Errorf("onfailure %v ran", args)
		}
	}
}
