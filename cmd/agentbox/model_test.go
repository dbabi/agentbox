package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/keys"
	"agentbox/internal/llm"
)

type stubRT func(*http.Request) (*http.Response, error)

func (f stubRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The fetch unit's run (#287): a failure of the host (here a 503 from the pinned URL) exits 0, so the unit never ends
// failed while the host is down; a failure of the box's own (no stage dir) fails it.
func TestModelFetch(t *testing.T) {
	var asked []string
	c := &http.Client{Transport: stubRT(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Body: io.NopCloser(strings.NewReader("down")), Request: r}, nil
	})}
	if err := modelFetch(context.Background(), c, t.TempDir()); err != nil || !slices.Equal(asked, []string{llm.ModelURL}) {
		t.Errorf("the host down: %v, asked %v", err, asked)
	}
	ok := &http.Client{Transport: stubRT(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(strings.NewReader("x")), Request: r}, nil
	})}
	if err := modelFetch(context.Background(), ok, filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("no stage dir: the run passed")
	}
}

// The root step (#287): nothing staged starts nothing; a refused file fails the unit and starts nothing; the model in
// place starts both proxy sockets and decide's instance.
func TestModelInstall(t *testing.T) {
	models := t.TempDir()
	stage := filepath.Join(models, ".stage")
	os.Mkdir(stage, 0o700)
	var started [][]string
	start := func(u ...string) error { started = append(started, u); return nil }
	if err := modelInstall(models, stage, start); err != nil || len(started) != 0 {
		t.Fatalf("nothing staged: %v, started %v", err, started)
	}
	os.WriteFile(filepath.Join(stage, llm.Staged), []byte("not a model"), 0o600)
	if err := modelInstall(models, stage, start); err == nil || len(started) != 0 {
		t.Fatalf("a refused file: %v, started %v", err, started)
	}
	f, err := os.OpenFile(filepath.Join(models, llm.ModelSHA256+".gguf"), os.O_CREATE|os.O_WRONLY, 0o444) // as the step left it
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(llm.ModelBytes)
	f.Close()
	if err := modelInstall(models, stage, start); err != nil || len(started) != 1 || !slices.Equal(started[0], llm.AfterInstall) {
		t.Errorf("the model in place: %v, started %v", err, started)
	}
	if !slices.Equal(llm.AfterInstall, []string{"agentbox-llm-proxy@task.socket", "agentbox-llm-proxy@decide.socket", "agentbox-llm@decide.service"}) {
		t.Errorf("AfterInstall %v", llm.AfterInstall)
	}
}

// keys' taint lookup (#287): rootd's unavailable, auditd's failure, is ErrAuditUnavailable; any other failure is not.
func TestTaintReply(t *testing.T) {
	for line, want := range map[string]struct {
		tainted bool
		audit   bool
		err     bool
	}{
		`{"ok":true,"tainted":false}`:               {false, false, false},
		`{"ok":true,"tainted":true}`:                {true, false, false},
		`{"ok":false,"reason":"unavailable"}`:       {true, true, true},
		`{"ok":false,"reason":"not_live"}`:          {true, false, true},
		`{"ok":false,"reason":"unavailable\u001b"}`: {true, false, true},
		`not json`: {true, false, true},
	} {
		got, err := taintReply([]byte(line))
		if got != want.tainted || (err != nil) != want.err || errors.Is(err, keys.ErrAuditUnavailable) != want.audit {
			t.Errorf("%s: %v %v", line, got, err)
		}
	}
}
