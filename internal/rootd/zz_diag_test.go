package rootd

// diag only, never merged: the tests as on main, beside the new ones (#520 group)

import (
	"agentbox/internal/ids"
	"agentbox/internal/policy"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDiagOld518(t *testing.T) {
	r, fb, d := snapRig(t)
	fd := &failDelete{fakeBtrfs: fb, err: errors.New("device or resource busy")}
	r.t.cfg.Btrfs = fd
	audit := r.t.audit
	r.t.audit = func(m map[string]any) error {
		if m["type"] == "RESULT" && m["status"] == "executed" {
			return errors.New("auditd down")
		}
		return audit(m)
	}
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	task := ids.New(ids.Task)
	if rep := r.t.start(task, "claude", "admin:"+req); rep["reason"] != "snapshot_failed" {
		t.Fatalf("start: %v", rep)
	}
	failed := r.snaps("task-start")
	if len(failed) != 1 {
		t.Fatalf("a failed snapshot whose subvolume delete failed: rows %v", failed)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, failed[0])); err != nil {
		t.Fatal(err)
	}
	r.t.audit, fd.err = audit, nil
	if rep := r.undo(task); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no start snapshot") {
		t.Fatalf("undo of the task whose snapshot failed: %v", rep)
	}
	for range KeepTaskStart {
		r.adminTask(t)
	}
	if got := r.snaps("task-start"); len(got) != KeepTaskStart || slices.Contains(got, failed[0]) {
		t.Fatalf("after %d more tasks: rows %v", KeepTaskStart, got)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, failed[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prune left the failed snapshot's subvolume: %v", err)
	}

	w := log.Writer()
	t.Cleanup(func() { log.SetOutput(w) })
	var logs bytes.Buffer
	log.SetOutput(&logs)
	if _, err := r.db.Exec(`CREATE TRIGGER keep BEFORE DELETE ON workspace_snapshots BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
		t.Fatal(err)
	}
	var oldest string
	r.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE kind='task-start' ORDER BY rowid LIMIT 1`).Scan(&oldest)
	r.adminTask(t)
	if _, err := os.Stat(filepath.Join(d.snaps, oldest)); !errors.Is(err, os.ErrNotExist) || !slices.Contains(r.snaps("task-start"), oldest) {
		t.Fatalf("prune with a failing row DELETE: subvolume %v, rows %v", err, r.snaps("task-start"))
	}
	if s := logs.String(); strings.Contains(s, oldest+" deleted") || !strings.Contains(s, "disk I/O error") {
		t.Fatalf("prune's log for a row its DELETE kept:\n%s", s)
	}
	r.db.Exec(`DROP TRIGGER keep`)
	r.adminTask(t)
	if got := r.snaps("task-start"); len(got) != KeepTaskStart || slices.Contains(got, oldest) {
		t.Fatalf("the next prune: rows %v", got)
	}
}

func TestDiagOld423(t *testing.T) {
	bin := t.TempDir()
	out := filepath.Join(bin, "argv")
	if err := os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >'"+out+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := DefaultTaskConfig().RunAs(70001, []string{"HOME=/h"}, "podman", "rm", "task-x"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "--uid=70001 --wait --collect --quiet -p RuntimeMaxSec=4 -p TimeoutStopSec=1 -E HOME=/h podman rm task-x"
	if got := strings.Join(strings.Fields(string(b)), " "); got != want {
		t.Fatalf("systemd-run %s\nwant         %s", got, want)
	}
}

func newPolicyBoxOld(t *testing.T) *policyBox {
	dir, err := os.MkdirTemp("/tmp", "rd") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old, oldTimeout := svcDir, reloadTimeout
	svcDir, reloadTimeout = dir, time.Second
	t.Cleanup(func() { svcDir, reloadTimeout = old, oldTimeout })
	b := &policyBox{path: filepath.Join(dir, "policy", "custom.cedar"), nack: map[string]bool{}}
	b.s = &server{cfg: Config{Policy: b.path, Restart: func(unit string, ifRunning bool) error {
		b.mu.Lock()
		b.restarts = append(b.restarts, unit)
		b.mu.Unlock()
		b.seen("restart " + unit)
		return nil
	}}, audit: func(r map[string]any) error {
		j, _ := json.Marshal(r)
		b.seen(string(j))
		if b.nack[r["type"].(string)] {
			return errors.New("no ACK")
		}
		return nil
	}, readPolicy: readTest}
	b.s.policy.Store(mustLoad(t, ""))
	l, err := net.Listen("unix", filepath.Join(dir, "svc-gate.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			b.seen("gate " + strings.TrimSpace(line))
			b.mu.Lock()
			f := b.gateFn
			b.mu.Unlock()
			if rep := f(); rep != "" {
				c.Write([]byte(rep + "\n"))
			}
			c.Close()
		}
	}()
	b.gate(func() string { // agentboxd as it is: it loads the file now on disk
		c, err := readTest(b.path)
		set, lerr := policy.Load(c)
		if err != nil || lerr != nil {
			return `{"ok":false,"error":"load"}`
		}
		return `{"ok":true,"policyDigest":"` + set.Digest() + `"}`
	})
	return b
}

func TestDiagOld695(t *testing.T) {
	b := newPolicyBoxOld(t)
	want := mustLoad(t, testForbid).Digest()
	for _, c := range []struct {
		name string
		gate func() string
	}{
		{"refused", func() string { return `{"ok":false,"error":"custom.cedar: not owned by root"}` }},
		{"another digest", func() string { return `{"ok":true,"policyDigest":"` + strings.Repeat("0", 64) + `"}` }},
		{"no reply", func() string { return "" }},
		{"late", func() string { time.Sleep(1500 * time.Millisecond); return `{"ok":true,"policyDigest":"` + want + `"}` }},
		{"not JSON", func() string { return "x" }},
	} {
		b.set(t, "")
		b.gate(c.gate)
		rep := b.set(t, testForbid)
		if rep["ok"] != true || rep["policyDigest"] != want || rep["warning"] != nil || !slices.Equal(b.restarts, []string{"agentboxd.service"}) || b.s.policy.Load().Digest() != want {
			t.Errorf("%s: reply %v, restarts %q", c.name, rep, b.restarts)
		}
		if n := len(b.events); n < 3 || !strings.HasPrefix(b.events[n-2], "restart agentboxd.service") || !strings.Contains(b.events[n-1], `"type":"RESULT"`) {
			t.Errorf("%s: events %q", c.name, b.events)
		}
	}
	b.s.cfg.Restart = func(string, bool) error { return errors.New("systemctl restart agentboxd.service: exit status 1") }
	b.set(t, "")
	if rep := b.set(t, testForbid); rep["ok"] != true || !strings.Contains(rep["warning"].(string), "its restart failed: systemctl restart agentboxd.service: exit status 1") {
		t.Fatalf("a failed restart: %v", rep)
	}
	// no agentboxd socket at all
	os.Remove(filepath.Join(svcDir, "svc-gate.sock"))
	b.s.cfg.Restart = func(unit string, _ bool) error { b.restarts = append(b.restarts, unit); return nil }
	b.set(t, "")
	if rep := b.set(t, testForbid); rep["ok"] != true || !slices.Equal(b.restarts, []string{"agentboxd.service"}) {
		t.Fatalf("no svc-gate.sock: %v, restarts %q", rep, b.restarts)
	}
}

// TestDrainAnswers' second half as on main, its probe loop bounded at 10 s so a would-be hang fails instead of spinning
func TestDiagOld520(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer func(d time.Duration) { replyTimeout = d }(replyTimeout)
	replyTimeout = 200 * time.Millisecond
	s2 := &server{db: db}
	c, r := net.Pipe()
	defer c.Close()
	go s2.answer(r, sockAdmin, peer{}, []byte(`{"op":"agent.list"}`))
	end := time.Now().Add(10 * time.Second)
	for s2.reqs.TryLock() { // until the request is in flight
		s2.reqs.Unlock()
		if time.Now().After(end) {
			t.Fatal("HANG: the probe loop would spin forever; answer took the stopping path")
		}
		time.Sleep(time.Millisecond)
	}
	t0 := time.Now()
	if !s2.drain(5*time.Second) || time.Since(t0) > 2*time.Second {
		t.Fatalf("a client that never reads held the drain up for %v", time.Since(t0))
	}
}
