package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
)

// #958: agentboxd is killed between the two steps of a purge. The fact is gone then, and the files still have its text. The
// next start says READY=1 while a slow disk, here a test hook, holds up the second step. It ends the purge once it can, and
// then no file has the text. The first agentboxd is the gate alone, because only root may call svc-gate.sock.
func TestPurgeAfterCrash(t *testing.T) {
	if path := os.Getenv("AGENTBOX_PURGE_CHILD"); path != "" {
		m, err := memory.Open(path)
		state, serr := bus.Open(path + ".state")
		s := &gate.Server{Dir: filepath.Dir(path)}
		if err = errors.Join(err, serr, s.UseState(state)); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		s.UseMemory(m)
		m.Hold = func() { fmt.Println("held"); select {} }
		fmt.Println(s.Control([]byte(os.Getenv("AGENTBOX_PURGE_CALL"))))
		os.Exit(1)
	}
	dir, err := os.MkdirTemp("/tmp", "purge") // a socket's path has room for 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	const text = "the kestrel is in the harbour"
	path := filepath.Join(dir, "memory.db")
	open := func(path string) *memory.Store {
		t.Helper()
		m, err := memory.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m, now := open(path), time.Now().UnixMilli()
	gone := memory.Fact{ID: ids.New(ids.Fact), Scope: "project/site", State: memory.Quarantined, Author: "claude#1", First: "claude", Title: "t", Body: text, Created: now, Changed: now}
	stays := gone
	stays.ID, stays.Body = ids.New(ids.Fact), "stays"
	for _, f := range []memory.Fact{gone, stays} {
		if full, err := m.Put(f, memory.Limits{Rows: 9, Bytes: 999, File: 1 << 30}); full != nil || err != nil {
			t.Fatal(full, err)
		}
	}
	m.Close()
	has := func() (in []string) { // the files that have the text
		for _, name := range []string{"memory.db", "memory.db-wal", "memory.db-shm"} {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			} else if bytes.Contains(b, []byte(text)) {
				in = append(in, name)
			}
		}
		return in
	}
	// begun is what a copy of the files says of the fact, so that nothing here writes to the files themselves
	begun := func() error {
		to := t.TempDir()
		for _, name := range []string{"memory.db", "memory.db-wal"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err == nil {
				err = os.WriteFile(filepath.Join(to, name), b, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		m := open(filepath.Join(to, "memory.db"))
		defer m.Close()
		if _, err := m.Get(stays.ID); err != nil {
			t.Errorf("the other fact: %v", err)
		}
		_, err := m.Get(gone.ID)
		return err
	}

	first := exec.Command(os.Args[0], "-test.run=^TestPurgeAfterCrash$")
	call, _ := json.Marshal(map[string]any{"call": "memory.purge", "factId": gone.ID, "bodyHash": gone.BodyHash()})
	first.Env = append(os.Environ(), "AGENTBOX_PURGE_CHILD="+path, "AGENTBOX_PURGE_CALL="+string(call))
	out, err := first.StdoutPipe()
	if err == nil {
		err = first.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	first.Process.Kill()
	first.Wait()
	if line != "held\n" || err != nil {
		t.Fatalf("the first agentboxd printed %q (%v)", line, err)
	}
	if err := begun(); has() == nil || !errors.As(err, new(memory.Incomplete)) {
		t.Fatalf("after the kill the text is in %v, and the fact is %v", has(), err)
	}

	hold, box, rootd := filepath.Join(dir, "hold"), filepath.Join(dir, "test-box"), filepath.Join(dir, "rootd.sock")
	if err := errors.Join(os.WriteFile(hold, nil, 0o600), os.WriteFile(box, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", rootd)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // rootd has no task
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte(`{"ok":true,"tasks":[]}` + "\n"))
			c.Close()
		}
	}()
	gen, err := filepath.Abs(filepath.Join("..", "..", "gen"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"agentboxd", "--gen-dir", gen, "--rootd-socket", rootd, "--state-db", filepath.Join(dir, "state.db"), "--memory-db", path}
	status, printed := startChild(t, filepath.Join(dir, "second"), "svc-gate", args, func(out func() string) {
		wait := func(what string) {
			t.Helper()
			for end := time.Now().Add(60 * time.Second); !strings.Contains(out(), what); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the second agentboxd never prints %q:\n%s", what, out())
				}
			}
		}
		wait("a purge has deleted its fact and waits")
		if err := begun(); !errors.As(err, new(memory.Incomplete)) {
			t.Errorf("while the purge waits the fact is %v", err)
		}
		os.Remove(hold)
		wait("the purges that had begun are done: " + gone.ID)
	}, "AGENTBOX_START_TEST_BOX="+box, "AGENTBOX_TEST_PURGE_HOLD="+hold)
	if err := begun(); status != ready || has() != nil || !errors.Is(err, memory.ErrNoFact) {
		t.Errorf("the second agentboxd: status %d, the text is in %v, and the fact is %v; it printed\n%s", status, has(), err, printed)
	}
}

// #958: on a terminal the page of a fact stops at each full screen. A q, or the end of the input, skips the rest of the agent's text,
// and never the end of the page or the mark above that text. The list doesn't stop. No row of either is wider than the terminal, so
// that never breaks one.
func TestMemoryOnTerminal(t *testing.T) {
	const rows, cols = 20, 100
	body := "first\n" + strings.Repeat(strings.Repeat("x", 3*cols)+"\n", 20) + "last"
	var facts []memory.Fact
	for i := range 30 {
		facts = append(facts, noteOf(1+i, says(strings.Repeat("y", 200), body)))
	}
	factBox(t, none, facts...)
	show := func(rows int, line string, answers ...string) string {
		t.Helper()
		out, err := onTerminal(t, rows, cols, func(tty *os.File) error {
			in, to := os.Stdin, os.Stdout
			defer func() { os.Stdin, os.Stdout = in, to }()
			os.Stdin, os.Stdout = tty, tty
			return run(strings.Fields(line))
		}, "", answers...)
		if err != nil {
			t.Errorf("%s: %v", line, err)
		}
		for l := range strings.Lines(out) {
			if len(l) > cols+1 {
				t.Errorf("%s: a row of %d columns: %s", line, len(l)-1, l)
			}
		}
		return out
	}
	const stop, skipped = " -- ", "  (the rest of the untrusted text is skipped)\n"
	one := "memory review --id " + facts[0].ID
	end := "== end of the agent's text ==\nto release: agentbox " + one + " --release\nto reject:  agentbox " + one + " --reject\nto purge:   agentbox memory purge --id " + facts[0].ID + "\n"
	if out := show(rows, one); strings.Count(out, stop) < 4 || !strings.HasSuffix(out, "    \"last\"\n"+end) || strings.Contains(out, skipped) {
		t.Errorf("the whole page:\n%s", out)
	}
	for _, answer := range []string{"q\n", "\x04"} {
		if out := show(rows, one, answer); strings.Count(out, stop) != 1 || !strings.Contains(out, `"first"`) || !strings.HasSuffix(out, skipped+end) {
			t.Errorf("after %q:\n%s", answer, out)
		}
	}
	if out := show(5, one, "q\n"); !strings.Contains(out, "\n== written by an agent: untrusted text ==\n") || strings.Contains(out, `"first"`) {
		t.Errorf("after a q above the agent's text:\n%s", out)
	}
	if out := show(rows, "memory review"); strings.Contains(out, stop) || strings.Count(out, "\n") <= 2*rows || !strings.HasSuffix(out, "\n30 facts wait: agentbox memory review --id FACT\n") {
		t.Errorf("the list:\n%s", out)
	}
}
