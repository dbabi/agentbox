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
	"strconv"
	"strings"
	"testing"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
)

// #213: a service's start ends before READY=1 when it can't get rootd's live tasks (task.list_live), because rootd
// refuses the list or can't be reached. systemd then starts the unit again (Restart=always). A start that went on
// would leave each live task without its socket for good: rootd registers a task only at task.start. Each start runs
// in a child, as systemd starts it: its socket on fd 3, and the service filter, which can't be lifted. agentboxd asks a
// stand-in rootd. The proxy and the broker stand-in ask rootd's real socket path, which this host lacks. keys and git
// open their stores under /var/lib/agentbox first, which needs the box.
//
// #950: agentboxd opens state.db before it asks for the list, and doesn't start without it. What it prints names the file
// and what mends it. Exit status 78, for a setting that reads back wrong, is the one systemd doesn't start again.
//
// #34: agentboxd starts without memory.db, and says why no operation on shared memory works.
func TestServiceStartNeedsLiveTasks(t *testing.T) {
	if a := os.Getenv("AGENTBOX_START_CHILD"); a != "" {
		var args []string
		if err := json.Unmarshal([]byte(a), &args); err != nil {
			fmt.Println(err)
			os.Exit(2)
		}
		os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())) // systemd sets it to the service's own pid
		if f := os.Getenv("AGENTBOX_START_TEST_BOX"); f != "" {
			testBox = f // so this child is on a test box, where hooks work
		}
		err := run(args)
		fmt.Println("start:", err)
		os.Exit(exitStatus(err))
	}
	if _, err := os.Stat("/run/agentbox-rootd"); err == nil {
		t.Skip("this host runs rootd: the proxy and broker stand-in starts would ask it")
	}
	dir, err := os.MkdirTemp("/tmp", "start")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	rootd := filepath.Join(dir, "rootd.sock")
	l, err := net.Listen("unix", rootd)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	replies := make(chan string, 1)
	go func() { // the stand-in rootd: the next reply for each task.list_live
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if line, _ := bufio.NewReader(c).ReadString('\n'); strings.TrimSpace(line) == `{"op":"task.list_live"}` {
				c.Write([]byte(<-replies + "\n"))
			}
			c.Close()
		}
	}()
	gen, err := filepath.Abs(filepath.Join("..", "..", "gen"))
	if err != nil {
		t.Fatal(err)
	}
	state, facts := filepath.Join(dir, "state.db"), filepath.Join(dir, "memory.db")
	agentboxd := func(rootd, state string, more ...string) []string {
		return append([]string{"agentboxd", "--gen-dir", gen, "--rootd-socket", rootd, "--state-db", state, "--memory-db", facts}, more...)
	}
	damaged := filepath.Join(dir, "damaged.db")
	if err := os.WriteFile(damaged, []byte(strings.Repeat("no database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	// §5.2: a custom.cedar that doesn't load stops agentboxd before it asks rootd, naming the fix; here its dir is
	// group-writable and, unless the test runs as root, not root's, which ReadCustom checks first
	pdir := filepath.Join(dir, "policy")
	if err := os.Mkdir(pdir, 0o755); err != nil || os.Chmod(pdir, 0o775) != nil {
		t.Fatal(err)
	}
	pol, why := filepath.Join(pdir, "custom.cedar"), "not owned by root"
	if os.Getuid() == 0 {
		why = "mode 0775 is writable by group or others"
	}
	for i, tc := range []struct {
		name, fd, reply string
		args            []string
		status          int    // the exit status, or ready
		want            string // printed: a refusal's start error, or for a start that sends READY=1 a log line
	}{
		{"agentboxd, rootd refuses the list", "svc-gate", `{"ok":false,"error":"registry"}`, agentboxd(rootd, state), 1, ""},
		{"agentboxd, no rootd", "svc-gate", "", agentboxd(filepath.Join(dir, "none.sock"), state), 1, ""},
		{"agentboxd, rootd lists no task", "svc-gate", `{"ok":true,"tasks":[]}`, agentboxd(rootd, state), ready,
			"policy set loaded from /var/lib/agentbox/control/policy/custom.cedar: 26 Appendix D and 0 custom policies, policyDigest "},
		{"agentboxd, a custom.cedar that doesn't load", "svc-gate", "", agentboxd(rootd, state, "--policy", pol), 1,
			"start: the Cedar policy set does not load, refusing to start (§5.2): " + pdir + ": " + why + "; fix or remove " + pol + " as root; agentbox policy check --file " + pol + " lists its problems"},
		// none of these asks rootd: no reply waits for them
		{"agentboxd, no directory for its database", "svc-gate", "", agentboxd(rootd, filepath.Join(dir, "none", "state.db")), 1,
			"start: agentboxd does not start without its database: " + filepath.Join(dir, "none", "state.db") + ": open "},
		{"agentboxd, a damaged database", "svc-gate", "", agentboxd(rootd, damaged), 1,
			"start: agentboxd does not start without its database: " + damaged + " is damaged: "},
		{"agentboxd, a database that has no WAL", "svc-gate", "", agentboxd(rootd, ":memory:"), 78,
			"start: agentboxd: :memory:: a database setting reads back wrong: journal_mode is memory after journal_mode=WAL, refusing to start"},
		{"agentboxd, a damaged memory.db", "svc-gate", `{"ok":true,"tasks":[]}`, agentboxd(rootd, state, "--memory-db", damaged), ready,
			"no operation on shared memory works, and each tries to open it again: " + damaged + " is damaged: "},
		{"agentboxd, a memory.db that has no WAL", "svc-gate", `{"ok":true,"tasks":[]}`, agentboxd(rootd, state, "--memory-db", ":memory:"), ready,
			"no operation on shared memory works, and each tries to open it again: :memory:: a database setting reads back wrong: journal_mode is memory"},
		{"the proxy, no rootd", "svc-proxy", "", []string{"proxy"}, 1, ""},
		{"the broker stand-in, no rootd", "svc-keys", "", []string{"broker-stub", "--svc", "keys"}, 1, ""},
	} {
		if tc.reply != "" {
			replies <- tc.reply
		}
		if tc.want == "" {
			tc.want = "start: task.list_live: "
		}
		status, out := startChild(t, filepath.Join(dir, strconv.Itoa(i)), tc.fd, tc.args, nil)
		select {
		case <-replies: // the start ended before it asked
		default:
		}
		if status != tc.status || !strings.Contains(out, tc.want) {
			t.Errorf("%s: status %d, want %d and %q; it printed:\n%s", tc.name, status, tc.status, tc.want, out)
		}
	}
	for _, p := range []string{state, facts} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want mode 0600", p, fi, err)
		}
	}
}

// ready is startChild's status for a child that sent READY=1. No exit status is 1000, and -1 is that of a child a signal ended.
const ready = 1000

// startChild runs `agentbox args...` in a child, as systemd starts its unit: the socket named fd on fd 3, and a notify
// socket. Its directory is at's, for a file that a child makes there. It returns ready for a child that sent READY=1,
// then killed it, or the child's exit status, and what it printed. Before that kill it calls up, unless that is nil, with a
// func that gives what the child has printed so far.
func startChild(t *testing.T, at, fd string, args []string, up func(out func() string), env ...string) (int, string) {
	t.Helper()
	ln, err := net.Listen("unix", at+".sock")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := ln.(*net.UnixListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	nc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: at + ".notify", Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	a, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^TestServiceStartNeedsLiveTasks$")
	log, err := os.Create(at + ".log")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	out := func() string { b, _ := os.ReadFile(log.Name()); return string(b) }
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Dir(at), log, log
	cmd.Env = append(append(os.Environ(), "AGENTBOX_START_CHILD="+string(a), "LISTEN_FDS=1", "LISTEN_FDNAMES="+fd, "NOTIFY_SOCKET="+at+".notify"), env...)
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	told := make(chan bool, 1)
	go func() {
		b := make([]byte, 512)
		n, err := nc.Read(b)
		told <- err == nil && strings.Contains(string(b[:n]), "READY=1")
	}()
	select {
	case <-exited:
		return cmd.ProcessState.ExitCode(), out()
	case r := <-told:
		if up != nil {
			up(out)
		}
		cmd.Process.Kill()
		<-exited
		if !r {
			t.Errorf("%q: a notification without READY=1", args)
		}
		return ready, out()
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		<-exited
		t.Errorf("%q: no exit and no READY=1 in 30 s", args)
		return 0, out()
	}
}

// #958: agentboxd is killed between the two steps of a purge. The fact is gone then, and the files still have its text. The
// next start says READY=1 while a slow disk, here a test hook, holds up the second step. It ends the purge once it can, and
// then no file has the text. The first agentboxd is the gate alone, because only root may call svc-gate.sock.
//
// #961: the same sweep asks auditd for the epoch of the workspace that a fact is bound to. There is no auditd here, so agentboxd
// says that it can't ask, and the fact stays as it is.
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
	note := stays
	note.ID, note.Scope, note.State, note.Tainted, note.BoundTo, note.BoundEpoch = ids.New(ids.Fact), "agent/claude#1", memory.Active, true, "workspace:claude#1", 7
	for _, f := range []memory.Fact{gone, stays, note} {
		if _, full, err := m.Put(f, memory.Limits{Rows: 9, Bytes: 999, File: 1 << 30, Bound: 1}); full != nil || err != nil {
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
		if f, err := m.Get(note.ID); err != nil || f.State != memory.Active {
			t.Errorf("the bound fact is %+v (%v)", f, err)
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
		wait("sweep: the facts bound to workspace:claude#1 and to those after it stay as they are: taint.subject: dial unix " + auditAgentboxdSock)
	}, "AGENTBOX_START_TEST_BOX="+box, "AGENTBOX_TEST_PURGE_HOLD="+hold)
	if err := begun(); status != ready || has() != nil || !errors.Is(err, memory.ErrNoFact) {
		t.Errorf("the second agentboxd: status %d, the text is in %v, and the fact is %v; it printed\n%s", status, has(), err, printed)
	}
}
