package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
