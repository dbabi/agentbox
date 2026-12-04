package main

import (
	"bufio"
	"bytes"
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
func TestServiceStartNeedsLiveTasks(t *testing.T) {
	if a := os.Getenv("AGENTBOX_START_CHILD"); a != "" {
		var args []string
		if err := json.Unmarshal([]byte(a), &args); err != nil {
			fmt.Println(err)
			os.Exit(2)
		}
		os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())) // systemd sets it to the service's own pid
		fmt.Println("start:", run(args))
		os.Exit(1)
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
	gen := filepath.Join("..", "..", "gen")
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
		ready           bool
		want            string // printed: a refusal's start error, or for a start that sends READY=1 a log line
	}{
		{"agentboxd, rootd refuses the list", "svc-gate", `{"ok":false,"error":"registry"}`, []string{"agentboxd", "--gen-dir", gen, "--rootd-socket", rootd}, false, ""},
		{"agentboxd, no rootd", "svc-gate", "", []string{"agentboxd", "--gen-dir", gen, "--rootd-socket", filepath.Join(dir, "none.sock")}, false, ""},
		{"agentboxd, rootd lists no task", "svc-gate", `{"ok":true,"tasks":[]}`, []string{"agentboxd", "--gen-dir", gen, "--rootd-socket", rootd}, true,
			"policy set loaded from /var/lib/agentbox/control/policy/custom.cedar: 26 Appendix D and 0 custom policies, policyDigest "},
		{"agentboxd, a custom.cedar that doesn't load", "svc-gate", "", []string{"agentboxd", "--gen-dir", gen, "--rootd-socket", rootd, "--policy", pol}, false,
			"start: the Cedar policy set does not load, refusing to start (§5.2): " + pdir + ": " + why + "; fix or remove " + pol + " as root; agentbox policy check --file " + pol + " lists its problems"},
		{"the proxy, no rootd", "svc-proxy", "", []string{"proxy"}, false, ""},
		{"the broker stand-in, no rootd", "svc-keys", "", []string{"broker-stub", "--svc", "keys"}, false, ""},
	} {
		if tc.reply != "" {
			replies <- tc.reply
		}
		if tc.want == "" {
			tc.want = "start: task.list_live: "
		}
		ready, out := startChild(t, filepath.Join(dir, strconv.Itoa(i)), tc.fd, tc.args)
		if ready != tc.ready || !strings.Contains(out, tc.want) {
			t.Errorf("%s: READY=1 %v, want %v and %q; it printed:\n%s", tc.name, ready, tc.ready, tc.want, out)
		}
	}
}

// startChild runs `agentbox args...` in a child, as systemd starts its unit: the socket named fd on fd 3, and a notify
// socket. It returns whether the child sent READY=1, then killed it, and what it printed.
func startChild(t *testing.T, at, fd string, args []string) (bool, string) {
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
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = append(os.Environ(), "AGENTBOX_START_CHILD="+string(a), "LISTEN_FDS=1", "LISTEN_FDNAMES="+fd, "NOTIFY_SOCKET="+at+".notify")
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	ready := make(chan bool, 1)
	go func() {
		b := make([]byte, 512)
		n, err := nc.Read(b)
		ready <- err == nil && strings.Contains(string(b[:n]), "READY=1")
	}()
	select {
	case <-exited:
		return false, out.String()
	case r := <-ready:
		cmd.Process.Kill()
		<-exited
		return r, out.String()
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		<-exited
		t.Errorf("%q: no exit and no READY=1 in 30 s", args)
		return false, out.String()
	}
}
