package gate

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

// appServer is agentbox-proxy's Server with Apps on an empty dir, where every app has the test's own uid and gid; ended
// is each app Revoked got, in order.
func appServer(t testing.TB, set ...func(*Server)) (s *Server, ended *[]int) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "apps") // sun_path is 104 bytes on macOS: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ended = &[]int{}
	s = &Server{Name: "proxy", Apps: &Apps{Dir: dir,
		IDs:  func(int) (uint32, uint32) { return uint32(os.Getuid()), uint32(os.Getgid()) },
		Conn: func(int, string, net.Conn) {}, Busy: func(int, net.Conn, int64) {},
	}}
	s.Apps.Revoked = func(m int) {
		if _, err := os.Lstat(s.Apps.sockPath(m)); !os.IsNotExist(err) {
			t.Errorf("Revoked ran before app %d's socket went: %v", m, err)
		}
		*ended = append(*ended, m)
	}
	for _, f := range set {
		f(s)
	}
	t.Cleanup(func() {
		for m := range s.Apps.socks {
			s.Apps.revoke(m)
		}
	})
	return s, ended
}

// appDir makes app m's egress dir as rootd makes it (§2.1), and returns the socket's path in it.
func appDir(t testing.TB, s *Server, m int) string {
	t.Helper()
	p := s.Apps.sockPath(m)
	d := filepath.Dir(p)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, -1, os.Getgid()); err != nil { // BSD dirs take their parent's group
		t.Fatal(err)
	}
	if err := os.Chmod(d, os.ModeSetgid|0o750); err != nil {
		t.Fatal(err)
	}
	return p
}

func appRegister(m int, owner string) string {
	return fmt.Sprintf(`{"call":"app.register","app":%d,"uid":%d,"owner":"%s"}`, m, os.Getuid(), owner)
}

// #750: app.register binds egress.sock 0660 in the dir rootd made. Registered again, as a rootd that restarted does, the
// app keeps the socket at its path; once the dir was made again, or for another owner, the old one ends and a new one
// is bound. app.revoke unlinks it, and a second one finds none.
func TestAppRegister(t *testing.T) {
	s, ended := appServer(t)
	p := appDir(t, s, 7)
	reg := func(owner string) os.FileInfo {
		t.Helper()
		if rep := s.Control([]byte(appRegister(7, owner))); rep["ok"] != true || rep["socket"] != p {
			t.Fatalf("app.register: %v", rep)
		}
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode() != os.ModeSocket|0o660 {
			t.Fatalf("egress.sock: %v %v, want a socket 0660", fi, err)
		}
		return fi
	}
	first := reg("ga#1")
	if !os.SameFile(first, reg("ga#1")) || len(*ended) != 0 {
		t.Fatalf("a register of the same app made another socket, ended %v", *ended)
	}
	if err := os.RemoveAll(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	appDir(t, s, 7)
	if reg("ga#1"); fmt.Sprint(*ended) != "[7]" {
		t.Fatalf("a register in a dir made again ended %v, want the socket before it", *ended)
	}
	if reg("gb#2"); fmt.Sprint(*ended) != "[7 7]" || s.Apps.socks[7].agent != "gb#2" {
		t.Fatalf("a register for another owner: ended %v, owner %s", *ended, s.Apps.socks[7].agent)
	}
	for _, want := range []bool{true, false} {
		if rep := s.Control([]byte(`{"call":"app.revoke","app":7}`)); rep["ok"] != want {
			t.Fatalf("app.revoke: %v, want %v", rep, want)
		}
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) || fmt.Sprint(*ended) != "[7 7 7]" || len(s.Apps.socks) != 0 {
		t.Fatalf("after the revoke: %v, ended %v, %v left", err, *ended, s.Apps.socks)
	}
}

// register refuses an app number, uid or owner out of its grammar, and a dir that is not the one rootd makes: missing, a
// link, another mode, or with a file at the socket's path. A Server with no Apps (agentboxd) knows neither call.
func TestAppRegisterRefuses(t *testing.T) {
	s, _ := appServer(t)
	good := appDir(t, s, 7) // the control, and where app 4's link leads
	for m, mode := range map[int]os.FileMode{2: 0o750, 3: os.ModeSetgid | 0o770} {
		if err := os.Chmod(filepath.Dir(appDir(t, s, m)), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []int{0, -7, ops.MaxApp + 1} { // no app's numbers, each with a good dir: the number alone refuses it
		appDir(t, s, m)
	}
	os.MkdirAll(filepath.Join(s.Apps.Dir, "4"), 0o755)
	if err := os.Symlink(filepath.Dir(good), filepath.Join(s.Apps.Dir, "4", "egress")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appDir(t, s, 5), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	for _, l := range []string{
		appRegister(0, "ga#1"), appRegister(-7, "ga#1"), appRegister(ops.MaxApp+1, "ga#1"),
		appRegister(7, ""), appRegister(7, "ga"), appRegister(7, "ga#0"), appRegister(7, "Ga#1"), appRegister(7, "ga#1000"), appRegister(7, "ga#1 "),
		fmt.Sprintf(`{"call":"app.register","app":7,"uid":%d,"owner":"ga#1"}`, uid+1), fmt.Sprintf(`{"call":"app.register","app":7,"uid":%d,"owner":"ga#1"}`, uid+1<<32),
		`{"call":"app.register","app":7,"owner":"ga#1","uid":-1}`,
		fmt.Sprintf(`{"call":"app.register","app":7,"uid":%d,"owner":"ga#1","port":1}`, uid),
		fmt.Sprintf(`{"call":"app.register","app":"7","uid":%d,"owner":"ga#1"}`, uid),
		appRegister(1, "ga#1"), appRegister(2, "ga#1"), appRegister(3, "ga#1"), appRegister(4, "ga#1"), appRegister(5, "ga#1"),
	} {
		if rep := s.Control([]byte(l)); rep["ok"] != false || rep["error"] == nil || rep["error"] == "unknown call" {
			t.Errorf("%s: %v", l, rep)
		}
	}
	if len(s.Apps.socks) != 0 {
		t.Fatalf("a refused register left %v", s.Apps.socks)
	}
	if rep := s.Control([]byte(appRegister(7, "ga#1"))); rep["ok"] != true {
		t.Fatalf("the control: %v", rep)
	}
	for _, l := range []string{appRegister(7, "ga#1"), `{"call":"app.revoke","app":7}`} {
		if rep := (&Server{}).Control([]byte(l)); rep["ok"] != false || rep["error"] != "unknown call" {
			t.Errorf("%s with no Apps: %v", l, rep)
		}
	}
}

// A proxy that restarts binds each app rootd lists, over its own stale socket; an app whose dir is not there is skipped,
// and the rest still bind. A Server with no Apps takes the same list.
func TestAppRebind(t *testing.T) {
	s, _ := appServer(t)
	p := appDir(t, s, 7)
	stale, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	appDir(t, s, 9)
	list := fmt.Sprintf(`{"ok":true,"tasks":[],"apps":[{"app":8,"uid":%[1]d,"owner":"ga#1"},{"app":7,"uid":%[1]d,"owner":"ga#1"},{"app":9,"uid":%[1]d,"owner":"gb#2"}]}`, os.Getuid())
	if err := s.Rebind([]byte(list)); err != nil {
		t.Fatal(err)
	}
	if len(s.Apps.socks) != 2 || s.Apps.socks[7].agent != "ga#1" || s.Apps.socks[9].agent != "gb#2" {
		t.Fatalf("bound %v, want apps 7 and 9", s.Apps.socks)
	}
	if err := (&Server{}).Rebind([]byte(list)); err != nil {
		t.Fatalf("with no Apps: %v", err)
	}
}

// appControlSeeds are FuzzAppControl's, held as a table until #745's pull request 2 makes it a target: to make it one,
// f.Add each of them, then f.Fuzz(func(t *testing.T, b []byte) { checkAppControl(t, b) }).
var appControlSeeds = []string{
	appRegister(7, "ga#1"), appRegister(8, "ga#1"), appRegister(1000, "ga#1"), appRegister(7, "ga#1\\u0000"), appRegister(7, strings.Repeat("a", 33)+"#1"),
	`{"call":"app.revoke","app":7}`, `{"call":"app.revoke","app":0}`, `{"call":"app.revoke","app":7,"task":"T1"}`, `{"call":"app.revoke","app":7e0}`,
	`{"call":"app.register","app":7,"uid":4294967303,"owner":"ga#1"}`, `{"call":"app.register","app":18446744073709551623,"uid":0,"owner":"ga#1"}`,
	`{"call":"APP.REGISTER","app":7}`, `{"call":"app.register","APP":7,"Uid":` + fmt.Sprint(os.Getuid()) + `,"oWNER":"ga#1"}`,
	`{"call":"app.register"}`, `{"call":"list"}`, `{"call":"revoke","task":"app-7"}`, `{"call":"app.register","app":7`, `[]`, `null`, "", "\x00",
}

// checkAppControl is one line on svc-proxy.sock, before and after a register of app 7: it answers JSON, and what it
// leaves bound is app 7 alone, for an owner in the grammar, and only while its socket is at its path.
func checkAppControl(t *testing.T, line []byte) {
	s, _ := appServer(t)
	p := appDir(t, s, 7)
	for range 2 {
		rep := s.Control(line)
		if _, err := json.Marshal(rep); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		_, err := os.Lstat(p)
		tk := s.Apps.socks[7]
		if (tk != nil) != (err == nil) || tk != nil && (tk.uid != uint32(os.Getuid()) || !ops.ValidOwner(tk.agent)) || len(s.Apps.socks) > 1 ||
			len(s.Apps.socks) == 1 && tk == nil {
			t.Fatalf("%q: bound %v, the socket: %v", line, s.Apps.socks, err)
		}
		s.Control([]byte(appRegister(7, "gb#2")))
	}
}

func TestAppControlFuzzSeeds(t *testing.T) {
	for _, l := range appControlSeeds {
		checkAppControl(t, []byte(l))
	}
}
