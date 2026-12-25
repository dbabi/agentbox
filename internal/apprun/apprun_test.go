package apprun

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/taskenv"
)

var update = flag.Bool("update", false, "rewrite testdata/*.golden with the units Files writes now")

var testApp = accounts.App{M: 3, Owner: "ba", OwnerN: 2, Name: "web", State: "running"}

func testSpec(running bool) Spec {
	argv, _ := Argv([]string{"/app/run"}, []string{"--listen", "8000"})
	return Spec{App: testApp, Image: strings.Repeat("ab", 32), Port: 8000, Argv: argv, Running: running}
}

// The pod and container units, pinned: the pod's keep-id, Network=none, ipc and uts only and its infra's seccomp; the
// app container's digest, Pull=never, own Network=none, uid, no capabilities, no new privileges, seccomp, read-only
// root with /tmp alone writable, 512 pids, no health check, /srv/<app>, log path and app-exec; the shim's root, the
// app's network namespace, the uid, in/ and app-shim. [Install] only while the row says running. An app with an egress
// list has, beside these, its proxy env and app-exec's wait, and the shim's egress/, read-only, and relay (#750).
func TestFiles(t *testing.T) {
	egress := testSpec(true)
	egress.App.Egress = []string{"api.example.com:443"}
	plain := map[string]string{}
	for _, c := range []struct {
		name string // of the goldens; "" has app-3's, and stopped has none
		s    Spec
	}{{"", testSpec(true)}, {"stopped", testSpec(false)}, {".egress", egress}} {
		fs, err := Files(c.s)
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 3 {
			t.Fatalf("%d files", len(fs))
		}
		for name, text := range fs {
			if strings.Contains(text, "[Install]") != (c.s.Running && name == "app-3.pod") {
				t.Errorf("%q: %s has [Install]: %v", c.name, name, strings.Contains(text, "[Install]"))
			}
			if c.name == "" {
				plain[name] = text
			}
			if c.name == "stopped" || text == plain[name] && c.name != "" {
				continue
			}
			p := filepath.Join("testdata", name+c.name+".golden")
			if *update {
				if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if want, err := os.ReadFile(p); err != nil || string(want) != text {
				t.Errorf("%s differs from %s (go test ./internal/apprun -update):\n%s", name, p, text)
			}
		}
		if c.name == ".egress" && (fs["app-3.pod"] != plain["app-3.pod"] || fs["app-3-app.container"] == plain["app-3-app.container"] ||
			fs["app-3-shim.container"] == plain["app-3-shim.container"]) {
			t.Error("an egress list changes the two containers and not the pod")
		}
	}
	if taskenv.ProxyURL != "http://"+AppEgress.Listen {
		t.Errorf("the app's HTTPS_PROXY %s is not the shim's listener %s", taskenv.ProxyURL, AppEgress.Listen)
	}
}

// A value outside its kind never reaches a unit: Files refuses the Spec.
func TestFilesRefuse(t *testing.T) {
	for name, f := range map[string]func(*Spec){
		"m 0":            func(s *Spec) { s.App.M = 0 },
		"m 1000":         func(s *Spec) { s.App.M = 1000 },
		"name":           func(s *Spec) { s.App.Name = "Web" },
		"name newline":   func(s *Spec) { s.App.Name = "web\nExecStartPre=/bin/sh" },
		"image tag":      func(s *Spec) { s.Image = "localhost/web:latest" },
		"image short":    func(s *Spec) { s.Image = "abcd" },
		"port 8080":      func(s *Spec) { s.Port = 8080 },
		"port low":       func(s *Spec) { s.Port = 80 },
		"argv not b64":   func(s *Spec) { s.Argv = "/app/run --x" },
		"argv specifier": func(s *Spec) { s.Argv = "%h" },
		"argv empty":     func(s *Spec) { s.Argv = "" },
	} {
		s := testSpec(true)
		f(&s)
		if _, err := Files(s); err == nil {
			t.Errorf("%s: Files took it", name)
		}
	}
}

// Argv is podman's makeCommand for an image with no override: the entrypoint but a lone "", then the command.
func TestArgv(t *testing.T) {
	for _, c := range []struct {
		ep, cmd, want []string
	}{
		{nil, []string{"/app/run"}, []string{"/app/run"}},
		{[]string{"/bin/sh", "-c"}, []string{"exec x"}, []string{"/bin/sh", "-c", "exec x"}},
		{[]string{""}, []string{"run", "a b"}, []string{"run", "a b"}},
		{[]string{"/e"}, nil, []string{"/e"}},
		{[]string{"/e", ""}, []string{"%h $HOME"}, []string{"/e", "", "%h $HOME"}},
	} {
		s, err := Argv(c.ep, c.cmd)
		if err != nil {
			t.Fatalf("%q %q: %v", c.ep, c.cmd, err)
		}
		if strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") != "" {
			t.Errorf("%q: %q holds a byte outside base64's", c.cmd, s)
		}
		got, err := DecodeArgv(s)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%q %q: %q %v, want %q", c.ep, c.cmd, got, err, c.want)
		}
	}
	for name, c := range map[string][2][]string{
		"none":          {nil, nil},
		"empty ep only": {{""}, nil},
		"empty first":   {nil, {"", "x"}},
		"nul":           {{"/bin/x\x00y"}, nil},
		"too big":       {{strings.Repeat("a", MaxArgv)}, nil},
	} {
		if _, err := Argv(c[0], c[1]); err == nil {
			t.Errorf("%s: Argv took it", name)
		}
	}
}

// app-exec: a failed check is 78 and runs nothing; READY goes out before the exec, which gets the PATH lookup and
// the environment with no NOTIFY_SOCKET.
func TestExec(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "run"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("NOTIFY_SOCKET", "/run/notify/notify.sock")
	argv, _ := Argv(nil, []string{"run", "a b"})
	ok := func() error { return nil }
	var steps []string
	execve := func(p string, a, env []string) error {
		steps = append(steps, "exec "+p+" "+strings.Join(a, ","))
		if slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "NOTIFY_SOCKET=") }) {
			t.Error("NOTIFY_SOCKET reached the app")
		}
		return errors.New("stub")
	}
	ready := func() error { steps = append(steps, "ready"); return nil }
	if got := Exec(argv, "", func() error { return errors.New("boundary: links") }, ready, execve); got != ExitBoundary || len(steps) > 0 {
		t.Fatalf("a failed check: exit %d, steps %q", got, steps)
	}
	if got := Exec(argv, "", ok, ready, execve); got != 127 || !slices.Equal(steps, []string{"ready", "exec " + filepath.Join(bin, "run") + " run,a b"}) {
		t.Fatalf("exit %d, steps %q", got, steps)
	}
	steps = nil
	for name, arg := range map[string]string{"bad base64": "!!", "not found": mustArgv(t, "nothere")} {
		if got := Exec(arg, "", ok, ready, execve); got != 127 || len(steps) > 0 {
			t.Errorf("%s: exit %d, steps %q", name, got, steps)
		}
	}
	if got := Exec(argv, "", ok, func() error { return errors.New("no socket") }, execve); got != 127 || len(steps) > 0 {
		t.Errorf("READY failed: exit %d, steps %q", got, steps)
	}
}

// With egress, the command starts only once the shim, which starts after READY, listens: the app's first request finds
// its proxy. An egress listener that never comes keeps no app from running.
func TestExecEgress(t *testing.T) {
	addr := freeAddr(t)
	t.Setenv("PATH", "/bin:/usr/bin")
	argv := mustArgv(t, "true")
	ok := func() error { return nil }
	var readied atomic.Bool
	ready := func() error {
		readied.Store(true)
		go func() {
			time.Sleep(200 * time.Millisecond)
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				t.Error(err)
				return
			}
			t.Cleanup(func() { ln.Close() })
		}()
		return nil
	}
	ran := false
	execve := func(string, []string, []string) error {
		ran = true
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		if !readied.Load() || err != nil {
			t.Errorf("the command ran with READY sent %v, and its proxy answered: %v", readied.Load(), err)
		}
		return nil
	}
	if Exec(argv, addr, ok, ready, execve); !ran {
		t.Fatal("the command did not run")
	}
	wait := egressWait
	egressWait = 100 * time.Millisecond
	t.Cleanup(func() { egressWait = wait })
	ran = false
	if Exec(argv, freeAddr(t), ok, ok, func(string, []string, []string) error { ran = true; return nil }); !ran {
		t.Error("with no listener the command did not run")
	}
}

// freeAddr is a loopback address with nothing on it. Its port is below those that Linux and macOS give to a program
// that asks for any free one, so no other test's socket takes it before this test's listener does.
func freeAddr(t *testing.T) string {
	t.Helper()
	for range 100 {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(10000))
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			return addr
		}
	}
	t.Fatal("no free port from 20000 to 29999")
	return ""
}

func mustArgv(t *testing.T, cmd ...string) string {
	s, err := Argv(nil, cmd)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// app-shim: a failed check is 78 with no socket; else in.sock is 0660, READY follows the bind, and each connection
// relays both ways to the app's port, half-closes included; past MaxConns a connection waits until one ends.
func TestShim(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "shim") // a socket path must fit sun_path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if got := Shim(dir, 1, Egress{}, func() error { return errors.New("boundary: routes") }, nil); got != ExitBoundary {
		t.Fatalf("a failed check: exit %d", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, SockName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed check left %v", err)
	}
	app, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	hold := make(chan struct{})
	var taken atomic.Int32 // the connections the app took
	go func() {            // the app: echoes each connection, upper-cased, until its client half-closes, then writes "end"
		for {
			c, err := app.Accept()
			if err != nil {
				return
			}
			taken.Add(1)
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				if string(b) == "hold" {
					<-hold
				}
				c.Write([]byte(strings.ToUpper(string(b)) + " end"))
			}()
		}
	}()
	port := app.Addr().(*net.TCPAddr).Port
	readied := make(chan struct{})
	os.WriteFile(filepath.Join(dir, SockName), nil, 0o644) // a stale file is replaced
	go Shim(dir, port, Egress{}, func() error { return nil }, func() error { close(readied); return nil })
	select {
	case <-readied:
	case <-time.After(5 * time.Second):
		t.Fatal("no READY")
	}
	sock := filepath.Join(dir, SockName)
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o660 {
		t.Fatalf("in.sock: %v %v", fi.Mode(), err)
	}
	call := func(msg string) (string, error) {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.Write([]byte(msg))
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		return string(b), err
	}
	if got, err := call("hello"); got != "HELLO end" || err != nil {
		t.Fatalf("relay: %q %v", got, err)
	}
	var held []*net.UnixConn
	for i := 0; i < MaxConns+1; i++ {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("hold"))
		c.CloseWrite()
		held = append(held, c)
	}
	for end := time.Now().Add(5 * time.Second); taken.Load() < 1+MaxConns && time.Now().Before(end); { // hello's, then these
		time.Sleep(time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // time for the shim to dial the app for one more, which it must not
	if n := taken.Load() - 1; n != MaxConns {
		t.Errorf("the app has %d connections at once, want %d", n, MaxConns)
	}
	close(hold)
	for _, c := range held {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if b, _ := io.ReadAll(c); string(b) != "HOLD end" {
			t.Errorf("a held connection got %q", b)
		}
		c.Close()
	}
}

// app-shim with egress (#750): its listener is there at READY, not after a failed check, and each connection relays to
// the socket agentbox-proxy binds, half-closes included. A proxy that restarts, so its socket is gone for a moment, is
// waited for. The shim has room past the proxy's own cap, so the proxy's refusal is what the app reads.
func TestShimEgress(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "shim")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	out := Egress{Listen: freeAddr(t), Sock: filepath.Join(dir, "egress.sock")}
	if got := Shim(dir, 1, out, func() error { return errors.New("boundary: routes") }, nil); got != ExitBoundary {
		t.Fatalf("a failed check: exit %d", got)
	}
	if c, err := net.Dial("tcp", out.Listen); err == nil {
		c.Close()
		t.Fatal("a failed check left the egress listener")
	}
	readied := make(chan struct{})
	go Shim(dir, 1, out, func() error { return nil }, func() error { close(readied); return nil })
	select {
	case <-readied:
	case <-time.After(5 * time.Second):
		t.Fatal("no READY")
	}
	hold := make(chan struct{})
	var taken atomic.Int32
	proxy := func() *net.UnixListener { // answers each connection once its client half-closes
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: out.Sock, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				taken.Add(1)
				go func() {
					defer c.Close()
					b, _ := io.ReadAll(c)
					if string(b) == "hold" {
						<-hold
					}
					c.Write([]byte("proxy got " + string(b)))
				}()
			}
		}()
		return ln
	}
	send := func(msg string) net.Conn {
		c, err := net.Dial("tcp", out.Listen)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(msg))
		c.(*net.TCPConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	read := func(c net.Conn) string {
		defer c.Close()
		b, err := io.ReadAll(c)
		if err != nil {
			return err.Error()
		}
		return string(b)
	}
	first := send("one") // before the proxy has the socket
	time.Sleep(300 * time.Millisecond)
	ln := proxy()
	if got := read(first); got != "proxy got one" {
		t.Errorf("a connection made while the proxy was away: %q", got)
	}
	ln.Close() // a proxy that ends takes its socket with it, and the next one binds it again
	second := send("two")
	time.Sleep(300 * time.Millisecond)
	ln = proxy()
	defer ln.Close()
	if got := read(second); got != "proxy got two" {
		t.Errorf("a connection made while the proxy restarted: %q", got)
	}
	taken.Store(0)
	var held []net.Conn
	for range MaxConns + 1 {
		held = append(held, send("hold"))
	}
	for end := time.Now().Add(5 * time.Second); taken.Load() < MaxConns+1 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if n := taken.Load(); n != MaxConns+1 {
		t.Errorf("%d of %d connections reach the proxy", n, MaxConns+1)
	}
	close(hold)
	for _, c := range held {
		if got := read(c); got != "proxy got hold" {
			t.Errorf("a held connection got %q", got)
		}
	}
}

// The judge: only lo in netlink and in /sys/class/net, no default route, ENETUNREACH from both probes; each other
// fact fails it, by name.
func TestJudge(t *testing.T) {
	good := func() Facts {
		return Facts{Links: []string{"lo"}, SysNet: []string{"lo"},
			Dials: map[string]error{Probes[0]: syscall.ENETUNREACH, Probes[1]: syscall.ENETUNREACH}}
	}
	if err := good().Judge(); err != nil {
		t.Fatal(err)
	}
	// IPv6 off (ipv6.disable=1): no AF_INET6, which is no way out, as for the task probe (#183)
	f := good()
	f.Dials[Probes[1]] = syscall.EAFNOSUPPORT
	if err := f.Judge(); err != nil {
		t.Errorf("IPv6 off: %v", err)
	}
	// the shim's: the namespace it joined has the host's /sys bound in, so only netlink's links count
	f = good()
	f.Joined, f.SysNet = true, nil
	if err := f.Judge(); err != nil {
		t.Errorf("the shim's, with no sysfs read: %v", err)
	}
	f.Links = []string{"eth0", "lo"}
	if err := f.Judge(); err == nil || !strings.Contains(err.Error(), "links") {
		t.Errorf("the shim's, with a second link: %v", err)
	}
	for name, c := range map[string]struct {
		f    func(*Facts)
		want string
	}{
		"a second link":      {func(f *Facts) { f.Links = []string{"eth0", "lo"} }, "links"},
		"no links":           {func(f *Facts) { f.Links = nil }, "links"},
		"the host's sysfs":   {func(f *Facts) { f.SysNet = []string{"enp0s1", "lo"} }, "/sys/class/net"},
		"a default route":    {func(f *Facts) { f.Routes = 1 }, "default routes"},
		"v4 reaches":         {func(f *Facts) { f.Dials[Probes[0]] = nil }, Probes[0]},
		"v6 other errno":     {func(f *Facts) { f.Dials[Probes[1]] = syscall.EACCES }, Probes[1]},
		"v4 no AF_INET":      {func(f *Facts) { f.Dials[Probes[0]] = syscall.EAFNOSUPPORT }, Probes[0]},
		"v6 not probed":      {func(f *Facts) { delete(f.Dials, Probes[1]) }, "not probed"},
		"a read that failed": {func(f *Facts) { f.Err = errors.New("netlink links: EPERM") }, "EPERM"},
	} {
		f := good()
		c.f(&f)
		if err := f.Judge(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.want)
		}
	}
}

// /sys/class/net's devices count as the task probe counts them (#223): bonding's class file is no device, and a
// fallback tunnel counts only while it is up; any other device counts, down or not, as does a tunnel whose flags
// can't be read. counted keeps the order, and netlink's links go through it too.
func TestSysNet(t *testing.T) {
	d := t.TempDir()
	net := filepath.Join(d, "class", "net")
	if err := os.MkdirAll(net, 0o755); err != nil {
		t.Fatal(err)
	}
	for dev, flags := range map[string]string{"lo": "0x9", "eth0": "0x1002", "sit0": "0x80", "tunl0": "0x81", "gre0": "", "ip6tnl0": "junk"} {
		dir := filepath.Join(d, "devices", dev)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if flags != "" {
			if err := os.WriteFile(filepath.Join(dir, "flags"), []byte(flags+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(dir, filepath.Join(net, dev)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(net, "bonding_masters"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := sysNet(net)
	if want := []string{"eth0", "gre0", "ip6tnl0", "lo", "tunl0"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("devices %q (%v), want %q", got, err, want)
	}
	if _, err := sysNet(filepath.Join(d, "nosuch")); err == nil {
		t.Error("a sysfs that can't be read: no error")
	}
	down := func(string) bool { return false }
	if got := counted([]string{"tunl0", "lo", "sit0", "veth1"}, down); !slices.Equal(got, []string{"lo", "veth1"}) {
		t.Errorf("down links: %q", got)
	}
}

// Read on this host: every read works, and the verdict is the one its links call for. In a namespace with only lo
// (podman run --network=none), the check passes; on a host with a link out, it fails.
func TestReadHere(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("netlink is Linux's")
	}
	f := Read(true)
	if f.Err != nil {
		t.Fatal(f.Err)
	}
	if j := Read(false); j.Err != nil || !j.Joined || j.SysNet != nil || !slices.Equal(j.Links, f.Links) {
		t.Errorf("the shim's read: %+v", j)
	}
	if err := f.Judge(); (err == nil) != slices.Equal(f.Links, []string{"lo"}) {
		t.Fatalf("links %q, sysfs %q, %d default routes, dials %v: %v", f.Links, f.SysNet, f.Routes, f.Dials, err)
	}
}

// EnsureShimRoot makes every mount point once, keeps them on a second run, and refuses an entry of the other type.
func TestEnsureShimRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "apps", "shim-root")
	for i := 0; i < 2; i++ {
		if err := EnsureShimRoot(root); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range ShimRootEntries {
		fi, err := os.Lstat(filepath.Join(root, e))
		if err != nil || fi.IsDir() != strings.HasSuffix(e, "/") || fi.Mode().Perm() != map[bool]os.FileMode{true: 0o755, false: 0o644}[fi.IsDir()] {
			t.Errorf("%s: %v %v", e, fi.Mode(), err)
		}
	}
	if fi, _ := os.Stat(filepath.Dir(root)); fi.Mode().Perm() != 0o711 {
		t.Errorf("control/apps is %v", fi.Mode())
	}
	os.Remove(filepath.Join(root, "agentbox"))
	os.Symlink("/etc/shadow", filepath.Join(root, "agentbox"))
	if err := EnsureShimRoot(root); err == nil {
		t.Error("a link at a mount point passed")
	}
}

// The unit names and paths a reader of the files needs: rootd, the gates and the ingress unit use these.
func TestNames(t *testing.T) {
	if got := strings.Join(Units(testApp), " "); got != "app-3-pod.service app-3-app.service app-3-shim.service" {
		t.Error(got)
	}
	if InDir(testApp) != "/run/agentbox-apps/3/in" || EgressDir(testApp) != "/run/agentbox-apps/3/egress" || testApp.IngressPort() != 45003 ||
		QuadletDir(testApp) != "/var/lib/agentbox/control/xdg/app-3/config/containers/systemd" || LogPath(testApp) != "/var/lib/agentbox/data/images/app-3/logs/app.log" {
		t.Error(InDir(testApp), EgressDir(testApp), testApp.IngressPort(), QuadletDir(testApp), LogPath(testApp))
	}
}

// agentbox-ingress@.service, pinned line by line but for its comments (§2.1): socket-proxyd -c 64 to the instance's
// in.sock, as agentbox-ingress, with no network, AF_UNIX only, a read-only system, no new privileges, no capabilities,
// and /run/agentbox-apps a tmpfs that holds only the instance's in/, if it is there: a stopped app has none, and its
// instance must not fail. No other path is writable, no other app's dir is bound, only its socket starts it, and no
// start limit leaves it or its socket failed.
func TestIngressUnit(t *testing.T) {
	b, err := os.ReadFile("../../systemd/agentbox-ingress@.service")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			got = append(got, l)
		}
	}
	const want = `[Unit]
Description=agentbox app %i ingress
Requires=agentbox-ingress@%i.socket
After=agentbox-ingress@%i.socket
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd -c 64 /run/agentbox-apps/%i/in/in.sock
User=agentbox-ingress
Group=agentbox-ingress
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ProtectSystem=strict
ProtectHome=yes
TemporaryFileSystem=/run/agentbox-apps
BindReadOnlyPaths=-/run/agentbox-apps/%i/in
TemporaryFileSystem=/var/lib/agentbox:ro /srv:ro
PrivateTmp=disconnected
PrivateDevices=yes
PrivateIPC=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
SystemCallFilter=@system-service
SystemCallFilter=~@aio
SystemCallArchitectures=native
UMask=0077
MemoryMax=64M
TasksMax=16`
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("the unit differs from the pinned one:\n%s", g)
	}
}
