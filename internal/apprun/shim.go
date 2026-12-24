package apprun

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/broker"
)

const (
	// SockName is the socket the shim binds in its dir, /run/agentbox-apps/<M>/in on the host (§2.1).
	SockName = "in.sock"
	// MaxConns is how many connections the shim relays at once, as systemd-socket-proxyd -c in front of it does; one
	// more waits for a slot.
	MaxConns = 64
	// maxEgress is how many it relays out at once: agentbox-proxy serves 64 of an app's, and the rest are there for its
	// CAP_REACHED{connections} to reach the app.
	maxEgress = 2 * MaxConns
	dialWait  = 5 * time.Second
)

// Egress is an app's way out in its pod (§2.1, #750): the shim relays each connection on Listen, the app's HTTPS_PROXY,
// to Sock, the socket agentbox-proxy binds in the app's egress/. An app whose manifest lists no host has the zero value.
type Egress struct{ Listen, Sock string }

// AppEgress is every app's Egress that has one.
var AppEgress = Egress{Listen: "127.0.0.1:8080", Sock: "/egress/egress.sock"}

// Shim is app-shim (§2.1), in the app container's network namespace: the boundary check, then in.sock in dir with
// umask 0117, so the socket is 0660 with the group of the setgid dir rootd made, agentbox-ingress, and out's listener
// if it has one; then READY, then each connection relayed: from in.sock to 127.0.0.1:port, the app's own port, at most
// MaxConns at once, and from out.Listen to out.Sock. A failed check returns ExitBoundary before either exists.
func Shim(dir string, port int, out Egress, check func() error, ready func() error) int {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-shim:", err)
		return ExitBoundary
	}
	in, err := listen(filepath.Join(dir, SockName))
	var eg net.Listener
	if err == nil && out != (Egress{}) {
		eg, err = net.Listen("tcp", out.Listen)
	}
	if err == nil {
		err = ready()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-shim:", err)
		return 1
	}
	ended := make(chan error, 2)
	if eg != nil {
		go func() { ended <- relay(eg, maxEgress, func() (net.Conn, error) { return dialProxy(out.Sock) }) }()
	}
	go func() {
		ended <- relay(in, MaxConns, func() (net.Conn, error) {
			return net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), dialWait)
		})
	}()
	fmt.Fprintln(os.Stderr, "agentbox app-shim:", <-ended)
	return 1
}

// listen binds p, a stale socket of an earlier shim removed first, with umask 0117.
func listen(p string) (*net.UnixListener, error) {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	old := syscall.Umask(0o117)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	syscall.Umask(old)
	return ln, err
}

// dialProxy connects to agentbox-proxy's socket for the app. A proxy that restarts binds it again, so one that is
// missing or refuses is tried again for dialWait, as a task's forwarder does.
func dialProxy(sock string) (net.Conn, error) {
	for end := time.Now().Add(dialWait); ; time.Sleep(100 * time.Millisecond) {
		c, err := net.Dial("unix", sock)
		if err == nil || !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) || time.Now().After(end) {
			return c, err
		}
	}
}

// conn is a TCP or a unix stream connection.
type conn interface {
	net.Conn
	CloseWrite() error
}

// relay serves ln until it fails for good, at most max connections at once: each goes to one that dial makes, both
// ways, with each side's half-close passed on.
func relay(ln net.Listener, max int, dial func() (net.Conn, error)) error {
	slots := make(chan struct{}, max)
	for {
		// before the accept: socket-proxyd counts a connection gone before its slot here is free, so one more waits in
		// the backlog, never closed while proxyd has room
		slots <- struct{}{}
		c, err := broker.AcceptRetry(ln, "app-shim") // a full fd table backs off, never ends the listener (§2.1)
		if err != nil {
			return err
		}
		go func() {
			defer func() { <-slots }()
			pipe(c.(conn), dial)
		}()
	}
}

// pipe relays c to a new connection until both directions end.
func pipe(c conn, dial func() (net.Conn, error)) {
	defer c.Close()
	nc, err := dial()
	if err != nil {
		return
	}
	u := nc.(conn)
	defer u.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		io.Copy(u, c)
		u.CloseWrite()
	}()
	io.Copy(c, u)
	c.CloseWrite()
	wg.Wait()
}
