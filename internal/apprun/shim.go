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
	dialWait = 5 * time.Second
)

// Shim is app-shim (§2.1), in the app container's network namespace: the boundary check, then in.sock in dir with
// umask 0117, so the socket is 0660 with the group of the setgid dir rootd made, agentbox-ingress; then READY, then
// each connection relayed to 127.0.0.1:port, the app's own port, at most MaxConns at once. A failed check returns
// ExitBoundary before the socket exists.
func Shim(dir string, port int, check func() error, ready func() error) int {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-shim:", err)
		return ExitBoundary
	}
	ln, err := listen(filepath.Join(dir, SockName))
	if err == nil {
		err = ready()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentbox app-shim:", err)
		return 1
	}
	err = relay(ln, "127.0.0.1:"+strconv.Itoa(port))
	fmt.Fprintln(os.Stderr, "agentbox app-shim:", err)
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

// relay serves ln until it fails for good: each connection goes to addr, both ways, with each side's half-close passed on.
func relay(ln *net.UnixListener, addr string) error {
	slots := make(chan struct{}, MaxConns)
	for {
		// before the accept: socket-proxyd counts a connection gone before its slot here is free, so one more waits in
		// the backlog, never closed while proxyd has room
		slots <- struct{}{}
		nc, err := broker.AcceptRetry(ln, "app-shim") // a full fd table backs off, never ends the listener (§2.1)
		if err != nil {
			return err
		}
		c := nc.(*net.UnixConn)
		go func() {
			defer func() { <-slots }()
			pipe(c, addr)
		}()
	}
}

// pipe relays c to a new TCP connection to addr until both directions end.
func pipe(c *net.UnixConn, addr string) {
	defer c.Close()
	u, err := net.DialTimeout("tcp", addr, dialWait)
	if err != nil {
		return
	}
	t := u.(*net.TCPConn)
	defer t.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		io.Copy(t, c)
		t.CloseWrite()
	}()
	io.Copy(c, t)
	c.CloseWrite()
	wg.Wait()
}
