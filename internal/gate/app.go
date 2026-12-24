package gate

import (
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"agentbox/internal/ops"
)

// Apps is agentbox-proxy's sockets for apps (§2.1, #750): app.register binds app M's egress.sock in the dir rootd made
// for it, as register binds a task's socket, and app.revoke ends it. The socket serves only the app's own uid, under the
// Server's connection cap, and closes a connection that brings a descriptor, as a task's does.
type Apps struct {
	Dir string // /run/agentbox-apps (apprun.RunDir): the socket is Dir/<M>/egress/egress.sock
	// IDs is app m's uid and gid, 71000+M.
	IDs func(m int) (uid, gid uint32)
	// Conn serves one connection on app m's socket, and Busy answers one past the cap, as Server.Conn and Busy do on a
	// task's; owner is <agent>#<N>. Revoked runs once a revoke has closed the socket and every connection it accepted.
	Conn    func(m int, owner string, c net.Conn)
	Busy    func(m int, c net.Conn, limit int64)
	Revoked func(m int)

	mu    sync.Mutex // held for a whole register or revoke, so no two of them cross
	socks map[int]*task
}

func (a *Apps) sockPath(m int) string {
	return filepath.Join(a.Dir, strconv.Itoa(m), "egress", "egress.sock")
}

// registerApp binds app m's socket. An app that is registered already, as rootd's own restart registers it again, keeps
// a socket that is still the one at its path, with its open tunnels. Any other socket it has left is one whose revoke
// never came, since rootd makes the dir again only while the app is down: that one ends first.
func (s *Server) registerApp(m, uid int, owner string) error {
	a := s.Apps
	if m < 1 || m > ops.MaxApp || !ops.ValidOwner(owner) {
		return errors.New("bad app or owner")
	}
	want, gid := a.IDs(m)
	if int64(uid) != int64(want) {
		return errors.New("not the app's uid")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.socks[m]; t != nil {
		if fi, err := os.Lstat(t.path); err == nil && os.SameFile(fi, t.sock) && t.agent == owner {
			return nil
		}
		a.end(t)
	}
	t := &task{app: m, id: "app-" + strconv.Itoa(m), agent: owner, uid: want, path: a.sockPath(m), conns: map[net.Conn]bool{}}
	if err := t.bind(gid, t.id); err != nil {
		return err
	}
	t.sock, _ = os.Lstat(t.path)
	if a.socks == nil {
		a.socks = map[int]*task{}
	}
	a.socks[m] = t
	go s.accept(t)
	log.Printf("%s of %s registered: %s", t, owner, t.path)
	return nil
}

// revoke ends app m's socket. false: it had none.
func (a *Apps) revoke(m int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.socks[m]
	if t != nil {
		a.end(t)
	}
	return t != nil
}

// end is a revoke of t, under a.mu.
func (a *Apps) end(t *task) {
	delete(a.socks, t.app)
	t.end()
	if a.Revoked != nil {
		a.Revoked(t.app)
	}
	log.Printf("%s revoked", t)
}
