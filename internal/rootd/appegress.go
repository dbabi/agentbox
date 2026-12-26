package rootd

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"strconv"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/task"
)

// An app's egress (ARCHITECTURE.md §2.1, §5.3, #750). An app whose signed manifest lists hosts reaches those and no
// other, through the socket agentbox-proxy binds in its run dir. Each start writes the app's list
// (control/egress/app-<M>.list), makes the dir and sends the proxy app.register (egressOn); every move out of running
// takes the list away and sends app.revoke first (egressOff). The list is what says an app may go out: rootd resolves
// nothing for an app without one, and a proxy that starts binds the sockets of those that have one (liveEgress). An app
// with an empty list has no dir, no socket and no list file.

// egressDir is app a's egress/ in its run dir, where the proxy binds egress.sock.
func (s *server) egressDir(a accounts.App) string {
	return filepath.Join(s.appRun(), strconv.Itoa(a.M), "egress")
}

// egressReady makes app a's egress dir in the run dir appDirs made, the proxy's with the app's group, 2750, then writes
// its list from its row, or takes the list away when the row has none. A dir already there as made stays, as in/ does:
// a pod that runs has its shim's bind mount on it.
func (s *server) egressReady(a accounts.App) error {
	if len(a.Egress) == 0 {
		return resolve.RemoveAppList(s.cfg.EgressDir, a.M)
	}
	owner := task.SvcUser["proxy"]
	uid, ok := lookupUID(owner)
	if !ok {
		return fmt.Errorf("no user %s", owner)
	}
	if d := s.egressDir(a); !dirAs(d, uid, 0o750|fs.ModeSetgid) {
		if err := rmtree.Remove(d); err != nil {
			return err
		}
		if err := s.makeDir(d, owner, uint32(a.UID())); err != nil {
			return err
		}
	}
	return resolve.WriteAppList(s.cfg.EgressDir, a.M, a.Egress)
}

// egressOn is app a's egress before its pod starts: egressReady, then app.register. An app that is registered keeps its
// socket and its open tunnels. A register that fails doesn't fail the start: the app keeps its ingress, and the proxy
// binds the socket when it next starts.
func (s *server) egressOn(a accounts.App) error {
	if err := s.egressReady(a); err != nil || len(a.Egress) == 0 {
		return err
	}
	rep, err := s.proxyCall(map[string]any{"call": "app.register", "app": a.M, "uid": a.UID(), "owner": egressOwner(a)})
	if err == nil && rep["ok"] != true {
		err = fmt.Errorf("refused: %v", rep["error"])
	}
	if err != nil {
		log.Printf("%s: app.register: %v; it runs with no egress until the proxy starts again", a.User(), err)
	}
	return nil
}

// egressOff is the revoke of app a's egress (§2.1 Revocation), before the app moves out of running or its pod stops: the
// list first, so rootd resolves nothing for the app from then on whatever becomes of the call, then app.revoke, which
// unlinks the socket and closes every connection it took. An app with no egress makes no call.
func (s *server) egressOff(a accounts.App) {
	if len(a.Egress) == 0 && !resolve.HasAppList(s.cfg.EgressDir, a.M) {
		return
	}
	if err := resolve.RemoveAppList(s.cfg.EgressDir, a.M); err != nil {
		log.Printf("%s: its egress list: %v", a.User(), err)
	}
	if _, err := s.proxyCall(map[string]any{"call": "app.revoke", "app": a.M}); err != nil && !errors.Is(err, ErrNoSvc) {
		log.Printf("%s: app.revoke: %v", a.User(), err)
	}
}

// proxyCall is one call on svc-proxy.sock, bounded as an attach session's are.
func (s *server) proxyCall(req map[string]any) (map[string]any, error) {
	if s.tasks == nil || s.tasks.cfg.Svc == nil {
		return nil, ErrNoSvc
	}
	return s.tasks.sessionSvc("proxy", req)
}

// egressOwner is app a's owner as its CONNECT records name it, <agent>#<N>.
func egressOwner(a accounts.App) string { return a.Owner + "#" + strconv.Itoa(a.OwnerN) }

// liveEgress is task.list_live's apps for the proxy (§2.1): each live app with a list, for a proxy that starts to bind
// its socket again.
func (s *server) liveEgress() ([]map[string]any, error) {
	apps, err := accounts.ListApps(s.reader())
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, a := range apps {
		if a.Live() && len(a.Egress) > 0 && resolve.HasAppList(s.cfg.EgressDir, a.M) {
			out = append(out, map[string]any{"app": a.M, "uid": a.UID(), "owner": egressOwner(a)})
		}
	}
	return out, nil
}
