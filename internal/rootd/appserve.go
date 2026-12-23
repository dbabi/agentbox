package rootd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// App exposure (ARCHITECTURE.md §4.1, §5.3, §5.4, #749): an app whose signed exposure is tailnet is served on the box's
// tailnet name at port 10000+M, and one whose exposure is service as the Tailscale Service svc:<agent>-<app>; neither
// ever on :443 of the box's name, which is approvald's. rootd alone writes both, from the app's M and checked names,
// and records each entry in app_serve first, so the serve check (serve.go) takes exactly those and a restart finds
// each one. The entries follow the exposure the app's row records, whether the app runs or not.

// appServeSchema is rootd.db's app_serve table: a row for each entry rootd may have written, by its app's M and its
// owner's N. A removal sets removed_at once and keeps the row: a tailnet's grants follow a Service's name, and the last
// row of a name says which agent had it (serviceReused). A row with no removed_at is live: at most one of each kind for
// an app, and one for a Service name.
const appServeSchema = `
CREATE TABLE IF NOT EXISTS app_serve(m INTEGER NOT NULL CHECK(m BETWEEN 1 AND 999), owner_n INTEGER NOT NULL CHECK(owner_n BETWEEN 1 AND 999),
  kind TEXT NOT NULL CHECK(kind IN ('tailnet','service')),
  service TEXT CHECK((kind = 'service') = (service IS NOT NULL) AND (service IS NULL OR service GLOB 'svc:[a-z]*-[a-z]*')),
  created_at INTEGER NOT NULL, removed_at INTEGER) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS app_serve_live ON app_serve(m, kind) WHERE removed_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS app_serve_name ON app_serve(service) WHERE removed_at IS NULL;
CREATE TRIGGER IF NOT EXISTS app_serve_never_deleted BEFORE DELETE ON app_serve BEGIN SELECT RAISE(ABORT, 'app_serve rows are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS app_serve_kept BEFORE UPDATE ON app_serve
  WHEN NEW.m IS NOT OLD.m OR NEW.owner_n IS NOT OLD.owner_n OR NEW.kind IS NOT OLD.kind OR NEW.service IS NOT OLD.service
    OR NEW.created_at IS NOT OLD.created_at OR OLD.removed_at IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'an app_serve row changes once, to removed'); END;
`

// serveEntry is app m's entry in the Tailscale serve config, of one kind: tailnet, or service with its Service's name.
type serveEntry struct {
	m             int
	kind, service string
}

// serviceName is the Tailscale Service of owner's app. An agent's name has at most 29 characters, and an app's 32 with no
// hyphen, so the two joined are one DNS label, which splits one way.
func serviceName(owner, app string) string { return "svc:" + owner + "-" + app }

// entryOf is app a's entry of kind, from its M and its owner's and its own name, each checked.
func entryOf(a accounts.App, kind string) (serveEntry, error) {
	switch {
	case a.M < 1 || a.M > ops.MaxApp:
	case kind == "tailnet":
		return serveEntry{m: a.M, kind: kind}, nil
	case kind == "service" && accounts.ValidName(a.Owner) && accounts.ValidApp(a.Name):
		return serveEntry{m: a.M, kind: kind, service: serviceName(a.Owner, a.Name)}, nil
	}
	return serveEntry{}, fmt.Errorf("no serve entry of kind %q for app %d, %q of agent %q", kind, a.M, a.Name, a.Owner)
}

// port is the entry's HTTPS port: 10000+M on the box's name, 443 on a Service's own.
func (e serveEntry) port() string {
	if e.kind == "service" {
		return "443"
	}
	return strconv.Itoa(10000 + e.m)
}

// host is the name the entry is served on, on the box named box: a Service has its own name in the box's tailnet.
func (e serveEntry) host(box string) string {
	if e.kind != "service" {
		return box
	}
	_, tailnet, _ := strings.Cut(box, ".")
	return strings.TrimPrefix(e.service, "svc:") + "." + tailnet
}

// target is the app's ingress port, which only PID 1 binds.
func (e serveEntry) target() string {
	return "http://127.0.0.1:" + strconv.Itoa(accounts.App{M: e.m}.IngressPort())
}

// on is the tailscale argv that writes the entry. This and off are the only argv rootd runs for an app: no Funnel, path,
// TCP or TLS-terminated shape.
func (e serveEntry) on() []string {
	argv := []string{"serve", "--bg", "--yes"}
	if e.kind == "service" {
		argv = append(argv, "--service="+e.service)
	}
	return append(argv, "--https="+e.port(), e.target())
}

// off is the tailscale argv that removes what r holds of the entry, nil when it holds nothing. tailscale serve reset
// empties the config but leaves a Service advertised, which clear passes over and drain ends.
func (e serveEntry) off(r tsRead) []string {
	there, _ := e.in(r.serve, "")
	switch {
	case there && e.kind == "service":
		return []string{"serve", "clear", e.service}
	case there:
		return []string{"serve", "--yes", "--https=" + e.port(), "off"}
	case e.kind == "service" && slices.Contains(r.prefs.AdvertiseServices, e.service):
		return []string{"serve", "drain", e.service}
	}
	return nil
}

// boxName reports whether the entry is a Service with the box's own name, so on :443 of it (§5.4 Origin isolation item 3).
func (e serveEntry) boxName(box string) bool { return e.kind == "service" && e.host(box) == box }

// obj is m's object at k, nil if it has none.
func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}

// in reports whether a serve config holds anything where the entry goes, and whether that is exactly the entry on box:
// one HTTPS port whose one handler proxies / to the app's ingress port, and nothing else, Funnel least of all.
func (e serveEntry) in(sc map[string]any, box string) (there, exact bool) {
	port, hp := e.port(), e.host(box)+":"+e.port()
	tcp, web := obj(sc, "TCP"), obj(sc, "Web")
	exact = zero(obj(sc, "AllowFunnel")[hp])
	if e.kind == "service" {
		v, ok := obj(sc, "Services")[e.service]
		if !ok {
			return false, false
		}
		svc, _ := v.(map[string]any)
		tcp, web, there = obj(svc, "TCP"), obj(svc, "Web"), true
		for k, v := range svc {
			exact = exact && (k == "TCP" || k == "Web" || zero(v))
		}
		exact = exact && len(tcp) == 1 && len(web) == 1
	} else {
		_, there = tcp[port]
		for k := range web {
			_, p, _ := net.SplitHostPort(k)
			there = there || p == port
		}
	}
	h, ok := tcp[port].(map[string]any)
	reason, _ := webCheck(web[hp], hp, e.target())
	return there, exact && ok && h["HTTPS"] == true && len(nonZero(h, "HTTPS")) == 0 && reason == ""
}

// lessApps is a serve config without its apps' entries: each row's exact entry on box goes. One that differs from its
// row in anything stays, for the serve check to call foreign, and so does a Service with the box's own name: its page
// would have approvald's origin.
func lessApps(sc map[string]any, box string, rows []serveEntry) map[string]any {
	out := maps.Clone(sc)
	for _, k := range []string{"TCP", "Web", "Services"} {
		if m := obj(sc, k); m != nil {
			out[k] = maps.Clone(m)
		}
	}
	for _, e := range rows {
		_, exact := e.in(sc, box)
		switch {
		case !exact || e.boxName(box):
		case e.kind == "service":
			delete(obj(out, "Services"), e.service)
		default:
			delete(obj(out, "TCP"), e.port())
			delete(obj(out, "Web"), box+":"+e.port())
		}
	}
	return out
}

// serveURL is where app a is served on the tailnet, with the box named box; "" when it isn't. It is for humans: no reply
// an agent gets holds it.
func serveURL(a accounts.App, box string) string {
	e, err := entryOf(a, a.Exposure)
	switch {
	case err != nil:
		return ""
	case e.kind == "service":
		return "https://" + e.host(box)
	}
	return "https://" + box + ":" + e.port()
}

// serveRows is the live app_serve rows where holds, by app.
func (s *server) serveRows(where string, args ...any) ([]serveEntry, error) {
	rows, err := s.reader().Query(`SELECT m, kind, coalesce(service, '') FROM app_serve WHERE removed_at IS NULL AND `+where+` ORDER BY m, kind`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []serveEntry
	for rows.Next() {
		var e serveEntry
		if err := rows.Scan(&e.m, &e.kind, &e.service); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// serveStale is app m's live rows that its own row doesn't sign for: the entry a deploy dropped, one whose deploy never
// recorded it, and every one of a retired app.
func (s *server) serveStale(m int) ([]serveEntry, error) {
	return s.serveRows(`m=? AND kind != coalesce((SELECT exposure FROM apps WHERE m=? AND state != 'retired'), 'none')`, m, m)
}

// serviceReused reports whether another agent than owner n had the Tailscale Service last: a deploy that takes it binds
// its name, which the approver types.
func (s *server) serviceReused(service string, n int) (reused bool, err error) {
	err = s.reader().QueryRow(`SELECT coalesce((SELECT owner_n FROM app_serve WHERE service=? ORDER BY rowid DESC LIMIT 1), ?) != ?`, service, n, n).Scan(&reused)
	return reused, err
}

// tsServe runs one of the argv of an app's entry, then reads the config back: an exit status of 0 alone proves nothing,
// since the CLI also gives it when the tailnet has HTTPS off and it wrote nothing, or when it couldn't advertise a Service.
func (s *server) tsServe(argv []string) (tsRead, error) {
	_, err := s.tsRun(tsWrite, argv...)
	if err != nil {
		err = fmt.Errorf("tailscale %s: %w", strings.Join(argv, " "), err)
	}
	return s.readTailscale(), err
}

// serveWrite writes app a's entry of kind to the serve config, its row first, so a crash or a failure after it leaves a
// row that serveDrop finds. An entry that is there stays as it is. Anything else in its place is an error, for a human
// to look at. An earlier owner's entry of the Service, whose removal failed, goes first. The caller holds phone.setup.
func (s *server) serveWrite(a accounts.App, kind string) (err error) {
	name := fmt.Sprintf("%s's app %s (%s)", a.Owner, a.Name, a.User())
	defer func() {
		if err != nil {
			err = fmt.Errorf("%s is not served: %w", name, err)
		}
	}()
	e, err := entryOf(a, kind)
	if err != nil {
		return err
	}
	olds, err := s.serveRows(`service=? AND m != ?`, e.service, e.m)
	for _, o := range olds {
		err = errors.Join(err, s.serveDrop(o.m))
	}
	if err != nil {
		return err
	}
	r := s.readTailscale()
	box, why := serveRefusal(r)
	there, exact := e.in(r.serve, box)
	switch {
	case why != "":
	case e.boxName(box):
		why = e.service + " has the box's own name, whose port 443 is the approval page's"
	case there && !exact:
		why = "the serve config holds something else at " + e.host(box) + ":" + e.port() + ": remove it, or run tailscale serve reset"
	}
	if why != "" {
		return errors.New(why)
	}
	if _, err := s.db.Exec(`INSERT INTO app_serve(m, owner_n, kind, service, created_at) SELECT m, owner_n, ?1, nullif(?2, ''), ?3 FROM apps
		WHERE m=?4 AND state != 'retired' AND NOT EXISTS (SELECT 1 FROM app_serve WHERE m=?4 AND kind=?1 AND removed_at IS NULL)`,
		e.kind, e.service, s.clock().UnixMilli(), e.m); err != nil {
		return err
	}
	if live, err := s.serveRows(`m=? AND kind=?`, e.m, e.kind); err != nil {
		return err
	} else if len(live) == 0 {
		return errors.New("the app is gone")
	}
	if exact {
		return nil
	}
	if r, err = s.tsServe(e.on()); err != nil {
		return err
	}
	if _, exact = e.in(r.serve, box); !exact {
		return fmt.Errorf("tailscale %s exited 0, but the serve config read back doesn't hold the entry %s%s", strings.Join(e.on(), " "), r.off, r.read)
	}
	if e.kind == "service" && !slices.Contains(r.prefs.AdvertiseServices, e.service) {
		return fmt.Errorf("tailscale %s exited 0, but the box doesn't advertise the Service, so nothing reaches it", strings.Join(e.on(), " "))
	}
	a.Exposure = kind
	log.Printf("%s is served at %s", name, serveURL(a, box))
	return nil
}

// errNoCLI is a serveDrop on a box with no tailscale CLI: nothing serves the entry, and its row stays live, so if
// Tailscale comes back over its old state, rootd's next start or phone setup removes it.
var errNoCLI = errors.New("no tailscale CLI, which would remove it")

// serveSync puts a removal on disk before serveDrop records it. tailscaled syncs its state file, but not the rename that
// puts it in place, so a power cut soon after could bring back the old file, and with it an entry whose row says removed:
// foreign to the serve check, and nothing would remove it. A var, for tests.
var serveSync = func() { syscall.Sync() }

// serveDrop removes app m's stale entries (serveStale) from the serve config. A row gets its removed_at once the config
// holds nothing of its entry, on disk too, and stays. The caller holds phone.setup.
func (s *server) serveDrop(m int) error {
	stale, err := s.serveStale(m)
	if err != nil || len(stale) == 0 {
		return err
	}
	r := s.readTailscale()
	var errs []error
	for _, e := range stale {
		var err error
		argv := e.off(r)
		if argv != nil {
			if r, err = s.tsServe(argv); err == nil && e.off(r) != nil {
				err = fmt.Errorf("tailscale %s exited 0, but the serve config read back still holds the entry", strings.Join(argv, " "))
			}
		}
		switch {
		case err != nil:
		case r.none:
			err = errNoCLI
		case r.off+r.read != "":
			err = errors.New(r.off + r.read)
		default:
			serveSync()
			_, err = s.db.Exec(`UPDATE app_serve SET removed_at=? WHERE m=? AND kind=? AND removed_at IS NULL`, s.clock().UnixMilli(), m, e.kind)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("app-%d's old %s entry in the serve config stays: %w", m, e.kind, err))
		} else if argv != nil {
			log.Printf("app-%d is served no longer: tailscale %s", m, strings.Join(argv, " "))
		}
	}
	return errors.Join(errs...)
}

// serveRemove is serveDrop under phone setup's lock, which it doesn't take when nothing is stale: before an app's start,
// and once an app is retired (agent.remove, #752). With no tailscale CLI nothing is served, so it's no error.
func (s *server) serveRemove(m int) error {
	if stale, err := s.serveStale(m); err != nil || len(stale) == 0 {
		return err
	}
	s.phone.setup.Lock()
	defer s.phone.setup.Unlock()
	if err := s.serveDrop(m); !errors.Is(err, errNoCLI) {
		return err
	}
	return nil
}

// serveRetire is agent.remove's: the serve entries of removed agent a's apps go. A failure only logs: the entry leads to
// a port nothing listens on any more, and a new agent's deploy of the same Service removes it first (serveWrite).
func (s *server) serveRetire(a accounts.Agent) {
	rows, err := s.serveRows(`owner_n=?`, a.N)
	for _, e := range rows {
		err = errors.Join(err, s.serveRemove(e.m))
	}
	if err != nil {
		log.Printf("agent.remove %s: %s; rootd's next start or phone setup removes it", a.Name, escaped(err.Error()))
	}
}

// serveConverge makes the serve config hold the entries the apps' rows sign for, and none of rootd's that they don't: a
// stale one goes, a missing one is written, and one that is there isn't written again. It returns what it could not do.
// The caller holds phone.setup.
func (s *server) serveConverge() error {
	rows, err := s.serveRows(`true`)
	apps, aerr := accounts.ListApps(s.db)
	if err := errors.Join(err, aerr); err != nil {
		return err
	}
	apps = slices.DeleteFunc(apps, func(a accounts.App) bool { return !a.Live() || a.Exposure == "none" })
	if len(rows)+len(apps) == 0 {
		return nil // no CLI call on a box that exposes no app
	}
	if r := s.readTailscale(); r.off+r.read != "" {
		return errors.New(r.off + r.read)
	}
	var errs []error
	for _, e := range rows {
		errs = append(errs, s.serveDrop(e.m))
	}
	for _, a := range apps {
		errs = append(errs, s.serveWrite(a, a.Exposure))
	}
	return errors.Join(errs...)
}

// serveRetry is how long serveStart waits before it tries again. A var, for tests.
var serveRetry = 15 * time.Second

// serveStart is the convergence at rootd's start: at once, then each serveRetry until nothing is left to do, since
// tailscaled can start after rootd, and a write or a removal can fail.
func (s *server) serveStart(ctx context.Context) {
	for last := ""; ; {
		s.phone.setup.Lock()
		err := s.serveConverge()
		s.phone.setup.Unlock()
		if err == nil {
			return
		}
		if msg := escaped(err.Error()); msg != last {
			log.Printf("the apps' serve entries: %s; trying again each %v", msg, serveRetry)
			last = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(serveRetry):
		}
	}
}

// deployServe is a deploy's serve step and its record (§5.3), under phone setup's lock from the write to the record, so no
// convergence between them takes the new entry for a stale one: the entry of an exposure the app didn't have, then the
// recording transaction. If either fails, the new entry goes and the app keeps what it had. An entry the deploy dropped
// goes before the new image starts (appStart).
func (s *server) deployServe(a accounts.App, p pendingP, img string) (dropped string, err error) {
	s.phone.setup.Lock()
	defer s.phone.setup.Unlock()
	if want := str(p.bound, "exposure"); want != "none" && want != a.Exposure {
		if err = s.serveWrite(a, want); err == nil {
			s.crash("app.deploy.served") // served, not recorded: the convergence at the next start removes the entry
		}
	}
	if err == nil {
		dropped, err = s.recordDeploy(a, p, img)
	}
	if err != nil {
		if derr := s.serveDrop(a.M); derr != nil {
			log.Printf("%s; rootd's next start or phone setup removes it", escaped(derr.Error()))
		}
	}
	return dropped, err
}
