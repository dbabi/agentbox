package rootd

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/appspec"
	"agentbox/internal/ntfy"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
)

// fakeTS is the tailscale CLI over a tailscaled's state: it applies the writes rootd runs as Tailscale 1.106's CLI does
// (cmd/tailscale/cli/serve_v2.go), and refuses what it refuses: a Service on a box with no tag, an off with no handler.
// calls are the writes in order. before runs ahead of each write, and its error is the CLI's; after runs once the write
// is applied, and so does its error. mute is a tailnet with HTTPS off: a write exits 0 and does nothing. quiet is a box
// whose prefs take no edit: the CLI drops that error too, so a Service is in the config and not advertised.
type fakeTS struct {
	mu                   sync.Mutex
	status, serve, prefs map[string]any
	calls                []string
	down, mute, quiet    bool
	before, after        func(cmd string) error
}

func newFakeTS(tags ...any) *fakeTS {
	f := &fakeTS{serve: map[string]any{}}
	json.Unmarshal(tsStatusJSON(func(m map[string]any) {
		if len(tags) > 0 {
			at(m, "Self")["Tags"] = tags
		}
	}), &f.status)
	json.Unmarshal(tsPrefsJSON(nil), &f.prefs)
	return f
}

// errExit is a CLI that exits non-zero, as tailscale's does while tailscaled is not running.
var errExit = &exec.ExitError{}

// child is m's object at k, made if it isn't there.
func child(m map[string]any, k string) map[string]any {
	if obj(m, k) == nil {
		m[k] = map[string]any{}
	}
	return obj(m, k)
}

// put writes one HTTPS port of host to target into sc, a serve config or a Service's.
func put(sc map[string]any, host, port, target string) {
	child(sc, "TCP")[port] = map[string]any{"HTTPS": true}
	child(child(child(sc, "Web"), host+":"+port), "Handlers")["/"] = map[string]any{"Proxy": target}
}

func (f *fakeTS) run(d time.Duration, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := strings.Join(args, " ")
	reads := map[string]any{"status --json --peers=false": f.status, "serve status --json": f.serve, "debug prefs": f.prefs}
	v, read := reads[cmd]
	if want := map[bool]time.Duration{true: tsTimeout, false: tsWrite}[read]; d != want {
		return nil, fmt.Errorf("tailscale %s for at most %v, not %v", cmd, d, want)
	}
	if f.down {
		return nil, fmt.Errorf("%w: failed to connect to local tailscaled", errExit)
	}
	if read {
		return json.Marshal(v)
	}
	f.calls = append(f.calls, cmd)
	if f.before != nil {
		if err := f.before(cmd); err != nil {
			return nil, err
		}
	}
	if err := f.apply(args); err != nil {
		return nil, err
	}
	if f.after != nil {
		return nil, f.after(cmd)
	}
	return nil, nil
}

func (f *fakeTS) apply(args []string) error {
	if f.mute {
		return nil
	}
	adv := func(service string, on bool) {
		if f.quiet {
			return
		}
		l, _ := f.prefs["AdvertiseServices"].([]any)
		l = slices.DeleteFunc(slices.Clone(l), func(v any) bool { return v == service })
		if on {
			l = append(l, service)
		}
		f.prefs["AdvertiseServices"] = l
	}
	box := strings.TrimSuffix(at(f.status, "Self")["DNSName"].(string), ".")
	_, tailnet, _ := strings.Cut(box, ".")
	m := regexp.MustCompile(`^serve (?:--bg --yes(?: --service=(svc:\S+))? --https=(\d+) (http://127\.0\.0\.1:\d+)|--yes --https=(\d+) (off)|(clear|drain) (svc:\S+)|(reset))$`).
		FindStringSubmatch(strings.Join(args, " "))
	switch {
	case m == nil:
		return fmt.Errorf("unknown: %v", args)
	case m[3] != "" && m[1] != "":
		if at(f.status, "Self")["Tags"] == nil {
			return errors.New("exit status 1: service hosts must be tagged nodes")
		}
		adv(m[1], true)
		put(child(child(f.serve, "Services"), m[1]), strings.TrimPrefix(m[1], "svc:")+"."+tailnet, m[2], m[3])
	case m[3] != "":
		put(f.serve, box, m[2], m[3])
		delete(obj(f.serve, "AllowFunnel"), box+":"+m[2])
	case m[5] != "":
		hp := box + ":" + m[4]
		if obj(obj(f.serve, "Web"), hp) == nil {
			return errors.New("exit status 1: failed to remove web serve: handler does not exist")
		}
		delete(obj(f.serve, "Web"), hp)
		delete(obj(f.serve, "TCP"), m[4])
	case m[6] == "clear" && obj(f.serve, "Services")[m[7]] == nil: // it says so on stderr, and exits 0
	case m[7] != "":
		if m[6] == "clear" {
			delete(obj(f.serve, "Services"), m[7])
		}
		adv(m[7], false)
	case m[8] != "":
		f.serve = map[string]any{}
	}
	return nil
}

// take is the writes so far, and none after.
func (f *fakeTS) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

// edit changes the serve config, as a human's own tailscale serve would.
func (f *fakeTS) edit(e func(sc map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e(f.serve)
}

// urls is what the config serves: each https address and where it proxies /, sorted.
func (f *fakeTS) urls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	add := func(sc map[string]any) {
		for hp, w := range obj(sc, "Web") {
			for mount, h := range obj(w.(map[string]any), "Handlers") {
				out = append(out, "https://"+hp+mount+" "+fmt.Sprint(h.(map[string]any)["Proxy"]))
			}
		}
	}
	add(f.serve)
	for _, s := range obj(f.serve, "Services") {
		add(s.(map[string]any))
	}
	slices.Sort(out)
	return out
}

// serveTable is every app_serve row: m, owner's N, kind, Service, and live or removed.
func serveTable(t *testing.T, s *server) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT m || ' ' || owner_n || ' ' || kind || ' ' || coalesce(service, '-') || iif(removed_at IS NULL, ' live', ' removed') FROM app_serve ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		rows.Scan(&r)
		out = append(out, r)
	}
	return out
}

func manifest(exposure string) string {
	return `{"v":1,"port":8000,"exposure":"` + exposure + `","egress":[]}`
}

// #749: rootd's argv for an app's entry come from its M and checked names alone: 10000+M on the box's name, or 443 of
// svc:<agent>-<app>, each to 45000+M, for every M, and never :443 of the box, Funnel, a path, TCP or TLS termination. A
// name or M outside its grammar and any other kind give none.
func TestServeArgv(t *testing.T) {
	shape := regexp.MustCompile(`^serve --bg --yes (--https=1[0-9]{4}|--service=svc:[a-z0-9-]+ --https=443) http://127\.0\.0\.1:45[0-9]{3}$`)
	for m := 1; m <= ops.MaxApp; m++ {
		a := accounts.App{M: m, Owner: "claude", Name: "web"}
		tn, err := entryOf(a, "tailnet")
		sv, err2 := entryOf(a, "service")
		if err != nil || err2 != nil {
			t.Fatal(m, err, err2)
		}
		for e, want := range map[serveEntry][2]string{
			tn: {fmt.Sprintf("serve --bg --yes --https=%d http://127.0.0.1:%d", 10000+m, 45000+m), fmt.Sprintf("serve --yes --https=%d off", 10000+m)},
			sv: {fmt.Sprintf("serve --bg --yes --service=svc:claude-web --https=443 http://127.0.0.1:%d", 45000+m), "serve clear svc:claude-web"},
		} {
			sc := map[string]any{}
			if e.kind == "service" {
				put(child(child(sc, "Services"), e.service), "claude-web.tail1234.ts.net", "443", e.target())
			} else {
				put(sc, tsBox, e.port(), e.target())
			}
			if on, off := strings.Join(e.on(), " "), strings.Join(e.off(tsRead{serve: sc}), " "); on != want[0] || off != want[1] || !shape.MatchString(on) {
				t.Fatalf("app %d %s: %q, %q; want %q", m, e.kind, on, off, want)
			}
		}
	}
	a := accounts.App{M: 1, Owner: strings.Repeat("a", 29), Name: strings.Repeat("b", 32)}
	if e, err := entryOf(a, "service"); err != nil || len(strings.TrimPrefix(e.service, "svc:")) > 63 {
		t.Errorf("the longest names are no DNS label: %v %v", e, err)
	}
	for _, c := range []struct {
		m                 int
		owner, name, kind string
	}{{0, "claude", "web", "tailnet"}, {1000, "claude", "web", "tailnet"}, {1, "claude", "web", "none"}, {1, "claude", "web", "funnel"}, {1, "claude", "web", ""},
		{1, "Claude", "web", "service"}, {1, "claude", "web-x", "service"}, {1, "claude", "", "service"}, {1, "", "web", "service"}, {1, "a b", "web", "service"}} {
		if e, err := entryOf(accounts.App{M: c.m, Owner: c.owner, Name: c.name}, c.kind); err == nil {
			t.Errorf("%+v: %+v", c, e)
		}
	}
	for kind, want := range map[string]string{"tailnet": "https://" + tsBox + ":10007", "service": "https://claude-web.tail1234.ts.net", "none": ""} {
		if u := serveURL(accounts.App{M: 7, Owner: "claude", Name: "web", Exposure: kind}, tsBox); u != want {
			t.Errorf("%s: %q, want %q", kind, u, want)
		}
	}
}

// #749: an app_serve row is never deleted, and changes once, to removed; a live row is one of its kind for its app and
// one of its Service; the kinds and the Service's shape are checked.
func TestAppServeSchema(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, c := range []struct {
		q  string
		ok bool
	}{
		{`INSERT INTO app_serve VALUES(1, 1, 'tailnet', NULL, 1, NULL)`, true},
		{`INSERT INTO app_serve VALUES(1, 1, 'service', 'svc:claude-web', 1, NULL)`, true},
		{`INSERT INTO app_serve VALUES(1, 1, 'tailnet', NULL, 2, NULL)`, false},             // a second live one of its kind
		{`INSERT INTO app_serve VALUES(2, 2, 'service', 'svc:claude-web', 2, NULL)`, false}, // the Service has a live row
		{`UPDATE app_serve SET removed_at=3 WHERE m=1`, true},
		{`UPDATE app_serve SET removed_at=NULL WHERE m=1`, false},
		{`UPDATE app_serve SET removed_at=4 WHERE m=1`, false},
		{`INSERT INTO app_serve VALUES(2, 2, 'service', 'svc:claude-web', 5, NULL)`, true},
		{`UPDATE app_serve SET owner_n=1 WHERE m=2`, false},
		{`UPDATE app_serve SET service='svc:claude-x' WHERE m=2`, false},
		{`DELETE FROM app_serve WHERE m=1`, false},
		{`INSERT INTO app_serve VALUES(3, 1, 'service', NULL, 1, NULL)`, false},
		{`INSERT INTO app_serve VALUES(3, 1, 'tailnet', 'svc:claude-x', 1, NULL)`, false},
		{`INSERT INTO app_serve VALUES(3, 1, 'service', 'claude-x', 1, NULL)`, false},
		{`INSERT INTO app_serve VALUES(3, 1, 'funnel', NULL, 1, NULL)`, false},
		{`INSERT INTO app_serve VALUES(1000, 1, 'tailnet', NULL, 1, NULL)`, false},
	} {
		if _, err := db.Exec(c.q); (err == nil) != c.ok {
			t.Errorf("%d %s: %v", i, c.q, err)
		}
	}
}

// rowsOf are the rows the check's tests use: claude's web (M 1) on the box's port 10001, and its api (M 2) as a Service.
var rowsOf = []serveEntry{{m: 1, kind: "tailnet"}, {m: 2, kind: "service", service: "svc:claude-api"}}

// withApps is the ready serve config with both of rowsOf's entries, and one edit.
func withApps(edit func(m map[string]any)) []byte {
	return tsServeJSON(func(m map[string]any) {
		put(m, tsBox, "10001", "http://127.0.0.1:45001")
		put(child(child(m, "Services"), "svc:claude-api"), "claude-api.tail1234.ts.net", "443", "http://127.0.0.1:45002")
		if edit != nil {
			edit(m)
		}
	})
}

// #749: the serve check takes exactly :443 to approvald, :8443 to the ntfy front and each live row's exact entry, there or
// missing. Everything else is bad with its reason: an app's entry with no row, one that differs from its row in anything, a
// Service with the box's own name. With the apps' entries alone the phone path is off, not bad.
func TestPhoneCheckApps(t *testing.T) {
	api := func(m map[string]any) map[string]any { return at(m, "Services", "svc:claude-api") }
	noPhone := func(m map[string]any) {
		for _, p := range []string{"443", "8443"} {
			delete(at(m, "TCP"), p)
			delete(at(m, "Web"), tsBox+":"+p)
		}
	}
	box := []serveEntry{{m: 1, kind: "service", service: "svc:box-web"}} // for a box named box-web
	named := func(m map[string]any) {
		at(m, "Self")["DNSName"], m["CertDomains"] = "box-web.tail1234.ts.net.", []any{"box-web.tail1234.ts.net"}
	}
	for _, c := range []struct {
		name   string
		serve  []byte
		rows   []serveEntry
		state  string
		reason string
	}{
		{"both apps' entries", withApps(nil), rowsOf, PhoneReady, ""},
		{"no app's entry there", tsServeJSON(nil), rowsOf, PhoneReady, ""},
		{"zero fields in a Service", withApps(func(m map[string]any) { api(m)["Tun"], m["AllowFunnel"] = false, map[string]any{} }), rowsOf, PhoneReady, ""},
		{"no row for the port", withApps(nil), rowsOf[1:], PhoneBad, "port"},
		{"no row for the Service", withApps(nil), rowsOf[:1], PhoneBad, "service"},
		{"no rows", withApps(nil), nil, PhoneBad, "service"},
		{"another app's target on the port", withApps(func(m map[string]any) { put(m, tsBox, "10001", "http://127.0.0.1:45002") }), rowsOf, PhoneBad, "port"},
		{"a mount beside / on the port", withApps(func(m map[string]any) {
			at(m, "Web", tsBox+":10001", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:45001"}
		}), rowsOf, PhoneBad, "port"},
		{"a text on the port", withApps(func(m map[string]any) { at(m, "Web", tsBox+":10001", "Handlers", "/")["Text"] = "x" }), rowsOf, PhoneBad, "port"},
		{"the port in TCP alone", withApps(func(m map[string]any) { delete(at(m, "Web"), tsBox+":10001") }), rowsOf, PhoneBad, "port"},
		{"the port in Web alone", withApps(func(m map[string]any) { delete(at(m, "TCP"), "10001") }), rowsOf, PhoneBad, "port"},
		{"a TLS terminator beside HTTPS on the port", withApps(func(m map[string]any) { at(m, "TCP", "10001")["TerminateTLS"] = tsBox }), rowsOf, PhoneBad, "port"},
		{"a TLS terminator beside HTTPS on the Service", withApps(func(m map[string]any) { at(api(m), "TCP", "443")["TerminateTLS"] = tsBox }), rowsOf, PhoneBad, "service"},
		{"a TCP forward on the port", withApps(func(m map[string]any) { at(m, "TCP")["10001"] = map[string]any{"TCPForward": "127.0.0.1:45001"} }), rowsOf, PhoneBad, "port"},
		{"Funnel on the port", withApps(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":10001": true} }), rowsOf, PhoneBad, "funnel"},
		{"the port under the box's old name too", withApps(func(m map[string]any) { put(m, "old.tail1234.ts.net", "10001", "http://127.0.0.1:45001") }), rowsOf, PhoneBad, "renamed"},
		{"another port", withApps(func(m map[string]any) { put(m, tsBox, "10002", "http://127.0.0.1:45002") }), rowsOf, PhoneBad, "port"},
		{"the Service at another app's port", withApps(func(m map[string]any) {
			put(api(m), "claude-api.tail1234.ts.net", "443", "http://127.0.0.1:45001")
		}), rowsOf, PhoneBad, "service"},
		{"the Service at approvald's port", withApps(func(m map[string]any) {
			put(api(m), "claude-api.tail1234.ts.net", "443", "http://127.0.0.1:43100")
		}), rowsOf, PhoneBad, "service"},
		{"a second port on the Service", withApps(func(m map[string]any) {
			put(api(m), "claude-api.tail1234.ts.net", "80", "http://127.0.0.1:45002")
		}), rowsOf, PhoneBad, "service"},
		{"the Service in Tun mode", withApps(func(m map[string]any) { api(m)["Tun"] = true }), rowsOf, PhoneBad, "service"},
		{"a field of the Service it doesn't know", withApps(func(m map[string]any) { api(m)["New"] = 1 }), rowsOf, PhoneBad, "service"},
		{"the Service in another tailnet", withApps(func(m map[string]any) {
			at(m, "Services")["svc:claude-api"] = map[string]any{}
			put(api(m), "claude-api.tail9.ts.net", "443", "http://127.0.0.1:45002")
		}), rowsOf, PhoneBad, "service"},
		{"a second Service", withApps(func(m map[string]any) {
			put(child(at(m, "Services"), "svc:other"), "other.tail1234.ts.net", "443", "http://127.0.0.1:45002")
		}), rowsOf, PhoneBad, "service"},
		{"/x on :443 with the apps there", withApps(func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:43100"}
		}), rowsOf, PhoneBad, "mount"},
		{"no 8443 with the apps there", withApps(func(m map[string]any) { delete(at(m, "TCP"), "8443"); delete(at(m, "Web"), tsBox+":8443") }), rowsOf, PhoneBad, "missing"},
		{"the apps alone", withApps(noPhone), rowsOf, PhoneOff, ""},
		{"the apps and a port with no row", withApps(func(m map[string]any) { noPhone(m); put(m, tsBox, "10002", "http://127.0.0.1:45002") }), rowsOf, PhoneBad, "port"},
	} {
		r := readOf(tsStatusJSON(nil), c.serve, tsPrefsJSON(nil))
		r.apps = c.rows
		if got := phoneCheck(r, tsBox); got.State != c.state || got.Reason != c.reason {
			t.Errorf("%s: %+v, want %s %q", c.name, got, c.state, c.reason)
		}
		_, why := setupRefusal(r)
		// phone setup takes a config with one of its own two entries, or none
		if own := c.state != PhoneBad || c.reason == "missing"; own != (why == "") {
			t.Errorf("%s: phone setup: %q", c.name, why)
		}
	}
	// a Service with the box's own name would be at approvald's origin, whatever its row says
	r := readOf(tsStatusJSON(named), bytes.ReplaceAll(tsServeJSON(func(m map[string]any) {
		put(child(child(m, "Services"), "svc:box-web"), tsBox, "443", "http://127.0.0.1:45001")
	}), []byte(tsBox), []byte("box-web.tail1234.ts.net")), tsPrefsJSON(nil))
	r.apps = box
	if got := phoneCheck(r, ""); got.State != PhoneBad || got.Reason != "service" {
		t.Errorf("a Service with the box's name: %+v", got)
	}
}

// serveAppsSeeds are FuzzServeApps' seeds: a serve config, and the rows, one "<m> <kind> <service>" a line.
var serveAppsSeeds = [][2]string{
	{string(tsServeJSON(nil)), ""},
	{string(withApps(nil)), "1 tailnet\n2 service svc:claude-api"},
	{string(withApps(nil)), "2 service svc:claude-api"},
	{string(withApps(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":10001": true} })), "1 tailnet\n2 service svc:claude-api"},
	{string(withApps(func(m map[string]any) { at(m, "Services", "svc:claude-api")["Tun"] = false })), "1 tailnet\n2 service svc:claude-api"},
	{`{"TCP":{"10001":{"HTTPS":true}},"Web":{"box.tail1234.ts.net:10001":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:45001"}}}}}`, "1 tailnet"},
	{`{"Services":{"svc:box":{"TCP":{"443":{"HTTPS":true}},"Web":{"box.tail1234.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:45001"}}}}}}}`, "1 service svc:box"},
	{`{"Services":{"svc:claude-api":null},"TCP":null,"Web":[]}`, "2 service svc:claude-api"},
	{`{"TCP":{"443":{"HTTPS":true}},"Web":{"box.tail1234.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:45001"}}}}}`, "443 tailnet"},
	{`null`, "1 tailnet"}, {`{}`, "999 tailnet\n999 service svc:a-b"}, {`[]`, ""}, {``, "x"},
}

// checkServeApps is FuzzServeApps' body: for any serve config and any rows, the check is ready only for approvald's and
// the ntfy front's entries and a set of the rows' exact ones, and off only for a set of the rows' alone; none of them is a
// Service with the box's own name. Such a config less the entries stays so, and phone setup takes it.
func checkServeApps(t *testing.T, serve, rows string) {
	r := readOf(tsStatusJSON(nil), []byte(serve), tsPrefsJSON(nil))
	for _, l := range strings.Split(rows, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		m, err := strconv.Atoi(f[0])
		if err != nil || m < 1 || m > ops.MaxApp || f[1] != "tailnet" && (f[1] != "service" || len(f) != 3 || !strings.HasPrefix(f[2], "svc:")) {
			continue
		}
		e := serveEntry{m: m, kind: f[1]}
		if e.kind == "service" {
			e.service = f[2]
		}
		r.apps = append(r.apps, e)
	}
	c := phoneCheck(r, "")
	if c.State == PhoneBad || r.read != "" {
		return
	}
	want := map[string]any{}
	if c.State == PhoneReady {
		for _, e := range phoneServe {
			put(want, tsBox, e.port, e.target)
		}
	}
	for _, e := range r.apps { // each row whose entry the config holds, in any shape, must be there exactly
		if there, _ := e.in(r.serve, tsBox); !there {
			continue
		}
		if e.kind == "service" {
			if e.host(tsBox) == tsBox {
				t.Fatalf("%s with a Service of the box's own name: %s", c.State, serve)
			}
			put(child(child(want, "Services"), e.service), e.host(tsBox), "443", e.target())
		} else {
			put(want, tsBox, e.port(), e.target())
		}
	}
	if got := prune(r.serve); !reflect.DeepEqual(prune(want), got) {
		t.Fatalf("%s with the serve config %v, not %v, rows %v", c.State, got, want, r.apps)
	}
	if _, why := setupRefusal(r); why != "" {
		t.Fatalf("setup refuses a config the check takes: %s", why)
	}
}

func FuzzServeApps(f *testing.F) {
	for _, s := range serveAppsSeeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(checkServeApps)
}

// serveRig is the build rig with a tailscaled the fake CLI stands for. Each write lands among the runtime's calls, with the
// exposure and the image claude's web records at that moment, so a test sees the deploy's order.
type serveRig struct {
	*buildRig
	ts *fakeTS
}

func newServeRig(t *testing.T, tags ...any) *serveRig {
	t.Helper()
	x := &serveRig{buildRig: newBuildRig(t), ts: newFakeTS(tags...)}
	x.s.tsCLI = x.ts.run
	saved := ntfy.PhonePath
	t.Cleanup(func() { ntfy.PhonePath = saved })
	ntfy.PhonePath = filepath.Join(x.dir, "phone.json")
	x.ts.before = func(cmd string) error {
		x.locked(t, cmd)
		x.rt.call("tailscale " + cmd + " | row " + x.row(t, "web"))
		return nil
	}
	return x
}

// locked fails the test if phone setup's lock is free: another writer of the serve config could run now.
func (x *serveRig) locked(t *testing.T, at string) {
	if x.s.phone.setup.TryLock() {
		x.s.phone.setup.Unlock()
		t.Errorf("phone setup's lock is free at %s", at)
	}
}

// row is claude's app name's exposure, state and image, its first 4 hex digits.
func (x *serveRig) row(t *testing.T, name string) string {
	r := x.appRow(t, name)
	if r == nil {
		return "none"
	}
	return r["exposure"] + " " + r["state"] + " " + r["image"][:min(4, len(r["image"]))]
}

// expose deploys claude's app name with exposure and a body of its own, asked and approved: the reply.
func (x *serveRig) expose(t *testing.T, name, exposure, body string) reply {
	t.Helper()
	x.context(t, "x", map[string]string{appspec.ManifestFile: manifest(exposure), "run": "#!/bin/sh\necho " + body + "\n"})
	_, _, rep := x.approved(t, name, "x")
	return rep
}

// order cuts the runtime's calls down to a deploy's order: the pod's stop and start, and the serve writes.
func (x *serveRig) order() []string {
	var out []string
	for _, c := range x.rt.take() {
		switch {
		case strings.HasPrefix(c, "tailscale "):
			out = append(out, c)
		case strings.Contains(c, " stop app-"):
			out = append(out, "stop")
		case strings.Contains(c, " start app-"):
			out = append(out, "start")
		}
	}
	return out
}

// #749: a deploy writes exactly the entry its signed exposure needs: after the old pod's stop, before the record, with phone
// setup's lock held between the two. The entry it dropped goes after the record and before the new image starts. An
// unchanged exposure writes nothing and needs no tailscaled, and app.stop and app.start leave the entry. Each row stays
// once its entry is gone. No reply the agent gets names a port, a URL or a Service.
func TestDeployServe(t *testing.T) {
	x := newServeRig(t, "tag:agentbox")
	const web = "app-4" // after the rig's a, claude and other
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	x.s.cfg.SealCrash = func(point string) {
		if point == "app.deploy.served" {
			x.locked(t, point)
		}
	}
	for i, c := range []struct {
		exposure string
		order    []string // %s is the image the row recorded before the deploy, then after it
		urls     []string
		rows     []string
	}{
		{"tailnet", []string{"stop", "tailscale serve --bg --yes --https=10004 http://127.0.0.1:45004 | row none building ", "start"},
			[]string{"https://" + tsBox + ":10004/ http://127.0.0.1:45004"}, []string{"4 1 tailnet - live"}},
		{"tailnet", []string{"stop", "start"}, []string{"https://" + tsBox + ":10004/ http://127.0.0.1:45004"}, []string{"4 1 tailnet - live"}},
		{"service", []string{"stop", "tailscale serve --bg --yes --service=svc:claude-web --https=443 http://127.0.0.1:45004 | row tailnet running %[1]s",
			"tailscale serve --yes --https=10004 off | row service running %[2]s", "start"},
			[]string{"https://claude-web.tail1234.ts.net:443/ http://127.0.0.1:45004"}, []string{"4 1 tailnet - removed", "4 1 service svc:claude-web live"}},
		{"none", []string{"stop", "tailscale serve clear svc:claude-web | row none running %[2]s", "start"}, nil,
			[]string{"4 1 tailnet - removed", "4 1 service svc:claude-web removed"}},
	} {
		before := x.row(t, "web")
		x.rt.take()
		x.ts.down = i == 1
		rep := x.expose(t, "web", c.exposure, fmt.Sprint("v", i))
		after := x.row(t, "web")
		if rep["ok"] != true || after[:len(c.exposure)] != c.exposure || !strings.Contains(after, " running ") {
			t.Fatalf("deploy %d, %s: %v, row %s", i, c.exposure, rep, after)
		}
		for j := range c.order {
			if strings.Contains(c.order[j], "%[") {
				c.order[j] = fmt.Sprintf(c.order[j]+"%.0[1]s%.0[2]s", before[strings.LastIndexByte(before, ' ')+1:], after[strings.LastIndexByte(after, ' ')+1:])
			}
		}
		if got := x.order(); !slices.Equal(got, c.order) {
			t.Errorf("deploy %d, %s, its order:\n got %q\nwant %q", i, c.exposure, got, c.order)
		}
		if got := x.ts.urls(); !slices.Equal(got, c.urls) {
			t.Errorf("deploy %d, %s, serves %q, want %q", i, c.exposure, got, c.urls)
		}
		if got := serveTable(t, x.s); !slices.Equal(got, c.rows) {
			t.Errorf("deploy %d, %s, rows %q, want %q", i, c.exposure, got, c.rows)
		}
		if i == 0 { // the entry follows the exposure, not the pod
			x.ts.take()
			for _, op := range []string{"app.stop", "app.start", "app.restart"} {
				if rep := x.op(op, map[string]any{"app": "web"}); rep["ok"] != true {
					t.Fatalf("%s: %v", op, rep)
				}
				if got := x.ts.urls(); !slices.Equal(got, c.urls) || len(x.ts.take()) != 0 {
					t.Errorf("after %s it serves %q", op, got)
				}
			}
		}
		st := x.op("app.status", map[string]any{"app": "web"})
		if res, _ := st["result"].(map[string]any); res["exposure"] != c.exposure {
			t.Errorf("app.status after %s: %v", c.exposure, st)
		}
		for _, r := range []any{rep["result"], st} {
			b, _ := json.Marshal(r)
			if m := regexp.MustCompile(`\b(10004|45004)\b|ts\.net|svc:|app-4|claude-web`).Find(b); m != nil {
				t.Errorf("a reply the agent gets holds %q: %s", m, b)
			}
		}
	}
	for _, u := range []string{"https://" + tsBox + ":10004", "https://claude-web.tail1234.ts.net"} {
		if !strings.Contains(logs.String(), "claude's app web ("+web+") is served at "+u+"\n") {
			t.Errorf("no log line names %s", u)
		}
	}
	if len(x.phoneAlerts(t)) != 0 {
		t.Errorf("the serve check alerted: %q", x.phoneAlerts(t))
	}
}

// phoneAlerts runs the serve check now and is the ALERT phone_serve records so far.
func (x *serveRig) phoneAlerts(t *testing.T) (out []string) {
	x.s.phoneStatus()
	time.Sleep(20 * time.Millisecond) // the record goes out from its own goroutine
	for _, l := range strings.Split(x.chain(), "\n") {
		if strings.Contains(l, `"reason":"phone_serve"`) {
			out = append(out, l)
		}
	}
	return out
}

// #749: a deploy whose serve write or record fails is EFFECT_FAILED: the app keeps its image, its exposure and the entry it
// had, and runs again; the new entry goes, by the next convergence at the latest. A write is refused before its row when
// tailscaled doesn't run, the tailnet has no certificate for the box, the Service has the box's own name, or something
// else holds the Service's name.
func TestDeployServeFails(t *testing.T) {
	const had = "https://" + tsBox + ":10004/ http://127.0.0.1:45004"
	write := "serve --bg --yes --service=svc:claude-web --https=443 http://127.0.0.1:45004"
	for _, c := range []struct {
		name  string
		tags  []any
		prep  func(x *serveRig)
		want  string // in the detail a human reads
		calls []string
		rows  int
		stays bool // the new entry, for the convergence to remove
	}{
		{"an untagged box", nil, func(*serveRig) {}, "service hosts must be tagged nodes", []string{write}, 2, false},
		{"a write that exits 0 and writes nothing", []any{"tag:a"}, func(x *serveRig) { x.ts.mute = true }, "exited 0, but the serve config read back doesn't hold the entry", []string{write}, 2, false},
		{"a Service that the box doesn't advertise", []any{"tag:a"}, func(x *serveRig) { x.ts.quiet = true }, "exited 0, but the box doesn't advertise the Service",
			[]string{write, "serve clear svc:claude-web"}, 2, false},
		{"a write that lands and then fails", []any{"tag:a"}, func(x *serveRig) {
			x.ts.after = func(cmd string) error {
				if cmd == write {
					return errors.New("timed out after 30s")
				}
				return nil
			}
		}, "timed out after 30s", []string{write, "serve clear svc:claude-web"}, 2, false},
		{"a write that lands and fails, and can't be taken back", []any{"tag:a"}, func(x *serveRig) {
			x.ts.after = func(cmd string) error { return errors.New("timed out after 30s") }
			x.ts.before = func(cmd string) error {
				if cmd != write {
					return errors.New("exit status 1")
				}
				return nil
			}
		}, "timed out after 30s", []string{write, "serve clear svc:claude-web"}, 2, true},
		{"a record that fails after the write", []any{"tag:a"}, func(x *serveRig) {
			x.ts.after = func(cmd string) error {
				if cmd == write {
					removeTree(filepath.Join(x.casDir, "ctx"))
				}
				return nil
			}
		}, "", []string{write, "serve clear svc:claude-web"}, 2, false},
		{"tailscaled down", []any{"tag:a"}, func(x *serveRig) { x.ts.down = true }, "tailscaled is not running", nil, 1, false},
		{"no certificate for the box", []any{"tag:a"}, func(x *serveRig) { x.ts.status["CertDomains"] = []any{} }, "HTTPS certificates are off", nil, 1, false},
		{"the box renamed to the Service's name", []any{"tag:a"}, func(x *serveRig) {
			at(x.ts.status, "Self")["DNSName"], x.ts.status["CertDomains"] = "claude-web.tail1234.ts.net.", []any{"claude-web.tail1234.ts.net"}
		}, "has the box's own name", nil, 1, false},
		{"something else under the Service's name", []any{"tag:a"}, func(x *serveRig) {
			put(child(child(x.ts.serve, "Services"), "svc:claude-web"), "claude-web.tail1234.ts.net", "443", "http://127.0.0.1:9000")
		}, "holds something else at claude-web.tail1234.ts.net:443", nil, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newServeRig(t, c.tags...)
			if rep := x.expose(t, "web", "tailnet", "one"); rep["ok"] != true {
				t.Fatal(rep)
			}
			before, images := x.appRow(t, "web"), len(x.pod.images)
			x.context(t, "x", map[string]string{appspec.ManifestFile: manifest("service"), "run": "#!/bin/sh\necho two\n"})
			d := denialOf(t, "app.deploy", nil, x.deploy(x.startTaskID(t), "web", "x", "run"))
			c.prep(x) // once it asked: the binder reads the box's name too
			x.ts.take()
			x.rt.take()
			rep := x.approve(t, d.ID)
			if rep["ok"] != false || rep["reason"] != "EFFECT_FAILED" || !strings.Contains(fmt.Sprint(rep["error"]), c.want) {
				t.Errorf("the deploy: %v", rep)
			}
			if got := x.appRow(t, "web"); fmt.Sprint(got) != fmt.Sprint(before) || len(x.pod.images) != images {
				t.Errorf("the row changed, or the image no row names stays (%d images, %d before):\n got %v\nwant %v", len(x.pod.images), images, got, before)
			}
			if got := x.ts.take(); !slices.Equal(got, c.calls) {
				t.Errorf("the writes %q, want %q", got, c.calls)
			}
			o := x.order()
			if len(o) == 0 || o[0] != "stop" || o[len(o)-1] != "start" || !x.s.appLive(accounts.App{M: 4}) {
				t.Errorf("the old image doesn't run again: %q", o)
			}
			const its = "https://claude-web.tail1234.ts.net:443/ http://127.0.0.1:45004"
			if c.stays {
				if got, rows := x.ts.urls(), serveTable(t, x.s); !slices.Contains(got, its) || rows[1] != "4 1 service svc:claude-web live" {
					t.Errorf("before the convergence it serves %q, rows %q", got, rows)
				}
				x.ts.before, x.ts.after = nil, nil
				serveNow(t, x.s)
			}
			if got := x.ts.urls(); !slices.Contains(got, had) || slices.Contains(got, its) {
				t.Errorf("it serves %q", got)
			}
			rows := serveTable(t, x.s)
			if len(rows) != c.rows || rows[0] != "4 1 tailnet - live" || c.rows == 2 && rows[1] != "4 1 service svc:claude-web removed" {
				t.Errorf("rows %q", rows)
			}
		})
	}
	// a deploy that changes only the exposure can build an image the app has already: one that fails removes neither the
	// image the app runs nor the one before
	x := newServeRig(t) // with no tag, each Service's write fails
	deploy := func(exposure, body string) reply {
		x.context(t, "x", map[string]string{appspec.ManifestFile: manifest(exposure), "run": "#!/bin/sh\necho " + body + "\n",
			appspec.ContainerfileFile: "FROM " + x.base + "\nCOPY run /app/run\nCMD [\"/app/run\"]\n"})
		_, _, rep := x.approved(t, "web", "x")
		return rep
	}
	deploy("tailnet", "one")
	one := x.appRow(t, "web")["image"]
	for _, has := range []string{"image", "prevImage"} {
		if rep := deploy("service", "one"); rep["ok"] != false || x.appRow(t, "web")[has] != one || x.pod.images[one] == nil {
			t.Errorf("a failed deploy that built the app's %s: %v, row %v, the image kept %v", has, rep, x.appRow(t, "web"), x.pod.images[one] != nil)
		}
		if has == "image" {
			deploy("tailnet", "two")
		}
	}
}

// #749: an entry a deploy dropped that can't be removed keeps the new image from starting, since a human signed for the app
// to be served there no longer: the deploy is executed, the app failed with its alert, and an app.start removes the entry
// first, or fails too. With no tailscale CLI at all nothing serves it, and the app starts.
func TestDeployServeStale(t *testing.T) {
	x := newServeRig(t)
	if rep := x.expose(t, "web", "tailnet", "one"); rep["ok"] != true {
		t.Fatal(rep)
	}
	before := x.ts.before
	x.ts.before = func(cmd string) error {
		before(cmd)
		if strings.HasSuffix(cmd, " off") {
			return errors.New("exit status 1: Another client is changing the serve config; please try again.")
		}
		return nil
	}
	x.rt.take()
	rep := x.expose(t, "web", "none", "two")
	if o := x.order(); rep["ok"] != true || !strings.HasPrefix(x.row(t, "web"), "none failed ") || slices.Contains(o, "start") {
		t.Fatalf("the deploy: %v, row %s, %q", rep, x.row(t, "web"), o)
	}
	if n := strings.Count(x.chain(), `"reason":"app_failed"`); n != 1 {
		t.Errorf("%d ALERT app_failed", n)
	}
	if d := denialOf(t, "app.start", map[string]any{"app": "web"}, x.op("app.start", map[string]any{"app": "web"})); d.Code != "EFFECT_FAILED" || slices.Contains(x.order(), "start") {
		t.Errorf("app.start while the entry stays: %s", d.JSON())
	}
	if got := serveTable(t, x.s); !slices.Equal(got, []string{"4 1 tailnet - live"}) || len(x.ts.urls()) != 1 {
		t.Errorf("rows %q, serving %q", got, x.ts.urls())
	}
	if c := x.s.phoneStatus(); c.State != PhoneOff { // its live row still says the entry is rootd's
		t.Errorf("the serve check: %+v", c)
	}
	x.ts.before = before
	if rep := x.op("app.start", map[string]any{"app": "web"}); rep["ok"] != true || len(x.ts.urls()) != 0 {
		t.Errorf("app.start once the CLI works: %v, serving %q", rep, x.ts.urls())
	}
	if got := x.order(); len(got) != 2 || !strings.HasPrefix(got[0], "tailscale serve --yes --https=10004 off ") || got[1] != "start" {
		t.Errorf("its order %q", got)
	}
	// no CLI on the box: the row stays live, for a Tailscale that comes back
	if rep := x.expose(t, "web", "tailnet", "three"); rep["ok"] != true {
		t.Fatal(rep)
	}
	x.s.tsCLI, x.s.cfg.Tailscale = nil, filepath.Join(x.dir, "none")
	if rep := x.expose(t, "web", "none", "four"); rep["ok"] != true || !strings.HasPrefix(x.row(t, "web"), "none running ") {
		t.Errorf("with no CLI: %v, row %s", rep, x.row(t, "web"))
	}
	if got := serveTable(t, x.s); got[len(got)-1] != "4 1 tailnet - live" {
		t.Errorf("rows %q", got)
	}
}

// #749: a rootd that dies between the serve write and the record leaves an entry no row signs for: the restart settles the
// deploy failed. One that dies after the record leaves the entry the deploy dropped. At the restart whichever comes first
// takes that entry away, once, and never the one the app's row has: the convergence, or appsUp, before it starts the app.
// While it can't, appsUp doesn't start the app.
func TestDeployServeCrash(t *testing.T) {
	for _, c := range []struct {
		point, state, exposure string
		gone                   string // what takes the entry away
	}{
		{"app.deploy.served", "ask failed EFFECT_FAILED -", "tailnet", "serve clear svc:claude-web"},
		{"app.deploy.recorded", "ask executed  -", "service", "serve --yes --https=10004 off"},
	} {
		for _, first := range []string{"the convergence", "appsUp", "appsUp with tailscaled down"} {
			t.Run(c.point+", then "+first, func(t *testing.T) {
				x := newServeRig(t, "tag:a")
				if rep := x.expose(t, "web", "tailnet", "one"); rep["ok"] != true {
					t.Fatal(rep)
				}
				x.context(t, "x", map[string]string{appspec.ManifestFile: manifest("service"), "run": "#!/bin/sh\necho two\n"})
				d := denialOf(t, "app.deploy", nil, x.deploy(x.startTaskID(t), "web", "x", "run"))
				fired := x.crashAt(c.point)
				x.approveOnly(t, x.key, d.ID)
				x.wait()
				if !fired() || len(x.ts.urls()) != 2 {
					t.Fatalf("%s fired %v, serving %q", c.point, fired(), x.ts.urls())
				}
				if st := x.s.phoneStatus(); st.State != PhoneOff { // both have a live row: rootd's own, so nothing to alert on
					t.Errorf("the serve check before the convergence: %+v", st)
				}
				x.restart()
				x.ts.take()
				x.rt.take()
				row, gone := x.row(t, "web"), []string{"tailscale " + c.gone + " | row " + x.row(t, "web"), "start"}
				switch first {
				case "the convergence":
					serveNow(t, x.s)
					x.s.appsUp()
				case "appsUp":
					x.s.appsUp()
				default:
					x.ts.down = true
					x.s.appsUp()
					if got := x.order(); slices.Contains(got, "start") || x.row(t, "web") != strings.Replace(row, "running", "failed", 1) {
						t.Errorf("with tailscaled down: %q, row %s", got, x.row(t, "web"))
					}
					x.ts.down = false
					gone[0] = strings.Replace(gone[0], "running", "failed", 1)
					if rep := x.op("app.start", map[string]any{"app": "web"}); rep["ok"] != true {
						t.Errorf("app.start once it runs: %v", rep)
					}
				}
				if got := x.order(); x.rowKind(d.ID) != c.state || !slices.Equal(got, gone) {
					t.Errorf("after the restart %q:\n got %q\nwant %q", x.rowKind(d.ID), got, gone)
				}
				if got := x.appRow(t, "web")["exposure"]; got != c.exposure || len(x.ts.urls()) != 1 {
					t.Errorf("exposure %s, serving %q", got, x.ts.urls())
				}
				x.ts.take()
				serveNow(t, x.s)
				if got := x.ts.take(); len(got) != 0 {
					t.Errorf("a second convergence wrote %q", got)
				}
			})
		}
	}
}

// serveNow is rootd's start for the serve entries: it returns once nothing is left to do.
func serveNow(t *testing.T, s *server) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.serveStart(ctx)
	if ctx.Err() != nil {
		t.Fatal("the convergence never ended")
	}
}

// exposed gives an agent's app a recorded exposure, as its deploy does.
func exposed(t *testing.T, s *server, agent, name, exposure string) accounts.App {
	t.Helper()
	a := testApp(t, s.db, agent, name)
	if _, err := s.db.Exec(`UPDATE apps SET exposure=? WHERE m=?`, exposure, a.M); err != nil {
		t.Fatal(err)
	}
	a.Exposure = exposure
	return a
}

// #749: the convergence at rootd's start writes each signed entry that is missing, removes each stale one, and leaves one
// that is there alone; it waits for a tailscaled that starts after rootd, makes no CLI call when no app is or was exposed,
// and leaves something else on an app's port for the serve check to call foreign. It drains a Service that tailscale serve
// reset left advertised, and records no removal that the config read back doesn't show, nor one that isn't on disk yet.
func TestServeConverge(t *testing.T) {
	saved := serveRetry
	serveRetry = 10 * time.Millisecond
	t.Cleanup(func() { serveRetry = saved })
	x := newPhoneServer(t)
	ts := newFakeTS("tag:a")
	x.s.tsCLI = func(time.Duration, ...string) ([]byte, error) {
		t.Error("a CLI call with no app exposed")
		return nil, errExit
	}
	serveNow(t, x.s)
	x.s.tsCLI = ts.run
	one, two := exposed(t, x.s, "claude", "web", "tailnet"), exposed(t, x.s, "claude", "api", "service")
	ts.down = true
	go func() {
		time.Sleep(50 * time.Millisecond)
		ts.mu.Lock()
		ts.down = false
		ts.mu.Unlock()
	}()
	serveNow(t, x.s)
	want := []string{"serve --bg --yes --https=10001 http://127.0.0.1:45001", "serve --bg --yes --service=svc:claude-api --https=443 http://127.0.0.1:45002"}
	if got := ts.take(); !slices.Equal(got, want) {
		t.Fatalf("the missing entries: %q", got)
	}
	serveNow(t, x.s)
	if got := ts.take(); len(got) != 0 {
		t.Errorf("entries that are there were written again: %q", got)
	}
	// tailscale serve reset: both come back; with web's exposure gone and api's app retired, neither
	ts.edit(func(sc map[string]any) { clear(sc) })
	serveNow(t, x.s)
	if got := ts.take(); !slices.Equal(got, want) {
		t.Errorf("after a reset: %q", got)
	}
	ts.edit(func(sc map[string]any) { delete(sc, "Services") })
	x.s.db.Exec(`UPDATE apps SET exposure='none' WHERE m=?`, one.M)
	x.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, two.M)
	off := []string{"serve --yes --https=10001 off", "serve drain svc:claude-api"}
	var onDisk []string // what is served, and the rows, at each sync
	sync := serveSync
	serveSync = func() { onDisk = append(onDisk, fmt.Sprint(ts.urls(), serveTable(t, x.s))) }
	t.Cleanup(func() { serveSync = sync })
	ts.mute = true // each exits 0 and removes nothing: the rows stay live
	if err := x.s.serveConverge(); err == nil || strings.Count(err.Error(), "still holds the entry") != 2 || !slices.Equal(ts.take(), off) ||
		!slices.Equal(serveTable(t, x.s), []string{"1 1 tailnet - live", "2 1 service svc:claude-api live"}) {
		t.Errorf("removals that remove nothing: %v, rows %q", err, serveTable(t, x.s))
	}
	ts.mute = false
	if len(onDisk) != 0 {
		t.Errorf("synced for no removal: %q", onDisk)
	}
	serveNow(t, x.s)
	if got := ts.take(); !slices.Equal(got, off) || len(ts.urls()) != 0 {
		t.Errorf("stale entries: %q, serving %q", got, ts.urls())
	}
	if want := []string{"[] [1 1 tailnet - live 2 1 service svc:claude-api live]", "[] [1 1 tailnet - removed 2 1 service svc:claude-api live]"}; !slices.Equal(onDisk, want) {
		t.Errorf("each removal on disk before its row says so:\n got %q\nwant %q", onDisk, want)
	}
	if got := serveTable(t, x.s); !slices.Equal(got, []string{"1 1 tailnet - removed", "2 1 service svc:claude-api removed"}) {
		t.Errorf("rows %q", got)
	}
	// a removed row holds nothing: its entry, made again by hand, is foreign to the check, and rootd leaves it there
	ts.edit(func(sc map[string]any) { put(sc, tsBox, "10001", "http://127.0.0.1:45001") })
	serveNow(t, x.s)
	if st := x.s.phoneStatus(); len(ts.take()) != 0 || st.State != PhoneBad || st.Reason != "port" {
		t.Errorf("a removed row's entry, made by hand: %+v, serving %q", st, ts.urls())
	}
	ts.edit(func(sc map[string]any) { clear(sc) })
	// something else on an app's port, or its own entry on Funnel: never written over, and the check calls it foreign
	exposed(t, x.s, "claude", "db", "tailnet")
	for _, c := range []struct {
		reason, target string
		funnel         bool
	}{{"port", "http://127.0.0.1:5432", false}, {"funnel", "http://127.0.0.1:45003", true}} {
		ts.edit(func(sc map[string]any) {
			put(sc, tsBox, "10003", c.target)
			if c.funnel {
				sc["AllowFunnel"] = map[string]any{tsBox + ":10003": true}
			}
		})
		want := "claude's app db (app-3) is not served: the serve config holds something else at " + tsBox + ":10003"
		if err := x.s.serveConverge(); err == nil || !strings.HasPrefix(err.Error(), want) || len(ts.take()) != 0 {
			t.Errorf("%s at app 3's port: %v", c.reason, err)
		}
		if st := x.s.phoneStatus(); st.State != PhoneBad || st.Reason != c.reason {
			t.Errorf("%s: the serve check: %+v", c.reason, st)
		}
	}
}

// #749: phone setup writes the apps' entries back beside its own two after tailscale serve reset, and is ready with them
// there. One it can't write fails no setup: the reply names it. An entry no row holds refuses setup, which writes nothing.
func TestPhoneSetupApps(t *testing.T) {
	x := newPhoneServer(t)
	ts := newFakeTS("tag:a")
	x.s.tsCLI = ts.run
	exposed(t, x.s, "claude", "web", "tailnet")
	exposed(t, x.s, "claude", "api", "service")
	serveNow(t, x.s)
	if c := x.s.phoneStatus(); c.State != PhoneOff {
		t.Errorf("the apps alone: %+v", c)
	}
	ts.take()
	setup := func() reply { return x.s.admin(request{Op: "phone.setup"}, peer{}) }
	phone := []string{"serve --bg --yes --https=443 http://127.0.0.1:43100", "serve --bg --yes --https=8443 http://127.0.0.1:43200"}
	apps := []string{"serve --bg --yes --https=10001 http://127.0.0.1:45001", "serve --bg --yes --service=svc:claude-api --https=443 http://127.0.0.1:45002"}
	if rep := setup(); rep["ok"] != true || rep["apps"] != nil || !slices.Equal(ts.take(), phone) || x.s.phoneStatus().State != PhoneReady {
		t.Errorf("setup beside the apps: %v, %+v", rep, x.s.phoneStatus())
	}
	ts.edit(func(sc map[string]any) { clear(sc) })
	if rep := setup(); rep["ok"] != true || rep["apps"] != nil || !slices.Equal(ts.take(), slices.Concat(phone, apps)) || len(ts.urls()) != 4 || x.s.phoneStatus().State != PhoneReady {
		t.Errorf("setup after a reset: %v, serving %q", rep, ts.urls())
	}
	ts.edit(func(sc map[string]any) { clear(sc) })
	delete(at(ts.status, "Self"), "Tags")
	rep := setup()
	if rep["ok"] != true || !strings.Contains(fmt.Sprint(rep["apps"]), "--service=svc:claude-api") || !strings.Contains(fmt.Sprint(rep["apps"]), "tagged nodes") ||
		len(ts.urls()) != 3 || x.s.phoneStatus().State != PhoneReady {
		t.Errorf("setup on a box that lost its tag: %v, serving %q", rep, ts.urls())
	}
	ts.take()
	ts.edit(func(sc map[string]any) { put(sc, tsBox, "10009", "http://127.0.0.1:45009") })
	if rep := setup(); rep["ok"] != false || rep["reason"] != "refused" || !strings.Contains(fmt.Sprint(rep["error"]), "(port: ") || len(ts.take()) != 0 {
		t.Errorf("setup over an entry no row holds: %v", rep)
	}
	// rows rootd can't read: no phone approval, and the reason says so
	x.s.db.Exec(`DROP TABLE app_serve`)
	if c := x.s.phoneStatus(); c.State != PhoneBad || c.Reason != "read" || !strings.Contains(c.Detail, "app_serve") {
		t.Errorf("app_serve can't be read: %+v", c)
	}
}

// #749: a deploy binds tailnet and service, with serviceReused empty unless another owner had the Service last: then P
// holds its name, which the approver types beside the exposure. tailnet:443 and a Service with the box's own name are
// FLOOR_NEVER{exposure_443} with no P.
func TestDeployExposure(t *testing.T) {
	x := newServeRig(t, "tag:a")
	bind := func(exposure string) (ops.Denial, map[string]any) {
		t.Helper()
		x.context(t, "x", map[string]string{appspec.ManifestFile: manifest(exposure)})
		before := x.n(t, `SELECT count(*) FROM pending`)
		d := denialOf(t, "app.deploy", nil, x.deploy(x.startTaskID(t), "web", "x", "run"))
		if d.Code != "NEEDS_SIGNATURE" {
			if n := x.n(t, `SELECT count(*) FROM pending`); n != before || len(x.stored(t)) != 0 {
				t.Errorf("%s: a refusal left %d rows and %v", exposure, n-before, x.stored(t))
			}
			return d, nil
		}
		b, _ := x.boundOf(t, d.ID)
		return d, b
	}
	prompts := func(id string) (out []string) {
		t.Helper()
		var op, h string
		var pt sql.NullString
		x.s.db.QueryRow(`SELECT op, h, plaintext FROM pending WHERE id=?`, id).Scan(&op, &h, &pt)
		_, plain := x.boundOf(t, id)
		p, err := loadP(op, h, pt, true)
		if err != nil {
			t.Fatal(err)
		}
		o, _ := ops.Lookup("app.deploy")
		doc, err := render.Single(o, &p.P, plain, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range doc.Prompts {
			out = append(out, q.Want)
		}
		x.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, id)
		return out
	}
	for _, e := range []string{"tailnet", "service"} {
		d, b := bind(e)
		if d.Code != "NEEDS_SIGNATURE" || b["exposure"] != e || b["serviceReused"] != "" {
			t.Fatalf("%s: %s, bound %v", e, d.JSON(), b)
		}
		if p := prompts(d.ID); !slices.Contains(p, e) || slices.Contains(p, "svc:claude-web") {
			t.Errorf("%s: the approver types %q", e, p)
		}
	}
	x.s.db.Exec(`UPDATE cas SET created_at=0`)
	x.s.collectCAS()
	at(x.ts.status, "Self")["DNSName"], x.ts.status["CertDomains"] = "claude-web.tail1234.ts.net.", []any{"claude-web.tail1234.ts.net"}
	for _, e := range []string{"tailnet:443", "service"} {
		if d, _ := bind(e); d.Code != "FLOOR_NEVER" || d.What != "exposure_443" {
			t.Errorf("%s on a box named claude-web: %s", e, d.JSON())
		}
	}
	at(x.ts.status, "Self")["DNSName"], x.ts.status["CertDomains"] = tsBox+".", []any{tsBox}
	// an earlier agent claude, n 7, had the Service; then the new one's own row is the last
	x.s.db.Exec(`INSERT INTO app_serve VALUES(90, 7, 'service', 'svc:claude-web', 1, 2)`)
	d, b := bind("service")
	if b["serviceReused"] != "svc:claude-web" {
		t.Fatalf("a Service another owner had: %s, bound %v", d.JSON(), b)
	}
	if p := prompts(d.ID); !slices.Contains(p, "svc:claude-web") || !slices.Contains(p, "service") {
		t.Errorf("a reused Service: the approver types %q", p)
	}
	if _, b := bind("tailnet"); b["serviceReused"] != "" {
		t.Errorf("tailnet binds serviceReused %v", b["serviceReused"])
	}
	x.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE state='pending'`)
	x.s.db.Exec(`INSERT INTO app_serve VALUES(91, 1, 'service', 'svc:claude-web', 3, 4)`)
	if _, b := bind("service"); b["serviceReused"] != "" {
		t.Errorf("a Service its own agent had last binds serviceReused %v", b["serviceReused"])
	}
	// tailscaled is down, so the box has no name to compare: the deploy asks, and the write compares it
	x.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE state='pending'`)
	x.ts.down = true
	if d, _ := bind("service"); d.Code != "NEEDS_SIGNATURE" {
		t.Errorf("a Service with tailscaled down: %s", d.JSON())
	}
}

// #749: agent.remove takes the entries of the agent's apps off the tailnet and keeps their rows. When it can't, the removal
// still ends, and a new agent of the name that deploys the same Service removes the old entry first, so the new one
// never leads to the old app's port.
func TestServeRetire(t *testing.T) {
	x := newServeRig(t, "tag:a")
	x.s.store = func(accounts.Agent, uint64) error { return nil }
	x.s.nested = func(string) ([]string, error) { return nil, nil }
	x.s.tasks.cfg.Btrfs = nil // its accounts don't know re, and nothing here looks at a snapshot
	x.s.cfg.EgressDir, x.s.cfg.ArchiveDir = filepath.Join(x.dir, "egress"), filepath.Join(x.dir, "archive")
	agent := func(op, name string) reply {
		return x.s.admin(request{Op: op, Args: []byte(`{"name":"` + name + `"}`)}, peer{})
	}
	for _, fails := range []bool{false, true} {
		if rep := agent("agent.add", "re"); rep["ok"] != true {
			t.Fatal(rep)
		}
		a, b := exposed(t, x.s, "re", "web", "service"), exposed(t, x.s, "re", "api", "tailnet")
		serveNow(t, x.s)
		if len(x.ts.urls()) != 2 {
			t.Fatalf("serving %q", x.ts.urls())
		}
		x.ts.take()
		x.ts.before = func(cmd string) error {
			x.locked(t, cmd)
			if fails {
				return errors.New("exit status 1")
			}
			return nil
		}
		if rep := agent("agent.remove", "re"); rep["ok"] != true {
			t.Fatal(rep)
		}
		off := []string{fmt.Sprintf("serve --yes --https=%d off", 10000+b.M), "serve clear svc:re-web"}
		got := x.ts.take()
		slices.Sort(got)
		slices.Sort(off)
		if !slices.Equal(got, off) || (len(x.ts.urls()) == 0) == fails {
			t.Errorf("fails %v: agent.remove ran %q, serving %q", fails, got, x.ts.urls())
		}
		if !fails {
			continue
		}
		x.ts.before = nil
		if rep := agent("agent.add", "re"); rep["ok"] != true {
			t.Fatal(rep)
		}
		c := testApp(t, x.s.db, "re", "web")
		if err := x.s.serveWrite(c, "service"); err != nil {
			t.Fatal(err)
		}
		want := []string{"serve clear svc:re-web", fmt.Sprintf("serve --bg --yes --service=svc:re-web --https=443 http://127.0.0.1:%d", 45000+c.M)}
		if got := x.ts.take(); !slices.Equal(got, want) || c.M == a.M {
			t.Errorf("the new agent's write: %q", got)
		}
		// the next start removes what the old agent left, and its removed row of the Service doesn't touch the new agent's
		if _, err := x.s.db.Exec(`UPDATE apps SET exposure='service' WHERE m=?`, c.M); err != nil {
			t.Fatal(err)
		}
		serveNow(t, x.s)
		if got := x.ts.take(); !slices.Equal(got, off[:1]) {
			t.Errorf("a start with the new agent's Service: %q", got)
		}
	}
	// a retired app gets no entry, whatever a deploy still in flight asks for
	last := testApp(t, x.s.db, "re", "late")
	if _, err := x.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, last.M); err != nil {
		t.Fatal(err)
	}
	x.ts.take()
	if err := x.s.serveWrite(last, "tailnet"); err == nil || !strings.Contains(err.Error(), "the app is gone") || len(x.ts.take()) != 0 {
		t.Errorf("an entry for a retired app: %v", err)
	}
}
