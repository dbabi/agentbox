package rootd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ntfy"
)

// The Tailscale serve check (ARCHITECTURE.md §5.4 Origin isolation, #344). The phone path holds only while :443 on
// the box's tailnet name has exactly one handler, / to approvald, and :8443 exactly one, / to the ntfy front, and
// everything else is the exact entry of a live app_serve row (appserve.go, #749). rootd is the only writer and checker
// of that config, and reads Tailscale's state fresh each time: at its start, before each approve.sock call, and for
// phone.status, which agentbox os health asks.

// TailscaleCLI is the CLI Tailscale's package installs. AGENTBOX_TEST_TAILSCALE names a stand-in on test VMs.
const TailscaleCLI = "/usr/bin/tailscale"

// The phone path's states. Any state but PhoneReady refuses every phone call; CLI approvals never ask.
const (
	PhoneOff   = "off"   // no CLI, tailscaled not running, or a serve config that is empty but for the apps' entries
	PhoneReady = "ready" // the exact serve config, and every other condition the phone path needs
	PhoneBad   = "bad"   // anything else: an ALERT phone_serve, and at most one ntfy alert an hour
)

// PhoneCheck is one serve check: its state, the box's tailnet name once Tailscale gives a good one, and why. Reason
// is one word of a fixed set, for bad only; Detail names the field or the failed read.
type PhoneCheck struct {
	State  string `json:"state"`
	Box    string `json:"box,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// phoneServe is the serve config the phone path needs, one entry per port, which tailscale serve --bg --yes
// --https=<port> <target> writes: approvald on 443, the ntfy front on 8443. An app's entry is a serveEntry.
var phoneServe = []struct{ port, target string }{{"443", "http://127.0.0.1:43100"}, {"8443", "http://127.0.0.1:43200"}}

// tsTimeout and tsMax bound each read of the check; a tailscale serve write gets tsWrite.
const (
	tsTimeout = 5 * time.Second
	tsMax     = 1 << 20
	tsWrite   = 30 * time.Second
)

// tsStatus and tsPrefs are the fields of `tailscale status --json` and `tailscale debug prefs` the check reads.
type tsStatus struct {
	BackendState   string
	Self           *struct{ DNSName string }
	CurrentTailnet *struct{ MagicDNSEnabled bool }
	CertDomains    []string
}

type tsPrefs struct {
	RunSSH, RunWebClient bool
	OperatorUser         string
	AdvertiseServices    []string
}

// tsRead is one fresh read of Tailscale's state, with the live app_serve rows. off says why the phone path is off before
// any check (no CLI, which sets none too, or tailscaled not running); read is a read that failed while tailscaled runs,
// which makes the check bad.
type tsRead struct {
	off, read string
	none      bool
	status    tsStatus
	serve     map[string]any
	prefs     tsPrefs
	apps      []serveEntry
}

// tailscale runs the CLI at path with args: d at most, 1 MiB of output at most, and only LC_ALL and PATH in its
// environment, so no TS_ variable points it elsewhere. A failure's error ends with the start of its stderr.
func tailscale(path string, d time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	c.WaitDelay = time.Second
	out, errb := &capped{max: tsMax}, &head{max: 256}
	c.Stdout, c.Stderr = out, errb
	err := c.Run()
	switch {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("timed out after %v", d)
	case out.over:
		return nil, errors.New("printed over 1 MiB")
	case err != nil && len(errb.b) > 0:
		err = fmt.Errorf("%w: %s", err, escaped(strings.Join(strings.Fields(string(errb.b)), " ")))
	}
	return out.b, err
}

// head keeps the first max bytes written to it and takes the rest: a reader of stderr that stopped early would end the program
// by SIGPIPE.
type head struct {
	b   []byte
	max int
}

func (h *head) Write(p []byte) (int, error) {
	h.b = append(h.b, p[:min(len(p), h.max-len(h.b))]...)
	return len(p), nil
}

// tsPath is the tailscale CLI rootd runs.
func (s *server) tsPath() string {
	if s.cfg.Tailscale != "" {
		return s.cfg.Tailscale
	}
	return TailscaleCLI
}

// tsRun runs the CLI at tsPath with args for at most d, or a test's stand-in (tsCLI).
func (s *server) tsRun(d time.Duration, args ...string) ([]byte, error) {
	if s.tsCLI != nil {
		return s.tsCLI(d, args...)
	}
	return tailscale(s.tsPath(), d, args...)
}

// readTailscale reads Tailscale's state for the check, each read for at most tsTimeout, and the live app_serve rows. No
// CLI at tsPath is off.
func (s *server) readTailscale() tsRead {
	if s.tsCLI == nil {
		if _, err := os.Stat(s.tsPath()); errors.Is(err, fs.ErrNotExist) {
			return tsRead{off: "no tailscale CLI at " + s.tsPath(), none: true}
		}
	}
	r := readWith(func(args ...string) ([]byte, error) { return s.tsRun(tsTimeout, args...) })
	if r.off+r.read == "" {
		var err error
		if r.apps, err = s.serveRows(`true`); err != nil {
			return tsRead{read: "rootd.db's app_serve rows: " + err.Error()}
		}
	}
	return r
}

// readWith is readTailscale with run standing in for the CLI. status fails with an exit status when tailscaled does
// not answer: the phone path is off.
func readWith(run func(args ...string) ([]byte, error)) tsRead {
	b, err := run("status", "--json", "--peers=false")
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return tsRead{off: "tailscaled is not running: tailscale status: " + err.Error()}
	}
	var r tsRead
	if err == nil {
		err = decodeTS(b, &r.status)
	}
	if err != nil {
		return tsRead{read: "tailscale status --json: " + err.Error()}
	}
	if r.status.BackendState != "Running" {
		return tsRead{off: fmt.Sprintf("tailscaled is %q, not Running", r.status.BackendState)}
	}
	if b, err = run("serve", "status", "--json"); err == nil {
		r.serve, err = decodeServe(b)
	}
	if err != nil {
		return tsRead{read: "tailscale serve status --json: " + err.Error()}
	}
	if b, err = run("debug", "prefs"); err == nil {
		err = decodeTS(b, &r.prefs)
	}
	if err != nil {
		return tsRead{read: "tailscale debug prefs: " + err.Error()}
	}
	return r
}

// decodeTS decodes one JSON value, and nothing after it, into v.
func decodeTS(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}

// decodeServe decodes a serve config as generic JSON, numbers kept exact; null is the empty config.
func decodeServe(b []byte) (map[string]any, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("more than one JSON value")
	}
	m, ok := v.(map[string]any)
	if !ok && v != nil {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// zero is Tailscale's absent or zero field: null, false, 0, "", [] or {}.
func zero(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == ""
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// emptyServe says every field of a serve config is absent or zero: tailscale serve reset, or no phone setup yet.
func emptyServe(sc map[string]any) bool {
	for _, v := range sc {
		if !zero(v) {
			return false
		}
	}
	return true
}

// boxOf is the box's tailnet name, Self.DNSName lowercased with no trailing dot, or why it has none.
func boxOf(st tsStatus) (string, string) {
	if st.Self == nil {
		return "", "tailscale status has no Self"
	}
	box := strings.ToLower(strings.TrimSuffix(st.Self.DNSName, "."))
	if !ntfy.BoxOK(box) {
		return "", fmt.Sprintf("the box's tailnet name %q is not <name>.<tailnet>.ts.net", st.Self.DNSName)
	}
	return box, ""
}

// phoneCheck decides the state from one read and the box phone setup recorded ("" for none, or for a check that
// ignores it). Each condition the phone path needs has its own reason. The apps' exact entries come out of the serve
// config first (lessApps): an app alone turns no phone path on, and one that is missing makes none bad.
func phoneCheck(r tsRead, recorded string) PhoneCheck {
	switch {
	case r.off != "":
		return PhoneCheck{State: PhoneOff, Detail: r.off}
	case r.read != "":
		return PhoneCheck{State: PhoneBad, Reason: "read", Detail: r.read}
	case emptyServe(r.serve):
		return PhoneCheck{State: PhoneOff, Detail: "the serve config is empty"}
	}
	box, why := boxOf(r.status)
	if why != "" {
		return PhoneCheck{State: PhoneBad, Reason: "name", Detail: why}
	}
	serve := lessApps(r.serve, box, r.apps)
	if emptyServe(serve) {
		return PhoneCheck{State: PhoneOff, Detail: "the serve config holds only apps' entries"}
	}
	c := PhoneCheck{State: PhoneBad, Box: box}
	switch {
	case recorded != "" && recorded != box:
		c.Reason, c.Detail = "renamed", "phone setup was for "+recorded+", and the box is "+box+" now: run agentbox phone setup again"
	case r.status.CurrentTailnet == nil || !r.status.CurrentTailnet.MagicDNSEnabled:
		c.Reason, c.Detail = "magicdns", "MagicDNS is off"
	case !slices.Contains(r.status.CertDomains, box):
		c.Reason, c.Detail = "cert", "no HTTPS certificate is for "+box
	case r.prefs.OperatorUser != "":
		c.Reason, c.Detail = "operator", fmt.Sprintf("Tailscale has the operator user %q", r.prefs.OperatorUser)
	case r.prefs.RunSSH:
		c.Reason, c.Detail = "ssh", "Tailscale SSH is on (RunSSH)"
	case r.prefs.RunWebClient:
		c.Reason, c.Detail = "webclient", "the Tailscale web client is on (RunWebClient)"
	default:
		c.Reason, c.Detail = serveCheck(serve, box, false)
	}
	if c.Reason == "" {
		return PhoneCheck{State: PhoneReady, Box: box}
	}
	return c
}

// serveCheck compares a serve config, less its apps' entries, with phoneServe on box: "" when it is exactly that, with
// every other field absent or zero, else a reason and the field. own takes either entry alone too: phone setup's
// "agentbox's own".
func serveCheck(sc map[string]any, box string, own bool) (string, string) {
	want := map[string]string{}
	for _, e := range phoneServe {
		want[e.port] = e.target
	}
	tcp, web := map[string]bool{}, map[string]bool{}
	for _, k := range slices.Sorted(maps.Keys(sc)) {
		v := sc[k]
		if zero(v) {
			continue
		}
		m, isObj := v.(map[string]any)
		switch k {
		case "AllowFunnel":
			return "funnel", "AllowFunnel is set: Funnel serves the box to the internet"
		case "Services":
			return "service", "Services is set: the box hosts a Tailscale Service"
		case "Foreground":
			return "foreground", "Foreground is set: a tailscale serve runs in the foreground"
		case "TCP":
			if !isObj {
				return "field", "TCP is not an object"
			}
			for _, port := range slices.Sorted(maps.Keys(m)) {
				if want[port] == "" {
					return "port", fmt.Sprintf("TCP has port %q", port)
				}
				if h, ok := m[port].(map[string]any); !ok || h["HTTPS"] != true || len(nonZero(h, "HTTPS")) > 0 {
					return "handler", "TCP " + port + " is not HTTPS alone"
				}
				tcp[port] = true
			}
		case "Web":
			if !isObj {
				return "field", "Web is not an object"
			}
			for _, hp := range slices.Sorted(maps.Keys(m)) {
				host, port, err := net.SplitHostPort(hp)
				switch {
				case err != nil:
					return "field", fmt.Sprintf("Web has %q", hp)
				case host != box:
					return "renamed", fmt.Sprintf("Web has %q, not the box's %s", hp, box)
				case want[port] == "":
					return "port", fmt.Sprintf("Web has %q", hp)
				}
				if r, d := webCheck(m[hp], hp, want[port]); r != "" {
					return r, d
				}
				web[port] = true
			}
		default:
			return "field", fmt.Sprintf("%q is set", k)
		}
	}
	for _, e := range phoneServe {
		if tcp[e.port] != web[e.port] || !own && !tcp[e.port] {
			return "missing", "no HTTPS " + e.port + " / to " + e.target
		}
	}
	return "", ""
}

// webCheck checks one Web entry: one handler, at /, that proxies to target and does nothing else.
func webCheck(v any, hp, target string) (string, string) {
	w, ok := v.(map[string]any)
	if !ok {
		return "field", "Web " + hp + " is not an object"
	}
	if f := nonZero(w, "Handlers"); len(f) > 0 {
		return "field", fmt.Sprintf("Web %s has %q", hp, f[0])
	}
	hs, ok := w["Handlers"].(map[string]any)
	if !ok || hs["/"] == nil {
		return "handler", "Web " + hp + " has no / handler"
	}
	for _, mount := range slices.Sorted(maps.Keys(hs)) {
		if mount != "/" {
			return "mount", fmt.Sprintf("Web %s mounts %q", hp, mount)
		}
	}
	h, ok := hs["/"].(map[string]any)
	if !ok {
		return "handler", "Web " + hp + " / is not an object"
	}
	if f := nonZero(h, "Proxy"); len(f) > 0 {
		return "handler", fmt.Sprintf("Web %s / has %q", hp, f[0])
	}
	if p, _ := h["Proxy"].(string); p != target {
		return "target", fmt.Sprintf("Web %s / proxies to %q, not %s", hp, h["Proxy"], target)
	}
	return "", ""
}

// nonZero is m's keys, but known, whose values are not zero, sorted.
func nonZero(m map[string]any, known string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k != known && !zero(m[k]) {
			out = append(out, k)
		}
	}
	return out
}

// phoneState is the serve check's memory: the last state it logged and the last bad reason it ALERTed, so each new
// one logs once; setup is held by whatever writes the serve config, one phone.setup, deploy or convergence at a time,
// and each check waits for a running one.
type phoneState struct {
	mu          sync.Mutex
	last, alert string
	setup       sync.RWMutex
}

// foreign are the serve check's reasons for content on the box's name that isn't approvald's or the ntfy front's: a
// page served there, even once, may have left a service worker in a browser that controls the box's origin from then
// on, whatever approvald serves. Each one taints the origin until phone setup runs again (originTainted, #646).
var foreign = map[string]bool{"mount": true, "handler": true, "target": true, "field": true, "funnel": true, "service": true, "foreground": true}

// originTainted is the reason of a check that would be ready but for the phone record's tainted mark.
const originTainted = "origin_tainted"

// phoneStatus runs the serve check now and reports it: a state change logs one line, and each new bad reason raises
// one ALERT phone_serve, in the journal and audit, and an ntfy alert, at most one an hour (taskAlert). The first
// check that sees foreign content records it in the phone record, with the box's name; from then on a check that
// would be ready is bad origin_tainted, until phone setup writes the record again.
func (s *server) phoneStatus() PhoneCheck {
	s.phone.setup.RLock() // a setup half done has one serve entry of two: bad, and a false ALERT
	defer s.phone.setup.RUnlock()
	rec, err := ntfy.ReadPhone(ntfy.PhonePath)
	c := phoneCheck(s.readTailscale(), rec.Box)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && c.State == PhoneReady {
		c = PhoneCheck{State: PhoneBad, Box: c.Box, Reason: "record", Detail: err.Error()}
	}
	switch {
	case c.State == PhoneBad && foreign[c.Reason] && rec.Tainted == "" && (err == nil || errors.Is(err, fs.ErrNotExist)):
		if rec.Box == "" {
			rec.Box = c.Box // no setup yet: a phone that saw this page would carry its worker into the setup to come
		}
		rec.Tainted = c.Reason + ": " + c.Detail
		if werr := ntfy.WritePhone(ntfy.PhonePath, rec); werr != nil {
			log.Printf("phone: the record of foreign content on %s: %v; the next check tries again", c.Box, werr)
		}
	case c.State == PhoneReady && rec.Tainted != "":
		c = PhoneCheck{State: PhoneBad, Box: c.Box, Reason: originTainted, Detail: "content other than approvald's was served on the box's name (" +
			rec.Tainted + "), and may have left a service worker in the phone's browser: clear the box's website data in the phone's browser, " +
			"then run agentbox phone setup again"}
	}
	s.phone.mu.Lock()
	defer s.phone.mu.Unlock()
	if k := c.State + " " + c.Box; k != s.phone.last {
		s.phone.last = k
		log.Printf("phone: %s %s %s", c.State, c.Box, c.Detail)
	}
	if c.State != PhoneBad {
		s.phone.alert = ""
		return c
	}
	if k := c.Reason + ": " + c.Detail; k != s.phone.alert {
		s.phone.alert = k
		log.Printf("ALERT phone_serve: %s; phone approvals are refused, CLI approvals still work", k)
		if s.audit != nil {
			go s.audit(map[string]any{"type": "ALERT", "reason": "phone_serve", "what": c.Reason})
		}
		s.taskAlert("", "phone_serve", "agentbox: phone", "the Tailscale serve check failed ("+c.Reason+"), so phone approvals are refused; "+
			"CLI approvals still work. agentbox phone status names the field")
	}
	return c
}

// phoneReady is the serve check before each approve.sock call (§5.4): the box, and whether phone calls may go ahead.
// A failed check refuses them; CLI approvals never call it.
func (s *server) phoneReady() (string, bool) {
	c := s.phoneStatus()
	return c.Box, c.State == PhoneReady
}

// serveRefusal is why nothing can be served on the box's tailnet name, "" if it can, and that name.
func serveRefusal(r tsRead) (string, string) {
	switch {
	case r.off != "":
		return "", r.off + ": install Tailscale from its own instructions and log in first"
	case r.read != "":
		return "", r.read
	}
	box, why := boxOf(r.status)
	switch {
	case why != "":
	case r.status.CurrentTailnet == nil || !r.status.CurrentTailnet.MagicDNSEnabled:
		why = "MagicDNS is off: turn it on in the tailnet's DNS settings"
	case !slices.Contains(r.status.CertDomains, box):
		why = "HTTPS certificates are off, or none is for " + box + ": turn them on in the tailnet's DNS settings"
	}
	return box, why
}

// setupRefusal is why phone setup must not touch the box, "" if it may, and the box's name.
func setupRefusal(r tsRead) (string, string) {
	box, why := serveRefusal(r)
	switch {
	case why != "":
	case r.prefs.OperatorUser != "":
		why = fmt.Sprintf("Tailscale has the operator user %q, who could change the serve config: tailscale set --operator=", r.prefs.OperatorUser)
	case r.prefs.RunSSH:
		why = "Tailscale SSH is on, and its logins bypass the box's sshd: tailscale set --ssh=false"
	case r.prefs.RunWebClient:
		why = "the Tailscale web client is on: tailscale set --webclient=false"
	default:
		if reason, d := serveCheck(lessApps(r.serve, box, r.apps), box, true); reason != "" {
			why = "the serve config holds more than agentbox's own entries (" + reason + ": " + d + "): remove them, or run tailscale serve reset"
		}
	}
	return box, why
}

// phoneSetup is phone.setup{rotateToken?} (agentbox phone setup, #344). It refuses, writing nothing, unless setupRefusal
// passes. Then INTENT, the two tailscale serve entries and the apps' (serveConverge, #749), a read-back that must be
// ready, ntfy's base URL and its read-only phone user (phoneNtfy), control/phone.json and RESULT. The token and the
// alert topic are in the reply only. The new record has no tainted mark; the reply names the one the old record had, for
// the CLI's warning (#646), and what went wrong with an app's entry, which fails no setup.
func (s *server) phoneSetup(r request) reply {
	s.phone.setup.Lock()
	defer s.phone.setup.Unlock()
	box, why := setupRefusal(s.readTailscale())
	if why != "" {
		return reply{"ok": false, "reason": "refused", "error": "phone setup: " + why}
	}
	args := map[string]any{}
	if r.RotateToken {
		args["rotateToken"] = true
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "phone.setup", "origin": "admin", "args": args}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	old, _ := ntfy.ReadPhone(ntfy.PhonePath) // its tainted mark, which the reply names: the setup clears it
	topic, token, apps, err := s.phoneApply(box, r.RotateToken)
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed", "outputs": map[string]any{"box": box}}
	if err != nil {
		res = map[string]any{"type": "RESULT", "opId": id, "status": "failed", "detail": trunc(err.Error(), 1024)} // the sink's cap
	}
	aerr := s.audit(res)
	if err != nil {
		return reply{"ok": false, "error": "phone setup: " + err.Error()}
	}
	if aerr != nil {
		return reply{"ok": false, "error": "phone setup ran, but its audit RESULT was not ACKed: " + aerr.Error() + "; run it again for the token"}
	}
	log.Printf("phone.setup: %s is ready; ntfy's base URL is %s", box, ntfy.BaseURL(box))
	rep := reply{"ok": true, "box": box, "server": ntfy.BaseURL(box), "topic": topic, "token": token}
	if old.Tainted != "" {
		rep["tainted"] = old.Tainted
	}
	if apps != nil {
		log.Printf("phone.setup: the apps' serve entries: %s", escaped(apps.Error()))
		rep["apps"] = trunc(apps.Error(), 4096)
	}
	return rep
}

// phoneApply is phone setup's effect, after its INTENT: it returns the alert topic and the phone user's token, and what
// it could not do about the apps' serve entries.
func (s *server) phoneApply(box string, rotate bool) (topic, token string, apps, err error) {
	for _, e := range phoneServe {
		if _, err := s.tsRun(tsWrite, "serve", "--bg", "--yes", "--https="+e.port, e.target); err != nil {
			return "", "", nil, fmt.Errorf("tailscale serve --https=%s: %v", e.port, err)
		}
	}
	apps = s.serveConverge()
	if c := phoneCheck(s.readTailscale(), ""); c.State != PhoneReady || c.Box != box {
		return "", "", apps, fmt.Errorf("the serve config read back %s (%s: %s), not ready for %s", c.State, c.Reason, c.Detail, box)
	}
	nt := s.cfg.PhoneNtfy
	if nt == nil {
		nt = phoneNtfyUnit
	}
	if topic, token, err = nt(box, rotate); err != nil {
		return "", "", apps, err
	}
	return topic, token, apps, ntfy.WritePhone(ntfy.PhonePath, ntfy.Phone{Box: box})
}

// phoneNtfyUnit runs `agentbox ntfy phone` in a transient unit, since rootd's sandbox keeps /etc and ntfy's state
// read-only: it points ntfy's base URL at box and keeps the read-only phone user. The unit prints the alert topic and
// the user's token on stdout, which --pipe makes this process's own; its errors never hold either, and are redacted.
func phoneNtfyUnit(box string, rotate bool) (string, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	argv := []string{"systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec"}
	for _, p := range []string{"ProtectSystem=strict", "ReadWritePaths=/etc/ntfy /var/lib/ntfy", "ProtectHome=yes", "PrivateTmp=yes", "RuntimeMaxSec=120"} {
		argv = append(argv, "-p", p)
	}
	argv = append(argv, exe, "ntfy", "phone", "--box", box)
	if rotate {
		argv = append(argv, "--rotate-token")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, errb := &capped{max: 4096}, &capped{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		// redacted before it is cut, so no part of a token survives; short enough for the RESULT's detail (1 KiB)
		msg := ntfy.Redact(string(bytes.TrimSpace(errb.b)))
		return "", "", fmt.Errorf("the ntfy unit failed: %v: %s", err, msg[:min(len(msg), 512)])
	}
	if l := strings.Split(strings.TrimSuffix(string(out.b), "\n"), "\n"); len(l) == 2 && ntfy.TopicOK(l[0]) && ntfy.TokenOK(l[1]) {
		return l[0], l[1], nil
	}
	return "", "", errors.New("the ntfy unit printed no topic and token")
}
