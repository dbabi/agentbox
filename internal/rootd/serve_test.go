package rootd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ntfy"
)

const tsBox = "box.tail1234.ts.net"

// tsStatusJSON, tsServeJSON and tsPrefsJSON are a ready box as the tailscale CLI prints it, with fields the check
// ignores. edit changes one decoded copy.
func tsStatusJSON(edit func(m map[string]any)) []byte {
	m := map[string]any{"Version": "1.92.3", "TUN": true, "BackendState": "Running", "HaveNodeKey": true, "AuthURL": "",
		"TailscaleIPs": []any{"100.101.102.103"}, "Self": map[string]any{"ID": "n1", "HostName": "box", "DNSName": tsBox + ".", "OS": "linux", "Online": true},
		"Health": []any{}, "MagicDNSSuffix": "tail1234.ts.net",
		"CurrentTailnet": map[string]any{"Name": "owner@example.com", "MagicDNSSuffix": "tail1234.ts.net", "MagicDNSEnabled": true},
		"CertDomains":    []any{tsBox}, "Peer": nil, "User": nil}
	return tsEdit(m, edit)
}

func tsServeJSON(edit func(m map[string]any)) []byte {
	m := map[string]any{"TCP": map[string]any{"443": map[string]any{"HTTPS": true}, "8443": map[string]any{"HTTPS": true}},
		"Web": map[string]any{
			tsBox + ":443":  map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:43100"}}},
			tsBox + ":8443": map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:43200"}}}}}
	return tsEdit(m, edit)
}

func tsPrefsJSON(edit func(m map[string]any)) []byte {
	m := map[string]any{"ControlURL": "https://controlplane.tailscale.com", "RouteAll": false, "CorpDNS": true, "RunSSH": false,
		"RunWebClient": false, "WantRunning": true, "LoggedOut": false, "NetfilterMode": 2, "AutoUpdate": map[string]any{"Check": true, "Apply": false}}
	return tsEdit(m, edit)
}

func tsEdit(m map[string]any, edit func(map[string]any)) []byte {
	if edit != nil {
		edit(m)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return b
}

// at is the map at a path of keys in m.
func at(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		m = m[k].(map[string]any)
	}
	return m
}

// readOf is the read the check makes of the three outputs, as readWith decodes them.
func readOf(status, serve, prefs []byte) tsRead {
	return readWith(func(args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "status --json --peers=false":
			return status, nil
		case "serve status --json":
			return serve, nil
		case "debug prefs":
			return prefs, nil
		}
		return nil, fmt.Errorf("unexpected tailscale %q", args)
	})
}

// #344: the exact config, on a box with MagicDNS, its certificate, no operator, and Tailscale SSH and the web client
// off, is ready, also with every other field zero; the name is Self.DNSName lowercased without its trailing dot.
func TestPhoneCheckReady(t *testing.T) {
	for name, r := range map[string]tsRead{
		"as the CLI prints it": readOf(tsStatusJSON(nil), tsServeJSON(nil), tsPrefsJSON(nil)),
		"an upper-case name, no trailing dot": readOf(tsStatusJSON(func(m map[string]any) { at(m, "Self")["DNSName"] = "Box.Tail1234.TS.net" }),
			tsServeJSON(nil), tsPrefsJSON(nil)),
		"other fields zero": readOf(tsStatusJSON(nil), tsServeJSON(func(m map[string]any) {
			m["AllowFunnel"], m["Services"], m["Foreground"], m["ETag"] = map[string]any{}, nil, map[string]any{}, ""
			at(m, "TCP", "443")["HTTP"], at(m, "TCP", "443")["TCPForward"], at(m, "TCP", "8443")["ProxyProtocol"] = false, "", 0
			at(m, "Web", tsBox+":443")["Other"] = []any{}
			at(m, "Web", tsBox+":443", "Handlers", "/")["Text"], at(m, "Web", tsBox+":8443", "Handlers", "/")["AcceptAppCaps"] = "", nil
		}), tsPrefsJSON(func(m map[string]any) { m["OperatorUser"] = "" })),
	} {
		if c := phoneCheck(r, tsBox); c != (PhoneCheck{State: PhoneReady, Box: tsBox}) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// #344: each tamper is bad with its own reason, and the other off and bad cases each have theirs.
func TestPhoneCheckTampers(t *testing.T) {
	serve := func(f func(m map[string]any)) tsRead {
		return readOf(tsStatusJSON(nil), tsServeJSON(f), tsPrefsJSON(nil))
	}
	status := func(f func(m map[string]any)) tsRead {
		return readOf(tsStatusJSON(f), tsServeJSON(nil), tsPrefsJSON(nil))
	}
	prefs := func(f func(m map[string]any)) tsRead {
		return readOf(tsStatusJSON(nil), tsServeJSON(nil), tsPrefsJSON(f))
	}
	web443 := func(f func(h map[string]any)) tsRead {
		return serve(func(m map[string]any) { f(at(m, "Web", tsBox+":443", "Handlers")) })
	}
	renamed := func(m map[string]any) {
		at(m, "Self")["DNSName"], m["CertDomains"] = "newname.tail1234.ts.net.", []any{"newname.tail1234.ts.net"}
	}
	for _, c := range []struct {
		name     string
		r        tsRead
		recorded string
		state    string
		reason   string
	}{
		{"a /x mount on 443", web443(func(h map[string]any) { h["/x"] = map[string]any{"Proxy": "http://127.0.0.1:43100"} }), "", PhoneBad, "mount"},
		{"a Text handler", web443(func(h map[string]any) { h["/"] = map[string]any{"Text": "hi"} }), "", PhoneBad, "handler"},
		{"a Path handler", web443(func(h map[string]any) { h["/"] = map[string]any{"Path": "/srv"} }), "", PhoneBad, "handler"},
		{"a proxy and a Text", web443(func(h map[string]any) { h["/"].(map[string]any)["Text"] = "hi" }), "", PhoneBad, "handler"},
		{"a redirect", web443(func(h map[string]any) { h["/"].(map[string]any)["Redirect"] = "https://example.com" }), "", PhoneBad, "handler"},
		{"forwarded app capabilities", web443(func(h map[string]any) { h["/"].(map[string]any)["AcceptAppCaps"] = []any{"example.com/cap/x"} }), "", PhoneBad, "handler"},
		{"another target", web443(func(h map[string]any) { h["/"].(map[string]any)["Proxy"] = "http://127.0.0.1:45001" }), "", PhoneBad, "target"},
		{"the targets swapped", serve(func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers", "/")["Proxy"], at(m, "Web", tsBox+":8443", "Handlers", "/")["Proxy"] = "http://127.0.0.1:43200", "http://127.0.0.1:43100"
		}), "", PhoneBad, "target"},
		{"a third port", serve(func(m map[string]any) {
			at(m, "TCP")["10000"] = map[string]any{"HTTPS": true}
			at(m, "Web")[tsBox+":10000"] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:45001"}}}
		}), "", PhoneBad, "port"},
		{"a third Web port alone", serve(func(m map[string]any) {
			at(m, "Web")[tsBox+":10000"] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:45001"}}}
		}), "", PhoneBad, "port"},
		{"TCP forwarding on 443", serve(func(m map[string]any) { at(m, "TCP")["443"] = map[string]any{"TCPForward": "127.0.0.1:22"} }), "", PhoneBad, "handler"},
		{"plain HTTP on 8443", serve(func(m map[string]any) { at(m, "TCP")["8443"] = map[string]any{"HTTP": true} }), "", PhoneBad, "handler"},
		{"HTTPS and TLS termination", serve(func(m map[string]any) { at(m, "TCP", "443")["TerminateTLS"] = tsBox }), "", PhoneBad, "handler"},
		{"Funnel", serve(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":443": true} }), "", PhoneBad, "funnel"},
		{"a Service", serve(func(m map[string]any) {
			m["Services"] = map[string]any{"svc:x": map[string]any{"TCP": map[string]any{"443": map[string]any{"HTTPS": true}}}}
		}), "", PhoneBad, "service"},
		{"a foreground serve", serve(func(m map[string]any) { m["Foreground"] = map[string]any{"s1": map[string]any{}} }), "", PhoneBad, "foreground"},
		{"an unknown field", serve(func(m map[string]any) { m["Tun"] = true }), "", PhoneBad, "field"},
		{"an unknown field in a Web entry", serve(func(m map[string]any) { at(m, "Web", tsBox+":8443")["Extra"] = 1 }), "", PhoneBad, "field"},
		{"no 8443", serve(func(m map[string]any) { delete(at(m, "TCP"), "8443"); delete(at(m, "Web"), tsBox+":8443") }), "", PhoneBad, "missing"},
		{"8443 in TCP alone", serve(func(m map[string]any) { delete(at(m, "Web"), tsBox+":8443") }), "", PhoneBad, "missing"},
		{"no / handler", web443(func(h map[string]any) { delete(h, "/") }), "", PhoneBad, "handler"},
		{"an operator", prefs(func(m map[string]any) { m["OperatorUser"] = "boxadmin" }), "", PhoneBad, "operator"},
		{"Tailscale SSH on", prefs(func(m map[string]any) { m["RunSSH"] = true }), "", PhoneBad, "ssh"},
		{"the web client on", prefs(func(m map[string]any) { m["RunWebClient"] = true }), "", PhoneBad, "webclient"},
		{"a rename: the serve config names the old name", status(renamed), "", PhoneBad, "renamed"},
		{"a rename: setup was for the old name", readOf(tsStatusJSON(renamed), bytes.ReplaceAll(tsServeJSON(nil), []byte(tsBox), []byte("newname.tail1234.ts.net")),
			tsPrefsJSON(nil)), tsBox, PhoneBad, "renamed"},
		{"MagicDNS off", status(func(m map[string]any) { at(m, "CurrentTailnet")["MagicDNSEnabled"] = false }), "", PhoneBad, "magicdns"},
		{"no tailnet", status(func(m map[string]any) { m["CurrentTailnet"] = nil }), "", PhoneBad, "magicdns"},
		{"no certificate for the box", status(func(m map[string]any) { m["CertDomains"] = []any{"other.tail1234.ts.net"} }), "", PhoneBad, "cert"},
		{"a name outside the grammar", status(func(m map[string]any) { at(m, "Self")["DNSName"] = "box.example.com." }), "", PhoneBad, "name"},
		{"no Self", status(func(m map[string]any) { m["Self"] = nil }), "", PhoneBad, "name"},
		{"a status that is not JSON", readOf([]byte("{"), tsServeJSON(nil), tsPrefsJSON(nil)), "", PhoneBad, "read"},
		{"a serve config that is a list", readOf(tsStatusJSON(nil), []byte("[]"), tsPrefsJSON(nil)), "", PhoneBad, "read"},
		{"two serve configs", readOf(tsStatusJSON(nil), append(tsServeJSON(nil), tsServeJSON(nil)...), tsPrefsJSON(nil)), "", PhoneBad, "read"},
		{"prefs of another type", readOf(tsStatusJSON(nil), tsServeJSON(nil), []byte(`{"RunSSH": "no"}`)), "", PhoneBad, "read"},
		{"tailscaled stopped", status(func(m map[string]any) { m["BackendState"] = "Stopped" }), "", PhoneOff, ""},
		{"logged out", status(func(m map[string]any) { m["BackendState"] = "NeedsLogin" }), "", PhoneOff, ""},
		{"an empty serve config", readOf(tsStatusJSON(nil), []byte("{}\n"), tsPrefsJSON(nil)), "", PhoneOff, ""},
		{"a null serve config", readOf(tsStatusJSON(nil), []byte("null"), tsPrefsJSON(nil)), "", PhoneOff, ""},
		{"a serve config of zero fields, SSH on", readOf(tsStatusJSON(nil), []byte(`{"TCP": {}, "Web": null}`), tsPrefsJSON(func(m map[string]any) { m["RunSSH"] = true })), "", PhoneOff, ""},
	} {
		got := phoneCheck(c.r, c.recorded)
		if got.State != c.state || got.Reason != c.reason || (c.state == PhoneBad) != (got.Detail != "" && got.Reason != "") {
			t.Errorf("%s: %+v, want %s %q", c.name, got, c.state, c.reason)
		}
	}
}

// fakeTailscale writes a ready box's files into dir and returns a tailscale stand-in that answers from them in the
// test's process: no subprocess, which a loaded host can hold past rootd's 5 s bound on a read (#709). status, serve
// status and debug prefs return dir's status.json, serve.json and prefs.json (status exits non-zero while dir/down
// exists), and serve --bg --yes --https=P T logs its call and copies serve-P.json over serve.json, once dir/hold-P is
// gone. A call that does not get the CLI's bound, tsTimeout for a read and tsWrite for a write, fails.
func fakeTailscale(t *testing.T, dir string) func(time.Duration, ...string) ([]byte, error) {
	t.Helper()
	for f, b := range map[string][]byte{"status.json": tsStatusJSON(nil), "serve.json": []byte("{}"), "prefs.json": tsPrefsJSON(nil),
		"serve-443.json":  tsServeJSON(func(m map[string]any) { delete(at(m, "TCP"), "8443"); delete(at(m, "Web"), tsBox+":8443") }),
		"serve-8443.json": tsServeJSON(nil)} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	there := func(f string) bool { _, err := os.Stat(filepath.Join(dir, f)); return err == nil }
	logCall := func(line string) error {
		f, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = fmt.Fprintln(f, line)
		return err
	}
	return func(d time.Duration, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		port, write := strings.CutPrefix(cmd, "serve --bg --yes --https=")
		want := tsTimeout
		if write {
			want = tsWrite
		}
		if d != want {
			return nil, fmt.Errorf("tailscale %s for at most %v, not %v", cmd, d, want)
		}
		switch {
		case cmd == "status --json --peers=false" && there("down"):
			return nil, &exec.ExitError{} // a non-zero exit, as the CLI's while tailscaled is not running
		case cmd == "status --json --peers=false":
			return os.ReadFile(filepath.Join(dir, "status.json"))
		case cmd == "serve status --json":
			return os.ReadFile(filepath.Join(dir, "serve.json"))
		case cmd == "debug prefs":
			return os.ReadFile(filepath.Join(dir, "prefs.json"))
		case !write:
			logCall("unknown: " + cmd)
			return nil, errors.New("exit status 2")
		}
		if err := logCall(cmd); err != nil {
			return nil, err
		}
		if there("fail") {
			return nil, errors.New("exit status 1")
		}
		port, _, _ = strings.Cut(port, " ")
		for there("hold-" + port) {
			time.Sleep(10 * time.Millisecond)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "serve-"+port+".json")); err == nil {
			return nil, os.WriteFile(filepath.Join(dir, "serve.json"), b, 0o644)
		}
		return nil, nil
	}
}

// #344: each read runs the CLI with LC_ALL and PATH alone, for at most its time, keeping at most 1 MiB of output: a
// CLI that hangs or floods makes the check bad, a status that exits non-zero (tailscaled not running) makes it off,
// and so does no CLI.
func TestTailscaleCLI(t *testing.T) {
	dir := t.TempDir()
	cli := func(body string) string {
		p := filepath.Join(dir, fmt.Sprintf("ts%d", time.Now().UnixNano()))
		os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755)
		return p
	}
	t.Setenv("TS_SOCKET", "/tmp/elsewhere.sock")
	// Each CLI here is a real process, which a loaded host can hold past tsTimeout's 5 s (#709). The two that hang get
	// 200 ms. The others get an hour, so only go test's own timeout would stop them.
	b, err := tailscale(cli("env"), time.Hour)
	env := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || !slices.Contains(env, "LC_ALL=C") || !slices.Contains(env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin") ||
		slices.ContainsFunc(env, func(l string) bool { return strings.HasPrefix(l, "TS_") || strings.HasPrefix(l, "HOME=") }) {
		t.Errorf("the CLI's environment: %q, %v", env, err) // the shell may add PWD, SHLVL and _
	}
	t0 := time.Now()
	if _, err := tailscale(cli("sleep 30"), 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(t0) > 5*time.Second {
		t.Errorf("a CLI that hangs: %v after %v", err, time.Since(t0))
	}
	if _, err := tailscale(cli("head -c 2000000 /dev/zero"), time.Hour); err == nil || !strings.Contains(err.Error(), "over 1 MiB") {
		t.Errorf("a CLI that floods: %v", err)
	}
	// a failure's error ends with the start of its stderr (#749); a long one on a call that succeeds is no failure, and is
	// read to its end, so no SIGPIPE stops the CLI before its write
	warns := "head -c 300000 /dev/zero | tr '\\0' w >&2"
	if b, err := tailscale(cli(warns+" || exit 3; echo '{}'"), time.Hour); err != nil || string(b) != "{}\n" {
		t.Errorf("a CLI that warns at length and exits 0: %q, %v", b, err)
	}
	if _, err := tailscale(cli(warns+"; exit 1"), time.Hour); err == nil || err.Error() != "exit status 1: "+strings.Repeat("w", 256) {
		t.Errorf("a CLI that fails with a long stderr: %v", err)
	}
	if _, err := tailscale(cli("printf 'service hosts\\n must be tagged nodes\\n' >&2; exit 1"), time.Hour); err == nil || err.Error() != "exit status 1: service hosts must be tagged nodes" {
		t.Errorf("a CLI that says why it fails: %v", err)
	}
	exits := cli(`[ "$1" = status ] && exit 1; echo '{}'`) // read as readTailscale does
	if r := readWith(func(args ...string) ([]byte, error) { return tailscale(exits, time.Hour, args...) }); r.off == "" || !strings.Contains(r.off, "not running") {
		t.Errorf("status exits 1: %+v", r)
	}
	hangs := cli(`case "$1" in status) sleep 30 ;; esac`)
	if r := readWith(func(args ...string) ([]byte, error) { return tailscale(hangs, 200*time.Millisecond, args...) }); r.read == "" || r.off != "" {
		t.Errorf("status hangs: %+v", r)
	}
	none := &server{cfg: Config{Tailscale: filepath.Join(dir, "none")}}
	if c := phoneCheck(none.readTailscale(), ""); c.State != PhoneOff || !strings.Contains(c.Detail, "no tailscale CLI") {
		t.Errorf("no CLI: %+v", c)
	}
}

// phoneServer is a rootd for the phone tests: the stand-in CLI, a recorded audit and alerts, phone.json in its own dir,
// and a stand-in ntfy step that counts its calls.
type phoneServer struct {
	s               *server
	dir             string
	mu              sync.Mutex
	recs            []map[string]any
	alerts          []string
	ntfyCalls       int
	ntfyErr         error
	auditFailIntent bool
}

const (
	phoneTopic = "agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	phoneToken = "tk_abcdefghijklmnopqrstuvwxyz012"
)

func newPhoneServer(t *testing.T) *phoneServer {
	t.Helper()
	x := &phoneServer{dir: t.TempDir()}
	db, err := OpenDB(filepath.Join(x.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	saved := ntfy.PhonePath
	t.Cleanup(func() { ntfy.PhonePath = saved })
	ntfy.PhonePath = filepath.Join(x.dir, "phone.json")
	x.s = &server{db: db, tsCLI: fakeTailscale(t, x.dir), cfg: Config{
		Alert: func(title, msg string) error {
			x.mu.Lock()
			defer x.mu.Unlock()
			x.alerts = append(x.alerts, title+": "+msg)
			return nil
		},
		PhoneNtfy: func(box string, rotate bool) (string, string, error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			x.ntfyCalls++
			return phoneTopic, phoneToken, x.ntfyErr
		}}}
	x.s.audit = func(r map[string]any) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.auditFailIntent && r["type"] == "INTENT" {
			return errors.New("auditd down")
		}
		x.recs = append(x.recs, r)
		return nil
	}
	return x
}

func (x *phoneServer) write(t *testing.T, f string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(x.dir, f), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (x *phoneServer) calls() string {
	b, _ := os.ReadFile(filepath.Join(x.dir, "calls"))
	return string(b)
}

// records waits for n records of type typ, as phoneStatus sends its ALERTs without waiting, then returns them all.
func (x *phoneServer) records(typ string, n int) (out []map[string]any) {
	untilEnough(func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		out = nil
		for _, r := range x.recs {
			if r["type"] == typ {
				out = append(out, r)
			}
		}
		return len(out) >= n
	})
	return out
}

// #344: a clean setup writes exactly the two entries, reads back ready, runs the ntfy step once and records the box;
// its INTENT and RESULT hold the box and never the token or the topic, which only the reply carries; phone.status
// then says ready.
func TestPhoneSetup(t *testing.T) {
	x := newPhoneServer(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if c := x.s.phoneStatus(); c.State != PhoneOff {
		t.Fatalf("before setup: %+v", c)
	}
	rep := x.s.admin(request{Op: "phone.setup", RotateToken: true}, peer{})
	if rep["ok"] != true || rep["box"] != tsBox || rep["token"] != phoneToken || rep["topic"] != phoneTopic || rep["server"] != "https://"+tsBox+":8443" {
		t.Fatalf("setup: %v", rep)
	}
	if c := x.calls(); c != "serve --bg --yes --https=443 http://127.0.0.1:43100\nserve --bg --yes --https=8443 http://127.0.0.1:43200\n" {
		t.Errorf("the serve writes: %q", c)
	}
	if p, err := ntfy.ReadPhone(ntfy.PhonePath); err != nil || p.Box != tsBox || x.ntfyCalls != 1 {
		t.Errorf("phone.json %+v, %v; ntfy step ran %d times", p, err, x.ntfyCalls)
	}
	in, res := x.records("INTENT", 1), x.records("RESULT", 1)
	if len(in) != 1 || in[0]["name"] != "phone.setup" || in[0]["origin"] != "admin" || fmt.Sprint(in[0]["args"]) != "map[rotateToken:true]" ||
		len(res) != 1 || res[0]["opId"] != in[0]["opId"] || res[0]["status"] != "executed" || fmt.Sprint(res[0]["outputs"]) != "map[box:"+tsBox+"]" {
		t.Errorf("audit: %v %v", in, res)
	}
	b, _ := json.Marshal(x.recs)
	pj, _ := os.ReadFile(ntfy.PhonePath)
	for _, secret := range []string{phoneToken, phoneTopic} {
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(pj, []byte(secret)) || strings.Contains(logs.String(), secret) {
			t.Errorf("%s is in a record, phone.json or the log", secret)
		}
	}
	if rep := x.s.admin(request{Op: "phone.status"}, peer{}); rep["state"] != PhoneReady || rep["box"] != tsBox {
		t.Errorf("status after setup: %v", rep)
	}
	if box, ok := x.s.phoneReady(); !ok || box != tsBox {
		t.Errorf("phoneReady: %q %v", box, ok)
	}
	// setup again on its own config: the same two writes, no refusal
	os.Remove(filepath.Join(x.dir, "calls"))
	if rep := x.s.admin(request{Op: "phone.setup"}, peer{}); rep["ok"] != true || strings.Count(x.calls(), "\n") != 2 || rep["tainted"] != nil {
		t.Errorf("setup again: %v, calls %q", rep, x.calls())
	}

	// #646: foreign content on the box's name, even once, taints its origin until setup runs again. Each such tamper,
	// undone, leaves the check bad origin_tainted and the mark in phone.json; setup clears it, and its reply names it.
	// A tamper that serves nothing on the box's origin, undone, is ready again with no mark. With no record yet, the
	// mark goes in a new one, with the box's name.
	ready := tsServeJSON(nil)
	for _, c := range []struct {
		name, reason string
		edit         func(m map[string]any)
		record       bool
	}{
		{"a /x mount", "mount", func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:8099"}
		}, true},
		{"a Text handler", "handler", func(m map[string]any) { at(m, "Web", tsBox+":443", "Handlers")["/"] = map[string]any{"Text": "hello"} }, true},
		{"another target", "target", func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers", "/")["Proxy"] = "http://127.0.0.1:45001"
		}, true},
		{"Funnel", "funnel", func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":443": true} }, true},
		{"a Service", "service", func(m map[string]any) { m["Services"] = map[string]any{"svc:x": map[string]any{}} }, true},
		{"Foreground", "foreground", func(m map[string]any) { m["Foreground"] = map[string]any{"s1": map[string]any{}} }, true},
		{"an unknown field", "field", func(m map[string]any) { m["Other"] = true }, true},
		{"a /x mount, before any setup", "mount", func(m map[string]any) {
			at(m, "Web", tsBox+":443", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:8099"}
		}, false},
	} {
		if !c.record {
			os.Remove(ntfy.PhonePath)
		}
		x.write(t, "serve.json", tsServeJSON(c.edit))
		if st := x.s.phoneStatus(); st.State != PhoneBad || st.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, st)
		}
		x.write(t, "serve.json", ready)
		p, _ := ntfy.ReadPhone(ntfy.PhonePath)
		if st := x.s.phoneStatus(); st.State != PhoneBad || st.Reason != "origin_tainted" || !strings.HasPrefix(p.Tainted, c.reason+": ") || p.Box != tsBox {
			t.Errorf("%s, undone: %+v, phone.json %+v", c.name, st, p)
		}
		if _, ok := x.s.phoneReady(); ok {
			t.Errorf("%s, undone: phoneReady", c.name)
		}
		rep := x.s.admin(request{Op: "phone.setup"}, peer{})
		if p, _ = ntfy.ReadPhone(ntfy.PhonePath); rep["ok"] != true || !strings.HasPrefix(fmt.Sprint(rep["tainted"]), c.reason+": ") || p.Tainted != "" {
			t.Errorf("%s: setup again: %v, phone.json %+v", c.name, rep, p)
		}
		if st := x.s.phoneStatus(); st.State != PhoneReady {
			t.Errorf("%s: after setup: %+v", c.name, st)
		}
	}
	for _, c := range []struct {
		name, file string
		data       []byte
	}{{"a third port", "serve.json", tsServeJSON(func(m map[string]any) {
		at(m, "TCP")["10443"] = map[string]any{"HTTPS": true}
		at(m, "Web")[tsBox+":10443"] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:45001"}}}
	})}, {"Tailscale SSH on", "prefs.json", tsPrefsJSON(func(m map[string]any) { m["RunSSH"] = true })}} {
		x.write(t, c.file, c.data)
		if st := x.s.phoneStatus(); st.State != PhoneBad {
			t.Errorf("%s: %+v", c.name, st)
		}
		x.write(t, "serve.json", ready)
		x.write(t, "prefs.json", tsPrefsJSON(nil))
		if p, _ := ntfy.ReadPhone(ntfy.PhonePath); x.s.phoneStatus().State != PhoneReady || p.Tainted != "" {
			t.Errorf("%s, undone: not ready, or phone.json %+v", c.name, p)
		}
	}
}

// #344: each refusal leaves the box as it was: no serve write, no INTENT, no ntfy step, no phone.json.
func TestPhoneSetupRefusals(t *testing.T) {
	foreign := tsServeJSON(func(m map[string]any) {
		m["TCP"] = map[string]any{"10000": map[string]any{"HTTPS": true}}
		m["Web"] = map[string]any{tsBox + ":10000": map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:45001"}}}}
	})
	for _, c := range []struct {
		name, file string
		body       []byte
		want       string
	}{
		{"tailscaled not running", "down", nil, "tailscaled is not running"},
		{"a name outside the grammar", "status.json", tsStatusJSON(func(m map[string]any) { at(m, "Self")["DNSName"] = "box.example.com." }), "is not <name>.<tailnet>.ts.net"},
		{"MagicDNS off", "status.json", tsStatusJSON(func(m map[string]any) { at(m, "CurrentTailnet")["MagicDNSEnabled"] = false }), "MagicDNS is off"},
		{"no certificate", "status.json", tsStatusJSON(func(m map[string]any) { m["CertDomains"] = nil }), "HTTPS certificates are off"},
		{"an operator", "prefs.json", tsPrefsJSON(func(m map[string]any) { m["OperatorUser"] = "boxadmin" }), "operator user"},
		{"Tailscale SSH", "prefs.json", tsPrefsJSON(func(m map[string]any) { m["RunSSH"] = true }), "Tailscale SSH is on"},
		{"the web client", "prefs.json", tsPrefsJSON(func(m map[string]any) { m["RunWebClient"] = true }), "web client is on"},
		{"a foreign serve entry", "serve.json", foreign, "more than agentbox's own entries (port"},
		{"a funnel", "serve.json", tsServeJSON(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":443": true} }), "(funnel"},
		{"a serve config for the old name", "serve.json", bytes.ReplaceAll(tsServeJSON(nil), []byte(tsBox), []byte("old.tail1234.ts.net")), "(renamed"},
	} {
		x := newPhoneServer(t)
		x.write(t, c.file, c.body)
		before, _ := os.ReadFile(filepath.Join(x.dir, "serve.json"))
		rep := x.s.admin(request{Op: "phone.setup"}, peer{})
		after, _ := os.ReadFile(filepath.Join(x.dir, "serve.json"))
		_, perr := os.Stat(ntfy.PhonePath)
		if rep["ok"] != false || rep["reason"] != "refused" || !strings.Contains(fmt.Sprint(rep["error"]), c.want) {
			t.Errorf("%s: %v", c.name, rep)
		}
		if x.calls() != "" || len(x.recs) != 0 || x.ntfyCalls != 0 || !os.IsNotExist(perr) || !bytes.Equal(before, after) {
			t.Errorf("%s: wrote something: calls %q, records %v, ntfy %d, phone.json %v", c.name, x.calls(), x.recs, x.ntfyCalls, perr)
		}
	}
	// a serve config that is agentbox's own, in part: setup goes ahead
	x := newPhoneServer(t)
	x.write(t, "serve.json", tsServeJSON(func(m map[string]any) { delete(at(m, "TCP"), "8443"); delete(at(m, "Web"), tsBox+":8443") }))
	if rep := x.s.admin(request{Op: "phone.setup"}, peer{}); rep["ok"] != true {
		t.Errorf("setup over its own 443 entry: %v", rep)
	}
}

// #344: a setup that fails after its INTENT records a failed RESULT and no phone.json; with no INTENT ACK nothing
// runs at all.
func TestPhoneSetupFails(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(x *phoneServer, t *testing.T)
		want string
	}{
		{"a serve write fails", func(x *phoneServer, t *testing.T) { x.write(t, "fail", nil) }, "tailscale serve --https=443"},
		{"the read-back is not ready", func(x *phoneServer, t *testing.T) {
			x.write(t, "serve-8443.json", tsServeJSON(func(m map[string]any) { at(m, "Web", tsBox+":8443", "Handlers", "/")["Proxy"] = "http://127.0.0.1:9" }))
		}, "read back bad (target"},
		{"the ntfy step fails", func(x *phoneServer, t *testing.T) { x.ntfyErr = errors.New("the ntfy unit failed") }, "the ntfy unit failed"},
		{"the read-back names a long host", func(x *phoneServer, t *testing.T) {
			x.write(t, "serve-8443.json", tsServeJSON(func(m map[string]any) {
				at(m, "Web")[strings.Repeat("x", 2000)+".tail1234.ts.net:8443"] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:43200"}}}
			}))
		}, "read back bad (renamed"},
	} {
		x := newPhoneServer(t)
		c.prep(x, t)
		rep := x.s.admin(request{Op: "phone.setup"}, peer{})
		res := x.records("RESULT", 1)
		_, perr := os.Stat(ntfy.PhonePath)
		if rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), c.want) || len(res) != 1 || res[0]["status"] != "failed" ||
			!strings.Contains(fmt.Sprint(res[0]["detail"]), c.want) || len(fmt.Sprint(res[0]["detail"])) > 1024 || res[0]["outputs"] != nil ||
			!os.IsNotExist(perr) || rep["token"] != nil {
			t.Errorf("%s: %v, RESULT %v, phone.json %v", c.name, rep, res, perr)
		}
	}
	x := newPhoneServer(t)
	x.auditFailIntent = true
	if rep := x.s.admin(request{Op: "phone.setup"}, peer{}); rep["ok"] != false || x.calls() != "" || x.ntfyCalls != 0 {
		t.Errorf("no INTENT ACK: %v, calls %q, ntfy %d", rep, x.calls(), x.ntfyCalls)
	}
}

// #344: a bad check logs one ALERT phone_serve and sends one ALERT record for each new reason, however often it runs;
// ntfy gets one alert an hour; a ready or off check ends the condition; phone.status stays read only.
func TestPhoneStatusAlerts(t *testing.T) {
	x := newPhoneServer(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ready := tsServeJSON(nil)
	x.write(t, "serve.json", ready)
	// a third port: bad, but no content on the box's own origin, so it taints nothing (#646)
	third := tsServeJSON(func(m map[string]any) {
		at(m, "TCP")["10443"] = map[string]any{"HTTPS": true}
		at(m, "Web")[tsBox+":10443"] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": "http://127.0.0.1:45001"}}}
	})
	steps := []struct {
		serve, prefs []byte
		state        string
	}{{third, nil, PhoneBad}, {third, nil, PhoneBad}, {third, nil, PhoneBad}, {ready, nil, PhoneReady}, {third, nil, PhoneBad},
		{ready, tsPrefsJSON(func(m map[string]any) { m["RunSSH"] = true }), PhoneBad}, {[]byte("{}"), nil, PhoneOff}}
	for i, st := range steps {
		x.write(t, "serve.json", st.serve)
		p := st.prefs
		if p == nil {
			p = tsPrefsJSON(nil)
		}
		x.write(t, "prefs.json", p)
		if rep := x.s.admin(request{Op: "phone.status"}, peer{}); rep["ok"] != true || rep["state"] != st.state {
			t.Fatalf("step %d: %v", i, rep)
		}
		if _, ok := x.s.phoneReady(); ok != (st.state == PhoneReady) {
			t.Errorf("step %d: phoneReady %v", i, ok)
		}
	}
	if n := strings.Count(logs.String(), "ALERT phone_serve: port: "); n != 2 {
		t.Errorf("%d port ALERTs, want 2 (the condition ended once):\n%s", n, logs.String())
	}
	if n := strings.Count(logs.String(), "ALERT phone_serve: ssh: "); n != 1 {
		t.Errorf("%d ssh ALERTs, want 1", n)
	}
	var whats []string
	for _, r := range x.records("ALERT", 3) {
		whats = append(whats, fmt.Sprint(r["reason"], " ", r["what"]))
	}
	slices.Sort(whats) // each record has a goroutine of its own, so they come in any order
	if !slices.Equal(whats, []string{"phone_serve port", "phone_serve port", "phone_serve ssh"}) {
		t.Errorf("ALERT records: %q", whats)
	}
	if len(x.alerts) != 1 || !strings.HasPrefix(x.alerts[0], "agentbox: phone: the Tailscale serve check failed (port)") {
		t.Errorf("ntfy alerts, one an hour: %q", x.alerts)
	}
	if x.calls() != "" || len(x.records("INTENT", 0)) != 0 {
		t.Errorf("phone.status wrote: calls %q", x.calls())
	}
	// a record for another box is bad even with the config exact: phone setup must run again
	x.write(t, "serve.json", ready)
	x.write(t, "prefs.json", tsPrefsJSON(nil))
	ntfy.WritePhone(ntfy.PhonePath, ntfy.Phone{Box: "old.tail1234.ts.net"})
	if c := x.s.phoneStatus(); c.State != PhoneBad || c.Reason != "renamed" {
		t.Errorf("an old record: %+v", c)
	}
	os.WriteFile(ntfy.PhonePath, []byte("{"), 0o600)
	if c := x.s.phoneStatus(); c.State != PhoneBad || c.Reason != "record" {
		t.Errorf("an unreadable record: %+v", c)
	}
}

// #344: a check during a phone setup waits for it. Half done, the serve config holds the 443 entry alone, which would
// read bad (missing) and raise an ALERT and an ntfy alert for a setup that then succeeds.
func TestPhoneStatusWaitsForSetup(t *testing.T) {
	x := newPhoneServer(t)
	x.write(t, "hold-8443", nil)
	done := make(chan reply, 1)
	go func() { done <- x.s.admin(request{Op: "phone.setup"}, peer{}) }()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(x.calls(), "--https=8443"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("setup never reached its 8443 write: calls %q", x.calls())
		}
	}
	got := make(chan PhoneCheck, 1)
	go func() { got <- x.s.phoneStatus() }()
	var c PhoneCheck
	select {
	case c = <-got:
		t.Errorf("a check during setup did not wait for it: %+v", c)
	case <-time.After(300 * time.Millisecond):
	}
	os.Remove(filepath.Join(x.dir, "hold-8443"))
	if rep := <-done; rep["ok"] != true {
		t.Fatalf("setup: %v", rep)
	}
	if c.State == "" {
		c = <-got
	}
	if c.State != PhoneReady {
		t.Errorf("the check after setup: %+v", c)
	}
	x.mu.Lock()
	alerts := x.alerts
	x.mu.Unlock()
	if a := x.records("ALERT", 0); len(a) > 0 || len(alerts) > 0 {
		t.Errorf("a setup that succeeded raised ALERT records %v and ntfy alerts %q", a, alerts)
	}
}

// #344: CLI approvals never ask the serve check: with the phone path bad, the admin pending ops run no tailscale CLI.
func TestCLIApprovalsSkipServeCheck(t *testing.T) {
	x := newPhoneServer(t)
	x.write(t, "serve.json", tsServeJSON(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":443": true} }))
	cli := filepath.Join(x.dir, "tailscale") // no stand-in: a CLI at tsPath, which logs any call rootd makes
	x.s.tsCLI, x.s.cfg.Tailscale = nil, cli
	os.WriteFile(cli, []byte("#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/calls\"\nexit 1\n"), 0o755)
	x.s.tasks = &tasks{db: x.s.db}
	for _, op := range []string{"pending.list", "pending.get", "pending.approve", "pending.deny"} {
		x.s.admin(request{Op: op, ID: "pnd_01JD00000000000000000000ZZ"}, peer{uid: uint32(os.Getuid())})
	}
	if c := x.calls(); c != "" {
		t.Errorf("a CLI approval ran the tailscale CLI: %q", c)
	}
}

// prune drops every zero field, at any depth, so two configs that differ only in zero fields compare equal.
func prune(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := map[string]any{}
	for k, x := range m {
		if x = prune(x); !zero(x) {
			out[k] = x
		}
	}
	return out
}

// FuzzPhoneCheck (#344): on any output of the three reads, the check gives one of its states and, for bad, a reason
// of its fixed set. Ready holds only for the exact serve config on the box's own name, once its zero fields are gone,
// with every other condition met; and phone setup's "agentbox's own" takes every config the check calls exact.
func FuzzPhoneCheck(f *testing.F) {
	status, serve, prefs := tsStatusJSON(nil), tsServeJSON(nil), tsPrefsJSON(nil)
	f.Add(status, serve, prefs, "")
	f.Add(status, serve, prefs, tsBox)
	f.Add(status, []byte("{}"), prefs, "")
	f.Add(status, tsServeJSON(func(m map[string]any) {
		at(m, "Web", tsBox+":443", "Handlers")["/x"] = map[string]any{"Proxy": "http://127.0.0.1:43100"}
	}), prefs, "")
	f.Add(status, tsServeJSON(func(m map[string]any) { m["AllowFunnel"] = map[string]any{tsBox + ":443": true} }), prefs, "")
	f.Add(status, tsServeJSON(func(m map[string]any) { at(m, "TCP", "443")["HTTP"] = false; m["Services"] = map[string]any{} }), prefs, "")
	f.Add(tsStatusJSON(func(m map[string]any) { at(m, "Self")["DNSName"] = "Box.Tail1234.ts.net" }), serve, prefs, "old.tail1234.ts.net")
	f.Add(status, serve, tsPrefsJSON(func(m map[string]any) { m["RunSSH"] = true }), "")
	f.Add([]byte(`{"BackendState":"Running","Self":{"DNSName":"a.b.ts.net."},"CurrentTailnet":{"MagicDNSEnabled":true},"CertDomains":["a.b.ts.net"]}`),
		[]byte(`{"TCP":{"443":{"HTTPS":true},"8443":{"HTTPS":true,"ProxyProtocol":0.0}},"Web":{"a.b.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:43100"}}},`+
			`"a.b.ts.net:8443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:43200","Text":""}}}}}`), []byte(`{"RunSSH":false}`), "")
	reasons := []string{"read", "name", "renamed", "record", "magicdns", "cert", "operator", "ssh", "webclient", "mount", "handler", "target",
		"port", "funnel", "service", "foreground", "field", "missing"}
	f.Fuzz(func(t *testing.T, status, serve, prefs []byte, recorded string) {
		r := readOf(status, serve, prefs)
		c := phoneCheck(r, recorded)
		switch c.State {
		case PhoneOff:
			return
		case PhoneBad:
			if !slices.Contains(reasons, c.Reason) || c.Detail == "" {
				t.Fatalf("bad with reason %q, detail %q", c.Reason, c.Detail)
			}
			return
		case PhoneReady:
		default:
			t.Fatalf("state %q", c.State)
		}
		if !ntfy.BoxOK(c.Box) || recorded != "" && recorded != c.Box || r.status.BackendState != "Running" || !r.status.CurrentTailnet.MagicDNSEnabled ||
			!slices.Contains(r.status.CertDomains, c.Box) || r.prefs.RunSSH || r.prefs.RunWebClient || r.prefs.OperatorUser != "" {
			t.Fatalf("ready with %+v, %+v, recorded %q", r.status, r.prefs, recorded)
		}
		want := map[string]any{"TCP": map[string]any{}, "Web": map[string]any{}}
		for _, e := range phoneServe {
			want["TCP"].(map[string]any)[e.port] = map[string]any{"HTTPS": true}
			want["Web"].(map[string]any)[c.Box+":"+e.port] = map[string]any{"Handlers": map[string]any{"/": map[string]any{"Proxy": e.target}}}
		}
		got, _ := json.Marshal(prune(r.serve))
		exact, _ := json.Marshal(want)
		if !bytes.Equal(got, exact) {
			t.Fatalf("ready with the serve config %s, not %s", got, exact)
		}
		if reason, d := serveCheck(r.serve, c.Box, true); reason != "" {
			t.Fatalf("setup refuses a ready config: %s %s", reason, d)
		}
	})
}
