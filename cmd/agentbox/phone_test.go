package main

import (
	"slices"
	"strings"
	"testing"
)

// #344: agentbox phone setup sends phone.setup, with rotateToken only for --rotate-token, and prints the server, topic
// and token from rootd's reply; phone status fails on bad alone; os health counts a bad check, and a check that did
// not run, as unhealthy.
func TestPhoneCLI(t *testing.T) {
	const tok, topic = "tk_abcdefghijklmnopqrstuvwxyz012", "agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	got := fakeAdmin(t, `{"ok":true,"box":"box.tail1234.ts.net","server":"https://box.tail1234.ts.net:8443","topic":"`+topic+`","token":"`+tok+`"}`)
	for _, args := range [][]string{{"phone", "setup"}, {"phone", "setup", "--rotate-token"}} {
		out, err := stdout(t, func() error { return run(args) })
		if err != nil || !strings.Contains(string(out), "server: https://box.tail1234.ts.net:8443\ntopic:  "+topic+"\ntoken:  "+tok+"\n") {
			t.Errorf("%q: %v\n%s", args, err, out)
		}
	}
	if want := []string{`{"op":"phone.setup"}`, `{"op":"phone.setup","rotateToken":true}`}; !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	if _, err := stdout(t, func() error { return run([]string{"phone", "setup", "extra"}) }); err == nil {
		t.Error("phone setup took a stray argument")
	}
	// #646: a setup that clears an origin taint says to clear the box's website data on the phone first; one that
	// clears none says nothing of it
	if out, _ := stdout(t, func() error { return run([]string{"phone", "setup"}) }); strings.Contains(string(out), "website data") || strings.Contains(string(out), "Not every app") {
		t.Errorf("a setup with no taint, and each app served: %s", out)
	}
	fakeAdmin(t, `{"ok":true,"box":"box.tail1234.ts.net","server":"https://box.tail1234.ts.net:8443","topic":"`+topic+`","token":"`+tok+
		`","tainted":"mount: Web box.tail1234.ts.net:443 mounts \"/x\""}`)
	if out, err := stdout(t, func() error { return run([]string{"phone", "setup"}) }); err != nil ||
		!strings.Contains(string(out), "clear the website data of https://box.tail1234.ts.net in its browser") || !strings.Contains(string(out), `mounts "/x"`) {
		t.Errorf("a setup that clears a taint: %v %s", err, out)
	}
	// #749: a setup that couldn't serve an app succeeds all the same, and says which
	fakeAdmin(t, `{"ok":true,"box":"box.tail1234.ts.net","server":"https://box.tail1234.ts.net:8443","topic":"`+topic+`","token":"`+tok+
		`","apps":"claude's app api (app-2) is not served: \u001b[2J"}`)
	if out, err := stdout(t, func() error { return run([]string{"phone", "setup"}) }); err != nil || !strings.Contains(string(out), "token:  "+tok+"\n") ||
		!strings.HasSuffix(string(out), "\nNot every app is served as its approval says: claude's app api (app-2) is not served: \\u001b[2J\n") {
		t.Errorf("a setup that left an app unserved: %v %s", err, out)
	}
	fakeAdmin(t, `{"ok":false,"reason":"refused","error":"phone setup: Tailscale SSH is on"}`)
	if out, err := stdout(t, func() error { return run([]string{"phone", "setup"}) }); err == nil || !strings.Contains(string(out), "Tailscale SSH is on") {
		t.Errorf("a refusal: %v %s", err, out)
	}
	fakeAdmin(t, `{"ok":true,"box":"box.tail1234.ts.net","token":"tk_short"}`)
	if out, err := stdout(t, func() error { return run([]string{"phone", "setup"}) }); err == nil || strings.Contains(string(out), "tk_short") {
		t.Errorf("a reply with no good token: %v %s", err, out)
	}
	for reply, ok := range map[string]bool{`{"ok":true,"state":"ready","box":"box.tail1234.ts.net"}`: true, `{"ok":true,"state":"off","detail":"no tailscale CLI"}`: true,
		`{"ok":true,"state":"bad","reason":"funnel","detail":"AllowFunnel is set"}`: false} {
		fakeAdmin(t, reply)
		if _, err := stdout(t, func() error { return run([]string{"phone", "status"}) }); (err == nil) != ok {
			t.Errorf("phone status on %s: %v", reply, err)
		}
		if h := phoneHealth(); (len(h) == 0) != ok || !ok && !strings.Contains(h[0], "(funnel): AllowFunnel is set") {
			t.Errorf("health on %s: %q", reply, h)
		}
	}
	AdminSocket = "/nonexistent/rootd-admin.sock"
	if h := phoneHealth(); len(h) != 1 || !strings.Contains(h[0], "did not run") {
		t.Errorf("health with no rootd: %q", h)
	}
	for _, args := range [][]string{{"ntfy"}, {"ntfy", "other"}, {"ntfy", "phone", "--box", "box", "x"}} {
		if err := run(args); err == nil {
			t.Errorf("%q passed", args)
		}
	}
}

// #353: on the box, agentbox passkey sends passkey.register{name}, passkey.confirm{regId}, passkey.list and
// passkey.revoke{id} on rootd-admin.sock. confirm --json writes rootd's reply line as it came into a pipe, as pending
// get --json does, where the laptop's confirm reads it; with no --reg-id, confirm is the laptop's. A missing or
// malformed value sends nothing.
func TestPasskeyCLI(t *testing.T) {
	const reg = "reg_01M90Q8680Y1Y2C05BDH67YDC0"
	reply := `{"ok":true,"pending":"pnd_01M90Q8680Y1Y2C05BDH67YDBZ","h":"` + strings.Repeat("a", 64) + `","note":"<&>"}`
	got := fakeAdmin(t, reply)
	for _, args := range [][]string{{"passkey", "register", "--name", "boxadmin"}, {"passkey", "confirm", "--reg-id", reg}, {"passkey", "list"},
		{"passkey", "revoke", "--id", reg}} {
		if _, err := stdout(t, func() error { return run(args) }); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	out, err := stdout(t, func() error { return run([]string{"passkey", "confirm", "--json", "--reg-id", reg}) })
	if err != nil || string(out) != reply+"\n" {
		t.Errorf("confirm --json: %v %q", err, out)
	}
	want := []string{`{"args":{"name":"boxadmin"},"op":"passkey.register"}`, `{"args":{"regId":"` + reg + `"},"op":"passkey.confirm"}`,
		`{"op":"passkey.list"}`, `{"args":{"id":"` + reg + `"},"op":"passkey.revoke"}`, `{"args":{"regId":"` + reg + `"},"op":"passkey.confirm"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	for _, args := range [][]string{{"passkey", "register"}, {"passkey", "register", "--name", "x", "y"}, {"passkey", "confirm", "--reg-id", "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"},
		{"passkey", "confirm", "--reg-id=" + reg + "x"}, {"passkey", "revoke"}, {"passkey", "revoke", "--id", "x"}, {"passkey", "list", "x"}, {"passkey", "other"}} {
		if _, err := stdout(t, func() error { return run(args) }); err == nil {
			t.Errorf("%q passed", args)
		}
	}
	if n := len(got()); n != len(want) {
		t.Errorf("a refused command reached rootd: %d requests", n)
	}
	fakeAdmin(t, `{"ok":false,"reason":"no_window"}`)
	if out, err := stdout(t, func() error { return run([]string{"passkey", "confirm", "--json", "--reg-id", reg}) }); err == nil ||
		string(out) != `{"ok":false,"reason":"no_window"}`+"\n" {
		t.Errorf("confirm --json of no window: %v %q", err, out)
	}
}
