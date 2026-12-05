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
