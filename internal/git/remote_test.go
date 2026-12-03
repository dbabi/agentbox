package git

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A remote call's git config pins rootd's answers for github.com (§6.3 step 4): http.curloptResolve lists them in
// rootd's order, IPv6 in brackets, so libcurl looks nothing up; a name rootd refuses runs no git at all.
func TestPusherEnv(t *testing.T) {
	rd := newFake(t, "resolve.sock", func(m map[string]any) map[string]any {
		if m["op"] != "resolve" || m["host"] != WebHost || m["port"] != float64(443) {
			return map[string]any{"ok": false, "reason": "bad_request"}
		}
		return map[string]any{"ok": true, "addrs": []string{"140.82.112.3", "2606:50c0:8000::153"}}
	})
	p := Pusher{Sock: rd.path, Helper: "!/bin/agentbox git-credential", Env: []string{"CREDENTIALS_DIRECTORY=/run/c"}}
	env, err := p.env(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range []string{"GIT_CONFIG_KEY_0=http.curloptResolve", "GIT_CONFIG_VALUE_0=github.com:443:140.82.112.3,[2606:50c0:8000::153]",
		"GIT_CONFIG_VALUE_1=false", "GIT_CONFIG_VALUE_6=/dev/null", "CREDENTIALS_DIRECTORY=/run/c"} {
		if !slices.Contains(env, kv) {
			t.Errorf("no %s in %q", kv, env)
		}
	}
	rd.reply = func(map[string]any) map[string]any { return map[string]any{"ok": false, "reason": "non_public"} }
	var ae *APIError
	if _, err := p.env(context.Background()); !errors.As(err, &ae) || ae.What != "unreachable" {
		t.Fatalf("a refused name: %v", err)
	}
	if err := p.Push(context.Background(), t.TempDir(), CanonURL("acme", "app"), "0123456789012345678901234567890123456789", "refs/heads/agent/a/x"); !errors.As(err, &ae) || ae.What != "unreachable" {
		t.Fatalf("a push to a refused name: %v", err)
	}
}

// #526: git's text for a GitHub 5xx, and a run whose context ended, is unreachable (next retry). So the exec path
// gives a 5xx push retry, and a reconcile of a push whose look fails so asks GitHub again later rather than counting
// it found nothing. A 4xx, a missing repo and a ruleset keep their own what.
func TestPushError(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	bg := context.Background()
	for _, c := range []struct {
		ctx               context.Context
		err, stderr, what string
	}{
		{bg, "exit status 128", "fatal: unable to access 'https://github.com/acme/app.git/': The requested URL returned error: 502", "unreachable"},
		{bg, "exit status 128", "fatal: unable to access 'https://github.com/acme/app.git/': The requested URL returned error: 503", "unreachable"},
		{bg, "exit status 1", "error: RPC failed; HTTP 500 curl 22 The requested URL returned error: 500\nsend-pack: unexpected disconnect while reading sideband packet\nfatal: the remote end hung up unexpectedly", "unreachable"},
		{ended, "signal: killed", "", "unreachable"},
		{bg, "exit status 128", "fatal: unable to access 'https://github.com/acme/app.git/': Could not resolve host: github.com", "unreachable"},
		{bg, "exit status 128", "remote: Repository not found.\nfatal: repository 'https://github.com/acme/app.git/' not found", "not_found"},
		{bg, "exit status 128", "remote: Permission to acme/app.git denied to agentbox.\nfatal: unable to access 'https://github.com/acme/app.git/': The requested URL returned error: 403", "other"},
		{bg, "exit status 1", "remote: error: GH013: Repository rule violations found for refs/heads/main.", "ruleset"},
		{bg, "signal: killed", "", "other"}, // killed, but not at the call's deadline
	} {
		if got := pushError(c.ctx, errors.New(c.err), []byte(c.stderr)); got.What != c.what {
			t.Errorf("%s %q: %s, want %s", c.err, c.stderr, got.What, c.what)
		}
	}
}
