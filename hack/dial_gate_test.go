package hack

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"agentbox/internal/dial"
	"agentbox/internal/git"
)

// TestDialGateRedirect runs hack/dial-gate/checks.sh's check that agentbox-git follows no redirect, under dash with the
// gate's own check() and stand-ins for the box (#547). The reply holds what the git client's own code makes of GitHub's
// redirect. Since #472 that is not_found, and the check still looked for internal/dial's error text, so it failed on a
// box that did the right thing.
func TestDialGateRedirect(t *testing.T) {
	// GitHub's answer for a repo that moved, as the gate's upstream gives it (hack/dial-gate/probe), to a client that
	// follows no redirect, as dial.Client
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://moved.dial.test/", http.StatusFound)
	}))
	defer gh.Close()
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return dial.ErrRedirect }}
	var ae *git.APIError
	if _, err := (&git.GitHub{API: gh.URL, HTTP: hc, Token: func() (string, error) { return "fake", nil }}).Repo(context.Background(), "acme", "moved"); !errors.As(err, &ae) {
		t.Fatalf("the redirect: %v", err)
	}
	// rootd's reply to remote set as the box prints it since #546, around agentbox-git's what and detail
	reply := func(what, detail string) string {
		who := "GitHub refused the lookup of"
		if what == "unreachable" {
			who = "GitHub did not answer for"
		}
		return `{"error":"remote.set: ` + who + ` https://github.com/acme/moved: agentbox-git: ` + what + " " + detail + `","ok":false}` +
			"\nagentbox: remote set: refused\n"
	}
	box := map[string]string{"out": reply(ae.What, ae.Detail), "up": "get 192.88.96.1:443 sni=api.github.com host=api.github.com\n",
		"rootd": `DENY by=rootd svc=keys entry=own4.dial.test:443 code=non_public detail="192.88.95.15: route_not_unicast (answers [192.88.95.15])"` + "\n"}
	def, call := gateChecks(t, "dial-gate/checks.sh")
	check := call("agentbox-git follows no redirect")
	stub := `ab() { cat $G/out; return $R; }; up_log() { cat $G/up; }; logs() { cat $G/rootd; }; R=1`
	runGateCases(t, def, "A=ab D=$G", []gateCase{
		{"the box's reply to GitHub's redirect", box, stub, check, true},
		{"remote set succeeds", box, stub + "; R=0", check, false},
		{"the redirect reported unreachable, as before #472", with(box, "out", reply("unreachable",
			`GET /repos/acme/moved: Get \"https://moved.dial.test/\": `+dial.ErrRedirect.Error())), stub, check, false},
		{"the redirect as other", with(box, "out", reply("other", ae.Detail)), stub, check, false},
		{"a 404, no redirect", with(box, "out", reply("not_found", `GET /repos/acme/moved: 404 {\"message\":\"Not Found\"}`)), stub, check, false},
		{"rootd was asked for the target", with(box, "rootd", `DENY by=rootd svc=git entry=moved.dial.test:443 code=not_allowlisted detail=""`+"\n"),
			stub, check, false},
		{"no GET reached the upstream", with(box, "up", ""), stub, check, false},
	})
}
