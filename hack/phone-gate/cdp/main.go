// Command cdp is hack/phone-gate.sh's and hack/app-gate.sh's browser on the Mac (#354, #749): pinned Chrome for Testing,
// headless, driven over the Chrome DevTools Protocol on a pipe, so it opens no debugging port, with a virtual
// authenticator as its passkey. Chrome reaches only the names -map gives, the box's and a Service's, each at any port
// through the gate's one tunnel; every other name fails to resolve.
//
//	cdp serve -sock S -chrome BIN -profile DIR -map HOST[,HOST...]=127.0.0.1:PORT -spki PIN
//	cdp -sock S open URL | eval JS | wait JS [SECONDS] | hold PATTERN | held [SECONDS] | release | requests | creds | stop
//	cdp render < REPLY
//
// serve starts Chrome and answers one command per connection on the Unix socket S, made 0600 in its own 0700 dir.
// open loads URL afresh, after about:blank, so a fragment change is a new page load. eval runs JS in the page as a
// user gesture, awaits its promise and prints its value as JSON; wait runs it until the value is truthy. hold pauses
// every request whose URL matches PATTERN (Fetch's * wildcards) before it leaves the browser, held waits for one and
// prints its URL, and release lets every paused one go on. requests prints the URL of every request the page made,
// one a line; creds prints the virtual authenticator's credential ids in unpadded base64url and their counters. PIN
// is the base64 SHA-256 of the front's public key: Chrome takes that key's certificate as valid, and no other.
//
// render reads a pending.get reply and prints render.Single's lines of its P, as the page shows them: header, fields,
// text and footer, one line each.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
	"agentbox/internal/render"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "render" {
		fail(renderReply(os.Stdin, os.Stdout))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		fail(serve(os.Args[2:]))
		return
	}
	fl := flag.NewFlagSet("cdp", flag.ExitOnError)
	sock := fl.String("sock", "", "the serve process's socket")
	fl.Parse(os.Args[1:])
	if fl.NArg() == 0 || *sock == "" {
		fail(errors.New("usage: cdp -sock S open|eval|wait|hold|held|release|requests|creds|stop ARGS"))
	}
	out, err := client(*sock, fl.Args())
	fmt.Print(out)
	fail(err)
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "cdp:", err)
		os.Exit(1)
	}
}

type request struct {
	Cmd  string   `json:"cmd"`
	Args []string `json:"args"`
}

type response struct {
	Out string `json:"out"`
	Err string `json:"err,omitempty"`
}

func client(sock string, args []string) (string, error) {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return "", err
	}
	defer c.Close()
	b, _ := json.Marshal(request{args[0], args[1:]})
	if _, err := c.Write(append(b, '\n')); err != nil {
		return "", err
	}
	var r response
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return "", err
	}
	if r.Err != "" {
		return r.Out, errors.New(r.Err)
	}
	return r.Out, nil
}

// browser is one Chrome and the page it drives, over the DevTools pipe.
type browser struct {
	cmd     *exec.Cmd
	w       io.Writer
	mu      sync.Mutex
	next    int
	calls   map[int]chan json.RawMessage
	session string
	auth    string
	dead    chan struct{}

	ev       sync.Mutex
	loads    int
	requests []string
	paused   []paused
}

type paused struct{ id, url string }

func serve(args []string) error {
	fl := flag.NewFlagSet("cdp serve", flag.ContinueOnError)
	sock := fl.String("sock", "", "the Unix socket to answer on")
	chrome := fl.String("chrome", "", "Chrome for Testing's binary")
	profile := fl.String("profile", "", "a new, empty profile dir")
	host := fl.String("map", "", "HOST[,HOST...]=127.0.0.1:PORT: the names Chrome reaches and the tunnel they go to")
	spki := fl.String("spki", "", "the base64 SHA-256 of the front's public key")
	if err := fl.Parse(args); err != nil {
		return err
	}
	name, to, ok := strings.Cut(*host, "=")
	if !ok || *sock == "" || *chrome == "" || *profile == "" || *spki == "" || !strings.HasPrefix(to, "127.0.0.1:") {
		return errors.New("serve needs -sock, -chrome, -profile, -map HOST[,HOST...]=127.0.0.1:PORT and -spki")
	}
	b, err := launch(*chrome, *profile, name, to, *spki)
	if err != nil {
		return err
	}
	defer b.cmd.Process.Kill()
	if err := os.MkdirAll(filepath.Dir(*sock), 0o700); err != nil {
		return err
	}
	os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		return err
	}
	defer ln.Close()
	os.Chmod(*sock, 0o600)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		var r request
		if err := json.NewDecoder(c).Decode(&r); err != nil {
			c.Close()
			continue
		}
		out, err := b.do(r)
		resp := response{Out: out}
		if err != nil {
			resp.Err = err.Error()
		}
		json.NewEncoder(c).Encode(resp)
		c.Close()
		if r.Cmd == "stop" {
			return nil
		}
	}
}

// launch starts Chrome on a DevTools pipe (fds 3 and 4) and opens the page it drives, with Network, Page and a
// virtual authenticator that is a platform passkey with user verification.
func launch(chrome, profile, name, to, spki string) (*browser, error) {
	inR, toChrome, err := os.Pipe() // Chrome reads fd 3
	if err != nil {
		return nil, err
	}
	outR, fromChrome, err := os.Pipe() // and writes fd 4
	if err != nil {
		return nil, err
	}
	b := &browser{calls: map[int]chan json.RawMessage{}, w: toChrome, dead: make(chan struct{})}
	rules := ""
	for _, n := range strings.Split(name, ",") {
		rules += "MAP " + n + " " + to + ", "
	}
	b.cmd = exec.Command(chrome, "--headless", "--remote-debugging-pipe", "--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps", "--use-mock-keychain",
		"--password-store=basic", "--host-resolver-rules="+rules+"MAP * ~NOTFOUND", "--ignore-certificate-errors-spki-list="+spki,
		"about:blank")
	b.cmd.ExtraFiles = []*os.File{inR, fromChrome}
	b.cmd.Stdout, b.cmd.Stderr = os.Stderr, os.Stderr
	b.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // end ends its children with it
	if err := b.cmd.Start(); err != nil {
		return nil, err
	}
	inR.Close()
	fromChrome.Close()
	go b.read(outR)
	var t struct{ TargetID string }
	if err := b.call("", "Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return nil, err
	}
	var s struct{ SessionID string }
	if err := b.call("", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &s); err != nil {
		return nil, err
	}
	b.session = s.SessionID
	for _, m := range []string{"Page.enable", "Network.enable", "Runtime.enable"} {
		if err := b.call(b.session, m, nil, nil); err != nil {
			return nil, err
		}
	}
	if err := b.call(b.session, "WebAuthn.enable", map[string]any{"enableUI": false}, nil); err != nil {
		return nil, err
	}
	var a struct{ AuthenticatorID string }
	if err := b.call(b.session, "WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{"protocol": "ctap2", "ctap2Version": "ctap2_1",
		"transport": "internal", "hasResidentKey": true, "hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true}}, &a); err != nil {
		return nil, err
	}
	b.auth = a.AuthenticatorID
	return b, nil
}

// read takes Chrome's NUL-ended messages: replies to calls, and the events the commands wait on.
func (b *browser) read(r io.Reader) {
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		m, err := br.ReadBytes(0)
		if err != nil {
			close(b.dead) // Chrome is gone
			return
		}
		var msg struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(m[:len(m)-1], &msg) != nil {
			continue
		}
		if msg.ID != 0 {
			b.mu.Lock()
			ch := b.calls[msg.ID]
			delete(b.calls, msg.ID)
			b.mu.Unlock()
			if ch != nil {
				ch <- json.RawMessage(m[:len(m)-1])
			}
			continue
		}
		b.ev.Lock()
		switch msg.Method {
		case "Page.loadEventFired":
			b.loads++
		case "Network.requestWillBeSent":
			var p struct{ Request struct{ URL string } }
			json.Unmarshal(msg.Params, &p)
			b.requests = append(b.requests, p.Request.URL)
		case "Fetch.requestPaused":
			var p struct {
				RequestID string
				Request   struct{ URL string }
			}
			json.Unmarshal(msg.Params, &p)
			b.paused = append(b.paused, paused{p.RequestID, p.Request.URL})
		}
		b.ev.Unlock()
	}
}

// call sends one command, on session when it is not "", and decodes its result into out.
func (b *browser) call(session, method string, params any, out any) error {
	b.mu.Lock()
	b.next++
	id := b.next
	ch := make(chan json.RawMessage, 1)
	b.calls[id] = ch
	m := map[string]any{"id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	if session != "" {
		m["sessionId"] = session
	}
	msg, _ := json.Marshal(m)
	_, err := b.w.Write(append(msg, 0))
	b.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case raw := <-ch:
		var r struct {
			Result json.RawMessage
			Error  *struct{ Message string }
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Error != nil {
			return fmt.Errorf("%s: %s", method, r.Error.Message)
		}
		if out != nil {
			return json.Unmarshal(r.Result, out)
		}
		return nil
	case <-b.dead:
		return fmt.Errorf("%s: Chrome exited", method)
	case <-time.After(60 * time.Second):
		return fmt.Errorf("%s: no reply in 60 s", method)
	}
}

// until polls f every 100 ms for up to secs seconds.
func until(secs float64, f func() bool) bool {
	for end := time.Now().Add(time.Duration(secs * float64(time.Second))); ; time.Sleep(100 * time.Millisecond) {
		if f() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func (b *browser) navigate(url string) error {
	b.ev.Lock()
	n := b.loads
	b.ev.Unlock()
	var r struct{ ErrorText string }
	if err := b.call(b.session, "Page.navigate", map[string]any{"url": url}, &r); err != nil {
		return err
	}
	if r.ErrorText != "" {
		return fmt.Errorf("navigate %s: %s", url, r.ErrorText)
	}
	if !until(30, func() bool { b.ev.Lock(); defer b.ev.Unlock(); return b.loads > n }) {
		return fmt.Errorf("navigate %s: no load event in 30 s", url)
	}
	return nil
}

// eval runs js in the page and returns its value as JSON.
func (b *browser) eval(js string) (string, error) {
	var r struct {
		Result struct {
			Value json.RawMessage
		}
		ExceptionDetails *struct {
			Text      string
			Exception struct{ Description string }
		}
	}
	if err := b.call(b.session, "Runtime.evaluate", map[string]any{"expression": js, "awaitPromise": true, "returnByValue": true, "userGesture": true}, &r); err != nil {
		return "", err
	}
	if e := r.ExceptionDetails; e != nil {
		return "", fmt.Errorf("%s %s", e.Text, e.Exception.Description)
	}
	if len(r.Result.Value) == 0 {
		return "null", nil
	}
	return string(r.Result.Value), nil
}

func secs(args []string, i int, def float64) float64 {
	var s float64
	if len(args) > i {
		if _, err := fmt.Sscan(args[i], &s); err == nil && s > 0 {
			return s
		}
	}
	return def
}

func (b *browser) do(r request) (string, error) {
	need := func(n int) error {
		if len(r.Args) < n {
			return fmt.Errorf("%s needs %d arguments", r.Cmd, n)
		}
		return nil
	}
	switch r.Cmd {
	case "open":
		if err := need(1); err != nil {
			return "", err
		}
		if err := b.navigate("about:blank"); err != nil {
			return "", err
		}
		return "ok\n", b.navigate(r.Args[0])
	case "eval":
		if err := need(1); err != nil {
			return "", err
		}
		v, err := b.eval(r.Args[0])
		return v + "\n", err
	case "wait":
		if err := need(1); err != nil {
			return "", err
		}
		var v string
		var err error
		ok := until(secs(r.Args, 1, 30), func() bool {
			v, err = b.eval(r.Args[0])
			return err == nil && v != "null" && v != "false" && v != `""` && v != "0"
		})
		if !ok {
			return v + "\n", fmt.Errorf("wait: still %s (%v)", v, err)
		}
		return v + "\n", nil
	case "hold":
		if err := need(1); err != nil {
			return "", err
		}
		return "ok\n", b.call(b.session, "Fetch.enable", map[string]any{"patterns": []any{map[string]any{"urlPattern": r.Args[0], "requestStage": "Request"}}}, nil)
	case "held":
		var out string
		ok := until(secs(r.Args, 0, 30), func() bool {
			b.ev.Lock()
			defer b.ev.Unlock()
			out = ""
			for _, p := range b.paused {
				out += p.url + "\n"
			}
			return len(b.paused) > 0
		})
		if !ok {
			return "", errors.New("held: no request paused")
		}
		return out, nil
	case "release":
		b.ev.Lock()
		ps := b.paused
		b.paused = nil
		b.ev.Unlock()
		for _, p := range ps {
			if err := b.call(b.session, "Fetch.continueRequest", map[string]any{"requestId": p.id}, nil); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("%d\n", len(ps)), b.call(b.session, "Fetch.disable", nil, nil)
	case "requests":
		b.ev.Lock()
		defer b.ev.Unlock()
		return strings.Join(append(b.requests, ""), "\n"), nil
	case "creds":
		var c struct {
			Credentials []struct {
				CredentialID string
				SignCount    int
			}
		}
		if err := b.call(b.session, "WebAuthn.getCredentials", map[string]any{"authenticatorId": b.auth}, &c); err != nil {
			return "", err
		}
		var out string
		for _, x := range c.Credentials {
			raw, err := base64.StdEncoding.DecodeString(x.CredentialID)
			if err != nil {
				return "", err
			}
			out += fmt.Sprintf("%s %d\n", base64.RawURLEncoding.EncodeToString(raw), x.SignCount)
		}
		return out, nil
	case "stop":
		b.call("", "Browser.close", nil, nil)
		return "ok\n", b.end()
	}
	return "", fmt.Errorf("no command %q", r.Cmd)
}

// end ends Chrome with its children and waits until none is left: one that still writes makes the gate's rm of the
// profile fail.
func (b *browser) end() error {
	group := -b.cmd.Process.Pid
	syscall.Kill(group, syscall.SIGKILL)
	b.cmd.Wait()
	for range 100 {
		if syscall.Kill(group, 0) != nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("some of the browser's processes did not end")
}

// renderReply prints render.Single's lines for the P of a pending.get reply.
func renderReply(in io.Reader, out io.Writer) error {
	var r struct {
		P         string            `json:"p"`
		Plaintext map[string]string `json:"plaintext"`
		Related   bool              `json:"related"`
	}
	if err := json.NewDecoder(in).Decode(&r); err != nil {
		return err
	}
	p, err := approval.ParseP([]byte(r.P))
	if err != nil {
		return err
	}
	o, _ := ops.Lookup(p.Name)
	d, err := render.Single(o, p, r.Plaintext, r.Related)
	if err != nil {
		return err
	}
	for _, l := range [][]string{d.Header, d.Fields, d.Text, d.Footer} {
		for _, x := range l {
			fmt.Fprintln(out, x)
		}
	}
	return nil
}
