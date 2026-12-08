// Package approvald is agentbox-approvald (ARCHITECTURE.md §2, §5.4 Phone flow, approve.sock calls; #354): the phone
// review page, served from 127.0.0.1:43100 behind tailscale serve, and the relay of its three calls to rootd on
// approve.sock. It holds no key and no state, and serves only the bytes compiled into it. Every byte from the network
// is the page's or an attacker's, so approvald calls rootd only with a line it builds itself from a body that passes
// rootd's own grammar (internal/approvald/wire), and relays rootd's reply line as it came. rootd checks everything
// again; approvald's checks only keep a bad body off approve.sock.
package approvald

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"agentbox/internal/approvald/wire"
)

const (
	// Addr is the one address approvald serves, from the listener PID 1 binds (agentbox-approvald.socket).
	Addr = "127.0.0.1:43100"
	// Sock is approve.sock, the one socket approvald connects to.
	Sock = "/run/agentbox-rootd-approve/approve.sock"

	maxBody  = 64 << 10 // a request body
	maxReply = 4 << 20  // rootd's reply line, its LF included
	inFlight = 8        // API requests on approve.sock at once
)

// callTimeout is one approve.sock call's time, from its dial to its reply line; a var for the tests.
var callTimeout = 10 * time.Second

// routes are the API paths, each with the one call it makes.
var routes = map[string]string{"/api/get": "pending.get", "/api/approve": "pending.approve_webauthn", "/api/finish": "passkey.finish"}

//go:embed page/page.html page/page.css page/tables.gen.js page/page.js page/unregister.js
var files embed.FS

// Unregister is the service worker approvald serves for every worker script fetch (page/unregister.js, #646): it
// removes a registration another handler left on the box's name at the browser's next update check.
var Unregister = func() []byte {
	b, err := files.ReadFile("page/unregister.js")
	if err != nil {
		panic(err) // embedded
	}
	return b
}()

// Page is the one HTML document approvald serves, with its one inline style and its one inline script, tables.gen.js
// then page.js. CSP allows exactly those two by their SHA-256.
var Page, CSP = page()

func page() ([]byte, string) {
	read := func(name string) string {
		b, err := files.ReadFile("page/" + name)
		if err != nil {
			panic(err) // embedded
		}
		return string(b)
	}
	style, script := read("page.css"), read("tables.gen.js")+read("page.js")
	doc := read("page.html")
	for _, r := range [][2]string{{"{{style}}", style}, {"{{script}}", script}} {
		if strings.Count(doc, r[0]) != 1 {
			panic("page.html: want one " + r[0])
		}
		doc = strings.Replace(doc, r[0], r[1], 1)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return base64.StdEncoding.EncodeToString(h[:]) }
	return []byte(doc), "default-src 'none'; script-src 'sha256-" + sum(script) + "'; style-src 'sha256-" + sum(style) +
		"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'"
}

// Headers are on every response approvald writes.
var Headers = map[string]string{
	"Content-Security-Policy":    CSP,
	"Cross-Origin-Opener-Policy": "same-origin",
	"X-Content-Type-Options":     "nosniff",
	"Referrer-Policy":            "no-referrer",
	"Cache-Control":              "no-store",
}

// Listener is approvald's listener among the sockets systemd passed: exactly one, named approvald, TCP on Addr. Any
// other set comes from a unit that is wrong, so approvald refuses to start.
func Listener(ls map[string]net.Listener) (net.Listener, error) {
	l, ok := ls["approvald"]
	if !ok || len(ls) != 1 {
		return nil, errors.New("want exactly the approvald socket from systemd")
	}
	if a, ok := l.Addr().(*net.TCPAddr); !ok || a.String() != Addr {
		return nil, fmt.Errorf("the approvald socket is %s %s, not tcp %s", l.Addr().Network(), l.Addr(), Addr)
	}
	return l, nil
}

// Server is approvald's handler: the page and the three routes, relayed to rootd on Sock.
type Server struct {
	Sock  string
	slots chan struct{}
}

// New is a Server that relays to sock.
func New(sock string) *Server { return &Server{Sock: sock, slots: make(chan struct{}, inFlight)} }

// HTTP is approvald's HTTP server for s, with its limits. It reads one request per connection: with no keep-alive, no
// framing trick can put a second request on a connection.
func HTTP(s *Server) *http.Server {
	h := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second}
	h.SetKeepAlivesEnabled(false)
	return h
}

// ServeHTTP is GET / for the page, and POST /api/get, /api/approve and /api/finish with Content-Type application/json
// and a Content-Length of at most 64 KiB; anything else is 404. An API request whose Sec-Fetch-Site is not same-origin
// is 403, and a body that doesn't decode to its call is 400; neither calls rootd. Then rootd's reply, or 502 when
// approve.sock gives none, or 503 while 8 calls are in flight. It logs no id and no body. A GET that carries
// Service-Worker: script, which only a browser's fetch of a worker's script does, gets Unregister at any path, with
// Service-Worker-Allowed: / so that it may take the place of a worker registered for all of the box's origin (#646).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for k, v := range Headers {
		w.Header()[k] = []string{v}
	}
	if r.Method == http.MethodGet && slices.Equal(r.Header.Values("Service-Worker"), []string{"script"}) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("Service-Worker-Allowed", "/")
		w.Write(Unregister)
		return
	}
	if r.Method == http.MethodGet && r.RequestURI == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(Page)
		return
	}
	op, ok := routes[r.URL.Path]
	if !ok || r.Method != http.MethodPost || r.RequestURI != r.URL.Path || !slices.Equal(r.Header.Values("Content-Type"), []string{"application/json"}) ||
		r.ContentLength < 0 || r.ContentLength > maxBody || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !slices.Equal(r.Header.Values("Sec-Fetch-Site"), []string{"same-origin"}) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(r.Body)
	c, ok := wire.DecodeBody(op, body)
	if err != nil || !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	rep, err := s.call(c.Line())
	if err != nil {
		log.Printf("%s: approve.sock gave no reply: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(rep)
}

// call sends line on a new approve.sock connection and returns rootd's reply line, LF and all, unparsed: the one line
// of at most maxReply bytes that comes back within callTimeout.
func (s *Server) call(line []byte) ([]byte, error) {
	if len(line) > wire.MaxLine {
		return nil, errors.New("a line over 64 KiB")
	}
	c, err := net.DialTimeout("unix", s.Sock, callTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(callTimeout))
	if _, err := c.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	var rep []byte
	b := make([]byte, 64<<10)
	for {
		n, err := c.Read(b)
		rep = append(rep, b[:n]...)
		if i := bytes.IndexByte(rep, '\n'); i >= 0 && i < maxReply {
			return rep[:i+1], nil
		}
		if len(rep) >= maxReply {
			return nil, errors.New("a reply over 4 MiB")
		}
		if err != nil {
			return nil, err
		}
	}
}
