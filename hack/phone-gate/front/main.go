// Command front is hack/phone-gate.sh's and hack/app-gate.sh's stand-in for tailscaled's HTTPS front on the box (#354,
// #749): no tailnet, no login and no key of anyone's. It serves each https address of the stand-in tailscale CLI's own
// serve.json as Tailscale serve would, all of them on one port, told apart by the Host header: <box>:443, <box>:<port>
// for an app's, and a Service's own name. It reads the file at each request: the handlers of the address, each Proxy
// one to its target with its mount stripped, the longest mount first. Run it as root, as tailscaled runs, since only
// uid 0 may reach approvald's 127.0.0.1:43100 and an app's ingress port.
//
//	front -serve FILE -box BOX -listen 127.0.0.1:PORT -spki FILE [-hostile 127.0.0.1:PORT]
//
// Its certificate is one it makes at start for BOX's tailnet, with a key that lives in its memory only; -spki gets the base64
// SHA-256 of that public key, which the gate's browser takes as valid. -hostile also serves the gate's hostile app,
// for a /x mount: a page, and a service worker that asks for scope / and answers every navigation with that page
// itself, so approvald's page never loads while it lives; it passes every other request through. Each request it
// serves is one log line: method, host, path and status.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// hostilePage and hostileWorker are the hostile app PLAN-G14 mounts at /x: the gate's browser runs its attack in the
// page, as script on the box's own origin would. The worker answers each navigation with the page, as a worker that
// meant harm would (#646), so the box's own page can't drop it: only approvald's answer to its update check can.
const (
	hostileHTML   = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>hostile</title></head><body><p id="x">hostile</p></body></html>`
	hostilePage   = hostileHTML + "\n"
	hostileWorker = "self.addEventListener('install', () => self.skipWaiting());\n" +
		"self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));\n" +
		"self.addEventListener('fetch', (e) => e.respondWith(e.request.mode === 'navigate' ?\n" +
		"  new Response('" + hostileHTML + "', {headers: {'Content-Type': 'text/html; charset=utf-8'}}) : fetch(e.request)));\n"
)

func main() {
	serveFile := flag.String("serve", "", "the stand-in tailscale's serve.json")
	box := flag.String("box", "", "the box's tailnet name")
	listen := flag.String("listen", "", "127.0.0.1:PORT to serve HTTPS on")
	spki := flag.String("spki", "", "a file for the base64 SHA-256 of the certificate's public key")
	hostile := flag.String("hostile", "", "127.0.0.1:PORT to serve the hostile app on")
	flag.Parse()
	if *serveFile == "" || *box == "" || !strings.HasPrefix(*listen, "127.0.0.1:") || *spki == "" || *hostile != "" && !strings.HasPrefix(*hostile, "127.0.0.1:") {
		log.Fatal("front: needs -serve, -box, -listen 127.0.0.1:PORT and -spki; -hostile is 127.0.0.1:PORT too")
	}
	cert, pin, err := certificate(*box)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*spki, []byte(pin+"\n"), 0o644); err != nil {
		log.Fatal(err)
	}
	if *hostile != "" {
		go func() {
			log.Fatal(http.ListenAndServe(*hostile, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprint(w, hostilePage)
				case "/sw.js":
					w.Header().Set("Content-Type", "text/javascript")
					w.Header().Set("Service-Worker-Allowed", "/")
					fmt.Fprint(w, hostileWorker)
				default:
					http.NotFound(w, r)
				}
			})))
		}()
	}
	srv := &http.Server{Addr: *listen, Handler: front{*serveFile}, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second}
	log.Printf("front: https://%s/ on %s", *box, *listen)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// certificate makes a self-signed certificate for box and every other name of its tailnet, a Service's, its key in
// memory only, and the base64 SHA-256 of its public key.
func certificate(box string) (tls.Certificate, string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	_, tailnet, _ := strings.Cut(box, ".")
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: box}, DNSNames: []string{box, "*." + tailnet},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(spki)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, base64.StdEncoding.EncodeToString(sum[:]), nil
}

type front struct{ serve string }

// handler is one serve.json handler: Tailscale's Proxy, Text or Path. The front serves Proxy and Text.
type handler struct {
	Proxy, Text, Path string
}

// web is serve.json's Web, the box's or a Service's: "<name>:<port>" to its handlers by mount.
type web map[string]struct{ Handlers map[string]handler }

func (f front) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &status{ResponseWriter: w, code: 200}
	defer func() { log.Printf("%s %s %s %d", r.Method, r.Host, r.URL.Path, rw.code) }()
	mount, h, err := f.route(r)
	switch {
	case err != nil:
		http.Error(rw, err.Error(), http.StatusNotFound)
	case h.Text != "":
		fmt.Fprint(rw, h.Text)
	case h.Proxy != "":
		u, err := url.Parse(h.Proxy)
		if err != nil {
			http.Error(rw, "bad target", http.StatusBadGateway)
			return
		}
		p := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			if mount != "/" {
				pr.Out.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(pr.In.URL.Path, mount), "/")
				pr.Out.URL.RawPath = ""
			}
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		}}
		p.ServeHTTP(rw, r)
	default:
		http.Error(rw, "a handler the stand-in doesn't serve", http.StatusNotImplemented)
	}
}

// route is the longest mount that holds r's path at the address r names, and its handler: an address with no port is
// :443's, and one no entry serves has none.
func (f front) route(r *http.Request) (string, handler, error) {
	addr := r.Host
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	b, err := os.ReadFile(f.serve)
	if err != nil {
		return "", handler{}, err
	}
	var sc struct {
		Web      web
		Services map[string]struct{ Web web }
	}
	if err := json.Unmarshal(b, &sc); err != nil {
		return "", handler{}, err
	}
	handlers := sc.Web[addr].Handlers
	for _, s := range sc.Services {
		if w, ok := s.Web[addr]; ok {
			handlers = w.Handlers
		}
	}
	best := ""
	for m := range handlers {
		if (m == "/" || r.URL.Path == m || strings.HasPrefix(r.URL.Path, strings.TrimSuffix(m, "/")+"/")) && len(m) > len(best) {
			best = m
		}
	}
	if best == "" {
		return "", handler{}, errors.New("no handler")
	}
	return best, handlers[best], nil
}

type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }
