// Command proxy is the HTTP proxy that hack/archive-gate.sh puts in its test seed. It listens on 127.0.0.1 only: the VM
// reaches it through vmnet's forward of its port (AGENTBOX_VM_FWD). It passes on reads of the Ubuntu archive and refuses
// anything else. As long as the -until file is missing, the first answer to a path that matches -cut breaks off half way,
// and after that every request finds the connection closed: the archive is gone in the middle of an install, and back once
// the file is there. It logs each request and what it did with it. Test fixture: never shipped.
package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"strconv"
	"sync/atomic"
)

// archive matches the hosts an installer and its box fetch Ubuntu packages from: this is a proxy to no other place
var archive = regexp.MustCompile(`^(([a-z]{2}\.)?archive|security|ports)\.ubuntu\.com(:80)?$`)

func handler(cut *regexp.Regexp, until string, rt http.RoundTripper) http.Handler {
	var gone atomic.Bool
	back := func() bool { _, err := os.Stat(until); return err == nil }
	pass := &httputil.ReverseProxy{
		Rewrite:       func(*httputil.ProxyRequest) {}, // a request to a proxy holds the archive's whole URL already
		Transport:     rt,
		FlushInterval: -1, // send each piece at once: a dropped connection loses what is still in a buffer
		ModifyResponse: func(r *http.Response) error {
			if half := r.ContentLength / 2; half > 0 && cut.MatchString(r.Request.URL.Path) && r.Request.Method == http.MethodGet && !back() && gone.CompareAndSwap(false, true) {
				log.Printf("cut %s after %d of %d bytes", r.Request.URL, half, r.ContentLength)
				r.Body = struct {
					io.Reader
					io.Closer
				}{io.MultiReader(io.LimitReader(r.Body, half), broken{}), r.Body} // on a read error ReverseProxy drops the connection
			}
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != http.MethodGet && r.Method != http.MethodHead, r.URL.Scheme != "http", !archive.MatchString(r.URL.Host):
			log.Printf("refused %s %s", r.Method, r.RequestURI)
			http.Error(w, "only the Ubuntu archive", http.StatusForbidden)
		case gone.Load() && !back():
			log.Printf("gone %s", r.URL)
			panic(http.ErrAbortHandler) // closes the connection with no answer
		default:
			log.Printf("pass %s", r.URL)
			pass.ServeHTTP(w, r)
		}
	})
}

type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, errors.New("cut") }

func main() {
	port := flag.Int("port", 0, "TCP port on 127.0.0.1")
	cut := flag.String("cut", "", "regexp: the first answer to a path that matches breaks off half way")
	until := flag.String("until", "", "the archive is back once this file is there")
	flag.Parse()
	re, err := regexp.Compile(*cut)
	if *port < 1 || *port > 65535 || *cut == "" || err != nil || *until == "" || flag.NArg() > 0 {
		log.Fatal("usage: proxy -port PORT -cut REGEXP -until FILE")
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))) // loopback only, never all interfaces
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(l, handler(re, *until, &http.Transport{DisableCompression: true})))
}
