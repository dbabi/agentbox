// Package fetch is agentbox model fetch (#287): the pinned model over HTTPS into agentbox-model-fetch.service's stage
// dir, as the unprivileged agentbox-model, which the unit's root step then copies into place (llm.Install).
package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"agentbox/internal/llm"
	"agentbox/internal/rootd/resolve"
)

// Outside is a fetch failure the network or the model host caused: no route, a refused address, a status other than
// 200, or bytes that are not the pin's. agentbox model fetch exits 0 for it, so the unit never ends failed while the
// host is down or blocked, and the timer tries again in 15 min; rootd alerts once the model has been missing an hour.
type Outside struct{ Err error }

func (o *Outside) Error() string { return o.Err.Error() }
func (o *Outside) Unwrap() error { return o.Err }

func outside(format string, a ...any) error { return &Outside{fmt.Errorf(format, a...)} }

// stall is how long the body may send nothing before the fetch gives up on it. A var for tests.
var stall = 2 * time.Minute

// Client is the fetch's HTTP client (#287): no proxy and no compression, TLS 1.2 or later from roots (nil: the
// system's), https only and at most 5 redirects, and every connection's address checked after resolution, the
// redirects' too: an address in a private range (Appendix B's, with their NAT64 and 6to4 forms) is refused, as the
// unit's IPAddressDeny= refuses it again. allow is a test's own server, the one such address it may reach; "" on a box.
func Client(roots *x509.CertPool, allow string) *http.Client {
	d := &net.Dialer{Timeout: 30 * time.Second, Resolver: &net.Resolver{PreferGo: true},
		Control: func(_, address string, _ syscall.RawConn) error { return admit(address, allow) }}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, ForceAttemptHTTP2: true, DisableCompression: true,
		MaxResponseHeaderBytes: 64 << 10, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: time.Minute, IdleConnTimeout: time.Minute}
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("over 5 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to %s://: https only", req.URL.Scheme)
		}
		return nil
	}}
}

// admit is each connection's check, on the address the dial resolved.
func admit(address, allow string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddrPort(allow); err == nil && a == ap {
		return nil
	}
	if why := resolve.CheckPrefix(ap.Addr()); why != "" {
		return fmt.Errorf("%s is in a private range (%s): the model fetch never connects there", ap, why)
	}
	return nil
}

// Fetch puts the pinned model in dir as llm.Staged: the body streams into a part file while it is hashed, the read
// stops one byte past the pinned size, and the part file becomes llm.Staged only if its size and hash are the pin's.
// An llm.Staged file that already verifies is kept and nothing is fetched, so a box whose install step keeps failing
// does not fetch 675 MB every 15 min. Every refusal of what the host sent is *Outside; an error of the box's own (the
// stage dir) is not.
func Fetch(ctx context.Context, c *http.Client, dir string) error {
	return fetch(ctx, c, llm.ModelURL, dir, llm.ModelBytes, llm.ModelSHA256)
}

func fetch(ctx context.Context, c *http.Client, src, dir string, size int64, sum string) error {
	staged, part := filepath.Join(dir, llm.Staged), filepath.Join(dir, ".part")
	if ok, err := verify(staged, size, sum); err != nil || ok {
		return err
	}
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if u, err := url.Parse(src); err != nil || u.Scheme != "https" {
		return fmt.Errorf("model URL %q: https only", src)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "agentbox-model-fetch")
	resp, err := c.Do(req)
	if err != nil {
		return outside("GET the model: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return outside("GET the model: %s", resp.Status)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return outside("the host sends %d bytes; the pin is %d", resp.ContentLength, size)
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, rerr, werr := copyWatched(io.MultiWriter(f, h), io.LimitReader(resp.Body, size+1), cancel)
	if werr == nil {
		werr = f.Sync()
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		os.Remove(part)
		return err // the stage dir's, such as a full disk: the unit fails, and its failure alerts
	}
	got := hex.EncodeToString(h.Sum(nil))
	switch {
	case rerr != nil, n < size && context.Cause(ctx) != nil: // Go's transport can end a cut body with a clean EOF (#817)
		if c := context.Cause(ctx); c != nil {
			rerr = c // the stall cut, or the unit's own deadline
		}
		err = outside("the model's body: %w", rerr)
	case n > size:
		err = outside("the host sent more than the pinned %d bytes", size)
	case n < size:
		err = outside("the host sent only %d bytes; the pin is %d", n, size)
	case got != sum:
		err = outside("the host's bytes have SHA-256 %s; the pin is %s", got, sum)
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	if err := os.Rename(part, staged); err != nil {
		return err
	}
	return syncDir(dir)
}

// copyWatched copies src to dst and returns the bytes copied, src's error and dst's apart: one is the host's, the
// other the box's. A src that sends nothing for stall is cut through cancel.
func copyWatched(dst io.Writer, src io.Reader, cancel context.CancelCauseFunc) (n int64, rerr, werr error) {
	t := time.AfterFunc(stall, func() { cancel(fmt.Errorf("no byte in %v", stall)) })
	defer t.Stop()
	buf := make([]byte, 256<<10)
	for {
		m, err := src.Read(buf)
		if m > 0 {
			t.Reset(stall)
			if _, werr = dst.Write(buf[:m]); werr != nil {
				return n, nil, werr
			}
			n += int64(m)
		}
		if errors.Is(err, io.EOF) {
			return n, nil, nil
		}
		if err != nil {
			return n, err, nil
		}
	}
}

// verify reports whether path is a regular file of size bytes with SHA-256 sum. A path that is not one is removed:
// it is no model, only room taken.
func verify(path string, size int64, sum string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.Join(err, removeStale(path))
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if fi.Mode().IsRegular() && fi.Size() == size {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return false, err
		}
		if hex.EncodeToString(h.Sum(nil)) == sum {
			return true, nil
		}
	}
	return false, removeStale(path)
}

func removeStale(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
