// Package fetch gets a pinned file over HTTPS from a public address (File). agentbox model fetch (#287) puts the pinned
// model in agentbox-model-fetch.service's stage dir with it, as the unprivileged agentbox-model, and the unit's root step
// then copies it into place (llm.Install). The task image's pinned archives come the same way (#757, internal/image/build).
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

// Outside is a fetch failure the network or the host caused: no route, a refused address, a status other than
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
		return fmt.Errorf("%s is in a private range (%s): a pinned fetch never connects there", ap, why)
	}
	return nil
}

// Fetch puts the pinned model in dir as llm.Staged. One that already verifies is kept and nothing is fetched, so a box
// whose install step keeps failing does not fetch 675 MB every 15 min.
func Fetch(ctx context.Context, c *http.Client, dir string) error {
	return File(ctx, c, llm.ModelURL, filepath.Join(dir, llm.Staged), llm.ModelBytes, llm.ModelSHA256)
}

// maxUnsized is the most a file whose pin has no size may hold: the task image's largest archive is about 250 MB.
const maxUnsized = 1 << 30

// File puts the bytes of src at dst: the body streams into a part file beside it while it is hashed, the read stops one
// byte past the pinned size (-1: the pin has none, so maxUnsized), and the part file becomes dst only if its size and
// hash are the pin's. A dst that already verifies is kept and nothing is fetched. Every refusal of what the host sent
// is *Outside; an error of the box's own (dst's dir) is not.
func File(ctx context.Context, c *http.Client, src, dst string, size int64, sum string) error {
	part := filepath.Join(filepath.Dir(dst), ".part")
	if ok, err := verify(dst, size, sum); err != nil || ok {
		return err
	}
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if u, err := url.Parse(src); err != nil || u.Scheme != "https" {
		return fmt.Errorf("URL %q: https only", src)
	}
	most := size
	if size < 0 {
		most = maxUnsized
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "agentbox-fetch")
	resp, err := c.Do(req)
	if err != nil {
		return outside("%w", err) // it names the method and the URL
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return outside("GET %s: %s", src, resp.Status)
	}
	if n := resp.ContentLength; n > most || n >= 0 && size >= 0 && n != size {
		return outside("GET %s: the host sends %d bytes; the pin takes %d", src, n, most)
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, rerr, werr := copyWatched(io.MultiWriter(f, h), io.LimitReader(resp.Body, most+1), cancel)
	if werr == nil {
		werr = f.Sync()
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		os.Remove(part)
		return err // the dir's, such as a full disk: the unit fails, and its failure alerts
	}
	got := hex.EncodeToString(h.Sum(nil))
	switch {
	// Go's transport can end a cut body with a clean EOF (#817)
	case rerr != nil, (n < size || size < 0 && got != sum) && context.Cause(ctx) != nil:
		if c := context.Cause(ctx); c != nil {
			rerr = c // the stall cut, or the unit's own deadline
		}
		err = outside("GET %s: the body: %w", src, rerr)
	case n > most:
		err = outside("GET %s: the host sent more than %d bytes", src, most)
	case n < size:
		err = outside("GET %s: the host sent only %d bytes; the pin is %d", src, n, size)
	case got != sum:
		err = outside("GET %s: the host's bytes have SHA-256 %s; the pin is %s", src, got, sum)
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	if err := os.Rename(part, dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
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

// verify reports whether path is a regular file of size bytes (-1: any) with SHA-256 sum. A path that is not one is
// removed: it is not the pin's, only room taken.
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
	if fi.Mode().IsRegular() && (fi.Size() == size || size < 0) {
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
