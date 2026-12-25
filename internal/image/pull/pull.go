// Package pull is agentbox osbuild pull (#173, ARCHITECTURE.md §5.3): it fetches an image base pinned by digest over
// HTTPS into an OCI layout, unpacking nothing, as its own unprivileged user in a transient osbuild-pull@ unit. rootd
// starts the unit and trusts none of what it wrote: it makes the archive itself and checks it (image.FromLayout,
// image.ArchiveCheck, image.CheckPin) before any podman load.
package pull

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/image"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/seccomp"
)

// A unit's fixed paths, in its own /tmp (PrivateTmp): the layout it writes, the agentbox binary it runs, and the file
// it names a typed refusal in.
const (
	UnitWork = "/tmp/w"
	unitExe  = "/tmp/agentbox"
	Refusal  = "refused.json"
)

// User is the unit's user (sysusers.d/agentbox.conf): not root, which could add an approver at once
// (internal/rootd/approvers.go), and owner of nothing but the pull dir rootd gives it.
const User = "agentbox-pull"

// Account is User's uid and gid.
func Account() (uid, gid int, err error) {
	u, err := user.Lookup(User)
	if err != nil {
		return 0, 0, fmt.Errorf("the pull user: %v", err)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid, nil
}

// Timeout is a unit's RuntimeMaxSec.
const Timeout = 20 * time.Minute

// Props are the unit's properties (#173): its own user and no capability; agentbox's state, rootd's sockets and
// systemd's private socket out of view, and no AF_UNIX socket at all; IPv4 and IPv6 only, never to a private range but
// resolved's stub, or, on a test box, the one gate registry test names (an IP literal and port). RestrictAddressFamilies=
// filters socket(2) only (systemd.exec(5)), so io_uring, which makes sockets too (@aio), is refused (#876). The command
// takes btrfs's ioctls away with seccomp(2), which @system-service leaves out. No pull starts while the quota fence is up:
// it writes inside 2/0 (quota.FenceAssert).
func Props(test string) []string {
	allow := "127.0.0.53"
	if ap, err := netip.ParseAddrPort(test); err == nil {
		allow += " " + ap.Addr().String()
	}
	return []string{"User=" + User, "Group=" + User, "PrivateTmp=disconnected", "ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
		"ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes", "ProtectProc=invisible",
		"RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
		"SystemCallFilter=@system-service", "SystemCallFilter=~@aio", "SystemCallFilter=seccomp", "SystemCallArchitectures=native", "UMask=0077",
		"InaccessiblePaths=/var/lib/agentbox -/etc/agentbox /run/agentbox /run/agentbox-rootd /run/agentbox-rootd-approve /run/systemd/private -/run/dbus",
		"RestrictAddressFamilies=AF_INET AF_INET6",
		"IPAddressDeny=" + strings.Join(append(append([]string{}, fw.Private4...), fw.Private6...), " "), "IPAddressAllow=" + allow,
		"MemoryMax=512M", "TasksMax=256", "RuntimeMaxSec=" + strconv.Itoa(int(Timeout.Seconds())), quota.FenceAssert}
}

// Unit is one osbuild-pull@<ID> run: the host's pull dir it binds at /tmp/w, the agentbox binary, the box's
// architecture, the ref, and AGENTBOX_TEST_REGISTRY's host:port on a test box.
type Unit struct {
	ID, Work, Exe, Arch string
	Ref                 image.Ref
	Test                string
}

var (
	reUnitID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reHostPath = regexp.MustCompile(`^(/[A-Za-z0-9._+~-]+)+$`) // a release dir may hold a '~' (install.sh's versions)
)

// TestRegistry checks AGENTBOX_TEST_REGISTRY: an IP literal and a port, so rootd can let the unit reach that address.
func TestRegistry(v string) error {
	if ap, err := netip.ParseAddrPort(v); v != "" && (err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.String() != v) {
		return fmt.Errorf("AGENTBOX_TEST_REGISTRY %.80q: want <ip>:<port>", v)
	}
	return nil
}

// Argv is the unit's one systemd-run, its output to the unit's journal.
func (u Unit) Argv() ([]string, error) {
	if !reUnitID.MatchString(u.ID) || u.Arch != "amd64" && u.Arch != "arm64" || TestRegistry(u.Test) != nil {
		return nil, fmt.Errorf("osbuild-pull: bad unit %q %q %q", u.ID, u.Arch, u.Test)
	}
	if _, err := image.ParseRef(u.Ref.String()); err != nil {
		return nil, err
	}
	for _, p := range []string{u.Work, u.Exe} {
		if !reHostPath.MatchString(p) {
			return nil, fmt.Errorf("osbuild-pull: bad path %q", p)
		}
	}
	a := []string{"systemd-run", "--unit=osbuild-pull@" + u.ID + ".service", "--quiet", "--wait", "--collect", "--service-type=exec"}
	for _, p := range append(Props(u.Test), "BindPaths="+u.Work+":"+UnitWork, "BindReadOnlyPaths="+u.Exe+":"+unitExe) {
		a = append(a, "-p", p)
	}
	// systemd-run checks that the command exists where it runs, and /tmp/agentbox is only the unit's: env, which both
	// have, starts the bound binary
	a = append(a, "/usr/bin/env", unitExe, "osbuild", "pull", "--arch", u.Arch)
	if u.Test != "" {
		a = append(a, "--test-registry", u.Test)
	}
	return append(a, "--", u.Ref.String()), nil
}

// RunUnit runs u and waits for it. Its error holds systemd-run's words, never the registry's, which stay in the journal.
func RunUnit(ctx context.Context, u Unit) error {
	argv, err := u.Argv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout+30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out capped
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("osbuild-pull@%s: %v: %q", u.ID, err, bytes.TrimSpace(out.b))
	}
	return nil
}

type capped struct{ b []byte }

func (c *capped) Write(p []byte) (int, error) {
	if room := 4096 - len(c.b); room > 0 {
		c.b = append(c.b, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

// Run is `agentbox osbuild pull` in its unit: the pull into /tmp/w, with the system's roots. First it takes the services'
// filter (§2 Common hardening): a subvolume made in the pull dir could lie outside 2/0, and rootd can't delete the files
// of a read-only one (#903).
func Run(ref, arch, test string) error {
	if _, _, err := seccomp.InstallService(); err != nil {
		return err
	}
	r, err := image.ParseRef(ref)
	if err == nil {
		err = TestRegistry(test)
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	return run(ctx, r, arch, test, UnitWork, nil)
}

// run pulls r into dir, and on a typed refusal writes its code in refused.json there, for rootd's reply.
func run(ctx context.Context, r image.Ref, arch, test, dir string, roots *x509.CertPool) error {
	err := newClient(arch, test, roots).pull(ctx, r, dir)
	if code, ok := image.IsRefused(err); ok {
		b, _ := json.Marshal(map[string]string{"code": code, "detail": trunc(err.Error(), 1024)})
		if werr := os.WriteFile(filepath.Join(dir, Refusal), b, 0o600); werr != nil {
			return errors.Join(err, werr)
		}
	}
	return err
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// The media types a pull asks for: OCI only.
const (
	indexType    = "application/vnd.oci.image.index.v1+json"
	manifestType = "application/vnd.oci.image.manifest.v1+json"
)

type client struct {
	http  *http.Client
	arch  string
	token string // the bearer token of this pull's repo, once a challenge asked for one
}

// newClient is a registry client for one pull: no proxy, TLS from the system roots (tests pass their own), https on
// every redirect, and every connection's address checked after resolution: no private range but test's host:port.
func newClient(arch, test string, roots *x509.CertPool) *client {
	d := &net.Dialer{Timeout: 30 * time.Second, Resolver: &net.Resolver{PreferGo: true},
		Control: func(_, address string, _ syscall.RawConn) error { return admit(address, test) }}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 30 * time.Second,
		ResponseHeaderTimeout: time.Minute, IdleConnTimeout: time.Minute}
	return &client{arch: arch, http: &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("over 5 redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to %s://: https only", req.URL.Scheme)
		}
		return nil
	}}}
}

// admit is each connection's check, on the address the dial resolved: a private range (Appendix B's, with NAT64 and
// 6to4 forms) is refused, but the test registry's own address and port.
func admit(address, test string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if t, err := netip.ParseAddrPort(test); err == nil && t == ap {
		return nil
	}
	if why := resolve.CheckPrefix(ap.Addr()); why != "" {
		return fmt.Errorf("%s is in a private range (%s): a pull never connects there", ap, why)
	}
	return nil
}

// apiHost is the host a registry serves its API on: Docker Hub's refs name docker.io.
func apiHost(registry string) string {
	if registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return registry
}

// pull fetches r into the layout at dir: the pinned index or manifest, the linux/<arch> manifest an index names, its
// config, then each layer, each checked against its digest and size before anything parses it, the manifest and the
// config also as ArchiveCheck checks them, so a refused base fetches no layer. Last, index.json and oci-layout.
func (c *client) pull(ctx context.Context, r image.Ref, dir string) error {
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		return err
	}
	keep := func(d string, b []byte) error {
		return os.WriteFile(filepath.Join(blobs, strings.TrimPrefix(d, "sha256:")), b, 0o600)
	}
	base := "https://" + apiHost(r.Registry) + "/v2/" + r.Repo
	top, err := c.small(ctx, base+"/manifests/"+r.Digest, image.Blob{Digest: r.Digest, Size: -1})
	if err != nil {
		return err
	}
	var mt struct {
		MediaType string `json:"mediaType"`
	}
	json.Unmarshal(top, &mt)
	md, m := image.Blob{Digest: r.Digest, Size: int64(len(top))}, top
	switch mt.MediaType {
	case indexType:
		if err := keep(r.Digest, top); err != nil {
			return err
		}
		if md.Digest, md.Size, err = image.Platform(top, c.arch); err != nil {
			return err
		}
		if m, err = c.small(ctx, base+"/manifests/"+md.Digest, md); err != nil {
			return err
		}
	case manifestType:
	default:
		return &image.Refused{Code: image.BadArchive, Detail: fmt.Sprintf("%s is %.80q: a pull takes an OCI index or image manifest only", r.Digest, mt.MediaType)}
	}
	parts, err := image.ParseManifest(m) // Docker v2, zstd and the caps: before any blob
	if err != nil {
		return err
	}
	if err := keep(md.Digest, m); err != nil {
		return err
	}
	cfg, err := c.small(ctx, base+"/blobs/"+parts[0].Digest, parts[0])
	if err != nil {
		return err
	}
	if err := image.CheckConfig(cfg); err != nil { // an ONBUILD or a label: before any layer
		return err
	}
	if err := keep(parts[0].Digest, cfg); err != nil {
		return err
	}
	for _, l := range parts[1:] {
		if err := c.layer(ctx, base+"/blobs/"+l.Digest, l, filepath.Join(blobs, strings.TrimPrefix(l.Digest, "sha256:"))); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), image.LayoutIndex(r, md.Digest, md.Size), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(image.OCILayout), 0o600)
}

// small fetches a manifest, an index or a config: at most image.MaxJSON bytes, or exactly b.Size when it is known,
// hashing to b.Digest, before any parse.
func (c *client) small(ctx context.Context, u string, b image.Blob) ([]byte, error) {
	resp, err := c.get(ctx, u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := int64(image.MaxJSON)
	if b.Size >= 0 {
		limit = min(b.Size, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s: %v", b.Digest, err)
	case int64(len(body)) > limit && b.Size < 0:
		return nil, &image.Refused{Code: image.BadArchive, Detail: fmt.Sprintf("%s is over %d bytes: no index or manifest", b.Digest, limit)}
	case b.Size >= 0 && int64(len(body)) != b.Size:
		return nil, &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("%s: the registry sent another size than %d bytes", b.Digest, b.Size)}
	case sum(body) != b.Digest:
		return nil, &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("%s: the registry sent bytes of sha256 %s", b.Digest, sum(body))}
	}
	return body, nil
}

// layer streams one layer to path, exactly l.Size bytes hashing to l.Digest, or removes it.
func (c *client) layer(ctx context.Context, u string, l image.Blob, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return nil // a manifest may name one layer twice
	}
	resp, err := c.get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, l.Size+1))
	err = errors.Join(err, f.Close())
	switch {
	case err != nil:
	case n != l.Size:
		err = &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("layer %s: the registry sent another size than %d bytes", l.Digest, l.Size)}
	case "sha256:"+hex.EncodeToString(h.Sum(nil)) != l.Digest:
		err = &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("layer %s: the registry sent other bytes under its digest", l.Digest)}
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func sum(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// get is one GET, with the repo's bearer token once a 401's challenge named its realm: an anonymous token for pull,
// from an https realm, through the same checked dials. A 401 to a request that sent a token asks for a new one, once:
// Docker Hub's last 5 minutes, and a big base takes longer. A status other than 200 is an error naming only the code.
func (c *client) get(ctx context.Context, u string) (*http.Response, error) {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", indexType+", "+manifestType)
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && try == 0 {
			ch := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if c.token, err = c.anonToken(ctx, ch, req.URL); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("GET %s: %s", redact(req.URL), resp.Status)
		}
		return resp, nil
	}
}

// redact is a URL for an error: its host and path, no query.
func redact(u *url.URL) string { return u.Scheme + "://" + u.Host + u.Path }

var reRepoPath = regexp.MustCompile(`^/v2/(.+)/(manifests|blobs)/sha256:[0-9a-f]{64}$`)

// anonToken asks the challenge's realm for a pull token of the request's repo, with no credentials.
func (c *client) anonToken(ctx context.Context, challenge string, req *url.URL) (string, error) {
	realm, service, err := ParseChallenge(challenge)
	if err != nil {
		return "", err
	}
	m := reRepoPath.FindStringSubmatch(req.Path)
	if m == nil {
		return "", fmt.Errorf("a token for %s: not a registry path", redact(req))
	}
	q := url.Values{"scope": {"repository:" + m[1] + ":pull"}}
	if service != "" {
		q.Set("service", service)
	}
	ru, _ := url.Parse(realm) // ParseChallenge checked it
	ru.RawQuery = q.Encode()
	treq, err := http.NewRequestWithContext(ctx, http.MethodGet, ru.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(treq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the token realm %s: %s", redact(ru), resp.Status)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err == nil && len(b) > 64<<10 {
		err = errors.New("over 64 KiB")
	}
	if err == nil {
		err = json.Unmarshal(b, &tok)
	}
	t := tok.Token
	if t == "" {
		t = tok.AccessToken
	}
	if err != nil || t == "" || len(t) > 16<<10 || strings.IndexFunc(t, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return "", fmt.Errorf("the token realm %s sent no token (%v)", redact(ru), err)
	}
	return t, nil
}
