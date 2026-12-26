package pull

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"agentbox/internal/image"
	"agentbox/internal/rootd/fetchunit"
)

// registry is a TLS test registry: manifests and blobs by digest, an optional bearer challenge, a redirect for a blob,
// and the paths it was asked for.
type registry struct {
	srv       *httptest.Server
	manifests map[string][]byte
	blobs     map[string][]byte
	realm     string            // when set, a request with no token gets a 401 whose challenge names it
	redirect  map[string]string // blob digest: its Location
	tokenUses int               // when set, a token answers only so many requests, then expires; -1: none
	mu        sync.Mutex
	asked     []string
	scopes    []string // the scope of each token request
	used      int      // the requests the last token answered
}

func newRegistry(t *testing.T) *registry {
	r := &registry{manifests: map[string][]byte{}, blobs: map[string][]byte{}, redirect: map[string]string{}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		r.asked = append(r.asked, q.URL.Path)
		realm := r.realm
		r.mu.Unlock()
		if q.URL.Path == "/token" {
			r.mu.Lock()
			r.scopes = append(r.scopes, q.URL.Query().Get("scope")+" "+q.URL.Query().Get("service"))
			r.used = 0
			r.mu.Unlock()
			fmt.Fprint(w, `{"token":"t0k3n"}`)
			return
		}
		r.mu.Lock()
		expired := r.tokenUses != 0 && r.used >= max(r.tokenUses, 0)
		if !expired && q.Header.Get("Authorization") == "Bearer t0k3n" {
			r.used++
		}
		r.mu.Unlock()
		if realm != "" && (q.Header.Get("Authorization") != "Bearer t0k3n" || expired) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="gate.test",scope="repository:gate/base:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(q.URL.Path, "/")
		if len(parts) < 4 {
			http.NotFound(w, q)
			return
		}
		kind, d := parts[len(parts)-2], parts[len(parts)-1]
		if loc, ok := r.redirect[d]; ok && kind == "blobs" {
			http.Redirect(w, q, loc, http.StatusTemporaryRedirect)
			return
		}
		src := r.manifests
		if kind == "blobs" {
			src = r.blobs
		}
		if b, ok := src[d]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, q)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *registry) host() string { return strings.TrimPrefix(r.srv.URL, "https://") }

func (r *registry) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(r.srv.Certificate())
	return p
}

// blobsAsked are the blob paths the registry was asked for.
func (r *registry) blobsAsked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, p := range r.asked {
		if strings.Contains(p, "/blobs/") {
			out = append(out, p)
		}
	}
	return out
}

func sha(b []byte) string { return sum(b) }

func gz(b []byte) []byte {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

func tarOf(names ...string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(n))})
		tw.Write([]byte(n))
	}
	tw.Close()
	return b.Bytes()
}

// base is a base the registry serves: one gzip layer, its config (whose config member is cfg) and manifest, and an
// index naming that manifest for arm64.
type base struct {
	layer, raw, config, manifest, index []byte
}

func newBase(cfg string) base {
	var b base
	b.raw = tarOf("etc/hostname", "usr/bin/x")
	b.layer = gz(b.raw)
	b.config = fmt.Appendf(nil, `{"architecture":"arm64","os":"linux","config":%s,"rootfs":{"type":"layers","diff_ids":[%q]}}`, cfg, sha(b.raw))
	b.manifest = fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":%d,"annotations":{"ci.umo.uncompressed_blob_size":"%d"}}]}`,
		manifestType, sha(b.config), len(b.config), sha(b.layer), len(b.layer), len(b.raw))
	b.reindex()
	return b
}

// reindex makes b's index name its manifest as it is now.
func (b *base) reindex() {
	b.index = fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"arm64","os":"linux","variant":"v8"}}]}`,
		indexType, manifestType, sha(b.manifest), len(b.manifest))
}

// serve puts b's parts in the registry, but under a digest the registry has bytes for already, and returns the ref
// that pins b's index under repo.
func (r *registry) serve(b base, repo string) image.Ref {
	for d, v := range map[string][]byte{sha(b.index): b.index, sha(b.manifest): b.manifest} {
		if _, ok := r.manifests[d]; !ok {
			r.manifests[d] = v
		}
	}
	for d, v := range map[string][]byte{sha(b.config): b.config, sha(b.layer): b.layer} {
		if _, ok := r.blobs[d]; !ok {
			r.blobs[d] = v
		}
	}
	ref, err := image.ParseRef(r.host() + "/" + repo + ":1@" + sha(b.index))
	if err != nil {
		panic(err)
	}
	return ref
}

// pullTo runs one pull of ref into a new dir, with the test registry admitted (or not) and its CA.
func pullTo(t *testing.T, r *registry, ref image.Ref, admitted bool) (string, error) {
	dir := t.TempDir()
	test := ""
	if admitted {
		test = r.host()
	}
	return dir, newClient("arm64", test, r.roots()).pull(context.Background(), ref, dir)
}

// archive is rootd's half: the tar of the layout, ArchiveCheck and CheckPin.
func archive(t *testing.T, dir string, ref image.Ref) (string, error) {
	var a bytes.Buffer
	if err := image.FromLayout(dir, &a); err != nil {
		return "", err
	}
	p := filepath.Join(t.TempDir(), "a.tar")
	os.WriteFile(p, a.Bytes(), 0o600)
	cfg, err := image.ArchiveCheck(p)
	if err != nil {
		return "", err
	}
	return cfg, image.CheckPin(p, ref, "arm64")
}

func code(err error) string {
	c, _ := image.IsRefused(err)
	return c
}

func TestPull(t *testing.T) {
	r := newRegistry(t)
	b := newBase(`{"Env":["PATH=/usr/bin"]}`)
	ref := r.serve(b, "gate/base")
	dir, err := pullTo(t, r, ref, true)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := archive(t, dir, ref); err != nil || cfg != sha(b.config) {
		t.Fatalf("the pulled layout: %s %v", cfg, err)
	}
	// the tag is never sent: every path names a digest
	for _, p := range r.asked {
		if strings.Contains(p, ":1") || !strings.Contains(p, "sha256:") {
			t.Errorf("asked for %s", p)
		}
	}
	// a pin of the manifest itself
	mref := ref
	mref.Digest = sha(b.manifest)
	dir, err = pullTo(t, r, mref, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs/sha256", ref.Hex())); err == nil {
		t.Error("a manifest pin kept an index")
	}
	if cfg, err := archive(t, dir, mref); err != nil || cfg != sha(b.config) {
		t.Errorf("a manifest pin: %s %v", cfg, err)
	}
	// the registry's own address is private: only the admitted test registry is reached
	if _, err := pullTo(t, r, ref, false); err == nil || !strings.Contains(err.Error(), "private range") {
		t.Errorf("not admitted: %v", err)
	}
}

func TestPullToken(t *testing.T) {
	r := newRegistry(t)
	ref := r.serve(newBase(`{}`), "gate/base")
	r.realm = r.srv.URL + "/token"
	if _, err := pullTo(t, r, ref, true); err != nil {
		t.Fatal(err)
	}
	if len(r.scopes) != 1 || r.scopes[0] != "repository:gate/base:pull gate.test" {
		t.Errorf("token requests %q: want one, anonymous, for pull of the ref's repo", r.scopes)
	}
	// a token that expires mid-pull, as Docker Hub's do after 5 minutes: the next 401 asks for a new one, once
	ex := newRegistry(t)
	eref := ex.serve(newBase(`{}`), "gate/base")
	ex.realm, ex.tokenUses = ex.srv.URL+"/token", 2
	if _, err := pullTo(t, ex, eref, true); err != nil || len(ex.scopes) != 2 {
		t.Errorf("a token that expires after 2 requests: %v, token requests %q, want 2", err, ex.scopes)
	}
	ex.tokenUses = -1 // every token expires at once: a second 401 for one request fails it
	if _, err := pullTo(t, ex, eref, true); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a token that never answers: %v", err)
	}
	// a realm over http, and one on another private server, get no request
	other := newRegistry(t)
	for name, realm := range map[string]string{"http": "http://" + r.host() + "/token", "private": other.srv.URL + "/token",
		"private by name": "https://localhost:" + other.srv.URL[strings.LastIndex(other.srv.URL, ":")+1:] + "/token"} {
		r.realm = realm
		if _, err := pullTo(t, r, ref, true); err == nil {
			t.Errorf("realm %s: pulled", name)
		}
	}
	if len(other.asked) != 0 {
		t.Errorf("the private realm was asked %q", other.asked)
	}
}

func TestPullRedirect(t *testing.T) {
	other := newRegistry(t)
	for name, c := range map[string]struct{ loc, want string }{
		"http":                   {"http://%s/elsewhere", "https only"},
		"another private server": {other.srv.URL + "/elsewhere", "private range"},
		"a private name":         {"https://localhost:" + other.srv.URL[strings.LastIndex(other.srv.URL, ":")+1:] + "/elsewhere", "private range"},
	} {
		r := newRegistry(t)
		b := newBase(`{}`)
		ref := r.serve(b, "gate/base")
		r.redirect[sha(b.layer)] = strings.Replace(c.loc, "%s", r.host(), 1)
		if _, err := pullTo(t, r, ref, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("a layer redirected to %s: %v, want %q", name, err, c.want)
		}
	}
	if len(other.asked) != 0 {
		t.Errorf("a redirect reached the private server: %q", other.asked)
	}
	// a redirect to the same registry, over https, is followed
	r := newRegistry(t)
	b := newBase(`{}`)
	ref := r.serve(b, "gate/base")
	r.redirect[sha(b.layer)] = r.srv.URL + "/v2/gate/base/blobs/" + sha(b.layer) + "x"
	r.blobs[sha(b.layer)+"x"] = b.layer
	if dir, err := pullTo(t, r, ref, true); err != nil {
		t.Errorf("an https redirect: %v", err)
	} else if _, err := archive(t, dir, ref); err != nil {
		t.Errorf("an https redirect: %v", err)
	}
}

// Docker v2, zstd and oversized manifests, and a base with an ONBUILD, fail before any layer is asked for; the first
// three before any blob at all. Other bytes under a pinned digest fail as BlobMismatch.
func TestPullRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		edit   func(r *registry, b *base)
		want   string
		blobOK bool // the config may be fetched
	}{
		"a Docker v2 manifest": {edit: func(r *registry, b *base) {
			b.manifest = bytes.Replace(b.manifest, []byte(manifestType), []byte("application/vnd.docker.distribution.manifest.v2+json"), 1)
			b.reindex()
		}, want: image.BadArchive},
		"a Docker manifest list": {edit: func(r *registry, b *base) {
			b.index = bytes.Replace(b.index, []byte(indexType), []byte("application/vnd.docker.distribution.manifest.list.v2+json"), 1)
		}, want: image.BadArchive},
		"a zstd layer": {edit: func(r *registry, b *base) {
			b.manifest = bytes.Replace(b.manifest, []byte("tar+gzip"), []byte("tar+zstd"), 1)
			b.reindex()
		}, want: image.BadArchive},
		"an index over 1 MiB": {edit: func(r *registry, b *base) {
			b.index = bytes.Replace(b.index, []byte(`"manifests"`), []byte(`"x":"`+strings.Repeat("x", 1<<20)+`","manifests"`), 1)
		}, want: image.BadArchive},
		"a manifest entry over 1 MiB": {edit: func(r *registry, b *base) {
			b.index = bytes.Replace(b.index, fmt.Appendf(nil, `"size":%d`, len(b.manifest)), []byte(`"size":1048577`), 1)
		}, want: image.BadArchive},
		"no arm64 manifest": {edit: func(r *registry, b *base) {
			b.index = bytes.Replace(b.index, []byte(`"arm64"`), []byte(`"amd64"`), 1)
		}, want: image.BadArchive},
		"other bytes under the pinned manifest digest": {edit: func(r *registry, b *base) {
			r.manifests[sha(b.manifest)] = bytes.Replace(b.manifest, []byte(`"schemaVersion":2`), []byte(`"schemaVersion": 2`), 1)
		}, want: image.BlobMismatch},
		"an ONBUILD": {edit: func(r *registry, b *base) { *b = newBase(`{"OnBuild":["RUN id"]}`) }, want: image.ConfigKey, blobOK: true},
		"a label outside the allowlist": {edit: func(r *registry, b *base) {
			*b = newBase(`{"Labels":{"com.example":"x"}}`)
		}, want: image.Label, blobOK: true},
		"other bytes under the pinned layer digest": {edit: func(r *registry, b *base) {
			r.blobs[sha(b.layer)] = gz(tarOf("etc/shadow"))
		}, want: image.BlobMismatch, blobOK: true},
		"a layer short of its size": {edit: func(r *registry, b *base) { r.blobs[sha(b.layer)] = b.layer[:len(b.layer)-1] }, want: image.BlobMismatch, blobOK: true},
		"a layer past its size":     {edit: func(r *registry, b *base) { r.blobs[sha(b.layer)] = append(b.layer, 0) }, want: image.BlobMismatch, blobOK: true},
		"a config of other bytes":   {edit: func(r *registry, b *base) { r.blobs[sha(b.config)] = []byte(`{}`) }, want: image.BlobMismatch, blobOK: true},
		// other bytes of the same size: only the digest check tells them apart
		"other bytes under the pinned index digest": {edit: func(r *registry, b *base) {
			r.manifests[sha(b.index)] = bytes.Replace(b.index, []byte(`"schemaVersion":2`), []byte(`"schemaVersion": 2`), 1)
		}, want: image.BlobMismatch},
		"same-size other bytes under the manifest digest": {edit: func(r *registry, b *base) {
			n := len(b.raw)
			r.manifests[sha(b.manifest)] = bytes.Replace(b.manifest, fmt.Appendf(nil, `_size":"%d"`, n), fmt.Appendf(nil, `_size":"%d"`, n^1), 1)
		}, want: image.BlobMismatch},
		"same-size other bytes under the config digest": {edit: func(r *registry, b *base) {
			r.blobs[sha(b.config)] = bytes.Replace(b.config, []byte(`"arm64"`), []byte(`"arm46"`), 1)
		}, want: image.BlobMismatch, blobOK: true},
		"same-size other bytes under the layer digest": {edit: func(r *registry, b *base) {
			l := slices.Clone(b.layer)
			l[len(l)-1] ^= 1
			r.blobs[sha(b.layer)] = l
		}, want: image.BlobMismatch, blobOK: true},
	} {
		r := newRegistry(t)
		b := newBase(`{}`)
		c.edit(r, &b) // the registry's own edits go in first, so serve keeps them
		dir, err := pullTo(t, r, r.serve(b, "gate/base"), true)
		if code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
		asked := r.blobsAsked()
		if !c.blobOK && len(asked) > 0 || c.blobOK && slices.Contains(asked, "/v2/gate/base/blobs/"+sha(b.layer)) && c.want != image.BlobMismatch {
			t.Errorf("%s: asked for %q", name, asked)
		}
		if _, err := os.Stat(filepath.Join(dir, "index.json")); err == nil {
			t.Errorf("%s: the refused pull wrote index.json", name)
		}
	}
}

// A pull leaves how it ended beside the layout, for rootd: done, a typed refusal with its code, or any other error, such
// as a registry that is down (#919).
func TestRunEnd(t *testing.T) {
	r := newRegistry(t)
	good, onbuild := r.serve(newBase(`{}`), "gate/base").String(), r.serve(newBase(`{"OnBuild":["RUN id"]}`), "gate/onbuild").String()
	down := httptest.NewServer(nil)
	down.Close()
	addr := down.Listener.Addr().String()
	for name, c := range map[string]struct{ ref, test, code, want string }{
		"a good base":        {ref: good, test: r.host()},
		"an ONBUILD":         {ref: onbuild, test: r.host(), code: image.ConfigKey, want: "OnBuild"},
		"a registry down":    {ref: addr + good[strings.IndexByte(good, '/'):], test: addr, want: "connection refused"},
		"a ref out of shape": {ref: "ubuntu:26.04", want: "ubuntu:26.04"},
	} {
		dir := t.TempDir()
		err := run(c.ref, "arm64", c.test, dir, r.roots())
		var got struct {
			OK          bool
			Code, Error string
		}
		b, rerr := os.ReadFile(filepath.Join(dir, fetchunit.File))
		if rerr != nil || json.Unmarshal(b, &got) != nil || got.OK != (c.want == "") || got.Code != c.code || !strings.Contains(got.Error, c.want) ||
			(err == nil) != got.OK || code(err) != c.code {
			t.Errorf("%s: %v; %s %v", name, err, b, rerr)
		}
	}
}

func TestProps(t *testing.T) {
	p := strings.Join(Props(""), "\n")
	for _, want := range []string{"User=agentbox-pull", "RestrictAddressFamilies=AF_INET AF_INET6", "IPAddressAllow=127.0.0.53",
		"SystemCallFilter=@system-service\nSystemCallFilter=~@aio\nSystemCallFilter=seccomp\nSystemCallArchitectures=native",
		"InaccessiblePaths=/var/lib/agentbox -/etc/agentbox /run/agentbox /run/agentbox-rootd /run/agentbox-rootd-approve /run/systemd/private -/run/dbus",
		"CapabilityBoundingSet=", "NoNewPrivileges=yes", "PrivateTmp=disconnected", "ProtectSystem=strict", "RuntimeMaxSec=1200",
		"IPAddressDeny=0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12",
		"AssertPathExists=!/run/agentbox-gate/quota-fence"} { // #898: none starts while the quota fence is up
		if !strings.Contains(p, want) {
			t.Errorf("no %q in\n%s", want, p)
		}
	}
	if strings.Contains(p, "AF_UNIX") || strings.Contains(p, "AF_NETLINK") {
		t.Error("a pull unit opens no unix or netlink socket")
	}
	if got := Props("127.0.0.1:5443"); !slices.Contains(got, "IPAddressAllow=127.0.0.53 127.0.0.1") {
		t.Errorf("the test registry's address: %q", got)
	}
	ref, _ := image.ParseRef("docker.io/library/ubuntu:26.04@sha256:" + strings.Repeat("a", 64))
	u := Unit{ID: "b1", Work: "/var/lib/agentbox/data/images/pull/b1", Exe: "/var/lib/agentbox/releases/1/bin/agentbox", Arch: "arm64", Ref: ref}
	a, err := u.Argv()
	if err != nil || a[len(a)-1] != ref.String() || a[len(a)-2] != "--" || !slices.Contains(a, "BindPaths="+u.Work+":/tmp/w") ||
		!slices.Contains(a, "--unit=osbuild-pull@b1.service") || slices.Contains(a, "--test-registry") {
		t.Errorf("%q %v", a, err)
	}
	for _, bad := range []Unit{{ID: "b/1"}, {Arch: "x86_64"}, {Work: "/a b"}, {Exe: "rel"}, {Test: "localhost:5443"}, {Test: "127.0.0.1"},
		{Test: "127.0.0.1:0"}, {Test: "[fe80::1%eth0]:5443"}} {
		v := u
		if bad.ID != "" {
			v.ID = bad.ID
		}
		if bad.Arch != "" {
			v.Arch = bad.Arch
		}
		if bad.Work != "" {
			v.Work = bad.Work
		}
		if bad.Exe != "" {
			v.Exe = bad.Exe
		}
		v.Test = bad.Test
		if _, err := v.Argv(); err == nil {
			t.Errorf("%+v: no error", bad)
		}
	}
	u.Test = "127.0.0.1:5443"
	if a, err := u.Argv(); err != nil || !slices.Contains(a, "--test-registry") {
		t.Errorf("%q %v", a, err)
	}
}

func TestAPIHost(t *testing.T) {
	if apiHost("docker.io") != "registry-1.docker.io" || apiHost("ghcr.io") != "ghcr.io" || apiHost("r.example:5000") != "r.example:5000" {
		t.Error(apiHost("docker.io"))
	}
}

func TestChallenge(t *testing.T) {
	for _, c := range []struct{ in, realm, service string }{
		{`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/ubuntu:pull"`, "https://auth.docker.io/token", "registry.docker.io"},
		{`bearer realm="https://ghcr.io/token" , service = "ghcr.io"`, "https://ghcr.io/token", "ghcr.io"},
		{`Bearer realm=https://r.example/t`, "", ""}, // ':' and '/' are no token characters: a URL is quoted
		{`Bearer realm="https://r.example/t",service=registry.example`, "https://r.example/t", "registry.example"},
		{`Bearer realm="https://r.example/t?x=1",,service="a\"b"`, "https://r.example/t?x=1", `a"b`},
		{`Basic realm="https://r.example/t"`, "", ""},
		{`Bearer realm="http://r.example/t"`, "", ""},
		{`Bearer realm="https://user@r.example/t"`, "", ""},
		{`Bearer realm="https:///t"`, "", ""},
		{`Bearer service="x"`, "", ""},
		{`Bearer realm="https://r.example/t",realm="https://evil.example/t"`, "", ""},
		{`Bearer realm="https://r.example/t`, "", ""},
		{`Bearer realm="https://r.example/t" service="x"`, "", ""},
		{"Bearer realm=\"https://r.example/t\x01\"", "", ""},
		{`Bearer realm="https://r.example/` + strings.Repeat("t", 2048) + `"`, "", ""},
		{``, "", ""},
	} {
		realm, service, err := ParseChallenge(c.in)
		if realm != c.realm || service != c.service || (err == nil) != (c.realm != "") {
			t.Errorf("%q: %q %q %v, want %q %q", c.in, realm, service, err, c.realm, c.service)
		}
		checkChallenge(t, c.in)
	}
}

// checkChallenge is FuzzChallenge's body: ParseChallenge never panics, and a challenge it takes has an https realm with a
// host and no user, both values printable ASCII, and its canonical form parses the same.
func checkChallenge(t *testing.T, h string) {
	realm, service, err := ParseChallenge(h)
	if err != nil {
		return
	}
	u, err := url.Parse(realm)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		t.Fatalf("%q: realm %q", h, realm)
	}
	for _, v := range []string{realm, service} {
		if strings.IndexFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			t.Fatalf("%q: %q is not printable ASCII", h, v)
		}
	}
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	canon := "Bearer realm=" + q(realm)
	if service != "" {
		canon += ",service=" + q(service)
	}
	if r2, s2, err := ParseChallenge(canon); err != nil || r2 != realm || s2 != service {
		t.Fatalf("%q: %q %q, then %q: %q %q %v", h, realm, service, canon, r2, s2, err)
	}
}

// challengeSeeds are FuzzChallenge's seeds.
var challengeSeeds = []string{
	`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/ubuntu:pull"`,
	`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/r:pull"`, `Bearer realm=https://r.example/t`,
	`Bearer realm="https://r.example/t\"\\",service="\x"`, `Bearer realm="`, `Bearer ,,,`, `Bearer =x`, `Bearer realm`, "Bearer", "",
	`Basic realm="x"`, `Bearer realm="https://[::1]:5443/t"`, `Bearer realm="https://127.0.0.1:5443/token",service="gate.test"`,
}

func FuzzChallenge(f *testing.F) {
	for _, s := range challengeSeeds {
		f.Add(s)
	}
	f.Fuzz(checkChallenge)
}
