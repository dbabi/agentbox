// Command registry is hack/image-gate.sh's gate registry (#173): an OCI registry over TLS on the VM's loopback, with a
// self-signed certificate it makes, serving a good base and the crafted ones the bases phase pulls. Each repo asks for
// an anonymous bearer token, as Docker Hub does. It serves on -addr, the address AGENTBOX_TEST_REGISTRY admits, and on
// the same port of 127.0.0.2, where the crafted redirects and realm point: a pull that skipped its address check would
// reach it. It writes to -dir its certificate (ca.pem, which the gate adds to the VM's roots), each repo's ref and
// layer digest (refs: "<name> <ref>" and "<name>-layer <digest>" lines) and the path of every request (requests).
//
//	registry -addr 127.0.0.1:5443 -dir /run/ig-reg -arch arm64
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	indexType    = "application/vnd.oci.image.index.v1+json"
	manifestType = "application/vnd.oci.image.manifest.v1+json"
	configType   = "application/vnd.oci.image.config.v1+json"
	layerGzip    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

func sha(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// repo is one repo's content: manifests and blobs by digest, the pinned digest, and how it misbehaves.
type repo struct {
	pin       string
	manifests map[string][]byte
	blobs     map[string][]byte
	redirect  map[string]string // blob digest: its Location
	realm     string            // the token realm its challenge names
	slow      string            // a blob digest served at 16 KiB/s
}

// layer is etc/gate-base of about size bytes, which name fills, and an empty file for each of extra.
func layer(name string, size int, extra ...string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	body := bytes.Repeat([]byte(name+"\n"), max(1, size/(len(name)+1)))
	tw.WriteHeader(&tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "etc/gate-base", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
	tw.Write(body)
	for _, n := range extra {
		tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644})
	}
	tw.Close()
	return b.Bytes()
}

func gz(b []byte) []byte {
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.NoCompression) // the slow layer must stay big
	w.Write(b)
	w.Close()
	return z.Bytes()
}

// base builds a base for arch: one gzip layer of raw, its config (whose config member is cfg; diffIDs replaces its
// diff_ids when set), a manifest whose layer mediaType is layerType, and an index naming it for arch and for the
// other architecture.
func base(arch, cfg, layerType string, raw []byte, diffIDs string) *repo {
	r := &repo{manifests: map[string][]byte{}, blobs: map[string][]byte{}, redirect: map[string]string{}}
	z := gz(raw)
	if diffIDs == "" {
		diffIDs = fmt.Sprintf("%q", sha(raw))
	}
	c := fmt.Appendf(nil, `{"architecture":%q,"os":"linux","config":%s,"rootfs":{"type":"layers","diff_ids":[%s]}}`, arch, cfg, diffIDs)
	m := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":%q,"digest":%q,"size":%d,"annotations":{"ci.umo.uncompressed_blob_size":"%d"}}],"annotations":{"org.opencontainers.image.version":"gate"}}`,
		manifestType, configType, sha(c), len(c), layerType, sha(z), len(z), len(raw))
	other := map[string]string{"arm64": "amd64", "amd64": "arm64"}[arch]
	om := []byte(`{"schemaVersion":2,"mediaType":"` + manifestType + `"}`)
	ix := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}]}`, indexType, manifestType, sha(om), len(om), other, manifestType, sha(m), len(m), arch)
	r.manifests[sha(ix)], r.manifests[sha(m)], r.manifests[sha(om)] = ix, m, om
	r.blobs[sha(c)], r.blobs[sha(z)] = c, z
	r.pin = sha(ix)
	return r
}

// layerOf is a repo's one layer digest: the blob that is not its config.
func (r *repo) layerOf() string {
	for d, b := range r.blobs {
		if !bytes.HasPrefix(b, []byte(`{"architecture"`)) {
			return d
		}
	}
	return ""
}

func repos(arch, addr string) map[string]*repo {
	rs := map[string]*repo{}
	add := func(name string, r *repo) { rs[name] = r }
	add("good", base(arch, `{"Env":["PATH=/usr/bin:/bin"],"Labels":{"org.opencontainers.image.title":"gate","io.buildah.version":"1.42.0"}}`, layerGzip, layer("good", 1024), ""))
	// the GHSA-pggw-qqjf-6cxw shape: index, manifest and config as pinned, other bytes under the layer's digest
	sw := base(arch, `{}`, layerGzip, layer("swapped", 1024), "")
	sw.blobs[sw.layerOf()] = gz(layer("swappex", 1024)) // the same size
	add("swapped", sw)
	add("diffids", base(arch, `{}`, layerGzip, layer("diffids", 1024), fmt.Sprintf("%q", sha([]byte("another layer")))))
	add("onbuild", base(arch, `{"OnBuild":["RUN id"]}`, layerGzip, layer("onbuild", 1024), ""))
	add("label", base(arch, `{"Labels":{"io.containers.seccomp.profile":"/tmp/p.json"}}`, layerGzip, layer("label", 1024), ""))
	// a whiteout that names no entry, which containers/storage 1.61.0 takes as etc itself (CVE-2026-79699, #816)
	add("whiteout", base(arch, `{}`, layerGzip, layer("whiteout", 1024, "etc/.wh."), ""))
	// a file at the layer's root, on which podman 5.7's load fails (#873)
	add("rootfile", base(arch, `{}`, layerGzip, layer("rootfile", 1024, "/."), ""))
	add("zstd", base(arch, `{}`, "application/vnd.oci.image.layer.v1.tar+zstd", layer("zstd", 1024), ""))
	// a Docker v2 manifest, pinned itself
	dv := base(arch, `{}`, "application/vnd.docker.image.rootfs.diff.tar.gzip", layer("dockerv2", 1024), "")
	for d, m := range dv.manifests {
		if bytes.Contains(m, []byte(`"layers"`)) {
			m = bytes.Replace(m, []byte(manifestType), []byte("application/vnd.docker.distribution.manifest.v2+json"), 1)
			m = bytes.Replace(m, []byte(configType), []byte("application/vnd.docker.container.image.v1+json"), 1)
			delete(dv.manifests, d)
			dv.manifests[sha(m)], dv.pin = m, sha(m)
		}
	}
	add("dockerv2", dv)
	// an index over 1 MiB
	big := base(arch, `{}`, layerGzip, layer("big", 1024), "")
	ix := big.manifests[big.pin]
	delete(big.manifests, big.pin)
	ix = bytes.Replace(ix, []byte(`"manifests"`), []byte(`"annotations":{"org.opencontainers.image.description":"`+strings.Repeat("x", 1<<20)+`"},"manifests"`), 1)
	big.manifests[sha(ix)], big.pin = ix, sha(ix)
	add("big", big)
	hr := base(arch, `{}`, layerGzip, layer("httpredir", 1024), "")
	hr.redirect[hr.layerOf()] = "http://" + addr + "/elsewhere"
	add("httpredir", hr)
	pr := base(arch, `{}`, layerGzip, layer("privredir", 1024), "")
	host, port, _ := net.SplitHostPort(addr)
	pr.redirect[pr.layerOf()] = "https://" + net.JoinHostPort(strings.TrimSuffix(host, "1")+"2", port) + "/elsewhere" // 127.0.0.2
	add("privredir", pr)
	rh := base(arch, `{}`, layerGzip, layer("realmhttp", 1024), "")
	rh.realm = "http://" + addr + "/token"
	add("realmhttp", rh)
	rp := base(arch, `{}`, layerGzip, layer("realmpriv", 1024), "")
	rp.realm = "https://" + net.JoinHostPort(strings.TrimSuffix(host, "1")+"2", port) + "/token"
	add("realmpriv", rp)
	sl := base(arch, `{}`, layerGzip, layer("slow", 8<<20), "")
	sl.slow = sl.layerOf()
	add("slow", sl)
	for _, r := range rs {
		if r.realm == "" {
			r.realm = "https://" + addr + "/token"
		}
	}
	return rs
}

func main() {
	addr := flag.String("addr", "127.0.0.1:5443", "the address to serve on")
	dir := flag.String("dir", "/run/ig-reg", "where the certificate, the refs and the request log go")
	arch := flag.String("arch", "arm64", "the box's architecture")
	flag.Parse()
	log.SetFlags(0)
	host, port, _ := net.SplitHostPort(*addr)
	other := net.JoinHostPort(strings.TrimSuffix(host, "1")+"2", port)
	cert, pemCert, err := selfSigned(host, strings.TrimSuffix(host, "1")+"2")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		log.Fatal(err)
	}
	rs := repos(*arch, *addr)
	var refs []string
	for name, r := range rs {
		refs = append(refs, fmt.Sprintf("%s %s/gate/%s:1@%s", name, *addr, name, r.pin), fmt.Sprintf("%s-layer %s", name, r.layerOf()))
	}
	sort.Strings(refs)
	reqs, err := os.OpenFile(filepath.Join(*dir, "requests"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		fmt.Fprintln(reqs, q.URL.Path)
		mu.Unlock()
		if q.URL.Path == "/token" {
			fmt.Fprint(w, `{"token":"gate-token"}`)
			return
		}
		parts := strings.Split(strings.TrimPrefix(q.URL.Path, "/v2/gate/"), "/")
		r := rs[parts[0]]
		if r == nil || len(parts) != 3 {
			http.NotFound(w, q)
			return
		}
		if q.Header.Get("Authorization") != "Bearer gate-token" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+r.realm+`",service="gate.test",scope="repository:gate/`+parts[0]+`:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		kind, d := parts[1], parts[2]
		if loc, ok := r.redirect[d]; ok && kind == "blobs" {
			http.Redirect(w, q, loc, http.StatusTemporaryRedirect)
			return
		}
		src := r.manifests
		if kind == "blobs" {
			src = r.blobs
		}
		b, ok := src[d]
		if !ok {
			http.NotFound(w, q)
			return
		}
		if d != r.slow {
			w.Write(b)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		f, _ := w.(http.Flusher)
		for len(b) > 0 && q.Context().Err() == nil {
			n := min(len(b), 16<<10)
			w.Write(b[:n])
			b = b[n:]
			if f != nil {
				f.Flush()
			}
			time.Sleep(time.Second)
		}
	})
	srv := &http.Server{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	var lns []net.Listener
	for _, a := range []string{*addr, other} {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			log.Fatal(err)
		}
		lns = append(lns, ln)
	}
	go func() { log.Fatal(srv.ServeTLS(lns[1], "", "")) }()
	// the files, once the ports answer: the gate waits for refs
	os.WriteFile(filepath.Join(*dir, "ca.pem"), pemCert, 0o644)
	os.WriteFile(filepath.Join(*dir, "refs"), []byte(strings.Join(refs, "\n")+"\n"), 0o644)
	log.Printf("registry: serving %d repos on %s and %s", len(rs), *addr, other)
	log.Fatal(srv.ServeTLS(lns[0], "", ""))
}

// selfSigned is a certificate for the ips, its own CA, and its PEM.
func selfSigned(ips ...string) (tls.Certificate, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "agentbox image gate registry"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP(ips[0]), net.ParseIP(ips[1])}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
