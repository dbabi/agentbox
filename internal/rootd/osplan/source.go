// Package osplan plans OS closures (ARCHITECTURE.md §3.3 step 1, #739): apt runs only in osbuild-fetch@ units (lists,
// upgrade, full, plan and debs modes), and rootd checks what they wrote itself. A lists snapshot passes only once gpgv finds each
// InRelease signed by its origin's key (ops.Origins) and each Packages file matches its InRelease; the index of those
// files gives each closure entry its origin, a suite and a key, and each .deb its SHA-512, else SHA-256, and size.
package osplan

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/ops"
)

// Source is one apt source a snapshot reads on this box: a release origin, or a test box's test origin.
type Source struct {
	Suite      string // <archive>/<suite>
	Key        string // the primary key's fingerprint
	Keyring    string // the keyring file that holds it
	URI        string // this box's
	Components []string
	Only       []string // the packages it may give; nil: any
	Test       bool
}

// Dist is the source's suite as apt names it.
func (s Source) Dist() string { _, d, _ := strings.Cut(s.Suite, "/"); return d }

// TestOrigin is one entry of AGENTBOX_TEST_OS_ORIGINS on a test box (#739): a repository with one main component and
// the keyring that signs it, which may give only packages. Its suite binds as test/<suite>.
type TestOrigin struct {
	URI      string   `json:"uri"`
	Suite    string   `json:"suite"`
	KeyFile  string   `json:"keyFile"`
	Packages []string `json:"packages"`
}

var (
	reDist     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	reTestURI  = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~+-]+)*/?$`)
	rePackage  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,62}$`)
	reVersion  = regexp.MustCompile(`^[A-Za-z0-9.+~:-]{1,255}$`)
	reArch     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reFilename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/._~+-]{0,511}$`)
)

// ReadTestOrigins parses AGENTBOX_TEST_OS_ORIGINS's file: 1 to 4 origins of distinct suites, each with an http or https
// URI, an absolute key file and 1 to 64 packages.
func ReadTestOrigins(path string) ([]TestOrigin, error) {
	var ts []TestOrigin
	if err := readStrict(path, &ts); err != nil {
		return nil, err
	}
	if len(ts) < 1 || len(ts) > 4 {
		return nil, fmt.Errorf("%s: want 1 to 4 test origins, not %d", path, len(ts))
	}
	seen := map[string]bool{}
	for _, t := range ts {
		ok := t.located() && reDist.MatchString(t.Suite) && !seen[t.Suite] && len(t.Packages) >= 1 && len(t.Packages) <= 64
		for _, p := range t.Packages {
			ok = ok && rePackage.MatchString(p)
		}
		if !ok {
			return nil, fmt.Errorf("%s: test origin %q: want an http(s) URI, a suite, an absolute key file and 1 to 64 package names", path, t.Suite)
		}
		seen[t.Suite] = true
	}
	return ts, nil
}

// ReadTestIndex parses AGENTBOX_TEST_KERNEL_INDEX's file (#116): {uri, keyFile}, a repository with a resolute-security suite
// that keyFile's key signs. The kernel step reads it in place of Ubuntu's, for the one package a test box follows.
func ReadTestIndex(path string) (*TestOrigin, error) {
	var f struct {
		URI     string `json:"uri"`
		KeyFile string `json:"keyFile"`
	}
	if err := readStrict(path, &f); err != nil {
		return nil, err
	}
	t := &TestOrigin{URI: f.URI, Suite: "resolute-security", KeyFile: f.KeyFile, Packages: []string{"linux-image-generic"}}
	if !t.located() {
		return nil, fmt.Errorf("%s: want an http(s) uri and an absolute keyFile", path)
	}
	return t, nil
}

// located reports whether t's URI and key file are in the grammar of apt's lists and a clean absolute path.
func (t TestOrigin) located() bool {
	return reTestURI.MatchString(t.URI) && !strings.Contains(t.URI, "..") && filepath.IsAbs(t.KeyFile) && filepath.Clean(t.KeyFile) == t.KeyFile
}

// readStrict decodes path's JSON into v, and refuses a field v doesn't have.
func readStrict(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	return nil
}

// Sources are this box's sources: the release's origins for arch, keyrings under aptDir, then the test origins, each
// with the one primary key its key file holds.
func Sources(aptDir, arch string, tests []TestOrigin) ([]Source, error) {
	var ss []Source
	for _, o := range ops.Origins {
		u, ok := o.URI[arch]
		if !ok {
			return nil, fmt.Errorf("no apt origin %s for architecture %q", o.Suite, arch)
		}
		ss = append(ss, Source{Suite: o.Suite, Key: o.Key, Keyring: filepath.Join(aptDir, o.Keyring), URI: u, Components: o.Components, Only: o.Only})
	}
	for _, t := range tests {
		b, err := os.ReadFile(t.KeyFile)
		if err != nil {
			return nil, err
		}
		fp, err := Fingerprints(b)
		if err != nil || len(fp) != 1 {
			return nil, fmt.Errorf("test origin %s: %s must hold one primary key (%v, %d)", t.Suite, t.KeyFile, err, len(fp))
		}
		ss = append(ss, Source{Suite: "test/" + t.Suite, Key: fp[0], Keyring: t.KeyFile, URI: t.URI, Components: []string{"main"},
			Only: t.Packages, Test: true})
	}
	return ss, nil
}

// ListName is the name apt gives the file it fetches from path under source s's dists/<suite>/ in its lists dir
// (apt-pkg's URItoFileName): the URI less its scheme and user, the characters apt quotes as %xx, then each / as _.
func ListName(s Source, path string) string {
	u := strings.TrimSuffix(s.URI, "/") + "/dists/" + s.Dist() + "/" + path
	if _, rest, ok := strings.Cut(u, "://"); ok {
		u = rest
	}
	if h, rest, ok := strings.Cut(u, "/"); ok {
		if _, host, ok := strings.Cut(h, "@"); ok {
			h = host
		}
		u = h + "/" + rest
	}
	var b strings.Builder
	for i := 0; i < len(u); i++ {
		c := u[i]
		if strings.IndexByte(`\|{}[]<>"^~_=!@#$%&*`, c) >= 0 || c <= 0x20 || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02x", c)
			continue
		}
		b.WriteByte(c)
	}
	return strings.ReplaceAll(b.String(), "/", "_")
}

// Fingerprints are the fingerprints of the primary keys in an OpenPGP keyring, in its order: version 4 keys' SHA-1, as
// gpgv prints them, and version 5 and 6 keys' SHA-256 (RFC 9580 §5.5.4). It reads binary packets only.
func Fingerprints(b []byte) ([]string, error) {
	var fps []string
	for len(b) > 0 {
		tag, body, rest, err := packet(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if tag != 6 { // a public-key packet; subkeys are 14
			continue
		}
		if len(body) < 1 {
			return nil, errors.New("openpgp: an empty public-key packet")
		}
		switch body[0] {
		case 4:
			h := sha1.New()
			h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
			h.Write(body)
			fps = append(fps, strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
		case 5, 6:
			h := sha256.New()
			h.Write([]byte{0x95 + body[0], byte(len(body) >> 24), byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))})
			h.Write(body)
			fps = append(fps, strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
		default:
			return nil, fmt.Errorf("openpgp: a version %d key", body[0])
		}
	}
	return fps, nil
}

// packet splits b's first OpenPGP packet (RFC 9580 §4.2): its tag, its body and what follows. Partial body lengths,
// which only data packets use, are refused.
func packet(b []byte) (tag int, body, rest []byte, err error) {
	short := errors.New("openpgp: a truncated packet")
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, nil, errors.New("openpgp: not a binary packet")
	}
	var n, hl int
	if b[0]&0x40 != 0 { // new format
		tag = int(b[0] & 0x3f)
		switch l := int(b[1]); {
		case l < 192:
			n, hl = l, 2
		case l < 224:
			if len(b) < 3 {
				return 0, nil, nil, short
			}
			n, hl = (l-192)<<8+int(b[2])+192, 3
		case l == 255:
			if len(b) < 6 {
				return 0, nil, nil, short
			}
			n, hl = int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5]), 6
		default:
			return 0, nil, nil, errors.New("openpgp: a partial body length")
		}
	} else {
		tag = int(b[0]>>2) & 0x0f
		switch b[0] & 3 {
		case 0:
			n, hl = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, nil, short
			}
			n, hl = int(b[1])<<8|int(b[2]), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, nil, short
			}
			n, hl = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
		default:
			return 0, nil, nil, errors.New("openpgp: an indeterminate length")
		}
	}
	if n < 0 || len(b)-hl < n {
		return 0, nil, nil, short
	}
	return tag, b[hl : hl+n], b[hl+n:], nil
}

// allows reports whether s may give package name.
func (s Source) allows(name string) bool { return s.Only == nil || slices.Contains(s.Only, name) }
