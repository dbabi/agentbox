package osplan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/jcs"
)

// Gpgv checks the signature of the clearsigned file with only the keys in keyring and returns the signed text gpgv
// verified and its status lines. A var, so tests can do without gpgv.
var Gpgv = func(keyring, file string) (text, status []byte, err error) {
	home, err := os.MkdirTemp("", "osplan-gpgv-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(home)
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// -o -: the text the signature covers, never the file around it
	c := exec.CommandContext(ctx, "gpgv", "--homedir", home, "--status-fd", "3", "--keyring", keyring, "-o", "-", file)
	var out, errb capped
	out.max, errb.max = maxRelease, 4096
	c.Stdout, c.Stderr, c.ExtraFiles = &out, &errb, []*os.File{w}
	if err := c.Start(); err != nil {
		w.Close()
		return nil, nil, err
	}
	w.Close()
	st, _ := io.ReadAll(io.LimitReader(r, 1<<20))
	err = c.Wait()
	if out.over {
		return nil, st, errors.New("gpgv: the signed text is over 16 MiB")
	}
	// gpgv exits 2 when it lacks the key of one signature, even if another is good: a second signer, as in an archive
	// key rotation, which apt accepts too. Then signedBy decides on the origin's key.
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 2 && missingKeysOnly(st) {
		err = nil
	}
	if err != nil {
		return nil, st, fmt.Errorf("gpgv %s: %v: %s", filepath.Base(file), err, bytes.TrimSpace(errb.b))
	}
	return out.b, st, nil
}

// maxRelease is the most an InRelease may hold: Ubuntu's are about 140 KB.
const maxRelease = 16 << 20

// signedBy checks gpgv's status lines for a good signature by the primary key fpr: a VALIDSIG naming it as the primary
// key, and no bad, expired or revoked signature or key. A second signer the keyring doesn't hold changes nothing.
func signedBy(status []byte, fpr string) error {
	ok := false
	for _, l := range strings.Split(string(status), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "[GNUPG:]" {
			continue
		}
		switch f[1] {
		case "BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG":
			return fmt.Errorf("gpgv: %s", strings.Join(f[1:], " "))
		case "VALIDSIG":
			ok = ok || len(f) >= 12 && f[len(f)-1] == fpr
		}
	}
	if !ok {
		return fmt.Errorf("gpgv: no good signature by %s", fpr)
	}
	return nil
}

// missingKeysOnly reports whether gpgv's status lines hold a signature it could not check for want of its key (ERRSIG
// with reason 9) and no other failure: no ERRSIG of another reason, and no ERROR, FAILURE, NODATA, UNEXPECTED or
// BADARMOR, as a second message in the file or a damaged one gives.
func missingKeysOnly(status []byte) bool {
	missing := false
	for _, l := range strings.Split(string(status), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "[GNUPG:]" {
			continue
		}
		switch f[1] {
		case "ERRSIG":
			if len(f) < 8 || f[7] != "9" {
				return false
			}
			missing = true
		case "ERROR", "FAILURE", "NODATA", "UNEXPECTED", "BADARMOR":
			return false
		}
	}
	return missing
}

// Release is what a verified InRelease says: its suite and codename, its date, and the SHA-256 and size of each index
// file it lists.
type Release struct {
	Suite, Codename string
	Date            time.Time
	Files           map[string]FileSum
}

// FileSum is one file's SHA-256 and size.
type FileSum struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

var (
	reField = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*):(.*)$`)
	// a SHA256 line: the archive's paths hold more than a package's grammar (dep11's icons-128x128@2.tar), and only the
	// Packages paths rootd builds are ever looked up
	reSumLine = regexp.MustCompile(`^ ([0-9a-f]{64}) +([0-9]{1,15}) ([!-~]{1,1000})$`)
)

// ParseRelease reads a verified InRelease text (a Debian control stanza): Suite, Codename, Date and the SHA256 list. A
// field twice, a SHA256 line out of grammar or a file twice, and a Date that isn't RFC 2822, are refused.
func ParseRelease(text []byte) (*Release, error) {
	if len(text) > maxRelease {
		return nil, errors.New("InRelease: over 16 MiB")
	}
	r := &Release{Files: map[string]FileSum{}}
	seen, cur := map[string]bool{}, ""
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, " ") {
			if cur == "SHA256" {
				m := reSumLine.FindStringSubmatch(l)
				if m == nil || strings.HasPrefix(m[3], "/") || slices.Contains(strings.Split(m[3], "/"), "..") {
					return nil, fmt.Errorf("InRelease: SHA256 line %q", l)
				}
				n, _ := strconv.ParseInt(m[2], 10, 64)
				if _, dup := r.Files[m[3]]; dup {
					return nil, fmt.Errorf("InRelease: %s listed twice", m[3])
				}
				r.Files[m[3]] = FileSum{SHA256: m[1], Size: n}
			}
			continue
		}
		if l == "" {
			break // one stanza; anything after it isn't Release fields
		}
		m := reField.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("InRelease: line %q", l)
		}
		cur = m[1]
		if seen[cur] {
			return nil, fmt.Errorf("InRelease: %s twice", cur)
		}
		seen[cur] = true
		v := strings.TrimSpace(m[2])
		switch cur {
		case "Suite":
			r.Suite = v
		case "Codename":
			r.Codename = v
		case "Date":
			d, err := parseDate(v)
			if err != nil {
				return nil, err
			}
			r.Date = d
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if r.Date.IsZero() {
		return nil, errors.New("InRelease: no Date")
	}
	return r, nil
}

// parseDate reads an InRelease Date: RFC 2822, as apt writes it, with a one-digit hour padded by a space.
func parseDate(v string) (time.Time, error) {
	v = strings.Join(strings.Fields(v), " ")
	for _, layout := range []string{"Mon, 2 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05 -0700"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("InRelease: Date %q", v)
}

// Snapshot is one verified set of apt lists (#739): each source's InRelease and the Packages files it lists for this
// box's architecture. Its ID names it by the InRelease files' hashes, so two refreshes of the same lists are one
// snapshot.
type Snapshot struct {
	ID      string       `json:"id"`
	Origins []SnapOrigin `json:"origins"`
}

// SnapOrigin is one source in a snapshot: its suite and key, the SHA-256 of its InRelease, the InRelease's Date, and
// the files the snapshot holds of it: the InRelease, then its Packages files.
type SnapOrigin struct {
	Suite     string             `json:"suite"`
	Key       string             `json:"key"`
	Test      bool               `json:"test,omitempty"`
	InRelease string             `json:"inRelease"`
	Date      time.Time          `json:"date"`
	Files     map[string]FileSum `json:"files"` // by list name
	Packages  []string           `json:"packages"`
}

// Lists is the snapshot's lists binding: each suite to the SHA-256 of its InRelease.
func (s *Snapshot) Lists() map[string]string {
	m := map[string]string{}
	for _, o := range s.Origins {
		m[o.Suite] = o.InRelease
	}
	return m
}

// Dates are each suite's InRelease Date: the floor the next snapshot's must not fall below.
func (s *Snapshot) Dates() map[string]time.Time {
	m := map[string]time.Time{}
	for _, o := range s.Origins {
		m[o.Suite] = o.Date
	}
	return m
}

// Verify checks the lists dir a lists unit wrote (§3.3, #739). For each source in srcs, in order: its InRelease must
// pass gpgv with its keyring and carry a good signature by its key, name its suite as Suite (as Codename only with no
// Suite field), and have a Date no older than prev's for that suite; each component's Packages file for arch must be
// in the dir, unless the InRelease lists it as empty, and match the SHA-256 and size the InRelease lists for it, and
// the arch-independent one too when the InRelease lists it and the dir holds it. The snapshot names only what it checked.
func Verify(dir string, srcs []Source, arch string, prev map[string]time.Time) (*Snapshot, error) {
	s := &Snapshot{}
	for _, src := range srcs {
		name := ListName(src, "InRelease")
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) { // apt-get update ends well when a mirror doesn't answer
			return nil, fmt.Errorf("%s: no InRelease fetched: the network or the mirror did not answer; the osbuild-fetch@ unit's journal has apt's error", src.Suite)
		}
		text, st, err := Gpgv(src.Keyring, p)
		if err == nil {
			err = signedBy(st, src.Key)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %v", src.Suite, err)
		}
		r, err := ParseRelease(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", src.Suite, err)
		}
		// Codename counts only with no Suite (Tailscale's): each Ubuntu pocket's is resolute, so it alone would pass
		// resolute-updates' InRelease, signed by the same key, as resolute's, and lift resolute's Date floor for good
		if r.Suite != src.Dist() && (r.Suite != "" || r.Codename != src.Dist()) {
			return nil, fmt.Errorf("%s: the InRelease is for suite %q, codename %q", src.Suite, r.Suite, r.Codename)
		}
		if d, ok := prev[src.Suite]; ok && r.Date.Before(d) {
			return nil, fmt.Errorf("%s: the InRelease is dated %s, older than the %s the box has already seen", src.Suite, r.Date.Format(time.RFC3339), d.Format(time.RFC3339))
		}
		sum, n, err := fileSum(p)
		if err != nil {
			return nil, err
		}
		o := SnapOrigin{Suite: src.Suite, Key: src.Key, Test: src.Test, InRelease: sum, Date: r.Date, Files: map[string]FileSum{name: {sum, n}}}
		for _, c := range src.Components {
			for _, a := range []string{arch, "all"} {
				path := c + "/binary-" + a + "/Packages"
				want, listed := r.Files[path]
				ln := ListName(src, path)
				got, gn, err := fileSum(filepath.Join(dir, ln))
				switch {
				case a == "all" && (!listed || errors.Is(err, os.ErrNotExist)):
					continue
				case !listed:
					return nil, fmt.Errorf("%s: the InRelease lists no %s", src.Suite, path)
				case want.Size == 0 && errors.Is(err, os.ErrNotExist): // apt-get update fetches no empty index
					continue
				case err != nil:
					return nil, fmt.Errorf("%s: %v", src.Suite, err)
				case got != want.SHA256 || gn != want.Size:
					return nil, fmt.Errorf("%s: %s is %d bytes, sha256 %s; the InRelease says %d, %s", src.Suite, path, gn, got, want.Size, want.SHA256)
				}
				o.Files[ln] = FileSum{got, gn}
				o.Packages = append(o.Packages, ln)
			}
		}
		s.Origins = append(s.Origins, o)
	}
	b, _ := json.Marshal(s.Lists())
	c, err := jcs.Canonical(b)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(c)
	s.ID = "lists-" + hex.EncodeToString(h[:16])
	return s, nil
}

// fileSum is the SHA-256 and size of regular file p, never a symlink's target: a lists unit wrote p, and root in it
// could have made a symlink to any host file.
func fileSum(p string) (string, int64, error) {
	if fi, err := os.Lstat(p); err != nil {
		return "", 0, err
	} else if !fi.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s: not a regular file", filepath.Base(p))
	}
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s: not a regular file (%v)", filepath.Base(p), err)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// capped keeps at most max bytes written to it, and notes more; the writer never sees a short write.
type capped struct {
	b    []byte
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if len(c.b)+len(p) > c.max {
		c.over = true
		p = p[:max(0, c.max-len(c.b))]
	}
	c.b = append(c.b, p...)
	return n, nil
}
