package secrets

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"agentbox/internal/canary"
	"agentbox/internal/wsfs"
)

// tok builds a token of rule shape at run time, so no token-shaped literal sits in the repo.
func tok(prefix string, n int, alphabet string) string {
	r := rand.New(rand.NewPCG(1, uint64(len(prefix))))
	b := []byte(prefix)
	for range n {
		b = append(b, alphabet[r.IntN(len(alphabet))])
	}
	return string(b)
}

const alnum = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

func TestFind(t *testing.T) {
	gh := tok("gh"+"p_", 36, alnum)
	aws := tok("AK"+"IA", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	ant := tok("sk-ant-"+"api03-", 93, alnum+"_-") + "AA"
	body := "x = 1\nGH_TOKEN=" + gh + "\n\nkey: " + aws + "\nANTHROPIC_API_KEY=" + ant + "\n" +
		"low = gh" + "p_" + strings.Repeat("a", 36) + "\n" // one repeated letter: under the entropy floor
	got, n := Find("a/.env", []byte(body), Input{})
	want := []Hit{{"a/.env", "github-pat", 2, ""}, {"a/.env", "aws-access-token", 4, ""}, {"a/.env", "anthropic-api-key", 5, ""}}
	if !slices.Equal(got, want) || n != 0 {
		t.Fatalf("Find = %v, want %v", got, want)
	}
	if strings.Contains(got[0].String(), gh) {
		t.Fatal("a hit carries the token")
	}
}

// #224 R197: given the box's key, each hit carries the HMAC-SHA256 of its credential under it: the same token gives
// the same MAC, another token at the same file, line and rule another one, and another key another one. The MAC is
// not the token, nor its plain SHA-256.
func TestFindMAC(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeyLen)
	a, b := tok("gh"+"p_", 36, alnum), tok("gh"+"p_", 36, "abcdefghijklmnopqrstuvwxyz")
	mac := func(tok string, key []byte) string {
		hits, _ := Find(".env", []byte("GH_TOKEN="+tok+"\n"), Input{Key: key})
		if len(hits) != 1 {
			t.Fatalf("hits %v", hits)
		}
		return hits[0].MAC
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(a))
	h := sha256.Sum256([]byte(a))
	if got := mac(a, key); got != hex.EncodeToString(m.Sum(nil)) || got != mac(a, key) || got == hex.EncodeToString(h[:]) {
		t.Fatalf("MAC of a = %s", got)
	}
	if mac(a, key) == mac(b, key) || mac(a, key) == mac(a, bytes.Repeat([]byte{8}, KeyLen)) {
		t.Fatal("two tokens, or two keys, gave one MAC")
	}
}

// app.logs (#752): each match goes to the token and nothing beside it does; two that touch give two tokens, and an AWS
// key inside another token goes with it. Text under a rule's entropy floor stays.
func TestRedact(t *testing.T) {
	gh := tok("gh"+"p_", 36, alnum)
	aws := tok("AK"+"IA", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	low := "gh" + "p_" + strings.Repeat("a", 36)
	for in, want := range map[string]string{
		"":                                    "",
		"no token\n":                          "no token\n",
		"a " + gh + "\nb " + aws + ", " + low: "a [x]\nb [x], " + low,
		gh + gh:                               "[x][x]",
		"sk-ant-" + "api03-" + strings.Repeat("a", 29) + "-" + aws + "-" + strings.Repeat("bC3", 14) + "AA": "[x]",
	} {
		if got := string(Redact([]byte(in), "[x]")); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// #289: a match whose SHA-256 is one of the workspace's task canaries is counted apart, not a hit. A real-shaped key
// beside it is still a hit, and so is a canary not in the set (a key the box never minted).
func TestFindCanaries(t *testing.T) {
	c, other := canary.Prefix+strings.Repeat("c", 93)+"AA", canary.Prefix+strings.Repeat("k", 93)+"AA"
	gh := tok("gh"+"p_", 36, alnum)
	set := Input{Canaries: map[[sha256.Size]byte]bool{sha256.Sum256([]byte(c)): true}}
	body := "ANTHROPIC_API_KEY=" + c + "\nGITHUB_TOKEN=" + c + "\nGH_TOKEN=" + gh + "\nKEY=" + other + "\n"
	want := []Hit{{"env.txt", "github-pat", 3, ""}, {"env.txt", "anthropic-api-key", 4, ""}}
	if hits, n := Find("env.txt", []byte(body), set); n != 2 || !slices.Equal(hits, want) {
		t.Fatalf("Find = %v, %d canaries; want %v, 2", hits, n, want)
	}
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "env.txt"), []byte(body), 0o644)
	os.WriteFile(filepath.Join(ws, "netrc"), []byte("machine github.com\n  password "+c+"\n"), 0o644)
	if r, err := Scan(ws, set); err != nil || r.Canaries != 3 || !slices.Equal(r.Hits, want) {
		t.Fatalf("Scan = %+v, %v; want 3 canaries and %v", r, err, want)
	}
	if r, err := Scan(ws, Input{}); err != nil || r.Canaries != 0 || len(r.Hits) != 5 {
		t.Fatalf("with no canaries given, every copy is a hit: %+v, %v", r, err)
	}
}

// #105: a minted canary is shaped like a real Anthropic key, so that rule flags one the scan isn't told of.
func TestFindMinted(t *testing.T) {
	hits, _ := Find("k.txt", []byte(`ANTHROPIC_API_KEY="`+canary.Mint()+`"`), Input{})
	if !slices.ContainsFunc(hits, func(h Hit) bool { return h.Rule == "anthropic-api-key" }) {
		t.Fatalf("a minted canary: hits %v", hits)
	}
}

// #881: a canary's body is random, so it can hold a token's shape. A match inside a copy of a known canary is no hit,
// whatever stands around the copy. A token that only touches or overlaps the copy is one, and so is one written over a
// part of it, or inside a key of its shape that the box never minted.
func TestFindInsideCanary(t *testing.T) {
	gh, in := tok("gh"+"r_", 36, alnum), Input{Key: bytes.Repeat([]byte{7}, KeyLen), Canaries: map[[sha256.Size]byte]bool{}}
	known := func(body string) string {
		c := canary.Prefix + body + strings.Repeat("c", 93-len(body)) + "AA"
		in.Canaries[sha256.Sum256([]byte(c))] = true
		return c
	}
	c, plain := known("ccc"+gh), known("")
	tail := gh[:20] // the canary's last bytes start a token, which goes on after the copy
	starts := known(strings.Repeat("c", 93-len(tail)) + tail)
	over := plain[:40] + gh + plain[40+len(gh):]
	for _, tc := range []struct {
		what, text string
		hits       []string // the credentials the scan has to find
		canaries   int
	}{
		{"alone on a line", "KEY=" + c + "\n", nil, 1},
		{"in a URL, where its own rule doesn't match", "https://x:" + c + "@github.com/o/r", nil, 0},
		{"twice, back to back", c + c, nil, 0},
		{"beside a token", c + " " + gh, []string{gh}, 1},
		{"right after a token", gh + c, []string{gh}, 0},
		{"right before a token", c + gh, []string{gh}, 0},
		{"a token that ends inside a copy", gh[:len(gh)-2] + plain, []string{gh[:len(gh)-2] + plain[:2]}, 0},
		{"a token that starts inside a copy", starts + gh[22:], []string{tail + "AA" + gh[22:]}, 0},
		{"a token written over a part of a copy", over, []string{gh, over}, 0},
		{"a copy cut short", c[:len(c)-1], []string{gh}, 0},
	} {
		hits, n := Find("f", []byte(tc.text), in)
		var want, got []string
		for _, s := range tc.hits {
			want = append(want, in.MAC([]byte(s)))
		}
		for _, h := range hits {
			got = append(got, h.MAC)
		}
		if n != tc.canaries || !slices.Equal(got, want) {
			t.Errorf("%s: hits %v, %d canaries; want %d hits and %d", tc.what, hits, n, len(want), tc.canaries)
		}
	}
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "x"+c), nil, 0o644)
	os.WriteFile(filepath.Join(ws, "y\n"+c+"."+gh), nil, 0o644)
	if r, err := Scan(ws, in); err != nil || r.Canaries != 0 || len(r.Hits) != 1 || r.Hits[0].MAC != in.MAC([]byte(gh)) || r.Hits[0].Line != 1 {
		t.Errorf("in names: %+v, %v; want only the token beside the second copy, at line 1", r, err)
	}
}

// The scan reads what rootd sends on stdin: the box's key on the first line (#224), then the canary hashes, one SHA-256
// in hex a line, at most MaxCanaries lines. Anything else fails it, so a bad list never passes for an empty one.
func TestReadInput(t *testing.T) {
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	ha, hb, key := hex.EncodeToString(a[:]), hex.EncodeToString(b[:]), strings.Repeat("07", KeyLen)
	for _, s := range []string{key + "\n" + ha + "\n" + hb + "\n", key + "\n" + ha + "\n" + hb} {
		if in, err := ReadInput(strings.NewReader(s)); err != nil || hex.EncodeToString(in.Key) != key || len(in.Canaries) != 2 || !in.Canaries[a] || !in.Canaries[b] {
			t.Fatalf("ReadInput(%q) = %v, %v", s, in, err)
		}
	}
	if in, err := ReadInput(strings.NewReader(key)); err != nil || len(in.Key) != KeyLen || len(in.Canaries) != 0 {
		t.Fatalf("a key and no hashes: %v, %v", in, err)
	}
	for _, bad := range []string{"", "\n", key[:62] + "\n", key + "00\n", ha[:63] + "\n", key + "\n" + ha[:63] + "\n", key + "\n" + ha + "0\n",
		key + "\n" + strings.Repeat("g", 64) + "\n", key + "\n" + ha + " \n", key + "\n\n", key + "\n" + ha + "\n" + strings.Repeat("a", 1<<20)} {
		if _, err := ReadInput(strings.NewReader(bad)); err == nil {
			t.Errorf("ReadInput(%.80q) accepted", bad)
		}
	}
	if _, err := ReadInput(strings.NewReader(key + "\n" + strings.Repeat(ha+"\n", MaxCanaries+1))); err == nil {
		t.Errorf("%d hashes accepted", MaxCanaries+1)
	}
	if _, err := ReadInput(strings.NewReader(key + "\n" + strings.Repeat(ha+"\n", MaxCanaries))); err != nil {
		t.Errorf("%d hashes refused: %v", MaxCanaries, err)
	}
}

func TestForHost(t *testing.T) {
	for _, c := range []struct {
		rule, host string
		ok         bool
	}{{"github-pat", "github.com", true}, {"github-pat", "api.github.com", true}, {"github-pat", "evilgithub.com", false},
		{"github-pat", "GitHub.com.", true}, {"aws-access-token", "s3.us-east-1.amazonaws.com", true}, {"npm-access-token", "registry.npmjs.org", true},
		{"github-pat", "ghcr.io", true}, {"github-app-token", "ghcr.io", true}, // #224 R231: ghcr.io takes a GitHub token as a password
		{"private-key", "github.com", true}, {"private-key", "pypi.org", true}, // #224 R232: a rule with no hosts works against any
		{"nope", "github.com", false}} {
		if ForHost(c.rule, c.host) != c.ok {
			t.Errorf("ForHost(%s, %s) != %v", c.rule, c.host, c.ok)
		}
	}
}

// Scan goes through wsfs: no link out of the tree, no FIFO, no git objects; a sparse file costs at most FileCap.
func TestScan(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	gh := tok("gh"+"o_", 36, alnum)
	os.WriteFile(filepath.Join(out, "outside"), []byte(gh), 0o600)
	os.MkdirAll(filepath.Join(ws, "src", ".git", "objects", "ab"), 0o755)
	os.WriteFile(filepath.Join(ws, "src", ".git", "config"), []byte("[remote \"o\"]\n\turl = https://x:"+gh+"@github.com/o/r\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "src", ".git", "objects", "ab", "cd"), []byte(gh), 0o444)
	os.Symlink(filepath.Join(out, "outside"), filepath.Join(ws, "link"))
	syscall.Mkfifo(filepath.Join(ws, "fifo"), 0o644)
	f, _ := os.Create(filepath.Join(ws, "big"))
	f.Truncate(2 << 30)
	f.WriteAt([]byte(gh), 1<<30) // past FileCap: missed by design
	f.Close()
	r, err := Scan(ws, Input{})
	if err != nil || r.Files != 2 || !slices.Equal(r.Hits, []Hit{{"src/.git/config", "github-oauth", 2, ""}}) {
		t.Fatalf("Scan = %+v, %v", r, err)
	}
}

func TestRulesCompileAndHaveKeywords(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] || len(r.Keywords) == 0 {
			t.Errorf("rule %s: duplicate or no keywords", r.ID)
		}
		seen[r.ID] = true
		for _, k := range r.Keywords {
			if k != strings.ToLower(k) {
				t.Errorf("rule %s: keyword %q is not lowercase", r.ID, k)
			}
		}
	}
}

// A scan that reaches MaxHits stops and says so: a credential in a file after the decoys is unread, so the report is
// marked truncated (rootd refuses to acknowledge it).
func TestScanTruncated(t *testing.T) {
	ws := t.TempDir()
	var b strings.Builder
	for range MaxHits {
		b.WriteString("token = " + tok("gh"+"p_", 36, alnum) + "\n")
	}
	os.WriteFile(filepath.Join(ws, "aaa-fixtures.txt"), []byte(b.String()), 0o644)
	os.WriteFile(filepath.Join(ws, "zzz.env"), []byte(tok("gh"+"o_", 36, alnum)), 0o644)
	r, err := Scan(ws, Input{})
	if err != nil || !r.Truncated || len(r.Hits) != MaxHits || r.Files != 1 {
		t.Fatalf("Scan = files %d, hits %d, truncated %v, %v", r.Files, len(r.Hits), r.Truncated, err)
	}
	os.Remove(filepath.Join(ws, "zzz.env"))
	if r, err := Scan(ws, Input{}); err != nil || r.Truncated || len(r.Hits) != MaxHits {
		t.Fatalf("exactly MaxHits, nothing unread: truncated %v, hits %d, %v", r.Truncated, len(r.Hits), err)
	}
}

// #224 R83: a credential in a file or dir name is a hit, at line 1, and no hit names it: each name in a hit's path
// that holds one is shown as "(a name holding a <rule>)", in the hits under a dir so named too. An error's path is
// shown the same way.
func TestScanNames(t *testing.T) {
	ws := t.TempDir()
	gh, aws := tok("gh"+"p_", 36, alnum), tok("AK"+"IA", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	os.MkdirAll(filepath.Join(ws, "d", gh, "sub"), 0o755)
	os.WriteFile(filepath.Join(ws, "d", gh, "sub", ".env"), []byte("KEY="+aws+"\n"), 0o644)
	os.Symlink("anywhere", filepath.Join(ws, "l"+gh))
	os.WriteFile(filepath.Join(ws, "x-"+aws+".txt"), nil, 0o644) // a credential only in a name
	c := canary.Mint()
	os.WriteFile(filepath.Join(ws, "y-"+c), nil, 0o644) // a canary only in a name: counted, and still not shown
	in := Input{Key: bytes.Repeat([]byte{7}, KeyLen), Canaries: map[[sha256.Size]byte]bool{sha256.Sum256([]byte(c)): true}}
	r, err := Scan(ws, in)
	if err != nil || r.Canaries != 1 || r.Stopped != nil {
		t.Fatalf("Scan = %+v, %v", r, err)
	}
	var got []Hit
	for _, h := range r.Hits {
		if hits, n := Find("p", []byte(h.Path), Input{}); len(hits)+n > 0 || strings.Contains(h.Path, gh) || strings.Contains(h.Path, aws) {
			t.Errorf("a hit's path holds a credential: %q", h.Path)
		}
		want := in.MAC([]byte(gh))
		if h.Rule == "aws-access-token" {
			want = in.MAC([]byte(aws))
		}
		if h.MAC != want {
			t.Errorf("hit %v: MAC %s, want that of its credential", h, h.MAC)
		}
		got = append(got, Hit{Path: h.Path, Rule: h.Rule, Line: h.Line})
	}
	want := []Hit{{"d/(a name holding a github-pat)", "github-pat", 1, ""}, {"d/(a name holding a github-pat)/sub/.env", "aws-access-token", 1, ""},
		{"(a name holding a github-pat)", "github-pat", 1, ""}, {"(a name holding a aws-access-token)", "aws-access-token", 1, ""}}
	if !slices.Equal(got, want) {
		t.Errorf("hits %q, want %q", got, want)
	}
	deep := t.TempDir() // a walk that fails past wsfs.MaxDepth, under a dir so named
	os.MkdirAll(filepath.Join(deep, gh, strings.Repeat("d/", 256)), 0o755)
	r, err = Scan(deep, Input{})
	if err == nil || strings.Contains(err.Error(), gh) || !strings.Contains(err.Error(), "(a name holding a github-pat)/d/d/") {
		t.Errorf("a failed walk: %.200v", err)
	}
	// rootd gets the path as it is, to say what to delete (#914)
	if want := (wsfs.TreeError{Root: "/w", Path: gh + strings.Repeat("/d", 255), Why: wsfs.TooDeep}); r.Stopped == nil || r.Stopped.Err("/w").Error() != want.Error() {
		t.Errorf("a failed walk's stop: %.200v", r.Stopped)
	}
	// each dir below one so named costs the scan its path twice, as it is and as hits show it: the walk's bound counts both
	big := t.TempDir()
	d, err := os.OpenRoot(big)
	for i := 0; i < 250 && err == nil; i++ {
		name := strings.Repeat("n", 250)
		if i == 0 {
			name = gh
		}
		d.Mkdir(name, 0o755)
		up := d
		d, err = up.OpenRoot(name)
		up.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := range 500 { // of 62 KiB each
		d.Mkdir(strconv.Itoa(i), 0o755)
	}
	if r, err := Scan(big, Input{}); err == nil || r.Stopped == nil || r.Stopped.Why != wsfs.TooMany {
		t.Errorf("too many dirs with a path that isn't shown: %.200v", err)
	}
	for _, bad := range []Stop{{[]byte("a"), "why"}, {nil, wsfs.TooDeep}, {[]byte("/a"), wsfs.TooDeep}, {[]byte("../a"), wsfs.TooMany}, {[]byte("a/.."), wsfs.TooMany}, {[]byte(".."), wsfs.TooMany}, {[]byte("a\x00b"), wsfs.TooMany},
		{[]byte(strings.Repeat("a/", 1<<15-1) + "aa"), wsfs.TooMany}} { // 64 KiB, one byte more than a walk's longest
		var te *wsfs.TreeError
		if err := bad.Err("/w"); err == nil || errors.As(err, &te) {
			t.Errorf("a stop no walk makes, %.200q: %.200v", bad, err)
		}
	}
}
