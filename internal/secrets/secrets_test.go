package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"agentbox/internal/canary"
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
	got, n := Find("a/.env", []byte(body), nil)
	want := []Hit{{"a/.env", "github-pat", 2}, {"a/.env", "aws-access-token", 4}, {"a/.env", "anthropic-api-key", 5}}
	if !slices.Equal(got, want) || n != 0 {
		t.Fatalf("Find = %v, want %v", got, want)
	}
	if strings.Contains(got[0].String(), gh) {
		t.Fatal("a hit carries the token")
	}
}

// #289: a match whose SHA-256 is one of the workspace's task canaries is counted apart, not a hit. A real-shaped key
// beside it is still a hit, and so is a canary not in the set (a key the box never minted).
func TestFindCanaries(t *testing.T) {
	c, other := canary.Mint(), canary.Mint()
	gh := tok("gh"+"p_", 36, alnum)
	set := map[[sha256.Size]byte]bool{sha256.Sum256([]byte(c)): true}
	body := "ANTHROPIC_API_KEY=" + c + "\nGITHUB_TOKEN=" + c + "\nGH_TOKEN=" + gh + "\nKEY=" + other + "\n"
	want := []Hit{{"env.txt", "github-pat", 3}, {"env.txt", "anthropic-api-key", 4}}
	if hits, n := Find("env.txt", []byte(body), set); n != 2 || !slices.Equal(hits, want) {
		t.Fatalf("Find = %v, %d canaries; want %v, 2", hits, n, want)
	}
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "env.txt"), []byte(body), 0o644)
	os.WriteFile(filepath.Join(ws, "netrc"), []byte("machine github.com\n  password "+c+"\n"), 0o644)
	if r, err := Scan(ws, set); err != nil || r.Canaries != 3 || !slices.Equal(r.Hits, want) {
		t.Fatalf("Scan = %+v, %v; want 3 canaries and %v", r, err, want)
	}
	if r, err := Scan(ws, nil); err != nil || r.Canaries != 0 || len(r.Hits) != 5 {
		t.Fatalf("with no canaries given, every copy is a hit: %+v, %v", r, err)
	}
}

// The scan reads the canary hashes rootd sends on stdin: one SHA-256 in hex a line, at most MaxCanaries lines.
// Anything else fails it, so a bad list never passes for an empty one.
func TestReadCanaries(t *testing.T) {
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	ha, hb := hex.EncodeToString(a[:]), hex.EncodeToString(b[:])
	for _, in := range []string{ha + "\n" + hb + "\n", ha + "\n" + hb} {
		if set, err := ReadCanaries(strings.NewReader(in)); err != nil || len(set) != 2 || !set[a] || !set[b] {
			t.Fatalf("ReadCanaries(%q) = %v, %v", in, set, err)
		}
	}
	if set, err := ReadCanaries(strings.NewReader("")); err != nil || len(set) != 0 {
		t.Fatalf("no hashes: %v, %v", set, err)
	}
	for _, bad := range []string{"\n", ha[:63] + "\n", ha + "0\n", strings.Repeat("g", 64) + "\n", ha + " \n", ha + "\n" + strings.Repeat("a", 1<<20)} {
		if _, err := ReadCanaries(strings.NewReader(bad)); err == nil {
			t.Errorf("ReadCanaries(%.80q) accepted", bad)
		}
	}
	if _, err := ReadCanaries(strings.NewReader(strings.Repeat(ha+"\n", MaxCanaries+1))); err == nil {
		t.Errorf("%d lines accepted", MaxCanaries+1)
	}
}

func TestForHost(t *testing.T) {
	for _, c := range []struct {
		rule, host string
		ok         bool
	}{{"github-pat", "github.com", true}, {"github-pat", "api.github.com", true}, {"github-pat", "evilgithub.com", false},
		{"github-pat", "GitHub.com.", true}, {"aws-access-token", "s3.us-east-1.amazonaws.com", true}, {"npm-access-token", "registry.npmjs.org", true},
		{"private-key", "github.com", false}, {"nope", "github.com", false}} {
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
	r, err := Scan(ws, nil)
	if err != nil || r.Files != 2 || !slices.Equal(r.Hits, []Hit{{"src/.git/config", "github-oauth", 2}}) {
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
	r, err := Scan(ws, nil)
	if err != nil || !r.Truncated || len(r.Hits) != MaxHits || r.Files != 1 {
		t.Fatalf("Scan = files %d, hits %d, truncated %v, %v", r.Files, len(r.Hits), r.Truncated, err)
	}
	os.Remove(filepath.Join(ws, "zzz.env"))
	if r, err := Scan(ws, nil); err != nil || r.Truncated || len(r.Hits) != MaxHits {
		t.Fatalf("exactly MaxHits, nothing unread: truncated %v, hits %d, %v", r.Truncated, len(r.Hits), err)
	}
}
