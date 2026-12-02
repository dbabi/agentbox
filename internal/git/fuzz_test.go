package git

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// FuzzWants: a task writes the whole upload-pack request, and readTaint takes its wants to decide which READ_INTENTs
// a fetch needs. Each want is an OID, a body parses the same plain and gzip'd, no other encoding parses, and no want
// can hide: a want line before or after a body that parses is in its wants.
func FuzzWants(f *testing.F) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	f.Add([]byte(pkt("want "+a+" multi_ack side-band-64k\n")+pkt("want "+b+"\n")+"0000"+pkt("done\n")), "")
	f.Add([]byte(pkt("command=fetch\n")+pkt("agent=git/2\n")+"0001"+pkt("thin-pack\n")+pkt("want "+a+"\n")+pkt("done\n")+"0000"), "")
	f.Add([]byte(pkt("command=ls-refs\n")+"0001"+pkt("peel\n")+pkt("ref-prefix refs/heads/\n")+"0000"+pkt("want "+b+"\n")), "")
	f.Add([]byte(pkt("want-ref refs/heads/main\n")+pkt("want "+a+"\n")), "")
	f.Add([]byte(pkt("command=object-info\n")+"0001"+pkt("oid "+a+"\n")+"0000"), "")
	f.Add([]byte(pkt("want "+strings.ToUpper(a)+"\n")+"00"), "")
	f.Add([]byte("\x1f\x8b\x08\x00"), "gzip")
	f.Add([]byte(pkt("want "+a+"\n")), "br")
	x := strings.Repeat("c", 40)
	line := []byte(pkt("want " + x + "\n"))
	zw := gzip.NewWriter(nil) // reused: a new writer's tables cost more than a parse
	f.Fuzz(func(t *testing.T, body []byte, enc string) {
		ew, eok := Wants(body, enc)
		if eok && enc != "" && enc != "gzip" && enc != "x-gzip" {
			t.Fatalf("a body in encoding %q parsed", enc)
		}
		w, ok := Wants(body, "")
		for _, o := range slices.Concat(ew, w) {
			if !ValidOID(o) {
				t.Fatalf("%q in %q: want %q is not an OID", body, enc, o)
			}
		}
		var z bytes.Buffer
		zw.Reset(&z)
		zw.Write(body)
		zw.Close()
		for _, e := range []string{"gzip", "x-gzip"} {
			if zwants, zok := Wants(z.Bytes(), e); len(body) <= maxWantBody && (zok != ok || !slices.Equal(zwants, w)) {
				t.Fatalf("%q: %v %v plain, %v %v as %s", body, w, ok, zwants, zok, e)
			}
		}
		if !ok {
			return
		}
		if got, ok := Wants(slices.Concat(line, body), ""); !ok || !slices.Equal(got, slices.Concat([]string{x}, w)) {
			t.Fatalf("%q with a want before it: %v %v", body, got, ok)
		}
		if got, ok := Wants(slices.Concat(body, line), ""); !ok || !slices.Equal(got, slices.Concat(w, []string{x})) {
			t.Fatalf("%q with a want after it: %v %v", body, got, ok)
		}
	})
}

// FuzzParseRefUpdates: pre-receive's stdin is git's "<old> <new> <ref>" lines, and the ref names are the pusher's. The
// hook must check the very ref git updates: what parses gives back its input byte for byte, and the line git writes
// for a ref name parses to that name.
func FuzzParseRefUpdates(f *testing.F) {
	z, a := strings.Repeat("0", 40), strings.Repeat("a", 40)
	f.Add([]byte(z+" "+a+" refs/heads/agent/claude/x\n"+a+" "+z+" refs/heads/agent/claude/y\n"), "refs/heads/agent/claude/x")
	f.Add([]byte(a+" "+a+" refs/heads/agent/claude/x"), "refs/heads/agent/claude/x\u00a0") // git takes a name ending in U+00A0
	f.Add([]byte(z+"\t"+a+"\trefs/heads/agent/claude/x\n"), "refs/heads/agent/claude/a b")
	f.Add([]byte(z+" "+a+" refs/heads/agent/claude/x\r\n"), "refs/heads/agent/claude/x\r")
	f.Add([]byte(z+" "+a+"  refs/heads/agent/claude/x\n\n"), " refs/heads/main")
	f.Add([]byte(z+" "+strings.Repeat("b", 64)+" refs/heads/agent/claude/x\n"), "")
	f.Fuzz(func(t *testing.T, in []byte, ref string) {
		if ups, err := ParseRefUpdates(bytes.NewReader(in)); err == nil {
			var back strings.Builder
			for _, u := range ups {
				if !ValidOID(u.Old) || !ValidOID(u.New) {
					t.Fatalf("%q: update %+v", in, u)
				}
				back.WriteString(u.Old + " " + u.New + " " + u.Ref + "\n")
			}
			if s := back.String(); s != string(in) && s != string(in)+"\n" {
				t.Fatalf("%q parsed as %q", in, s)
			}
		}
		// git's line for a name with a newline is two lines, and receive-pack reads each command from one pkt-line of at
		// most 65516 bytes
		if strings.Contains(ref, "\n") || len(ref) > 65516-82 {
			return
		}
		ups, err := ParseRefUpdates(strings.NewReader(z + " " + a + " " + ref + "\n"))
		if err != nil || len(ups) != 1 || ups[0] != (RefUpdate{z, a, ref}) {
			t.Fatalf("git's line for ref %q: %+v, %v", ref, ups, err)
		}
	})
}

// FuzzCredential: git asks the credential helper for the service's own calls to GitHub, and the helper answers the
// service's token for https://github.com only. Whatever git's request holds, the answer is nothing or the token's two
// lines. The token goes out for get only, to a request with the lines protocol=https and host=github.com, and a later
// line naming another protocol or host withholds it.
func FuzzCredential(f *testing.F) {
	const tok = "fuzz-github-token" // a fake: Token takes any value with no space in it
	d := f.TempDir()
	if err := os.WriteFile(filepath.Join(d, TokenName), []byte(tok+"\n"), 0o600); err != nil {
		f.Fatal(err)
	}
	f.Setenv("CREDENTIALS_DIRECTORY", d)
	f.Add("get", []byte("protocol=https\nhost=github.com\n"))
	f.Add("get", []byte("capability[]=authtype\nprotocol=https\nhost=github.com\npath=o/r.git\nwwwauth[]=Basic realm=\"GitHub\"\n"))
	f.Add("get", []byte("protocol=https\nhost=github.com:443\n"))
	f.Add("get", []byte("protocol=http\nhost=github.com\n"))
	f.Add("get", []byte("protocol=https\nhost=github.com\nhost=github.com.evil.example\n"))
	f.Add("get", []byte("protocol=https\r\nhost=github.com\r\n"))
	f.Add("store", []byte("protocol=https\nhost=github.com\nusername=x-access-token\npassword="+tok+"\n"))
	f.Add("erase", []byte("protocol=https\nhost=github.com\n"))
	answer := "username=x-access-token\npassword=" + tok + "\n"
	f.Fuzz(func(t *testing.T, op string, in []byte) {
		var w bytes.Buffer
		if err := Credential(op, in, &w); err != nil {
			t.Fatalf("%q %q: %v", op, in, err)
		}
		if w.Len() == 0 {
			return
		}
		lines := strings.Split(string(in), "\n")
		if w.String() != answer || op != "get" || !slices.Contains(lines, "protocol=https") || !slices.Contains(lines, "host="+WebHost) {
			t.Fatalf("%q %q: answered %q", op, in, w.String())
		}
		for _, l := range []string{"protocol=http", "host=github.com.evil.example"} {
			w.Reset()
			if err := Credential(op, slices.Concat(in, []byte("\n"+l+"\n")), &w); err != nil || w.Len() != 0 {
				t.Fatalf("%q with %s after it: answered %q, %v", in, l, w.String(), err)
			}
		}
	})
}
