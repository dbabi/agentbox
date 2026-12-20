package image

import (
	"strings"
	"testing"

	"agentbox/internal/ops"
)

const pinned = "docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db"

func TestParseRef(t *testing.T) {
	h := strings.Repeat("a", 64)
	for _, c := range []struct {
		in   string
		want Ref // zero: refused
	}{
		{pinned, Ref{"docker.io", "library/ubuntu", "26.04", "sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db"}},
		{"localhost:5000/a/b_c@sha256:" + h, Ref{"localhost:5000", "a/b_c", "", "sha256:" + h}},
		{"localhost/a@sha256:" + h, Ref{"localhost", "a", "", "sha256:" + h}},
		{"127.0.0.1:5443/gate/good@sha256:" + h, Ref{"127.0.0.1:5443", "gate/good", "", "sha256:" + h}},
		{"r.example/a.b/c__d/e-f---g:V1.2-rc_3@sha256:" + h, Ref{"r.example", "a.b/c__d/e-f---g", "V1.2-rc_3", "sha256:" + h}},
		{"r.example:65535/x@sha256:" + h, Ref{"r.example:65535", "x", "", "sha256:" + h}},
		{"r.example/x:" + strings.Repeat("t", 128) + "@sha256:" + h, Ref{"r.example", "x", strings.Repeat("t", 128), "sha256:" + h}},
		// no registry: Docker reads library and ubuntu as path components, so no host is named
		{"library/ubuntu@sha256:" + h, Ref{}},
		{"ubuntu:26.04@sha256:" + h, Ref{}},
		{"docker.io/library/ubuntu:26.04", Ref{}},                           // no digest
		{"docker.io/library/ubuntu@sha256:" + h[:63], Ref{}},                // short digest
		{"docker.io/library/ubuntu@sha256:" + strings.ToUpper(h), Ref{}},    // upper-case hex
		{"docker.io/library/ubuntu@sha512:" + h + h, Ref{}},                 // another algorithm
		{"Docker.io/library/ubuntu@sha256:" + h, Ref{}},                     // upper-case host
		{"docker.io/Library/ubuntu@sha256:" + h, Ref{}},                     // upper-case repo
		{"r.example:0/x@sha256:" + h, Ref{}},                                // port 0
		{"r.example:65536/x@sha256:" + h, Ref{}},                            // port over 65535
		{"r.example:080/x@sha256:" + h, Ref{}},                              // a leading zero
		{"r.example/x:" + strings.Repeat("t", 129) + "@sha256:" + h, Ref{}}, // tag over 128
		{"r.example/x:.t@sha256:" + h, Ref{}},                               // tag starting with a dot
		{"r.example/../x@sha256:" + h, Ref{}},                               // a dot component
		{"r.example//x@sha256:" + h, Ref{}},                                 // an empty component
		{"r.example/x/@sha256:" + h, Ref{}},                                 // a trailing slash
		{"r.example/x_@sha256:" + h, Ref{}},                                 // a trailing separator
		{"r.example/x___y@sha256:" + h, Ref{}},                              // three underscores
		{"-r.example/x@sha256:" + h, Ref{}},                                 // a host label starting with '-'
		{"r..example/x@sha256:" + h, Ref{}},                                 // an empty host label
		{"r.example/x@sha256:" + h + "\n", Ref{}},                           // a line end
		{" r.example/x@sha256:" + h, Ref{}},                                 // a space
		{"r.example/x@@sha256:" + h, Ref{}},                                 // two @
		{"r.example/x:t:u@sha256:" + h, Ref{}},                              // two tags
		{"r.éxample/x@sha256:" + h, Ref{}},                                  // not ASCII
		{"r.example/" + strings.Repeat("a/", 220) + "a@sha256:" + h, Ref{}}, // over 512 bytes
		{"https://r.example/x@sha256:" + h, Ref{}},                          // a scheme
		{"r.example/x@sha256:" + h + "?x", Ref{}},                           // a query
		{"r.example/x\x00@sha256:" + h, Ref{}},                              // NUL
		{"r.example/x\u202e@sha256:" + h, Ref{}},                            // a bidi control
		{strings.Repeat("a", 64) + ".example/x@sha256:" + h, Ref{}},         // a 64-byte host label
		{strings.Repeat("a", 63) + ".example/x@sha256:" + h, Ref{strings.Repeat("a", 63) + ".example", "x", "", "sha256:" + h}},
	} {
		got, err := ParseRef(c.in)
		if (err != nil) != (c.want == Ref{}) || got != c.want {
			t.Errorf("%q: %+v %v, want %+v", c.in, got, err, c.want)
		}
		checkRef(t, c.in)
	}
	r, _ := ParseRef(pinned)
	if r.Hex() != "d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db" || BaseName(r) != "localhost/agentbox-base:d66b366dac61b575" {
		t.Errorf("hex %s, name %s", r.Hex(), BaseName(r))
	}
}

// checkRef is FuzzRef's body (#745 lands the target): a ref ParseRef takes prints back to its input, which system.info's
// grammar (ops.KindBases) takes too, and it names a host, a repo and a sha256.
func checkRef(t *testing.T, s string) {
	r, err := ParseRef(s)
	if err != nil {
		return
	}
	if r.String() != s || len(s) > MaxRef || r.Registry == "" || r.Repo == "" || !reDigest.MatchString(r.Digest) {
		t.Fatalf("%q parses to %+v, which prints %q", s, r, r)
	}
	if !ops.KindBases.Valid([]any{s}) {
		t.Fatalf("%q parses, but system.info's appBases grammar refuses it", s)
	}
	if again, err := ParseRef(r.String()); err != nil || again != r {
		t.Fatalf("%q: %+v, then %+v %v", s, r, again, err)
	}
}

// refSeeds are FuzzRef's seeds.
var refSeeds = []string{pinned, "localhost:5000/a/b_c@sha256:" + strings.Repeat("0", 64), "library/ubuntu@sha256:" + strings.Repeat("0", 64),
	"r.example:65536/x@sha256:" + strings.Repeat("0", 64), "r.example/x:t@sha256:" + strings.Repeat("0", 63), "", "@", "a/b@sha256:",
	"r.example/a__b--c.d/e:" + strings.Repeat("Z", 128) + "@sha256:" + strings.Repeat("f", 64)}

func TestRefFuzzSeeds(t *testing.T) {
	for _, s := range refSeeds {
		checkRef(t, s)
	}
}
