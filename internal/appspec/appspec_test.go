package appspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

func hexOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

var (
	ubuntu = "docker.io/library/ubuntu:26.04@sha256:" + hexOf("ubuntu")
	golang = "registry.example/library/golang@sha256:" + hexOf("golang")
	bases  = map[string]string{ubuntu: "sha256:" + hexOf("ubuntu config"), golang: "sha256:" + hexOf("golang config")}
)

func TestManifest(t *testing.T) {
	good := `{"v":1,"port":8000,"exposure":"none","egress":[]}`
	for _, c := range []struct {
		in, field, expect string
		e443              bool
	}{
		{in: good},
		{in: ` { "egress" : [ "a.example:443", "b.example:80" ], "exposure":"tailnet","port":65535,"v":1 } `},
		{in: `{"v":1,"port":1024,"exposure":"service","egress":["api.example.com:443"]}`},
		{in: `{"v":1,"port":1e3,"exposure":"none","egress":[]}`, field: "port"}, // 1000 once canonical
		{in: `{"v":1,"port":8000.5,"exposure":"none","egress":[]}`, field: "port"},
		{in: `{"v":1,"port":"8000","exposure":"none","egress":[]}`, field: "port"},
		{in: `{"v":1,"port":8080,"exposure":"none","egress":[]}`, field: "port"},
		{in: `{"v":1,"port":1023,"exposure":"none","egress":[]}`, field: "port"},
		{in: `{"v":1,"port":65536,"exposure":"none","egress":[]}`, field: "port"},
		{in: `{"v":2,"port":8000,"exposure":"none","egress":[]}`, field: "v"},
		{in: `{"v":1,"port":8000,"exposure":"lan","egress":[]}`, field: "exposure"},
		{in: `{"v":1,"port":8000,"exposure":"tailnet:8443","egress":[]}`, field: "exposure"},
		{in: `{"v":1,"port":443,"exposure":"tailnet","egress":[]}`, e443: true},
		{in: `{"v":1,"port":8000,"exposure":"tailnet:443","egress":[]}`, e443: true},
		{in: `{"v":1,"port":443,"exposure":"none","egress":[]}`, field: "port"}, // no exposure: only a bad port
		{in: `{"v":1,"port":8000,"exposure":"none","egress":null}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":["b.example:443","a.example:443"]}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":["a.example:443","a.example:443"]}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":["10.0.0.1:443"]}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":["a.example:0"]}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":["A.example:443"]}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":` + hosts(17) + `}`, field: "egress"},
		{in: `{"v":1,"port":8000,"exposure":"none"}`, field: "egress", expect: "present"},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":[],"x":1}`, field: ""},
		{in: `{"v":1,"port":8000,"port":9000,"exposure":"none","egress":[]}`, field: ""}, // a repeated key
		{in: good + good, field: ""},
		{in: `[` + good + `]`, field: ""},
		{in: "{\"v\":1,\"port\":8000,\"exposure\":\"no\xffne\",\"egress\":[]}", field: ""},
		{in: `{"v":1,"port":8000,"exposure":"none","egress":[]}` + strings.Repeat(" ", MaxManifest), field: ""},
	} {
		c.expect = cmpOr(c.expect, "valid")
		m, h, err := ParseManifest([]byte(c.in))
		var e *Error
		switch {
		case c.e443:
			if !errors.Is(err, ErrExposure443) {
				t.Errorf("%s: %v, want the 443 refusal", c.in, err)
			}
		case c.field == "" && !strings.Contains(c.in, `"x"`) && err == nil:
			c2, _ := jcs.Canonical([]byte(c.in))
			if h != hexOf(string(c2)) || m.V != 1 {
				t.Errorf("%s: %+v %s", c.in, m, h)
			}
		case !errors.As(err, &e) || e.Field != c.field || e.Expect != c.expect || e.File != ManifestFile:
			t.Errorf("%s: %v (%+v), want field %q expect %q", c.in, err, e, c.field, c.expect)
		}
		checkManifest(t, []byte(c.in))
	}
	// manifestHash is over the JCS form: spellings of one manifest bind one hash
	_, a, _ := ParseManifest([]byte(good))
	_, b, _ := ParseManifest([]byte(`{"egress":[],"exposure":"none","port":8e3,"v":1.0}`))
	if a == "" || a != b || a != hexOf(`{"egress":[],"exposure":"none","port":8000,"v":1}`) {
		t.Errorf("hashes %s %s", a, b)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func hosts(n int) string {
	var h []string
	for i := range n {
		h = append(h, `"h`+string(rune('a'+i))+`.example:443"`)
	}
	return "[" + strings.Join(h, ",") + "]"
}

// checkManifest is FuzzManifest's body (#745 lands the target): a refusal is typed; a manifest that parses has its
// fields in the grammar P binds them in, and its hash is the SHA-256 of its JCS, which parses to the same manifest.
func checkManifest(t *testing.T, b []byte) {
	m, h, err := ParseManifest(b)
	var e *Error
	if err != nil {
		if !errors.Is(err, ErrExposure443) && (!errors.As(err, &e) || e.Expect != "valid" && e.Expect != "present") {
			t.Fatalf("%q: untyped refusal %v", b, err)
		}
		return
	}
	egress := make([]any, len(m.Egress))
	for i, x := range m.Egress {
		egress[i] = x
	}
	if m.V != 1 || m.Port < 1024 || m.Port > 65535 || m.Port == ShimPort || !ops.KindExposure.Valid(m.Exposure) || !ops.KindHostPorts.Valid(egress) ||
		m.Exposure == "tailnet" && m.Port == 443 {
		t.Fatalf("%q parses to %+v", b, m)
	}
	j, _ := json.Marshal(m)
	c, err := jcs.Canonical(j)
	if err != nil || hexOf(string(c)) != h {
		t.Fatalf("%q: hash %s, its JCS %s %v", b, h, c, err)
	}
	if m2, h2, err := ParseManifest(c); err != nil || h2 != h || !slices.Equal(m2.Egress, m.Egress) || m2.Port != m.Port || m2.Exposure != m.Exposure {
		t.Fatalf("%q: %+v, then %+v %v", b, m, m2, err)
	}
}

// manifestSeeds are FuzzManifest's seeds.
var manifestSeeds = []string{`{"v":1,"port":8000,"exposure":"none","egress":[]}`, `{"v":1,"port":443,"exposure":"tailnet","egress":[]}`,
	`{"v":1,"port":9000,"exposure":"service","egress":["api.example.com:443","b.example:80"]}`, `{"v":1}`, `{}`, `null`, `[]`, ``,
	`{"v":1,"port":8000,"exposure":"none","egress":["proxy.golang.org:443"]}`, `{"v":1,"port":8000,"exposure":"none","egress":[1]}`}

func TestManifestFuzzSeeds(t *testing.T) {
	for _, s := range manifestSeeds {
		checkManifest(t, []byte(s))
	}
}

func TestRender(t *testing.T) {
	cfgU, cfgG := bases[ubuntu], bases[golang]
	for _, c := range []struct{ in, out, field string }{
		{in: "FROM " + ubuntu + "\nCMD [\"/app\"]\n", out: "FROM " + cfgU + "\nCMD [\"/app\"]\n"},
		{ // continuations, comments inside them, CRLF, lower-case keywords, outer white space and a tab after the keyword
			in: "# syntax=docker/dockerfile:1\r\n\r\nARG V=1\nfrom\t" + golang + " as build\nRUN go build \\\n  # a comment\n\n   -o /app .\n" +
				"  copy --from=build /app /app \nFROM " + ubuntu + "\nCOPY --from=build /app /app\nENV A=1 B=\"two words\"\nworkdir /srv\n" +
				"ENTRYPOINT [\"/app\"]\nLABEL org.opencontainers.image.title=x\nEXPOSE 8000\nSTOPSIGNAL SIGTERM\nSHELL [\"/bin/sh\", \"-c\"]\n",
			out: "ARG V=1\nFROM " + cfgG + " AS build\nRUN go build    -o /app .\nCOPY --from=build /app /app\nFROM " + cfgU + "\n" +
				"COPY --from=build /app /app\nENV A=1 B=\"two words\"\nWORKDIR /srv\nENTRYPOINT [\"/app\"]\nLABEL org.opencontainers.image.title=x\n" +
				"EXPOSE 8000\nSTOPSIGNAL SIGTERM\nSHELL [\"/bin/sh\", \"-c\"]\n"},
		{in: "FROM " + ubuntu + " AS a\nFROM a AS b\nCOPY [\"x\", \"/y\"]\n", out: "FROM " + cfgU + " AS a\nFROM a AS b\nCOPY [\"x\", \"/y\"]\n"},
		// the image check would refuse these after a build (#748): the grammar leaves them to it
		{in: "FROM " + ubuntu + "\nLABEL io.containers.autoupdate=registry\nENV A*=1\n", out: "FROM " + cfgU + "\nLABEL io.containers.autoupdate=registry\nENV A*=1\n"},
		{in: "FROM " + ubuntu + "\nUSER app\n", field: "USER"},
		{in: "FROM " + ubuntu + "\nuser 0\n", field: "USER"},
		{in: "FROM " + ubuntu + "\nADD https://example.com/x /x\n", field: "ADD"},
		{in: "FROM " + ubuntu + "\nVOLUME /data\n", field: "VOLUME"},
		{in: "FROM " + ubuntu + "\nONBUILD RUN x\n", field: "ONBUILD"},
		{in: "FROM " + ubuntu + "\nHEALTHCHECK CMD x\n", field: "HEALTHCHECK"},
		{in: "FROM " + ubuntu + "\nMAINTAINER x\n", field: "MAINTAINER"},
		{in: "FROM " + ubuntu + "\nWORKDıR /x\n", field: ""}, // not ASCII: no keyword at all
		{in: "FROM " + ubuntu + "\n-RUN x\n", field: ""},
		{in: "FROM docker.io/library/ubuntu:26.04\n", field: "FROM"},
		{in: "FROM " + strings.Replace(ubuntu, "ubuntu:26.04", "debian:13", 1) + "\n", field: "FROM"},
		{in: "FROM --platform=linux/arm64 " + ubuntu + "\n", field: "FROM"},
		{in: "ARG B=" + ubuntu + "\nFROM ${B}\n", field: "FROM"},
		{in: "FROM " + ubuntu + " AS a b\n", field: "FROM"},
		{in: "FROM " + ubuntu + " AS Build\n", field: "FROM"},
		{in: "FROM " + ubuntu + " AS a\nFROM " + ubuntu + " AS a\n", field: "FROM"},
		{in: "FROM b AS a\n", field: "FROM"},
		{in: "FROM " + ubuntu + "\nFROM 0\n", field: "FROM"}, // an unnamed stage has no name
		{in: "RUN x\nFROM " + ubuntu + "\n", field: "RUN"},
		{in: "", field: "FROM"},
		{in: "# only a comment\n", field: "FROM"},
		{in: "FROM " + ubuntu + "\nRUN --mount=type=bind,target=/x true\n", field: "RUN"},
		{in: "FROM " + ubuntu + "\nRUN \\\n --network=host true\n", field: "RUN"},
		{in: "FROM " + ubuntu + "\nRUN cat <<EOF\nhello\nEOF\n", field: "RUN"},
		{in: "FROM " + ubuntu + "\nCOPY <<EOF /x\nhello\nEOF\n", field: "COPY"},
		{in: "FROM " + ubuntu + "\nCOPY --from=" + ubuntu + " /x /x\n", field: "COPY"},
		{in: "FROM " + ubuntu + " AS a\nCOPY --from=a --chown=1:1 /x /x\n", field: "COPY"},
		{in: "FROM " + ubuntu + "\nCOPY --from=a /x /x\nFROM " + ubuntu + " AS a\n", field: "COPY"}, // a later stage
		{in: "FROM " + ubuntu + "\nCOPY x\n", field: "COPY"},
		{in: "FROM " + ubuntu + "\nCMD\n", field: "CMD"},
		{in: "FROM " + ubuntu + "\nRUN true \\\n", field: ""},
		{in: "# escape=`\nFROM " + ubuntu + "\n", field: ""},
		{in: "FROM " + ubuntu + "\nRUN echo \x1b[2J\n", field: ""},
		{in: "FROM " + ubuntu + "\nRUN echo \u202e\n", field: ""},
		{in: "FROM " + ubuntu + "\nRUN echo \x85\n", field: ""},
		{in: "FROM " + ubuntu + "\rRUN x\n", field: ""},
		{in: "FROM " + ubuntu + "\nRUN echo \xff\n", field: ""},
		{in: "FROM " + ubuntu + "\n#" + strings.Repeat("x", MaxContainerfile), field: ""},
	} {
		r, err := Render([]byte(c.in), bases)
		var e *Error
		switch {
		case c.out != "":
			if err != nil || r.Text != c.out {
				t.Errorf("%q: %v\n%s\nwant\n%s", c.in, err, r.Text, c.out)
			}
		case !errors.As(err, &e) || e.Field != c.field || e.File != ContainerfileFile:
			t.Errorf("%q: %v (%+v), want a refusal of %q", c.in, err, e, c.field)
		}
		checkContainerfile(t, []byte(c.in))
	}
	// the bases a build trusts, each once and sorted, and the digest that binds them
	r, err := Render([]byte("FROM "+ubuntu+" AS a\nFROM "+golang+"\nFROM "+ubuntu+"\n"), bases)
	want := []string{cfgU, cfgG}
	slices.Sort(want)
	if err != nil || !slices.Equal(r.Bases, want) || r.BaseDigest() != hexOf(`["`+want[0]+`","`+want[1]+`"]`) {
		t.Errorf("%+v %v %s", r, err, r.BaseDigest())
	}
}

// checkContainerfile is FuzzContainerfile's body (#745 lands the target): a refusal is typed and names an instruction
// a denial's pointer can carry; a file that renders has only the grammar's instructions, one a line, none a line
// continuation, a heredoc, a RUN flag or a USER, a FROM of each base by its config digest, and renders to itself.
func checkContainerfile(t *testing.T, b []byte) {
	r, err := Render(b, bases)
	var e *Error
	if err != nil {
		if !errors.As(err, &e) || e.Field != "" && !reKeyword.MatchString(e.Field) {
			t.Fatalf("%q: refusal %v", b, err)
		}
		return
	}
	if !strings.HasSuffix(r.Text, "\n") || strings.ContainsFunc(r.Text, func(x rune) bool { return x != '\n' && control(x) }) {
		t.Fatalf("%q renders %q", b, r.Text)
	}
	self := map[string]string{}
	for _, l := range strings.Split(strings.TrimSuffix(r.Text, "\n"), "\n") {
		kw, args, _ := strings.Cut(l, " ")
		if !slices.Contains(instructions, kw) || args == "" || reCont.MatchString(l) || strings.TrimSpace(args) != args ||
			(kw == "RUN" || kw == "COPY") && strings.Contains(args, "<<") || kw == "RUN" && strings.HasPrefix(args, "--") {
			t.Fatalf("%q renders the line %q", b, l)
		}
		if f := strings.Fields(args); kw == "FROM" && strings.HasPrefix(f[0], "sha256:") {
			if !slices.Contains(r.Bases, f[0]) {
				t.Fatalf("%q: FROM %s, not in %v", b, f[0], r.Bases)
			}
			self[f[0]] = f[0]
		}
	}
	if !slices.IsSorted(r.Bases) || len(slices.Compact(slices.Clone(r.Bases))) != len(r.Bases) || len(r.Bases) == 0 {
		t.Fatalf("%q: bases %v", b, r.Bases)
	}
	if again, err := Render([]byte(r.Text), self); err != nil || again.Text != r.Text || !slices.Equal(again.Bases, r.Bases) {
		t.Fatalf("%q renders %q, then %q %v", b, r.Text, again.Text, err)
	}
}

// containerfileSeeds are FuzzContainerfile's seeds.
var containerfileSeeds = []string{"FROM " + ubuntu + "\nCMD [\"/app\"]\n", "FROM " + golang + " AS b\nRUN go build \\\n -o /a .\nFROM " + ubuntu +
	"\nCOPY --from=b /a /a\n", "FROM " + ubuntu + "\nUSER x\n", "FROM " + ubuntu + "\nRUN <<EOF\nx\nEOF\n", "ARG X\nFROM " + ubuntu + " AS a\nFROM a\n",
	"from " + ubuntu + "\r\nrun x\\\r\n\r\n y\r\n", "\\\n", "FROM", ""}

func TestContainerfileFuzzSeeds(t *testing.T) {
	for _, s := range containerfileSeeds {
		checkContainerfile(t, []byte(s))
	}
}
