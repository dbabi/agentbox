package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/policy"
)

// §5.2: policy check --file loads the file here, with no daemon, and prints {ok, policyDigest, errors}; policy set
// sends the file whole to rootd's policy.set, which alone decides, and needs --file; policy check alone asks rootd.
func TestPolicyCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	forbid := `@id("no-push") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.budgetLeftCents <= 0 };`
	want, err := policy.Load([]byte(forbid))
	if err != nil {
		t.Fatal(err)
	}
	def, _ := policy.Load(nil)
	for _, c := range []struct {
		name, file, out string
		ok              bool
	}{
		{"a forbid", write("good.cedar", forbid), `{"errors":[],"ok":true,"policyDigest":"` + want.Digest() + `"}`, true},
		{"/dev/null", os.DevNull, `{"errors":[],"ok":true,"policyDigest":"` + def.Digest() + `"}`, true},
		{"a permit", write("permit.cedar", `@id("x") permit(principal, action, resource);`), `{"errors":["custom.cedar:1:1: a custom policy may only forbid"],"ok":false}`, false},
		{"U+202E", write("bidi.cedar", "// \u202e"), `{"errors":["custom.cedar:1:4: U+202E is not allowed: only tab, LF, CR, space, letters, marks, numbers, punctuation and symbols"],"ok":false}`, false},
	} {
		out, err := stdout(t, func() error { return run([]string{"policy", "check", "--file", c.file}) })
		if got := strings.TrimSpace(string(out)); got != c.out || (err == nil) != c.ok {
			t.Errorf("%s: printed %s, %v; want %s", c.name, got, err, c.out)
		}
	}
	if _, err := stdout(t, func() error { return run([]string{"policy", "check", "--file", filepath.Join(dir, "none")}) }); err == nil {
		t.Error("check --file of a missing file passed")
	}
	got := fakeAdmin(t, `{"ok":true,"policyDigest":"`+want.Digest()+`"}`)
	big := strings.Repeat("/", policy.MaxCustom+10)
	for _, f := range []string{write("good.cedar", forbid), os.DevNull, write("bad.cedar", `@id("x") permit(principal, action, resource);`), write("big.cedar", big)} {
		if _, err := stdout(t, func() error { return run([]string{"policy", "set", "--file", f}) }); err != nil {
			t.Errorf("set --file %s: %v", f, err)
		}
	}
	if _, err := stdout(t, func() error { return run([]string{"policy", "check"}) }); err != nil {
		t.Errorf("check: %v", err)
	}
	var sent []string
	for _, src := range []string{forbid, "", `@id("x") permit(principal, action, resource);`, big[:policy.MaxCustom+1]} {
		sent = append(sent, strings.TrimSpace(string(encodeLine(map[string]string{"op": "policy.set", "policy": src})))) // no HTML escapes
	}
	if g := got(); !slices.Equal(g, append(sent, `{"op":"policy.check"}`)) {
		t.Errorf("rootd got:\n%s", strings.Join(g, "\n"))
	}
	for _, args := range [][]string{{"policy", "set"}, {"policy", "set", "--file", write("utf8.cedar", "// \xff\n")}, {"policy"}, {"policy", "x"}} {
		if _, err := stdout(t, func() error { return run(args) }); err == nil {
			t.Errorf("%q passed", args)
		}
	}
	if len(got()) != 5 {
		t.Errorf("a refused command reached rootd: %q", got()[5:])
	}
	if _, err := stdout(t, func() error { return run([]string{"policy", "set", "--file", write("utf8.cedar", "// \xff\n")}) }); err == nil ||
		err.Error() != "policy set: "+filepath.Join(dir, "utf8.cedar")+" is not valid UTF-8, so nothing was sent: custom.cedar:1:4: invalid UTF-8" {
		t.Errorf("invalid UTF-8: %v", err)
	}
}
