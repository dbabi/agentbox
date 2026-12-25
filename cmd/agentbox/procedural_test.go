package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"agentbox/internal/procedural"
)

// #954: procedural set sends the file's exact text in one request, an empty one for /dev/null, and prints rootd's answer.
// A text that rootd would refuse, and a set without --file, send nothing.
func TestProceduralSetCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const done, failed = `{"bytes":3,"ok":true,"sha256":"ab"}`, `{"error":"audit: the INTENT was not ACKed, nothing changed: x","ok":false}`
	got := fakeAdminFunc(t, func(line string) string {
		if strings.Contains(line, `"fail"`) {
			return failed + "\n"
		}
		return done + "\n"
	})
	set := func(args ...string) (string, error) {
		out, err := stdout(t, func() error { return run(append([]string{"procedural", "set"}, args...)) })
		return string(out), err
	}
	n := 0
	for _, text := range []string{
		"", // --file /dev/null
		"Answer in <b>German</b> & \"Deutsch\".\n\n\t\u2028 \U0001f468\u200d\U0001f469 react@~18.2.0", // what JSON escapes, and no last newline
		strings.Repeat("\n", procedural.Max),
	} {
		file := os.DevNull
		if text != "" {
			file = write("text", text)
		}
		if out, err := set("--file", file); out != done+"\n" || err != nil {
			t.Errorf("set --file %s: %q, %v", file, out, err)
		}
		n++
		var req map[string]any
		if g := got(); len(g) != n || json.Unmarshal([]byte(g[n-1]), &req) != nil || !reflect.DeepEqual(req, map[string]any{"op": "procedural.set", "body": text}) {
			t.Fatalf("set of %.60q: rootd got %.300q", text, g)
		}
	}
	if out, err := set("--file", write("text", "fail")); out != failed+"\n" || err == nil || err.Error() != "procedural set: refused" {
		t.Errorf("a set that rootd refuses: %q, %v", out, err)
	}
	n++

	refused := func(name, text string) []string { return []string{"--file", write(name, text)} }
	in := "procedural set: " + dir + "/"
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "procedural set: --file is required (--file /dev/null sets no text)"},
		{[]string{"--file", ""}, "procedural set: --file is required (--file /dev/null sets no text)"},
		{refused("long", strings.Repeat("a", procedural.Max+1)), in + "long: line 1: the text is longer than 32768 bytes; nothing was sent"},
		{refused("utf8", "a\n\xff"), in + "utf8: line 2: a byte that is not UTF-8, or U+FFFD in its place; nothing was sent"},
		{refused("bidi", "a\nb\u202e"), in + "bidi: line 2: U+202E is a control or hidden character; nothing was sent"},
		{refused("import", "a\n\nsee @/workspace/a.md"), in + "import: line 3: @/workspace/a.md imports a file that an agent can write: write the path without the @; nothing was sent"},
		{[]string{"--file", dir + "/none"}, "open " + dir + "/none: no such file or directory"},
		{[]string{"--file", os.DevNull, "x"}, `procedural set: unexpected argument "x": every value needs a flag; quote values with spaces, e.g. --ssh-key "$(cat key.pub)"`},
	} {
		if out, err := set(c.args...); out != "" || err == nil || err.Error() != c.want {
			t.Errorf("set %q: printed %q, %v; want %s", c.args, out, err, c.want)
		} else if exitStatus(err) != 1 {
			t.Errorf("set %q exits %d", c.args, exitStatus(err))
		}
	}
	for _, args := range [][]string{{"procedural"}, {"procedural", "clear"}} {
		if out, err := stdout(t, func() error { return run(args) }); len(out) != 0 || err == nil {
			t.Errorf("%q: %q, %v", args, out, err)
		}
	}
	if g := got(); len(g) != n {
		t.Errorf("a refused command reached rootd: %.300q", g[n:])
	}
}

// #954: procedural show reads the stored file itself and prints its exact bytes, or nothing when there is no text.
func TestProceduralShowCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true}`)
	saved := procedural.Path
	t.Cleanup(func() { procedural.Path = saved })
	procedural.Path = procedural.File(t.TempDir())
	show := func(want string) {
		t.Helper()
		if out, err := stdout(t, func() error { return run([]string{"procedural", "show"}) }); string(out) != want || err != nil {
			t.Errorf("show printed %q, %v; want %q", out, err, want)
		}
	}
	show("")
	if err := os.MkdirAll(procedural.Path, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := stdout(t, func() error { return run([]string{"procedural", "show"}) }); len(out) != 0 || err == nil || !strings.Contains(err.Error(), procedural.Path) {
		t.Errorf("show of a file that can't be read: %q, %v", out, err)
	}
	os.Remove(procedural.Path)
	for _, text := range []string{"", "Answer in <b>German</b>.\n\n\t\u2028\u200d no last newline", "a\n\n"} {
		if err := os.WriteFile(procedural.Path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		show(text)
	}
	if g := got(); len(g) != 0 {
		t.Errorf("show asked rootd: %q", g)
	}
}
