package procedural

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each refusal names the first bad line and the reason. The texts that procedural.set takes and refuses are rows of
// TestProceduralTexts in internal/rootd; here are the answers, and the ways to write an import that a person would not.
func TestCheck(t *testing.T) {
	imports := func(p string) string {
		return "line 2: " + p + " imports a file that an agent can write: write the path without the @"
	}
	for _, c := range []struct{ line, want string }{
		{strings.Repeat("a", Max-1), "line 2: the text is longer than 32768 bytes"}, // with the line before it
		{"a\xffb", "line 2: a byte that is not UTF-8, or U+FFFD in its place"},
		{"a\ufffdb", "line 2: a byte that is not UTF-8, or U+FFFD in its place"},
		{"a\u202eb", "line 2: U+202E is a control or hidden character"},
		{"a\U000e0041b", "line 2: U+E0041 is a control or hidden character"},
		{"a\r", "line 2: U+000D is a control or hidden character"},
		{"see @/workspace/notes.md, then", imports("@/workspace/notes.md,")},
		{`@/workspace/my\ notes.md x`, imports("@/workspace/my notes.md")},
		{"@/workspace/" + strings.Repeat("a", 100), imports("@/workspace/" + strings.Repeat("a", 68))},
		// Claude Code cleans a path before it opens it, and has a home in ~
		{"@./x/../../../../workspace/a.md", imports("@./x/../../../../workspace/a.md")},
		{"@//workspace/./a.md", imports("@//workspace/./a.md")},
		{"@../../../../../workspace/a.md", imports("@../../../../../workspace/a.md")},
		{"@~/../../workspace/a.md", imports("@~/../../workspace/a.md")},
		// a "\ " is a space of the path, so the path goes on after it
		{`@x\ y/../../../../workspace/a.md`, imports("@x y/../../../../workspace/a.md")},
		// Markdown ends this one at the "**", in the workspace
		{"**@/workspace/a.md**/../../etc", imports("@/workspace/a.md**/../../etc")},
		// it takes the comments of a line out of a path, also one that stands in the "\ "
		{"<!-- a -->@/work<!-- b -->space/a<!-- c -->.md", imports("@/workspace/a.md")},
		{`<!-- a -->@x\<!-- b --> y/../../../../workspace/a.md`, imports("@x y/../../../../workspace/a.md")},
		{"<!-->@/work<!-- a -->space/a.md", imports("@/workspace/a.md")},
		// each @ starts a path, also one in a path
		{"me@x@/workspace/a.md", imports("@/workspace/a.md")},
		// a task's working directory is the workspace, and Claude Code has it open too
		{"@/proc/self/cwd/a.md", imports("@/proc/self/cwd/a.md")},
		{"@/dev/fd/10/a.md", imports("@/dev/fd/10/a.md")},
		// a path that leads elsewhere, or only looks like one of these
		{"@/workspace and @/workspace/ and @/workspace/.. are the directory, not a file in it", ""},
		{"@/workspaces/a.md @/workspace-2/a.md @workspace/a.md @../../workspace/a.md", ""},
		{"git@host:/workspace/a.md, /workspace/a.md and `cp a@b /workspace/a.md`", ""},
		{"@/etc/hosts @~/notes.md @/opt/agentbox/exports/mcp.json @/process/a.md @/dev/fd.ts @/dev/fds/a.ts", ""},
		{"@", ""},
	} {
		got := ""
		if err := Check("first\n" + c.line + "\nlast\n"); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%.60q: %q, want %q", c.line, got, c.want)
		}
	}
	if err := Check(""); err != nil {
		t.Errorf("no text: %v", err)
	}
}

// No file is no text. Any other fault is an error that names the file: nothing starts without the text.
func TestRead(t *testing.T) {
	p := File(t.TempDir())
	if s, err := Read(p); s != "" || err != nil {
		t.Fatalf("no file: %q, %v", s, err)
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if s, err := Read(p); s != "" || err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("a directory: %q, %v", s, err)
	}
	os.Remove(p)
	if err := os.WriteFile(p, []byte(" a\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, err := Read(p); s != " a\n\n" || err != nil {
		t.Fatalf("a file: %q, %v", s, err)
	}
	if Path != "/var/lib/agentbox/control/procedural/INSTRUCTIONS.md" || filepath.Base(filepath.Dir(p)) != "procedural" {
		t.Fatalf("paths %s, %s", Path, p)
	}
}
