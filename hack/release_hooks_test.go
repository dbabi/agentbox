package hack

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// unitSection is a systemd unit section header, which every unit and drop-in agentbox writes holds.
var unitSection = regexp.MustCompile(`\[(Unit|Service|Socket|Slice|Timer|Install)\]`)

// TestNoTestHooksInRelease: a box runs a gate's fault injection or stand-in only when the gate sets it on that box
// (#361). So no file the release ships from systemd/, sysusers.d/, tmpfiles.d/ or install/, and no unit or drop-in the
// code generates, names an AGENTBOX_TEST_ variable. And no gate approves without a signature: no hack/ script calls
// agentbox gate register, which rootd's task.start replaced (#23), and every pending approve a script sends carries a
// signature, from a .sig file or a pipe, or is a refusal check that sends none.
func TestNoTestHooksInRelease(t *testing.T) {
	n := 0
	for _, dir := range []string{"../systemd", "../sysusers.d", "../tmpfiles.d", "../install"} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			n++
			if strings.Contains(string(b), "AGENTBOX_TEST_") {
				t.Errorf("%s names an AGENTBOX_TEST_ variable", p)
			}
			return nil
		})
	}
	if n < 30 {
		t.Fatalf("%d release files in systemd/, sysusers.d/, tmpfiles.d/ and install/", n)
	}
	// the generators: a file outside the tests whose strings hold a unit section is one, and none of its strings may
	// name a test variable; a template that holds a section may not name one at all
	gens := 0
	for _, root := range []string{"../internal", "../cmd"} {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "/testdata/") {
				return err
			}
			switch {
			case strings.HasSuffix(p, ".tmpl"):
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if unitSection.Match(b) {
					gens++
					if strings.Contains(string(b), "AGENTBOX_TEST_") {
						t.Errorf("%s writes a unit and names an AGENTBOX_TEST_ variable", p)
					}
				}
			case strings.HasSuffix(p, ".go"):
				f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				var strs []string
				ast.Inspect(f, func(x ast.Node) bool {
					if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
						if s, err := strconv.Unquote(l.Value); err == nil {
							strs = append(strs, s)
						}
					}
					return true
				})
				if all := strings.Join(strs, "\n"); unitSection.MatchString(all) {
					gens++
					if strings.Contains(all, "AGENTBOX_TEST_") {
						t.Errorf("%s writes a unit and names an AGENTBOX_TEST_ variable", p)
					}
				}
			}
			return nil
		})
	}
	if gens < 4 { // internal/sockets, internal/ntfy, internal/rootd/accounts and the seed's firstboot units
		t.Fatalf("%d files write units", gens)
	}
	// the gate scripts' approvals
	sig := regexp.MustCompile(`<\s*"?[^\s"]*sig"?(\s|;|\)|$)`)
	piped := regexp.MustCompile(`\|[^|]*\bpending approve\b`)
	refusal := regexp.MustCompile(`!\s+\S+ pending approve\b.*<\s*/dev/null`)
	raw := regexp.MustCompile(`"op":"pending\.approve"`)
	calls := 0
	filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sh") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			if strings.Contains(l, "gate register") {
				t.Errorf("%s:%d calls agentbox gate register: %s", p, i+1, l)
			}
			if regexp.MustCompile(`"pending approve"\)`).MatchString(l) { // a case pattern, not a call
				continue
			}
			if strings.Contains(l, "pending approve") {
				calls++
				if !sig.MatchString(l) && !piped.MatchString(l) && !refusal.MatchString(l) {
					t.Errorf("%s:%d: a pending approve with no signature: %s", p, i+1, l)
				}
			}
			if u := strings.ReplaceAll(l, `\`, ""); raw.MatchString(u) && !strings.Contains(u, `"sig":`) {
				t.Errorf("%s:%d: a pending.approve line with no sig: %s", p, i+1, l)
			}
		}
		return nil
	})
	if calls < 6 {
		t.Fatalf("%d pending approve calls in hack/", calls)
	}
}

// TestNoMilestone6Shortcuts: milestone 6 leaves no shortcut behind (#361). No comment block that marks a shortcut names
// one of its issues (#22-#26, #303, #133, #143) or weeks 9-10, the plan's name for it.
func TestNoMilestone6Shortcuts(t *testing.T) {
	noShortcuts(t, `#(2[2-6]|303|133|143)\b|\bweeks? (9|10)\b|\b9[-–]10\b`)
}

// TestNoMilestone7Shortcuts: nor does milestone 7 (#759): #27-#32, #110, #116, #122, #126, #132, #144, #164, #173, #287 and
// #573, its number, or weeks 11-12.
func TestNoMilestone7Shortcuts(t *testing.T) {
	noShortcuts(t, `#(2[7-9]|3[0-2]|110|116|122|126|132|144|164|173|287|573)\b|(?i)\b(milestone |m)7\b|\bweeks? 1[12]\b|\b11([-–]| to )12\b`)
}

// TestNoMilestone8Shortcuts: nor does milestone 8 (#967): its issues, its number, weeks 13-14, its gates (PROPOSALS-v5.3.md), or
// "comes with memory". The issues that come after it stay open, #969 to #975, so a shortcut may name them. A wrong pattern would
// find nothing, so a made-up comment for each spelling has to be found too.
func TestNoMilestone8Shortcuts(t *testing.T) {
	const re = `#(3[345]|165|292|453|910|949|95\d|96[0-8]|1013|1014|1031|1048|1053|1056|107[468]|1082|1086|1091)\b|(?i)\b(milestone |m)8\b|\bweeks? 1[34]\b|\b13([-–]| to )14\b|\b(A-G1[678]|B-G([4-9]|1[0-2])|C-G8|D-G11|X-G[345])\b|comes with memory`
	noShortcuts(t, re)
	made := func(file, name string) bool {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, file), []byte("# shortcut: a made-up limit,\n# until "+name+".\nx = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		found, n := shortcuts(t, d, re)
		if n != 1 {
			t.Errorf("%s: %d shortcut: comments", file, n)
		}
		return len(found) == 1
	}
	ours := []string{"milestone 8", "Milestone 8", "M8", "week 13", "Week 14", "weeks 13-14", "13–14", "13 to 14", "it comes with memory",
		"A-G16", "A-G17", "A-G18", "B-G4", "B-G5", "B-G6", "B-G7", "B-G8", "B-G9", "B-G10", "B-G11", "B-G12", "C-G8", "D-G11", "X-G3", "X-G4", "X-G5",
		"#33", "#34", "#35", "#165", "#292", "#453", "#910", "#1013", "#1014", "#1031", "#1048", "#1053", "#1056", "#1074", "#1076", "#1078", "#1082", "#1086", "#1091"}
	for i := 949; i <= 968; i++ {
		ours = append(ours, fmt.Sprint("#", i))
	}
	for _, s := range ours {
		if !made("x.py", s) {
			t.Errorf("a shortcut that names %s isn't found", s)
		}
	}
	for _, f := range []string{"x.go", "x.sh", "x.timer", "x.nft", "Containerfile", "Makefile", "pre-receive"} {
		if !made(f, "#968") {
			t.Errorf("a shortcut in %s isn't found", f)
		}
	}
	for _, s := range []string{"#969", "#970", "#971", "#972", "#973", "#974", "#975", "#330", "#1075", "#9490", "milestone 80", "week 15",
		"A-G15", "A-G19", "B-G3", "B-G13", "C-G7", "C-G9", "D-G1", "D-G12", "X-G2", "X-G6"} {
		if made("x.py", s) {
			t.Errorf("a shortcut that names %s is taken for one of milestone 8", s)
		}
	}
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "x.go"), []byte("const s = \"shortcut: until #968\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if found, n := shortcuts(t, d, re); len(found) > 0 || n > 0 {
		t.Errorf("a string is taken for a comment: %q", found)
	}
}

// noShortcuts fails for each comment block of the repo's code that marks a shortcut and that re matches.
func noShortcuts(t *testing.T, re string) {
	t.Helper()
	found, n := shortcuts(t, "..", re)
	for _, f := range found {
		t.Errorf("a shortcut of a finished milestone: %s", f)
	}
	if n < 10 {
		t.Fatalf("%d shortcut: comments", n)
	}
}

// shortcuts returns each comment block of the code under root that marks a shortcut and that re matches, and how many mark
// one at all.
func shortcuts(t *testing.T, root, re string) (found []string, n int) {
	t.Helper()
	names := regexp.MustCompile(re)
	comment, marks := regexp.MustCompile(`^\s*(//|#|\*|--)\s*`), regexp.MustCompile(`(//|#|\*|--).*shortcut:`)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "docs" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || filepath.Ext(p) == ".md" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(b, 0) >= 0 { // a picture, or a program that somebody built here
			return nil
		}
		lines := strings.Split(string(b), "\n")
		for i := 0; i < len(lines); i++ {
			if !marks.MatchString(lines[i]) {
				continue
			}
			n++
			block := lines[i]
			for j := i + 1; j < len(lines) && comment.MatchString(lines[j]) && !marks.MatchString(lines[j]); j++ {
				block += " " + comment.ReplaceAllString(lines[j], "")
			}
			if names.MatchString(block) {
				found = append(found, fmt.Sprintf("%s:%d: %s", p, i+1, block))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found, n
}
