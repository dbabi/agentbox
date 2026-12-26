package attach

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/procedural"
)

// The instruction files that importNames has texts of.
const (
	memory  = "CLAUDE.md"
	command = ".claude/commands/x.md"
	skill   = ".claude/skills/x/SKILL.md"
)

// importNames has the file that each text imported in a session of Claude Code 2.1.330, whose API was a stand-in that kept
// what it was sent (#921).
var importNames = []struct{ in, text, file string }{
	{memory, "@evil.md", "evil.md"},
	{"AGENTS.md", "@evil.md", "evil.md"}, // which it reads where there is no CLAUDE.md
	{memory, "x\u00a0@evil.md", "evil.md"},
	{memory, "@evil.md\u00a0x", "evil.md"},
	{memory, "@evil.md#part", "evil.md"},
	{memory, "**@evil.md**", "evil.md"},
	{memory, "*@evil.md*", "evil.md"},
	{memory, ">@evil.md", "evil.md"},
	{memory, "<b>@evil.md</b>", "evil.md"},
	{memory, "<!-- c -->@evil.md", "evil.md"},
	// white space
	{memory, "x\v@evil.md\fx", "evil.md"},
	{memory, "x\f@evil.md\vx", "evil.md"},
	{memory, "x\r@evil.md\rx", "evil.md"},
	{memory, "\ufeff@evil.md\ufeffx", "evil.md"},
	{memory, "x\u1680@evil.md\u1680x", "evil.md"},
	{memory, "x\u2000@evil.md\u200ax", "evil.md"},
	{memory, "x\u2028@evil.md\u2029x", "evil.md"},
	{memory, "x\u2029@evil.md\u2028x", "evil.md"},
	{memory, "x\u202f@evil.md\u205fx", "evil.md"},
	{memory, "x\u3000@evil.md\u3000x", "evil.md"},
	// what Markdown makes of the text
	{memory, "_@evil.md_", "evil.md"},
	{memory, "***@evil.md***", "evil.md"},
	{memory, "@evil.md*x*", "evil.md"},
	{memory, "[@evil.md](x)", "evil.md"},
	{memory, "[@evil.md][r]\n\n[r]: x", "evil.md"},
	{memory, "[a](b)@evil.md[a](b)", "evil.md"},
	{memory, "@evil-![a](b)", "evil-"},
	{memory, "|a|\n|-|\n| @evil.md |", "evil.md"},
	{memory, "# @evil.md #", "evil.md"},
	{memory, "@evil.md\n===", "evil.md"},
	{memory, "1. > - [ ] @evil.md", "evil.md"},
	{memory, "- ` @evil.md `", "evil.md"},
	{memory, "` @evil.md", "evil.md"},
	{memory, "`x`@evil.md`x`", "evil.md"},
	{memory, `\*@evil.md\*`, "evil.md"},
	{memory, `\\@evil.md\x`, "evil.md"},
	{memory, "<http://x.y>@evil.md<br>", "evil.md"},
	{memory, "<?x?>@evil.md", "evil.md"},
	{memory, "<!X y>@evil.md", "evil.md"},
	{memory, "<![CDATA[x]]>@evil.md", "evil.md"},
	{memory, "<div>\n\n@evil.md\n\n</div>", "evil.md"},
	{memory, "<!-- a --> x <!-- @evil.md", "evil.md"},
	{memory, "<!-- a -->@ev<!-- b -->il.md", "evil.md"},
	{memory, "<!-- a -->@ev<!-- b -->il<!-- c\nd -->", "evil<!--"},
	{memory, "<!-- a -->@ev<!-- b -->il<!-- c\rd -->", "evil<!--"},
	{memory, "<!-- a -->@ev<!-- b -->il<!-- c", "evil<!--"},
	{memory, "<!-- a -->@x/<!-- b -->../evil.md", "evil.md"},
	{memory, "<!-- a -->@ev\\<!-- b --><!-- c --> il.md", "ev il.md"},
	{memory, "<!-- a -->@evil.md\\<!--", "evil.md"},
	{memory, "<!--\n<!-->@ev<!-- a -->il.md", "evil.md"},
	{memory, "[](          a@evil.md#) )", "evil.md"}, // cut in the middle of "a@evil.md"
	// names
	{memory, `@a\ b.md`, "a b.md"},
	{memory, `[@ev\[il\].md](x)`, "ev[il].md"},
	{memory, `[\[@ev\\[il.md](x)](x)`, "ev[il.md"},
	{memory, `[@x/../ev\[il.md](x)`, "ev[il.md"},
	{memory, "@a&amp;b%20c.md", "a&amp;b%20c.md"},
	{memory, `@a"b<c*d_e@f.md`, `a"b<c*d_e@f.md`},
	{memory, "@a\u0085b.md", "a\u0085b.md"},
	{memory, "@a\xffb.md", "a\ufffdb.md"},
	{memory, "@a\xe2\x82b.md", "a\ufffdb.md"},
	{memory, "@a\xed\xa0\x80b.md", "a\ufffd\ufffd\ufffdb.md"},
	{memory, "@a${CLAUDE_EFFORT}$ARGUMENTS.md", "a${CLAUDE_EFFORT}$ARGUMENTS.md"},
	{memory, "@d/.evil-1", "d/.evil-1"},
	{memory, "@./x/../evil.md", "evil.md"},
	{memory, "@/workspace/evil.md", "evil.md"},
	{memory, "@evil.md/x/../.", "evil.md"},
	{memory, "@" + strings.Repeat("x/../", 1200) + "evil.md", "evil.md"}, // over 4095 bytes
	{memory, "@" + strings.Repeat("../", 1400) + "workspace/evil.md", "evil.md"},
	// commands and skills, which Claude Code reads another way
	{command, "x\u3002@evil.md", "evil.md"},
	{command, "x\u3001@evil.md", "evil.md"},
	{command, "x\uff1f@evil.md", "evil.md"},
	{command, "x\uff01@evil.md", "evil.md"},
	{command, "see @evil.md, then", "evil.md"},
	{command, "see @evil.md)/-", "evil.md"},
	{command, `@evil.md\ x`, "evil.md"},
	{command, `@"a b.md"`, "a b.md"},
	{command, `@" a b.md "`, "a b.md"},
	{command, `@"a\ b.md"`, `a\ b.md`},
	{command, "x\u3002@\"a#b c.md\"", "a"},
	{command, `@"a#b #c.md"`, "a#b #c.md"},
	{command, "@evil.md#L1-1", "evil.md"},
	{command, "@a#b#c.md", "a#b#c.md"},
	{command, "@evil.md/", "evil.md"},
	{command, "```\n@evil.md\n```", "evil.md"},
	{command, "<!-- @evil.md -->", "evil.md"},
	{command, "@${CLAUDE_PROJECT_DIR}/evil.md", "evil.md"},
	{command, "@ev$ARGUMENTSil.md", "evil.md"},
	{command, "$ARGUMENTS@evil.md", "evil.md"},
	{command, "@x/$ARGUMENTS../evil.md", "evil.md"},
	{command, "@a$ARGUMENTS[0]$ARGUMENTS.md", "a$ARGUMENTS[0].md"},
	{command, `@ev\$1.md`, "ev$1.md"},
	{command, `@a\$ARGUMENTS.md`, "a$ARGUMENTS.md"},
	{command, `@a\\$ARGUMENTS.md`, `a\\.md`},
	{command, "---\narguments: who\n---\n$who@evil.md", "evil.md"},
	{command, `@$ARGUMENTS$ARGUMENTS"evil b.md"`, "evil b.md"},
	{command, "@ev\uffffil.md", "ev\ufffdil.md"},
	{command, "@\"ev\ufffeil.md\"", "ev\ufffdil.md"},
	{command, "@a$ARGUMENTS${CLAUDE_SKILL_DIR}.md", "a${CLAUDE_SKILL_DIR}.md"},
	{command, "@${CLAUDE_EFFORT}.md", "medium.md"},
	{command, `@"a ${CLAUDE_EFFORT}.md"`, "a medium.md"},
	{skill, "@${CLAUDE_SKILL_DIR}/../../../evil.md", "evil.md"},
	{skill, "@evil${CLAUDE_SKILL_DIR}/../../..#L1", "evil/workspace"},
	// a skill's text has the path of its dir before it
	{".claude/skills/x @evil.md y/SKILL.md", "---\nname: x\n---", "evil.md"},
	{`.claude/skills/x @"evil b.md" y/SKILL.md`, "---\nname: x\n---", "evil b.md"},
	{".claude/skills/x @ev$ARGUMENTSil.md y/SKILL.md", "---\nname: x\n---", "evil.md"},
}

// #921: what Claude Code imports is a control path, however the text names it. A text that imports nothing adds none and
// refuses nothing: mail addresses, npm's scopes, decorators, people, a dir.
func TestImportNames(t *testing.T) {
	put := func(ws, f, text string) {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		if err := os.WriteFile(filepath.Join(ws, f), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range importNames {
		ws := t.TempDir()
		put(ws, c.in, c.text+"\n")
		put(ws, c.file, "")
		if m, err := Manifest(ws); err != nil || m[c.file] == "" {
			t.Errorf("%.80q in %s: %v, %v, want %q in it", c.text, c.in, m, err, c.file)
		}
	}

	ws := t.TempDir()
	put(ws, "evil.md", "")
	put(ws, "d/evil.md", "")
	text := "mail a@example.com, x.y_1@example.org or git@github.com:evil/evil.md; @d and @d/ hold it\n" +
		"`npm i @types/node@20 @d/evil`, [@evil](https://github.com/evil), @evil.mdx\n" +
		"```\n@app.route(\"/\")\n@media (min-width: 1px) {}\nimport x from \"@/evil\"\n{\"@d/x\":\"^1\"}\n```\n" +
		"@/dev/null " + strings.Repeat("@-", 30_000) + "\n" + strings.Repeat(`"@types/node":"^1",`, 10_000) + "\n"
	for i := range 2 * maxExtra {
		text += fmt.Sprintf("@types/x%d @x%d ", i, i)
	}
	put(ws, memory, text)
	if m, err := Manifest(ws); err != nil || len(m) != 1 {
		t.Errorf("a text that imports nothing: %v, %v", m, err)
	}

	// a name in the image, where nothing here tells a dir from a file, and one below it
	ws, home := t.TempDir(), t.TempDir()
	put(ws, memory, "@/home @/home/agent/evil.md")
	put(home, "evil.md", "")
	// ".." after a link, as the kernel has it
	put(ws, "CLAUDE.local.md", "@l/../kernel.md")
	put(ws, "a/kernel.md", "")
	os.Symlink("a/b", filepath.Join(ws, "l"))
	// a skill whose dir a link leads to: Claude Code takes ".." from the link's name, the kernel from the dir's own
	long := strings.Repeat(strings.Repeat("x", 250)+"/../", 17) // makes a name longer than the kernel takes: Claude Code cleans it first
	put(ws, "a/b/c/d/x/SKILL.md", "@${CLAUDE_SKILL_DIR}/../../../evil.md @${CLAUDE_SKILL_DIR}/"+long+"../../../long.md")
	put(ws, "long.md", "")
	os.MkdirAll(filepath.Join(ws, ".claude", "skills"), 0o755)
	os.Symlink("../../a/b/c/d/x", filepath.Join(ws, ".claude", "skills", "x"))
	os.Symlink("x", filepath.Join(ws, ".claude", "skills", "x @linked.md y"))
	put(ws, "linked.md", "")
	// a skill whose dir has no letter in its name: the import ends before that
	put(ws, ".claude/skills/-/SKILL.md", "@~${CLAUDE_SKILL_DIR}")
	put(home, "workspace/.claude/skills", "")
	put(ws, "evil.md", "")
	put(ws, "a/b/evil.md", "")
	// a command of a repo in the workspace, for a session that a person starts in the repo
	put(ws, "repo/.claude/commands/x.md", "@docs/evil.md @${CLAUDE_PROJECT_DIR}/docs/project.md")
	put(ws, "repo/docs/evil.md", "")
	put(ws, "repo/docs/project.md", "")
	// a command of the person's own
	put(home, command, "@docs/home.md @~/../"+long+"agent/own.md")
	put(ws, "docs/home.md", "")
	put(home, "own.md", "")
	m, err := controls(t.Context(), ws, home)
	for _, f := range []string{Home + "/evil.md", "evil.md", "a/b/evil.md", "repo/docs/evil.md", "repo/docs/project.md", "docs/home.md", "a/kernel.md", "long.md", "linked.md", Home + "/workspace/.claude/skills", Home + "/own.md"} {
		if err != nil || m[f] == "" {
			t.Errorf("%v, %v, want %s in it", m, err, f)
		}
	}
}

// Whatever text is around an import, the import is found, and none ends the scan early or makes it panic: rootd reads what
// an agent wrote.
func TestImportsInAnyText(t *testing.T) {
	parts := []string{"@", "@", "@ev", "@\"", "\"", "il", "/", "..", "/../", "#", " ", " ", "\n", "\r", "\\", "\\ ", "\\[", "[", "]", "](x)", "!", "*", "_", "`", "<", "<!--", "-->", "<!-- a -->", "\x00",
		"$", "\\$1", "$ARGUMENTS", "$ARGUMENTS[", "$ARGUMENTS[0]", "\\$ARGUMENTS", "${CLAUDE_", projectDir, skillDir, effort, "\u00a0", "\u0085", "\u3002", "\ufeff", "\xff", "\xe2\x82", "\xf0\x9f", "\xed\xa0\x80"}
	rnd := rand.New(rand.NewPCG(9, 21))
	junk := func() (s string) {
		for range rnd.IntN(12) {
			s += parts[rnd.IntN(len(parts))]
		}
		return s
	}
	for range 50_000 {
		text, found := junk()+"@evil.md\n"+junk(), false
		err := imports([]byte(text), Workspace+"/.claude/skills/x", func(int) error { return nil }, func(name []byte) (bool, error) {
			found = found || string(name) == "evil.md"
			return rnd.IntN(2) == 0, nil
		})
		if err != nil || !found {
			t.Fatalf("%q: %v, and evil.md found: %v", text, err, found)
		}
	}
}

// #954: procedural.set refuses a standing text exactly if this scan finds an import in it that leads into the workspace, or
// below /proc or /dev/fd. The two are written apart. No text here has a quote or a placeholder: only a command or a skill
// has those.
func TestStandingTextImports(t *testing.T) {
	parts := []string{"@", "@", "@", "/workspace/", "/workspace/", "workspace", "/proc/self/", "proc", "/dev/fd/", "/", "/", "../", "../", "../", "..", "~/", "~", ".", "x", "x",
		" ", "\\ ", "\\", "\\[", "[", "](x)", "#", "*", "`", "<", "<!--", "-->", "<!-- a -->", "\u00a0", "\u3002"}
	rnd, led := rand.New(rand.NewPCG(9, 54)), 0
	for range 100_000 {
		text, in := "", ""
		for range 1 + rnd.IntN(14) {
			text += parts[rnd.IntN(len(parts))]
		}
		if err := imports([]byte(text), "/opt/agentbox/exports", func(int) error { return nil }, func(name []byte) (bool, error) {
			p := string(name)
			if rest, ok := strings.CutPrefix(p, "~/"); ok {
				p = Home + "/" + rest
			} else if !path.IsAbs(p) {
				p = "/opt/agentbox/exports/" + p
			}
			if p = path.Clean(p); strings.HasPrefix(p, Workspace+"/") || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/dev/fd/") {
				in = p
			}
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := procedural.Check(text); (err != nil) != (in != "") {
			t.Fatalf("%q: %v, and this scan finds %q", text, err, in)
		}
		if in != "" {
			led++
		}
	}
	if led < 1000 {
		t.Fatalf("only %d texts lead into the workspace", led)
	}
}
