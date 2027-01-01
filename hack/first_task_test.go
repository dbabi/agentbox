package hack

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// firstTask runs walk.py's check over the four pages that hack/first-task-gate.sh walks, with old replaced by new in one of them.
func firstTask(t *testing.T, page, old, new string) (string, error) {
	t.Helper()
	root := t.TempDir()
	for _, f := range []string{"hack/first-task-gate/walk.py", "docs/wiki/First-Task.md", "docs/wiki/Files.md", "docs/wiki/Getting-Started.md", "docs/wiki/Git-and-GitHub.md"} {
		b, err := os.ReadFile("../" + f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if page != "" && strings.HasSuffix(f, "/"+page) {
			if !strings.Contains(text, old) {
				t.Fatalf("%s has no %q", page, old)
			}
			text = strings.Replace(text, old, new, 1)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("python3", "-I", filepath.Join(root, "hack/first-task-gate/walk.py"), "check").CombinedOutput()
	return string(out), err
}

// TestFirstTaskPage holds docs/wiki/First-Task.md, the sections that it sends its reader to and docs/wiki/Files.md to the walk of hack/first-task-gate.sh (#1131, #1138):
// each command is one that the walk knows, in its order, and the page says where it runs. So a page can't show a command that the gate doesn't run.
// The box says each text of the page's table.
func TestFirstTaskPage(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	if out, err := firstTask(t, "", "", ""); err != nil || strings.Contains(out, "FAIL") {
		t.Errorf("the pages as they are: %v\n%s", err, out)
	}
	const login = "```sh\nssh box\n```\n"
	for _, c := range []struct{ name, page, old, new, fail string }{
		{"another command", "First-Task.md", "agentbox agent add --name claude", "agentbox agent create --name claude", "FAIL First-Task.md has the 17 commands"},
		{"one command less", "First-Task.md", login, "", "FAIL First-Task.md has the 17 commands"},
		{"the last command gone", "First-Task.md", "   ```sh\n   agentbox pending list\n   ```\n", "", "FAIL First-Task.md has the 17 commands"},
		{"one command more", "First-Task.md", "agentbox pending list\n   ```\n", "agentbox pending list\n   ```\n   ```sh\n   agentbox status\n   ```\n", "FAIL First-Task.md has the 17 commands"},
		{"no word on where it runs", "First-Task.md", "also in `agent/claude/notes`. On the box:", "also in `agent/claude/notes`:", "FAIL First-Task.md says of each command where it runs"},
		{"another file in the first task", "First-Task.md", "to /workspace/haiku.txt. Then", "to /workspace/poem.txt. Then", "FAIL First-Task.md asks the agent for what the stand-in does"},
		{"another address in the second", "First-Task.md", "Clone http://127.0.0.1:8082/website to", "Clone http://127.0.0.1:8080/website to", "FAIL First-Task.md asks the agent for what the stand-in does"},
		{"another branch in the second", "First-Task.md", "to the branch agent/claude/notes. Then", "to the branch agent/claude/note. Then", "FAIL First-Task.md asks the agent for what the stand-in does"},
		{"another branch to fetch", "First-Task.md", "add `--branch agent/claude/notes`", "add `--branch agent/claude/note`", "FAIL First-Task.md fetches the branch that it asks the agent for"},
		{"a link to a section that isn't there", "Git-and-GitHub.md", "# Get the work into your clone", "# Get the work", "FAIL First-Task.md links to Git-and-GitHub.md#get-the-work-into-your-clone"},
		{"another command in a section of another page", "Getting-Started.md", "sudo sh -c 'rm /etc/", "sudo rm '/etc/", "FAIL Getting-Started.md#step-9-optional-give-an-agent-a-first-task has the 2 commands"},
		{"another file to write in the task on files", "Files.md", "Write them to /workspace/summary.txt.", "Write them to /workspace/short.txt.", "FAIL Files.md asks the agent for what the stand-in does"},
		{"no link to the page on files", "First-Task.md", "[Files in and out](Files.md)", "Files in and out", "FAIL First-Task.md links to Files.md"},
		{"another command on the page on files", "Files.md", "workspace get --agent claude summary.txt |", "workspace fetch --agent claude summary.txt |", "FAIL Files.md has the 6 commands"},
		{"no word on where a command of it runs", "Files.md", "On your laptop, in the folder that has it:", "Here:", "FAIL Files.md says of each command where it runs"},
		{"no word on the folder of a command of it", "Files.md", "On your laptop, in that folder:", "On your laptop:", "FAIL Files.md says in which folder of the laptop each command runs"},
	} {
		if out, err := firstTask(t, c.page, c.old, c.new); err == nil || !strings.Contains(out, c.fail) {
			t.Errorf("%s: %v, want %q in\n%s", c.name, err, c.fail, out)
		}
	}

	page, err := os.ReadFile("../docs/wiki/First-Task.md")
	if err != nil {
		t.Fatal(err)
	}
	var says string
	for _, f := range []string{"../internal/ops/codes.go", "../internal/rootd/taskimage.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		says += string(b)
	}
	_, table, _ := strings.Cut(string(page), "\n## If it doesn't work\n")
	rows := regexp.MustCompile("(?m)^\\| `([^`]+)` \\|").FindAllStringSubmatch(table, -1)
	if len(rows) != 4 {
		t.Errorf("the page's table has %d texts, want 4", len(rows))
	}
	for _, r := range rows {
		if !strings.Contains(says, r[1]) {
			t.Errorf("no text of the box holds the page's %q", r[1])
		}
	}
}

// TestFirstTaskMatch is how the walk compares what a command prints with what the page says: `...` is anything in its line, and a line of only
// `...` any number of lines, with blanks before it only lines that begin with as many. With samples a number and a commit's first digits
// stand for any other, and other lines may come first.
func TestFirstTaskMatch(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	const page = "...\nimage\n  agents: [\"claude\"]\n  ...\n  state: ready\n..."
	status := func(image, decide string) string {
		return "release\n  booted: 1\nimage\n  agents: [\"claude\"]\n  id: a\n  release: b\n  state: " + image + "\ndecide\n  state: " + decide + "\n"
	}
	const sample = "main of a/b is at 9c27...\nthe whole file, 1482113 bytes. pnd_01... of 2"
	id := strings.Repeat("0f1e", 10)
	cases := []struct {
		want, got string
		same      bool
		samples   bool
	}{
		{page, status("ready", "off"), true, false},
		{page, status("failed", "off"), false, false},
		{page, status("failed", "ready"), false, false},
		{"claude  $... of $10.00", "claude      $0.04 of $10.00\n", true, false},
		{"claude  $... of $10.00", "claude      $0.04 of $10.00\nmore\n", false, false},
		{"claude  $... of $10.00", "claude\n$0.04 of $10.00\n", false, false},
		{"claude  $... of $10.00", "claude      $0.04 of $12.00\n", false, false},
		{"head\n\n...", "head\n\none\ntwo\n", true, false},
		{"head\n\n...", "head\none\n", false, false},
		{"a (b) [c].", "a (b) [c].\n", true, false},
		{"a (b) [c].", "a (b) [c]!\n", false, false},
		{sample, "main of a/b is at " + id + "\nthe whole file, 7 bytes. pnd_01ABC of 31\n", true, true},
		{sample, "main of a/b is at " + id + "\nthe whole file, 7 bytes. pnd_01ABC of 31\n", false, false},
		{sample, "main of a/b is at no id\nthe whole file, 7 bytes. pnd_01ABC of 31\n", false, true},
		{sample, "main of a/b is at " + id + "\nthe whole file, no bytes. pnd_01ABC of 31\n", false, true},
		{sample, "main of a/b is at " + id + "\nthe whole file, 7 bytes. pnd_02ABC of 31\n", false, true},
		{sample, "main of a/c is at " + id + "\nthe whole file, 7 bytes. pnd_01ABC of 31\n", false, true},
		{"the end", "a line before\nthe end\n", true, true},
		{"the end", "a line before\nthe end\n", false, false},
		{"the end", "the end\na line after\n", false, true},
	}
	var in [][3]any
	var want []string
	for _, c := range cases {
		in = append(in, [3]any{c.want, c.got, c.samples})
		want = append(want, map[bool]string{true: "True", false: "False"}[c.same])
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-c", loadWalk+"print(*(walk.matches(*row) for row in json.load(sys.stdin)))")
	cmd.Stdin = strings.NewReader(string(b))
	if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != strings.Join(want, " ") {
		t.Errorf("%v: got %s\nwant %s", err, out, strings.Join(want, " "))
	}
}

const loadWalk = `import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("walk", "first-task-gate/walk.py")
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)
`

// TestFirstTaskRun is how the walk runs a command: on a terminal, with an answer typed at its prompt, and never longer than its limit.
func TestFirstTaskRun(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	const killed = `"\n(killed after 1 s)\n"]`
	for _, c := range []struct{ name, script, begins, ends string }{
		{"its exit status", "test -t 0 && test -t 1 && echo hi; exit 3", `[3, "hi\n"]`, ""},
		{"an answer", "printf 'Type yes: '; read x; echo got $x", `[0, "Type yes: yes\ngot yes\n"]`, ""},
		{"a question that nobody expects", "printf 'Really? '; read x; echo got $x", `[-9, "Really? `, killed[1:]},
		{"a command that hangs", "echo hi; sleep 60", `[-9, "hi\n`, killed[1:]},
		{"output without end", "yes", `[-9, "y\ny\n`, killed[1:]},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		out, err := exec.CommandContext(ctx, "python3", "-I", "-c", loadWalk+`walk.ENV = dict(os.environ)
print(json.dumps(walk.run(["sh", "-c", sys.argv[1]], "/", [("Type [^\n]*:", "yes")], 1)))`, c.script).CombinedOutput()
		cancel()
		if got := strings.TrimSpace(string(out)); err != nil || !strings.HasPrefix(got, c.begins) || !strings.HasSuffix(got, c.ends) {
			t.Errorf("%s: %v, %.200q … %q", c.name, err, got, got[max(0, len(got)-60):])
		}
	}
}
