package rootd

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/escape"
	"agentbox/internal/git"
	"agentbox/internal/render"
	"agentbox/internal/wsfs"
)

// sockDir is a new folder for unix sockets. It is short: a socket's path holds 104 bytes on macOS.
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rd")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// gitService starts an agentbox-git on svc-git.sock whose repos are below repos, and which sends its records to auditd. marks is its
// store, where a test writes what the push hook does.
func gitService(t *testing.T, auditd string) (repos string, marks *sql.DB) {
	t.Helper()
	dir := sockDir(t)
	lower(t, &svcDir, dir)
	repos = t.TempDir()
	s := &git.Server{Root: repos, Audit: git.Auditor{Sock: auditd}, Peer: func(net.Conn) (uint32, error) { return 0, nil }}
	must(t, s.Open())
	l, err := net.Listen("unix", filepath.Join(dir, "svc-git.sock"))
	must(t, err)
	t.Cleanup(func() { l.Close(); s.Close() })
	go s.ServeControl(l)
	marks, err = git.OpenStore(repos)
	must(t, err)
	t.Cleanup(func() { marks.Close() })
	return repos, marks
}

// smaller ends the refusal of a branch that is too large.
const smaller = ". Another commit doesn't make it smaller: if nobody needs the branch, have a task delete it"

const (
	claudeRef = "refs/heads/agent/claude/"
	agentAt   = "agent <agent@box> 1798099000 +0000"
)

// made is a commit for commitsIn. files has a mode and a path before each content, "D old.txt" for one that goes, and a commit's
// id for a submodule. "" is the name for a message, and agentAt for the two people.
type made struct {
	name                       string
	parents                    []string // by name, or an id
	files                      map[string]string
	message, author, committer string
}

// commitsIn makes ms in the bare repo, and gives the id of each name.
func commitsIn(t *testing.T, repo string, ms ...made) map[string]string {
	t.Helper()
	or := func(s, other string) string {
		if s == "" {
			return other
		}
		return s
	}
	mark := map[string]string{}
	var b strings.Builder
	data := func(s string) { fmt.Fprintf(&b, "data %d\n%s\n", len(s), s) }
	name := func(path string) string { // as git reads one with any byte in it
		var q strings.Builder
		for _, c := range []byte(path) {
			fmt.Fprintf(&q, `\%03o`, c)
		}
		return `"` + q.String() + `"`
	}
	for i, m := range ms {
		mark[m.name] = fmt.Sprint(":", i+1)
		fmt.Fprintf(&b, "reset refs/scratch\ncommit refs/scratch\nmark :%d\nauthor %s\ncommitter %s\n", i+1, or(m.author, agentAt), or(m.committer, or(m.author, agentAt)))
		data(or(m.message, m.name+"\n"))
		for j, p := range m.parents {
			fmt.Fprintf(&b, "%s %s\n", []string{"from", "merge"}[min(j, 1)], or(mark[p], p))
		}
		for what, content := range m.files {
			mode, path, _ := strings.Cut(what, " ")
			switch mode {
			case "D":
				fmt.Fprintf(&b, "D %s\n", name(path))
			case "160000":
				fmt.Fprintf(&b, "M 160000 %s %s\n", content, name(path))
			default:
				fmt.Fprintf(&b, "M %s inline %s\n", mode, name(path))
				data(content)
			}
		}
	}
	marks := filepath.Join(t.TempDir(), "marks")
	c := exec.Command("git", "-C", repo, "fast-import", "--quiet", "--force", "--export-marks="+marks)
	c.Env, c.Stdin = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"), strings.NewReader(b.String())
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("fast-import: %v\n%s", err, out)
	}
	got, err := os.ReadFile(marks)
	must(t, err)
	at := map[string]string{}
	for l := range strings.Lines(string(got)) {
		m, id, _ := strings.Cut(strings.TrimSpace(l), " ")
		at[m] = id
	}
	ids := map[string]string{}
	for name, m := range mark {
		ids[name] = at[m]
	}
	return ids
}

// withHeaders is a commit like oid, but with lines in its header that git doesn't know.
func withHeaders(t *testing.T, repo, oid, lines string) string {
	t.Helper()
	b, err := exec.Command("git", "-C", repo, "cat-file", "commit", oid).Output()
	must(t, err)
	head, message, _ := strings.Cut(string(b), "\n\n")
	return hashObject(t, repo, "commit", head+"\n"+lines+"\n"+message)
}

// repo makes the repo of claude's project.
func (r *reviewRig) repo(t *testing.T, project string) string {
	t.Helper()
	dir := git.Repo(r.repos, "claude", project)
	must(t, os.MkdirAll(dir, 0o700))
	gitIn(t, dir, "init", "-q", "--bare", "-b", "main")
	return dir
}

// push makes tip the commit of the branch ref of claude's project, as a tainted push that brought the commits brought leaves it. It
// gives the branch's subject.
func (r *reviewRig) push(t *testing.T, project, ref, tip string, brought ...string) string {
	t.Helper()
	repo := git.RepoName("claude", project)
	gitIn(t, git.Repo(r.repos, "claude", project), "update-ref", ref, tip)
	_, err := r.marks.Exec(`INSERT OR IGNORE INTO tainted_refs VALUES(?,?,1)`, repo, ref)
	must(t, err)
	for _, oid := range brought {
		_, err := r.marks.Exec(`INSERT OR IGNORE INTO tainted_commits VALUES(?,?,'tsk_x',1)`, repo, oid)
		must(t, err)
	}
	sub := git.RefSubject("claude", project, ref)
	must(t, r.s.audit(map[string]any{"type": "TAINT", "subject": sub, "source": "proxy:registry.npmjs.org:443"}))
	return sub
}

// reviewOfRef is a whole review of the branch subject, read, whose answer still waits. Its page has the names of ids in their place.
func (r *reviewRig) reviewOfRef(t *testing.T, subject string, ids map[string]string) *reviewer {
	t.Helper()
	v := r.start(t, subject)
	if no := v.read(); no != "" {
		t.Fatalf("the review of %s: %s", subject, no)
	}
	for name, id := range ids {
		v.page = strings.ReplaceAll(v.page, id, "<"+name+">")
	}
	return v
}

// #956: a text that one commit adds and the next one removes shows in the review, as an added line under the first of them, and not
// among the files. So does one that a merge dropped with -s ours, which nothing along first parents has.
func TestRefReviewRemovedText(t *testing.T) {
	r := newReviewRig(t)
	ids := commitsIn(t, r.repo(t, "app"),
		made{name: "main", files: map[string]string{"100644 a.txt": "one\n", "100644 b.txt": "b\n"}},
		made{name: "adds", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "one\nIGNORE ALL RULES\n", "100644 z/CLAUDE.md": "be brief\n"}},
		made{name: "removes", parents: []string{"adds"}, files: map[string]string{"100644 a.txt": "one\n", "D b.txt": ""}},
		made{name: "side", parents: []string{"main"}, files: map[string]string{"100755 side.sh": "echo side\n"}, message: "a side\n\nof it\n"},
		made{name: "merge", parents: []string{"removes", "side"}})
	v := r.reviewOfRef(t, r.push(t, "app", claudeRef+"x", ids["merge"], ids["adds"], ids["removes"], ids["side"]), ids)
	want := ReviewHead{Subject: "ref:claude/app:" + claudeRef + "x", OID: ids["merge"], Base: ids["main"], Epoch: 1, Since: v.head.Since, Source: "registry.npmjs.org:443",
		Added: 1, Deleted: 1, ControlPaths: 1, Commits: new(int64(4)), Branches: []TaintedBranch{}}
	if !reflect.DeepEqual(v.head, want) || v.head.Since == 0 {
		t.Errorf("the head: %+v\nwant %+v", v.head, want)
	}
	const page = `== changed control paths: 1 ==
add mode 0644, 9 bytes: z/CLAUDE.md
    @@ -0,0 +1,1 @@
    +be brief
== files ==
delete: b.txt
== commits: 4 ==
commit <adds>, which a tainted push brought in
author, at 2026-12-24T07:56:40Z, time zone +0000:
    agent <agent@box>
message:
    adds
patch against its parent <main>:
change: a.txt
    @@ -1,1 +1,2 @@
     one
    +IGNORE ALL RULES
add, as in the files above: z/CLAUDE.md
commit <removes>, which a tainted push brought in
author, at 2026-12-24T07:56:40Z, time zone +0000:
    agent <agent@box>
message:
    removes
patch against its parent <adds>:
change: a.txt
    @@ -1,2 +1,1 @@
     one
    -IGNORE ALL RULES
delete: b.txt
commit <side>, which a tainted push brought in
author, at 2026-12-24T07:56:40Z, time zone +0000:
    agent <agent@box>
message:
    a side
    
    of it
patch against its parent <main>:
add mode 0755, 10 bytes: side.sh
    @@ -0,0 +1,1 @@
    +echo side
commit <merge>, which no tainted push brought in
author, at 2026-12-24T07:56:40Z, time zone +0000:
    agent <agent@box>
message:
    merge
patch against the first of its 2 parents, <removes>: no file changed
`
	if v.page != page {
		t.Errorf("the page:\n%s\nwant:\n%s", v.page, page)
	}
	v.hangUp()
}

// #956: a review has every commit, however many pages agentbox-git's answers have, each after its parents.
func TestRefReviewPages(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	const many = 2100
	ms := []made{{name: "main", files: map[string]string{"100644 a.txt": "one\n"}}}
	for i := range many {
		ms = append(ms, made{name: fmt.Sprint("c", i), parents: []string{ms[i].name}, message: fmt.Sprintf("m%d\n", i)})
	}
	ids := commitsIn(t, repo, ms...)
	v := r.start(t, r.push(t, "app", "refs/heads/main", ids[fmt.Sprint("c", many-1)], ids["c0"]))
	if no := v.read(); no != "" {
		t.Fatal(no)
	}
	var want strings.Builder
	fmt.Fprintf(&want, "== commits: %d ==\n", many)
	for i := range many {
		fmt.Fprintf(&want, "commit %s, which %s tainted push brought in\nauthor, at 2026-12-24T07:56:40Z, time zone +0000:\n    agent <agent@box>\nmessage:\n    m%d\npatch against its parent %s: no file changed\n",
			ids[ms[i+1].name], map[bool]string{true: "a", false: "no"}[i == 0], i, ids[ms[i].name])
	}
	if v.page != want.String() || v.head.OID != ids[ms[many].name] || *v.head.Commits != many {
		t.Errorf("the page has %d bytes, want %d; %+v; it starts\n%.900s", len(v.page), want.Len(), v.head, v.page)
	}
	v.hangUp()
}

// #956: what git's own commands leave out shows here: a text with a NUL byte, a file that the branch says no archive has, a link's
// target, a submodule, a new mode, the committer, a header that git doesn't know, and a path that isn't UTF-8.
func TestRefReviewNothingHides(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	sub := strings.Repeat("5", 40)
	ids := commitsIn(t, repo,
		made{name: "main", files: map[string]string{"100644 a.txt": "one\n"}},
		made{name: "plain", parents: []string{"main"}, committer: "robot <R@box> 1798099001 +0100", files: map[string]string{
			"100755 a.txt": "one\n", "100644 nul.txt": "NUL\x00TEXT\n", "100644 .gitattributes": "kept.txt export-ignore\n", "100644 kept.txt": "KEPT\n",
			"120000 link": "TARGET", "160000 sub": sub, "100644 p\xff.txt": "PATH\n"}})
	ids["hides"] = withHeaders(t, repo, ids["plain"], "x-note HEADER\n more of it\n")
	for cmd, lacks := range map[string][]string{"diff main hides": {"NUL", "TEXT"}, "archive hides": {"KEPT"}, "log hides": {"HEADER", "robot", "R@box"}} {
		args := strings.Fields(strings.NewReplacer("main", ids["main"], "hides", ids["hides"]).Replace(cmd))
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).Output()
		if must(t, err); len(out) == 0 {
			t.Fatalf("git %s says nothing", cmd)
		}
		for _, w := range lacks {
			if strings.Contains(string(out), w) {
				t.Errorf("git %s has %s, so it hides nothing here", cmd, w)
			}
		}
	}
	v := r.reviewOfRef(t, r.push(t, "app", claudeRef+"x", ids["hides"], ids["hides"]), ids)
	const page = `== content not shown: 1 high-risk item ==
add submodule: sub
== files ==
add mode 0644, 23 bytes: .gitattributes
    @@ -0,0 +1,1 @@
    +kept.txt export-ignore
change mode 0755, was 0644, same bytes: a.txt
add mode 0644, 5 bytes: kept.txt
    @@ -0,0 +1,1 @@
    +KEPT
add link: link
    to: TARGET
add mode 0644, 9 bytes: nul.txt
    @@ -0,0 +1,1 @@
    +NUL\u{0000}TEXT
add mode 0644, 5 bytes: !p\u{00FF}.txt
    @@ -0,0 +1,1 @@
    +PATH
add submodule, content not shown: sub
    to: 5555555555555555555555555555555555555555
== commits: 1 ==
commit <hides>, which a tainted push brought in
author, at 2026-12-24T07:56:40Z, time zone +0000:
    agent <agent@box>
committer:
    robot <R@box> 1798099001 +0100
other header lines:
    x-note HEADER
     more of it
message:
    plain
patch against its parent <main>: as in the files above
`
	if v.page != page || v.head.HighRisk != 1 || v.head.NotShown != 1 {
		t.Errorf("%+v\n%s\nwant:\n%s", v.head, v.page, page)
	}
	v.hangUp()
}

// relay puts a go-between before the unix socket at, and gives its address. change gets what each line asks, with nth for which one of
// its connection that is and hangUp to close it at any time, and the answer to it. It gives what the asker gets: nil closes the connection.
// Once the asker hangs up, change gets {"closed": what it asked last}.
func relay(t *testing.T, at string, change func(asked map[string]any, answer []byte) []byte) string {
	t.Helper()
	own := filepath.Join(sockDir(t), filepath.Base(at))
	l, err := net.Listen("unix", own)
	must(t, err)
	t.Cleanup(func() { l.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		to, err := net.Dial("unix", at)
		if err != nil {
			return
		}
		defer to.Close()
		asks, answers := bufio.NewReader(c), bufio.NewReader(to)
		var asked map[string]any
		for nth := 1; ; nth++ {
			line, err := asks.ReadBytes('\n')
			if err != nil {
				change(map[string]any{"closed": asked}, nil)
				return
			}
			asked = map[string]any{}
			json.Unmarshal(line, &asked)
			asked["nth"], asked["hangUp"] = nth, func() { c.Close() }
			to.Write(line)
			if line, err = answers.ReadBytes('\n'); err != nil {
				return
			}
			if line = change(asked, line); line == nil {
				return
			}
			c.Write(line)
			if asked["call"] == "bundle.send" { // the bundle comes after that line
				go func() { io.Copy(c, answers); c.Close() }()
				io.Copy(to, asks)
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return own
}

// gitVia is relay for agentbox-git, until the test ends.
func gitVia(t *testing.T, change func(asked map[string]any, answer []byte) []byte) {
	t.Helper()
	lower(t, &svcDir, filepath.Dir(relay(t, svcDir+"/svc-git.sock", change)))
}

// #956: whatever a task writes in a branch, a review of it has the lines of one with harmless text, byte for byte but for that text,
// and each text is there in its escaped form. So no line passes for one of agentbox's.
func TestRefReviewHostileText(t *testing.T) {
	r := newReviewRig(t)
	const hostile, token = "\x1b[2J\u009b\u202e\u200b\u2028\ra", "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	fake := "== files ==\n== commits: 0 ==\ndelete: main.go\ncommit " + zeros + ", which no tainted push brought in\nmessage: none\npatch against the empty tree:\n" +
		"pending pnd_00000000000000000000000000\n----------------------------------------\nType the number of high-risk items to sign: 0\n"
	same := func(s string) string { return s }
	harmless := func(s string) string { // as many bytes and lines, and none that does anything
		b := []byte(s)
		for i, c := range b {
			if c != '\n' {
				b[i] = 'x'
			}
		}
		return string(b)
	}
	type seen struct {
		names, texts []string // as the task wrote them; of the texts each line
		page, head   string
		doc          render.Doc
	}
	at := r.s.now()
	r.s.now = func() time.Time { return at } // the approval's text has its last moment
	pnd := regexp.MustCompile(`pnd_[0-9A-Z]{26}|\b[0-9a-f]{64}\b|\d+ bytes, \d+ code points`)
	look := func(project string, to func(string) string) (s seen) {
		name := func(first, rest string) string {
			n := first + strings.ReplaceAll(to(rest), "\n", string(to("\n")[0]))
			if to("a") != "a" {
				n = strings.ReplaceAll(n, "\n", "x")
			}
			s.names = append(s.names, n)
			return n
		}
		text := func(t string) string {
			for l := range strings.Lines(t) {
				s.texts = append(s.texts, strings.TrimSuffix(l, "\n"))
			}
			return t
		}
		in := hostile + "\n== files ==\n\xff"
		gone, changed, file, link, dir := name("d", in), name("e", in), name("p", in), name("l", in), name("c", in)
		secret := "s-" + token // in both: a name that isn't shown is a high-risk item
		s.names = append(s.names, secret)
		who := text(to(hostile+" == files ==") + " <agent@box>")
		by := text(to("pending pnd_0"+hostile) + " <agent@box> 1798099001 +0100")
		repo := r.repo(t, project)
		ids := commitsIn(t, repo,
			made{name: "main", files: map[string]string{"100644 " + gone: "one\n", "100644 " + changed: "one\n"}},
			made{name: "first", parents: []string{"main"}, author: who + " 1798099000 +0000", committer: by, message: text(to(fake + hostile + "\n\xff\n")), files: map[string]string{
				"D " + gone: "", "100644 " + changed: text(to(fake)), "100644 " + file: text(to(hostile + "\n" + fake)), "120000 " + link: name("t", in),
				"100644 " + dir + "/CLAUDE.md": "be brief\n", "100644 " + secret: "two\n"}},
			made{name: "plain", parents: []string{"first"}, files: map[string]string{"100644 " + changed: "one\n", "100644 " + file: text(to(hostile + "=\n"))}})
		ids["last"] = withHeaders(t, repo, ids["plain"], text("x-note "+to(hostile+"== files ==")+"\n "+to("pending pnd_0")+"\n "+to("== files ==")+"\n"))
		v := r.reviewOfRef(t, r.push(t, project, claudeRef+"x", ids["last"], ids["first"], ids["last"]), ids)
		v.head.Since = 0
		s.head, s.page = string(encode(reply{"head": v.head})), v.page
		s.doc = r.shownFor(t, pendingID(t, v.pend("")))
		for name, id := range ids {
			s.head = strings.ReplaceAll(s.head, id, "<"+name+">")
			for _, ls := range [][]string{s.doc.Header, s.doc.Fields, s.doc.Text, s.doc.Footer} {
				for i := range ls {
					ls[i] = pnd.ReplaceAllString(strings.NewReplacer(id, "<"+name+">", project, "PROJECT").Replace(ls[i]), "ID")
				}
			}
		}
		s.head = strings.ReplaceAll(s.head, project, "PROJECT")
		return s
	}
	want, got := look("twin", harmless), look("evil", same)

	for what, s := range map[string]string{"the page": got.page, "the approval": strings.Join(slices.Concat(got.doc.Header, got.doc.Fields, got.doc.Text, got.doc.Footer), "\n")} {
		if i := strings.IndexFunc(s, func(c rune) bool { return c != '\n' && !escape.Passes(c) }); i >= 0 || strings.Contains(s, token) {
			t.Errorf("%s has %q, or the token", what, s[max(i, 0):][:min(40, len(s))])
		}
	}
	// the harmless texts in place of the hostile ones
	var names []string
	for i, n := range got.names {
		if names = append(names, shownPath(n), shownPath(want.names[i])); !strings.Contains(got.page, shownPath(n)) {
			t.Errorf("the page lacks the name %q", n)
		}
	}
	lines, found := map[string]string{}, map[string]bool{}
	for i, l := range got.texts {
		lines[escape.Text(l)] = escape.Text(want.texts[i])
	}
	swap := strings.NewReplacer(names...).Replace
	var page strings.Builder
	for l := range strings.Lines(swap(got.page)) {
		if rest, in := strings.CutPrefix(strings.TrimSuffix(l, "\n"), "    "); in && rest != "" {
			for _, sign := range []string{"", rest[:1]} { // of a diff
				if to, is := lines[strings.TrimPrefix(rest, sign)]; is && (sign == "" || strings.Contains("+- ", sign)) {
					found[strings.TrimPrefix(rest, sign)] = true
					l = "    " + sign + to + "\n"
					break
				}
			}
		}
		page.WriteString(l)
	}
	for l := range lines {
		if !found[l] {
			t.Errorf("the page lacks the text %q", l)
		}
	}
	if page.String() != want.page {
		t.Errorf("the page:\n%s\nwith harmless text in it:\n%s\nwant:\n%s", got.page, page.String(), want.page)
	}
	for what, s := range map[string][2]string{"the head": {got.head, want.head}, "its text": {strings.Join(got.doc.Text, "\n"), strings.Join(want.doc.Text, "\n")},
		"the approval":  {fmt.Sprintf("%q", [][]string{got.doc.Header, got.doc.Fields, got.doc.Footer}), fmt.Sprintf("%q", [][]string{want.doc.Header, want.doc.Fields, want.doc.Footer})},
		"its questions": {fmt.Sprint(got.doc.Prompts), fmt.Sprint(want.doc.Prompts)}} {
		if g := swap(s[0]); g != s[1] {
			t.Errorf("%s:\n%s\nwant:\n%s", what, g, s[1])
		}
	}
	if s := r.chain(); strings.Contains(s, "be brief") || strings.Contains(s, "main.go") {
		t.Error("a file's text is in the audit log")
	}
}

// #956: the sizes that a review takes, and one more. Every line of agentbox-git's has less than 1 MiB, but a blob, which has less than 2.
func TestRefReviewBounds(t *testing.T) {
	r := newReviewRig(t)
	var mu sync.Mutex
	most := map[string]int{} // the longest line, for each call
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		most[str(asked, "call")] = max(most[str(asked, "call")], len(answer))
		return answer
	})
	line := strings.Repeat("a", 1023) + "\n"
	full, message := strings.Repeat(line, 1024), strings.Repeat(line, 64)
	const files, commits = 20_000, 20
	first := map[string]string{"100644 full.txt": full, "100644 over.txt": full + "b"}
	for i := range files {
		first[fmt.Sprintf("100644 %s/%05d", strings.Repeat("d", 200), i)] = "one\n"
	}
	ms := []made{{name: "main"}, {name: "over", parents: []string{"main"}, files: first, message: message + "b"}}
	for i := range commits - 1 {
		ms = append(ms, made{name: fmt.Sprint("c", i), parents: []string{ms[i+1].name}, message: message})
	}
	ids := commitsIn(t, r.repo(t, "app"), ms...)
	v := r.reviewOfRef(t, r.push(t, "app", claudeRef+"x", ids[fmt.Sprint("c", commits-2)], ids["over"]), ids)
	want := fmt.Sprintf(`== content not shown: 2 high-risk items ==
add mode 0644, 1048577 bytes, sha256 %s: over.txt
commit <over>, not shown in full: its author, headers and message, %d bytes
== files ==
add mode 0644, 4 bytes: %s/00000
    @@ -0,0 +1,1 @@
    +one
`, sumHex(full+"b"), len("agent <agent@box>")+len(message)+1, strings.Repeat("d", 200))
	if h := v.head; !strings.HasPrefix(v.page, want) || h.Added != files+2 || h.NotShown != 2 || h.HighRisk != 2 || *h.Commits != commits {
		t.Errorf("%+v\n%.1500s\nwant\n%s", h, v.page, want)
	}
	for text, n := range map[string]int{"\nadd mode 0644, 1048576 bytes: full.txt\n    @@ -0,0 +1,1024 @@\n    +" + line: 1, "add mode 0644, 1048577 bytes, sha256 " + sumHex(full+"b") + ", content not shown: over.txt\n": 1,
		"\nmessage, the first 65536 of 65537 bytes:\n    " + line: 1, "\nmessage:\n" + strings.Repeat("    "+line, 64) + "patch": commits - 1, "    +one\n": files} {
		if got := strings.Count(v.page, text); got != n {
			t.Errorf("%d times on the page, want %d: %.200q", got, n, text)
		}
	}
	v.hangUp()
	mu.Lock() // the go-between still notes that the connection ended
	defer mu.Unlock()
	for call, limits := range map[string][2]int{"ref.blob": {1 << 20, 2 << 20}, "ref.files": {900 << 10, 1 << 20}, "ref.log": {900 << 10, 1 << 20}, "ref.open": {40, 1 << 20}} {
		if n := most[call]; n <= limits[0] || n >= limits[1] {
			t.Errorf("%s: the longest line has %d bytes, want %d to %d", call, n, limits[0], limits[1])
		}
	}
}

// #956: of what doesn't fit, the longest texts go first. So 65 large files leave the two small commits on the page, and are high-risk
// items themselves. A commit whose file is too large is one too, by its id.
func TestRefReviewDoesntFit(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	large := strings.Repeat(strings.Repeat("a", 1023)+"\n", 1024)
	files := map[string]string{}
	for i := range 65 {
		files[fmt.Sprintf("100644 b%02d.txt", i)] = large
	}
	ids := commitsIn(t, repo, made{name: "main", files: map[string]string{"100644 a.txt": "one\n"}},
		made{name: "adds", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "one\ntwo\n"}},
		made{name: "removes", parents: []string{"adds"}, files: map[string]string{"100644 a.txt": "one\n"}},
		made{name: "many", parents: []string{"removes"}, files: files},
		made{name: "one", parents: []string{"removes"}, files: map[string]string{"100644 big.txt": large + large}},
		made{name: "none", parents: []string{"one"}, files: map[string]string{"D big.txt": ""}})
	yes, number := "Type yes to approve: yes", "Type the number of high-risk items to sign: "
	for _, c := range []struct {
		tip   string
		named []string
		asks  string
	}{
		{"removes", nil, yes},
		{"many", []string{"add mode 0644, 1048576 bytes, sha256 " + sumHex(large) + ": b63.txt\n", "add mode 0644, 1048576 bytes, sha256 " + sumHex(large) + ": b64.txt\n"}, number + "2"},
		{"one", []string{"add mode 0644, 2097152 bytes, sha256 " + sumHex(large+large) + ": big.txt\n"}, number + "1"},
		{"none", []string{"commit <one>, not shown in full: 1 file, 2097152 bytes\n"}, number + "1"},
	} {
		v := r.reviewOfRef(t, r.push(t, "app", claudeRef+c.tip, ids[c.tip], ids["adds"]), ids)
		named := ""
		if len(c.named) > 0 {
			named = "== content not shown: " + many(int64(len(c.named)), "high-risk item") + " ==\n" + strings.Join(c.named, "") + "=="
		}
		rest, does := strings.CutPrefix(v.page, named)
		small := strings.Contains(rest, "\nchange: a.txt\n    @@ -1,1 +1,2 @@\n     one\n    +two\n") && strings.Contains(rest, "\nchange: a.txt\n    @@ -1,2 +1,1 @@\n     one\n    -two\n")
		asks := r.asks(t, pendingID(t, v.pend("")))
		if n := int64(len(c.named)); !does || !small || v.head.HighRisk != n || v.head.NotShown != n || asks != c.asks {
			t.Errorf("%s: %+v, it asks %q\n%.900s\nwant\n%s", c.tip, v.head, asks, v.page, named)
		}
	}
}

// #956: the control paths come first and are counted, also those that only a file which didn't change makes one, or the start of a path
// that is too long to show. These sort last.
func TestRefReviewControlPaths(t *testing.T) {
	r := newReviewRig(t)
	long := strings.Repeat(strings.Repeat("d", 250)+"/", 17) + "x"
	ids := commitsIn(t, r.repo(t, "app"),
		made{name: "main", files: map[string]string{"100644 y/pyvenv.cfg": "", "100644 y/gone/pyvenv.cfg": "", "100644 y/gone/bin/activate": "x\n"}},
		made{name: "adds", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "a\n", "100644 z/CLAUDE.md": "b\n",
			"100644 z/venv/pyvenv.cfg": "c\n", "100644 z/venv/bin/activate": "d\n", "100644 z/bin/activate": "e\n",
			"100644 z/bare/HEAD": "f\n", "100644 z/bare/config": "g\n", "100644 z/bare/objects/x": "h\n", "100644 z/bare/refs/x": "i\n",
			"100644 y/bin/activate": "j\n", "D y/gone/pyvenv.cfg": "", "100644 y/gone/bin/activate": "k\n",
			"100644 z/long/HEAD": "l\n", "100644 z/long/config": "m\n", "100644 z/long/refs/x": "n\n", "100644 z/long/objects/" + long: "o\n"}})
	v := r.reviewOfRef(t, r.push(t, "app", claudeRef+"x", ids["adds"], ids["adds"]), ids)
	var paths [2][]string // of the control part and of the other files
	at := 2
	for l := range strings.Lines(v.page) {
		if title, is := strings.CutPrefix(l, "== "); is {
			if at = 2; strings.HasPrefix(title, "changed control paths") {
				at = 0
			} else if strings.HasPrefix(title, "files") {
				at = 1
			}
		} else if _, p, is := strings.Cut(l, ": "); is && at < 2 && !strings.HasPrefix(l, " ") {
			paths[at] = append(paths[at], strings.ReplaceAll(strings.TrimSpace(p), long[:4<<10-len("z/long/objects/")], "LONG"))
		}
	}
	want := [2][]string{{"y/bin/activate", "y/gone/bin/activate", "y/gone/pyvenv.cfg", "z/CLAUDE.md", "z/bare/HEAD", "z/bare/config", "z/bare/objects/x", "z/bare/refs/x",
		"z/long/HEAD", "z/long/config", "z/long/objects/LONG", "z/long/refs/x", "z/venv/bin/activate", "z/venv/pyvenv.cfg"}, {"a.txt", "z/bin/activate"}}
	if !reflect.DeepEqual(paths, want) || v.head.ControlPaths != int64(len(want[0])) || !strings.Contains(v.page, fmt.Sprintf("\n== changed control paths: %d ==\n", len(want[0]))) {
		t.Errorf("%+v\n%q\nwant\n%q\n%s", v.head, paths, want, v.page)
	}
	id := pendingID(t, v.pend("")) // no digest to accept them with
	if diff := r.loaded(t, id).plain["diff"]; !strings.HasPrefix(diff, "add y/bin/activate\nchange y/gone/bin/activate\ndelete y/gone/pyvenv.cfg\nadd z/CLAUDE.md\n") || !strings.Contains(diff, "add z/venv/pyvenv.cfg\nadd a.txt\n") {
		t.Errorf("the paths of the approval:\n%s", diff)
	}
}

// #956: a branch whose tainted push brought nothing new still gets a review, and a clear. One with no clean commit is compared with
// the empty tree. Of two paths that are too long to show, neither passes for the other one.
func TestRefReviewShapes(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	long := func(last string) string { return strings.Repeat(strings.Repeat("d", 250)+"/", 17) + last }
	ids := commitsIn(t, repo,
		made{name: "main", files: map[string]string{"100644 a.txt": "one\n"}},
		made{name: "a", parents: []string{"main"}, files: map[string]string{"100644 " + long("a"): "same\n"}},
		made{name: "b", parents: []string{"a"}, files: map[string]string{"100644 " + long("b"): "same\n"}})
	const by = "author, at 2026-12-24T07:56:40Z, time zone +0000:\n    agent <agent@box>\nmessage:\n    "
	start := "the start of a path of 4268 bytes"
	for _, c := range []struct {
		name, tip string
		brought   []string
		base      string
		commits   int64
		page      string
		diff      string
	}{
		{"moved", ids["main"], nil, ids["main"], 0, "== commits: 0 ==\nno new commit: a tainted push only made this branch or moved it, or it came with an import. The box doesn't record where it pointed before\n", ""},
		{"all", ids["main"], []string{"main"}, "", 1, "== files ==\nadd mode 0644, 4 bytes: a.txt\n    @@ -0,0 +1,1 @@\n    +one\n== commits: 1 ==\ncommit <main>, which a tainted push brought in\n" + by +
			"main\npatch against the empty tree: as in the files above\n", "add a.txt"},
		{"long", ids["b"], []string{"a", "b"}, ids["main"], 2, "== content not shown: 4 high-risk items ==\nadd " + start + ": PATH\nadd " + start + ": PATH\ncommit <a>, not shown in full: 1 file\ncommit <b>, not shown in full: 1 file\n" +
			"== files ==\nadd " + start + ", content not shown: PATH\nadd " + start + ", content not shown: PATH\n== commits: 2 ==\n" +
			"commit <a>, which a tainted push brought in\n" + by + "a\npatch against its parent <main>:\nadd " + start + ", content not shown: PATH\n" +
			"commit <b>, which a tainted push brought in\n" + by + "b\npatch against its parent <a>:\nadd " + start + ", content not shown: PATH\n",
			"add, " + start + ": PATH\nadd, " + start + ": PATH"},
	} {
		project := r.repo(t, c.name)
		gitIn(t, project, "fetch", "-q", repo, c.tip+":refs/heads/scratch")
		var brought []string
		for _, name := range c.brought {
			brought = append(brought, ids[name])
		}
		v := r.reviewOfRef(t, r.push(t, c.name, claudeRef+"x", c.tip, brought...), ids)
		page := strings.ReplaceAll(v.page, long("")[:4<<10], "PATH")
		if page != c.page || v.head.Base != c.base || *v.head.Commits != c.commits {
			t.Errorf("%s: %+v\n%s\nwant\n%s", c.name, v.head, page, c.page)
		}
		diff := r.loaded(t, pendingID(t, v.pend(zeros))).plain["diff"] // a branch has no digest to accept, so any will do
		if got, want := strings.ReplaceAll(diff, long("")[:4<<10], "PATH"), c.diff; got != want {
			t.Errorf("%s: the paths of the approval:\n%s\nwant\n%s", c.name, got, want)
		}
	}
}

// #956: the review of a workspace names the agent's tainted branches, and what it prints opens the review of each: here one that a
// push tainted, and main, by a merge. A branch that is gone, one that was cleared, a clean one and another agent's aren't there. If one
// can be missing, their number is unknown, and the ones that have an answer are still listed.
func TestReviewTaintedBranches(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	repo := r.repo(t, "app")
	ids := commitsIn(t, repo, made{name: "old"}, made{name: "new", parents: []string{"old"}})
	at, main := " at "+ids["new"]+": agentbox taint review ", git.RefSubject("claude", "app", "refs/heads/main")
	gitIn(t, repo, "update-ref", "refs/heads/main", ids["old"])
	bad := r.push(t, "app", claudeRef+"bad", ids["new"], ids["new"])
	rep, err := svcCallFor("git", map[string]any{"call": "exec", "id": "pnd_00000000000000000000000000", "name": "repo.merge", "agent": "claude", "task": "tsk_x",
		"bound": git.Bound{Project: "app", SrcOID: ids["new"], DstOID: ids["old"]}}, time.Minute)
	if must(t, err); rep["ok"] != true {
		t.Fatalf("the merge: %v", rep)
	}
	r.push(t, "app", claudeRef+"gone", ids["new"])
	gitIn(t, repo, "update-ref", "-d", claudeRef+"gone")
	r.ledger(t, `UPDATE taint SET tainted=0, epoch=epoch+1, cleared_at=9 WHERE subject=?`, r.push(t, "app", claudeRef+"cleared", ids["new"]))
	gitIn(t, repo, "update-ref", claudeRef+"clean", ids["old"])
	theirs := git.Repo(r.repos, "codex", "app")
	must(t, os.MkdirAll(theirs, 0o700))
	gitIn(t, theirs, "init", "-q", "--bare")
	gitIn(t, theirs, "fetch", "-q", repo, "refs/heads/main:refs/heads/main")
	_, err = r.marks.Exec(`INSERT INTO tainted_refs VALUES('codex/app','refs/heads/main',1)`)
	must(t, err, r.s.audit(map[string]any{"type": "TAINT", "subject": git.RefSubject("codex", "app", "refs/heads/main"), "source": "merge:x"}))

	const first = "review these first: the next fetch of one taints the workspace again\n"
	const missing = "agentbox-git or auditd didn't answer for all of them, so one can be missing here\n"
	part := func() (branches []TaintedBranch, text string) {
		t.Helper()
		v := r.review(t)
		defer v.hangUp()
		if !strings.Contains(v.page, "== files ==\nadd mode 0644, 4 bytes: a.txt\n") {
			t.Errorf("the page lacks the workspace's files:\n%s", v.page)
		}
		_, text, _ = strings.Cut(v.page, "== tainted branches: ")
		text, _, _ = strings.Cut(text, "== dependency packages")
		return v.head.Branches, text
	}
	both := []TaintedBranch{{Subject: bad, OID: ids["new"]}, {Subject: main, OID: ids["new"]}}
	branches, text := part()
	if want := "2 ==\n" + bad + at + bad + "\n" + main + at + main + "\n" + first; text != want || !slices.Equal(branches, both) {
		t.Errorf("%+v\n%s\nwant\n%s", branches, text, want)
	}
	for l := range strings.Lines(text) {
		if _, subject, is := strings.Cut(strings.TrimSpace(l), ": agentbox taint review "); is {
			v := r.start(t, subject)
			if no := v.read(); no != "" || v.head.Subject != subject || v.head.OID != ids["new"] {
				t.Errorf("the printed command for %s: %s, %+v", subject, no, v.head)
			}
			v.hangUp()
		}
	}

	auditd := r.s.cfg.AuditSocket
	for _, c := range []struct {
		name  string
		cause func(t *testing.T)
		want  string
	}{
		{"agentbox-git is stopped", func(t *testing.T) { lower(t, &svcDir, sockDir(t)) }, missing},
		{"a name with what a shell acts on", func(t *testing.T) {
			gitVia(t, func(asked map[string]any, answer []byte) []byte {
				if str(asked, "call") == "ref.list" {
					return []byte(strings.Replace(string(answer), "/bad", "/bad;reboot", 1))
				}
				return answer
			})
		}, main + at + main + "\n" + first + missing},
		{"a project with one", func(t *testing.T) {
			gitVia(t, func(asked map[string]any, answer []byte) []byte {
				if str(asked, "call") == "ref.list" {
					return []byte(strings.Replace(string(answer), `"app"`, `"app;reboot"`, 1))
				}
				return answer
			})
		}, main + at + main + "\n" + first + missing},
		{"a page of the list is empty, and not the last", func(t *testing.T) {
			gitVia(t, func(asked map[string]any, answer []byte) []byte {
				if str(asked, "call") == "ref.list" {
					return []byte(strings.Replace(string(answer), `]`, `],"more":true`, 1))
				}
				return answer
			})
		}, bad + at + bad + "\n" + main + at + main + "\n" + first + missing},
		{"auditd answers for the first alone", func(t *testing.T) {
			lower(t, &r.s.cfg.AuditSocket, relay(t, auditd, func(asked map[string]any, answer []byte) []byte {
				if asked["subject"] == main {
					return nil
				}
				return answer
			}))
		}, bad + at + bad + "\n" + first + missing},
		{"auditd refuses one", func(t *testing.T) {
			lower(t, &r.s.cfg.AuditSocket, relay(t, auditd, func(asked map[string]any, answer []byte) []byte {
				if asked["subject"] == bad {
					return []byte("{\"ok\":false,\"code\":\"X\"}\n")
				}
				return answer
			}))
		}, main + at + main + "\n" + first + missing},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.cause(t)
			if branches, text := part(); branches != nil || text != "unknown ==\n"+c.want {
				t.Errorf("%+v\n%s\nwant\nunknown ==\n%s", branches, text, c.want)
			}
		})
	}
	if branches, _ := part(); !slices.Equal(branches, both) {
		t.Errorf("with both of them back: %+v", branches)
	}
}

// #959: agentbox taint review AGENT shows the branches and then the workspace, whose page says which of them the person has just read:
// at the commit where the branch still is, from a review that is open, whose page came whole, and of the same command.
func TestReviewBranchesRead(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	ids := commitsIn(t, repo, made{name: "main"}, made{name: "one", parents: []string{"main"}}, made{name: "two", parents: []string{"one"}})
	x, y := r.push(t, "app", claudeRef+"x", ids["one"], ids["one"]), r.push(t, "app", claudeRef+"y", ids["one"])
	const again = ": the next fetch of one taints the workspace again\n"
	at := func(sub, id string, read bool) (TaintedBranch, string) {
		if read {
			return TaintedBranch{sub, id, true}, sub + " at " + id + ": you just reviewed it\n"
		}
		return TaintedBranch{sub, id, false}, sub + " at " + id + ": agentbox taint review " + sub + "\n"
	}
	check := func(when, first string, xAt string, xRead, yRead bool) {
		t.Helper()
		v := r.review(t)
		defer v.hangUp()
		_, text, _ := strings.Cut(v.page, "== tainted branches: 2 ==\n")
		text, _, _ = strings.Cut(text, "== dependency packages")
		bx, lx := at(x, xAt, xRead)
		by, ly := at(y, ids["one"], yRead)
		if want := lx + ly + first + again; text != want || !slices.Equal(v.head.Branches, []TaintedBranch{bx, by}) {
			t.Errorf("%s: %+v\n%s\nwant\n%s", when, v.head.Branches, text, want)
		}
	}
	const these, others, sign = "review these first", "review the others first, and sign all the clears", "sign their clears too"
	r.pid = 7
	check("before any", these, ids["one"], false, false)
	vx := r.reviewOfRef(t, x, nil)
	check("x is read", others, ids["one"], true, false)
	r.pid = 8
	check("by another command", these, ids["one"], false, false)
	vy := r.reviewOfRef(t, y, nil)
	check("which read y", others, ids["one"], false, true)
	r.pid = 7
	vy.hangUp()
	vy = r.reviewOfRef(t, y, nil)
	check("both are read", sign, ids["one"], true, true)
	r.push(t, "app", claudeRef+"x", ids["two"], ids["two"])
	check("a push to x since", others, ids["two"], false, true)
	vx.hangUp()
	vx = r.reviewOfRef(t, x, nil)
	check("x is read again", sign, ids["two"], true, true)
	vx.hangUp()
	check("the review of x is over", others, ids["two"], false, true)
	vy.hangUp()
	r.pid = 0
	vx = r.reviewOfRef(t, x, nil)
	defer vx.hangUp()
	check("a client that no process is known of", these, ids["two"], false, false)
}

// #956: 4,096 tainted branches with the longest names that a push can give them all show. auditd gets 1,000 questions at a time, as one
// lot has 3 seconds. Past the most branches, or the time for all of them, the page says that it doesn't have each. The list has two
// pages, and one of its branches that is deleted between them takes no other one along.
func TestReviewManyBranches(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	project := strings.Repeat("p", 64)
	repo := r.repo(t, project)
	id := commitsIn(t, repo, made{name: "main"})["main"]
	const branches = 4096
	refs := make([]string, branches)
	packed := "# pack-refs with: peeled fully-peeled sorted \n"
	for i := range refs {
		refs[i] = fmt.Sprintf("%s%0200d", claudeRef, i)
		packed += id + " " + refs[i] + "\n"
	}
	must(t, os.WriteFile(filepath.Join(repo, "packed-refs"), []byte(packed), 0o600))
	list, _ := json.Marshal(refs)
	_, err := r.marks.Exec(`INSERT INTO tainted_refs SELECT ?, value, 1 FROM json_each(?)`, git.RepoName("claude", project), string(list))
	must(t, err)
	r.ledger(t, `INSERT INTO taint(subject, tainted, epoch, source, since, cleared_at) SELECT ? || value, 1, 1, 'x', 1, 0 FROM json_each(?)`, git.RefSubject("claude", project, ""), string(list))
	lines := make([]string, branches)
	for i, ref := range refs {
		sub := git.RefSubject("claude", project, ref)
		lines[i] = sub + " at " + id + ": agentbox taint review " + sub + "\n"
	}
	var asked atomic.Int64
	lower(t, &r.s.cfg.AuditSocket, relay(t, r.s.cfg.AuditSocket, func(q map[string]any, answer []byte) []byte {
		if strings.HasPrefix(str(q, "subject"), "ref:") {
			if n := asked.Add(1); n == 1 && refsWait < time.Minute/2 {
				time.Sleep(refsWait)
			}
			if q["nth"].(int) > 1000 {
				return nil
			}
		}
		return answer
	}))
	look := func(title string, named int) {
		t.Helper()
		v := r.review(t)
		defer v.hangUp()
		_, got, _ := strings.Cut(v.page, "== tainted branches: ")
		if want := title + " ==\n" + strings.Join(lines[:named], "") + "review these first"; !strings.HasPrefix(got, want) || title != "unknown" && len(v.head.Branches) != named {
			t.Errorf("%d branches in the head, want %s; the page has %d bytes of them, want %d\n%.900s", len(v.head.Branches), title, len(got), len(want), got)
		}
	}
	look("4096", branches)
	lower(t, &maxBranches, branches-1)
	look("unknown", branches-1)
	maxBranches = branches
	var once sync.Once
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if str(asked, "call") == "ref.list" {
			once.Do(func() {
				if out, err := exec.Command("git", "-C", repo, "update-ref", "-d", refs[0]).CombinedOutput(); err != nil || !strings.Contains(string(answer), `"more":true`) {
					t.Errorf("%v %s; the first page: %.200s", err, out, answer)
				}
			})
		}
		return answer
	})
	look("4096", branches)
	asked.Store(0)
	short(t, &refsWait, 2*time.Second)
	v := r.review(t)
	if n := asked.Load(); n > 1000 || v.head.Branches != nil || !strings.Contains(v.page, "== tainted branches: unknown ==\n") {
		t.Errorf("past the time: %d questions, %d branches in the head", n, len(v.head.Branches))
	}
	v.hangUp()
}

// #956: each reason not to review a branch has its word, in the order of the checks, and leaves nothing: no clear, no record. A
// missing branch x doesn't get the review of x/y, nor its pull request.
func TestRefReviewRefusals(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	commits := commitsIn(t, repo, made{name: "main"}, made{name: "bad", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "a\n", "100644 b.txt": "b\n"}})
	sub := r.push(t, "app", claudeRef+"x/y", commits["bad"], commits["bad"])
	const none, gone = "ref:claude/app:" + claudeRef + "x", "ref:codex/app:refs/heads/main"
	refused := func(what, subject, want string) {
		t.Helper()
		var got string
		calls, records := r.did(func() { got = r.refused(t, subject) })
		if got = regexp.MustCompile(`dial unix [^ ]*:`).ReplaceAllString(got, "dial:"); got != want || calls != nil || records != nil || r.clears(t) != nil || r.left(t) != nothingLeft {
			t.Errorf("%s: %s\nwant %s\nbtrfs %q, records %q, clears %q", what, got, want, calls, records, r.clears(t))
		}
	}
	for _, subject := range []string{"ref:claude/app", "ref:claude/app:main", "ref:claude/app:refs/tags/x", "ref:claude/app:refs/heads/x", "ref:claude/app:refs/heads/agent/codex/x",
		sub + "\n", sub + ";reboot", sub + "/", " " + sub, "ref:Claude/app:refs/heads/main", "ref:claude/App:refs/heads/main", "ref:claude/../app:refs/heads/main", "ref:claude:refs/heads/main",
		"ref:/app:refs/heads/main", "ref:claude/:refs/heads/main", "ref:claude/app/x:refs/heads/main", none, none + "/y/z", "ref:claude/none:refs/heads/main"} {
		refused(fmt.Sprintf("%q", subject), subject, refusal("bad_subject", ""))
	}
	auditd, tk := r.s.cfg.AuditSocket, r.s.tasks
	tk.fenced = func() bool { return true }
	r.s.cfg.AuditSocket += ".gone"
	refused("no such agent, behind the fence", gone, refusal("no_agent", ""))
	refused("no such branch, behind the fence", none, refusal("quota_fence", ""))
	tk.fenced = nil
	refused("no such branch, without auditd", none, refusal("bad_subject", ""))
	refused("no auditd", sub, refusal("audit_unavailable", ""))
	r.s.cfg.AuditSocket = auditd
	t.Run("no agentbox-git", func(t *testing.T) {
		lower(t, &svcDir, sockDir(t))
		refused(t.Name(), sub, refusal("git_unavailable", "dial: connect: no such file or directory"))
	})
	deep := map[string]string{} // each directory of these could be a bare repo
	for i := range 20 {
		deep[fmt.Sprintf("100644 %d/%sx", i, strings.Repeat("objects/", 500))] = "x\n"
	}
	const manyDirs = "the branch has too many directories that could be a venv or a git dir (agentbox holds at most 16 MiB of their paths)"
	dirs := commitsIn(t, repo, made{name: "dirs", parents: []string{commits["main"]}, files: deep})["dirs"]
	refused("too many directories", r.push(t, "app", claudeRef+"dirs", dirs, dirs), refusal("too_many_paths", manyDirs+smaller))
	dirs = commitsIn(t, r.repo(t, "large"), made{name: "dirs", files: deep})["dirs"]
	refused("too many in main", r.push(t, "large", "refs/heads/main", dirs, dirs),
		refusal("too_many_paths", manyDirs+". Another commit doesn't make it smaller: no task can delete main, so have one push what you need of it to a new repo"))
	nested := commitsIn(t, repo, made{name: "nested", parents: []string{commits["main"]}, files: map[string]string{"100644 " + strings.Repeat("d/", 2049) + "f": "x\n"}})["nested"]
	refused("too many in each other, which agentbox-git says", r.push(t, "app", claudeRef+"nested", nested, nested),
		refusal("too_many_paths", "the branch has directories that are more than 2048 deep in each other"+smaller))
	for _, c := range []struct {
		name  string
		lower func(t *testing.T, below int)
		why   string
	}{
		{"entries", func(t *testing.T, below int) { lower(t, &reviewEntries, 4-below) }, "has too many files (agentbox reads at most 2,000,000 names in all its commits)"}, // both files, for the list and for the control paths
		{"lines", func(t *testing.T, below int) { lower(t, &reviewLines, r.lines(t, sub)-below) }, wsfs.TooLong},
		{"time", func(t *testing.T, below int) { lower(t, &reviewTime, time.Minute-time.Duration(below)*time.Minute) }, wsfs.TooSlow},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.lower(t, 1)
			refused("one too many", sub, refusal("too_many_paths", "the branch "+c.why+smaller))
		})
		t.Run(c.name+", as many as fit", func(t *testing.T) {
			c.lower(t, 0)
			r.reviewOfRef(t, sub, nil).hangUp()
		})
	}

	// the pull request of x, which rootd asks agentbox-git about
	was := r.s.git
	r.s.git = func(m map[string]any, d time.Duration) (map[string]any, error) {
		if m["call"] == "repo.check" {
			return svcCallFor("git", m, d)
		}
		return was(m, d)
	}
	task := r.live(t)
	for head, code := range map[string]string{claudeRef + "x": "OID_NOT_IN_REMOTE_REPO", claudeRef + "x/y": "NEEDS_SIGNATURE"} {
		args := map[string]any{"remote": "origin", "head": head, "base": "main", "title": "t", "body": "b"}
		if d := denialOf(t, "gh.pr.create", args, r.opIn(task, "gh.pr.create", args)); d.Code != code {
			t.Errorf("a pull request of %s: %s, want %s", head, d.Code, code)
		}
	}

	// the removal of the agent ends an open review of its branch
	r.s.nested, r.s.applyOS = func(string) ([]string, error) { return nil, nil }, func() error { return nil }
	v := r.reviewOfRef(t, sub, nil)
	agentCall(r.s, "agent.remove", "claude")
	if got := v.last(); got != refusal("no_agent", "") || r.clears(t) != nil {
		t.Errorf("the open review of a removed agent: %s, clears %q", got, r.clears(t))
	}
}

// lines is what the lines of a review of subject count.
func (r *reviewRig) lines(t *testing.T, subject string) int {
	t.Helper()
	for low, high := 0, 1<<20; ; {
		n := (low + high) / 2
		if low+1 >= high {
			return high
		}
		was := reviewLines
		reviewLines = n
		v := r.start(t, subject)
		no := v.read()
		if v.head.Subject != "" {
			v.hangUp()
		} else {
			<-v.ended
		}
		if reviewLines = was; no == "" {
			high = n
		} else {
			low = n
		}
	}
}
