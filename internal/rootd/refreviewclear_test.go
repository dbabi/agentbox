package rootd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"os/user"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/render"
	"agentbox/internal/wsfs"
)

// #956: the clear that waits for a signature binds the commit of the page, and what the head says. A push meanwhile changes neither
// of them, and a live task doesn't stop the review. The signed clear ends refused until #910 runs it: auditd's ledger stays as it was.
func TestRefReviewClear(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	main := map[string]string{}
	first := map[string]string{"100644 changed0.txt": "\xff", "100644 changed1.txt": "\xfe", "100644 changed2.txt": "two\n"} // two that don't show
	for i := range 3 {
		main[fmt.Sprintf("100644 changed%d.txt", i)] = "one\n"
	}
	for i := range 5 {
		main[fmt.Sprintf("100644 old%d.txt", i)], first[fmt.Sprintf("D old%d.txt", i)] = "one\n", ""
	}
	for i := range 4 {
		first[fmt.Sprintf("100644 new%d/CLAUDE.md", i)], first[fmt.Sprintf("100644 more%d.txt", i)] = "be brief\n", "more\n"
	}
	ms := []made{{name: "main", files: main}, {name: "c0", parents: []string{"main"}, files: first}}
	for i := range 6 { // the last one comes while a review reads
		ms = append(ms, made{name: fmt.Sprint("c", i+1), parents: []string{fmt.Sprint("c", i)}})
	}
	ids := commitsIn(t, repo, ms...)
	const ref = claudeRef + "x"
	sub := r.push(t, "app", ref, ids["c5"], ids["c0"])
	r.ledger(t, `UPDATE taint SET epoch=11 WHERE subject=?`, sub)
	alone := r.reviewOfRef(t, sub, ids)
	alone.hangUp()

	r.live(t)
	pushed := sync.OnceFunc(func() { r.push(t, "app", ref, ids["c6"], ids["c6"]) })
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if str(asked, "call") == "ref.files" {
			pushed()
		}
		return answer
	})
	now := time.Now()
	r.s.now = func() time.Time { return now }
	v := r.reviewOfRef(t, sub, ids)
	want := ReviewHead{Subject: sub, OID: ids["c5"], Base: ids["main"], Epoch: 11, Since: v.head.Since, Source: "registry.npmjs.org:443",
		Added: 8, Changed: 3, Deleted: 5, NotShown: 2, ControlPaths: 4, Commits: new(int64(6)), HighRisk: 2, Branches: []TaintedBranch{}}
	if !reflect.DeepEqual(v.head, want) || !reflect.DeepEqual(alone.head, want) || v.page != alone.page {
		t.Errorf("the head: %+v\nwithout a push: %+v\nwant %+v\nthe pages:\n%s\n%s", v.head, alone.head, want, v.page, alone.page)
	}
	before := r.taints(t)
	if at := gitIn(t, repo, "rev-parse", ref); at != ids["c6"] || !strings.Contains(before, sub+" 1 11 ") {
		t.Fatalf("no push came while the review read: %s is at %s; %s", ref, at, before)
	}
	last := v.pend("")
	id := pendingID(t, last)
	p := r.loaded(t, id)
	exp := now.Add(15 * time.Minute).UnixMilli()
	if got := strings.TrimSpace(string(encode(reply{"ok": true, "pending": id, "h": r.hOf(id), "expiresAt": exp}))); last != got || p.P.ExpiresAt != exp {
		t.Errorf("the reply: %s\nwant %s; the approval expires at %d", last, got, p.P.ExpiresAt)
	}
	var tk, human, agent string
	must(t, r.s.db.QueryRow(`SELECT task, human, agent FROM pending WHERE id=?`, id).Scan(&tk, &human, &agent))
	me, _ := user.Current()
	if tk != "" || human != me.Username || agent != "claude" || p.Task != "" || !slices.Equal(p.Chain, []string{"human:" + me.Username}) || !maps.Equal(p.TaintEpochs, map[string]int64{sub: 11}) {
		t.Errorf("the row: task %q, human %q, agent %q, %+v", tk, human, agent, p.P)
	}
	diff := p.plain["diff"]
	bound := map[string]any{"epoch": 11, "base": ids["main"], "treeDigest": "", "controlPaths": 4, "controlDigest": "", "added": 8, "changed": 3, "deleted": 5,
		"notShown": 2, "gitMoves": 0, "commits": 6, "report": "", "highRisk": 2, "mismatch": 0, "diff": hashOf(diff)}
	if got := string(encode(p.P.Bound)); got != string(encode(bound)) || string(encode(p.P.Args)) != string(encode(reply{"subject": sub, "contentId": ids["c5"]})) {
		t.Errorf("bound: %s\nwant   %s\nargs %v", got, encode(bound), p.Args)
	}
	if want := `add new0/CLAUDE.md
add new1/CLAUDE.md
add new2/CLAUDE.md
add new3/CLAUDE.md
change changed0.txt
change changed1.txt
change changed2.txt
add more0.txt
add more1.txt
add more2.txt
add more3.txt
delete old0.txt
delete old1.txt
delete old2.txt
delete old3.txt
delete old4.txt`; diff != want {
		t.Errorf("the paths:\n%s\nwant\n%s", diff, want)
	}
	if d := r.shownFor(t, id); !slices.Equal(d.Prompts, []render.Prompt{{Label: "Type the number of high-risk items to sign", Want: "2"}}) {
		t.Errorf("the approval asks for %+v", d.Prompts)
	}

	if rep := r.approve(t, id); rep["ok"] == true {
		t.Errorf("a signed clear: %v", rep)
	}
	var state, reason string
	must(t, r.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, id).Scan(&state, &reason))
	if state != "refused" || reason != "EFFECT_FAILED" || r.taints(t) != before {
		t.Errorf("a signed clear ended %s, %s; the ledger\n%s\nwas\n%s", state, reason, r.taints(t), before)
	}
}

// #956: a review ends the open one of the same branch, and denies the clear of an earlier one, so an approver has one at most. It
// leaves those of another branch and of the workspace alone, and a review of the workspace leaves those of the branches.
func TestRefReviewNewer(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main"}, made{name: "bad", parents: []string{"main"}})
	subjects := []string{r.push(t, "app", claudeRef+"x", ids["bad"], ids["bad"]), r.push(t, "app", claudeRef+"y", ids["bad"]), "claude"}
	read := func(subject string) *reviewer {
		t.Helper()
		v := r.start(t, subject)
		if no := v.read(); no != "" {
			t.Fatalf("the review of %s: %s", subject, no)
		}
		return v
	}
	var pending, denied []string
	for _, subject := range subjects {
		id := pendingID(t, read(subject).pend(""))
		pending, denied = append(pending, id+" pending"), append(denied, id+" denied")
	}
	if got := r.clears(t); !slices.Equal(got, pending) {
		t.Errorf("a clear of each: %q, want %q", got, pending)
	}
	var open []*reviewer
	for i, subject := range subjects {
		open = append(open, read(subject))
		if got, want := r.clears(t), slices.Concat(denied[:i+1], pending[i+1:]); !slices.Equal(got, want) {
			t.Errorf("a new review of %s: the clears %q, want %q", subject, got, want)
		}
	}
	newest := read(subjects[0])
	if got := open[0].last(); got != refusal("review_ended", "") {
		t.Errorf("the open review of %s: %s", subjects[0], got)
	}
	for _, v := range []*reviewer{newest, open[1], open[2]} {
		pendingID(t, v.pend(""))
	}
}

// #956: a clean branch has nothing to clear, so its review says only how many commits of it a tainted push brought in: a push of
// those still needs a signature. It asks nothing and leaves nothing. A tainted push right after agentbox-git named the commit doesn't
// get that commit's page: the clear would be for what the push brought.
func TestRefReviewClean(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	ids := commitsIn(t, repo, made{name: "main"}, made{name: "one", parents: []string{"main"}}, made{name: "two", parents: []string{"one"}})
	cleared := r.push(t, "app", claudeRef+"x", ids["two"], ids["one"])
	r.ledger(t, `UPDATE taint SET tainted=0, epoch=epoch+1, cleared_at=9 WHERE subject=?`, cleared)
	gitIn(t, repo, "update-ref", "refs/heads/main", ids["main"])
	for subject, commits := range map[string]int{cleared: 2, git.RefSubject("claude", "app", "refs/heads/main"): 0} {
		var got string
		calls, records := r.did(func() { got = r.refused(t, subject) })
		if want := fmt.Sprintf(`{"clean":true,"commits":%d,"ok":true,"subject":"%s"}`, commits, subject); got != want || calls != nil || records != nil || r.clears(t) != nil || r.left(t) != nothingLeft {
			t.Errorf("%s\nwant %s\nbtrfs %q, records %q, clears %q", got, want, calls, records, r.clears(t))
		}
	}
	pushed := sync.OnceFunc(func() { r.push(t, "app", "refs/heads/main", ids["two"], ids["two"]) })
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if str(asked, "call") == "ref.open" {
			pushed()
		}
		return answer
	})
	sub := git.RefSubject("claude", "app", "refs/heads/main")
	if got, want := r.refused(t, sub), fmt.Sprintf(`{"clean":true,"commits":0,"ok":true,"subject":"%s"}`, sub); got != want || !strings.Contains(r.taints(t), sub+" 1 ") {
		t.Errorf("a push meanwhile: %s\nwant %s; the ledger\n%s", got, want, r.taints(t))
	}
}

// #956: what agentbox-git answers has the texts of tasks in it. An answer that isn't as it should be ends the review, wherever it
// comes, and says what is wrong with it: nothing goes missing in silence.
func TestRefReviewWrongAnswers(t *testing.T) {
	r := newReviewRig(t)
	large := strings.Repeat("a", 1<<20) + "\n"
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main", files: map[string]string{"100644 a.txt": "one\n"}},
		made{name: "one", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "one\ntwo\n", "100644 large.txt": large}},
		made{name: "two", parents: []string{"one"}, files: map[string]string{"100644 a.txt": "one\n"}, message: "m\n"})
	sub := r.push(t, "app", claudeRef+"x", ids["two"], ids["one"], ids["two"])
	set := func(name string, to any) func(m map[string]any) { return func(m map[string]any) { m[name] = to } }
	drop := func(names ...string) func(m map[string]any) {
		return func(m map[string]any) {
			for _, n := range names {
				delete(m, n)
			}
		}
	}
	first := func(list string, edit func(m map[string]any)) func(m map[string]any) {
		return func(m map[string]any) { edit(m[list].([]any)[0].(map[string]any)) }
	}
	both := func(edits ...func(m map[string]any)) func(m map[string]any) {
		return func(m map[string]any) {
			for _, e := range edits {
				e(m)
			}
		}
	}
	type wrong struct {
		name string
		edit func(m map[string]any)
		want string
	}
	for call, cs := range map[string][]wrong{
		"ref.open": {{"no commit", drop("oid"), "commit"}, {"a name for one", set("oid", "HEAD"), "commit"}, {"no base", drop("base"), "commit"}, {"a name for that", set("base", "HEAD"), "commit"},
			{"no number", drop("commits"), "commits"}, {"half a commit", set("commits", 1.5), "commits"}, {"fewer than none", set("commits", -1), "commits"},
			{"one less than there are", set("commits", 1), "list of commits"}, {"one more", set("commits", 3), "list of commits"}},
		"ref.files": {{"no list", drop("files"), "files"}, {"an empty page that isn't the last", both(set("files", []any{}), set("more", true)), "files"},
			{"no path", first("files", drop("path")), "path"}, {"an empty one", first("files", set("path", "")), "path"},
			{"one that isn't base64", first("files", both(drop("path"), set("pathB64", "?"))), "path"}, {"two of them", first("files", set("pathB64", "YQ==")), "path"},
			{"a size that isn't above the text's", first("files", set("pathSize", 5)), "path"}, {"one that is no number", first("files", set("pathSize", "6")), "path"},
			{"a side without its id", first("files", drop("oldOid")), "old side of a path"}, {"one without its mode", first("files", drop("newMode")), "new side of a path"},
			{"a mode that isn't octal", first("files", set("newMode", "8")), "new side of a path"}, {"an id that is none", first("files", set("newOid", "HEAD")), "new side of a path"},
			{"no side", first("files", drop("oldOid", "oldMode", "newOid", "newMode")), "side of a path"}, {"an entry that is none", set("files", []any{"a.txt"}), "path"}},
		"ref.log": {{"no list", drop("commits"), "commits"}, {"no id", first("commits", drop("oid")), "commit"}, {"a name for one", first("commits", set("oid", "HEAD")), "commit"},
			{"nothing about a tainted push", first("commits", drop("tainted")), "commit"}, {"a word for it", first("commits", set("tainted", "false")), "commit"},
			{"no parents", first("commits", drop("parents")), "commit"}, {"a parent that is none", first("commits", set("parents", []any{ids["main"], "HEAD"})), "commit"},
			{"fewer parents than it has", first("commits", set("parentsSize", 1)), "commit"},
			{"no time", first("commits", drop("authorTime")), "authorTime"}, {"a word for it", first("commits", set("authorTime", "now")), "authorTime"},
			{"no author", first("commits", drop("author")), "author"}, {"a committer that is none", first("commits", set("committer", 1)), "committer"},
			{"headers that are none", first("commits", set("headersB64", "?")), "headers"}, {"no message", first("commits", drop("message")), "message"},
			{"the last commit twice", func(m map[string]any) { l := m["commits"].([]any); m["commits"] = []any{l[1], l[1]} }, "list of commits"},
			{"the branch's commit first", func(m map[string]any) { slices.Reverse(m["commits"].([]any)) }, "list of commits"},
			{"only the last of two", func(m map[string]any) { m["commits"] = m["commits"].([]any)[1:] }, "list of commits"},
			{"only the first", func(m map[string]any) { m["commits"] = m["commits"].([]any)[:1] }, "list of commits"}},
		"ref.blob": {{"no size", drop("size"), "size"}, {"another size", func(m map[string]any) {
			if m["data"] != nil {
				m["size"] = 5
			}
		}, "data"}, {"no data", drop("data"), "data"}, {"none in base64", set("data", "?"), "data"},
			{"no sum", drop("sha256"), "sha256"}, {"a short one", set("sha256", "00"), "sha256"}, {"one that isn't hex", set("sha256", strings.Repeat("x", 64)), "sha256"}},
	} {
		for _, c := range cs {
			t.Run(call+": "+c.name, func(t *testing.T) {
				gitVia(t, func(asked map[string]any, answer []byte) []byte {
					if str(asked, "call") != call {
						return answer
					}
					var m map[string]any
					json.Unmarshal(answer, &m)
					c.edit(m)
					return encode(m)
				})
				var got string
				calls, records := r.did(func() { got = r.refused(t, sub) })
				if want := refusal("git_unavailable", "its answer has no right "+c.want); got != want || calls != nil || records != nil || r.clears(t) != nil || r.left(t) != nothingLeft {
					t.Errorf("%.900s\nwant %s\nbtrfs %q, records %q, clears %q", got, want, calls, records, r.clears(t))
				}
			})
		}
	}
	for name, c := range map[string]struct {
		answer func(b []byte) []byte
		want   string
	}{
		"no JSON":      {func([]byte) []byte { return []byte("no\n") }, "invalid character 'o' in literal null (expecting 'u')"},
		"over 1 MiB":   {func(b []byte) []byte { return append(slices.Repeat([]byte(" "), 1<<20), b...) }, "reply over 1 MiB"},
		"none":         {func([]byte) []byte { return nil }, "EOF"},
		"a hostile no": {func([]byte) []byte { return encode(reply{"ok": false, "error": "\x1b[2J \u202e\n== files =="}) }, `\x1b[2J \u202e\n== files ==`},
	} {
		for _, call := range []string{"ref.open", "ref.files", "ref.log"} {
			t.Run(name+", for "+call, func(t *testing.T) {
				gitVia(t, func(asked map[string]any, answer []byte) []byte {
					if str(asked, "call") == call {
						return c.answer(answer)
					}
					return answer
				})
				if got, want := r.refused(t, sub), refusal("git_unavailable", c.want); got != want || r.clears(t) != nil {
					t.Errorf("%.900s\nwant %s", got, want)
				}
			})
		}
	}
}

// #956: wherever a review of a branch waits for agentbox-git, the end of its time, a client that hangs up and a newer review end it at
// once, and it says which.
func TestRefReviewEndsEarly(t *testing.T) {
	r := newReviewRig(t)
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main"}, made{name: "bad", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "a\n"}})
	sub := r.push(t, "app", claudeRef+"x", ids["bad"], ids["bad"])
	for _, call := range []string{"ref.open", "ref.files", "ref.blob", "ref.log"} {
		t.Run(call, func(t *testing.T) {
			waits, never := make(chan struct{}, 9), make(chan struct{})
			defer close(never)
			gitVia(t, func(asked map[string]any, answer []byte) []byte {
				if str(asked, "call") == call {
					waits <- struct{}{}
					<-never
				}
				return answer
			})
			v := r.start(t, sub)
			<-waits
			v.hangUp()
			v = r.start(t, sub)
			<-waits
			r.s.reviews.end(errReviewEnded, func(*openReview) bool { return true })
			if got := v.last(); got != refusal("review_ended", "") {
				t.Errorf("a newer review: %s", got)
			}
			short(t, &reviewTime, 20*time.Millisecond)
			if got, want := r.refused(t, sub), refusal("too_many_paths", "the branch "+wsfs.TooSlow+smaller); got != want || r.clears(t) != nil || r.left(t) != nothingLeft {
				t.Errorf("%s\nwant %s; clears %q, left %s", got, want, r.clears(t), r.left(t))
			}
		})
	}
}

// hashObject writes an object to the bare repo, also one that git's own commands don't make, and gives its id.
func hashObject(t *testing.T, repo, kind, content string) string {
	t.Helper()
	c := exec.Command("git", "-C", repo, "hash-object", "-t", kind, "-w", "--literally", "--stdin")
	c.Stdin = strings.NewReader(content)
	out, err := c.Output()
	must(t, err)
	return strings.TrimSpace(string(out))
}

// treeIn makes a tree of entries, each a mode, a name and an id.
func treeIn(t *testing.T, repo string, entries ...[3]string) string {
	t.Helper()
	var b strings.Builder
	for _, e := range entries {
		id, err := hex.DecodeString(e[2])
		must(t, err)
		b.WriteString(e[0] + " " + e[1] + "\x00" + string(id))
	}
	return hashObject(t, repo, "tree", b.String())
}

// #956: what a path of a branch can be, and turn into, also an empty directory, which git's own commands don't make. A type that git
// doesn't know ends the review, in any of the commits.
func TestRefReviewTypes(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	blob := func(text string) string { return hashObject(t, repo, "blob", text) }
	one, a, b := blob("one\n"), blob("a"), blob("b")
	most := strings.Repeat("m", 4095)
	was, is := strings.Repeat("1", 40), strings.Repeat("2", 40)
	mode, link, dir, sub := "100644", "120000", "40000", "160000"
	main := gitIn(t, repo, "commit-tree", "-m", "main", treeIn(t, repo, [3]string{mode, "d", one}, [3]string{dir, "e", treeIn(t, repo, [3]string{mode, "x", one})},
		[3]string{mode, "file", one}, [3]string{link, "link", a}, [3]string{link, "mode", a}, [3]string{sub, "sub", was}, [3]string{link, "tofile", a}, [3]string{mode, "tolink", one}))
	tip := gitIn(t, repo, "commit-tree", "-m", "tip", "-p", main, treeIn(t, repo, [3]string{dir, "d", treeIn(t, repo, [3]string{mode, "f", one})}, [3]string{mode, "e", one},
		[3]string{link, "empty", blob("")}, [3]string{"100600", "file", one}, [3]string{link, "link", b}, [3]string{link, "long", blob(most + "m")}, [3]string{"120001", "mode", a}, [3]string{link, "most", blob(most)},
		[3]string{dir, "none", treeIn(t, repo)}, [3]string{sub, "sub", is}, [3]string{"104755", "suid", one}, [3]string{mode, "tofile", one}, [3]string{link, "tolink", b}))
	v := r.reviewOfRef(t, r.push(t, "app", claudeRef+"x", tip, tip), nil)
	defer v.hangUp()
	page, _, _ := strings.Cut(strings.ReplaceAll(v.page, most, "MOST"), "== commits")
	const text = "    @@ -0,0 +1,1 @@\n    +one\n"
	want := `== content not shown: 3 high-risk items ==
add link, 0 bytes, sha256 ` + sumHex("") + `: empty
add link, 4096 bytes, sha256 ` + sumHex(most+"m") + `: long
change submodule: sub
== files ==
delete: d
add mode 0644, 4 bytes: d/f
` + text + `add mode 0644, 4 bytes: e
` + text + `delete: e/x
add link, 0 bytes, sha256 ` + sumHex("") + `, content not shown: empty
change mode 0600, was 0644, same bytes: file
change link: link
    to: b
    was to: a
add link, 4096 bytes, sha256 ` + sumHex(most+"m") + `, content not shown: long
change link: mode
    to: a
add link: most
    to: MOST
add directory, mode 0000: none/
change submodule, content not shown: sub
    to: ` + is + `
    was to: ` + was + `
add mode 4755, 4 bytes: suid
` + text + `change now a file, mode 0644, was a link: tofile
    was to: a
` + text + `change now a link, was a file: tolink
    to: b
`
	if page != want || v.head.Added != 7 || v.head.Changed != 6 || v.head.Deleted != 2 || v.head.HighRisk != 3 {
		t.Errorf("%+v\n%s\nwant\n%s", v.head, page, want)
	}
	odd := treeIn(t, repo, [3]string{"140000", "odd", one})
	bad := gitIn(t, repo, "commit-tree", "-m", "bad", "-p", main, odd)
	mended := gitIn(t, repo, "commit-tree", "-m", "mended", "-p", bad, main+"^{tree}")
	if got, want := r.refused(t, r.push(t, "app", claudeRef+"odd", mended, bad)), refusal("git_unavailable", `git cat-file: tree `+odd+`: its entry after "" has the mode 140000, which git doesn't write`); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

// #956: a blob of over 1 MiB shows as its sum. One of over 1 GiB has none, for which agentbox-git has no time, and neither has one that
// comes once a review has let 8 GiB be read for those.
func TestRefBlobSums(t *testing.T) {
	r := newReviewRig(t)
	repo := r.repo(t, "app")
	large := strings.Repeat("a", maxReply+1)
	id := hashObject(t, repo, "blob", large)
	size, sums := int64(0), 0
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if asked["sum"] == true {
			sums++
		} else if size > 0 {
			return encode(reply{"ok": true, "size": size})
		}
		return answer
	})
	g, err := openGit(t.Context())
	must(t, err)
	defer g.close()
	sum, err := hex.DecodeString(sumHex(large))
	must(t, err)
	for _, c := range []struct {
		size, content int64
		sum           string
	}{{0, maxReply + 1, string(sum)}, {0, maxReply, ""}, {1 << 30, 1 << 40, string(sum)}, {1<<30 + 1, 1 << 40, ""}} {
		size, sums = c.size, 0
		rd := &refReading{branch: branch{agent: "claude", project: "app"}, g: g, content: c.content}
		b, err := rd.blob(id)
		is, left := max(c.size, maxReply+1), c.content
		if c.sum != "" {
			left -= is
		}
		if want := (gitBlob{size: is, sum: c.sum}); err != nil || b != want || rd.content != left || sums != len(c.sum)/32 {
			t.Errorf("%d bytes, %d left: %+v, %v; then %d left, %d sums; want %+v and %d left", is, c.content, b, err, rd.content, sums, want, left)
		}
	}
}

// #956: what a commit says of itself, and how many parents it has.
func TestRefCommit(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for when, want := range map[string]string{
		"0 +0000":                    "author, at 1970-01-01T00:00:00Z, time zone +0000",
		"253402300799 -0730":         "author, at 9999-12-31T23:59:59Z, time zone -0730",
		"253402300800 +0000":         "author, at 253402300800 seconds after 1970 began, time zone +0000",
		"-1 +0000":                   "author, at -1 seconds after 1970 began, time zone +0000",
		"99999999999999999999 +9999": "author, at 99999999999999999999 seconds after 1970 began, time zone +9999",
		"":                           "author, with no time as git writes it",
	} {
		c := &refCommit{}
		err := c.says(map[string]any{"authorTime": when, "author": "A", "messageB64": ""})
		if want += ":\n    A\nmessage: none\n"; err != nil || c.own.text != want || c.ownBytes != 1 || c.cut {
			t.Errorf("%q: %v, %+v\n%s\nwant\n%s", when, err, c, c.own.text, want)
		}
	}
	for _, c := range []struct {
		parents     []any
		size        any
		first, want string
	}{{[]any{}, nil, "", "patch against the empty tree"}, {[]any{a}, nil, a, "patch against its parent " + a}, {[]any{b, a}, nil, b, "patch against the first of its 2 parents, " + b},
		{[]any{b, a}, 1e6, b, "patch against the first of its 1000000 parents, " + b}} {
		m := map[string]any{"oid": a, "tainted": false, "parents": c.parents, "authorTime": "", "author": "", "message": "long", "messageSize": 7.0}
		if c.size != nil {
			m["parentsSize"] = c.size
		}
		got, first, err := commitIn(m)
		if err != nil || first != c.first || got.above != c.want || got.line != "commit "+a+", which no tainted push brought in\n" || !got.cut || got.ownBytes != 7 ||
			got.own.text != "author, with no time as git writes it: none\nmessage, the first 4 of 7 bytes:\n    long\n" {
			t.Errorf("%d parents: %v, %+v, first %q; want %s", len(c.parents), err, got, first, c.want)
		}
	}
}

// #956: what a page can count. Each line of a file, of a commit or of what doesn't show takes its bytes and 64 more of reviewLines, and
// so does what a commit says of itself, once. The texts have reviewText: if they don't fit, those of control paths stay, and of the
// others the longest goes, a commit's own too. Two changes of a path are the same one only if both of their sides are.
func TestRefReviewRoom(t *testing.T) {
	r := newReviewRig(t)
	text := func(c string, n int) string { return strings.Repeat(c, n-1) + "\n" }
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main"},
		made{name: "one", parents: []string{"main"}, files: map[string]string{"100644 CLAUDE.md": text("c", 3000), "100644 a.txt": text("a", 2000), "100644 b.txt": text("b", 1000)}},
		made{name: "two", parents: []string{"one"}, files: map[string]string{"100644 b.txt": text("B", 900)}, message: text("m", 4000)})
	const own = "its author, headers and message"
	who := "author, at 2026-12-24T07:56:40Z, time zone +0000:\nmessage:\n"
	a := "add mode 0644, 2000 bytes, sha256 " + sumHex(text("a", 2000))
	by := func(name string) string { return "commit <" + name + ">, which a tainted push brought in\n" }
	for _, c := range []struct {
		tip   string
		texts int
		page  string // without what is indented
	}{
		{"one", 1 << 20, "== changed control paths: 1 ==\nadd mode 0644, 3000 bytes: CLAUDE.md\n== files ==\nadd mode 0644, 2000 bytes: a.txt\nadd mode 0644, 1000 bytes: b.txt\n" +
			"== commits: 1 ==\n" + by("one") + who + "patch against its parent <main>: as in the files above\n"},
		{"one", 5600, "== content not shown: 1 high-risk item ==\n" + a + ": a.txt\n== changed control paths: 1 ==\nadd mode 0644, 3000 bytes: CLAUDE.md\n" +
			"== files ==\n" + a + ", content not shown: a.txt\nadd mode 0644, 1000 bytes: b.txt\n" +
			"== commits: 1 ==\n" + by("one") + who + "patch against its parent <main>: as in the files above\n"},
		{"two", 5600, "== content not shown: 2 high-risk items ==\n" + a + ": a.txt\ncommit <two>, not shown in full: 1 file and " + own + ", 4917 bytes\n" +
			"== changed control paths: 1 ==\nadd mode 0644, 3000 bytes: CLAUDE.md\n== files ==\n" + a + ", content not shown: a.txt\nadd mode 0644, 900 bytes: b.txt\n" +
			"== commits: 2 ==\n" + by("one") + who + "patch against its parent <main>:\nadd, as in the files above: CLAUDE.md\nadd, as in the files above: a.txt\nadd mode 0644, 1000 bytes: b.txt\n" +
			by("two") + own + ", 4017 bytes, content not shown\npatch against its parent <one>:\n" +
			"change 900 bytes, sha256 " + sumHex(text("B", 900)) + ", was 1000 bytes, sha256 " + sumHex(text("b", 1000)) + ", content not shown: b.txt\n"},
	} {
		t.Run(fmt.Sprint(c.tip, " ", c.texts), func(t *testing.T) {
			lower(t, &reviewText, c.texts)
			sub := r.push(t, "app", claudeRef+c.tip, ids[c.tip], ids["one"], ids[c.tip])
			v := r.reviewOfRef(t, sub, ids)
			v.hangUp()
			var page strings.Builder
			for l := range strings.Lines(v.page) {
				if !strings.HasPrefix(l, "    ") {
					page.WriteString(l)
				}
			}
			if page.String() != c.page {
				t.Errorf("%s\nwant\n%s", page.String(), c.page)
			}
			lines := 0
			for l := range strings.Lines(strings.NewReplacer("<one>", zeros, "<two>", zeros, "<main>", zeros, who, own+"\n").Replace(c.page)) {
				if !strings.HasPrefix(l, "== ") {
					lines += len(l) + 64
				}
				if strings.HasPrefix(l, own) {
					lines += len(": ")
				}
			}
			if got := r.lines(t, sub); got != lines {
				t.Errorf("its lines count %d, want %d", got, lines)
			}
		})
	}
}

// #956: a branch with one new commit says that this is as in the files above only if those are compared with its parent.
func TestRefReviewOtherBase(t *testing.T) {
	r := newReviewRig(t)
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main"}, made{name: "side", parents: []string{"main"}, files: map[string]string{"100644 side.txt": "side\n"}},
		made{name: "new", parents: []string{"main"}, files: map[string]string{"100644 a.txt": "a\n"}})
	sub := r.push(t, "app", claudeRef+"x", ids["new"], ids["new"])
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if str(asked, "call") == "ref.open" {
			return []byte(strings.Replace(string(answer), ids["main"], ids["side"], 1))
		}
		return answer
	})
	v := r.reviewOfRef(t, sub, ids)
	defer v.hangUp()
	if want := "patch against its parent <main>:\nadd, as in the files above: a.txt\n"; !strings.Contains(v.page, "\ndelete: side.txt\n") || !strings.HasSuffix(v.page, want) {
		t.Errorf("%s\nwant at its end\n%s", v.page, want)
	}
}
