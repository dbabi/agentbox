package rootd

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/git"
	"agentbox/internal/rootd/accounts"
)

// export is agentbox repo export of a branch.
func (r *cloneRig) export(t *testing.T, agent, repo, branch string) *reviewer {
	t.Helper()
	return keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.exportRepo(c, p, request{Op: opRepoExport, Agent: agent, Repo: repo, Branch: branch})
	})
}

// whole is what came of an export: the first line, the file and the last line. A refusal is the first line alone.
func (v *reviewer) whole() (first string, file []byte, last string) {
	v.t.Helper()
	if first = v.next().raw; strings.Contains(first, `"stream":true`) {
		file, last = v.file()
	}
	<-v.ended
	return first, file, last
}

// first is the first line of an export of main of claude's website.
func (r *cloneRig) first(t *testing.T, tainted bool) string {
	t.Helper()
	return fmt.Sprintf(`{"oid":"%s","ok":true,"reaches":false,"stream":true,"tainted":%v}`, r.main(t, "website"), tainted)
}

// large commits a file that makes an export larger than what the sockets hold.
func (r *cloneRig) large(t *testing.T) {
	t.Helper()
	b := make([]byte, 4<<20)
	rand.Read(b)
	must(t, os.WriteFile(filepath.Join(r.clone, "large"), b, 0o644))
	gitIn(t, r.clone, "add", "large")
	gitIn(t, r.clone, "commit", "-q", "-m", "large")
}

// of is the body of the last export's record of type typ.
func (r *cloneRig) of(typ string) map[string]any {
	all := regexp.MustCompile(`"opId":"(op_[0-9A-Z]{26})"`).FindAllStringSubmatch(r.chain(), -1)
	if len(all) == 0 {
		return nil
	}
	return r.body(typ, all[len(all)-1][1])
}

// #1127: a person gets a branch of an agent's repo as a git bundle, and git fetch takes it into their own clone. The first line says which
// commit that is, and whether a tainted task had a part in it that nobody has reviewed. The audit log has who took it, and nothing on the box
// changes.
func TestRepoExport(t *testing.T) {
	r := newCloneRig(t)
	me, err := user.Current()
	must(t, err)
	r.approve(t, r.imports(t, "website"))
	repo, main := git.Repo(r.repos, "claude", "website"), r.main(t, "website")
	ids := commitsIn(t, repo, made{name: "clean", parents: []string{main}, files: map[string]string{"100644 clean.txt": "clean\n"}},
		made{name: "tainted", parents: []string{"clean"}, files: map[string]string{"100644 tainted.txt": "tainted\n"}})
	gitIn(t, repo, "update-ref", claudeRef+"clean", ids["clean"])
	r.push(t, "website", claudeRef+"tainted", ids["tainted"], ids["tainted"])
	gitIn(t, repo, "update-ref", claudeRef+"above", ids["tainted"]) // a clean task's
	state := func() string {
		return gitIn(t, repo, "for-each-ref") + "\n" + r.taints(t) + fmt.Sprint(r.rows(t), r.incoming(t))
	}
	before := state()
	var clean []byte
	for _, c := range []struct {
		branch, oid      string
		tainted, reaches bool
	}{{"main", main, false, false}, {"agent/claude/clean", ids["clean"], false, false}, {"agent/claude/above", ids["tainted"], false, true}, {"agent/claude/tainted", ids["tainted"], true, false}} {
		var first, last string
		var file []byte
		calls, records := r.did(func() { first, file, last = r.export(t, "claude", "website", c.branch).whole() })
		if want := fmt.Sprintf(`{"oid":"%s","ok":true,"reaches":%v,"stream":true,"tainted":%v}`, c.oid, c.reaches, c.tainted); first != want || last != `{"ok":true}` {
			t.Errorf("%s: %s and %s\nwant %s", c.branch, first, last, want)
		}
		bundle := filepath.Join(t.TempDir(), "website.bundle")
		must(t, os.WriteFile(bundle, file, 0o600))
		gitIn(t, r.clone, "fetch", "-q", bundle, c.branch)
		if got := gitIn(t, r.clone, "rev-parse", "FETCH_HEAD"); got != c.oid {
			t.Errorf("%s: the clone gets %s, want %s", c.branch, got, c.oid)
		}
		if want := []string{"INTENT repo.export admin", "RESULT executed"}; !slices.Equal(records, want) || len(calls) > 0 {
			t.Errorf("%s: the audit has %q, want %q; btrfs ran %q", c.branch, records, want, calls)
		}
		if b := r.of("INTENT"); b["agent"] != "claude" || jsonOf(b["chain"]) != jsonOf([]string{"human:" + me.Username}) ||
			jsonOf(b["args"]) != `{"agent":"claude","branch":"`+c.branch+`","oid":"`+c.oid+`","repo":"website"}` {
			t.Errorf("%s: its INTENT: %v", c.branch, b)
		}
		if c.oid == ids["clean"] {
			clean = file
		}
	}
	if after := state(); after != before {
		t.Errorf("an export changes the box:\n%s\nbefore it:\n%s", after, before)
	}
	r.approve(t, pendingID(t, r.send(t, "claude", "again", clean).last())) // the same file begins a repo
	if got := r.main(t, "again"); got != ids["clean"] {
		t.Errorf("an import of the file gives main at %s, want %s", got, ids["clean"])
	}
}

// #1127: an export that can't be ends with one reason, and before the audit log has it, no byte of the file goes out. If agentbox-git
// fails after that, the client gets what came so far, the end of the frames and the reason.
func TestRepoExportRefused(t *testing.T) {
	r := newCloneRig(t)
	r.approve(t, r.imports(t, "website"))
	oid := r.main(t, "website")
	ok := r.first(t, false)
	const shown = `\x1b[2J/(a name holding a github-pat)`
	retire := func() {
		_, err := accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude"))
		must(t, err)
	}
	says := func(answer ...string) func() { // what agentbox-git writes before it goes
		return func() {
			svcDir = sockDir(t)
			l, err := net.Listen("unix", filepath.Join(svcDir, "svc-git.sock"))
			must(t, err)
			t.Cleanup(func() { l.Close() })
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				bufio.NewReader(c).ReadBytes('\n')
				io.WriteString(c, strings.Join(answer, ""))
			}()
		}
	}
	line := `{"ok":true,"oid":"` + oid + `","tainted":false,"reaches":false}` + "\n"
	abc, end := string(broker.Frame([]byte("abc"))), string(broker.Frame(nil))
	for _, c := range []struct {
		name, agent, repo, branch string
		before                    func()
		word, detail              string // the start of the detail
		file                      string
	}{
		{name: "no such agent", agent: "codex", word: "no_agent"},
		{name: "a retired agent", before: retire, word: "no_agent"},
		{name: "no such repo", repo: "websites", word: "no_repo", detail: "claude has no repo websites. It has: website"},
		{name: "a path", repo: "../claude/website", word: "no_repo", detail: "claude has no repo ../claude/website. It has: website"},
		{name: "no such branch", branch: "trunk", word: "no_branch", detail: "claude/website has no branch trunk. It has: main"},
		{name: "an odd branch", branch: hostileNames, word: "no_branch", detail: "claude/website has no branch " + shown},
		{name: "agentbox-git is down", before: func() { svcDir = t.TempDir() }, word: "git_unavailable", detail: "dial unix"},
		{name: "it says nothing", before: says(), word: "git_unavailable", detail: "EOF"},
		{name: "it says no commit", before: says(`{"ok":true,"tainted":false,"reaches":false}` + "\n"), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "it says half an id", before: says(strings.Replace(line, oid, oid[:20], 1)), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "it says nothing of a taint", before: says(strings.Replace(line, `,"tainted":false`, "", 1)), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "it says half of it", before: says(strings.Replace(line, `,"reaches":false`, "", 1)), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "it has an odd error", before: says(`{"error":` + jsonOf(hostileNames) + `,"ok":false}` + "\n"), word: "git_unavailable", detail: shown},
		{name: "it has an odd refusal", before: says(`{"detail":` + jsonOf(hostileNames) + `,"ok":false,"refused":"no_branch"}` + "\n"), word: "no_branch", detail: shown},
		{name: "it fails in the middle", before: says(line, abc, end, `{"error":`+jsonOf(hostileNames)+`,"ok":false}`+"\n"), word: "git_unavailable", detail: shown, file: "abc"},
		{name: "it goes in a frame", before: says(line, abc, abc[:6]), word: "git_unavailable", detail: "EOF", file: "abcab"},
		{name: "it goes after a frame", before: says(line, abc), word: "git_unavailable", detail: "EOF", file: "abc"},
		{name: "it goes after the last frame", before: says(line, abc, end), word: "git_unavailable", detail: "EOF", file: "abc"},
	} {
		dir := svcDir
		if c.before != nil {
			c.before()
		}
		var no, last string
		var file []byte
		_, records := r.did(func() {
			no, file, last = r.export(t, cmp.Or(c.agent, "claude"), cmp.Or(c.repo, "website"), cmp.Or(c.branch, "main")).whole()
		})
		svcDir = dir
		var want []string
		if c.file != "" {
			if no != ok {
				t.Errorf("%s: first %s, want %s", c.name, no, ok)
			}
			no, want = last, []string{"INTENT repo.export admin", "RESULT failed"}
			if got := fmt.Sprint(r.of("RESULT")["detail"]); got != (&reviewRefusal{c.word, c.detail}).Error() {
				t.Errorf("%s: its RESULT says %q", c.name, got)
			}
		}
		if begin := strings.TrimSuffix(refusal(c.word, c.detail), `","ok":false,"reason":"`+c.word+`"}`); !strings.HasPrefix(no, begin) ||
			!strings.HasSuffix(no, `","ok":false,"reason":"`+c.word+`"}`) || string(file) != c.file || !slices.Equal(records, want) {
			t.Errorf("%s: %s after %q\nwant %s after %q; the audit has %q, want %q", c.name, no, file, refusal(c.word, c.detail), c.file, records, want)
		}
		if _, err := accounts.Lookup(r.s.db, "claude"); err != nil {
			_, err := accounts.Add(r.s.db, "claude", 0, time.Now())
			must(t, err)
		}
	}

	_, records := r.did(func() {
		v := keepsConn(t, peer{uid: 4_000_000_000}, func(c net.Conn, p peer) {
			r.s.exportRepo(c, p, request{Op: opRepoExport, Agent: "claude", Repo: "website", Branch: "main"})
		})
		if first, _, _ := v.whole(); !strings.HasPrefix(first, `{"error":"uid 4000000000 names no user on this box, so the audit log can't name the human: `) {
			t.Errorf("a uid with no user: %s", first)
		}
	})
	if len(records) > 0 {
		t.Errorf("a uid with no user: the audit has %q", records)
	}
	ack, down := r.s.audit, ""
	r.s.audit = func(m map[string]any) error {
		if m["type"] == down {
			return errors.New("auditd is down")
		}
		return ack(m)
	}
	down = "INTENT"
	if first, _, _ := r.export(t, "claude", "website", "main").whole(); first != `{"error":"audit: the INTENT was not ACKed, nothing was sent: auditd is down","ok":false}` {
		t.Errorf("without its INTENT: %s", first)
	}
	down = "RESULT" // the INTENT says who has the commit
	if first, _, last := r.export(t, "claude", "website", "main").whole(); first != ok || last != `{"ok":true}` {
		t.Errorf("without its RESULT: %s and %s", first, last)
	}
}

// #1127: an export ends with its client and with rootd, and then the next one goes out. Whoever still listens gets to know that the file
// isn't whole.
func TestRepoExportEnds(t *testing.T) {
	r := newCloneRig(t)
	r.large(t)
	r.approve(t, r.imports(t, "website"))
	first := r.first(t, false)
	_, whole, _ := r.export(t, "claude", "website", "main").whole()
	stopAll := func() {
		r.s.reviews.mu.Lock()
		defer r.s.reviews.mu.Unlock()
		for v := range r.s.reviews.open {
			v.end(errStopping)
		}
	}
	// ended checks the records of do, and that the next export is whole
	ended := func(name string, do func(), want string) {
		t.Helper()
		_, records := r.did(do)
		if got := fmt.Sprint(records, " ", r.of("RESULT")["detail"]); got != "[INTENT repo.export admin RESULT "+want {
			t.Errorf("%s: the audit has %s, want %s", name, got, want)
		}
		if got, file, last := r.export(t, "claude", "website", "main").whole(); got != first || !bytes.Equal(file, whole) || last != `{"ok":true}` {
			t.Errorf("the next one after %s: %s, %d bytes of %d, %s", name, got, len(file), len(whole), last)
		}
	}
	ended("a client that goes", func() {
		v := r.export(t, "claude", "website", "main")
		v.next()
		io.CopyN(io.Discard, v.in, 1000)
		// nor does one that waits for its turn hold up another
		waits := r.export(t, "claude", "website", "main")
		waits.hangUp()
		v.hangUp()
	}, "failed] "+errHungUp.Error())
	ended("a client that takes nothing", func() {
		was := reviewSend
		reviewSend = 200 * time.Millisecond
		<-r.export(t, "claude", "website", "main").ended
		reviewSend = was
	}, "failed] "+errHungUp.Error())
	for at, c := range map[string]struct{ last, want string }{ // a stop cuts a message there, and the client gets the rest of it
		`"stream"`:          {jsonOf(cutOff), "failed] " + errStopping.Error()},
		"PACK":              {jsonOf(cutOff), "failed] " + errStopping.Error()},
		"\x00\x00\x00\x00{": {`{"ok":true}`, "executed] "},
	} {
		ended("a stop at "+at, func() {
			v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(conn net.Conn, p peer) {
				r.s.exportRepo(stopsAt{conn, at, stopAll}, p, request{Op: opRepoExport, Agent: "claude", Repo: "website", Branch: "main"})
			})
			if got, file, last := v.whole(); got != first || last != c.last || !bytes.HasPrefix(whole, file) || (len(file) == len(whole)) != (c.last == `{"ok":true}`) {
				t.Errorf("a stop at %q: %s, %d bytes of %d, %s", at, got, len(file), len(whole), last)
			}
		}, c.want)
	}
}
