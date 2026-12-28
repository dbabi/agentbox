package rootd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/webauthn"
)

// refRig is a clearRig with a tainted branch x of claude's project app, on which are two commits that nobody reviewed. Its rootd has a
// real agentbox-git, through a go-between.
type refRig struct {
	*clearRig
	dir, x string            // the repo, and the subject of x
	oids   map[string]string // main, x1 and x2 on it, which x is at, and x3, where a push can move it
	sock   string            // agentbox-git's own
	via    atomic.Pointer[func(asked map[string]any, answer []byte) []byte]
	closed chan string // what a clear asked last on each of its connections that is over
}

func newRefRig(t *testing.T) *refRig {
	t.Helper()
	r := &refRig{clearRig: newClearRig(t), closed: make(chan string, 100)}
	r.gitFn = func(m map[string]any) (map[string]any, error) { return svcCallFor("git", m, time.Minute) }
	r.dir, r.sock = r.repo(t, "app"), svcDir+"/svc-git.sock"
	file := func(text string) map[string]string { return map[string]string{"100644 a.txt": text} }
	r.oids = commitsIn(t, r.dir, made{name: "main", files: file("one\n")}, made{name: "x1", parents: []string{"main"}, files: file("two\n")},
		made{name: "x2", parents: []string{"x1"}, files: file("three\n")}, made{name: "x3", parents: []string{"x2"}, files: file("four\n")})
	gitIn(t, r.dir, "update-ref", "refs/heads/main", r.oids["main"])
	r.x = r.push(t, "app", claudeRef+"x", r.oids["x2"], r.oids["x1"], r.oids["x2"])
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		last, over := asked["closed"].(map[string]any)
		if !over {
			last = asked
		}
		call := str(last, "call")
		if last["cleared"] == true {
			call = "cleared"
		}
		switch {
		case !slices.Contains([]string{"ref.hold", "cleared", "ref.cleared"}, call): // a review's
			return answer
		case over:
			log.Print("agentbox-git gets the end of the connection")
			r.closed <- call
			return nil
		}
		log.Print("agentbox-git gets ", call)
		if via := r.via.Load(); via != nil {
			return (*via)(asked, answer)
		}
		return answer
	})
	return r
}

// clearX is a review of x that a human read and answered: the clear that waits for a signature.
func (r *refRig) clearX(t *testing.T) string {
	t.Helper()
	return pendingID(t, r.reviewOfRef(t, r.x, nil).pend(""))
}

// of is the taint of subject in auditd's ledger.
func (r *refRig) of(t *testing.T, subject string) string {
	t.Helper()
	for l := range strings.Lines(r.taints(t)) {
		if w := strings.Fields(l); w[0] == subject {
			return map[string]string{"1": "tainted", "0": "clean"}[w[1]] + " at epoch " + w[2]
		}
	}
	return "never tainted"
}

// xIs is the taint of x, and how many commits and branches agentbox-git lists as tainted.
func (r *refRig) xIs(t *testing.T) string {
	t.Helper()
	var commits, branches int
	must(t, r.marks.QueryRow(`SELECT (SELECT count(*) FROM tainted_commits), (SELECT count(*) FROM tainted_refs)`).Scan(&commits, &branches))
	return fmt.Sprintf("%s, listed %d and %d", r.of(t, r.x), commits, branches)
}

const (
	xTainted = "tainted at epoch 1, listed 2 and 1"
	xClean   = "clean at epoch 2, listed 0 and 0"
)

// take waits up to d for the repo, as a push does and a clear of another branch, and has it alone until the connection closes.
func (r *refRig) take(t *testing.T, d time.Duration) (net.Conn, error) {
	t.Helper()
	c, err := net.Dial("unix", r.sock)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(d))
	_, err = c.Write(svcLine(map[string]any{"call": "ref.hold", "agent": "claude", "project": "app", "ref": "refs/heads/main", "oid": gitIn(t, r.dir, "rev-parse", "main")}))
	must(t, err)
	line, err := readReply(c)
	if err != nil {
		c.Close()
	} else if string(line) != "{\"ok\":true}\n" {
		t.Fatalf("a hold of main: %s", line)
	}
	return c, err
}

// ended waits for the end of a clear's connection, and gives what the clear asked last on it.
func (r *refRig) ended(t *testing.T) string {
	t.Helper()
	select {
	case call := <-r.closed:
		return call
	case <-time.After(20 * time.Second):
		t.Error("a clear's connection to agentbox-git stays open")
		return ""
	}
}

// clears x again after a case, so what went wrong there was the case and not the rig.
func (r *refRig) worksNow(t *testing.T) {
	t.Helper()
	id := r.clearX(t)
	if rep := r.approve(t, id); rep["state"] != "executed" || !strings.HasPrefix(r.xIs(t), "clean ") || !strings.HasSuffix(r.xIs(t), ", listed 0 and 0") {
		t.Errorf("the next clear: %v, the branch is %s", rep, r.xIs(t))
	}
}

// #959: what the clear of a branch does, in this order. agentbox-git holds the branch from before the INTENT until its list is
// shorter. No cache is emptied, no task is blocked and nothing of the workspace is touched. The INTENT has what the human approved.
func TestRefClearOrder(t *testing.T) {
	r := newRefRig(t)
	id, ws := r.clearX(t), r.stands(t)
	if got := r.xIs(t); got != xTainted {
		t.Fatalf("before it the branch is %s", got)
	}
	got := r.steps(t, id, r.oids["x2"], func() {
		if rep := r.approve(t, id); rep["ok"] != true || rep["state"] != "executed" {
			t.Errorf("the clear: %v", rep)
		}
		r.ended(t)
	})
	want := []string{
		"journal: approved by boxadmin:ssh",
		"git: ref.hold",
		"journal: agentbox-git holds " + r.x + " at S",
		"record: INTENT taint.clear",
		"journal: auditd took the INTENT",
		"record: RESULT executed",
		"git: cleared",
		"journal: executed: " + r.x + " is clean at S, and 2 of its commits count as reviewed now",
		"git: the end of the connection",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the steps:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r.xIs(t) != xClean || r.stands(t) != ws || r.rowKind(id) != "ask executed  -" {
		t.Errorf("after it the branch is %s and the workspace %s, which was %s; the row %q", r.xIs(t), r.stands(t), ws, r.rowKind(id))
	}
	if v := r.s.taintOf([]string{r.x})[r.x]; v == nil || v.ContentID != r.oids["x2"] || v.ClearedBy != "boxadmin:ssh" {
		t.Errorf("auditd has %+v", v)
	}
	in, p := r.intentOf(id), r.loaded(t, id)
	var wantIn map[string]any
	must(t, json.Unmarshal([]byte(jsonOf(map[string]any{"opId": id, "name": "taint.clear", "origin": "admin", "signer": "boxadmin:ssh", "h": r.hOf(id), "agent": "claude",
		"task": "", "chain": p.Chain, "args": map[string]any{"subject": r.x, "contentId": r.oids["x2"]}, "bound": p.P.Bound, "taintEpochs": map[string]int64{r.x: 1},
		"sig": in["sig"], "ts": in["ts"]})), &wantIn))
	if !reflect.DeepEqual(in, wantIn) || in["ts"] == nil || in["sig"] == nil {
		t.Errorf("the INTENT:\n%s\nwant\n%s", jsonOf(in), jsonOf(wantIn))
	}
	r.push(t, "app", claudeRef+"x", r.oids["x3"], r.oids["x3"])
	if got := r.xIs(t); got != "tainted at epoch 3, listed 1 and 1" {
		t.Errorf("after the next tainted push the branch is %s", got)
	}
}

// #959: a push that runs when rootd asks for the hold ends first, and for that its hook needs rootd. So rootd answers it, with the
// database free, and a task of the agent starts too. Then the push is over, and the clear runs.
func TestRefClearWaits(t *testing.T) {
	r := newRefRig(t)
	id, task := r.clearX(t), r.live(t)
	push, err := r.take(t, time.Minute)
	must(t, err)
	if rep := r.approveOnly(t, r.key, id); rep["ok"] != true {
		t.Fatal(rep)
	}
	waits := func(when string) {
		t.Helper()
		if state, _ := r.state(id); state != "executing" || r.intents(id) != 0 || r.xIs(t) != xTainted {
			t.Errorf("%s: the row is %s with %d INTENTs, the branch %s", when, state, r.intents(id), r.xIs(t))
		}
	}
	eventually(func() bool { state, _ := r.state(id); return state == "executing" })
	waits("while the push runs")
	if rep := r.s.handle("resolve-git", peer{}, request{Op: "push.report", Task: task, Repo: "claude/app", Refs: []string{claudeRef + "z"}, Commits: 3}); rep["ok"] != true {
		t.Errorf("the push's hook gets %v", rep)
	}
	var commits int
	if err := r.s.db.QueryRow(`SELECT commits FROM task_registry WHERE task=?`, task).Scan(&commits); err != nil || commits != 3 {
		t.Errorf("rootd counts %d commits of the push, %v", commits, err)
	}
	if _, rep := r.startTaskOf(t); rep["ok"] != true {
		t.Errorf("a task.start: %v", rep)
	}
	waits("after all of that")
	push.Close()
	if r.wait(); r.rowKind(id) != "ask executed  -" || r.xIs(t) != xClean {
		t.Errorf("after the push the row is %q, the branch %s", r.rowKind(id), r.xIs(t))
	}
}

// #959: what stops the clear of a branch before its INTENT, each with its own reason. The branch stays as tainted as it was, and its
// next review clears it.
func TestRefClearRefusals(t *testing.T) {
	const again = ": run agentbox taint review ref:claude/app:refs/heads/agent/claude/x again"
	says := func(line string) func(*testing.T, *refRig) {
		return func(t *testing.T, r *refRig) {
			via := func(map[string]any, []byte) []byte {
				if line == "" {
					return nil
				}
				return []byte(line + "\n")
			}
			r.via.Store(&via)
			t.Cleanup(func() { r.via.Store(nil) })
		}
	}
	for _, c := range []struct {
		name, reason, error string
		wrong               func(t *testing.T, r *refRig) // until t ends
	}{
		{"a push that moved it", "STALE:ref_moved", "the branch moved after the review, or is gone" + again, func(t *testing.T, r *refRig) {
			r.push(t, "app", claudeRef+"x", r.oids["x3"], r.oids["x3"])
		}},
		{"a branch that is gone", "STALE:ref_moved", "the branch moved after the review, or is gone" + again, func(t *testing.T, r *refRig) {
			gitIn(t, r.dir, "update-ref", "-d", claudeRef+"x")
			t.Cleanup(func() { gitIn(t, r.dir, "update-ref", claudeRef+"x", r.oids["x2"]) })
		}},
		{"a repo that is gone", "STALE:ref_moved", "the branch moved after the review, or is gone" + again, func(t *testing.T, r *refRig) {
			must(t, os.Rename(r.dir, r.dir+".gone"))
			t.Cleanup(func() { must(t, os.Rename(r.dir+".gone", r.dir)) })
		}},
		{"a push that doesn't end", "BUSY", "a push or a merge of the repo still ran after 50ms" + again, func(t *testing.T, r *refRig) {
			_, err := r.take(t, time.Minute)
			must(t, err)
			lower(t, &holdTime, 50*time.Millisecond)
		}},
		{"no agentbox-git", "BROKER_UNAVAILABLE:git", "svc-git.sock: connect: no such file or directory" + again, func(t *testing.T, r *refRig) {
			lower(t, &svcDir, sockDir(t))
		}},
		{"an agentbox-git that hangs up", "BROKER_UNAVAILABLE:git", "agentbox-git: EOF" + again, says("")},
		{"one that says no", "BROKER_UNAVAILABLE:git", `agentbox-git: \x1b[31m/(a name holding a github-pat)` + again,
			says(`{"ok":false,"error":"\u001b[31m/ghp_abcdefghijklmnopqrstuvwxyz0123456789"}`)},
		{"one that says nothing clear", "BROKER_UNAVAILABLE:git", "agentbox-git: <nil>" + again, says(`{}`)},
		{"a taint that moved", "STALE:taint_moved", "the taint moved from epoch 1 to 9 after the review" + again, func(t *testing.T, r *refRig) {
			r.ledger(t, `UPDATE taint SET epoch=9 WHERE subject=?`, r.x)
		}},
		{"a taint that is gone", "STALE:taint_moved", "the taint moved from epoch 1 to 1 after the review" + again, func(t *testing.T, r *refRig) {
			r.ledger(t, `UPDATE taint SET tainted=0 WHERE subject=?`, r.x)
			t.Cleanup(func() { r.ledger(t, `UPDATE taint SET tainted=1 WHERE subject=?`, r.x) })
		}},
		{"a taint that moves after rootd looked", "STALE:taint_moved", "", func(t *testing.T, r *refRig) {
			ack := r.s.audit
			lower(t, &r.s.audit, func(m map[string]any) error {
				if m["type"] == "INTENT" {
					r.ledger(t, `UPDATE taint SET epoch=9 WHERE subject=?`, r.x)
				}
				return ack(m)
			})
		}},
		{"no answer from auditd", "AUDIT_UNAVAILABLE", "taint.subject: no answer for ref:claude/app:refs/heads/agent/claude/x", func(t *testing.T, r *refRig) {
			lower(t, &r.s.cfg.AuditSocket, r.s.cfg.AuditSocket+".gone")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRefRig(t)
			id := r.clearX(t)
			t.Run("then", func(t *testing.T) {
				c.wrong(t, r)
				was := r.xIs(t)
				rep := r.approve(t, id)
				why := fmt.Sprint(rep["error"])
				if rep["ok"] != false || rep["state"] != "refused" || rep["reason"] != c.reason || !strings.HasSuffix(why, c.error) || r.rowKind(id) != "ask refused "+c.reason+" -" {
					t.Errorf("%v, the row %q; want refused %s, %q", rep, r.rowKind(id), c.reason, c.error)
				}
				if now := r.xIs(t); r.intents(id) != 0 || now != was && c.error != "" {
					t.Errorf("%d INTENTs; the branch was %s and is %s", r.intents(id), was, now)
				}
				if strings.HasPrefix(c.reason, "STALE:") || c.reason == "AUDIT_UNAVAILABLE" { // rootd had an answer to its ref.hold, and hung up
					if last := r.ended(t); last != "ref.hold" {
						t.Errorf("the last that agentbox-git got is %s", last)
					}
				}
			})
			r.worksNow(t)
		})
	}
}

// #959: what goes wrong once auditd has the INTENT. No late clear: rootd sends the RESULT executed only while it knows that no push can
// move the branch. In each case the RESULT says failed in the end, the branch stays tainted, and agentbox-git keeps its list.
func TestRefClearFails(t *testing.T) {
	for _, c := range []struct {
		name, x, error string
		then           func(t *testing.T, r *refRig, hangUp func()) // as auditd has the INTENT
	}{
		{"agentbox-git ends the hold", xTainted, "agentbox-git doesn't hold the branch any more, 0s after its answer", func(_ *testing.T, _ *refRig, hangUp func()) { hangUp() }},
		{"the hold is too old", xTainted, "agentbox-git doesn't hold the branch any more, 0s after its answer", func(*testing.T, *refRig, func()) { holdTime = 0 }},
		{"a taint comes in between", "tainted at epoch 2, listed 2 and 1", "auditd didn't clear ref:claude/app:refs/heads/agent/claude/x: taint_moved: the subject's epoch moved after the INTENT; it stays tainted",
			func(t *testing.T, r *refRig, _ func()) {
				if err := r.s.audit(map[string]any{"type": "TAINT", "subject": r.x, "source": "proxy:x"}); err != nil {
					t.Error(err)
				}
			}},
		{"auditd refuses the RESULT", xTainted, "auditd refused the RESULT: BAD_RECORD x", func(_ *testing.T, r *refRig, _ func()) {
			q := r.s.auditQ
			r.s.auditQ = func(m map[string]any) (map[string]any, error) {
				if m["type"] == "RESULT" && m["status"] == "executed" {
					return map[string]any{"ok": false, "code": "BAD_RECORD", "detail": "x"}, nil
				}
				return q(m)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRefRig(t)
			id := r.clearX(t)
			hangUp := make(chan func(), 1)
			via := func(asked map[string]any, answer []byte) []byte {
				if str(asked, "call") == "ref.hold" {
					hangUp <- asked["hangUp"].(func())
				}
				return answer
			}
			r.via.Store(&via)
			lower(t, &holdTime, holdTime)
			was, q := holdTime, r.s.auditQ
			r.s.cfg.SealCrash = func(point string) {
				if point == "pending.intent" {
					c.then(t, r, <-hangUp)
				}
			}
			rep := r.approve(t, id)
			r.s.cfg.SealCrash, holdTime, r.s.auditQ = nil, was, q
			r.via.Store(nil)
			why := regexp.MustCompile(`\S+ after its answer`).ReplaceAllString(fmt.Sprint(rep["error"]), "0s after its answer") // a slow machine takes longer
			if rep["ok"] != false || rep["state"] != "failed" || why != c.error || r.rowKind(id) != "ask failed EFFECT_FAILED -" || r.xIs(t) != c.x {
				t.Errorf("%v, the row %q, the branch %s; want %q and %s", rep, r.rowKind(id), r.xIs(t), c.error, c.x)
			}
			if intent, status, err := r.s.opState(id); err != nil || !intent || status != "failed" {
				t.Errorf("auditd has an INTENT: %v, with the RESULT %q, %v", intent, status, err)
			}
			if last := r.ended(t); last != "ref.hold" {
				t.Errorf("the last that agentbox-git got is %s", last)
			}
			r.worksNow(t)
		})
	}
}

// #959: auditd's answer to the RESULT is lost. It may still take the RESULT, so the branch stays held, and the row says neither until
// the sweep knows. If auditd cleared the branch, that takes agentbox-git's word too. The hold is over by itself after a while.
func TestRefClearLostAnswer(t *testing.T) {
	for _, c := range []struct {
		name          string
		took, tainted bool // auditd gets the RESULT, and a TAINT before it
		row, x        string
	}{
		{"auditd took it", true, false, "ask executed  -", "clean at epoch 2, listed 0 and 1"},
		{"auditd took it and cleared nothing", true, true, "ask failed EFFECT_FAILED -", "tainted at epoch 2, listed 2 and 1"},
		{"auditd never got it", false, false, "ask failed EFFECT_FAILED -", xTainted},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRefRig(t)
			id := r.clearX(t)
			q := r.s.auditQ
			r.s.auditQ = func(m map[string]any) (map[string]any, error) {
				if m["type"] != "RESULT" {
					return q(m)
				}
				if c.tainted {
					if err := r.s.audit(map[string]any{"type": "TAINT", "subject": r.x, "source": "proxy:x"}); err != nil {
						t.Error(err)
					}
				}
				if c.took {
					q(m)
				}
				return nil, errors.New("no answer")
			}
			rep := r.approve(t, id)
			r.s.auditQ = q
			if rep["ok"] != false || rep["state"] != "executing" {
				t.Errorf("the clear: %v", rep)
			}
			open := func(when string) {
				t.Helper()
				state, _ := r.state(id)
				_, err := r.take(t, 300*time.Millisecond)
				if state != "executing" || !errors.Is(err, os.ErrDeadlineExceeded) || !strings.HasSuffix(r.xIs(t), ", listed 2 and 1") {
					t.Errorf("%s the row is %s, a push gets %v, the branch is %s", when, state, err, r.xIs(t))
				}
			}
			open("before the sweep")
			if c.took && !c.tainted {
				t.Run("no agentbox-git", func(t *testing.T) {
					lower(t, &svcDir, sockDir(t))
					r.s.sweep()
					r.wait()
				})
				open("after a sweep without agentbox-git")
			}
			r.s.sweep()
			if r.wait(); r.rowKind(id) != c.row || r.xIs(t) != c.x {
				t.Errorf("after the sweep the row is %q, want %q; the branch %s, want %s", r.rowKind(id), c.row, r.xIs(t), c.x)
			}
		})
	}

	r := newRefRig(t)
	p := r.loaded(t, r.clearX(t))
	x, _ := refClearOf(p)
	h, no := r.s.holdRef("pnd_x", x)
	if no != nil {
		t.Fatal(no)
	}
	start := time.Now()
	lower(t, &holdTime, 20*time.Millisecond)
	h.keep()
	h.end() // the row's execution is over
	if last := r.ended(t); last != "ref.hold" || time.Since(start) < 40*time.Millisecond {
		t.Errorf("a hold that is kept ends after %v", time.Since(start))
	}
}

// #959: rootd dies in the middle of the clear of a branch. Its next start says what became of it, and it is executed only if auditd
// cleared the branch. Then agentbox-git has to know too, which starts after rootd: until the sweep has its word, the row stays open.
// The branch's own row on agentbox-git's list stays, since a push may have moved the branch meanwhile.
func TestRefClearCrash(t *testing.T) {
	for _, c := range []struct {
		point, atStart, row, x string
		held                   bool // when it dies
	}{
		{"pending.claimed", "refused", "ask refused BUSY -", xTainted, false},
		{"pending.intent", "failed", "ask failed EFFECT_FAILED -", xTainted, true},
		{"pending.effect", "failed", "ask failed EFFECT_FAILED -", xTainted, true},
		{"taint.clear.applied", "executing", "ask executed  -", "clean at epoch 2, listed 0 and 1", true},
	} {
		t.Run(c.point, func(t *testing.T) {
			r := newRefRig(t)
			id := r.clearX(t)
			fired := r.crashAt(c.point)
			r.approveOnly(t, r.key, id)
			if r.wait(); !fired() {
				t.Fatal("it never died")
			}
			if c.held && r.ended(t) != "ref.hold" {
				t.Error("it told agentbox-git before it died")
			}
			r.s.cfg.SealCrash = nil
			for _, step := range []struct {
				name string
				do   func()
			}{{"rootd's start", r.s.reconcileStart}, {"a sweep before agentbox-git is up", func() { r.s.sweepRows(`NOT (` + lateRows + `)`) }}} {
				step.do()
				r.wait()
				if state, _ := r.state(id); state != c.atStart || !strings.HasSuffix(r.xIs(t), ", listed 2 and 1") || len(r.closed) != 0 {
					t.Errorf("after %s the row is %s, want %s; the branch %s; agentbox-git was asked %d times", step.name, state, c.atStart, r.xIs(t), len(r.closed))
				}
			}
			for _, when := range []string{"the sweep", "another start and sweep"} {
				r.s.sweep()
				if r.wait(); r.rowKind(id) != c.row || r.xIs(t) != c.x {
					t.Errorf("after %s the row is %q, want %q; the branch %s, want %s", when, r.rowKind(id), c.row, r.xIs(t), c.x)
				}
				r.s.reconcileStart()
			}
			if intent, status, err := r.s.opState(id); err != nil || intent != c.held || intent && status != strings.Fields(c.row)[1] {
				t.Errorf("auditd has an INTENT: %v, with the RESULT %q, %v", intent, status, err)
			}
			if _, err := r.take(t, 20*time.Second); err != nil {
				t.Errorf("a push after it: %v", err)
			}
		})
	}

	// one that is approved as rootd stops waits for agentbox-git too: without it the clear would be refused
	r := newRefRig(t)
	id := r.clearX(t)
	r.s.stopping.Store(true)
	r.approveOnly(t, r.key, id)
	r.wait()
	r.s.stopping.Store(false)
	r.s.reconcileStart()
	r.s.sweepRows(`NOT (` + lateRows + `)`)
	if r.wait(); r.rowKind(id) != "ask approved  plain" || len(r.closed) != 0 {
		t.Errorf("before agentbox-git is up the row is %q, and agentbox-git was asked %d times", r.rowKind(id), len(r.closed))
	}
	r.s.sweep()
	if r.wait(); r.rowKind(id) != "ask executed  -" || r.xIs(t) != xClean {
		t.Errorf("then the row is %q, the branch %s", r.rowKind(id), r.xIs(t))
	}
}

// #959: a clear runs only for the branch and commit of a review, of the agent it names, and only with the signature of an approver's SSH
// key. Each row differs in one thing from the last one, which runs. For none of the others is agentbox-git asked.
func TestRefClearWho(t *testing.T) {
	r := newRefRig(t)
	edit := func(old, new string) func(string) reply {
		return func(id string) reply { r.edit(t, id, old, new); return r.approve(t, id) }
	}
	at, epochs := `"contentId":"`+r.oids["x2"], `"taintEpochs":{"`+r.x+`":`
	phone, _ := r.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	for _, c := range []struct {
		name string
		run  func(id string) reply
	}{
		{"another agent's branch", edit(r.x, "ref:codex/app:refs/heads/agent/codex/x")},
		{"a ref that no task pushes", edit("refs/heads/agent/claude/x", "refs/heads/x")},
		{"a snapshot's id", edit(at, `"contentId":"`+ids.New(ids.Snap))},
		{"a short commit id", edit(at, at[:len(at)-1])},
		{"two epochs", edit(epochs+"1", epochs+"2")},
		{"a second subject", edit(epochs+"1", epochs+`1,"workspace:claude#1":1`)},
		{"no signature", func(id string) reply { return r.runAs(t, id, "boxadmin:ssh", nil) }},
		{"a phone's", func(id string) reply {
			return r.runAs(t, id, "boxadmin:pk:"+sha(string(phone.CredID)), `{"kind":"ssh","armored":"x"}`)
		}},
		{"", func(id string) reply { return r.approve(t, id) }},
	} {
		id := r.clearX(t)
		rep := c.run(id)
		if c.name == "" {
			if rep["state"] != "executed" || r.xIs(t) != xClean || r.ended(t) != "cleared" {
				t.Errorf("the row of a review: %v, the branch %s", rep, r.xIs(t))
			}
		} else if rep["ok"] != false || r.rowKind(id) != "ask refused EFFECT_FAILED -" || r.intents(id) != 0 || r.xIs(t) != xTainted || len(r.closed) != 0 {
			t.Errorf("%s: %v, the row %q, %d INTENTs, the branch %s, agentbox-git asked %d times", c.name, rep, r.rowKind(id), r.intents(id), r.xIs(t), len(r.closed))
		}
	}
}

// #959: what a clear changes for a merge. main is tainted by the merge of a tainted branch, and the approval's page says so before it.
// It isn't by the merge of a cleared one, and then a main that was tainted before stays that. The clear of main itself makes it clean: its
// page says that a merge tainted it, and no push. The next merge of a tainted branch taints it anew.
func TestRefClearMerges(t *testing.T) {
	const main, line = "ref:claude/app:refs/heads/main", "this merge taints main; to avoid it, clear the branch first: agentbox taint review claude"
	r := newRefRig(t)
	merge := func(name string, tainted bool, want string) {
		t.Helper()
		args := map[string]any{"p": "app", "srcOid": r.oids[name], "dstOid": gitIn(t, r.dir, "rev-parse", "main")}
		id := denialOf(t, "repo.merge", args, r.opIn(r.live(t), "repo.merge", args)).ID
		warned := slices.Contains(r.shownFor(t, id).Fields, line)
		if rep := r.approve(t, id); rep["state"] != "executed" || warned != tainted || r.of(t, main) != want {
			t.Errorf("the merge of %s: %v; its page warns: %v, want %v; main is %s, want %s", name, rep, warned, tainted, r.of(t, main), want)
		}
		if rep := r.s.pendingGet(id); rep["state"] != "executed" || rep["left"] != nil {
			t.Errorf("a merge that ran says what is still tainted: %v", rep["left"])
		}
	}
	clears := func(subject string) (page string) {
		t.Helper()
		v := r.reviewOfRef(t, subject, nil)
		if rep := r.approve(t, pendingID(t, v.pend(""))); rep["state"] != "executed" {
			t.Errorf("the clear of %s: %v", subject, rep)
		}
		return v.page
	}
	merge("x2", true, "tainted at epoch 1")
	gitIn(t, r.dir, "update-ref", "refs/heads/main", r.oids["main"])
	clears(r.x)
	merge("x2", false, "tainted at epoch 1") // as it was
	page := clears(main)
	if got := r.of(t, main); got != "clean at epoch 2" {
		t.Errorf("after its clear main is %s", got)
	}
	if want := "== commits: 0 ==\nno new commit: a merge or an import tainted main, but each commit of main that came from a tainted task has been reviewed\n"; page != want {
		t.Errorf("the page of main:\n%s\nwant\n%s", page, want)
	}
	gitIn(t, r.dir, "update-ref", "refs/heads/main", r.oids["main"])
	merge("x2", false, "clean at epoch 2")
	r.push(t, "app", claudeRef+"x", r.oids["x3"], r.oids["x3"])
	merge("x3", true, "tainted at epoch 3")
}

// #959: the approval that rootd stores for a merge says whether the merge taints main, and that is what the merge then does. After the
// branch is cleared, a merge of the same commit doesn't. An answer that lacks it leaves it open, and never says "no".
func TestMergeTaintsMain(t *testing.T) {
	r := newReviewRig(t)
	r.gitFn = func(m map[string]any) (map[string]any, error) { return svcCallFor("git", m, time.Minute) }
	repo := r.repo(t, "app")
	ids := commitsIn(t, repo, made{name: "main", files: map[string]string{"100644 a": "a\n"}},
		made{name: "clean", parents: []string{"main"}, files: map[string]string{"100644 b": "b\n"}},
		made{name: "bad", parents: []string{"main"}, files: map[string]string{"100644 c": "c\n"}},
		made{name: "on bad", parents: []string{"bad"}, files: map[string]string{"100644 d": "d\n"}},
		made{name: "at", parents: []string{"main"}, files: map[string]string{"100644 e": "e\n"}})
	gitIn(t, repo, "update-ref", "refs/heads/main", ids["main"])
	for _, name := range []string{"clean", "at"} {
		gitIn(t, repo, "update-ref", claudeRef+name, ids[name])
	}
	gitIn(t, repo, "update-ref", claudeRef+"on-bad", ids["on bad"])
	bad := r.push(t, "app", claudeRef+"bad", ids["bad"], ids["bad"])
	r.push(t, "app", claudeRef+"moved", ids["at"]) // tainted, but the commit was there before
	// ask gives what the approval of a merge of the commit name says
	ask := func(name string) (string, any) {
		t.Helper()
		args := map[string]any{"p": "app", "srcOid": ids[name], "dstOid": gitIn(t, repo, "rev-parse", "refs/heads/main")}
		d := denialOf(t, "repo.merge", args, r.opIn(r.live(t), "repo.merge", args))
		b, _ := (&deployRig{gitRig: r.gitRig}).boundOf(t, d.ID)
		return d.ID, b["taintsMain"]
	}
	for _, c := range []struct {
		name string
		want bool
	}{{"clean", false}, {"on bad", true}, {"at", true}} {
		gitIn(t, repo, "update-ref", "refs/heads/main", ids["main"])
		id, says := ask(c.name)
		rep := r.approve(t, id)
		out, _ := rep["result"].(map[string]any)
		if says != c.want || rep["state"] != "executed" || out["tainted"] != c.want {
			t.Errorf("%s: the approval says %v and the merge %v, want %v", c.name, says, rep, c.want)
		}
	}
	gitIn(t, repo, "update-ref", "refs/heads/main", ids["main"])
	_, err := svcCallFor("git", map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "oid": ids["bad"]}, time.Minute)
	must(t, err)
	if _, says := ask("on bad"); says != false {
		t.Errorf("after the clear of %s the approval says %v", bad, says)
	}
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		return bytes.Replace(answer, []byte("taintsMain"), []byte("other"), 1)
	})
	if _, says := ask("on bad"); says != "" {
		t.Errorf("without an answer the approval says %v", says)
	}
}

// #959: rootd trusts a hold for half the time that agentbox-git keeps it, so a RESULT that is slow on its way still finds the branch held.
func TestRefHoldAge(t *testing.T) {
	l, err := net.Listen("unix", sockDir(t)+"/s")
	must(t, err)
	defer l.Close()
	c, err := net.Dial("unix", l.Addr().String())
	must(t, err)
	defer c.Close()
	theirs, err := l.Accept()
	must(t, err)
	h := &refHold{gitReader: &gitReader{c: c}}
	for age, open := range map[time.Duration]bool{0: true, holdTime - 10*time.Second: true, holdTime + time.Second: false, 2*holdTime - time.Second: false} {
		if h.at = time.Now().Add(-age); h.open() != open {
			t.Errorf("%v after agentbox-git's answer the hold counts: %v", age, !open)
		}
	}
	theirs.Close()
	h.at = time.Now()
	if !eventually(func() bool { return !h.open() }) {
		t.Error("a hold that agentbox-git ended counts")
	}
}

// #959: what can still taint the next task of an agent once a clear of it ran: its branches, its own workspace, and those of the other
// active agents, in this order. pending.get says it of a clear that ran, as of now, and of no other row; taint.left at any time. If
// agentbox-git or auditd doesn't answer for one, it says so, and lists the others.
func TestTaintLeft(t *testing.T) {
	r := newRefRig(t)
	y := r.push(t, "app", claudeRef+"y", r.oids["x3"], r.oids["x3"])
	others := map[string]string{}
	for i, name := range []string{"codex", "gone", "fresh"} {
		a, err := accounts.Add(r.s.db, name, 1<<30, time.Unix(int64(i), 0))
		must(t, err)
		others[name] = accounts.WorkspaceSubject(name, a.UID())
	}
	for _, name := range []string{"codex", "gone"} {
		must(t, r.s.audit(map[string]any{"type": "TAINT", "subject": others[name], "source": "bus:claude:x"}))
	}
	_, err := accounts.Retire(r.s.db, "gone", time.Now(), nil)
	must(t, err)

	says := func(rep reply) string { // the reply as the CLI reads it
		var m map[string]any
		must(t, json.Unmarshal(encode(rep), &m))
		if m["ok"] != true {
			return fmt.Sprint(m)
		}
		left, has := m["left"].([]any)
		if !has {
			return "nothing said"
		}
		text := fmt.Sprint(left)
		if n, has := m["leftMore"]; has {
			text += fmt.Sprintf(" and %v more", n)
		}
		return strings.TrimSpace(text + map[bool]string{true: " and one can be missing"}[m["leftUnknown"] == true])
	}
	ask := func() string { return says(r.s.admin(request{Op: "taint.left", Agent: "claude"}, peer{})) }
	list := func(subjects ...string) string { return "[" + strings.Join(subjects, " ") + "]" }
	want := func(when, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s\nwant %s", when, got, want)
		}
	}
	want("before a clear", ask(), list(r.x, y, undoWS, others["codex"]))
	id := r.clearX(t)
	want("a clear that waits", says(r.s.pendingGet(id)), "nothing said")
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("the clear of x: %v", rep)
	}
	want("x is clean", says(r.s.pendingGet(id)), list(y, undoWS, others["codex"]))
	ws, _ := r.waits(t)
	want("a review of the workspace", says(r.s.pendingGet(ws)), "nothing said")
	if rep := r.approve(t, ws); rep["state"] != "executed" {
		t.Fatalf("the clear of the workspace: %v", rep)
	}
	want("the workspace too", says(r.s.pendingGet(ws)), list(y, others["codex"]))
	want("the first clear, asked again", says(r.s.pendingGet(id)), list(y, others["codex"]))
	want("another agent's", says(r.s.admin(request{Op: "taint.left", Agent: "codex"}, peer{})), list(others["codex"]))

	// a tainted task can push thousands of branches, and an answer names 50 of them
	var many []string
	for i := range 51 {
		many = append(many, r.push(t, "app", fmt.Sprintf("%sy%02d", claudeRef, i), r.oids["x3"], r.oids["x3"]))
	}
	want("52 branches", ask(), list(append(append([]string{y}, many[:49]...), others["codex"])...)+" and 2 more")
	for i, b := range many {
		if i > 48 {
			r.ledger(t, `UPDATE taint SET tainted=0, epoch=epoch+1, cleared_at=9 WHERE subject=?`, b)
		}
	}
	want("50 branches", ask(), list(append(append([]string{y}, many[:49]...), others["codex"])...))
	for _, b := range many {
		r.ledger(t, `UPDATE taint SET tainted=0, epoch=epoch+1, cleared_at=9 WHERE subject=?`, b)
	}

	socket := r.s.cfg.AuditSocket
	t.Run("agentbox-git is down", func(t *testing.T) {
		lower(t, &svcDir, sockDir(t))
		want("no answer about branches", says(r.s.pendingGet(ws)), list(others["codex"])+" and one can be missing")
	})
	t.Run("auditd is silent about codex", func(t *testing.T) {
		lower(t, &r.s.cfg.AuditSocket, relay(t, socket, func(asked map[string]any, answer []byte) []byte {
			if str(asked, "subject") == others["codex"] {
				return nil
			}
			return answer
		}))
		want("no answer about codex", ask(), list(y)+" and one can be missing")
	})
	t.Run("auditd is down", func(t *testing.T) {
		lower(t, &r.s.cfg.AuditSocket, sockDir(t)+"/none")
		want("no answer at all", ask(), "[] and one can be missing")
	})
	for _, s := range []string{y, others["codex"]} {
		r.ledger(t, `UPDATE taint SET tainted=0, epoch=epoch+1, cleared_at=9 WHERE subject=?`, s)
	}
	want("all is clean", says(r.s.pendingGet(id)), "[]")
	r.s.db.Close()
	want("a rootd.db that can't be read", ask(), "[] and one can be missing")
}
