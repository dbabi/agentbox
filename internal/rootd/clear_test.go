package rootd

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/treediff"
	"agentbox/internal/webauthn"
	"agentbox/internal/wsfs"
)

// clearRig is a reviewRig with one module in claude's Go store. The proxy doesn't run until a test gives it an answer.
type clearRig struct {
	*reviewRig
	proxy func() (map[string]any, error)
	asked atomic.Int32 // purges that the proxy got
}

func newClearRig(t *testing.T) *clearRig {
	t.Helper()
	r := &clearRig{reviewRig: newReviewRig(t)}
	r.s.proxyActive = func() (bool, error) { return r.proxy != nil, nil }
	svc := r.s.tasks.cfg.Svc
	r.s.tasks.cfg.Svc = func(name string, req map[string]any) (map[string]any, error) {
		if name != "proxy" || r.proxy == nil {
			return svc(name, req)
		}
		if fmt.Sprint(req) != "map[agent:claude call:cache.purge]" {
			t.Errorf("rootd asks the proxy for %v", req)
		}
		r.asked.Add(1)
		return r.proxy()
	}
	lower(t, &ownerOf, func(p string) (uint32, error) { _, err := os.Lstat(p); return 70001, err }) // claude's
	must(t, os.MkdirAll(r.home(), 0o700))
	r.put(t, "a.txt", "one\n")
	r.fill(t)
	return r
}

// home is claude's session home, whose control paths count too.
func (r *clearRig) home() string {
	return attach.AgentPaths(r.s.attachRoot(), "claude", "").SessionHome
}

func storeOf(agent string) string { return cacheOf(accounts.Agent{Name: agent}) }

// fill puts one module in claude's Go store.
func (r *clearRig) fill(t *testing.T) {
	t.Helper()
	must(t, os.MkdirAll(storeOf("claude"), 0o700), os.WriteFile(filepath.Join(storeOf("claude"), "module"), nil, 0o600))
}

// modules is what claude's Go store holds.
func (r *clearRig) modules() string {
	es, err := os.ReadDir(storeOf("claude"))
	if err != nil {
		return "no store"
	}
	return many(int64(len(es)), "module")
}

// waits is a review that a human read and answered: the clear that waits for a signature, and its S.
func (r *clearRig) waits(t *testing.T) (id, snap string) {
	t.Helper()
	v := r.review(t)
	return pendingID(t, v.pend(v.head.ControlDigest)), v.head.Snapshot
}

// stands is claude's workspace and what rootd has beside it: the taint and its epoch in auditd, the task block, the copies and the
// Go store.
func (r *clearRig) stands(t *testing.T) string {
	t.Helper()
	v := r.s.taintOf([]string{undoWS})[undoWS]
	if v == nil {
		t.Fatal("no answer about the workspace")
	}
	copies, _ := filepath.Glob(r.ws + ".undo-*")
	return fmt.Sprintf("%s at epoch %d, block %q, %d copies, %s", map[bool]string{true: "tainted", false: "clean"}[v.Tainted], v.Epoch, r.block(), len(copies), r.modules())
}

// swaps is how often a workspace was exchanged so far.
func (r *clearRig) swaps() int { return r.fb.count("exchange") }

// steps is all that do does, in order: the calls of btrfs, each with whether the task block and the workspace's lock are held, the
// records, what the journal says of row id, and what a clear asks agentbox-git (refRig). It has P for the row, S for the snapshot, W for
// the workspace and D for its digest.
func (r *clearRig) steps(t *testing.T, id, snap string, do func()) []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	add := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, s)
	}
	r.fb.before = func(call string) {
		if unlock := r.s.tasks.wsLock(undoWS, time.Millisecond); unlock != nil {
			unlock()
		} else if r.block() == "undo:"+id {
			call += " (held)"
		}
		add("btrfs: " + call)
	}
	ack, q := r.s.audit, r.s.auditQ
	record := func(m map[string]any) {
		if m["type"] == "INTENT" {
			add(fmt.Sprint("record: INTENT ", m["name"]))
		} else if m["type"] == "RESULT" {
			add(fmt.Sprint("record: RESULT ", m["status"]))
		} else if m["type"] == "DENY" { // no task asked for a clear, and an auditd with a full disk takes none
			add(fmt.Sprint("record: DENY ", m["code"]))
		}
	}
	r.s.audit = func(m map[string]any) error { record(m); return ack(m) }
	r.s.auditQ = func(m map[string]any) (map[string]any, error) { record(m); return q(m) }
	was := log.Writer()
	log.SetOutput(writes(func(line string) {
		if _, says, ok := strings.Cut(line, "pending "+id+": "); ok {
			add("journal: " + strings.TrimSpace(says))
		} else if _, says, ok := strings.Cut(line, "agentbox-git gets "); ok {
			add("git: " + strings.TrimSpace(says))
		}
	}))
	defer func() { r.fb.before, r.s.audit, r.s.auditQ = nil, ack, q; log.SetOutput(was) }()
	digest := r.digest(t)
	do()
	mu.Lock()
	defer mu.Unlock()
	names := strings.NewReplacer(id, "P", snap, "S", r.ws, "W", digest, "D")
	for i, s := range got {
		got[i] = names.Replace(s)
	}
	return got
}

type writes func(string)

func (w writes) Write(b []byte) (int, error) { w(string(b)); return len(b), nil }

// #910: the calls, the records and the journal's lines of one clear, in this order. A human who reads the journal finds each step
// under the id that the laptop signed, and nothing after the first line runs without the agent's task block and the workspace's
// lock. The INTENT has what the human approved.
func TestClearOrder(t *testing.T) {
	r := newClearRig(t)
	r.put(t, "CLAUDE.md", "be brief\n")
	id, snap := r.waits(t)
	digest := r.digest(t)
	was, err := os.Stat(r.ws)
	must(t, err)
	got := r.steps(t, id, snap, func() {
		if rep := r.approve(t, id); rep["ok"] != true || rep["state"] != "executed" {
			t.Errorf("the clear: %v", rep)
		}
	})
	want := []string{
		"journal: approved by boxadmin:ssh",
		"journal: holds the task block of claude and the lock of workspace:claude#1",
		"journal: workspace:claude#1 is as reviewed: epoch 1, tree digest D",
		"record: INTENT cache.purge",
		"btrfs: delete store-claude (held)",
		"record: RESULT executed",
		"journal: the Go cache of claude is empty",
		"record: INTENT taint.clear",
		"journal: auditd took the INTENT",
		"btrfs: snapshot S claude.undo-S ro=false (held)",
		"journal: copied S to W.undo-S",
		"btrfs: exchange claude.undo-S claude (held)",
		"journal: W is the copy of S now",
		"btrfs: delete claude.undo-S (held)",
		"journal: deleted the replaced workspace",
		"record: RESULT executed",
		"journal: accepted the 1 control path of S",
		"journal: executed: workspace:claude#1 is clean, and S is the base of its next review",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the steps:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	is, err := os.Stat(r.ws)
	must(t, err)
	if s := r.stands(t); s != `clean at epoch 2, block "", 0 copies, 0 modules` || os.SameFile(was, is) || r.digest(t) != digest || r.rowKind(id) != "ask executed  -" {
		t.Errorf("after it: %s, the row %q; the same tree: %v, an equal one: %v", s, r.rowKind(id), os.SameFile(was, is), r.digest(t) == digest)
	}
	if v := r.s.taintOf([]string{undoWS, "snap:" + snap}); v[undoWS].ContentID != snap || v[undoWS].ClearedBy != "boxadmin:ssh" || v["snap:"+snap].Tainted || v["snap:"+snap].Epoch != 2 {
		t.Errorf("auditd has %+v and %+v", v[undoWS], v["snap:"+snap])
	}

	in, p := r.intentOf(id), r.loaded(t, id)
	sig, _ := in["sig"].(map[string]any)
	var wantIn map[string]any
	must(t, json.Unmarshal([]byte(jsonOf(map[string]any{"opId": id, "name": "taint.clear", "origin": "admin", "signer": "boxadmin:ssh", "h": r.hOf(id), "agent": "claude",
		"task": "", "chain": p.Chain, "args": map[string]any{"subject": undoWS, "contentId": snap}, "bound": p.P.Bound, "taintEpochs": map[string]int64{undoWS: 1},
		"sig": in["sig"], "ts": in["ts"]})), &wantIn))
	if !reflect.DeepEqual(in, wantIn) || in["ts"] == nil || sig["kind"] != "ssh" || len(str(p.bound, "controlDigest")) != 64 {
		t.Errorf("the INTENT:\n%s\nwant\n%s", jsonOf(in), jsonOf(wantIn))
	}
}

// #910: while a clear has the agent nothing of it starts: a task.start is refused attach_blocked, and so are an attach and an undo, and
// attach rescan, which keeps the block, says that a clear runs. No account step runs either, so the agent can't be removed and added
// again under the exchange, and no credential scan, which would find two trees. After the RESULT a task starts, and so does an attach.
func TestClearBlock(t *testing.T) {
	r := newClearRig(t)
	task := r.run(t, func() { r.put(t, "b.txt", "two\n") })
	r.taint(t)
	id, _ := r.waits(t)
	var during []string
	r.fb.before = func(call string) {
		if !strings.HasPrefix(call, "exchange") {
			return
		}
		_, rep := r.startTaskOf(t)
		err := attach.Begin(r.s.db, "claude", ids.New(ids.Session), time.Now())
		res := r.s.rescan("claude", true)
		can := func(mu *sync.Mutex) bool {
			if !mu.TryLock() {
				return false
			}
			mu.Unlock()
			return true
		}
		during = append(during, fmt.Sprint(rep["reason"]), fmt.Sprint(err), fmt.Sprint(res["blocked"], " ", res["error"]), fmt.Sprint(r.undo(task)["error"]), r.block(),
			fmt.Sprint("an account step: ", can(&r.s.agentMu)), fmt.Sprint("a scan: ", can(r.s.tasks.scanLock(undoWS))))
	}
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("the clear: %v", rep)
	}
	r.fb.before = nil
	if want := []string{"attach_blocked", attach.ErrLive.Error(), "true a taint clear of this agent is running: rescan after it ends", "undo: " + undoBusy("claude").Error(),
		"undo:" + id, "an account step: false", "a scan: false"}; !slices.Equal(during, want) {
		t.Errorf("in the middle of it:\n%q\nwant\n%q", during, want)
	}
	live, rep := r.startTaskOf(t)
	if rep["ok"] != true {
		t.Errorf("a task.start after the RESULT: %v", rep)
	}
	r.end(t, live)
	if err := attach.Begin(r.s.db, "claude", ids.New(ids.Session), time.Now()); err != nil {
		t.Errorf("an attach after the RESULT: %v", err)
	}
}

// #910: a task's approved restore of the same workspace waits for a clear that runs as the task ends, and goes on as soon as the clear is
// over, not at the next sweep.
func TestClearThenRestore(t *testing.T) {
	r := newClearRig(t)
	maker := r.live(t)
	_, snap := r.snapOf(maker)
	r.end(t, maker)
	r.put(t, "b.txt", "two\n")
	id, _ := r.waits(t)
	task := r.live(t)
	_, restore := r.restoreAsk(t, task, snap)
	if rep := r.approve(t, restore); rep["state"] != "approved" {
		t.Fatalf("the restore, while its task runs: %v", rep)
	}
	r.end(t, task)
	r.fb.fail = func(call string) error {
		if !strings.HasPrefix(call, "exchange") || r.fb.count("exchange") > 1 {
			return nil
		}
		if rep := r.nextRun(t, restore, func() { r.s.taskEnded(task) }); rep["state"] != "approved" {
			t.Errorf("the restore, during the clear: %v", rep)
		}
		return errors.New("btrfs: no exchange") // so the clear ends without effect, and the taint is the one that the restore bound
	}
	if rep := r.approve(t, id); rep["state"] != "failed" {
		t.Errorf("the clear: %v", rep)
	}
	r.wait()
	if got := r.rowKind(restore); got != "ask executed  -" || exists(filepath.Join(r.ws, "b.txt")) {
		t.Errorf("the restore, after the clear: %q", got)
	}
}

// #910: an account step that starts between the purge and the swap, such as agent.remove. The clear waits for it, but not for ever, and
// looks again: once the agent is gone, or is a new one, nothing is swapped.
func TestClearAccountStep(t *testing.T) {
	for _, c := range []struct {
		name        string
		ends        bool
		after       func(Accounts) Accounts
		row, stands string
		swaps       int
	}{
		{"one that goes on", false, nil, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`, 0},
		{"one that ends", true, func(a Accounts) Accounts { return a }, "ask executed  -", `clean at epoch 2, block "", 0 copies, 0 modules`, 1},
		{"agent.remove", true, func(Accounts) Accounts { return noAccounts{} }, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`, 0},
		{"agent.remove and agent.add", true, func(a Accounts) Accounts { return newUID{a} }, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newClearRig(t)
			id, _ := r.waits(t)
			if !c.ends {
				lower(t, &purgeWait, 20*time.Millisecond)
			}
			r.s.cfg.SealCrash = func(point string) {
				if point != "pending.intent" {
					return
				}
				r.s.agentMu.Lock()
				if c.ends {
					time.AfterFunc(50*time.Millisecond, func() {
						r.s.tasks.cfg.Accounts = c.after(r.s.tasks.cfg.Accounts)
						r.s.agentMu.Unlock()
					})
				}
			}
			rep := r.approve(t, id)
			if !c.ends {
				r.s.agentMu.Unlock()
			}
			if got := r.stands(t); r.rowKind(id) != c.row || got != c.stands || r.swaps() != c.swaps || r.fb.count("snapshot snap_") != c.swaps {
				t.Errorf("%v, the row %q, want %q; %s, want %s; btrfs %q", rep, r.rowKind(id), c.row, got, c.stands, r.fb.calls)
			}
		})
	}
}

// #910: agent.remove and agent.add of the same name run after the clear looked the agent up, while it reads the tree. The purge looks again
// in the lock of the account steps, so the new agent keeps its cache.
func TestClearPurgeOfAnother(t *testing.T) {
	for name, after := range map[string]func(Accounts) Accounts{
		"agent.remove":               func(Accounts) Accounts { return noAccounts{} },
		"agent.remove and agent.add": func(a Accounts) Accounts { return newUID{a} },
	} {
		r := newClearRig(t)
		id, snap := r.waits(t)
		r.replaced(t, after)
		got := r.steps(t, id, snap, func() { r.approve(t, id) })
		if s := r.stands(t); r.rowKind(id) != "ask refused NOT_FOUND_OR_NOT_OWNED -" || s != `tainted at epoch 1, block "", 0 copies, 1 module` || slices.Contains(got, "record: INTENT cache.purge") {
			t.Errorf("%s: the row %q, %s, the steps:\n%s", name, r.rowKind(id), s, strings.Join(got, "\n"))
		}
	}
}

// #910: the control paths that an attach accepts are kept by the agent's name. If an account step replaces the agent once auditd took the
// RESULT, or still runs then, the clear is executed all the same, but accepts nothing for that name: the next attach asks.
func TestClearAcceptsForNoOther(t *testing.T) {
	for _, c := range []struct {
		name string
		then func(t *testing.T, r *clearRig)
		want string
	}{
		{"nothing else runs", func(*testing.T, *clearRig) {}, "CLAUDE.md"},
		{"agent.remove", func(_ *testing.T, r *clearRig) { r.s.tasks.cfg.Accounts = noAccounts{} }, ""},
		{"agent.remove and agent.add", func(_ *testing.T, r *clearRig) { r.s.tasks.cfg.Accounts = newUID{r.s.tasks.cfg.Accounts} }, ""},
		{"an account step that goes on", func(t *testing.T, r *clearRig) {
			lower(t, &purgeWait, 20*time.Millisecond)
			r.s.agentMu.Lock()
			t.Cleanup(r.s.agentMu.Unlock)
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newClearRig(t)
			r.put(t, "CLAUDE.md", "be brief\n")
			id, _ := r.waits(t)
			q := r.s.auditQ
			r.s.auditQ = func(m map[string]any) (map[string]any, error) {
				rep, err := q(m)
				if m["type"] == "RESULT" && m["opId"] == id {
					c.then(t, r)
				}
				return rep, err
			}
			r.approve(t, id)
			var paths []string
			rows, err := r.s.column(`SELECT manifest FROM attach_baseline`)
			must(t, err)
			for _, m := range rows {
				var v map[string]string
				must(t, json.Unmarshal([]byte(m), &v))
				paths = slices.AppendSeq(paths, maps.Keys(v))
			}
			if got := strings.Join(paths, " "); got != c.want || r.rowKind(id) != "ask executed  -" {
				t.Errorf("accepted for claude: %q, want %q; the row %q", got, c.want, r.rowKind(id))
			}
		})
	}
}

// replaced has the account steps in after run once the clear looked the agent up, while it reads the live tree.
func (r *clearRig) replaced(t *testing.T, after func(Accounts) Accounts) {
	t.Helper()
	was := treediff.Stamp
	lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
		if r.block() != "" { // so the clear has looked
			r.s.tasks.cfg.Accounts = after(dirAccounts{r.ws, r.snaps})
		}
		return was(e)
	})
}

// hostileNames are what a task can put into a path that an error of btrfs or of a walk shows: a terminal control, and a credential.
const hostileNames = "\x1b[2J/ghp_0123456789abcdefghijABCDEFGHIJ012345"

// refusedWrite gives the live file, and no copy of it, the time of a write that a full quota or disk refused.
func (r *clearRig) refusedWrite(t *testing.T, file string) {
	t.Helper()
	f, err := os.Open(filepath.Join(r.ws, file)) // it stays open: a clear deletes it, and a copy would get its inode number
	must(t, err)
	t.Cleanup(func() { f.Close() })
	fi, err := f.Stat()
	must(t, err)
	ino, was := fi.Sys().(*syscall.Stat_t).Ino, treediff.Stamp
	lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
		s, err := was(e)
		if e.Ino == ino {
			s = "later " + s
		}
		return s, err
	})
}

// #910: a write that a full quota or disk refused changes the file's ctime in memory, where it stays, and no snapshot gets it: neither the S
// of the review, which came after that write, nor any later one. So a clear whose live tree differs from S compares one more
// snapshot, and then runs if no file changed. That snapshot goes again at once. One that can't be made or deleted, or that is past a
// review's limits, ends the clear before its INTENT, and the clean-up deletes what is left. No account step runs from its start to its
// end, since agent.remove would archive it: the clear waits for one that runs, and makes no snapshot if that goes on, or if the agent
// is gone or another one after it.
func TestClearRefusedWrite(t *testing.T) {
	const shot, gone = "snapshot claude claude.undo-", "delete claude.undo-"
	for _, c := range []struct {
		name        string
		then        func(t *testing.T, r *clearRig)
		fails       string // the first of these calls
		row, stands string
	}{
		{"nothing else changed", nil, "", "ask executed  -", `clean at epoch 2, block "", 0 copies, 0 modules`},
		{"another file changed", func(t *testing.T, r *clearRig) { r.put(t, "b.txt", "2\n") }, "", "ask refused STALE:cas_changed -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"that file changed too", func(t *testing.T, r *clearRig) { r.put(t, "a.txt", "two\n") }, "", "ask refused STALE:cas_changed -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"the snapshot can't be made", nil, shot, "ask refused EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"the snapshot can't be deleted", nil, gone, "ask refused EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"the snapshot has more files than a review reads", func(t *testing.T, r *clearRig) { lower(t, &reviewEntries, 2) }, "",
			"ask refused EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"an account step goes on", func(t *testing.T, r *clearRig) {
			lower(t, &purgeWait, 20*time.Millisecond)
			r.s.agentMu.Lock()
			t.Cleanup(r.s.agentMu.Unlock)
		}, "", "ask refused BUSY -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"agent.remove", func(t *testing.T, r *clearRig) { r.replaced(t, func(Accounts) Accounts { return noAccounts{} }) }, "",
			"ask refused NOT_FOUND_OR_NOT_OWNED -", `tainted at epoch 1, block "", 0 copies, 1 module`},
		{"agent.remove and agent.add", func(t *testing.T, r *clearRig) { r.replaced(t, func(a Accounts) Accounts { return newUID{a} }) }, "",
			"ask refused NOT_FOUND_OR_NOT_OWNED -", `tainted at epoch 1, block "", 0 copies, 1 module`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newClearRig(t)
			r.put(t, "b.txt", "one\n")
			r.refusedWrite(t, "a.txt")
			id, snap := r.waits(t)
			if live, err := treeDigest(r.ws); err != nil || live == str(r.loaded(t, id).bound, "treeDigest") {
				t.Fatalf("the live tree has the digest of S: %v", err)
			}
			if c.then != nil {
				c.then(t, r)
			}
			locked := func(what string) {
				if r.s.agentMu.TryLock() {
					r.s.agentMu.Unlock()
					t.Errorf("%s outside the lock of the account steps", what)
				}
			}
			looks, was := 0, treediff.Stamp
			lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
				if copies, _ := filepath.Glob(r.ws + ".undo-*"); len(copies) > 0 {
					looks++
					locked("a look at the second snapshot")
				}
				return was(e)
			})
			r.fb.fail = func(call string) error {
				if strings.HasPrefix(call, shot) || strings.HasPrefix(call, gone) && r.fb.count(gone) == 1 {
					locked(call)
				}
				if strings.HasPrefix(call, shot) && c.name == "the snapshot has more files than a review reads" { // the live tree had not
					r.put(t, "c.txt", "")
				}
				if c.fails != "" && strings.HasPrefix(call, c.fails) && r.fb.count(c.fails) == 1 {
					return errors.New("btrfs: " + call + "/" + hostileNames)
				}
				return nil
			}
			var rep reply
			got := r.steps(t, id, snap, func() { rep = r.approve(t, id) })
			if e := fmt.Sprint(rep["error"]); strings.Contains(e, "\x1b") || strings.Contains(e, "ghp_") ||
				c.name == "the snapshot has more files than a review reads" && // what somebody has to delete is in the workspace: the snapshot is gone
					(!strings.HasSuffix(e, ", then run agentbox taint review claude again") || !strings.Contains(e, r.ws+"'") || strings.Contains(e, ".undo-")) {
				t.Errorf("the answer %q", e)
			}
			want := []string{"journal: holds the task block of claude and the lock of workspace:claude#1"}
			made := r.fb.count(shot) > 0
			if made == (strings.HasPrefix(c.row, "ask refused BUSY") || strings.HasPrefix(c.row, "ask refused NOT_FOUND")) {
				t.Errorf("a second snapshot: %v", made)
			}
			if made {
				want = append(want, "btrfs: snapshot claude claude.undo-S ro=true (held)")
			}
			if read := made && c.fails != shot; read != (looks > 0) {
				t.Errorf("%d looks at the second snapshot", looks)
			} else if read {
				want = append(want, "btrfs: delete claude.undo-S (held)")
			}
			if at := slices.Index(got, want[0]); at < 0 || len(got) < at+len(want) || !slices.Equal(got[at:at+len(want)], want) {
				t.Errorf("the steps:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if s := r.stands(t); r.rowKind(id) != c.row || s != c.stands || r.intents(id) != map[bool]int{true: 1}[c.row == "ask executed  -"] {
				t.Errorf("the row %q, want %q; %s, want %s; %d INTENTs", r.rowKind(id), c.row, s, c.stands, r.intents(id))
			}
			r.wait()
			if held := !r.s.agentMu.TryLock(); held != (c.name == "an account step goes on") {
				t.Errorf("the lock of the account steps is held after the clear: %v", held)
			} else if !held {
				r.s.agentMu.Unlock()
			}
		})
	}
}

// #910: auditd has the last word. It refuses the INTENT of a clear whose epoch moved after rootd looked, and it doesn't apply one when
// a download comes after its INTENT. A clear whose RESULT it refuses gets another one, failed. None of them is made again, as an agent's
// op would be.
func TestClearAuditdRefuses(t *testing.T) {
	for _, c := range []struct {
		name, at    string
		do          func(r *clearRig)
		row, stands string
		swaps       int
	}{
		{"an epoch that moves during the purge", "delete store-claude", func(r *clearRig) { r.ledger(t, `UPDATE taint SET epoch=epoch+1 WHERE subject=?`, undoWS) },
			"ask refused STALE:taint_moved -", `tainted at epoch 2, block "", 0 copies, 0 modules`, 0},
		{"a download during the swap", "exchange", func(r *clearRig) { r.taint(t) },
			"ask failed EFFECT_FAILED -", `tainted at epoch 2, block "", 0 copies, 0 modules`, 1},
		{"a RESULT that it doesn't take", "exchange", func(r *clearRig) {
			q := r.s.auditQ
			r.s.auditQ = func(m map[string]any) (map[string]any, error) {
				if m["type"] == "RESULT" && m["status"] == "executed" {
					return map[string]any{"ok": false, "code": "BAD_RECORD"}, nil
				}
				return q(m)
			}
		}, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`, 1},
	} {
		r := newClearRig(t)
		id, snap := r.waits(t)
		digest := r.digest(t)
		r.fb.before = func(call string) {
			if strings.HasPrefix(call, c.at) {
				c.do(r)
			}
		}
		rep := r.approve(t, id)
		if got := r.stands(t); rep["ok"] != false || r.rowKind(id) != c.row || got != c.stands || r.swaps() != c.swaps || r.digest(t) != digest {
			t.Errorf("%s: %v, the row %q, want %q; %s, want %s; %d swaps", c.name, rep, r.rowKind(id), c.row, got, c.stands, r.swaps())
		}
		if got := r.clears(t); len(got) != 1 || !slices.Equal(r.rowsOf(reviewKind), []string{snap}) {
			t.Errorf("%s: the clears %q, the snapshots %q", c.name, got, r.rowsOf(reviewKind))
		}
		if intent, status, err := r.s.opState(id); err != nil || intent != (c.swaps == 1) || intent && status == "" {
			t.Errorf("%s: auditd has an INTENT: %v, with the RESULT %q, %v", c.name, intent, status, err)
		}
	}
}

// edit makes the P of row id say new for old, which no rootd does, with the hash of what it says then.
func (r *clearRig) edit(t *testing.T, id, old, new string) {
	t.Helper()
	var op string
	must(t, r.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, id).Scan(&op))
	if !strings.Contains(op, old) {
		t.Fatalf("%s isn't in %s", old, op)
	}
	op = strings.ReplaceAll(op, old, new)
	_, err := r.s.db.Exec(`UPDATE pending SET op=?, h=? WHERE id=?`, op, approval.HashHex([]byte(op)), id)
	must(t, err)
}

// runAs runs row id as if signer had approved it with sig.
func (r *clearRig) runAs(t *testing.T, id string, signer, sig any) reply {
	t.Helper()
	moveTo(t, r.s.db, id, "approved")
	_, err := r.s.db.Exec(`UPDATE pending SET signer=?, sig=? WHERE id=?`, signer, sig, id)
	must(t, err)
	return r.s.execute(id)
}

// #910: a clear runs for the workspace of a review alone, and only with the signature of an approver's SSH key. Each row differs in
// one thing from the last one, which runs. None of the others gets as far as the proxy or btrfs.
func TestClearWho(t *testing.T) {
	r := newClearRig(t)
	task := r.run(t, nil)
	purged := false
	r.proxy = func() (map[string]any, error) { purged = true; return map[string]any{"ok": true}, nil }
	subject := func(s string) func(string) reply {
		return func(id string) reply { r.edit(t, id, undoWS, s); return r.approve(t, id) }
	}
	unsigned := func(signer, sig any) func(string) reply {
		return func(id string) reply { return r.runAs(t, id, signer, sig) }
	}
	const sig = `{"kind":"ssh","armored":"x"}`
	phone, _ := r.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	for _, c := range []struct {
		name string
		run  func(id string) reply
		row  string
	}{
		{"a branch, with a snapshot's id", subject("ref:claude/app:refs/heads/main"), "ask refused EFFECT_FAILED -"},
		{"a task", subject("task:" + ids.New(ids.Task)), "ask refused EFFECT_FAILED -"},
		{"a session", subject("session:" + ids.New(ids.Session)), "ask refused EFFECT_FAILED -"},
		{"a snapshot", subject("snap:" + ids.New(ids.Snap)), "ask refused EFFECT_FAILED -"},
		{"a fact", subject("fact:x"), "ask refused EFFECT_FAILED -"},
		{"another agent's workspace", subject("workspace:codex#2"), "ask refused EFFECT_FAILED -"},
		{"an older agent's of the name", subject("workspace:claude#7"), "ask refused NOT_FOUND_OR_NOT_OWNED -"},
		{"two epochs", func(id string) reply {
			r.edit(t, id, `"taintEpochs":{"workspace:claude#1":1}`, `"taintEpochs":{"workspace:claude#1":2}`)
			return r.approve(t, id)
		}, "ask refused EFFECT_FAILED -"},
		{"the taint of another workspace too", func(id string) reply {
			r.edit(t, id, `"taintEpochs":{"workspace:claude#1":1}`, `"taintEpochs":{"workspace:claude#1":1,"workspace:codex#2":0}`)
			return r.approve(t, id)
		}, "ask refused EFFECT_FAILED -"},
		{"one that a task asked for", func(id string) reply {
			r.edit(t, id, `"task":""`, `"task":"`+task+`"`)
			r.edit(t, id, `"trace":""`, `"trace":"`+ids.New(ids.Trace)+`"`)
			r.edit(t, id, `"],"expiresAt"`, `","agent:claude"],"expiresAt"`) // its chain ends with the agent
			return r.approve(t, id)
		}, "ask refused EFFECT_FAILED -"},
		{"a content id that is no snapshot's", func(id string) reply {
			r.edit(t, id, `"contentId":"snap_`, `"contentId":"../../`)
			return r.approve(t, id)
		}, "ask refused EFFECT_FAILED -"},
		{"no signature", unsigned("boxadmin:ssh", nil), "ask refused EFFECT_FAILED -"},
		{"a phone's", unsigned("boxadmin:pk:"+sha(string(phone.CredID)), sig), "ask refused EFFECT_FAILED -"},
		{"root's", unsigned("root:admin", sig), "ask refused STALE:signer_revoked -"},
		{"an approver's that is revoked before the clear runs", func(id string) reply {
			release := r.hold(t)
			key := r.approver(t, "second")
			if rep := r.approveOnly(t, key, id); rep["ok"] != true {
				t.Fatal(rep)
			}
			if rep := r.remove("second"); rep["ok"] != true {
				t.Fatal(rep)
			}
			release()
			r.wait()
			return reply{"ok": false}
		}, "ask denied STALE:signer_revoked -"},
		{"the row that a review makes", func(id string) reply { return r.approve(t, id) }, "ask executed  -"},
	} {
		id, _ := r.waits(t)
		calls := len(r.fb.calls)
		runs := c.row == "ask executed  -"
		rep := c.run(id)
		if rep["ok"] != runs || r.rowKind(id) != c.row || r.intents(id) != map[bool]int{true: 1}[runs] {
			t.Errorf("%s: %v, the row %q, want %q, %d INTENTs", c.name, rep, r.rowKind(id), c.row, r.intents(id))
		}
		if purged != runs || len(r.fb.calls) > calls != runs {
			t.Errorf("%s: the proxy was asked: %v, btrfs %q", c.name, purged, r.fb.calls[calls:])
		}
	}
	if got := r.stands(t); got != `clean at epoch 2, block "", 0 copies, 1 module` {
		t.Error(got)
	}
}

// #910: what a clear checks before its INTENT, in this order: the first thing that is wrong ends the row, with its own reason. Then
// nothing has changed: no INTENT, no swap, the same files and the same epoch, and no block and no lock. The snapshot stays for the next
// review. Each case has its one thing wrong, and then every later one too.
func TestClearRechecks(t *testing.T) {
	type fact struct {
		name, reason string
		rank         int // of the check: the later ones have a higher one
		wrong        func(t *testing.T, r *clearRig, snap string)
	}
	task, ses := ids.New(ids.Task), ids.New(ids.Session)
	wrap := func(old, new string) func(t *testing.T, r *clearRig, snap string) {
		return func(t *testing.T, r *clearRig, snap string) {
			_, err := r.s.db.Exec(strings.ReplaceAll(`UPDATE workspace_snapshots SET OLD=NEW WHERE id=?`, "OLD=NEW", old+"="+new), snap)
			must(t, err)
		}
	}
	facts := []fact{
		{"a live task", "BUSY", 0, func(t *testing.T, r *clearRig, _ string) { r.startTask(t) }},
		{"an attach session", "BUSY", 0, func(t *testing.T, r *clearRig, _ string) { must(t, attach.Begin(r.s.db, "claude", ses, time.Now())) }},
		{"a leftover of a task", "BUSY", 0, func(t *testing.T, r *clearRig, _ string) {
			must(t, attach.BlockTask(r.s.db, "claude", task, time.Now()))
		}},
		{"a restore that runs", "BUSY", 0, func(t *testing.T, r *clearRig, _ string) {
			r.s.tasks.undos.Store("claude", "undo:"+ids.New(ids.Pending))
		}},
		{"a snapshot that runs for too long", "BUSY", 1, func(t *testing.T, r *clearRig, _ string) {
			lower(t, &restoreWait, 20*time.Millisecond)
			t.Cleanup(r.s.tasks.wsLock(undoWS, time.Minute))
		}},
		{"an agent that is gone", "NOT_FOUND_OR_NOT_OWNED", 2, func(t *testing.T, r *clearRig, _ string) { r.s.tasks.cfg.Accounts = noAccounts{} }},
		{"a new agent of the name", "NOT_FOUND_OR_NOT_OWNED", 2, func(t *testing.T, r *clearRig, _ string) { r.s.tasks.cfg.Accounts = newUID{r.s.tasks.cfg.Accounts} }},
		{"a nested subvolume", "NESTED_SUBVOLUME", 3, func(t *testing.T, r *clearRig, _ string) {
			r.s.tasks.nested = func(string) ([]string, error) { return []string{"/w/" + hostileNames}, nil }
		}},
		{"a list of subvolumes that fails", "EFFECT_FAILED", 3, func(t *testing.T, r *clearRig, _ string) {
			r.s.tasks.nested = func(string) ([]string, error) { return nil, errors.New("btrfs: /w/" + hostileNames) }
		}},
		{"the quota fence", "BUSY", 4, func(t *testing.T, r *clearRig, _ string) { r.s.tasks.fenced = func() bool { return true } }},
		{"an epoch that moved", "STALE:taint_moved", 5, func(t *testing.T, r *clearRig, _ string) {
			r.ledger(t, `UPDATE taint SET epoch=9 WHERE subject=?`, undoWS)
		}},
		{"a workspace that is clean", "STALE:taint_moved", 5, func(t *testing.T, r *clearRig, _ string) {
			r.ledger(t, `UPDATE taint SET tainted=0 WHERE subject=?`, undoWS)
		}},
		{"no answer from auditd", "AUDIT_UNAVAILABLE", 5, func(t *testing.T, r *clearRig, _ string) { r.s.cfg.AuditSocket += ".gone" }},
		{"a snapshot without a row", "NOT_FOUND_OR_NOT_OWNED", 6, wrap("id", "'"+ids.New(ids.Snap)+"'")},
		{"a snapshot of another kind", "NOT_FOUND_OR_NOT_OWNED", 6, wrap("kind", "'agent'")},
		{"a snapshot of another workspace", "NOT_FOUND_OR_NOT_OWNED", 6, wrap("workspace", "'workspace:claude#7'")},
		{"a snapshot with another digest", "NOT_FOUND_OR_NOT_OWNED", 6, wrap("tree_digest", "'"+strings.Repeat("a", 64)+"'")},
		{"a snapshot without a subvolume", "NOT_FOUND_OR_NOT_OWNED", 6, func(t *testing.T, r *clearRig, snap string) { must(t, os.RemoveAll(filepath.Join(r.snaps, snap))) }},
		{"a file that changed", "STALE:cas_changed", 7, func(t *testing.T, r *clearRig, _ string) { r.put(t, "a.txt", "two\n") }},
		{"a file that came", "STALE:cas_changed", 7, func(t *testing.T, r *clearRig, _ string) { r.put(t, "b/late.txt", "") }},
		{"a tree that no walk takes in", "EFFECT_FAILED", 7, func(t *testing.T, r *clearRig, _ string) {
			must(t, os.MkdirAll(filepath.Join(r.ws, "deep", strings.Repeat("d/", 256)), 0o755))
		}},
		{"a tree that grew past what a review reads", "EFFECT_FAILED", 7, func(t *testing.T, r *clearRig, _ string) {
			lower(t, &reviewEntries, 1) // as many as S has
			r.put(t, "b.txt", "")
		}},
		{"a tree that takes longer to read than a review may", "EFFECT_FAILED", 7, func(t *testing.T, r *clearRig, _ string) { lower(t, &reviewTime, 0) }},
		{"an account step that runs for too long", "BUSY", 8, func(t *testing.T, r *clearRig, _ string) {
			lower(t, &purgeWait, 20*time.Millisecond)
			r.s.agentMu.Lock()
			t.Cleanup(r.s.agentMu.Unlock)
		}},
		{"no ACK of the purge's INTENT", "AUDIT_UNAVAILABLE", 9, func(t *testing.T, r *clearRig, _ string) {
			ack := r.s.audit
			r.s.audit = func(m map[string]any) error {
				if m["name"] == "cache.purge" {
					return errors.New("no answer")
				}
				return ack(m)
			}
		}},
		{"a proxy that hangs", "CACHE_PURGE_FAILED", 10, func(t *testing.T, r *clearRig, _ string) {
			lower(t, &purgeWait, 20*time.Millisecond)
			r.proxy = func() (map[string]any, error) { <-t.Context().Done(); return nil, nil }
		}},
		{"a systemd that doesn't say whether the proxy runs", "CACHE_PURGE_FAILED", 10, func(t *testing.T, r *clearRig, _ string) {
			r.s.proxyActive = func() (bool, error) { return false, errors.New("Failed to connect to bus") }
		}},
		{"a store that can't be made", "CACHE_PURGE_FAILED", 10, func(t *testing.T, r *clearRig, _ string) {
			r.s.store = func(accounts.Agent, uint64) error { return errors.New("btrfs: no space left") }
		}},
		{"a store that can't be looked at", "CACHE_PURGE_FAILED", 10, func(t *testing.T, r *clearRig, _ string) {
			lower(t, &cacheOf, func(accounts.Agent) string { return filepath.Join(r.ws, "a.txt", "store") }) // not a directory
			r.s.store = func(accounts.Agent, uint64) error { return nil }
		}},
		{"no ACK of the purge's RESULT", "AUDIT_UNAVAILABLE", 11, func(t *testing.T, r *clearRig, _ string) {
			ack := r.s.audit
			r.s.audit = func(m map[string]any) error {
				if m["type"] == "RESULT" {
					return errors.New("no answer")
				}
				return ack(m)
			}
		}},
	}
	for i, f := range facts {
		for _, all := range []bool{false, true} { // one of each rank with all that come later wrong too
			if all && i > 0 && facts[i-1].rank == f.rank {
				continue
			}
			t.Run(fmt.Sprintf("%s/%v", f.name, all), func(t *testing.T) {
				r := newClearRig(t)
				id, snap := r.waits(t)
				f.wrong(t, r, snap)
				last := f.rank
				for _, l := range facts[i+1:] {
					if all && l.rank > last && (f.rank != 7 || l.rank != 8) { // the second look at a file that changed waits for an account step too
						l.wrong(t, r, snap)
						last = l.rank
					}
				}
				digest, digestErr := treeDigest(r.ws)
				had := exists(filepath.Join(r.snaps, snap))
				rep := r.approve(t, id)
				now, _ := treeDigest(r.ws)
				says := fmt.Sprint(rep["error"])
				if rep["ok"] != false || rep["state"] != "refused" || rep["reason"] != f.reason || r.rowKind(id) != "ask refused "+f.reason+" -" ||
					says == "" || strings.Contains(says, "\x1b") || strings.Contains(says, "ghp_") {
					t.Errorf("%v, the row %q; want refused %s", rep, r.rowKind(id), f.reason)
				}
				if r.intents(id) != 0 || r.swaps() != 0 || digestErr == nil && now != digest || exists(filepath.Join(r.snaps, snap)) != had || r.fb.count("snapshot "+snap) != 0 {
					t.Errorf("%d INTENTs, %d swaps, the same files: %v, the snapshot is there: %v, btrfs %q", r.intents(id), r.swaps(), now == digest, exists(filepath.Join(r.snaps, snap)), r.fb.calls)
				}
				if looks := r.fb.count("snapshot claude claude.undo-"); looks > 0 != (f.reason == "STALE:cas_changed") {
					t.Errorf("%d more snapshots of the live tree", looks)
				}
				if f.reason == "EFFECT_FAILED" && f.rank == 7 && !strings.HasSuffix(says, ", then run agentbox taint review claude again") {
					t.Errorf("no way out: %s", says)
				}
				if strings.HasPrefix(r.block(), "undo:") || r.s.undoing("claude") == "undo:"+id {
					t.Errorf("it left the block %q", r.block())
				}
				if v := r.taints(t); f.rank != 5 && !all && !strings.Contains(v, undoWS+" 1 1 ") {
					t.Errorf("the ledger has moved:\n%s", v)
				}
			})
		}
	}
}

// newUID is a box whose claude was removed and added again.
type newUID struct{ Accounts }

func (n newUID) Lookup(name string) (Account, error) {
	a, err := n.Accounts.Lookup(name)
	a.UID++
	return a, err
}

// #910: a clear empties the agent's Go store, which holds a module before, whether the proxy does it or rootd. rootd makes the store
// again when no proxy runs, and also when one says that it couldn't empty it, as at a full quota. A wait for the shared lock that ends
// in time changes nothing. agentbox cache purge does the same.
func TestClearPurge(t *testing.T) {
	empties := func() (map[string]any, error) {
		return map[string]any{"ok": true}, os.Remove(filepath.Join(storeOf("claude"), "module"))
	}
	for _, c := range []struct {
		name   string
		proxy  func() (map[string]any, error)
		locked bool
		remade bool
	}{
		{"no proxy", nil, false, true},
		{"a proxy", empties, false, false},
		{"a proxy that can't", func() (map[string]any, error) {
			return map[string]any{"ok": false, "error": "disk quota exceeded"}, nil
		}, false, true},
		{"a proxy, and an account step that ends", empties, true, false},
	} {
		for _, by := range []string{"a clear", "agentbox cache purge"} {
			r := newClearRig(t)
			r.proxy = c.proxy
			held, err := os.Open(storeOf("claude")) // while it is open, no new store can get its inode number, as it would on ext4
			must(t, err, os.WriteFile(filepath.Join(storeOf("claude"), "module"), []byte("bytes"), 0o600))
			defer held.Close()
			was, err := held.Stat()
			must(t, err)
			var stops func()
			if c.locked {
				r.s.agentMu.Lock()
				stops = sync.OnceFunc(r.s.agentMu.Unlock)
				time.AfterFunc(100*time.Millisecond, stops) // well within the clear's 30 s
			}
			if by == "a clear" {
				id, _ := r.waits(t)
				if rep := r.approve(t, id); rep["state"] != "executed" {
					t.Errorf("%s: %v", c.name, rep)
				}
			} else if rep := r.s.cachePurge(request{Agent: "claude"}); rep["ok"] != true {
				t.Errorf("%s, %s: %v", c.name, by, rep)
			}
			is, err := os.Stat(storeOf("claude"))
			if must(t, err); r.modules() != "0 modules" || os.SameFile(was, is) == c.remade || r.asked.Load() != map[bool]int32{true: 1}[c.proxy != nil] {
				t.Errorf("%s, %s: %s, the same store: %v, the proxy was asked %d times", c.name, by, r.modules(), os.SameFile(was, is), r.asked.Load())
			}
		}
	}
}

// #910: a clear gives an account step 30 s to end and a running proxy 30 s to answer. An answer a moment before that counts, and one a
// moment after it ends the clear, whose agent has no tasks meanwhile.
func TestClearPurgeWaits(t *testing.T) {
	const moment = 100 * time.Millisecond
	for _, late := range []bool{false, true} {
		took := purgeWait - moment
		if late {
			took = purgeWait + moment
		}
		synctest.Test(t, func(t *testing.T) {
			s := &server{proxyActive: func() (bool, error) { return true, nil }}
			s.tasks = &tasks{cfg: TaskConfig{Svc: func(string, map[string]any) (map[string]any, error) {
				time.Sleep(took)
				return map[string]any{"ok": true}, nil
			}}}
			start := time.Now()
			done, err := s.proxyPurge("claude", purgeWait)
			if done == late || errors.Is(err, errPurgeFailed) != late || time.Since(start) != min(took, purgeWait) {
				t.Errorf("a proxy that answers after %v: %v, %v, after %v", took, done, err, time.Since(start))
			}
			synctest.Wait()

			s = &server{tasks: &tasks{cfg: TaskConfig{Accounts: dirAccounts{}}}}
			s.agentMu.Lock()
			time.AfterFunc(took, s.agentMu.Unlock)
			start = time.Now()
			_, _, err = s.holdAgent(clearP{agent: "claude", ws: undoWS})
			if (err != nil) != late || errors.Is(err, errAccounts) != late || time.Since(start) > purgeWait+moment/2 || !late && time.Since(start) < took {
				t.Errorf("an account step that ends after %v: %v, after %v", took, err, time.Since(start))
			}
			time.Sleep(2 * moment)
		})
	}
}

// dies ends the goroutine that calls it, as a kill of rootd ends all of them, once: what it wrote stays.
func dies(killed *atomic.Bool) {
	if killed.CompareAndSwap(false, true) {
		runtime.Goexit()
	}
}

// #910: rootd dies at each step of a clear. Its next start ends the row before it listens: executed only if auditd cleared the
// workspace with this snapshot, whatever tree is in place. The swap doesn't run again. No copy and no block is left, the agent has a
// Go store, and the snapshot that the human read stays. Another sweep and another start change nothing, and the agent gets a task and
// the next clear. A module request to a store that rootd made again is a miss, and without one it is a 404 (TestStoreRemade in
// internal/proxy/gocache).
func TestClearRecovery(t *testing.T) {
	at := func(point string) func(*clearRig, *atomic.Bool, string) {
		return func(r *clearRig, killed *atomic.Bool, _ string) {
			r.s.cfg.SealCrash = func(p string) {
				if p == point {
					dies(killed)
				}
			}
		}
	}
	before := func(call string) func(*clearRig, *atomic.Bool, string) {
		return func(r *clearRig, killed *atomic.Bool, _ string) {
			r.fb.before = func(c string) {
				if strings.HasPrefix(c, call) {
					dies(killed)
				}
			}
		}
	}
	// the RESULT is in auditd's log, and rootd is dead before it has the answer
	result := func(r *clearRig, killed *atomic.Bool, id string) {
		q := r.s.auditQ
		r.s.auditQ = func(m map[string]any) (map[string]any, error) {
			rep, err := q(m)
			if m["type"] == "RESULT" && m["opId"] == id {
				dies(killed)
			}
			return rep, err
		}
	}
	for _, c := range []struct {
		name         string
		kill         func(r *clearRig, killed *atomic.Bool, id string)
		row, stands  string
		intents      int
		swapped, had bool // the workspace is the copy, and the store still has its module
	}{
		{"after the claim", at("pending.claimed"), "refused BUSY", "tainted at epoch 1", 0, false, true},
		{"between the delete of the store and the next one", func(r *clearRig, killed *atomic.Bool, _ string) {
			made := r.s.store
			r.s.store = func(a accounts.Agent, n uint64) error { dies(killed); return made(a, n) }
		}, "refused BUSY", "tainted at epoch 1", 0, false, false},
		{"after the purge", at("taint.clear.purged"), "refused BUSY", "tainted at epoch 1", 0, false, false},
		{"after the INTENT", at("pending.intent"), "failed EFFECT_FAILED", "tainted at epoch 1", 1, false, false},
		{"before the exchange", before("exchange"), "failed EFFECT_FAILED", "tainted at epoch 1", 1, false, false},
		{"between the exchange and the delete of the old tree", at("taint.clear.swapped"), "failed EFFECT_FAILED", "tainted at epoch 1", 1, true, false},
		{"after the swap", at("pending.effect"), "failed EFFECT_FAILED", "tainted at epoch 1", 1, true, false},
		{"after auditd cleared the workspace", result, "executed ", "clean at epoch 2", 1, true, false},
		{"after auditd took the RESULT and cleared nothing", func(r *clearRig, killed *atomic.Bool, id string) {
			result(r, killed, id)
			r.fb.before = func(c string) {
				if strings.HasPrefix(c, "exchange") {
					r.taint(t)
				}
			}
		}, "failed EFFECT_FAILED", "tainted at epoch 2", 1, true, false},
		{"before the claim", func(r *clearRig, killed *atomic.Bool, _ string) { killed.Store(true); r.s.stopping.Store(true) },
			"executed ", "clean at epoch 2", 1, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newClearRig(t)
			r.put(t, "CLAUDE.md", "be brief\n")
			id, snap := r.waits(t)
			digest := r.digest(t)
			was, err := os.Stat(r.ws)
			must(t, err)
			var killed atomic.Bool
			q, store := r.s.auditQ, r.s.store
			c.kill(r, &killed, id)
			r.approveOnly(t, r.key, id)
			if r.wait(); !killed.Load() {
				t.Fatal("it never died")
			}
			r.s.auditQ, r.s.store, r.s.cfg.SealCrash, r.fb.before = q, store, nil, nil
			r.s.stopping.Store(false)
			r.s.tasks.undos.Clear()
			want := c.stands + `, block "", 0 copies, ` + map[bool]string{true: "1 module", false: "0 modules"}[c.had]
			check := func(when string) {
				t.Helper()
				is, err := os.Stat(r.ws)
				must(t, err)
				state, reason := r.state(id)
				if got := r.stands(t); state+" "+reason != c.row || got != want || r.intents(id) != c.intents || os.SameFile(was, is) == c.swapped || r.digest(t) != digest {
					t.Errorf("%s: %s %s, want %s; %s, want %s; %d INTENTs, swapped: %v, the same files: %v", when, state, reason, c.row, got, want, r.intents(id), !os.SameFile(was, is), r.digest(t) == digest)
				}
				if got := r.rowsOf(reviewKind); !slices.Equal(got, []string{snap}) || !exists(filepath.Join(r.snaps, snap)) {
					t.Errorf("%s: the snapshots %q, want %q", when, got, snap)
				}
			}
			start := func() { r.s.reconcileStart(); r.s.cleanAll() }
			start()
			if c.name != "before the claim" { // nothing runs it before rootd listens
				check("rootd's start")
			}
			r.s.sweep()
			r.wait()
			check("the next sweep")
			start()
			check("another start")

			// the control paths are accepted only by a clear that ran
			asks := `["\"CLAUDE.md\""]`
			if state, _ := r.state(id); state == "executed" {
				asks = "[]"
			}
			if rep := r.s.changes("claude", nil); jsonOf(rep["changes"]) != asks {
				t.Errorf("the next attach asks for %v, want %s", rep, asks)
			}
			task, rep := r.startTaskOf(t)
			if rep["ok"] != true {
				t.Fatalf("the next task: %v", rep)
			}
			r.end(t, task)
			r.taint(t)
			id, _ = r.waits(t)
			if rep := r.approve(t, id); rep["state"] != "executed" {
				t.Errorf("the next clear: %v", rep)
			}
		})
	}
}

// #910: auditd's answer to the RESULT is lost, on a socket between it and rootd. rootd can't know whether auditd took it, so it says
// neither: the row stays executing, with its task block and its snapshot, until the next sweep asks. Then it is executed if auditd
// cleared the workspace, and failed if the RESULT never got there, or if auditd took it and cleared nothing. A sweep that auditd
// doesn't answer leaves the row to the next one. An agent's op would have ended by its own word here. The control paths
// that become accepted are those of the snapshot, whatever the workspace has by then.
func TestClearLostAnswer(t *testing.T) {
	for _, c := range []struct {
		name                 string
		took, tainted, again bool // auditd gets the RESULT, and a download's TAINT before it or after it
		row, stands          string
		asks                 string // the control paths that the next attach asks about
	}{
		{"auditd took it", true, false, false, "ask executed  -", `clean at epoch 2, block "", 0 copies, 0 modules`, `[]string{"\"AGENTS.md\""}`},
		{"auditd took it, and the workspace got tainted again", true, false, true, "ask executed  -", `tainted at epoch 3, block "", 0 copies, 0 modules`,
			`[]string{"\"AGENTS.md\""}`},
		{"auditd took it and cleared nothing", true, true, false, "ask failed EFFECT_FAILED -", `tainted at epoch 2, block "", 0 copies, 0 modules`,
			`[]string{"\"AGENTS.md\"", "\"CLAUDE.md\""}`},
		{"auditd never got it", false, false, false, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`,
			`[]string{"\"AGENTS.md\"", "\"CLAUDE.md\""}`},
	} {
		r := newClearRig(t)
		r.put(t, "CLAUDE.md", "be brief\n")
		r.ledger(t, `UPDATE taint SET content_id=? WHERE subject=?`, ids.New(ids.Snap), undoWS) // what an earlier clear left
		id, snap := r.waits(t)
		auditd, sock := r.s.cfg.AuditSocket, auditSock(t)
		l, err := net.Listen("unix", sock)
		must(t, err)
		t.Cleanup(func() { l.Close() })
		var lost atomic.Int32
		var deaf atomic.Bool // to what became of the clear
		go func() {
			for {
				c1, err := l.Accept()
				if err != nil {
					return
				}
				func() {
					defer c1.Close()
					line, err := bufio.NewReader(c1).ReadBytes('\n')
					if err != nil {
						return
					}
					result := strings.Contains(string(line), `"type":"RESULT"`) && strings.Contains(string(line), id)
					if result && lost.Add(1) == 1 && !c.took || deaf.Load() && strings.Contains(string(line), "op.get") {
						return
					}
					c2, err := net.Dial("unix", auditd)
					if err != nil {
						return
					}
					defer c2.Close()
					c2.Write(line)
					answer, _ := bufio.NewReader(c2).ReadBytes('\n')
					if !result || lost.Load() > 1 {
						c1.Write(answer)
					}
				}()
			}
		}()
		if c.tainted {
			r.fb.before = func(call string) {
				if strings.HasPrefix(call, "exchange") {
					r.taint(t)
				}
			}
		}
		r.s.auditQ, r.s.cfg.AuditSocket = nil, sock
		if rep := r.approve(t, id); rep["ok"] != false || rep["state"] != "executing" || lost.Load() != 1 {
			t.Errorf("%s: %v, %d answers are lost", c.name, rep, lost.Load())
		}
		open := func(when string) {
			if state, _ := r.state(id); state != "executing" || r.block() != "undo:"+id || r.s.undoing("claude") != "undo:"+id || !exists(filepath.Join(r.snaps, snap)) {
				t.Errorf("%s: %s the row is %s, the block %q, the mark %q", c.name, when, state, r.block(), r.s.undoing("claude"))
			}
		}
		open("before the sweep")
		if _, rep := r.startTaskOf(t); rep["ok"] == true {
			t.Errorf("%s: a task starts before rootd knows: %v", c.name, rep)
		}
		r.put(t, "AGENTS.md", "be loud\n")
		if c.again {
			r.taint(t)
		}
		deaf.Store(true)
		r.s.sweep()
		r.wait()
		open("after a sweep that auditd doesn't answer")
		deaf.Store(false)
		r.s.sweep()
		r.wait()
		if got := r.stands(t); r.rowKind(id) != c.row || got != c.stands || r.swaps() != 1 || !slices.Equal(r.rowsOf(reviewKind), []string{snap}) {
			t.Errorf("%s: after the sweep the row is %q, want %q; %s, want %s; %d swaps", c.name, r.rowKind(id), c.row, got, c.stands, r.swaps())
		}
		if rep := r.s.changes("claude", nil); fmt.Sprintf("%#v", rep["changes"]) != c.asks {
			t.Errorf("%s: the next attach asks about %v, want %s", c.name, rep, c.asks)
		}
		if _, rep := r.startTaskOf(t); rep["ok"] != true {
			t.Errorf("%s: no task starts after it: %v", c.name, rep)
		}
	}
}

// #910: a RESULT failed ends a clear as failed, also if auditd names its snapshot as what the workspace was cleared with. An INTENT alone does
// too. In both cases the task block goes with the row, and doesn't wait for the next clean-up.
func TestClearEndedFailed(t *testing.T) {
	r := newClearRig(t)
	id, snap := r.waits(t)
	moveTo(t, r.s.db, id, "approved")
	_, err := r.s.takeBlock(id, "claude")
	must(t, err)
	_, err = r.s.db.Exec(`UPDATE pending SET state='executing' WHERE id=?`, id)
	must(t, err)
	r.ledger(t, `UPDATE taint SET content_id=? WHERE subject=?`, snap, undoWS)
	if v := r.s.taintOf([]string{undoWS})[undoWS]; v == nil || v.ContentID != snap || r.block() != "undo:"+id {
		t.Fatalf("auditd names %+v, the block %q", v, r.block())
	}
	if rep := r.s.clearEnded(id, "failed"); rep["ok"] != false || r.rowKind(id) != "ask failed EFFECT_FAILED -" || r.block() != "" || r.s.undoing("claude") != "" {
		t.Errorf("a RESULT failed: %v, the row %q, the block %q, the mark %q", rep, r.rowKind(id), r.block(), r.s.undoing("claude"))
	}

	id, _ = r.waits(t)
	fired := r.crashAt("pending.intent")
	r.approveOnly(t, r.key, id)
	if r.wait(); !fired() || r.block() != "undo:"+id {
		t.Fatalf("it never died, the block %q", r.block())
	}
	r.s.cfg.SealCrash = nil
	if rep := r.s.reconcileRow(id); rep["ok"] != false || r.rowKind(id) != "ask failed EFFECT_FAILED -" || r.block() != "" || r.s.undoing("claude") != "" {
		t.Errorf("an INTENT alone: %v, the row %q, the block %q, the mark %q", rep, r.rowKind(id), r.block(), r.s.undoing("claude"))
	}
}

// #910: btrfs commits the exchange with the delete of the replaced tree. If that fails, a sync does it before the RESULT, or a power
// cut could bring the old tree back under a workspace that auditd calls clean. If the sync fails too, the clear didn't happen. The
// next clean-up deletes the tree. A clear whose delete works needs no sync (TestClearOrder).
func TestClearDeleteFails(t *testing.T) {
	for _, c := range []struct {
		name        string
		syncs       bool
		row, stands string
		after       []string
	}{
		{"the sync works", true, "ask executed  -", `clean at epoch 2, block "", 0 copies, 0 modules`, []string{
			"btrfs: delete claude.undo-S (held)",
			"journal: the replaced workspace W.undo-S is not deleted: btrfs: delete; syncing the file system instead",
			"btrfs: sync claude (held)",
			"record: RESULT executed",
			"journal: accepted the 0 control paths of S",
			"journal: executed: workspace:claude#1 is clean, and S is the base of its next review",
		}},
		{"the sync fails", false, "ask failed EFFECT_FAILED -", `tainted at epoch 1, block "", 0 copies, 0 modules`, []string{
			"btrfs: delete claude.undo-S (held)",
			"journal: the replaced workspace W.undo-S is not deleted: btrfs: delete; syncing the file system instead",
			"btrfs: sync claude (held)",
			"journal: the exchange may not last a power cut: the sync: btrfs: sync",
			"record: RESULT failed",
		}},
	} {
		r := newClearRig(t)
		id, snap := r.waits(t)
		r.fb.fail = func(call string) error {
			if strings.HasPrefix(call, "delete claude.undo-") && r.fb.count("delete claude.undo-") == 1 {
				return errors.New("btrfs: delete")
			}
			if strings.HasPrefix(call, "sync") && !c.syncs {
				return errors.New("btrfs: sync")
			}
			return nil
		}
		denials := 0
		r.s.denyHour = &audit.Coalescer{Now: func() time.Time { denials++; return time.Now() }}
		got := r.steps(t, id, snap, func() { r.approve(t, id) })
		if denials > 0 {
			t.Errorf("%s: a DENY record, though no task asked, and auditd refuses it while its disk is full", c.name)
		}
		if r.s.denyRecord(floor(ops.Busy, "", clearOp), "", "claude", ""); denials == 0 {
			t.Fatal("this test sees no DENY record")
		}
		at := slices.Index(got, c.after[0])
		if at < 0 || len(got) < at+len(c.after) || !slices.Equal(got[at:at+len(c.after)], c.after) {
			t.Errorf("%s: the steps:\n%s\nwant at the end\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.after, "\n"))
		}
		if s := r.stands(t); r.rowKind(id) != c.row || s != c.stands || !slices.Equal(r.rowsOf(reviewKind), []string{snap}) {
			t.Errorf("%s: the row %q, want %q; %s, want %s", c.name, r.rowKind(id), c.row, s, c.stands)
		}
	}
}

// #910: agentbox-git doesn't start while 2/0 is full, and rootd's sweep waited for it. A clear asks git nothing, so the sweeps settle
// one whose record rootd couldn't read when it started, and run one that was approved, with no agentbox-git at all. A row that needs
// git still waits for it.
func TestClearSweepsWithoutGit(t *testing.T) {
	r := newClearRig(t)
	r.gitFn = func(map[string]any) (map[string]any, error) { return nil, errors.New("svc-git.sock: no such file") }
	comment := r.comment(t, r.taskOf(t, "admin:x", 3), 7).ID
	_, err := r.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE ended_at IS NULL`)
	must(t, err)
	moveTo(t, r.s.db, comment, "approved")

	id, _ := r.waits(t)
	fired := r.crashAt("pending.intent")
	r.approveOnly(t, r.key, id)
	if r.wait(); !fired() {
		t.Fatal("it never died")
	}
	q := r.s.auditQ
	var asked atomic.Int32
	const fails = 3 // once at the start, and in two sweeps
	r.s.auditQ = func(m map[string]any) (map[string]any, error) {
		if m["type"] == "op.get" && m["opId"] == id && asked.Add(1) <= fails {
			return nil, errors.New("auditd is busy")
		}
		return q(m)
	}
	r.s.cfg.SealCrash = nil
	r.s.tasks.undos.Clear()
	r.s.reconcileStart()
	if state, _ := r.state(id); state != "executing" || r.block() != "undo:"+id || asked.Load() != 1 {
		t.Fatalf("after the start the row is %s, the block %q", state, r.block())
	}
	if rep := r.s.rescan("claude", true); rep["error"] != "a taint clear of this agent is running: rescan after it ends" || r.block() != "undo:"+id {
		t.Fatalf("a rescan while nobody knows how the clear ended: %v, the block %q", rep, r.block())
	}
	sweeps := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		looped := make(chan struct{})
		go func() { r.s.sweepLoop(ctx); close(looped) }()
		return sync.OnceFunc(func() { cancel(); <-looped; r.wait() })
	}
	lower(t, &sweepEvery, 2*cleanWait) // each sweep holds the lock of the account steps for cleanWait while a clear runs, which needs it too
	lower(t, &gitPoll, time.Millisecond)
	lower(t, &gitWait, time.Hour)
	stop := sweeps()
	t.Cleanup(stop)
	waitFor(t, func() bool { return r.rowKind(id) == "ask failed EFFECT_FAILED -" && r.block() == "" })
	stop()
	if asked.Load() < fails+1 || r.rowKind(comment) != "ask approved  plain" {
		t.Errorf("after %d looks the row that needs git is %q", asked.Load(), r.rowKind(comment))
	}
	if task, rep := r.startTaskOf(t); rep["ok"] != true {
		t.Errorf("the next task: %v", rep)
	} else {
		r.end(t, task)
	}

	id, _ = r.waits(t)
	r.s.stopping.Store(true) // rootd ends after the approval, before anything claims the row
	r.approveOnly(t, r.key, id)
	if r.wait(); r.rowKind(id) != "ask approved  plain" {
		t.Fatalf("the approved clear is %q", r.rowKind(id))
	}
	r.s.stopping.Store(false)
	stop = sweeps()
	t.Cleanup(stop)
	waitFor(t, func() bool { return r.rowKind(id) == "ask executed  -" })
	stop()
	if got := r.stands(t); got != `clean at epoch 2, block "", 0 copies, 0 modules` || r.rowKind(comment) != "ask approved  plain" {
		t.Errorf("after the approved one: %s, and the row that needs git is %q", got, r.rowKind(comment))
	}
}

// #910: agentbox attach rescan lifts no task block of an undo or a review that runs, and none while it can't read whether a row that has
// one is over: without its block a task could start on a workspace that is just being exchanged.
func TestRescanKeepsUndo(t *testing.T) {
	r := newClearRig(t)
	h := "undo:" + ids.New(ids.Snap)
	release, err := r.s.tasks.hold("claude", h)
	must(t, err)
	if rep := r.s.rescan("claude", true); rep["error"] != "a task undo of this agent is running: rescan after it ends" || r.block() != h {
		t.Errorf("during an undo: %v, the block %q", rep, r.block())
	}
	release()

	h = "undo:" + ids.New(ids.Pending) // of a row, after a restart: with no mark
	must(t, attach.Begin(r.s.db, "claude", h, time.Now()))
	_, err = r.s.db.Exec(`ALTER TABLE pending RENAME TO away`)
	must(t, err)
	if rep := r.s.rescan("claude", true); rep["blocked"] != true || !strings.HasPrefix(fmt.Sprint(rep["error"]), "the pending table: ") || r.block() != h {
		t.Errorf("with no pending table: %v, the block %q", rep, r.block())
	}
	_, err = r.s.db.Exec(`ALTER TABLE away RENAME TO pending`)
	must(t, err)
	if rep := r.s.rescan("claude", true); rep["blocked"] != false || r.block() != "" {
		t.Errorf("of a row that is over: %v, the block %q", rep, r.block())
	}
}

// #910: only the end of a clear asks auditd whether it cleared anything. A row that can't be read while auditd has a RESULT executed of it waits
// for the next sweep: taken for another op's it would end executed, though auditd cleared nothing.
func TestClearRowUnread(t *testing.T) {
	r := newClearRig(t)
	id, _ := r.waits(t)
	var killed atomic.Bool
	q := r.s.auditQ
	r.s.auditQ = func(m map[string]any) (map[string]any, error) {
		rep, err := q(m)
		if m["type"] == "RESULT" && m["opId"] == id {
			dies(&killed)
		}
		return rep, err
	}
	r.fb.before = func(call string) {
		if strings.HasPrefix(call, "exchange") {
			r.taint(t) // so auditd takes the RESULT, and clears nothing
		}
	}
	r.approveOnly(t, r.key, id)
	if r.wait(); !killed.Load() {
		t.Fatal("it never died")
	}
	r.fb.before = nil
	r.s.tasks.undos.Clear()
	var op string
	_, err := r.s.db.Exec(`PRAGMA ignore_check_constraints=1`)
	must(t, err, r.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, id).Scan(&op))
	put := func(op string) {
		_, err := r.s.db.Exec(`UPDATE pending SET op=? WHERE id=?`, op, id)
		must(t, err)
	}
	broken := true
	r.s.auditQ = func(m map[string]any) (map[string]any, error) {
		rep, err := q(m)
		if broken && m["type"] == "op.get" && m["opId"] == id {
			put("{") // from here on no query reads its name
		}
		return rep, err
	}
	for name, pass := range map[string]func(){"rootd's start": func() {
		was, says := log.Writer(), &logBuf{}
		log.SetOutput(says)
		r.s.reconcileStart()
		if log.SetOutput(was); !strings.Contains(says.String(), ": left executing for the sweep") {
			t.Errorf("the start says %s", says)
		}
	}, "a sweep": func() {
		if rep := r.s.inspect(id, time.Time{}); rep["retry"] != true {
			t.Errorf("the sweep says %v", rep)
		}
	}} {
		pass()
		if state, _ := r.state(id); state != "executing" || r.block() != "undo:"+id {
			t.Fatalf("after %s that can't read the row it is %s, the block %q", name, state, r.block())
		}
		put(op)
	}
	broken = false
	r.s.sweep()
	r.wait()
	if got := r.stands(t); r.rowKind(id) != "ask failed EFFECT_FAILED -" || got != `tainted at epoch 2, block "", 0 copies, 0 modules` {
		t.Errorf("after the next sweep the row is %q; %s", r.rowKind(id), got)
	}
}

// #910: the release of the task block fails once, as it does on a full disk, after the clear ended. The next sweep that can lifts it: without
// that no task of the agent would start until rootd's next start.
func TestClearBlockStays(t *testing.T) {
	r := newClearRig(t)
	id, _ := r.waits(t)
	_, err := r.s.db.Exec(`CREATE TRIGGER full BEFORE DELETE ON task_block BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END`)
	must(t, err)
	if rep := r.approve(t, id); rep["state"] != "executed" || r.block() != "undo:"+id {
		t.Fatalf("the clear: %v, the block %q", rep, r.block())
	}
	if r.s.sweep(); r.block() != "undo:"+id {
		t.Fatalf("the block %q", r.block())
	}
	_, err = r.s.db.Exec(`DROP TRIGGER full`)
	must(t, err)
	r.s.sweep()
	if got := r.stands(t); got != `clean at epoch 2, block "", 0 copies, 0 modules` || r.s.undoing("claude") != "" {
		t.Errorf("after the sweep: %s, the mark %q", got, r.s.undoing("claude"))
	}
	task, rep := r.startTaskOf(t)
	if rep["ok"] != true {
		t.Errorf("the next task: %v", rep)
	}
	r.end(t, task)

	// an approved restore of an agent takes its block just before its claim: no sweep in between may lift it
	id = r.row(t, "workspace.restore", map[string]any{"id": ids.New(ids.Snap)}, "approved", r.s.clock())
	_, err = r.s.takeBlock(id, "claude")
	must(t, err)
	if r.s.cleanAll(); r.block() != "undo:"+id || r.s.undoing("claude") != "undo:"+id {
		t.Errorf("the block %q and the mark %q of a restore that is about to run", r.block(), r.s.undoing("claude"))
	}
	moveTo(t, r.s.db, id, "refused")
	if r.s.cleanAll(); r.block() != "" || r.s.undoing("claude") != "" {
		t.Errorf("once it is over: the block %q, the mark %q", r.block(), r.s.undoing("claude"))
	}
}

// #910: rootd makes a Go store again for each active agent that has none, or one that is still root's, which a rootd that ended in the
// middle left: the proxy can write in neither. Another one, one of an agent that is gone, and one that can't be looked at, it leaves alone.
func TestRemakeCaches(t *testing.T) {
	r := newClearRig(t)
	for _, name := range []string{"codex", "gemini", "goose", "old"} {
		_, err := accounts.Add(r.s.db, name, 0, time.Now())
		must(t, err)
	}
	_, err := accounts.Retire(r.s.db, "old", time.Now(), func(*sql.Tx) error { return nil })
	must(t, err, os.MkdirAll(storeOf("gemini"), 0o700))
	lower(t, &ownerOf, func(p string) (uint32, error) {
		if _, err := os.Lstat(p); err != nil {
			return 0, err
		}
		switch p {
		case storeOf("gemini"):
			return 0, nil
		case storeOf("goose"):
			return 0, errors.New("input/output error")
		}
		return 997, nil
	})
	must(t, os.MkdirAll(storeOf("goose"), 0o700))
	var made []string
	r.s.store = func(a accounts.Agent, _ uint64) error { made = append(made, a.Name); return nil }
	r.s.agentMu.Lock() // an account step, which may retire one of them
	r.s.cleanAll()
	if r.s.agentMu.Unlock(); len(made) > 0 {
		t.Errorf("beside an account step rootd made the stores of %q", made)
	}
	r.s.cleanAll()
	if slices.Sort(made); !slices.Equal(made, []string{"codex", "gemini"}) {
		t.Errorf("rootd made the stores of %q again", made)
	}
}

// #910: lateRows has each op whose executor asks agentbox-git, or agentboxd about a fact, and a batch and its members, and no other op.
// A taint.clear is one if it is a branch's (#959).
func TestLateRows(t *testing.T) {
	r := newClearRig(t)
	of := func(name, batch any, args string) (yes bool) {
		must(t, r.s.db.QueryRow(`SELECT `+lateRows+` FROM (SELECT ? AS batch, json_object('name', ?, 'args', json(?)) AS op)`, batch, name, args).Scan(&yes))
		return yes
	}
	is := func(name, batch any) bool { return of(name, batch, "{}") }
	if of(clearOp, nil, `{"subject":"workspace:claude#1"}`) || !of(clearOp, nil, `{"subject":"ref:claude/app:refs/heads/main"}`) {
		t.Error("the clear of a workspace waits for agentbox-git, or that of a branch doesn't")
	}
	for name, ex := range executors {
		var late bool
		switch ex.(type) {
		case gitOp, repoCreate, pushPolicyExec, batchOp, releaseExec, purgeExec:
			late = true
		}
		if is(name, nil) != late || !is(name, "pnd_batch") {
			t.Errorf("%s: a row that waits: %v, in a batch: %v", name, is(name, nil), is(name, "pnd_batch"))
		}
	}
	if !is(nil, nil) {
		t.Error("a row with no name, an earlier release's, isn't one")
	}
}

// #910: agents can fill 2/0, and each its own 1/N in it, and then btrfs refuses rootd's own changes in data/ too. A review, a clear and
// the clean-up after it still work: each of their steps runs past the limits. The limits hold again between two steps, after a
// clear that ends early, and once a rootd that died in a step starts again. Two clears at once never share a step, or the end of
// one would stop the other. A step that is stopped all the same, by another process's end of the override, runs again.
func TestClearFullQuota(t *testing.T) {
	const codexWS = "workspace:codex#2"
	r := newClearRig(t)
	r.s.tasks.cfg.Accounts = codexToo{dirAccounts{r.ws, r.snaps}}
	codex, _ := r.s.tasks.cfg.Accounts.Lookup("codex")
	must(t, os.MkdirAll(codex.Workspace, 0o700), os.WriteFile(filepath.Join(codex.Workspace, "b.txt"), []byte("two\n"), 0o600), os.MkdirAll(storeOf("codex"), 0o700),
		r.s.audit(map[string]any{"type": "TAINT", "subject": codexWS, "source": "web"}))
	_, err := accounts.Add(r.s.db, "codex", 0, time.Now())
	must(t, err)
	var mu sync.Mutex
	var on bool
	var steps, again int
	tried := map[string]bool{}
	set := func(to bool) {
		if r.s.overMu.TryLock() {
			r.s.overMu.Unlock()
			t.Error("a step runs without the lock of the override, so the end of another one can stop it")
		}
		mu.Lock()
		defer mu.Unlock()
		if on == to {
			t.Error("a step runs while another one has the override")
		}
		if steps == 0 && exists(r.snaps) {
			t.Error("the directory of the snapshots was made outside the override")
		}
		on = to
		steps++
	}
	limits := func() bool { mu.Lock(); defer mu.Unlock(); return !on }
	r.s.past = func(f func() error) error { // as quota.Past
		for {
			set(true)
			err := f()
			if set(false); !quota.Full(err) {
				return err
			}
			mu.Lock()
			again++
			mu.Unlock()
		}
	}
	r.s.tasks.over = r.s.overQuota
	full := func(call string) error {
		mu.Lock()
		defer mu.Unlock()
		if !on {
			t.Errorf("%s: outside the override", call)
			return fmt.Errorf("%s: %w", call, syscall.EDQUOT)
		}
		if !tried[call] { // the btrfs command has words, and no errno
			tried[call] = true
			return errors.New(call + ": exit status 1: ERROR: Disk quota exceeded")
		}
		return nil
	}
	r.fb.fail = full
	made := r.s.store
	r.s.store = func(a accounts.Agent, n uint64) error {
		if err := full("create " + filepath.Base(cacheOf(a))); err != nil {
			return err
		}
		return made(a, n)
	}

	r.refusedWrite(t, "a.txt")
	id, snap := r.waits(t)
	if rep := r.approve(t, id); rep["state"] != "executed" || !limits() {
		t.Errorf("a clear: %v; the limits hold after it: %v", rep, limits())
	}
	// S, one more snapshot of the live tree, its delete, the old store, the new one, the copy and the exchange; the old tree's delete has the
	// same words as that of the snapshot
	if got := r.stands(t); got != `clean at epoch 2, block "", 0 copies, 0 modules` || again != 7 || r.fb.count("delete claude.undo-") != 3 {
		t.Errorf("after it: %s, %d steps ran again: %v", got, again, slices.Sorted(maps.Keys(tried)))
	}

	r.taint(t) // one that ends after its purge, and the clean-up of an older S and of a copy that nothing uses
	id, _ = r.waits(t)
	must(t, os.Mkdir(r.ws+".undo-"+snap, 0o700))
	r.fb.before = func(call string) {
		if call == "delete store-claude" {
			r.ledger(t, `UPDATE taint SET epoch=epoch+1 WHERE subject=?`, undoWS)
		}
	}
	if rep := r.approve(t, id); rep["reason"] != "STALE:taint_moved" || !limits() {
		t.Errorf("a clear that ends early: %v; the limits hold after it: %v", rep, limits())
	}
	r.fb.before = nil
	if got := r.stands(t); !strings.HasSuffix(got, `block "", 0 copies, 0 modules`) {
		t.Errorf("after it: %s", got)
	}

	r.taint(t)
	mine, _ := r.waits(t)
	v := r.start(t, "codex")
	if no := v.read(); no != "" {
		t.Fatal(no)
	}
	theirs := pendingID(t, v.pend(v.head.ControlDigest))
	var both sync.WaitGroup
	for _, id := range []string{mine, theirs} {
		both.Go(func() {
			if rep := r.approve(t, id); rep["state"] != "executed" {
				t.Errorf("one of two at once: %v", rep)
			}
		})
	}
	both.Wait()
	if r.wait(); !limits() || r.s.taintOf([]string{codexWS})[codexWS].Tainted {
		t.Errorf("after two at once: the limits hold: %v", limits())
	}

	r.fb.fail = func(call string) error { // an agent's own snapshot stays in the limits: a task can ask for as many as it likes
		if !limits() {
			t.Errorf("%s: past the limits", call)
		}
		return nil
	}
	acct, _ := r.s.tasks.cfg.Accounts.Lookup("claude")
	must(t, r.s.tasks.snapshotAt(acct, "", "", "agent", ids.New(ids.Snap), "admin", r.s.taintOf([]string{undoWS})[undoWS].Epoch))
	r.fb.fail = full

	left := filepath.Join(r.snaps, ids.New(ids.Snap)) // of a review whose rootd stopped before the row
	must(t, os.Mkdir(left, 0o700))
	if r.s.tasks.sweepSnapshots(); exists(left) || !limits() {
		t.Errorf("a start leaves a snapshot without a row: %v; the limits hold after it: %v", exists(left), limits())
	}

	mu.Lock()
	was := steps
	mu.Unlock()
	r.s.endOverride() // what a start does first
	if !limits() || steps != was+2 {
		t.Errorf("a start takes %d steps of the override", steps-was)
	}
}

// #910: quota.Override ends for every caller once one of them ends it, so rootd has one way to it: overQuota, which has a lock.
func TestOneOverride(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	var past, override int
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for l := range strings.Lines(string(mustRead(t, f))) {
			code, _, _ := strings.Cut(l, "//")
			past += strings.Count(code, "quota.Past")
			override += strings.Count(code, "quota.Override")
		}
	}
	if len(files) < 50 || past != 1 || override != 0 {
		t.Errorf("%d files: quota.Past %d times, quota.Override %d times", len(files), past, override)
	}
}

// keeps makes the snapshots of claude's workspace that what says, oldest first by their rows, with what is left of each one's
// clear: "refused 25h" is one whose clear ended refused, and was made 25 h ago, "open" one of a review that nobody answered yet, and
// a kind or a workspace makes it another one's.
func (r *clearRig) keeps(t *testing.T, what ...string) (snaps []string) {
	t.Helper()
	for _, w := range what {
		id, f := ids.New(ids.Snap), strings.Fields(w)
		kind, ws := reviewKind, undoWS
		switch f[0] {
		case "agent", "task-start", "pre-restore":
			kind = f[0]
		case "elsewhere":
			ws = "workspace:claude#7"
		}
		_, err := r.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',NULL,?,1)`, id, ws, kind)
		must(t, err, os.MkdirAll(filepath.Join(r.snaps, id), 0o700))
		snaps = append(snaps, id)
		if len(f) == 2 {
			age, err := time.ParseDuration(f[1])
			must(t, err)
			r.row(t, clearOp, map[string]any{"subject": ws, "contentId": id}, f[0], r.s.clock().Add(-age))
		}
	}
	return snaps
}

// row writes a row of op name with args, made at at and now in state.
func (r *clearRig) row(t *testing.T, name string, args map[string]any, state string, at time.Time) string {
	t.Helper()
	id := ids.New(ids.Pending)
	_, err := r.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at) VALUES(?,'','claude',?,'{}',?,?,'pending',?,?,?)`,
		id, jsonOf(map[string]any{"name": name, "args": args}), id, id, id, at.UnixMilli()+1e9, at.UnixMilli())
	must(t, err)
	moveTo(t, r.s.db, id, state)
	return id
}

// kept is the snapshots that are left: their rows, oldest first, and their subvolumes.
func (r *clearRig) kept(t *testing.T) (rows, dirs []string) {
	t.Helper()
	rows, err := r.s.column(`SELECT id FROM workspace_snapshots ORDER BY rowid`)
	es, _ := os.ReadDir(r.snaps)
	must(t, err)
	for _, e := range es {
		dirs = append(dirs, e.Name())
	}
	return rows, dirs
}

// #910: which snapshots of reviews are over. The base of the next review stays, and so does what a person can still approve, and for
// 24 h what a review can still compare with. Rows count in the order in which they went in: the clock can step back. What auditd
// names as clean stays, whatever rootd's rows say.
func TestCleanSnapshots(t *testing.T) {
	for _, c := range []struct {
		name  string
		rows  []string
		named int // auditd's content id of the workspace: that of this one, -1 for none
		stay  []int
	}{
		{"clears that are open, however old", []string{"pending 48h", "approved 48h", "executing 48h"}, -1, []int{0, 1, 2}},
		{"the last clear that ended without effect", []string{"refused 23h59m"}, -1, []int{0}},
		{"one that did so a day ago", []string{"refused 24h"}, -1, nil},
		{"each state that has no effect", []string{"denied 25h", "expired 25h", "refused 25h", "failed 25h", "indeterminate 25h"}, -1, nil},
		{"one before a newer review", []string{"refused 1h", "failed 1h", "pending 0h"}, -1, []int{2}},
		{"one before a newer review, once the clock went back", []string{"refused 1h", "pending 2h"}, -1, []int{1}},
		{"one before a review that nobody answered yet", []string{"refused 1h", "open"}, -1, []int{0, 1}},
		{"the base", []string{"executed 1000h"}, 0, []int{0}},
		{"two clears", []string{"executed 100h", "executed 90h"}, 1, []int{1}},
		{"two clears, once the clock went back", []string{"executed 1h", "executed 2h"}, 1, []int{1}},
		{"a base that rootd's rows don't know", []string{"executed 100h", "executed 90h"}, 0, []int{0, 1}},
		{"a base whose clear ended failed here", []string{"failed 100h", "failed 90h"}, 0, []int{0}},
		{"an old one that no clear names", []string{"open", "executed 1h"}, 1, []int{1}},
		{"a clear that is open while a newer one ran", []string{"approved 2h", "executed 1h"}, 1, []int{0, 1}},
		{"the base, and what came after it", []string{"executed 9h", "refused 8h", "refused 7h"}, 0, []int{0, 2}},
		{"a base that auditd doesn't name, and what came after it", []string{"executed 9h", "refused 8h"}, -1, []int{0, 1}},
		{"snapshots of other kinds and of an older agent", []string{"agent", "task-start", "pre-restore", "elsewhere", "executed 1h"}, 4, []int{0, 1, 2, 3, 4}},
	} {
		for by, clean := range map[string]func(*server){"a clear": func(s *server) { s.clearOver("claude") }, "a sweep": (*server).cleanAll} {
			r := newClearRig(t)
			r.clocked() // the ages are exact
			snaps := r.keeps(t, c.rows...)
			if c.named >= 0 {
				r.ledger(t, `UPDATE taint SET tainted=0, content_id=? WHERE subject=?`, snaps[c.named], undoWS)
			}
			var want []string
			for _, i := range c.stay {
				want = append(want, snaps[i])
			}
			clean(r.s)
			if rows, dirs := r.kept(t); !slices.Equal(rows, want) || !slices.Equal(slices.Sorted(slices.Values(dirs)), slices.Sorted(slices.Values(want))) {
				t.Errorf("%s, after %s: the rows %q and the subvolumes %q of %q stay, want %v", c.name, by, rows, dirs, snaps, c.stay)
			}
		}
	}
}

// #910: the clean-up of a workspace that is busy, or whose base auditd can't tell, deletes nothing, and one whose delete fails tries
// again. The next one does all of it, also at a start with no agentbox-git yet. It deletes the writable copies too, but not one that a
// clear or a restore still uses, nor what isn't a copy of a snapshot.
func TestCleanSnapshotsLater(t *testing.T) {
	for name, c := range map[string]func(t *testing.T, r *clearRig) (heals func()){
		"a busy workspace": func(t *testing.T, r *clearRig) func() { return r.s.tasks.wsLock(undoWS, time.Minute) },
		"an account step":  func(t *testing.T, r *clearRig) func() { r.s.agentMu.Lock(); return r.s.agentMu.Unlock }, // agent.remove archives them
		"no answer from auditd": func(t *testing.T, r *clearRig) func() {
			sock := r.s.cfg.AuditSocket
			r.s.cfg.AuditSocket += ".gone"
			return func() { r.s.cfg.AuditSocket = sock }
		},
		"a delete that fails": func(t *testing.T, r *clearRig) func() {
			r.fb.fail = func(call string) error { return errors.New("btrfs: " + call) }
			return func() { r.fb.fail = nil }
		},
	} {
		r := newClearRig(t)
		snaps := r.keeps(t, "executed 9h", "executed 8h", "refused 7h", "refused 6h")
		var copies []string
		for _, id := range []string{snaps[0], ids.New(ids.Snap), snaps[1], ids.New(ids.Snap)} {
			copies = append(copies, r.ws+".undo-"+id)
		}
		copies = append(copies, r.ws+".undo-mine", r.ws+".undo-"+ids.New(ids.Snap), r.ws+".undo-"+ids.New(ids.Snap))
		for _, p := range copies {
			must(t, os.MkdirAll(filepath.Join(p, "sub"), 0o700))
		}
		owner := ownerOf
		lower(t, &ownerOf, func(p string) (uint32, error) {
			switch p {
			case copies[5]: // an older claude's, which agent.remove couldn't archive
				return 70009, nil
			case copies[6]:
				return 0, errors.New("input/output error")
			}
			return owner(p)
		})
		now := r.s.clock()
		r.row(t, clearOp, map[string]any{"subject": undoWS, "contentId": snaps[1]}, "executing", now)
		r.row(t, "workspace.restore", map[string]any{"id": strings.TrimPrefix(copies[3], r.ws+".undo-")}, "executing", now)
		state := func() string {
			rows, dirs := r.kept(t)
			left, _ := filepath.Glob(r.ws + ".undo-*")
			return fmt.Sprint(len(rows), len(dirs), len(left))
		}
		heals := c(t, r)
		r.s.cleanAll()
		if got := state(); got != "4 4 7" {
			t.Errorf("%s: %s are left", name, got)
		}
		heals()
		r.gitFn = func(map[string]any) (map[string]any, error) { return nil, errors.New("svc-git.sock: no such file") }
		q := r.s.auditQ
		r.s.auditQ = func(m map[string]any) (map[string]any, error) { // so both rows stay executing
			if m["type"] == "op.get" {
				return nil, errors.New("auditd is busy")
			}
			return q(m)
		}
		ctx, stop := context.WithCancel(context.Background())
		stop()
		r.s.sweepLoop(ctx) // one pass: rootd's first
		left, _ := filepath.Glob(r.ws + ".undo-*")
		if rows, dirs := r.kept(t); !slices.Equal(rows, []string{snaps[1]}) || !slices.Equal(dirs, rows) ||
			!slices.Equal(left, slices.Sorted(slices.Values(copies[2:]))) {
			t.Errorf("%s, then the next start: the snapshots %q and %q of %q, the copies %q of %q", name, rows, dirs, snaps, left, copies)
		}
	}
}

// #910: each question to an auditd that hangs takes 3 s, and rootd says READY only after its first clean-up. So the clean-up of all agents asks
// no further once a question took all its time. An auditd that is away, or that can't answer for one agent, costs no time, so it is asked
// about each agent: an answer that never comes for the first one must not keep what the others left.
func TestCleanAllHungAuditd(t *testing.T) {
	r := newClearRig(t)
	r.s.tasks.cfg.Accounts = codexToo{dirAccounts{r.ws, r.snaps}}
	_, err := accounts.Add(r.s.db, "codex", 0, time.Now())
	must(t, err)
	var copies []string
	for _, a := range []string{"claude", "codex"} {
		acct, err := r.s.tasks.cfg.Accounts.Lookup(a)
		must(t, err)
		copies = append(copies, undoCopy(acct, ids.New(ids.Snap)))
	}
	lower(t, &ownerOf, func(p string) (uint32, error) { return 70001 + uint32(slices.Index(copies, p)), nil })
	var logs logBuf
	was := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(was) })
	answers := r.s.cfg.AuditSocket
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	hangs, _ := fakeAuditd(t, func(string) string { <-stop; return "" })
	oneFails, _ := fakeAuditd(t, func(sub string) string {
		if sub == undoWS {
			return `{"ok":false,"code":"AUDIT_UNAVAILABLE"}`
		}
		return `{"ok":true,"subject":{"subject":"` + sub + `","tainted":false,"epoch":4}}`
	})
	for _, c := range []struct {
		name, socket string
		unknown      int // questions without an answer
		left         []string
	}{
		{"hangs", hangs, 1, copies},
		{"is away", answers + ".gone", 2, copies},
		{"fails for claude", oneFails, 1, copies[:1]},
		{"answers", answers, 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			must(t, os.MkdirAll(copies[0], 0o700), os.MkdirAll(copies[1], 0o700))
			if logs.Reset(); c.socket == hangs {
				lower(t, &subjectsWait, 100*time.Millisecond)
			}
			r.s.cfg.AuditSocket = c.socket
			r.s.cleanAll()
			left := slices.DeleteFunc(slices.Clone(copies), func(p string) bool { return !exists(p) })
			if n := strings.Count(logs.String(), "auditd doesn't say which"); n != c.unknown || !slices.Equal(left, c.left) {
				t.Errorf("%d questions without an answer, want %d; %q are left, want %q; the journal:\n%s", n, c.unknown, left, c.left, logs.String())
			}
		})
	}
}

// #910: a person who read a review and answered it, but whose clear ended without effect, gets a short page for the same files, or
// first of all what changed since then. That is so for one day, for this person and with the snapshot that they read. Whatever isn't
// so gives the whole page alone, as another person has it. The numbers, what the next approval binds and what it has to accept are
// the same each time.
func TestReviewReadBefore(t *testing.T) {
	const day = int64(24 * time.Hour / time.Millisecond)
	const whole, short, changed = "", "no file changed", "changed"
	const again = "to see the whole page again, with all that you skipped: sudo agentbox taint review claude\n"
	nothing := func(*testing.T, *clearRig, string) {}
	change := func(t *testing.T, r *clearRig, _ string) { r.put(t, "a.txt", "two\n") }
	touch := func(t *testing.T, r *clearRig, _ string) { // as a reinstall does
		was := treediff.Stamp
		lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) { s, err := was(e); return "later " + s, err })
	}
	says := func(old, new string) func(*testing.T, *clearRig, string) { // the clear before, with its hash
		return func(t *testing.T, r *clearRig, _ string) {
			var id string
			must(t, r.s.db.QueryRow(`SELECT id FROM pending`).Scan(&id))
			r.edit(t, id, old, new)
		}
	}
	const two = "change: a.txt\n    @@ -1,1 +1,1 @@\n    -one\n    +two\n"
	const unlisted = "nothing that a review lists: a file has another time or inode, say, or git made an empty folder\n"
	for _, c := range []struct {
		name  string
		state string // how the clear ended
		later int64  // ms after the clear's row was made
		then  func(t *testing.T, r *clearRig, snap string)
		part  string
		lines string
	}{
		{"the same files", "denied", 1000, nothing, short, again},
		{"the same files, after a clear that expired", "expired", 1000, nothing, short, again},
		{"the same files, after a clear that was refused", "refused", 1000, nothing, short, again},
		{"the same files, after a clear that failed", "failed", 1000, nothing, short, again},
		{"the same files at another epoch", "refused", 1000, func(t *testing.T, r *clearRig, _ string) {
			r.ledger(t, `UPDATE taint SET epoch=epoch+1 WHERE subject=?`, undoWS)
		}, short, again},
		{"the same files just before a day is over", "refused", day - 1, nothing, short, again},
		{"the same files after a day", "refused", day, nothing, whole, ""},
		{"the same files once the clock went back", "refused", -1, nothing, whole, ""},
		{"the same files for another person", "refused", 1000, func(t *testing.T, r *clearRig, _ string) { r.forget(t) }, whole, ""},
		{"the same files for root, whom sudo makes of anybody", "refused", 1000, func(t *testing.T, r *clearRig, _ string) {
			_, err := r.s.db.Exec(`UPDATE pending SET human='root'`)
			must(t, err)
			r.reader = 0
		}, whole, ""},
		{"the same files against another base", "refused", 1000, says(`"base":""`, `"base":"`+ids.New(ids.Snap)+`"`), whole, ""},
		{"the same files with a number that differs", "refused", 1000, says(`"highRisk":0`, `"highRisk":7`), whole, ""},
		{"the same files whose clear is another workspace's", "refused", 1000, says(undoWS, "workspace:claude#7"), whole, ""},
		{"the same files whose clear is none of a review", "refused", 1000, says(`"epoch":1`, `"epoch":2`), whole, ""},
		{"a file that changed", "refused", 1000, change, changed, two},
		{"a file that changed just before a day is over", "refused", day - 1, change, changed, two},
		{"a file that changed after a day", "refused", day, change, whole, ""},
		{"a file that changed, for another person", "refused", 1000, func(t *testing.T, r *clearRig, _ string) { change(t, r, ""); r.forget(t) }, whole, ""},
		{"a file that changed, and a snapshot that is gone", "refused", 1000, func(t *testing.T, r *clearRig, snap string) {
			change(t, r, "")
			must(t, os.RemoveAll(filepath.Join(r.snaps, snap)))
		}, whole, ""},
		{"a file that is gone", "refused", 1000, func(t *testing.T, r *clearRig, _ string) { must(t, os.Remove(filepath.Join(r.ws, "a.txt"))) }, changed, "delete: a.txt\n"},
		{"a file that came back as it was", "refused", 1000, touch, changed, unlisted},
		{"an empty folder of git's own", "refused", 1000, func(t *testing.T, r *clearRig, _ string) {
			must(t, os.Mkdir(filepath.Join(r.ws, ".git/objects/ab"), 0o700))
		}, changed, unlisted},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newClearRig(t)
			clock := r.clocked()
			r.put(t, "CLAUDE.md", "be brief\n")
			r.put(t, "b.txt", "stays\n")
			r.put(t, ".git/HEAD", "ref: refs/heads/main\n")
			must(t, os.MkdirAll(filepath.Join(r.ws, ".git/objects"), 0o700), os.MkdirAll(filepath.Join(r.ws, ".git/refs"), 0o700))
			first := r.review(t)
			id := pendingID(t, first.pend(first.head.ControlDigest))
			at := clock.at()
			moveTo(t, r.s.db, id, c.state)
			c.then(t, r, first.head.Snapshot)
			clock.set(at + c.later)
			bound := func(v *reviewer) map[string]any {
				b := r.loaded(t, pendingID(t, v.pend(v.head.ControlDigest))).bound
				delete(b, "report") // it names the snapshot
				return b
			}
			v := r.review(t)
			binds := bound(v)
			r.forget(t)
			other := r.review(t) // as another person sees it
			mine, _ := noPackages("", v.head.Snapshot)
			theirs, _ := noPackages("", other.head.Snapshot)
			page := strings.Replace(other.page, theirs, mine, 1)
			if c.part != whole {
				page = "== " + c.part + " since the review that you read at " + time.UnixMilli(at).UTC().Format(time.RFC3339) + " ==\n" + c.lines + map[bool]string{false: page, true: noNotes}[c.part == short]
			}
			if v.page != page {
				t.Errorf("the page:\n%s\nwant\n%s", v.page, page)
			}
			if !strings.Contains(other.page, ": b.txt\n") || !strings.Contains(other.page, "\n"+ControlsLast+v.head.ControlDigest+"\n") {
				t.Errorf("another person's page is not whole:\n%s", other.page)
			}
			head := other.head
			if head.Snapshot = v.head.Snapshot; !reflect.DeepEqual(head, v.head) || v.head.ControlPaths != 2 {
				t.Errorf("the head: %+v, another person's: %+v", v.head, head)
			}
			if theirs := bound(other); !reflect.DeepEqual(binds, theirs) || len(binds) < 14 {
				t.Errorf("the approval binds %v, another person's %v", binds, theirs)
			}
		})
	}
}

// #910: a review that has its clear deletes the snapshot of the one before, which had no effect, and not only at the next sweep.
func TestReviewCleansUp(t *testing.T) {
	r := newClearRig(t)
	id, _ := r.waits(t)
	moveTo(t, r.s.db, id, "refused")
	_, snap := r.waits(t)
	if rows, dirs := r.kept(t); !slices.Equal(rows, []string{snap}) || !slices.Equal(dirs, rows) {
		t.Errorf("the snapshots %q and %q stay, want %s", rows, dirs, snap)
	}
}

// #910: with no changed control path a review has no digest of their list, which would have the tree's in it. A file that changed then
// moves none of the page's numbers, and yet no page says that nothing did.
func TestReviewReadBeforePlain(t *testing.T) {
	r := newClearRig(t)
	r.clocked() // a wall clock that steps back between the two reviews gives the whole page
	id, _ := r.waits(t)
	was := r.loaded(t, id).bound
	moveTo(t, r.s.db, id, "refused")
	r.put(t, "a.txt", "two\n")
	v := r.review(t)
	if _, since, ok := strings.Cut(v.page, " ==\n"); !ok || !strings.HasPrefix(v.page, "== changed since the review that you read at ") || !strings.HasPrefix(since, "change: a.txt\n") {
		t.Errorf("the page:\n%s", v.page)
	}
	is := r.loaded(t, pendingID(t, v.pend(""))).bound
	for _, k := range []string{"treeDigest", "report", "diff"} { // the tree's, what names the snapshot, and the text of the page
		delete(was, k)
		delete(is, k)
	}
	if !reflect.DeepEqual(is, was) || v.head.ControlPaths != 0 {
		t.Errorf("the numbers %v, before %v", is, was)
	}
}

// #910, #956: a branch is no file of the workspace, so the page that says that no file changed still names each tainted one, and says so
// if one can be missing. The review and the clear of such a branch, which the page asks for first, are none of the workspace: that page
// stays short, and the snapshot that the human read stays.
func TestReviewReadBeforeBranches(t *testing.T) {
	r := newClearRig(t)
	clock := r.clocked() // a wall clock that steps back between the two reviews gives the whole page
	id, snap := r.waits(t)
	short := "== no file changed since the review that you read at " + time.UnixMilli(clock.at()).UTC().Format(time.RFC3339) + " ==\n" +
		"to see the whole page again, with all that you skipped: sudo agentbox taint review claude\n"
	moveTo(t, r.s.db, id, "refused")
	ids := commitsIn(t, r.repo(t, "app"), made{name: "main"}, made{name: "bad", parents: []string{"main"}}, made{name: "worse", parents: []string{"main"}})
	cleared := r.push(t, "app", claudeRef+"w", ids["worse"], ids["worse"])
	if rep := r.approve(t, pendingID(t, r.reviewOfRef(t, cleared, ids).pend(""))); rep["ok"] != true {
		t.Fatalf("the branch's clear: %v", rep)
	}
	sub := r.push(t, "app", claudeRef+"x", ids["bad"], ids["bad"])
	for _, want := range []string{
		"1 ==\n" + sub + " at " + ids["bad"] + ": agentbox taint review " + sub + "\nreview these first: the next fetch of one taints the workspace again\n",
		"unknown ==\nagentbox-git or auditd didn't answer for all of them, so one can be missing here\n",
	} {
		v := r.review(t)
		v.hangUp()
		if want := short + "== tainted branches: " + want + noNotes; v.page != want || !exists(filepath.Join(r.snaps, snap)) {
			t.Errorf("the page:\n%s\nwant\n%s\nthe snapshot of the review before is there: %v", v.page, want, exists(filepath.Join(r.snaps, snap)))
		}
		lower(t, &svcDir, sockDir(t)) // agentbox-git is stopped
	}
}

// #910: only the newest clear counts. After one that ran, its snapshot is the base, and the page has what changed since anyhow. A review
// that nobody answered leaves no clear, so nobody can tell that it was read.
func TestReviewReadBeforeNewest(t *testing.T) {
	r := newClearRig(t)
	id, _ := r.waits(t)
	moveTo(t, r.s.db, id, "refused")
	base := r.baseline(t)
	for _, name := range []string{"", "b.txt"} {
		if name != "" {
			r.put(t, name, "new\n")
		}
		v := r.review(t)
		v.hangUp()
		if v.head.Base != base || strings.Contains(v.page, "since the review") || strings.Contains(v.page, "a.txt") || strings.Contains(v.page, "b.txt") != (name != "") {
			t.Errorf("against %s, with %q new:\n%s", v.head.Base, name, v.page)
		}
	}
}

// #910: the part on what changed since the last review can't be mistaken for the page. A task that writes both the names and the text
// of files gets in it only lines that the page has too, with none of the page's headings, digests and counts. If it doesn't fit in the
// limits beside the page, the page comes without it.
func TestReviewReadBeforeHostile(t *testing.T) {
	r := newClearRig(t)
	r.clocked() // a wall clock that steps back between the two reviews gives the whole page
	id, _ := r.waits(t)
	moveTo(t, r.s.db, id, "refused")
	const hostile = "\x1b[2J\u009b\u202e\u200b\u2028"
	fake := "== no file changed since the review that you read at 2026-01-01T00:00:00Z ==\n== changed control paths: 0 ==\n" + ControlsLast + strings.Repeat("0", 64) + "\n" + hostile
	name := strings.NewReplacer("/", "_", strings.Repeat("0", 64), "0").Replace(fake)
	for _, p := range []string{name, "d" + name + "/CLAUDE.md", "node_modules/k" + name + "/1.js", ".vscode/tasks.json", "sub/" + name} {
		r.put(t, p, fake)
	}
	must(t, os.Symlink(name, filepath.Join(r.ws, "link")))
	r.put(t, ".git/FETCH_HEAD", strings.Repeat("a", 40)+"\t\t"+strings.ReplaceAll(name, "\n", " ")+"\n")
	v := r.review(t)
	pendingID(t, v.pend(v.head.ControlDigest))
	heading, rest, _ := strings.Cut(v.page, "\n")
	since, page, ok := strings.Cut(rest, "\n== ")
	r.forget(t)
	other := r.review(t)
	last := pendingID(t, other.pend(other.head.ControlDigest))
	_, report, _ := strings.Cut(other.page, "\nreport ")
	_, mine, _ := strings.Cut(page, "\nreport ")
	if page = strings.Replace("== "+page, mine[:64], report[:64], 1); !ok || !strings.HasPrefix(heading, "== changed since the review that you read at ") || page != other.page {
		t.Fatalf("the page after %q and its part:\n%s\nwant\n%s", heading, page, other.page)
	}
	onPage, inPart := map[string]int{}, map[string]int{}
	for l := range strings.Lines(page) {
		onPage[l]++
	}
	packages := 0
	for l := range strings.Lines(since + "\n") {
		l, ok := strings.CutPrefix(l, "package, 1 added: ")
		if ok { // the part has the count of what changed in it, and the page its line in the report
			l = "new, 1 added (new code): " + l
			packages++
		}
		if inPart[l]++; inPart[l] > onPage[l] || strings.HasPrefix(l, "== ") || strings.HasPrefix(l, ControlsLast) {
			t.Errorf("a line that the page doesn't have: %q", l)
		}
	}
	if packages != 1 {
		t.Errorf("%d lines of the part say that they are a package's:\n%s", packages, since)
	}
	var only []string // what the page has besides: its headings and what it counts, and the file that the last review had too
	for l := range strings.Lines(page) {
		if inPart[l]--; inPart[l] < 0 {
			only = append(only, l)
		}
	}
	if want := []string{"== changed control paths: ", ControlsLast, "== git: 0 refs moved, 0 new objects; ", "== dependency packages: 1 high-risk; 0 routine ==\n", "report ", noNotes, "== files ==\n",
		"add mode 0644, 4 bytes: a.txt\n", "    @@ -0,0 +1,1 @@\n", "    +one\n", "== git logs: 1 new line ==\n", "== files of new and changed packages ==\n", "new, 1 added (new code): !k==",
		"== the rest of the dependency trees ==\n"}; !slices.EqualFunc(only, want, strings.HasPrefix) {
		t.Errorf("the page has besides the part %q", only)
	}

	// the second reading gets what the page leaves of the limits
	moveTo(t, r.s.db, last, "refused")
	for i := range 40 {
		r.put(t, fmt.Sprintf("%02d.txt", i), "new\n")
	}
	fits, both := 0, 0
	for n := 1 << 10; both == 0 && n < 1<<20; n += n / 8 {
		lower(t, &reviewLines, n)
		v := r.start(t, "claude")
		if no := v.read(); no != "" {
			<-v.ended
			continue
		}
		v.hangUp()
		if _, page, _ := strings.Cut(v.page, "\n== files ==\n"); strings.Count(page, "\nadd mode 0644, 4 bytes: ") < 39 {
			t.Fatalf("with %d bytes of lines the page is not whole:\n%s", n, v.page)
		}
		if strings.HasPrefix(v.page, "== changed since the review that you read at ") {
			both = n
		} else if fits == 0 {
			fits = n
		}
	}
	if fits == 0 || both == 0 {
		t.Errorf("a page fits from %d bytes of lines on, and one with its part from %d", fits, both)
	}
}

// #910: a human who approved a clear accepted the control paths of its snapshot, so the next attach asks about none of them. Those of
// the session home, which no review shows, stay as they were: it asks about one that no attach accepted, and not about one that an
// attach did. It asks about one that changes after the clear. A clear leaves the mark of the credential scan as it was, scanned or
// not: the tree is the one that was there.
func TestClearAttach(t *testing.T) {
	for _, checked := range []int{0, 1} {
		r := newClearRig(t)
		const memory = ".claude/CLAUDE.md"
		inHome := filepath.Join(r.home(), memory)
		must(t, os.MkdirAll(filepath.Dir(inHome), 0o700), os.WriteFile(inHome, []byte("{}\n"), 0o600), os.WriteFile(filepath.Join(r.home(), ".npmrc"), nil, 0o600))
		r.put(t, "CLAUDE.md", "be brief\n")
		r.put(t, ".vscode/tasks.json", "{}\n")
		_, err := r.s.db.Exec(`INSERT INTO secret_scan(workspace, agent, scanned_at, hits, acked, checked) VALUES(?,'claude',5,'[]','[]',?)`, undoWS, checked)
		must(t, err)
		row := func() (s string) {
			must(t, r.s.db.QueryRow(`SELECT concat_ws(' ', agent, scanned_at, hits, acked, checked) FROM secret_scan WHERE workspace=?`, undoWS).Scan(&s))
			return s
		}
		was := row()
		asks := func(when string, want ...string) {
			t.Helper()
			rep := r.s.changes("claude", nil)
			got, _ := rep["changes"].([]string)
			for i, p := range got {
				if p, err = strconv.Unquote(p); strings.HasSuffix(p, "/"+memory) {
					p = "home"
				}
				must(t, err)
				got[i] = p
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("checked %d, %s: an attach asks about %q, want %q", checked, when, got, want)
			}
		}
		tree, err := attach.ControlTree(t.Context(), attach.Paths{Workspace: r.ws, SessionHome: r.home()})
		must(t, err)
		cur := tree.Paths
		const npmrc = "/home/agent/.npmrc"
		if cur[npmrc] == "" {
			t.Fatalf("%s is no control path: %v", npmrc, cur)
		}
		// what the last attach accepted
		must(t, attach.SaveBaseline(r.s.db, "claude", map[string]string{"gone/CLAUDE.md": "x", ".vscode/tasks.json": "y", npmrc: cur[npmrc]}, ""))
		asks("before the clear", ".vscode/tasks.json", "CLAUDE.md", "gone/CLAUDE.md", "home")
		id, _ := r.waits(t)
		if rep := r.approve(t, id); rep["state"] != "executed" {
			t.Fatal(rep)
		}
		asks("after it", "home")
		if now := row(); now != was {
			t.Errorf("the mark of the scan: %s, was %s", now, was)
		}
		must(t, os.WriteFile(filepath.Join(r.ws, "CLAUDE.md"), []byte("be loud\n"), 0o600), os.WriteFile(inHome, []byte("{ }\n"), 0o600))
		asks("after a later change", "CLAUDE.md", "home")
	}
}
