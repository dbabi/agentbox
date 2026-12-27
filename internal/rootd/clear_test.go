package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/webauthn"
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
	r.s.proxyActive = func() bool { return r.proxy != nil }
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
// records, and what the journal says of row id. It has P for the row, S for the snapshot, W for the workspace and D for its digest.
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
		}
	}
	r.s.audit = func(m map[string]any) error { record(m); return ack(m) }
	r.s.auditQ = func(m map[string]any) (map[string]any, error) { record(m); return q(m) }
	was := log.Writer()
	log.SetOutput(writes(func(line string) {
		if _, says, ok := strings.Cut(line, "pending "+id+": "); ok {
			add("journal: " + strings.TrimSpace(says))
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

// #910: auditd has the last word. It refuses the INTENT of a clear whose epoch moved after rootd looked, and it doesn't apply one when
// a download comes after its INTENT. Neither clear is made again, as an agent's op would be.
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

// #910: a clear runs for the workspace of a review alone, and only with the signature of an approver's SSH key. Each row differs in
// one thing from the last one, which runs. None of the others gets as far as the proxy or btrfs.
func TestClearWho(t *testing.T) {
	r := newClearRig(t)
	purged := false
	r.proxy = func() (map[string]any, error) { purged = true; return map[string]any{"ok": true}, nil }
	subject := func(s string) func(string) reply {
		return func(id string) reply { r.edit(t, id, undoWS, s); return r.approve(t, id) }
	}
	unsigned := func(signer, sig any) func(string) reply {
		return func(id string) reply {
			moveTo(t, r.s.db, id, "approved")
			_, err := r.s.db.Exec(`UPDATE pending SET signer=?, sig=? WHERE id=?`, signer, sig, id)
			must(t, err)
			return r.s.execute(id)
		}
	}
	const sig = `{"kind":"ssh","armored":"x"}`
	phone, _ := r.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	for _, c := range []struct {
		name string
		run  func(id string) reply
		row  string
	}{
		{"a branch", subject("ref:claude/app:refs/heads/main"), "ask refused FLOOR_NEVER:never_available -"},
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
			r.s.tasks.nested = func(string) ([]string, error) { return []string{"/w/sub"}, nil }
		}},
		{"a list of subvolumes that fails", "EFFECT_FAILED", 3, func(t *testing.T, r *clearRig, _ string) {
			r.s.tasks.nested = func(string) ([]string, error) { return nil, errors.New("btrfs") }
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
		{"a store that can't be made", "CACHE_PURGE_FAILED", 10, func(t *testing.T, r *clearRig, _ string) {
			r.s.store = func(accounts.Agent, uint64) error { return errors.New("btrfs: no space left") }
		}},
	}
	for i, f := range facts {
		for _, all := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", f.name, all), func(t *testing.T) {
				r := newClearRig(t)
				id, snap := r.waits(t)
				f.wrong(t, r, snap)
				last := f.rank
				for _, l := range facts[i+1:] {
					if all && l.rank > last {
						l.wrong(t, r, snap)
						last = l.rank
					}
				}
				digest, digestErr := treeDigest(r.ws)
				had := exists(filepath.Join(r.snaps, snap))
				rep := r.approve(t, id)
				now, _ := treeDigest(r.ws)
				if rep["ok"] != false || rep["state"] != "refused" || rep["reason"] != f.reason || r.rowKind(id) != "ask refused "+f.reason+" -" || fmt.Sprint(rep["error"]) == "" {
					t.Errorf("%v, the row %q; want refused %s", rep, r.rowKind(id), f.reason)
				}
				if r.intents(id) != 0 || r.swaps() != 0 || digestErr == nil && now != digest || exists(filepath.Join(r.snaps, snap)) != had || r.fb.count("snapshot "+snap) != 0 {
					t.Errorf("%d INTENTs, %d swaps, the same files: %v, the snapshot is there: %v, btrfs %q", r.intents(id), r.swaps(), now == digest, exists(filepath.Join(r.snaps, snap)), r.fb.calls)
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
			was, err := os.Stat(storeOf("claude"))
			must(t, err, os.WriteFile(filepath.Join(storeOf("claude"), "module"), []byte("bytes"), 0o600))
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
			s := &server{proxyActive: func() bool { return true }}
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

			s = &server{}
			s.agentMu.Lock()
			time.AfterFunc(took, s.agentMu.Unlock)
			start = time.Now()
			locked := s.lockAgents(purgeWait)
			if locked == late || time.Since(start) > purgeWait+moment/2 || !late && time.Since(start) < took {
				t.Errorf("an account step that ends after %v: %v, after %v", took, locked, time.Since(start))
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
// the next clear.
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
		{"before the delete of the old tree", before("delete claude.undo-"), "failed EFFECT_FAILED", "tainted at epoch 1", 1, true, false},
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
