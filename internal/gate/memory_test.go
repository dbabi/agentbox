package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/canary"
	"agentbox/internal/decide"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// memRig is agentboxd with shared memory, a real auditd and no sockets. Its rootd answers quotes and nothing else, so an op
// on memory that asked a human, or left a pending row, would fail the test.
type memRig struct {
	s      *Server
	l      *ledger
	dir    string
	db     *bus.DB          // memory.db once more, for what only a human or an accident does to it
	quoted []map[string]any // itemsCedar of the last quote
}

func newMemRig(t testing.TB) *memRig {
	t.Helper()
	sig, miss := sigFloor, missFloor
	sigFloor, missFloor = 0, 0
	t.Cleanup(func() { sigFloor, missFloor = sig, miss })
	r := &memRig{l: newLedger(t), dir: t.TempDir()}
	r.start(t)
	db, err := bus.Open(filepath.Join(r.dir, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r.db = db
	return r
}

// start starts agentboxd on the rig's files, with the tasks that it had.
func (r *memRig) start(t testing.TB) {
	t.Helper()
	s := &Server{Dir: r.dir, tasks: map[string]*task{}}
	if r.s != nil {
		s.tasks = r.s.tasks
	}
	s.AgentIDs = func(agent string) (uint32, uint32, error) {
		n, ok := agentNo[agent]
		if !ok {
			return 0, 0, fmt.Errorf("user: unknown user ag-%s", agent)
		}
		return accounts.UIDBase + n, accounts.UIDBase + n, nil
	}
	s.Forward = func(req map[string]any) ([]byte, error) {
		items, ok := req["itemsCedar"].([]map[string]any)
		if !ok {
			t.Errorf("rootd got %v", req)
		}
		r.quoted = items
		return quoteFrom(items), nil
	}
	s.Policy.Store(appendixD())
	useState(t, s)
	r.l.serve(s)
	useMemory(t)(s)
	r.s = s
}

// useMemory has a Server keep its facts in the memory.db of its Dir, with the limits of a budgets.toml there.
func useMemory(t testing.TB) func(*Server) {
	return func(s *Server) {
		t.Helper()
		s.Budgets = filepath.Join(s.Dir, "budgets.toml")
		m, err := memory.Open(filepath.Join(s.Dir, "memory.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		s.UseMemory(m)
	}
}

// agentNo is the number of each agent of these tests.
var agentNo = map[string]uint32{"claude": 1, "codex": 2, "gemini": 3}

// noSocket is the listener of a task that has none.
type noSocket struct{ net.Listener }

func (noSocket) Close() error { return nil }

// task is a new task of the last agent in chain, and writes in that agent's workspace.
func (r *memRig) task(t testing.TB, chain ...string) *task {
	t.Helper()
	agent := chain[len(chain)-1]
	tk := &task{id: ids.New(ids.Task), agent: agent, trace: trace, uid: accounts.UIDBase + agentNo[agent], ln: noSocket{}}
	tk.ctx, tk.cancel = context.WithCancel(context.Background())
	for _, a := range chain {
		tk.chain = append(tk.chain, "agent:"+a)
	}
	r.s.tasks[tk.id] = tk
	r.l.rootd(t, `{"type":"WRITER_ADD","holder":"task:`+tk.id+`","workspace":"workspace:`+executor(agent, tk.uid)+`"}`)
	return tk
}

func (r *memRig) taint(t testing.TB, subject string) {
	t.Helper()
	r.l.rootd(t, `{"type":"TAINT","subject":"`+subject+`","source":"x"}`)
}

func params(args map[string]any) string {
	b, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (r *memRig) do(t *testing.T, tk *task, op string, args map[string]any) rpcRep {
	t.Helper()
	return call(t, r.s, tk, req(op, params(args)))
}

var denialID = regexp.MustCompile(`dn_[0-9A-Z]{26}`)

// line is do's reply as it leaves, but for the id of a denial.
func (r *memRig) line(tk *task, op string, args map[string]any) string {
	return denialID.ReplaceAllString(string(r.s.call(tk, []byte(req(op, params(args))))), "dn_")
}

func (r *memRig) write(t *testing.T, tk *task, scope, title, body string) rpcRep {
	t.Helper()
	return r.do(t, tk, "memory.write", map[string]any{"scope": scope, "title": title, "body": body})
}

// twice sends line for each of a and b at once, and gives what the two get. auditd ACKs neither INTENT before it has both, so
// each op has looked before the other writes.
func (r *memRig) twice(t *testing.T, line string, a, b *task) []string {
	t.Helper()
	both, early, n := make(chan struct{}), make(chan struct{}), atomic.Int32{}
	r.l.set(func(rec map[string]any, send func() error) error {
		if err := send(); rec["type"] != "INTENT" || err != nil {
			return err
		}
		if n.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-early:
			if n.Load() < 2 {
				t.Error("one of two ops at once sends no INTENT")
			}
		}
		return nil
	})
	defer r.l.set(nil)
	got := make(chan string, 2)
	for _, tk := range []*task{a, b} {
		go func() {
			var rep rpcRep
			json.Unmarshal(r.s.call(tk, []byte(line)), &rep)
			got <- said(rep)
		}()
	}
	one := <-got
	close(early)
	return []string{one, <-got}
}

// facts are the facts of memory.db in every state, the oldest first.
func (r *memRig) facts(t testing.TB) (out []memory.Fact) {
	t.Helper()
	rows, err := r.db.Read().Query(`SELECT id, scope, state, taint, author, first, coalesce(approved_by,''), coalesce(expires_at,0), title, body, meta,
		created_at, changed_at, coalesce(ws_subject,''), coalesce(ws_epoch,0) FROM facts ORDER BY n`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var f memory.Fact
		var meta []byte
		if err := errors.Join(rows.Scan(&f.ID, &f.Scope, &f.State, &f.Tainted, &f.Author, &f.First, &f.ApprovedBy, &f.Expires, &f.Title, &f.Body, &meta, &f.Created,
			&f.Changed, &f.BoundTo, &f.BoundEpoch), json.Unmarshal(meta, &f.Meta)); err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r *memRig) fact(t testing.TB, id string) memory.Fact {
	t.Helper()
	fs := r.facts(t)
	i := slices.IndexFunc(fs, func(f memory.Fact) bool { return f.ID == id })
	if i < 0 {
		t.Fatalf("there is no %s", id)
	}
	return fs[i]
}

// newest is the last fact that was stored.
func (r *memRig) newest(t testing.TB) memory.Fact {
	t.Helper()
	fs := r.facts(t)
	if len(fs) == 0 {
		t.Fatal("no fact is stored")
	}
	return fs[len(fs)-1]
}

func (r *memRig) sql(t testing.TB, q string, args ...any) {
	t.Helper()
	if err := r.db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err }); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// release releases f as rootd does once a human has signed it (#958): the TAINT of a tainted fact goes to auditd first.
func (r *memRig) release(t testing.TB, f memory.Fact) {
	t.Helper()
	if f.Tainted {
		r.taint(t, "fact:"+f.ID)
	}
	if rep := r.human(t, "memory.release", map[string]any{"factId": f.ID, "bodyHash": f.BodyHash(), "approvedBy": "boxadmin:ssh"}); rep["state"] != "active" {
		t.Fatalf("a release of %s in %s: %v", f.ID, f.Scope, rep)
	}
}

// human has agentboxd answer call as rootd asks it for a person, on svc-gate.sock.
func (r *memRig) human(t testing.TB, call string, args map[string]any) map[string]any {
	t.Helper()
	return r.rootd(t, call, args, func() bool { return false })
}

// rootd is human for a rootd that may hang up before it has the answer.
func (r *memRig) rootd(t testing.TB, call string, args map[string]any, gone func() bool) (rep map[string]any) {
	t.Helper()
	req := map[string]any{"call": call}
	maps.Copy(req, args)
	line, err := json.Marshal(req)
	if err == nil {
		line, err = json.Marshal(r.s.control(line, gone))
	}
	if err == nil {
		err = json.Unmarshal(line, &rep)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// shared is a fact that author wrote into scope and a human released.
func (r *memRig) shared(t *testing.T, author *task, scope, title, body string) memory.Fact {
	t.Helper()
	if rep := r.write(t, author, scope, title, body); said(rep) != "MEMORY_QUARANTINED gate" {
		t.Fatalf("a write to %s: %s", scope, said(rep))
	}
	f := r.newest(t)
	r.release(t, f)
	return f
}

// titles are those of the facts in memory.read's reply, in their order.
func titles(t *testing.T, rep rpcRep) []string {
	t.Helper()
	res, _ := rep.Result["result"].(map[string]any)
	facts, ok := res["facts"].([]any)
	if !ok {
		t.Fatalf("a read gives %+v, %s", rep.Result, said(rep))
	}
	out := []string{}
	for _, f := range facts {
		out = append(out, f.(map[string]any)["title"].(string))
	}
	return out
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// #34: a write is active only if the scope is the writer's own, Cedar says Run after the risk step, and auditd took the INTENT at
// the epochs of the view. If the task is tainted, its own workspace must be too, and the fact is bound to that (#961, TestBoundNot
// has more of what isn't). All else that is stored waits in quarantine. That costs no ask, and the reply is the same bytes for
// every reason: also for an agent that doesn't exist. ROW13-5 and C-G8.1: the one new row has the scope and the body that the task
// sent.
func TestMemoryWrite(t *testing.T) {
	const title, body, waits = "kestrel", "restart the site with make up", "MEMORY_QUARANTINED gate"
	replies := map[string][]string{}
	for _, c := range []struct {
		name    string
		tainted string // "task", "workspace" or "parent": the one that auditd has as tainted
		scope   string
		risk    int
		spend   int    // cents left
		intent  string // what becomes of it
		want    string // the reply
		state   string // of the new fact, "" for none
		taint   bool   // the new fact's
	}{
		{"a clean task", "", "agent/claude", 3, 1, "", "ok", memory.Active, false},
		{"a tainted task", "task", "agent/claude", 1, 1, "", "ok", memory.Active, true},
		{"a tainted workspace alone", "workspace", "agent/claude", 1, 1, "", "ok", memory.Active, true},
		{"a tainted parent alone", "parent", "agent/claude", 1, 1, "", waits, memory.Quarantined, true},
		{"a high risk", "", "agent/claude", 4, 1, "", waits, memory.Quarantined, false},
		{"no spend left", "", "agent/claude", 1, 0, "", waits, memory.Quarantined, false},
		{"a project", "", "project/site", 1, 1, "", waits, memory.Quarantined, false},
		{"a project, a tainted task", "task", "project/site", 1, 1, "", waits, memory.Quarantined, true},
		{"another agent's scope", "", "agent/codex", 1, 1, "", waits, memory.Quarantined, false},
		{"the scope of an agent that doesn't exist", "", "agent/nobody", 1, 1, "", waits, memory.Quarantined, false},
		{"the standing text", "", "procedural", 1, 1, "", "DENIED_POLICY cedar", "", false},
		{"the standing text, a tainted task", "task", "procedural", 1, 1, "", "DENIED_POLICY cedar", "", false},
		{"auditd refuses the INTENT", "", "agent/claude", 1, 1, "refused", waits, memory.Quarantined, true},
		{"auditd doesn't get the INTENT", "", "agent/claude", 1, 1, "not sent", waits, memory.Quarantined, true},
		{"auditd's answer is lost", "", "agent/claude", 1, 1, "no answer", waits, memory.Quarantined, true},
		{"the task's taint comes after the view", "", "agent/claude", 1, 1, "stale", waits, memory.Quarantined, true},
		{"no view and no INTENT", "", "agent/claude", 1, 1, "auditd down", waits, memory.Quarantined, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newMemRig(t)
			tk, parent := r.task(t, "claude"), "task:"+other
			r.l.rootd(t, `{"type":"SUBJECT_ADD","task":"task:`+tk.id+`","subject":"`+parent+`"}`)
			if c.tainted != "" {
				r.taint(t, map[string]string{"task": "task:" + tk.id, "workspace": ws, "parent": parent}[c.tainted])
			}
			r.s.Risk = func(context.Context, string, map[string]any, time.Time) (decide.Verdict, error) {
				return decide.Verdict{Risk: c.risk}, nil
			}
			r.s.BudgetLeft = func(string) ([]byte, error) { return fmt.Appendf(nil, `{"ok":true,"cents":%d}`, c.spend), nil }
			r.l.set(func(rec map[string]any, send func() error) error {
				switch {
				case rec["type"] != "INTENT":
				case c.intent == "refused":
					return &audit.NACK{Code: audit.CodeBadRecord}
				case c.intent == "not sent":
					return audit.ErrNotSent
				case c.intent == "no answer":
					return errors.Join(send(), errors.New("i/o timeout"))
				case c.intent == "stale":
					r.taint(t, "task:"+tk.id)
				}
				return send()
			})
			if c.intent == "auditd down" {
				r.l.setGone(true)
			}
			t0 := time.Now().UnixMilli()
			reply := r.line(tk, "memory.write", map[string]any{"scope": c.scope, "title": title, "body": body})
			var rep rpcRep
			json.Unmarshal([]byte(reply), &rep)
			replies[said(rep)] = append(replies[said(rep)], reply)
			fs := r.facts(t)
			if c.state == "" {
				if d := denial(rep); said(rep) != c.want || d.Rule != "cedar.memory-procedural-never" || len(fs) != 0 || len(r.l.chain(t, "INTENT")) != 0 {
					t.Errorf("the reply %s, and %d facts are stored", reply, len(fs))
				}
				return
			}
			if said(rep) != c.want || len(fs) != 1 {
				t.Fatalf("the reply %s, and %d facts are stored", reply, len(fs))
			}
			f := fs[0]
			scope := map[bool]string{true: "agent/claude#1", false: c.scope}[c.scope == "agent/claude"]
			if f.State != c.state || f.Scope != scope || f.Tainted != c.taint || f.Author != "claude#1" || f.First != "claude" || f.ApprovedBy != "" || f.Title != title || sum(f.Body) != sum(body) ||
				f.Bound() != (c.taint && c.state == memory.Active) {
				t.Errorf("the fact %+v", f)
			}
			if f.Created < t0 || f.Created > time.Now().UnixMilli() || f.Changed != f.Created || f.Expires != f.Created+180*24*3600*1000 {
				t.Errorf("the fact's times %+v, written at %d", f, t0)
			}
			if f.Meta.Task != tk.id || f.Meta.Trace != trace || !slices.Equal(f.Meta.Chain, tk.chain) || !ids.Is(ids.Op, f.Meta.OpID) {
				t.Errorf("the fact comes from %+v", f.Meta)
			}
			if of, err := r.s.FactOf(f.Meta.OpID); err != nil || of == nil || of.ID != f.ID {
				t.Errorf("after a crash agentboxd would not see that the fact was written: %+v, %v", of, err)
			}
			if c.state == memory.Active && (rep.Result["opId"] != f.Meta.OpID || fmt.Sprint(rep.Result["result"]) != fmt.Sprintf("map[bound:%v id:%s state:active]", c.taint, f.ID)) {
				t.Errorf("the task got %v", rep.Result)
			}
			r.s.sendResults() // of an op whose ACK got lost, the RESULT goes out only here
			want := "0 []"
			if c.intent == "" || c.intent == "no answer" {
				want = "1 [executed]"
				if a := r.l.chain(t, "INTENT")[0]["args"].(map[string]any); a["scope"] != c.scope || a["body"].(map[string]any)["sha256"] != sum(body) || a["title"].(map[string]any)["sha256"] != sum(title) {
					t.Errorf("the INTENT has the args %v", a)
				}
			}
			if got := r.l.record(t, f.Meta.OpID); got != want || len(opRows(t, r.s)) != 0 {
				t.Errorf("the chain has %s of the op, want %s, and %v are left", got, want, opRows(t, r.s))
			}
			if left := left(t, r.s); left != 0 {
				t.Errorf("%d tasks were made", left)
			}
		})
	}
	if q := slices.Compact(replies[waits]); len(q) != 1 || len(replies[waits]) != 12 || len(replies["ok"]) != 3 {
		t.Errorf("the replies to %d writes that wait differ: %s", len(replies[waits]), q)
	}
}

// B-G5.2 and #34: no read, write or forget tells a task whether another agent exists or what it has stored. Each miss is the
// same bytes but for the denial's id, at 200 ms. The ids and the scope are right: their owner reads and forgets those facts.
func TestMemoryOfAnother(t *testing.T) {
	r := newMemRig(t)
	claude, codex := r.task(t, "claude"), r.task(t, "codex")
	r.write(t, claude, "agent/claude", "claude's", "kestrel")
	mine := r.newest(t)
	r.write(t, claude, "agent/codex", "for codex", "kestrel")
	waits := r.newest(t)
	r.write(t, codex, "agent/codex", "codex's", "kestrel")
	forgotten := r.newest(t)
	if rep := r.do(t, codex, "memory.forget", map[string]any{"factId": forgotten.ID}); said(rep) != "ok" {
		t.Fatalf("codex forgets its own fact: %s", said(rep))
	}
	defer func(d time.Duration) { missFloor = d }(missFloor)
	missFloor = 200 * time.Millisecond
	same := func(op, want string, args ...map[string]any) {
		t.Helper()
		var first string
		for _, a := range args {
			t0 := time.Now()
			got := r.line(codex, op, a)
			if took := time.Since(t0); took < missFloor || took > missFloor+time.Second {
				t.Errorf("%s %v is answered after %v", op, a, took)
			}
			var rep rpcRep
			if json.Unmarshal([]byte(got), &rep); said(rep) != want {
				t.Errorf("%s %v: %s, want %s", op, a, said(rep), want)
			}
			if first == "" {
				first = got
			} else if got != first {
				t.Errorf("%s %v gives\n%s\nand another miss\n%s", op, a, got, first)
			}
		}
	}
	same("memory.read", "NOT_FOUND_OR_NOT_OWNED cedar", map[string]any{"scope": "agent/claude"}, map[string]any{"scope": "agent/nobody"},
		map[string]any{"scope": "agent/claude", "query": "kestrel", "raise": true})
	same("memory.forget", "NOT_FOUND_OR_NOT_OWNED gate", map[string]any{"factId": fact}, map[string]any{"factId": mine.ID}, map[string]any{"factId": waits.ID},
		map[string]any{"factId": forgotten.ID})
	missFloor = 0
	if got := titles(t, r.do(t, claude, "memory.read", map[string]any{"scope": "agent/claude"})); !slices.Equal(got, []string{"claude's"}) {
		t.Errorf("claude reads %v in its own scope", got)
	}
	r.release(t, waits)
	for tk, id := range map[*task]string{claude: mine.ID, codex: waits.ID} {
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": id}); said(rep) != "ok" || r.fact(t, id).State != memory.Forgotten {
			t.Errorf("%s forgets its own fact by that id: %s", tk.agent, said(rep))
		}
	}
}

// #34: a clean task forgets a fact of its own scope, also one that a read gives only with raise, and the row stays. A tainted
// task doesn't, unless the fact is bound to its workspace (#961, TestBoundForget), and nobody forgets a fact in a project: policy
// asks about both, and no op on memory waits for a human. The refusal says so, the record says which rule asks, and the fact stays
// as it is.
func TestMemoryForget(t *testing.T) {
	r := newMemRig(t)
	var denies []ops.DenyRecord
	r.s.Deny = func(d ops.DenyRecord) string { denies = append(denies, d); return d.ID }
	tk, codex := r.task(t, "claude"), r.task(t, "codex")
	forget := func(tk *task, id string) rpcRep {
		t.Helper()
		return r.do(t, tk, "memory.forget", map[string]any{"factId": id})
	}
	site := r.shared(t, codex, "project/site", "site", "b")
	r.write(t, tk, "agent/claude", "mine", "b")
	mine := r.newest(t)
	r.sql(t, `UPDATE facts SET changed_at = created_at - 5 WHERE id = ?`, mine.ID)
	denies = nil
	if rep := forget(tk, site.ID); said(rep) != "DENIED_POLICY cedar" || denial(rep).Rule != "cedar.custom" || r.fact(t, site.ID).State != memory.Active {
		t.Errorf("a forget in a project: %s, and the fact is %s", said(rep), r.fact(t, site.ID).State)
	}
	if len(denies) != 1 || denies[0].By != "cedar" || denies[0].Op != "memory.forget" || denies[0].Task != tk.id || denies[0].Detail == "" {
		t.Errorf("a forget in a project is recorded as %+v", denies)
	}
	if n := len(r.l.chain(t, "INTENT")); n != 2 {
		t.Errorf("%d INTENTs of 2 writes and a forget that is refused", n)
	}
	rep := forget(tk, mine.ID)
	f := r.fact(t, mine.ID)
	if said(rep) != "ok" || rep.Result["result"] != nil || f.State != memory.Forgotten || f.Changed <= mine.Created-5 || rep.Result["opId"] != f.Meta.OpID || f.Meta.OpID == mine.Meta.OpID ||
		f.Meta.Task != tk.id || r.l.record(t, f.Meta.OpID) != "1 [executed]" {
		t.Errorf("a forget in the own scope: %s %v, the fact %+v", said(rep), rep.Result, f)
	}
	if of, err := r.s.FactOf(f.Meta.OpID); err != nil || of == nil || of.ID != f.ID {
		t.Errorf("after a crash agentboxd would not see that the fact was forgotten: %+v, %v", of, err)
	}
	if rep := forget(tk, mine.ID); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
		t.Errorf("a second forget: %s", said(rep))
	}

	r.write(t, tk, "agent/claude", "two at once", "b")
	if all := r.twice(t, req("memory.forget", `{"factId":"`+r.newest(t).ID+`"}`), tk, tk); !slices.Contains(all, "ok") || !slices.Contains(all, "NOT_FOUND_OR_NOT_OWNED gate") {
		t.Errorf("two forgets at once: %v", all)
	}
	if res := r.l.chain(t, "RESULT"); len(res) != 6 || res[4]["status"] == res[5]["status"] {
		t.Errorf("the RESULTs of two forgets at once: %v", res)
	}

	r.l.rootd(t, `{"type":"SUBJECT_ADD","task":"task:`+tk.id+`","subject":"task:`+other+`"}`)
	r.taint(t, "task:"+other)
	r.write(t, tk, "agent/claude", "tainted", "b")
	r.release(t, r.newest(t))
	if rep := forget(tk, r.newest(t).ID); said(rep) != "DENIED_POLICY cedar" || r.newest(t).State != memory.Active {
		t.Errorf("a tainted task's forget: %s, and the fact is %s", said(rep), r.newest(t).State)
	}
	n := newMemRig(t) // where nothing is tainted
	clean := n.task(t, "claude")
	n.sql(t, `INSERT INTO facts(id, scope, state, taint, author, first, approved_by, title, body, meta, created_at, changed_at)
		VALUES(?, 'agent/claude#1', 'active', 1, 'claude#1', 'claude', 'boxadmin:ssh', 'raise', 'b', '{}', 1800000000000, 1800000000000)`, fact)
	if got := titles(t, n.do(t, clean, "memory.read", map[string]any{"scope": "agent/claude"})); len(got) != 0 {
		t.Errorf("a clean task reads %v without raise", got)
	}
	if rep := n.do(t, clean, "memory.forget", map[string]any{"factId": fact}); said(rep) != "ok" || n.newest(t).State != memory.Forgotten || len(n.l.tainted(t, "task:"+clean.id)) != 0 {
		t.Errorf("a forget of a fact that only raise gives: %s, tainted after it: %v", said(rep), n.l.tainted(t, "task:"+clean.id))
	}
}

// #34 (§5.2 Resolution): in a scope that policy lets a task read nothing of, each fact is missing to its forget, and to a quote
// of one. A fact that is in a scope which it may read goes, and the other task then forgets its own. Policy may look at all that
// it sees of a read. One that comes while a forget runs counts from the next op on.
func TestMemoryForgetUnread(t *testing.T) {
	r := newMemRig(t)
	tk, codex := r.task(t, "claude"), r.task(t, "codex")
	site := r.shared(t, codex, "project/site", "site", "b")
	r.write(t, tk, "agent/claude", "mine", "b")
	mine := r.newest(t)
	r.write(t, codex, "agent/codex", "codex's", "b")
	theirs := r.newest(t)
	set, err := policy.Load([]byte(`@id("no-site") forbid(principal, action == Agentbox::Action::"memory.read", resource is Agentbox::MemoryScope)
		when { resource.kind == "project" || resource has owner && resource.owner == Agentbox::Agent::"codex" };`))
	if err != nil {
		t.Fatal(err)
	}
	all := r.s.Policy.Swap(set)
	for _, c := range []struct {
		tk *task
		id string
	}{{tk, site.ID}, {codex, site.ID}, {codex, theirs.ID}} {
		for _, op := range []string{"memory.forget", "ask.quote"} {
			args := func(id string) map[string]any {
				a := map[string]any{"factId": id}
				if op == "ask.quote" {
					a = map[string]any{"ops": []any{map[string]any{"name": "memory.forget", "args": a}}}
				}
				return a
			}
			r.quoted = nil
			got := r.line(c.tk, op, args(c.id))
			item := r.quoted
			r.quoted = nil
			if miss := r.line(c.tk, op, args(fact)); got != miss || !strings.Contains(got, "NOT_FOUND_OR_NOT_OWNED") {
				t.Errorf("%s of %s for a fact of %s gives\n%s\nand for none\n%s", op, c.tk.agent, r.fact(t, c.id).Scope, got, miss)
			}
			if !reflect.DeepEqual(item, r.quoted) || len(item) != strings.Count(op, "quote") {
				t.Errorf("a quote of %s for a fact of %s gives rootd %v, and for none %v", c.tk.agent, r.fact(t, c.id).Scope, item, r.quoted)
			}
		}
		if f := r.fact(t, c.id); f.State != memory.Active {
			t.Errorf("%s of %s is %s", f.Title, f.Scope, f.State)
		}
	}
	if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": mine.ID}); said(rep) != "ok" {
		t.Errorf("a forget in a scope that the task may read: %s", said(rep))
	}
	spends, err := policy.Load([]byte(`@id("spends") forbid(principal, action == Agentbox::Action::"memory.read", resource) when { context.budgetLeftCents > 0 };`))
	if err != nil {
		t.Fatal(err)
	}
	r.s.Policy.Store(spends)
	if rep := r.do(t, codex, "memory.forget", map[string]any{"factId": theirs.ID}); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
		t.Errorf("a forget of a task that may read nothing while it has spend left: %s", said(rep))
	}
	r.s.Policy.Store(all)
	view := r.s.TaintGet
	r.s.TaintGet = func(holder string) ([]byte, error) { r.s.Policy.Store(spends); return view(holder) }
	if rep := r.do(t, codex, "memory.forget", map[string]any{"factId": theirs.ID}); said(rep) != "ok" {
		t.Errorf("the same forget, once policy lets the task read its scope: %s", said(rep))
	}
}

// #34: the last write that fits a limit is stored, and one more is refused with its limit, before an INTENT. The other
// limits are far away each time.
func TestMemoryLimits(t *testing.T) {
	budget := func(t *testing.T, r *memRig, text string) {
		t.Helper()
		if err := os.WriteFile(r.s.Budgets, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// refused checks that a write of tk is refused by the limit and leaves nothing.
	refused := func(t *testing.T, r *memRig, tk *task, body, what string, limit int64) {
		t.Helper()
		facts, intents := len(r.facts(t)), len(r.l.chain(t, "INTENT"))
		rep := r.write(t, tk, "agent/claude", "t", body)
		if !capped(rep, what, limit) || len(r.facts(t)) != facts || len(r.l.chain(t, "INTENT")) != intents {
			t.Errorf("one write more: %s %+v, %d facts of %d, %d INTENTs of %d", said(rep), denial(rep).Limit, len(r.facts(t)), facts, len(r.l.chain(t, "INTENT")), intents)
		}
	}
	stored := func(t *testing.T, r *memRig, tk *task, body string) {
		t.Helper()
		if rep := r.write(t, tk, "agent/claude", "t", body); said(rep) != "ok" {
			t.Fatalf("a write that fits: %s %v", said(rep), denial(rep))
		}
	}
	// two of tk's tasks write body at once, for the last place
	two := func(t *testing.T, r *memRig, a, b *task, body, what string) {
		t.Helper()
		before := len(r.facts(t))
		all := r.twice(t, req("memory.write", params(map[string]any{"scope": "agent/claude", "title": "t", "body": body})), a, b)
		if !slices.Contains(all, "ok") || !slices.Contains(all, "CAP_REACHED{"+what+"} gate") || len(r.facts(t)) != before+1 {
			t.Errorf("two writes at once for the last place: %v, and %d facts more", all, len(r.facts(t))-before)
		}
	}

	t.Run("a task's own facts", func(t *testing.T) {
		r := newMemRig(t)
		tk := r.task(t, "claude")
		for i := range ops.MaxTaskFacts - 1 {
			r.write(t, tk, []string{"agent/claude", "project/site"}[i%2], "t", "b") // in every state
		}
		two(t, r, tk, tk, "b", "memory_writes_task")
		r.s.Risk = func(context.Context, string, map[string]any, time.Time) (decide.Verdict, error) {
			t.Error("decide is asked about a write that the task's own limit refuses")
			return decide.Verdict{}, nil
		}
		refused(t, r, tk, "b", "memory_writes_task", ops.MaxTaskFacts)
		r.start(t) // which forgets what only it knew
		refused(t, r, tk, "b", "memory_writes_task", ops.MaxTaskFacts)
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": r.newest(t).ID}); said(rep) != "ok" {
			t.Fatalf("a forget: %s", said(rep))
		}
		refused(t, r, tk, "b", "memory_writes_task", ops.MaxTaskFacts) // a forgotten fact counts
		stored(t, r, r.task(t, "claude"), "b")
	})
	t.Run("an agent's facts", func(t *testing.T) {
		r := newMemRig(t)
		budget(t, r, "memory.agent_max_rows = 3\n")
		stored(t, r, r.task(t, "claude"), "b")
		stored(t, r, r.task(t, "claude"), "b")
		two(t, r, r.task(t, "claude"), r.task(t, "claude"), "b", "memory_rows")
		refused(t, r, r.task(t, "claude"), "b", "memory_rows", 3)
		budget(t, r, "memory.agent_max_rows = 4\n") // each write reads the file
		stored(t, r, r.task(t, "claude"), "b")
		refused(t, r, r.task(t, "claude"), "b", "memory_rows", 4)
	})
	t.Run("an agent's bytes", func(t *testing.T) {
		r := newMemRig(t)
		budget(t, r, "memory.agent_max_bytes = 20\n")
		stored(t, r, r.task(t, "claude"), "\u00e9\x00\u00e9\x00\x00") // 1 + 7: neither characters nor what comes before a NUL
		refused(t, r, r.task(t, "claude"), strings.Repeat("b", 12), "memory_bytes", 20)
		two(t, r, r.task(t, "claude"), r.task(t, "claude"), strings.Repeat("b", 11), "memory_bytes")
		refused(t, r, r.task(t, "claude"), "", "memory_bytes", 20)
	})
	t.Run("work that another agent sent has limits of its own", func(t *testing.T) {
		for _, c := range []struct {
			budget, body, what string
			limit              int64
		}{{"memory.agent_max_rows = 2\n", "b", "memory_rows", 2}, {"memory.agent_max_bytes = 20\n", strings.Repeat("b", 9), "memory_bytes", 20}} {
			r := newMemRig(t)
			budget(t, r, c.budget)
			stored(t, r, r.task(t, "codex", "claude"), c.body)
			stored(t, r, r.task(t, "codex", "gemini", "claude"), c.body)
			refused(t, r, r.task(t, "codex", "claude"), c.body, c.what, c.limit)
			stored(t, r, r.task(t, "claude"), c.body)
			stored(t, r, r.task(t, "gemini", "claude"), c.body)
			for i, first := range []string{"codex", "codex", "claude", "gemini"} {
				if f := r.facts(t)[i]; f.First != first || f.Author != "claude#1" {
					t.Errorf("fact %d is of %s, sent by %s", i, f.Author, f.First)
				}
			}
		}
	})
	t.Run("the file", func(t *testing.T) {
		r := newMemRig(t)
		tk := r.task(t, "claude")
		stored(t, r, tk, "b")
		n, err := r.db.InUse()
		if err != nil {
			t.Fatal(err)
		}
		defer func(n int64) { fileMax = n }(fileMax)
		fileMax = n + 1
		stored(t, r, tk, strings.Repeat("b", ops.MaxBody)) // which takes pages
		if n, err = r.db.InUse(); err != nil || n < fileMax {
			t.Fatalf("%d bytes in use (%v)", n, err)
		}
		refused(t, r, tk, "b", "memory_bytes", fileMax)
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": r.newest(t).ID}); said(rep) != "ok" || r.newest(t).State != memory.Forgotten {
			t.Errorf("a forget in a full file: %s", said(rep))
		}
		if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude", "query": "b"})); len(got) != 1 {
			t.Errorf("a full file gives %v", got)
		}
	})
	t.Run("the body", func(t *testing.T) {
		r := newMemRig(t)
		tk := r.task(t, "claude")
		stored(t, r, tk, strings.Repeat("\u00e9", ops.MaxBody/2))
		refused(t, r, tk, strings.Repeat("\u00e9", ops.MaxBody/2)+"b", "body_bytes", ops.MaxBody)
	})
	t.Run("budgets.toml doesn't parse", func(t *testing.T) {
		r := newMemRig(t)
		budget(t, r, "memory.agent_max_rows = many\n")
		if rep := r.write(t, r.task(t, "claude"), "agent/claude", "t", "b"); said(rep) != "BROKER_UNAVAILABLE{gate} forwarder" || len(r.facts(t)) != 0 || len(r.l.chain(t, "INTENT")) != 0 {
			t.Errorf("%s, and %d facts are stored", said(rep), len(r.facts(t)))
		}
	})
}

// reads are the four forms of a read of scope, for a word that the facts of these tests have.
func reads(scope string) []map[string]any {
	return []map[string]any{{"scope": scope}, {"scope": scope, "query": "kestrel"}, {"scope": scope, "raise": true}, {"scope": scope, "query": "kestrel", "raise": true}}
}

// ROW13-11: no read returns a fact that is quarantined, forgotten or expired, in the own scope or a project, with or without a
// query and raise. The same read returns it once it is released, before it is forgotten, and 1 ms before it expires. A fact
// whose writer names no time expires after 180 days. The clock is a bubble's.
func TestMemoryStates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		tk := r.task(t, "claude")
		for _, scope := range []string{"agent/claude", "project/site"} {
			check := func(what string, f memory.Fact, there bool) {
				t.Helper()
				for _, a := range reads(scope) {
					if got := titles(t, r.do(t, tk, "memory.read", a)); slices.Contains(got, f.Title) != there {
						t.Errorf("%s: %v gives %v", what, a, got)
					}
				}
			}
			r.s.Risk = func(context.Context, string, map[string]any, time.Time) (decide.Verdict, error) {
				return decide.Verdict{Risk: 5}, nil
			}
			if rep := r.write(t, tk, scope, "first", "kestrel"); said(rep) != "MEMORY_QUARANTINED gate" {
				t.Fatal(said(rep))
			}
			r.s.Risk = nil
			f := r.newest(t)
			check("in quarantine", f, false)
			r.release(t, f)
			check("released", f, true)
			if scope == "agent/claude" {
				if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": f.ID}); said(rep) != "ok" {
					t.Fatal(said(rep))
				}
			} else if rep := r.human(t, "memory.reject", map[string]any{"factId": f.ID, "bodyHash": f.BodyHash()}); rep["state"] != "forgotten" {
				t.Fatal(rep)
			}
			check("forgotten", f, false)

			for days, args := range map[int]map[string]any{1: {"ttlDays": 1}, 180: {}, 3650: {"ttlDays": 3650}} {
				args["scope"], args["title"], args["body"] = scope, fmt.Sprint(days, " days"), "kestrel"
				r.do(t, tk, "memory.write", args)
				if f = r.newest(t); f.State != memory.Active {
					r.release(t, f)
				}
				ends := time.Now().Add(time.Duration(days) * 24 * time.Hour)
				time.Sleep(time.Until(ends) - time.Millisecond)
				check("1 ms before it expires", f, true)
				time.Sleep(time.Millisecond)
				check("expired", f, false)
			}
		}
	})
}

// #34: what a clean task reads tells it nothing about the tainted facts that it doesn't get: the reply is the same bytes as
// before they were there. With raise it gets them, and one READ_INTENT, for one of them, taints it and its workspace first. It
// does so too if the reply has no room for the tainted fact.
func TestMemoryReadTaint(t *testing.T) {
	r := newMemRig(t)
	codex, tk := r.task(t, "codex"), r.task(t, "claude")
	for i := range 2 {
		r.shared(t, codex, "project/site", fmt.Sprint("clean ", i), "kestrel falcon")
	}
	var before []string
	forms := reads("project/site")
	for _, a := range forms[:2] {
		before = append(before, r.line(tk, "memory.read", a))
	}
	r.taint(t, "task:"+codex.id)
	for i := range 3 {
		r.shared(t, codex, "project/site", fmt.Sprint("tainted ", i), "kestrel")
	}
	for i, a := range forms[:2] {
		if got := r.line(tk, "memory.read", a); got != before[i] || strings.Contains(got, "tainted 0") || !strings.Contains(got, "clean 0") {
			t.Errorf("%v gives\n%s\nand before the tainted facts\n%s", a, got, before[i])
		}
	}
	if got := r.l.tainted(t, "task:"+tk.id); len(got) != 0 || len(r.l.chain(t, "READ_INTENT")) != 0 {
		t.Errorf("reads without raise taint %v", got)
	}
	rep := r.do(t, tk, "memory.read", forms[2])
	if got := titles(t, rep); !slices.Equal(got, []string{"tainted 2", "tainted 1", "tainted 0", "clean 1", "clean 0"}) {
		t.Errorf("a read with raise gives %v", got)
	}
	for i, f := range rep.Result["result"].(map[string]any)["facts"].([]any) {
		row, _ := json.Marshal(f)
		stored := r.facts(t)[4-i]
		if want := fmt.Sprintf(`{"approved":true,"author":"codex","body":%q,"bound":false,"createdAt":%d,"expiresAt":%d,"id":%q,"scope":"project/site","tainted":%v,"title":%q}`,
			stored.Body, stored.Created, stored.Expires, stored.ID, stored.Tainted, stored.Title); string(row) != want {
			t.Errorf("a fact is given as\n%s\nwant\n%s", row, want)
		}
	}
	if got := r.l.chain(t, "READ_INTENT"); len(got) != 1 || got[0]["reader"] != "task:"+tk.id || got[0]["source"] != "fact:"+r.newest(t).ID {
		t.Errorf("a read of three tainted facts sends %v", got)
	}
	if got := r.l.tainted(t, "task:"+tk.id); !slices.Contains(got, "task:"+tk.id) || !slices.Contains(got, ws) {
		t.Errorf("a read with raise taints %v", got)
	}
	for _, a := range forms { // it is tainted now, so raise makes no difference
		if got := titles(t, r.do(t, tk, "memory.read", a)); len(got) != 5 {
			t.Errorf("a tainted task reads %v with %v", got, a)
		}
	}
	if n := len(r.l.chain(t, "READ_INTENT")); n != 1 {
		t.Errorf("%d READ_INTENTs after the reads of a tainted task", n)
	}

	for _, a := range forms[2:] {
		r := newMemRig(t)
		codex, tk := r.task(t, "codex"), r.task(t, "claude")
		dirty := r.task(t, "gemini")
		r.taint(t, "task:"+dirty.id)
		f := r.shared(t, dirty, "project/site", "tainted", "kestrel "+strings.Repeat("falcon ", 500)) // the oldest, and the worst match
		for i := range 5 {
			r.shared(t, codex, "project/site", fmt.Sprint("clean ", i), "kestrel"+strings.Repeat(" ", 16<<10-8))
		}
		rep := r.do(t, tk, "memory.read", a)
		if got := titles(t, rep); slices.Contains(got, "tainted") || len(got) != 3 || rep.Result["result"].(map[string]any)["more"] != true {
			t.Errorf("%v gives %v", a, got)
		}
		if got := r.l.chain(t, "READ_INTENT"); len(got) != 1 || got[0]["source"] != "fact:"+f.ID || len(r.l.tainted(t, "task:"+tk.id)) == 0 {
			t.Errorf("%v, a read without room for the tainted fact, sends %v", a, got)
		}
	}
}

// #34: a reply holds only times from 2001 to 2099, so a write while the box's clock says another one stores nothing: such a
// fact would make each read of its scope fail, for good.
func TestMemoryClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // its clock starts in 2000
		r := newMemRig(t)
		tk := r.task(t, "claude")
		write := func(days int) string {
			t.Helper()
			got := said(r.do(t, tk, "memory.write", map[string]any{"scope": "agent/claude", "title": "t", "body": "b", "ttlDays": days}))
			if rep := said(r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude"})); rep != "ok" {
				t.Errorf("%v: a read after a write for %d days: %s", time.Now(), days, rep)
			}
			return got
		}
		const wrong = "BROKER_UNAVAILABLE{gate} forwarder"
		if got := write(ops.MaxTTLDays); got != wrong {
			t.Errorf("in 2000: %s", got)
		}
		time.Sleep(time.Until(time.Date(2090, 6, 1, 0, 0, 0, 0, time.UTC)))
		if got := write(ops.MaxTTLDays); got != wrong {
			t.Errorf("in 2090, for ten years: %s", got)
		}
		if got := write(ops.DefaultTTLDays); got != "ok" {
			t.Errorf("in 2090: %s", got)
		}
		if n := len(r.facts(t)); n != 1 || len(r.l.chain(t, "INTENT")) != 1 {
			t.Errorf("%d facts and %d INTENTs", n, len(r.l.chain(t, "INTENT")))
		}
	})
}

// #34: a fact that is bound to one taint epoch of a workspace goes only to a task that writes there while auditd has the
// workspace tainted at that epoch. The task is tainted by it already, so the read sends no READ_INTENT. It can forget such a
// fact, and none of another epoch.
func TestMemoryBound(t *testing.T) {
	r := newMemRig(t)
	tk, codex := r.task(t, "claude"), r.task(t, "codex")
	r.write(t, tk, "agent/claude", "plain", "kestrel")
	epoch := func() int64 { return r.s.snapshot(tk, r.s.Policy.Load()).view.epochs[ws] }
	now := time.Now().UnixMilli()
	bind := func(title string, epoch int64) string {
		id := ids.New(ids.Fact)
		r.sql(t, `INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at, ws_subject, ws_epoch)
			VALUES(?, 'agent/claude#1', 'active', 1, 'claude#1', 'claude', ?, 'kestrel', '{}', ?, ?, ?, ?)`, id, title, now, now, ws, epoch)
		return id
	}
	check := func(when string, want ...string) {
		t.Helper()
		for _, a := range reads("agent/claude") {
			rep := r.do(t, tk, "memory.read", a)
			if got := titles(t, rep); !slices.Equal(got, want) {
				t.Errorf("%s, %v gives %v, want %v", when, a, got, want)
				continue
			}
			for _, f := range rep.Result["result"].(map[string]any)["facts"].([]any) {
				f := f.(map[string]any)
				if is := f["title"] != "plain"; f["bound"] != is || f["tainted"] != is || f["approved"] != false {
					t.Errorf("%s, %v gives %v", when, a, f)
				}
			}
		}
	}
	e := epoch()
	bind("clean", e)
	check("in a clean workspace", "plain")
	r.taint(t, ws)
	if epoch() != e+1 {
		t.Fatalf("a taint moves the epoch from %d to %d", e, epoch())
	}
	this, later := bind("this", e+1), bind("later", e+2)
	check("in a tainted one", "this", "plain")
	if got := r.l.chain(t, "READ_INTENT"); len(got) != 0 {
		t.Errorf("a read of a bound fact sends %v", got)
	}
	if got := titles(t, r.do(t, codex, "memory.read", map[string]any{"scope": "project/site"})); len(got) != 0 {
		t.Errorf("another agent reads %v", got)
	}
	for id, want := range map[string]string{this: "ok", later: "NOT_FOUND_OR_NOT_OWNED gate"} {
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": id}); said(rep) != want {
			t.Errorf("a forget of %q: %s, want %s", r.fact(t, id).Title, said(rep), want)
		}
	}
}

// B-G12, a known limit (ARCHITECTURE.md §10): auditd learns that a task read a tainted text only from the broker that
// gives it out. If agentboxd left out the READ_INTENT, what the task then writes would count as clean, and a clean task would
// read it without raise. With the record sent the same steps taint the workspace, and what the task writes ends with that taint.
func TestMemoryKnownLimitReadIntentDropped(t *testing.T) {
	for _, dropped := range []bool{true, false} {
		r := newMemRig(t)
		codex, tk := r.task(t, "codex"), r.task(t, "claude")
		r.taint(t, "task:"+codex.id)
		r.shared(t, codex, "project/site", "poison", "kestrel")
		r.l.set(func(rec map[string]any, send func() error) error {
			if dropped && rec["type"] == "READ_INTENT" {
				return nil
			}
			return send()
		})
		if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "project/site", "raise": true})); !slices.Equal(got, []string{"poison"}) {
			t.Fatalf("a read with raise gives %v", got)
		}
		wrote, f := r.write(t, tk, "agent/claude", "copy", "kestrel"), r.newest(t)
		if said(wrote) != "ok" || f.State != memory.Active || f.Tainted == dropped || f.Bound() == dropped {
			t.Errorf("a READ_INTENT that is dropped: %v, and then the write is %s, and the fact %+v", dropped, said(wrote), f)
		}
		if !dropped {
			r.l.signed(t, "taint.clear")
		}
		got, want := titles(t, r.do(t, r.task(t, "claude"), "memory.read", map[string]any{"scope": "agent/claude"})), []string{}
		if dropped {
			want = []string{"copy"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("a READ_INTENT that is dropped: %v, and then a clean task reads %q, want %q", dropped, got, want)
		}
	}
}

// ROW13-10, the half about memory: while auditd is down each read fails, with the same bytes for a scope that has a tainted fact
// and for an empty one, and so does each forget, also of a fact that there isn't, whatever policy says of a forget in the scope
// of the one that there is. A scope that Cedar refuses stays a miss. The same ops work before and after. While only its disk is full, auditd still gives the view, so a read fails only if it has to
// taint its reader.
func TestMemoryNoAudit(t *testing.T) {
	r := newMemRig(t)
	codex, tk := r.task(t, "codex"), r.task(t, "claude")
	r.write(t, tk, "agent/claude", "mine", "kestrel")
	mine := r.newest(t)
	r.shared(t, codex, "project/clean", "clean", "kestrel")
	r.taint(t, "task:"+codex.id)
	r.shared(t, codex, "project/site", "tainted", "kestrel")
	var scopes []map[string]any
	for _, scope := range []string{"agent/claude", "project/clean", "project/site", "project/empty", "procedural"} {
		scopes = append(scopes, reads(scope)[:3]...) // the fourth would do the same
	}
	forgets := []map[string]any{{"factId": mine.ID}, {"factId": fact}, {"factId": r.newest(t).ID}}
	all := func(want string) (first string) {
		t.Helper()
		for i, a := range append(slices.Clone(scopes), forgets...) {
			op := map[bool]string{true: "memory.read", false: "memory.forget"}[i < len(scopes)]
			got := r.line(tk, op, a)
			var rep rpcRep
			json.Unmarshal([]byte(got), &rep)
			if first == "" || i == len(scopes) {
				first = got
			}
			if said(rep) != want || got != first {
				t.Errorf("%s %v gives %s, want %s", op, a, got, want)
			}
		}
		return first
	}
	works := func(when string) {
		t.Helper()
		for scope, want := range map[string][]string{"agent/claude": {"mine"}, "project/clean": {"clean"}, "project/site": {}, "project/empty": {}, "procedural": {}} {
			if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": scope})); !slices.Equal(got, want) {
				t.Errorf("%s a read of %s gives %v", when, scope, got)
			}
		}
	}
	works("before")
	r.l.setGone(true)
	all("AUDIT_UNAVAILABLE gate")
	kept, err := policy.Load([]byte(`@id("kept") forbid(principal, action == Agentbox::Action::"memory.forget", resource == Agentbox::MemoryScope::"agent/claude");`))
	if err != nil {
		t.Fatal(err)
	}
	set := r.s.Policy.Swap(kept)
	all("AUDIT_UNAVAILABLE gate")
	r.s.Policy.Store(set)
	if rep := r.do(t, tk, "memory.read", map[string]any{"scope": "agent/codex"}); said(rep) != "NOT_FOUND_OR_NOT_OWNED cedar" {
		t.Errorf("another agent's scope: %s", said(rep))
	}
	r.l.setGone(false)
	works("after")

	avail := r.l.Avail
	r.l.Avail = func() (uint64, error) { return 0, nil }
	works("with a full disk")
	if rep := r.do(t, tk, "memory.read", map[string]any{"scope": "project/site", "raise": true}); said(rep) != "AUDIT_UNAVAILABLE gate" {
		t.Errorf("a read that taints, with a full disk: %s", said(rep))
	}
	if rep := r.do(t, tk, "memory.forget", forgets[0]); said(rep) != "AUDIT_UNAVAILABLE gate" || r.fact(t, mine.ID).State != memory.Active {
		t.Errorf("a forget with a full disk: %s, and the fact is %s", said(rep), r.fact(t, mine.ID).State)
	}
	if rep := r.write(t, tk, "agent/claude", "full", "b"); said(rep) != "MEMORY_QUARANTINED gate" {
		t.Errorf("a write with a full disk: %s", said(rep))
	}
	r.l.Avail = avail
	if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "project/site", "raise": true})); !slices.Equal(got, []string{"tainted"}) {
		t.Errorf("a read that taints gives %v", got)
	}
}

// #34: an agent that has the name of a removed one finds none of its facts, neither those that the removal deletes nor one that
// is still there. What the old one wrote into a project stays. A removal that can't delete them fails, so rootd gives the
// name to no other agent.
func TestMemorySameName(t *testing.T) {
	r := newMemRig(t)
	old, codex := r.task(t, "claude"), r.task(t, "codex")
	r.write(t, old, "agent/claude", "old", "kestrel")
	left := r.newest(t)
	r.write(t, codex, "agent/claude", "for claude", "kestrel")
	r.shared(t, old, "project/site", "site", "kestrel")
	r.write(t, codex, "agent/codex", "codex's", "kestrel")
	claude := func(tk *task) (got []string) {
		for _, a := range reads("agent/claude") {
			got = append(got, titles(t, r.do(t, tk, "memory.read", a))...)
		}
		return got
	}
	if got := claude(old); !slices.Equal(got, []string{"old", "old", "old", "old"}) {
		t.Fatalf("the old agent reads %v", got)
	}
	retire := func(n int) map[string]any {
		return r.s.Control(fmt.Appendf(nil, `{"call":"agent.retire","agent":"claude","n":%d}`, n))
	}
	if rep := retire(9); rep["ok"] != true || len(r.facts(t)) != 3 { // of another number, so only what was sent to the name goes
		t.Errorf("agent.retire of claude#9: %v, %d facts are left", rep, len(r.facts(t)))
	}
	if rep := retire(1); rep["ok"] != true || len(r.facts(t)) != 2 {
		t.Errorf("agent.retire of claude#1: %v, %d facts are left", rep, len(r.facts(t)))
	}
	fresh := r.task(t, "claude")
	fresh.uid = accounts.UIDBase + 9
	r.sql(t, `INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
		VALUES(?, 'agent/claude#1', 'active', 0, 'claude#1', 'claude', 'old', 'kestrel', '{}', ?, ?)`, left.ID, left.Created, left.Changed)
	if got := claude(fresh); len(got) != 0 {
		t.Errorf("the new agent reads %v", got)
	}
	if rep := r.do(t, fresh, "memory.forget", map[string]any{"factId": left.ID}); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
		t.Errorf("the new agent forgets the old one's fact: %s", said(rep))
	}
	if got := claude(r.task(t, "claude")); len(got) != 4 {
		t.Errorf("the row that is back is not the old agent's: it reads %v", got)
	}
	if got := titles(t, r.do(t, fresh, "memory.read", map[string]any{"scope": "project/site"})); !slices.Equal(got, []string{"site"}) {
		t.Errorf("the new agent reads %v in the project", got)
	}
}

// #34: a write that waits for auditd while its agent is removed stores nothing. Its scope is empty by then, and nothing would
// empty it once more.
func TestMemoryRetired(t *testing.T) {
	r := newMemRig(t)
	claude, codex := r.task(t, "claude"), r.task(t, "codex")
	r.write(t, claude, "agent/claude", "t", "before")
	r.l.set(func(rec map[string]any, send func() error) error {
		err := send()
		if rec["type"] == "INTENT" {
			r.l.set(nil)
			if rep := r.s.Control([]byte(`{"call":"agent.retire","agent":"claude","n":1}`)); rep["ok"] != true || len(r.facts(t)) != 0 {
				t.Errorf("agent.retire: %v, %d facts are left", rep, len(r.facts(t)))
			}
		}
		return err
	})
	if rep := r.write(t, claude, "agent/claude", "t", "after"); said(rep) != "TASK_ENDED gate" || len(r.facts(t)) != 0 {
		t.Errorf("a write that the removal overtook: %s, %d facts", said(rep), len(r.facts(t)))
	}
	if rep := r.write(t, codex, "agent/codex", "t", "b"); said(rep) != "ok" {
		t.Errorf("another agent's write: %s", said(rep))
	}
}

// #34: a task whose canary was found counts as tainted at once. rootd can take long to have auditd say so, and no later task
// may read what the task notes in that time.
func TestMemoryCanary(t *testing.T) {
	r := newMemRig(t)
	tk, next := r.task(t, "claude"), r.task(t, "claude")
	tk.canary = canary.Mint()
	told, answer := make(chan struct{}), make(chan struct{})
	r.s.Forward = func(map[string]any) ([]byte, error) { close(told); <-answer; return []byte(okReply), nil }
	refused := make(chan string, 1)
	go func() {
		var rep rpcRep
		json.Unmarshal(r.s.call(tk, []byte(req("memory.write", params(map[string]any{"scope": "agent/claude", "title": "t", "body": tk.canary})))), &rep)
		refused <- said(rep)
	}()
	<-told
	if rep := r.write(t, tk, "agent/claude", "t", "b"); said(rep) != "MEMORY_QUARANTINED gate" || !r.newest(t).Tainted || len(r.l.tainted(t, "task:"+tk.id)) != 0 {
		t.Errorf("a write while rootd has the report: %s, %+v, auditd has %v as tainted", said(rep), r.newest(t), r.l.tainted(t, "task:"+tk.id))
	}
	if rep := r.write(t, next, "agent/claude", "t", "b"); said(rep) != "ok" {
		t.Errorf("another task's write: %s", said(rep))
	}
	close(answer)
	if got := <-refused; got != "EXFIL_CANARY gate" {
		t.Errorf("the canary: %s", got)
	}
}

// #34: B's search of a project is the same bytes before and after A writes private facts with B's words. In one index of all
// facts they would change the order (internal/memory, TestOrder).
func TestMemoryOrder(t *testing.T) {
	r := newMemRig(t)
	a, b := r.task(t, "claude"), r.task(t, "codex")
	r.shared(t, b, "project/site", "one", "kestrel kestrel heron")
	r.shared(t, b, "project/site", "two", "heron heron kestrel")
	q := map[string]any{"scope": "project/site", "query": "kestrel heron"}
	before := r.line(b, "memory.read", q)
	for i := range ops.MaxTaskFacts {
		if rep := r.write(t, a, "agent/claude", fmt.Sprint(i), "kestrel"); said(rep) != "ok" {
			t.Fatal(said(rep))
		}
	}
	if after := r.line(b, "memory.read", q); after != before || !strings.Contains(before, `"one"`) || !strings.Contains(before, `"two"`) {
		t.Errorf("a search gives\n%s\nand after another agent's writes\n%s", before, after)
	}
}

// #34: no query is an error of SQLite's: it gives facts or none. Behind a word that a fact has, each one finds the fact.
func TestMemoryQueries(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	r.write(t, tk, "agent/claude", "t", "a kestrel")
	r.write(t, tk, "agent/claude", "u", "a heron")
	for _, c := range []struct {
		query string // as the request line has it
		alone int    // facts that it finds
		cut   bool
	}{
		{`\"`, 2, false}, {`NEAR(`, 0, false}, {`-x`, 0, false}, {`title: x`, 0, false}, {`\u0000`, 2, false}, {`x\u0000kestrel`, 1, false}, {"\xff\xfe", 2, false}, {``, 2, false}, {`* ^ ( ) { } + :`, 2, false},
		{`AND OR NOT`, 0, false}, {`\"kestrel`, 1, false}, {strings.TrimSpace(strings.Repeat("w ", 30000)), 0, true},
	} {
		for i, q := range []string{c.query, "kestrel " + c.query} {
			line := `{"jsonrpc":"2.0","id":1,"method":"memory.read","params":{"scope":"agent/claude","query":"` + q + `"}}`
			if len(line) > MaxRequest {
				t.Fatalf("a line of %d bytes", len(line))
			}
			rep := call(t, r.s, tk, line)
			got := titles(t, rep)
			if want := max(c.alone, i); i == 0 && len(got) != want || i == 1 && !slices.Contains(got, "t") {
				t.Errorf("%.40q gives %v", q, got)
			}
			if cut := rep.Result["result"].(map[string]any)["queryCut"]; (cut == true) != c.cut {
				t.Errorf("%.40q: queryCut is %v", q, cut)
			}
		}
	}
	for range 20 {
		r.write(t, r.task(t, "claude"), "agent/claude", "t", "a kestrel")
	}
	rep := r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude", "query": "kestrel" + strings.Repeat(" w", 32)})
	if res := rep.Result["result"].(map[string]any); len(titles(t, rep)) != 20 || res["more"] != true || res["queryCut"] != true {
		t.Errorf("33 words, one of them in 21 facts: %d facts, more %v, queryCut %v", len(titles(t, rep)), res["more"], res["queryCut"])
	}
}

// #34: while memory.db is no database, or SQLite doesn't take one of its settings, each op on memory is
// BROKER_UNAVAILABLE{gate}, a quote says so of a write and a forget, and no agent can be removed, so none can take the name.
// Other ops go on, also in the same quote, and so does a start of agentboxd. Once a human has moved the file away, the next op
// makes a new one, with no restart.
func TestMemoryNoStore(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{"memory.db", ":memory:"} { // SQLite keeps no WAL for the second
		if err := os.WriteFile("memory.db", []byte("this is no database, whatever its name says\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := memory.Open(path)
		if err == nil {
			t.Fatalf("%s opens", path)
		}
		defer m.Close()
		r := newMemRig(t)
		r.s.parts = nil
		useState(t, r.s)
		r.s.UseMemory(m)
		tk := r.task(t, "claude")
		check := func(want, price string) {
			t.Helper()
			rep := r.write(t, tk, "agent/claude", "t", "b")
			id := fact
			if res, ok := rep.Result["result"].(map[string]any); ok {
				id = res["id"].(string)
			}
			var q ops.QuoteReply
			b, _ := json.Marshal(call(t, r.s, tk, req("ask.quote", `{"ops":[{"name":"memory.write","args":{}},{"name":"app.start","args":{"app":"web"}},{"name":"memory.forget","args":{"factId":"`+id+`"}}]}`)).Result)
			json.Unmarshal(b, &q)
			var prices []string
			for _, i := range q.Items {
				prices = append(prices, i.Cost+" "+i.Reason)
			}
			if !slices.Equal(prices, []string{price, "run ", price}) {
				t.Errorf("%s: a write, an op of rootd's and a forget are quoted %q, want %q for the first and the last", path, prices, price)
			}
			for what, got := range map[string]string{"a write": said(rep), "a read": said(r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude"})),
				"a search": said(r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude", "query": "b"})), "a forget": said(r.do(t, tk, "memory.forget", map[string]any{"factId": id}))} {
				if got != want {
					t.Errorf("%s: %s: %s, want %s", path, what, got, want)
				}
			}
		}
		person := func() (got []string) { // each call of rootd's for a person
			for _, call := range []string{"list", "counts", "get", "release", "reject", "purge"} {
				args := decision(memory.Fact{ID: fact})
				if call == "list" || call == "counts" {
					args = nil
				}
				got = append(got, strings.SplitN(refused(r.human(t, "memory."+call, args)), ":", 2)[0])
			}
			return slices.Compact(got)
		}
		check("BROKER_UNAVAILABLE{gate} forwarder", "deny BROKER_UNAVAILABLE")
		if got := person(); !slices.Equal(got, []string{"gate_unavailable"}) {
			t.Errorf("%s: a person gets %v", path, got)
		}
		retire := []byte(`{"call":"agent.retire","agent":"gemini","n":3}`)
		if rep := r.s.Control(retire); rep["ok"] != false {
			t.Errorf("%s: agent.retire: %v", path, rep)
		}
		r.s.sweep(time.Now())
		if err := r.s.restartedOps(); err != nil {
			t.Errorf("%s: a start: %v", path, err)
		}
		if path == ":memory:" {
			continue
		}
		if err := os.Rename(path, path+".damaged"); err != nil {
			t.Fatal(err)
		}
		check("ok", "run ")
		if got := person(); !slices.Equal(got, []string{"ok", "no_fact", "ok"}) { // the purge of a fact that is gone
			t.Errorf("with a new file a person gets %v", got)
		}
		if rep := r.s.Control(retire); rep["ok"] != true {
			t.Errorf("agent.retire with a new file: %v", rep)
		}
	}
}

// D-G4 and #34: a quote of a write or a forget costs what the op itself then costs. D-G3: what counts for the whole agent
// isn't in it, so at the agent's limit the quote stays as it was. A write that names no scope, and a forget that names no
// fact, are priced on the task's own scope.
func TestMemoryQuotes(t *testing.T) {
	r := newMemRig(t)
	tk, codex, gemini := r.task(t, "claude"), r.task(t, "codex"), r.task(t, "gemini")
	// quote is what the task gets for its one item, and what rootd got of it
	quote := func(tk *task, op string, args map[string]any) (price ops.QuoteItem, item string) {
		t.Helper()
		r.quoted = nil
		rep := r.do(t, tk, "ask.quote", map[string]any{"ops": []any{map[string]any{"name": op, "args": args}}})
		var q ops.QuoteReply
		b, _ := json.Marshal(rep.Result)
		if err := json.Unmarshal(b, &q); err != nil || len(q.Items) != 1 || len(r.quoted) != 1 || len(r.quoted[0]) != 4 {
			t.Fatalf("a quote of %s: %s (%v), rootd got %v", op, said(rep), err, r.quoted)
		}
		b, _ = json.Marshal(r.quoted[0])
		return q.Items[0], denialID.ReplaceAllString(string(b), "dn_")
	}
	r.write(t, tk, "agent/claude", "mine", "b")
	mine := r.newest(t)
	r.write(t, codex, "agent/codex", "codex's", "b")
	theirs := r.newest(t)
	shared := r.shared(t, codex, "project/site", "site", "b")
	r.l.rootd(t, `{"type":"SUBJECT_ADD","task":"task:`+gemini.id+`","subject":"task:`+other+`"}`)
	r.taint(t, "task:"+other)
	r.write(t, gemini, "agent/gemini", "gemini's", "b")
	r.release(t, r.newest(t))
	of := r.newest(t)
	r.write(t, codex, "agent/codex", "codex's other", "b")
	plain := r.newest(t)
	r.taint(t, "task:"+codex.id)
	note := r.notes(t, codex, "note")[0]
	write := func(scope, body string) map[string]any {
		return map[string]any{"scope": scope, "title": "t", "body": body}
	}
	costs := map[string]int{}
	for _, c := range []struct {
		tk   *task
		op   string
		args map[string]any
		want string
	}{
		{tk, "memory.write", write("agent/claude", "b"), "run "},
		{tk, "memory.write", write("project/site", "b"), "quarantine shared_scope"},
		{tk, "memory.write", write("agent/codex", "b"), "quarantine tainted"},
		{tk, "memory.write", write("agent/nobody", "b"), "quarantine tainted"},
		{tk, "memory.write", write("procedural", "b"), "deny DENIED_POLICY"},
		{tk, "memory.write", write("agent/claude", strings.Repeat("b", ops.MaxBody+1)), "deny CAP_REACHED"},
		{gemini, "memory.write", write("agent/gemini", "b"), "quarantine tainted"},
		{gemini, "memory.write", write("project/site", "b"), "quarantine shared_scope"},
		{gemini, "memory.forget", map[string]any{"factId": of.ID}, "deny DENIED_POLICY"},
		{gemini, "memory.forget", map[string]any{"factId": fact}, "deny NOT_FOUND_OR_NOT_OWNED"},
		{codex, "memory.write", write("agent/codex", "b"), "run "}, // bound to its workspace (#961)
		{codex, "memory.write", write("project/site", "b"), "quarantine shared_scope"},
		{codex, "memory.write", write("agent/gemini", "b"), "quarantine tainted"},
		{codex, "memory.forget", map[string]any{"factId": note.ID}, "run "},
		{codex, "memory.forget", map[string]any{"factId": note.ID}, "deny NOT_FOUND_OR_NOT_OWNED"},
		{codex, "memory.forget", map[string]any{"factId": plain.ID}, "deny DENIED_POLICY"},
		{tk, "memory.forget", map[string]any{"factId": shared.ID}, "deny DENIED_POLICY"},
		{tk, "memory.forget", map[string]any{"factId": theirs.ID}, "deny NOT_FOUND_OR_NOT_OWNED"},
		{tk, "memory.forget", map[string]any{"factId": fact}, "deny NOT_FOUND_OR_NOT_OWNED"},
		{tk, "memory.forget", map[string]any{"factId": mine.ID}, "run "},
		{tk, "memory.forget", map[string]any{"factId": mine.ID}, "deny NOT_FOUND_OR_NOT_OWNED"}, // after the one before
	} {
		price, _ := quote(c.tk, c.op, c.args)
		reply := r.s.call(c.tk, []byte(req(c.op, params(c.args))))
		if paid := ops.SubmitCost(c.op, []byte(params(c.args)), reply); price != paid || price.Cost+" "+price.Reason != c.want {
			t.Errorf("%s of %s with %.80s is quoted %v and costs %v, want %s", c.op, c.tk.agent, params(c.args), price, paid, c.want)
		}
		costs[price.Cost]++
	}
	if len(costs) != 3 {
		t.Errorf("the table has the costs %v", costs)
	}
	// a quote doesn't show the number of bound facts or the age of the taint (#961): the write then waits
	for what, budget := range map[string]string{"no place": "memory.bound_max_per_epoch = 0\n", "too old": "memory.bound_stale_ms = 60000\n"} {
		_, before := quote(codex, "memory.write", write("agent/codex", "b"))
		if err := os.WriteFile(r.s.Budgets, []byte(budget), 0o600); err != nil {
			t.Fatal(err)
		}
		get := r.s.TaintGet
		r.s.TaintGet = func(holder string) ([]byte, error) { // an hour ago
			b, err := get(holder)
			since := r.l.subject(t, "workspace:codex#2").Since
			return []byte(strings.ReplaceAll(string(b), fmt.Sprintf(`"since":%d`, since), fmt.Sprintf(`"since":%d`, since-3_600_000))), err
		}
		if _, after := quote(codex, "memory.write", write("agent/codex", "b")); after != before || !strings.Contains(before, `"cost":"run"`) {
			t.Errorf("%s: the quote is\n%s\nand was\n%s", what, after, before)
		}
		if rep := r.write(t, codex, "agent/codex", "t", "b"); said(rep) != "MEMORY_QUARANTINED gate" {
			t.Errorf("%s: the write is %s", what, said(rep))
		}
		r.s.TaintGet = get
		os.Remove(r.s.Budgets)
	}
	// with no spend left Cedar asks about a bound note, which would then wait without its binding: an owner can forbid that
	spend, asked := r.s.BudgetLeft, []bool{}
	r.s.BudgetLeft = func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":0}`), nil }
	r.s.Decide = func(set *policy.Set, in policy.Input) policy.Decision {
		if in.Op == "memory.write" {
			asked = append(asked, in.Ctx.WorkspaceBound)
		}
		return set.Authorize(in)
	}
	for owner, want := range map[string]string{"": "quarantine tainted", noBare: "deny DENIED_POLICY"} {
		r.owner(t, owner)
		args := write("agent/codex", "b")
		asked = nil
		price, _ := quote(codex, "memory.write", args)
		paid := ops.SubmitCost("memory.write", []byte(params(args)), r.s.call(codex, []byte(req("memory.write", params(args)))))
		if price != paid || price.Cost+" "+price.Reason != want {
			t.Errorf("with no spend left, and the owner's policy %q, a note is quoted %v and costs %v, want %s", owner, price, paid, want)
		}
		if !slices.Equal(asked, []bool{true, false, true, false}) { // the quote's two, and the write's
			t.Errorf("with no spend left, and the owner's policy %q, Cedar decides on a note that is bound: %v", owner, asked)
		}
	}
	r.s.BudgetLeft, r.s.Decide = spend, nil
	r.owner(t, "")
	for _, c := range []struct {
		tk   *task
		op   string
		args map[string]any
		want string
	}{
		{tk, "memory.write", map[string]any{}, "run "}, {tk, "memory.write", map[string]any{"title": "t"}, "run "}, {tk, "memory.write", map[string]any{"scope": "project/site"}, "quarantine shared_scope"},
		{tk, "memory.write", map[string]any{"scope": "procedural"}, "deny DENIED_POLICY"}, {tk, "memory.forget", map[string]any{}, "run "},
		{gemini, "memory.write", map[string]any{}, "quarantine tainted"}, {gemini, "memory.forget", map[string]any{}, "deny DENIED_POLICY"},
		{codex, "memory.write", map[string]any{}, "run "}, {codex, "memory.forget", map[string]any{}, "deny DENIED_POLICY"},
	} {
		if price, _ := quote(c.tk, c.op, c.args); price.Cost+" "+price.Reason != c.want {
			t.Errorf("%s of %s with %v is quoted %v, want %s", c.op, c.tk.agent, c.args, price, c.want)
		}
	}
	// the outcome that Cedar gives a fact that is missing, and so all that rootd gets, is that of another agent's
	_, a := quote(tk, "memory.forget", map[string]any{"factId": fact})
	if _, b := quote(tk, "memory.forget", map[string]any{"factId": theirs.ID}); a != b {
		t.Errorf("a missing fact is priced\n%s\nand another agent's\n%s", a, b)
	}

	for what, budget := range map[string]string{"memory_rows": "memory.agent_max_rows = 1\n", "memory_bytes": "memory.agent_max_bytes = 1\n"} {
		os.Remove(r.s.Budgets)
		fresh := r.task(t, "claude")
		_, before := quote(fresh, "memory.write", write("agent/claude", "b"))
		if err := os.WriteFile(r.s.Budgets, []byte(budget), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, after := quote(fresh, "memory.write", write("agent/claude", "b")); after != before || !strings.Contains(before, `"cost":"run"`) {
			t.Errorf("at %s the quote is\n%s\nand was\n%s", what, after, before)
		}
		if rep := r.write(t, fresh, "agent/claude", "t", "b"); said(rep) != "CAP_REACHED{"+what+"} gate" {
			t.Errorf("a write at %s: %s", what, said(rep))
		}
	}
	os.Remove(r.s.Budgets)
	full := r.task(t, "claude")
	for range ops.MaxTaskFacts {
		r.write(t, full, "agent/claude", "t", "b")
	}
	if price, _ := quote(full, "memory.write", write("agent/claude", "b")); price.Cost != "deny" || price.Reason != "CAP_REACHED" {
		t.Errorf("a write past the task's own limit is quoted %v", price)
	}
}

// #34: agentboxd's sweep reaches the facts. One goes 30 days after it was forgotten or put in quarantine, or expired, and not when
// a clock that is wrong says so: a start with the clock 60 days ahead deletes nothing. The clock is a bubble's.
func TestMemoryKeeps(t *testing.T) {
	const day = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		tk := r.task(t, "claude")
		t0 := time.Now()
		r.s.sweep(t0)
		r.write(t, tk, "agent/claude", "stays", "b")
		r.do(t, tk, "memory.write", map[string]any{"scope": "agent/claude", "title": "expires", "body": "b", "ttlDays": 5})
		r.write(t, tk, "project/site", "waits", "b")
		r.write(t, tk, "agent/claude", "forgotten", "b")
		last := r.newest(t).ID
		names := func() (out []string) {
			for _, f := range r.facts(t) {
				out = append(out, f.Title)
			}
			return out
		}
		r.start(t)
		r.s.sweep(t0.Add(60 * day))
		r.s.sweep(t0.Add(60*day + time.Hour))
		if got := names(); len(got) != 4 {
			t.Fatalf("a start with a clock 60 days ahead leaves %v", got)
		}
		r.s.sweep(t0) // the clock is right again
		for d := 1; d <= 45; d++ {
			time.Sleep(day)
			if d == 10 {
				if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": last}); said(rep) != "ok" {
					t.Fatal(said(rep))
				}
			}
			time.Sleep(time.Millisecond)
			r.s.sweep(time.Now())
			want := []string{"stays", "expires", "waits", "forgotten"}
			if d >= 30 {
				want = slices.DeleteFunc(want, func(s string) bool { return s == "waits" })
			}
			if d >= 35 {
				want = slices.DeleteFunc(want, func(s string) bool { return s == "expires" })
			}
			if d >= 40 {
				want = slices.DeleteFunc(want, func(s string) bool { return s == "forgotten" })
			}
			if got := names(); !slices.Equal(got, want) {
				t.Fatalf("day %d leaves %v, want %v", d, got, want)
			}
		}
	})
}

// #34: how many facts other agents have is in n alone, and n never leaves the store. The text is in the replies to its reader and
// nowhere else: no denial, no record and no line of the log has it. The audit log has its SHA-256.
func TestMemoryLeaks(t *testing.T) {
	r := newMemRig(t)
	var out journal // what others than the reader see
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	note := func(v any) { b, _ := json.Marshal(v); out.Write(append(b, '\n')) }
	r.s.Deny = func(d ops.DenyRecord) string { note(d); return d.ID }
	tk, codex := r.task(t, "claude"), r.task(t, "codex")
	r.sql(t, `INSERT INTO facts(n, id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
		VALUES(7000000000, ?, 'agent/gemini#3', 'active', 0, 'gemini#3', 'gemini', 'pelican', 'pelican', '{}', 1, 1)`, fact)
	var shown bytes.Buffer // what the reader sees
	do := func(tk *task, op string, args map[string]any) {
		line := r.line(tk, op, args)
		if shown.WriteString(line + "\n"); strings.Contains(line, `"error"`) || op == "ask.quote" {
			out.Write([]byte(line + "\n"))
		}
	}
	text := map[string]any{"scope": "agent/claude", "title": "pelican", "body": "a pelican in the harbour"}
	with := func(k string, v any) map[string]any { m := maps.Clone(text); m[k] = v; return m }
	do(tk, "memory.write", text)
	mine := r.newest(t).ID
	do(tk, "memory.write", with("scope", "project/site"))
	do(tk, "memory.write", with("scope", "procedural"))
	do(tk, "memory.write", with("scope", "agent/x/y"))
	do(tk, "memory.write", with("body", strings.Repeat("pelican ", 3000)))
	do(tk, "memory.write", with("title", strings.Repeat("pelican ", 40)))
	do(tk, "ask.quote", map[string]any{"ops": []any{map[string]any{"name": "memory.write", "args": text}, map[string]any{"name": "memory.forget", "args": map[string]any{"factId": mine}}}})
	note(r.quoted)
	r.taint(t, "task:"+codex.id)
	r.shared(t, codex, "project/site", "pelican", "a pelican that is tainted")
	for _, scope := range []string{"agent/claude", "project/site", "agent/codex"} {
		for _, q := range []string{"", "pelican", "pelican\""} {
			do(tk, "memory.read", map[string]any{"scope": scope, "query": q})
		}
	}
	do(tk, "memory.forget", map[string]any{"factId": r.newest(t).ID})
	do(tk, "memory.forget", map[string]any{"factId": fact})
	do(tk, "memory.forget", map[string]any{"factId": mine})
	do(tk, "memory.read", map[string]any{"scope": "project/site", "query": "pelican", "raise": true})
	for i, f := range []memory.Fact{r.newest(t), r.fact(t, mine)} { // what a person does, and a refusal of each
		for _, call := range []string{"memory.release", "memory.reject", "memory.purge", "memory.get"} {
			args := decision(f)
			if call == "memory.get" {
				args = map[string]any{"factId": f.ID}
			}
			if note(r.human(t, call, args)); i == 0 && call == "memory.reject" {
				break
			}
		}
	}
	mine = r.newest(t).ID
	r.l.setGone(true)
	do(tk, "memory.write", text)
	do(tk, "memory.read", map[string]any{"scope": "agent/claude", "query": "pelican"})
	do(tk, "memory.forget", map[string]any{"factId": mine})
	r.l.setGone(false)
	r.sql(t, `DROP TABLE facts`)
	for op, args := range map[string]map[string]any{"memory.write": text, "memory.read": {"scope": "agent/claude", "query": "pelican"}, "memory.forget": {"factId": mine}} {
		do(tk, op, args)
	}
	segs, err := filepath.Glob(filepath.Join(r.l.dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range segs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(b)
	}
	for _, b := range []struct {
		who string
		got string
		not []string
	}{{"the reader", shown.String(), []string{"70000000"}}, {"a denial, a record or the log", out.String(), []string{"70000000", "pelican", "harbour"}}} {
		for _, not := range b.not {
			if i := strings.Index(b.got, not); i >= 0 {
				t.Errorf("%s has %q: %.300q", b.who, not, b.got[max(0, i-150):])
			}
		}
	}
	if !strings.Contains(shown.String(), "a pelican that is tainted") || !strings.Contains(out.String(), sum(text["body"].(string))) || !strings.Contains(out.String(), "DENY by=") {
		t.Errorf("the reader saw %s\nand the others %s", shown.String(), out.String())
	}
}

// #34, #292: agentboxd stops once a fact is stored or forgotten, and before its row in state.db says so. The next start
// learns it from the fact, and sends the RESULT, with the outputs that the task got (#1048).
func TestMemoryRestart(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	cut := func() {
		r.l.set(func(rec map[string]any, send func() error) error {
			if rec["type"] == "RESULT" {
				return errors.New("agentboxd stops here")
			}
			return send()
		})
	}
	for _, op := range []string{"memory.write", "memory.forget"} {
		cut()
		args := map[string]any{"scope": "agent/claude", "title": "t", "body": "b"}
		if op == "memory.forget" {
			args = map[string]any{"factId": r.newest(t).ID}
		}
		rep := r.do(t, tk, op, args)
		if said(rep) != "ok" {
			t.Fatalf("%s: %s", op, said(rep))
		}
		id := r.newest(t).Meta.OpID
		exec(t, r.s, `UPDATE own_ops SET done = 0, more = NULL`)
		r.l.set(nil)
		r.start(t)
		if err := r.s.restartedOps(); err != nil {
			t.Fatal(err)
		}
		r.s.sendResults()
		if got := r.l.record(t, id); got != "1 [executed]" || len(opRows(t, r.s)) != 0 {
			t.Errorf("%s after a restart: the chain has %s, and %v are left", op, got, opRows(t, r.s))
		}
		if out, code := r.l.says(t, id); !reflect.DeepEqual(out, rep.Result["result"]) || code != nil {
			t.Errorf("%s after a restart: the RESULT says %v %v, and the task got %v", op, out, code, rep.Result["result"])
		}
	}

	r.sql(t, `DELETE FROM facts`)
	for what, clean := range map[string]func(){
		"agent.retire": func() { r.s.Control([]byte(`{"call":"agent.retire","agent":"claude","n":1}`)) },
		"a sweep": func() {
			r.sql(t, `UPDATE facts SET state = 'forgotten', changed_at = 1`)
			now := time.Now()
			r.s.sweep(now)
			r.s.sweep(now.Add(25 * time.Hour))
		},
		"a purge": func() {
			if got := refused(r.human(t, "memory.purge", decision(r.newest(t)))); got != "ok" {
				t.Errorf("the purge: %s", got)
			}
		},
	} {
		cut()
		r.write(t, r.task(t, "claude"), "agent/claude", "t", "b")
		id := r.newest(t).Meta.OpID
		exec(t, r.s, `UPDATE own_ops SET done = 0`)
		r.l.set(nil)
		r.start(t)
		of := r.s.FactOf
		r.s.FactOf = func(string) (*memory.Fact, error) { return nil, errors.New("the disk is slow") }
		if err := r.s.restartedOps(); err != nil {
			t.Fatal(err)
		}
		r.s.FactOf = of
		if clean(); len(r.facts(t)) != 0 {
			t.Fatalf("%s leaves %d facts", what, len(r.facts(t)))
		}
		r.s.sendResults()
		if got := r.l.record(t, id); got != "1 [executed]" {
			t.Errorf("a write that a restart cut short, and whose fact then went by %s: the chain has %s", what, got)
		}
	}
}

// #34, #292, #958: what a fact says of the op that wrote it is gone with the fact. So neither the sweep nor agent.retire nor a
// purge deletes one between the op's write and the row in state.db that says so.
func TestMemoryDeletesWait(t *testing.T) {
	r := newMemRig(t)
	tk, now := r.task(t, "claude"), time.Now()
	part := r.s.parts[len(r.s.parts)-1]
	if err := part.sweep(now); err != nil {
		t.Fatal(err)
	}
	for what, clean := range map[string]func() error{
		"agent.retire": func() error { return part.retire("claude", 1) },
		"the sweep":    func() error { return part.sweep(now.Add(25 * time.Hour)) },
		"a purge": func() error {
			if got := refused(r.human(t, "memory.purge", decision(r.newest(t)))); got != "ok" {
				return errors.New(got)
			}
			return nil
		},
	} {
		hold := make(chan struct{})
		free := sync.OnceFunc(func() { close(hold) })
		defer free()
		r.l.set(func(rec map[string]any, send func() error) error { // from the INTENT's ACK on, state.db takes no row
			err := send()
			if rec["type"] == "INTENT" {
				held := make(chan struct{})
				took := sync.OnceFunc(func() { close(held) })
				go func() {
					defer took()
					r.s.state.Write(context.Background(), func(*sql.Tx) error { took(); <-hold; return nil })
				}()
				<-held
			}
			return err
		})
		wrote, cleaned := make(chan string, 1), make(chan error, 1)
		go func() {
			var rep rpcRep
			json.Unmarshal(r.s.call(tk, []byte(req("memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`))), &rep)
			wrote <- said(rep)
		}()
		for i := 0; len(r.facts(t)) == 0; i++ {
			if i == 1000 {
				t.Fatalf("%s: no fact is stored", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
		id := r.newest(t).Meta.OpID
		r.sql(t, `UPDATE facts SET state = 'forgotten', changed_at = 1`)
		go func() { cleaned <- clean() }()
		select {
		case err := <-cleaned:
			t.Errorf("%s ran before the op's row says that it wrote: %v, and %d facts are left", what, err, len(r.facts(t)))
			cleaned <- nil
		case <-time.After(50 * time.Millisecond):
		}
		free()
		if rep, err := <-wrote, <-cleaned; rep != "ok" || err != nil || len(r.facts(t)) != 0 || r.l.record(t, id) != "1 [executed]" {
			t.Errorf("%s after the write: %s, %v, %d facts are left, and the chain has %s", what, rep, err, len(r.facts(t)), r.l.record(t, id))
		}
	}
}
