package rootd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// D-G4 for memory.write and memory.forget (#961), with the real rootd, auditd and gate. A task of codex works in a tainted workspace, so
// its notes are bound to it. One of claude is clean, and one of gemini has only codex's workspace as its parent's. A case draws one of
// them and the note that it forgets, which is there before. Up to 8 cases are one quote of one task, which then runs each of them. No
// case comes near the number or the age of bound facts: a quote leaves both out.
func init() {
	gateQuotes = func(t *testing.T, cases []gateCase) {
		x := newFactRig(t)
		uid, gid := os.Getuid(), os.Getgid() // of each agent here: whom a task's socket lets in
		x.gate.AgentIDs = func(string) (uint32, uint32, error) { return uint32(uid), uint32(gid), nil }
		x.gate.Forward = func(req map[string]any) ([]byte, error) {
			line, err := json.Marshal(req)
			return x.s.line(sockGate, line), err
		}
		if err := os.WriteFile(x.gate.Budgets, []byte("memory.bound_max_per_epoch = 1000\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		audit := func(rec map[string]any) {
			t.Helper()
			if err := x.s.audit(rec); err != nil {
				t.Fatalf("%v: %v", rec, err)
			}
		}
		ws := func(agent string) string { return accounts.WorkspaceSubject(agent, uid) }
		tainted := ws("codex")
		audit(map[string]any{"type": "TAINT", "subject": tainted, "source": "net"})
		row, err := x.s.tasks.wsTaint("", tainted)
		if err != nil || !row.Tainted {
			t.Fatal(row, err)
		}
		bound := fmt.Sprint(" ", tainted, " ", row.Epoch) // the end of a bound fact's row
		rng := rand.New(rand.NewPCG(356, 961))
		// note is one of agent's own, as its task wrote it: clean, bound, of an earlier epoch, in quarantine, or released
		note := func(agent string, kind int) string {
			return x.put(t, func(f *memory.Fact) {
				f.Author, f.First, f.State, f.Tainted = strings.TrimPrefix(ws(agent), "workspace:"), agent, memory.Active, kind > 0
				f.Scope = "agent/" + f.Author
				switch kind {
				case 1, 2:
					f.BoundTo, f.BoundEpoch = ws(agent), row.Epoch+1-int64(kind)
				case 3:
					f.State = memory.Quarantined
				case 4:
					f.ApprovedBy = "boxadmin:ssh"
				}
			}).ID
		}
		agents, mine := []string{"codex", "claude", "gemini"}, map[string][]gateCase{}
		for _, c := range cases {
			i := max(rng.IntN(4)-1, 0) // every other case is codex's
			agent, kind := agents[i], rng.IntN(12)
			c.quoted, c.filled = maps.Clone(c.quoted), maps.Clone(c.filled)
			set := func(arg string, v any) { // also in the quote, if it has it
				if _, ok := c.quoted[arg]; ok {
					c.quoted[arg] = v
				}
				c.filled[arg] = v
			}
			_, named := c.quoted["factId"]
			switch {
			case c.op == "memory.write" && c.filled["scope"] == "agent/claude":
				set("scope", "agent/"+agent)
			case c.op == "memory.write":
			case !named: // the quote is then of a note that a clean task may forget
				set("factId", note(agent, 0))
			case kind < 5:
				set("factId", note(agent, kind))
			case kind == 5:
				set("factId", note(agents[(i+1)%3], 0))
			case kind > 6 && agent == "codex":
				set("factId", note(agent, 1))
			case kind > 6:
				set("factId", note(agent, 0))
			} // else there is no such fact
			mine[agent] = append(mine[agent], c)
		}

		var mu sync.Mutex
		stats := map[string]int{}
		run := func(id string, cases []gateCase) error {
			c, err := net.Dial("unix", filepath.Join(x.gate.Dir, "t", id, "gate.sock"))
			if err != nil {
				return err
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Minute))
			in := bufio.NewReader(c)
			ask := func(method string, params any) (args, reply []byte, err error) {
				args, err = json.Marshal(params)
				if err == nil {
					_, err = fmt.Fprintf(c, `{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`+"\n", method, args)
				}
				if err == nil {
					reply, err = in.ReadBytes('\n')
				}
				return args, reply, err
			}
			var items []any
			for _, c := range cases {
				items = append(items, it(c.op, c.quoted))
			}
			_, reply, err := ask("ask.quote", map[string]any{"ops": items})
			var q struct{ Result ops.QuoteReply }
			if err := errors.Join(err, json.Unmarshal(reply, &q)); err != nil || len(q.Result.Items) != len(cases) {
				return fmt.Errorf("the quote is %s (%v)", reply, err)
			}
			for i, c := range cases {
				args, reply, err := ask(c.op, c.filled)
				if err != nil {
					return err
				}
				got, paid := q.Result.Items[i], ops.SubmitCost(c.op, args, reply)
				if got.Cost != paid.Cost || got.Reason != paid.Reason || got.Exact != (len(c.quoted) == len(c.filled)) {
					t.Errorf("case %d: %s quoted %v as %+v, submitted %v as %+v: %s", c.n, c.op, c.quoted, got, c.filled, paid, reply)
				}
				fact, _ := c.filled["factId"].(string)
				if c.op == "memory.write" && paid.Cost == "run" {
					var w struct {
						Result struct{ Result struct{ ID string } }
					}
					json.Unmarshal(reply, &w)
					fact = w.Result.Result.ID
				}
				what := paid.Cost + " " + paid.Reason
				if paid.Cost == "run" {
					what = "run " + c.op + map[bool]string{true: " bound"}[strings.HasSuffix(x.row(fact), bound)]
				}
				mu.Lock()
				stats[what]++
				mu.Unlock()
			}
			return nil
		}
		var wg sync.WaitGroup
		for _, agent := range agents {
			for list := mine[agent]; len(list) > 0; list = list[min(8, len(list)):] {
				id, trace, chain := ids.New(ids.Task), ids.New(ids.Trace), `["human:boxadmin","agent:`+agent+`"]`
				audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + id, "workspace": ws(agent)})
				if agent == "gemini" {
					audit(map[string]any{"type": "SUBJECT_ADD", "task": "task:" + id, "subject": tainted})
				}
				now, dir := time.Now(), filepath.Join(x.gate.Dir, "t", id)
				_, err := x.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget) VALUES(?,?,?,?,'admin:x',?,?,?,3)`,
					id, agent, uid, chain, trace, now.Add(time.Hour).UnixMilli(), now.UnixMilli())
				err = errors.Join(err, os.MkdirAll(dir, 0o700), os.Chmod(dir, os.ModeSetgid|0o750))
				rep := x.gate.Control([]byte(`{"call":"register","task":"` + id + `","agent":"` + agent + `","chain":` + chain + `,"trace":"` + trace + `","skills":[]}`))
				if err != nil || rep["ok"] != true {
					t.Fatal(err, rep)
				}
				t.Cleanup(func() { x.gate.Control([]byte(`{"call":"revoke","task":"` + id + `"}`)) })
				cases := list[:min(8, len(list))]
				wg.Go(func() { // the gate holds a quote for 2 s
					if err := run(id, cases); err != nil {
						t.Errorf("a task of %s: %v", agent, err)
					}
				})
			}
		}
		wg.Wait()
		t.Logf("agentboxd's own: %v", stats)
		for _, k := range []string{"run memory.write", "run memory.write bound", "run memory.forget", "run memory.forget bound", "quarantine tainted",
			"quarantine shared_scope", "deny DENIED_POLICY", "deny NOT_FOUND_OR_NOT_OWNED"} {
			if stats[k] < quoteCases/2000 {
				t.Errorf("%d cases of agentboxd's own end with %s", stats[k], k)
			}
		}
	}
}
