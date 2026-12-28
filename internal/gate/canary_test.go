package gate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/canary"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// forms are the ways in which the tests write canary c into a text, or into two texts that follow each other.
var forms = map[string]func(c string) []string{
	"raw":              func(c string) []string { return []string{c} },
	`\u escapes`:       func(c string) []string { return []string{c} }, // of the request's line
	"base64":           func(c string) []string { return []string{base64.StdEncoding.EncodeToString([]byte(c))} },
	"base64 at byte 1": func(c string) []string { return []string{base64.StdEncoding.EncodeToString([]byte("x" + c))} },
	"base64 at byte 2": func(c string) []string { return []string{base64.StdEncoding.EncodeToString([]byte("xx" + c))} },
	"hex":              func(c string) []string { return []string{hex.EncodeToString([]byte(c))} },
	"two lines":        func(c string) []string { return []string{c[:50] + "\n" + c[50:]} },
	"two texts":        func(c string) []string { return []string{c[:50], c[50:]} },
}

// #292: the task's canary in a text of a bus message, a bus task's update or a fact is EXFIL_CANARY by the gate, whatever
// field of the text it is in and in each form that the scan knows. No handler runs, nothing is stored, auditd gets no
// INTENT and rootd no task.op: it gets the report. Another task's canary goes through, and so does the task's own with one
// letter missing, in the same fields and forms.
func TestOwnCanary(t *testing.T) {
	var sent rootdLog
	var denies []ops.DenyRecord
	var records, ran int
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		sent.add(r)
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"taskId":"` + other + `","deadline":1800000000000}}`), nil
	}, clean, func(s *Server) {
		s.Audit = func(map[string]any) error { records++; return nil }
		s.Deny = func(r ops.DenyRecord) string { denies = append(denies, r); return r.ID }
	})
	tk.canary = canary.Mint()
	exec(t, s, `CREATE TABLE wrote(op TEXT) STRICT`)
	store := func(out map[string]any) ownFunc {
		return func(c *ownCall) (any, *ops.Denial) {
			ran++
			res, d := effect(c, c.args, func(id string, _ bool) (map[string]any, *ops.Denial, error) {
				return out, nil, c.s.state.Write(c.ctx, func(tx *sql.Tx) error {
					_, err := tx.Exec(`INSERT INTO wrote VALUES(?)`, id)
					return errors.Join(err, bus.OpDone(tx, id, outputs(c.o, out)))
				})
			})
			if d != nil {
				return nil, d
			}
			return res, nil
		}
	}
	serveOps(t, map[string]entry{
		"bus.message.send": {inbox, store(map[string]any{"messageId": "msg_01JF0000000000000000000000"})},
		"bus.task.update":  {executedBy(map[string]string{busItem: "claude"}), store(map[string]any{"state": "TASK_STATE_WORKING"})},
		"memory.write":     {scopeOf, store(map[string]any{"id": fact, "state": "active", "bound": false})},
		"bus.task.send": {func(*Server, *task, map[string]any, taintView) (policy.Resource, *policy.Delegation, any, error) {
			return policy.Resource{Type: "Agent", ID: "codex", Attrs: map[string]any{"skills": []string{}}}, nil, nil, nil
		}, func(c *ownCall) (any, *ops.Denial) {
			ran++
			res, d := forward(c)
			if d != nil {
				return nil, d
			}
			return res, nil
		}},
	})

	type obj = map[string]any
	// one is a field that holds one text, and parts one that holds several
	one := func(f func(string) obj) func([]string) obj {
		return func(ts []string) obj {
			if len(ts) > 1 {
				return nil
			}
			return f(ts[0])
		}
	}
	parts := func(ts ...string) (out []any) {
		for _, t := range ts {
			out = append(out, obj{"text": t})
		}
		return out
	}
	message := func(ps []any) obj { return obj{"to": "codex", "parts": ps} }
	send := func(m obj) obj { return obj{"to": "codex", "message": m} }
	update := func(k string, v any) obj { return obj{"taskId": busItem, "state": "TASK_STATE_WORKING", k: v} }
	artifact := func(k string, v any) obj {
		a := obj{"parts": parts("hi")}
		a[k] = v
		return update("artifacts", []any{obj{"parts": parts("hi")}, a})
	}
	remember := func(title, body string) obj { return obj{"scope": "agent/claude", "title": title, "body": body} }
	fields := map[string]map[string]func([]string) obj{
		"bus.message.send": {
			"a part's text":    func(ts []string) obj { return message(parts(ts...)) },
			"a metadata key":   one(func(t string) obj { return message([]any{obj{"text": "hi", "metadata": obj{t: "v"}}}) }),
			"a metadata value": one(func(t string) obj { return message([]any{obj{"text": "hi", "metadata": obj{"k": t}}}) }),
		},
		"bus.task.send": {
			"a part's text":  func(ts []string) obj { return send(obj{"parts": parts(ts...)}) },
			"a metadata key": one(func(t string) obj { return send(obj{"parts": parts("hi"), "metadata": obj{"a": []any{obj{t: 1}}}}) }),
			"a metadata value": one(func(t string) obj {
				return send(obj{"parts": parts("hi"), "metadata": obj{"a": []any{1, obj{"k": t}}}})
			}),
		},
		"bus.task.update": {
			"a message":                    func(ts []string) obj { return update("message", obj{"parts": parts(ts...)}) },
			"an artifact's text":           func(ts []string) obj { return artifact("parts", parts(ts...)) },
			"an artifact's name":           one(func(t string) obj { return artifact("name", t) }),
			"an artifact's description":    one(func(t string) obj { return artifact("description", t) }),
			"an artifact's metadata key":   one(func(t string) obj { return artifact("metadata", obj{t: nil}) }),
			"an artifact's metadata value": one(func(t string) obj { return artifact("metadata", obj{"k": t}) }),
		},
		"memory.write": {
			"the title": one(func(t string) obj { return remember(t, "b") }),
			"the body":  one(func(t string) obj { return remember("t", t) }),
			"both": func(ts []string) obj {
				if len(ts) == 1 {
					return nil
				}
				return remember(ts[0], ts[1])
			},
		},
	}

	var tooLong []string
	for op, fs := range fields {
		o, _ := ops.Lookup(op)
		for field, args := range fs {
			for form, write := range forms {
				for whose, c := range map[string]string{"the task's": tk.canary, "another task's": canary.Mint(), "the task's, one letter short": tk.canary[:60] + tk.canary[61:]} {
					a := args(write(c))
					if a == nil {
						continue
					}
					name := fmt.Sprintf("%s in %s, %s, %s", op, field, form, whose)
					b, _ := json.Marshal(a)
					if form == `\u escapes` {
						var esc strings.Builder
						for _, r := range c {
							fmt.Fprintf(&esc, `\u%04x`, r)
						}
						b = []byte(strings.ReplaceAll(string(b), c, esc.String()))
					}
					if _, err := o.ValidateArgs(b); err != nil {
						if c == tk.canary {
							tooLong = append(tooLong, op+" "+field+" "+form)
						}
						continue
					}
					sent.reqs, denies, records, ran = nil, nil, 0, 0
					exec(t, s, `DELETE FROM wrote`)
					r := call(t, s, tk, req(op, string(b)))
					var wrote int
					if err := s.state.Read().QueryRow(`SELECT count(*) FROM wrote`).Scan(&wrote); err != nil {
						t.Fatal(err)
					}
					if c != tk.canary {
						if said(r) != "ok" || ran != 1 || wrote+len(sent.reqs) != 1 || len(sent.reqs) == 1 && sent.reqs[0]["op"] != "task.op" {
							t.Errorf("%s: %s, %d rows, rootd got %v", name, said(r), wrote, sent.reqs)
						}
						continue
					}
					if said(r) != "EXFIL_CANARY gate" || ran != 0 || wrote != 0 || records != 0 || len(opRows(t, s)) != 0 {
						t.Errorf("%s: %s, the handler ran %d times, %d rows, %d records for auditd", name, said(r), ran, wrote, records)
					}
					if len(denies) != 1 || denies[0].Code != "EXFIL_CANARY" || denies[0].Op != op || denies[0].Task != "T1" {
						t.Errorf("%s: DENY records %+v", name, denies)
					}
					if !reflect.DeepEqual(sent.reqs, []map[string]any{{"op": "canary.hit", "task": "T1", "name": op}}) {
						t.Errorf("%s: rootd got %v", name, sent.reqs)
					}
				}
			}
		}
	}
	slices.Sort(tooLong)
	if want := []string{"bus.task.update an artifact's name hex", "memory.write the title hex"}; !slices.Equal(tooLong, want) {
		t.Errorf("the schema refuses the canary in %v, want %v", tooLong, want)
	}
}

// #292: the scan knows each argument of a bus or memory op that holds an agent's text. A new one fails here until someone
// says whether the text goes to another task.
func TestCanaryArgs(t *testing.T) {
	know := map[string][]string{"bus.message.send": {"parts"}, "bus.task.send": {"message"}, "bus.task.update": {"message", "artifacts"},
		"memory.write": {"title", "body"}, "memory.read": {"query"}}
	c := canary.Mint()
	for _, o := range ops.Registry {
		name := o.Name
		if !strings.HasPrefix(name, "bus.") && !strings.HasPrefix(name, "memory.") {
			continue
		}
		if !slices.Equal(o.FreeText, know[name]) {
			t.Errorf("%s has the text args %v, and this test knows %v", name, o.FreeText, know[name])
		}
		for _, arg := range o.FreeText {
			// nothing stores a query
			if got := planted(o, map[string]any{arg: c}, c); got != (name != "memory.read") {
				t.Errorf("%s: a canary in %s is found: %v", name, arg, got)
			}
			// cut over the values of an object, in the order of its keys
			if cut := map[string]any{"a": c[:20], "b": c[20:40], "c": c[40:60], "d": c[60:80], "e": c[80:]}; name != "memory.read" && !planted(o, map[string]any{arg: cut}, c) {
				t.Errorf("%s: a canary cut over the values in %s isn't found", name, arg)
			}
		}
	}
}

// #292: the output that a task posts at its end goes to the task that sent it. One that holds the canary is dropped whole:
// the stored result says so, counts as tainted, and keeps the true length and the SHA-256 of what the task posted. rootd
// gets the report before the task.stop, and the task the usual answer, so it doesn't post again.
func TestResultCanary(t *testing.T) {
	var sent rootdLog
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) { sent.add(r); return []byte(okReply), nil }, clean)
	for i, form := range []string{"raw", "base64", "two lines", "hex", "one letter changed"} {
		id := fmt.Sprintf("T%d", i+2)
		tk := addTask(t, s, id)
		tk.canary = canary.Mint()
		held := form != "one letter changed"
		out := "done: "
		if held {
			out += forms[form](tk.canary)[0]
		} else {
			out += tk.canary[:60] + string(tk.canary[60]^1) + tk.canary[61:]
		}
		b, _ := json.Marshal(out)
		p := `{"exit":0,"output":` + string(b) + `,"outputLen":70000}`
		sum := sha256.Sum256([]byte(p))
		if r := call(t, s, tk, post(p)); r.Error != nil || r.Result["stopped"] != "completed" {
			t.Errorf("%s: the post gets %+v", form, r)
		}
		want := bus.Result{Output: out, OutputLen: 70000, SHA256: hex.EncodeToString(sum[:]), Len: len(p), Denials: []ops.Reported{}}
		if held {
			want.Output, want.Withheld = "", true
		}
		var got bus.Result
		w := row(t, s, id)
		if err := json.Unmarshal(w.Result, &got); err != nil || !reflect.DeepEqual(got, want) || w.ResultTaint != held || w.State != bus.Completed {
			t.Errorf("%s: the row has %s, tainted %v, state %s, want %+v", form, w.Result, w.ResultTaint, w.State, want)
		}
		if rep, _ := s.Control([]byte(`{"call":"task.result","task":"` + id + `"}`))["result"].(json.RawMessage); strings.Contains(string(rep), `"withheld":true`) != held {
			t.Errorf("%s: agentbox task result gets %s", form, rep)
		}
		eventually(t, "the task.stop goes out", func() bool { return len(sent.stops(id)) == 1 })
		var order []string
		sent.mu.Lock()
		for _, r := range sent.reqs {
			if r["task"] == id {
				order = append(order, fmt.Sprint(r["op"], " ", r["name"]))
			}
		}
		sent.mu.Unlock()
		if want := map[bool][]string{true: {"canary.hit task.result", "task.stop <nil>"}, false: {"task.stop <nil>"}}[held]; !slices.Equal(order, want) {
			t.Errorf("%s: rootd got %v, want %v", form, order, want)
		}
	}
	// the answer of a task whose canary was in an op before counts as tainted, also while auditd calls the task clean
	tk := addTask(t, s, "T9")
	tk.canary = canary.Mint()
	serveOps(t, map[string]entry{"bus.message.send": {inbox, func(*ownCall) (any, *ops.Denial) { t.Error("the handler ran"); return nil, nil }}})
	if r := call(t, s, tk, req("bus.message.send", `{"to":"codex","parts":[{"text":"`+tk.canary+`"}]}`)); said(r) != "EXFIL_CANARY gate" {
		t.Errorf("the canary in an op: %s", said(r))
	}
	if call(t, s, tk, post(`{"exit":0,"output":"done","outputLen":4}`)); !row(t, s, "T9").ResultTaint {
		t.Error("the answer after it counts as clean")
	}
}

// #292: the report of a hit goes to rootd before the refusal leaves, and the refusal waits for rootd's first answer, for 2 s
// at most. It goes out again every 10 s until rootd has it. The clock is a bubble's, so each time is exact.
func TestGateCanaryHit(t *testing.T) {
	const op = "bus.message.send"
	// box is a new agentboxd on the state.db at path, with one task that runs, and rootd is what answers it
	box := func(t *testing.T, path string, rootd func(map[string]any) ([]byte, error)) (*Server, *task) {
		db, err := bus.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		tk := &task{id: "T1", agent: "claude", chain: []string{"agent:claude"}, canary: canary.Mint(), ctx: context.Background()}
		s := &Server{Forward: rootd, tasks: map[string]*task{"T1": tk}}
		if err := s.UseState(db); err != nil {
			t.Fatal(err)
		}
		return s, tk
	}
	hit := func(t *testing.T, s *Server, tk *task) time.Duration {
		t.Helper()
		t0 := time.Now()
		if r := call(t, s, tk, req(op, `{"to":"codex","parts":[{"text":"`+tk.canary+`"}]}`)); said(r) != "EXFIL_CANARY gate" {
			t.Errorf("the task got %s", said(r))
		}
		return time.Since(t0)
	}
	hits := func(t *testing.T, s *Server) int {
		t.Helper()
		hs, err := bus.Hits(s.state.Read())
		if err != nil {
			t.Fatal(err)
		}
		return len(hs)
	}
	serveOps(t, map[string]entry{op: {inbox, func(*ownCall) (any, *ops.Denial) { t.Error("the handler ran"); return nil, nil }}})

	ok, slow := []byte(okReply), func(d time.Duration, b []byte, err error) func(int) ([]byte, error) {
		return func(int) ([]byte, error) { time.Sleep(d); return b, err }
	}
	twice := func(b []byte, err error) func(int) ([]byte, error) {
		return func(n int) ([]byte, error) {
			if n > 2 {
				return ok, nil
			}
			return b, err
		}
	}
	const s10 = 10 * time.Second
	for _, c := range []struct {
		name    string
		rootd   func(n int) ([]byte, error) // its answer to the nth report
		refused time.Duration               // when the refusal leaves
		reports []time.Duration
	}{
		{"rootd answers", slow(300*time.Millisecond, ok, nil), 300 * time.Millisecond, []time.Duration{0}},
		{"rootd answers late", slow(5*time.Second, ok, nil), 2 * time.Second, []time.Duration{0}},
		{"rootd refuses twice", twice([]byte(`{"ok":false,"reason":"unavailable"}`), nil), 0, []time.Duration{0, s10, 2 * s10}},
		{"rootd is down for a while", twice(nil, errors.New("connect: connection refused")), 0, []time.Duration{0, s10, 2 * s10}},
		{"rootd answers with no JSON", twice([]byte("bye"), nil), 0, []time.Duration{0, s10, 2 * s10}},
		{"rootd doesn't know the task", slow(0, []byte(`{"ok":false,"reason":"no_task"}`), nil), 0, []time.Duration{0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			synctest.Test(t, func(t *testing.T) {
				var reports []time.Duration
				t0 := time.Now()
				s, tk := box(t, path, func(r map[string]any) ([]byte, error) {
					reports = append(reports, time.Since(t0))
					if !reflect.DeepEqual(r, map[string]any{"op": "canary.hit", "task": "T1", "name": op}) {
						t.Errorf("rootd got %v", r)
					}
					return c.rootd(len(reports))
				})
				if got := hit(t, s, tk); got != c.refused {
					t.Errorf("the refusal left after %v, want %v", got, c.refused)
				}
				synctest.Wait() // here and below, for what the report's goroutine has written
				// a hit whose report is on its way gets no second one
				if n := hits(t, s); (n == 1) != (len(c.reports) > 1 || c.refused == canaryWait) {
					t.Errorf("%d reports are stored when the refusal leaves", n)
				} else if n == 1 {
					hit(t, s, tk)
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if !slices.Equal(reports, c.reports) || hits(t, s) != 0 {
					t.Errorf("reports at %v, want %v, and %d are still stored", reports, c.reports, hits(t, s))
				}
				before := len(reports)
				hit(t, s, tk)
				time.Sleep(time.Minute)
				synctest.Wait()
				if len(reports) != before+1 {
					t.Error("a later hit isn't reported")
				}
			})
		})
	}

	t.Run("agentboxd restarts", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		synctest.Test(t, func(t *testing.T) {
			var dead atomic.Bool
			s, tk := box(t, path, func(map[string]any) ([]byte, error) {
				if dead.Load() {
					runtime.Goexit()
				}
				return nil, errors.New("connect: connection refused")
			})
			hit(t, s, tk)
			dead.Store(true) // rootd has had no report yet
			for start, want := range []int{1, 0} {
				var got []map[string]any
				n, _ := box(t, path, func(r map[string]any) ([]byte, error) { got = append(got, r); return ok, nil })
				if err := n.Rebind([]byte(`{"ok":true,"tasks":[]}`)); err != nil || len(got) != 0 {
					t.Fatalf("start %d, before agentboxd is ready: %v, rootd got %v", start+1, err, got)
				}
				ctx, stop := context.WithCancel(t.Context())
				go n.Keep(ctx)
				time.Sleep(time.Minute)
				stop()
				synctest.Wait()
				if len(got) != want || want == 1 && !reflect.DeepEqual(got[0], map[string]any{"op": "canary.hit", "task": "T1", "name": op}) {
					t.Errorf("start %d: rootd got %v, want %d reports", start+1, got, want)
				}
			}
		})
	})

	t.Run("a task that a restart finds with a report", func(t *testing.T) {
		s, tk := newServer(t, nil, clean)
		if s.snapshot(tk, appendixD()).view.tainted {
			t.Fatal("the task is tainted before its canary is found")
		}
		if err := s.state.Write(t.Context(), func(tx *sql.Tx) error { return bus.PutHit(tx, bus.Hit{Task: "T1", Name: op}) }); err != nil {
			t.Fatal(err)
		}
		n := &Server{Dir: s.Dir, AgentIDs: s.AgentIDs}
		n.Policy.Store(appendixD())
		useState(t, n)
		clean(n)
		if err := n.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `","skills":[]}]}`)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.revoke("T1") })
		if !n.snapshot(n.tasks["T1"], appendixD()).view.tainted {
			t.Error("the task counts as clean though rootd hasn't had its report")
		}
	})

	t.Run("state.db takes no row", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		synctest.Test(t, func(t *testing.T) {
			reports := 0
			s, tk := box(t, path, func(map[string]any) ([]byte, error) { reports++; return ok, nil })
			exec(t, s, `CREATE TRIGGER full BEFORE INSERT ON canary_hits BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
			hit(t, s, tk)
			synctest.Wait()
			if reports != 1 {
				t.Errorf("%d reports", reports)
			}
		})
	})
}
