package gate

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/memory"
)

// awayAtResults has auditd take no RESULT.
func awayAtResults(rec map[string]any, send func() error) error {
	if rec["type"] == "RESULT" {
		return audit.ErrNotSent
	}
	return send()
}

// #1048: a RESULT that goes out late says the same as one sent at once: the outputs of an op that wrote, and the code of the denial
// of one that didn't. Late is once auditd answers again, also after a start of agentboxd in between.
func TestLateResult(t *testing.T) {
	for name, c := range map[string]struct {
		op      string
		before  func(t *testing.T, r *memRig, tk *task) (args map[string]any) // nil: those of a fact of claude's own
		between func(t *testing.T, r *memRig, tk *task)                       // the INTENT's ACK and the write
		want    string                                                        // the task's reply
		says    map[string]any                                                // the RESULT
	}{
		"a fact": {
			op:   "memory.write",
			want: "ok",
			says: map[string]any{"status": "executed", "outputs": map[string]any{"id": "the fact", "state": "active", "bound": false}},
		},
		"a fact that waits for a person": {
			op: "memory.write",
			before: func(*testing.T, *memRig, *task) map[string]any {
				return map[string]any{"scope": "project/app", "title": "t", "body": "b"}
			},
			want: quarantinedReply,
			says: map[string]any{"status": "executed", "outputs": map[string]any{"id": "the fact", "state": "quarantined", "bound": false}},
		},
		"a forget": {
			op: "memory.forget",
			before: func(t *testing.T, r *memRig, tk *task) map[string]any {
				r.write(t, tk, "agent/claude", "t", "b")
				return map[string]any{"factId": r.newest(t).ID}
			},
			want: "ok",
			says: map[string]any{"status": "executed"},
		},
		"another task takes the last place": {
			op: "memory.write",
			before: func(t *testing.T, r *memRig, _ *task) map[string]any {
				if err := os.WriteFile(r.s.Budgets, []byte("memory.agent_max_rows = 1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return nil
			},
			between: func(t *testing.T, r *memRig, _ *task) { r.put(t, claudes) },
			want:    "CAP_REACHED{memory_rows} gate",
			says:    map[string]any{"status": "failed", "errorCode": "CAP_REACHED"},
		},
		"the task ends": {
			op:      "memory.write",
			between: func(_ *testing.T, _ *memRig, tk *task) { tk.cancel() },
			want:    "TASK_ENDED gate",
			says:    map[string]any{"status": "failed", "errorCode": "TASK_ENDED"},
		},
	} {
		for _, when := range []string{"at once", "late", "after a restart"} {
			t.Run(name+", "+when, func(t *testing.T) {
				r := newMemRig(t)
				tk := r.task(t, "claude")
				var args map[string]any
				if c.before != nil {
					args = c.before(t, r, tk)
				}
				if args == nil {
					args = map[string]any{"scope": "agent/claude", "title": "t", "body": "b"}
				}
				before := len(r.l.chain(t, "RESULT"))
				r.l.set(func(rec map[string]any, send func() error) error {
					if when != "at once" && rec["type"] == "RESULT" {
						return audit.ErrNotSent
					}
					err := send()
					if rec["type"] == "INTENT" && c.between != nil {
						c.between(t, r, tk)
					}
					return err
				})
				if rep := r.do(t, tk, c.op, args); said(rep) != c.want {
					t.Fatalf("the task got %s, want %s", said(rep), c.want)
				}
				r.l.set(nil)
				if now, rows := len(r.l.chain(t, "RESULT"))-before, opRows(t, r.s); when == "at once" && (now != 1 || len(rows) != 0) || when != "at once" && (now != 0 || len(rows) != 1) {
					t.Fatalf("with auditd away %d RESULTs, and the rows %v", now, rows)
				}
				if when == "after a restart" {
					r.start(t)
					if err := r.s.restartedOps(); err != nil {
						t.Fatal(err)
					}
				}
				r.s.sendResults()
				res := r.l.chain(t, "RESULT")[before:]
				if len(res) != 1 || len(opRows(t, r.s)) != 0 {
					t.Fatalf("the RESULTs %v, and the rows %v stay", res, opRows(t, r.s))
				}
				says := res[0]
				if says["name"] != c.op {
					t.Errorf("a RESULT of %v", says["name"])
				}
				delete(says, "opId")
				delete(says, "name")
				if out, _ := says["outputs"].(map[string]any); out != nil && out["id"] == r.newest(t).ID {
					out["id"] = "the fact"
				}
				if !reflect.DeepEqual(says, c.says) {
					t.Errorf("the RESULT says %v, want %v", says, c.says)
				}
			})
		}
	}
}

// #1048, #961: agentboxd stops between a bound fact and its row in state.db, and can't read memory.db when it starts. Before it can, the
// epoch ends, so the fact is in quarantine by then. The RESULT still says what the task got.
func TestLateBoundResult(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	r.taint(t, ws)
	r.l.set(awayAtResults)
	rep := r.write(t, tk, "agent/claude", "t", "b")
	r.l.set(nil)
	f := r.newest(t)
	if said(rep) != "ok" || !f.Bound() {
		t.Fatalf("the write: %s, the fact %+v", said(rep), f)
	}
	exec(t, r.s, `UPDATE own_ops SET done = 0, more = NULL`)
	r.start(t)
	of := r.s.FactOf
	r.s.FactOf = func(string) (*memory.Fact, error) { return nil, errors.New("the disk is slow") }
	if err := errors.Join(r.s.restartedOps(), r.s.memory.End(ws, f.BoundEpoch+1, time.Now())); err != nil || r.newest(t).State != memory.Quarantined {
		t.Fatal(err, r.newest(t))
	}
	r.s.FactOf = of
	r.s.sendResults()
	if out, code := r.l.says(t, f.Meta.OpID); !reflect.DeepEqual(out, rep.Result["result"]) || code != nil {
		t.Errorf("the RESULT says %v %v, and the task got %v", out, code, rep.Result["result"])
	}
}

// #1048: the same for the writes of the bus, which say so in the transaction of the write.
func TestLateBusResult(t *testing.T) {
	b := newBusRig(t)
	a := b.human("claude")
	x := b.child(a, "codex", "")
	b.l.set(awayAtResults)
	_, id := b.say(a, "codex", "hi", "")
	if r := b.update(x, x.id, "INPUT_REQUIRED", message("which one?")); said(r) != "ok" || id == "" {
		t.Fatalf("the update: %s, the message %q", said(r), id)
	}
	b.l.set(nil)
	if rs := b.l.chain(t, "RESULT"); len(rs) != 0 || len(opRows(t, b.s)) != 2 {
		t.Fatalf("with auditd away the RESULTs %v, and the rows %v", rs, opRows(t, b.s))
	}
	b.s.sendResults()
	says := map[string]string{}
	for _, r := range b.l.chain(t, "RESULT") {
		says[r["name"].(string)] = fmt.Sprint(r["status"], " ", r["outputs"])
	}
	if want := map[string]string{"bus.message.send": "executed map[messageId:" + id + "]", "bus.task.update": "executed map[state:TASK_STATE_INPUT_REQUIRED]"}; !reflect.DeepEqual(says, want) {
		t.Errorf("the late RESULTs say %v, want %v", says, want)
	}
}

// #1048: auditd writes the INTENT of a memory.write to the log, and can't enter it in taint.db. The fact goes into quarantine, as with
// any INTENT that has no ACK, and nobody can send its RESULT. The next record says that the INTENT was never confirmed.
func TestMemoryUnconfirmed(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	db, err := sql.Open("sqlite", filepath.Join(r.l.dir, "taint.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	do := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	do(`CREATE TRIGGER full BEFORE INSERT ON ops BEGIN SELECT RAISE(ABORT, 'no room'); END`)
	rep := r.write(t, tk, "agent/claude", "t", "b")
	do(`DROP TRIGGER full`)
	if f := r.newest(t); said(rep) != quarantinedReply || f.State != memory.Quarantined || len(opRows(t, r.s)) != 0 {
		t.Errorf("the write: %s, the fact %+v, and the rows %v", said(rep), f, opRows(t, r.s))
	}
	if rep := r.write(t, tk, "agent/claude", "next", "b"); said(rep) != "ok" {
		t.Fatalf("the next write: %s", said(rep))
	}
	var got []string
	intent := uint64(0)
	if _, err := audit.WalkDir(r.l.dir, func(_ uint64, rec audit.Record, _ string) {
		switch rec.Type {
		case "INTENT":
			intent = rec.Seq
			got = append(got, "INTENT")
		case "RESULT":
			got = append(got, "RESULT")
		case audit.TypeUnconfirmed:
			got = append(got, map[bool]string{true: "it was never confirmed", false: "another one"}[string(rec.Body) == fmt.Sprintf(`{"seq":%d}`, intent)])
		}
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"INTENT", "it was never confirmed", "INTENT", "RESULT"}; !slices.Equal(got, want) {
		t.Errorf("the log has %q, want %q", got, want)
	}
}
