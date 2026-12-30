package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/task"
)

// cancelRig is busRig's rootd with agentboxd's own gate at the other end of each socket between them, and one auditd for
// both. A person starts a task as `agentbox task new` does, and a task speaks on its own gate.sock.
type cancelRig struct {
	*busRig
	agentboxd *gate.Server
	state     *bus.DB
	boot      func() error // starts agentboxd, on the state.db that the last one left
	deaf      bool         // agentboxd doesn't answer rootd

	xmu    sync.Mutex
	saw    []string                     // what happened to the tasks, in this order
	hands  map[string]func(task string) // a test's hand at a step, which the first task that comes there meets
	starts string                       // the task whose start rootd has
}

func newCancelRig(t *testing.T) *cancelRig {
	t.Helper()
	b := newBusRig(t)
	dir, err := os.MkdirTemp("/tmp", "cancel") // the path of a socket has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	x := &cancelRig{busRig: b, hands: map[string]func(string){}}
	var amu sync.Mutex
	over := false
	t.Cleanup(func() { amu.Lock(); over = true; amu.Unlock() })
	send := func(rec map[string]any) audit.Reply {
		amu.Lock()
		defer amu.Unlock()
		if over {
			return audit.Reply{Code: audit.CodeUnavailable, Detail: "the test has ended"}
		}
		l, _ := json.Marshal(rec)
		return b.a.Handle("agentboxd", uint32(os.Getuid()), 1, l)
	}
	x.boot = func() error {
		x.agentboxd = &gate.Server{Dir: dir, CLIs: []string{"claude"}, Budgets: b.s.cfg.Budgets,
			Audit: func(rec map[string]any) error {
				if rep := send(rec); !rep.OK {
					return &audit.NACK{Code: rep.Code}
				}
				return nil
			},
			TaintGet: func(holder string) ([]byte, error) {
				return json.Marshal(send(map[string]any{"type": "taint.get", "holder": holder}))
			},
			BudgetLeft: func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":1234}`), nil },
			// a task's socket takes the uid of its agent alone, and here every agent is this process
			AgentIDs: func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil },
			Forward:  x.forward}
		x.agentboxd.Policy.Store(mustLoad(t, ""))
		db, err := bus.Open(filepath.Join(dir, "state.db"))
		if err != nil {
			return err
		}
		t.Cleanup(func() { db.Close() })
		x.state = db
		return x.agentboxd.UseState(db)
	}
	if err := x.boot(); err != nil {
		t.Fatal(err)
	}
	c := &b.s.tasks.cfg
	c.Svc = x.svcCall
	c.Space = func() (size, free uint64, err error) { // before rootd's registry row
		x.xmu.Lock()
		id := x.starts
		x.xmu.Unlock()
		x.at("space", id)
		return 100, 100, nil
	}
	c.MakeDir = func(path, _ string, _ uint32) error { // after it, and before the register
		id := filepath.Base(path)
		if path != task.SockDir("gate", id) {
			return nil
		}
		x.at("dir", id)
		dir := filepath.Dir(x.sock(id))
		return errors.Join(os.MkdirAll(dir, 0o700), os.Chown(dir, -1, os.Getgid()), os.Chmod(dir, os.ModeSetgid|0o750))
	}
	c.Launch = func(argv []string) error { // systemd-run returns once the container is up
		for _, a := range argv {
			if id, ok := strings.CutPrefix(a, "--unit=agentbox-task-"); ok {
				id = strings.TrimSuffix(id, ".service")
				x.at("launch", id)
				x.note("launch " + id)
			}
		}
		return nil
	}
	c.RunAs = func(_ uint32, _ []string, argv ...string) error {
		if slices.Contains(argv, "rm") {
			x.note("podman rm " + strings.TrimPrefix(argv[len(argv)-1], "task-"))
		}
		return nil
	}
	return x
}

// sock is the gate socket of a task.
func (x *cancelRig) sock(id string) string {
	return filepath.Join(x.agentboxd.Dir, "t", id, "gate.sock")
}

func (x *cancelRig) note(what string) {
	x.xmu.Lock()
	defer x.xmu.Unlock()
	x.saw = append(x.saw, what)
}

// log is what happened to the task id.
func (x *cancelRig) log(id string) (out []string) {
	x.xmu.Lock()
	defer x.xmu.Unlock()
	for _, l := range x.saw {
		if strings.Contains(l, id) {
			out = append(out, strings.ReplaceAll(l, id, "T"))
		}
	}
	return out
}

// on has f run at step, for the first task that comes there.
func (x *cancelRig) on(step string, f func(task string)) {
	x.xmu.Lock()
	defer x.xmu.Unlock()
	x.hands[step] = f
}

func (x *cancelRig) at(step, id string) {
	x.xmu.Lock()
	f := x.hands[step]
	delete(x.hands, step)
	x.xmu.Unlock()
	if f != nil {
		f(id)
	}
}

// until waits for what to happen to the task id.
func (x *cancelRig) until(t *testing.T, id, what string) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !slices.Contains(x.log(id), what); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Errorf("never %q: %q", what, x.log(id))
			return
		}
	}
}

// forward is rootd.sock, which notes each start and stop with rootd's answer.
func (x *cancelRig) forward(req map[string]any) ([]byte, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	id, call := str(req, "task"), ""
	switch req["op"] {
	case "task.start":
		call = "start " + id
		x.xmu.Lock()
		x.starts = id
		x.xmu.Unlock()
	case "task.stop":
		call = "stop " + id + " " + str(req, "reason")
		x.note(call)
		x.at("stop", id)
	default: // AgentIDs gives each agent the uid of this process, so the number in the answer to a send has to fit that
		return regexp.MustCompile(`"n":\d+`).ReplaceAll(x.gate(line), fmt.Appendf(nil, `"n":%d`, os.Getuid()-accounts.UIDBase)), nil
	}
	out := x.gate(line)
	var rep map[string]any
	json.Unmarshal(out, &rep)
	answer := "ok"
	if rep["ok"] != true {
		answer = str(rep, "reason")
	}
	if req["op"] == "task.start" && answer == "ok" {
		x.at("started", id)
	}
	x.note(call + ": " + answer)
	return out, nil
}

// svcCall is agentboxd's svc-gate.sock, through JSON both ways, and an ok from each other service.
func (x *cancelRig) svcCall(svc string, req map[string]any) (map[string]any, error) {
	if req["call"] == "revoke" {
		x.at("revoke "+svc, str(req, "task"))
	}
	if svc != "gate" {
		return map[string]any{"ok": true}, nil
	}
	if x.deaf {
		return nil, errors.New("connection reset by peer")
	}
	line, _ := json.Marshal(req)
	out, err := json.Marshal(x.agentboxd.Control(line))
	var rep map[string]any
	if err == nil {
		err = json.Unmarshal(out, &rep)
	}
	if req["call"] == "register" {
		answer := "ok"
		if rep["ok"] != true {
			answer = str(rep, "error")
		}
		x.note("register " + str(req, "task") + ": " + answer)
	}
	return rep, err
}

// call is one request of the task id on its own socket: its result, or its denial as code{what} by, with the denial's id.
func (x *cancelRig) call(t *testing.T, id, method string, args map[string]any) (result map[string]any, refused, ask string) {
	t.Helper()
	c, err := net.Dial("unix", x.sock(id))
	if err != nil {
		t.Errorf("%s of %s: %v", method, id, err)
		return nil, "no socket", ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	params, _ := json.Marshal(args)
	fmt.Fprintf(c, `{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`+"\n", method, params)
	var rep struct {
		Result map[string]any
		Error  struct {
			Message string
			Data    json.RawMessage
		}
	}
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		t.Errorf("%s of %s: %v", method, id, err)
		return nil, "no reply", ""
	}
	if rep.Result != nil {
		if r, own := rep.Result["result"].(map[string]any); own {
			return r, "", ""
		}
		return rep.Result, "", ""
	}
	d, _, ok := ops.CheckDenial(method, params, ops.Sent{}, rep.Error.Data)
	if !ok {
		t.Errorf("%s of %s: no denial that a task takes: %s %s", method, id, rep.Error.Message, rep.Error.Data)
	}
	return nil, fmt.Sprintf("%s{%s} %s", d.Code, d.What, d.By), d.ID
}

// person is `agentbox task new` for agent: its task, which runs.
func (x *cancelRig) person(t *testing.T, agent string, asks int) string {
	t.Helper()
	rep := x.s.admin(request{Op: "task.new", Agent: agent, CLI: "claude", Prompt: "do it", Asks: &asks}, peer{uid: uint32(os.Getuid())})
	if rep["ok"] != true {
		t.Fatalf("task new: %v", rep)
	}
	return str(rep, "task")
}

// sent is a bus.task.send of the task id: its child, which may not have started yet.
func (x *cancelRig) sent(t *testing.T, id string, args map[string]any) string {
	t.Helper()
	out, refused, _ := x.call(t, id, "bus.task.send", args)
	if refused != "" || str(out, "taskId") == "" {
		t.Fatalf("a send to %v: %v %s", args["to"], out, refused)
	}
	return str(out, "taskId")
}

// runs is sent, and the child runs.
func (x *cancelRig) runs(t *testing.T, id string, args map[string]any) string {
	t.Helper()
	child := x.sent(t, id, args)
	if x.until(t, child, "start T: ok"); t.Failed() {
		t.FailNow()
	}
	return child
}

// ended is a task's end in agentboxd's row and, after a slash, in rootd's registry.
func (x *cancelRig) ended(id string) string {
	row, err := bus.Head(x.state.Read(), id)
	if err != nil {
		return err.Error()
	}
	why := "live"
	x.s.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=? AND ended_at IS NOT NULL`, id).Scan(&why)
	return strings.TrimSpace(row.State+" "+row.Reason) + "/" + why
}

// #957 (C-G8.4): a chain of five agents on the real gate and rootd, and each word that BUS_REFUSED has for what a task may
// not do there, by the one that says it. Each row is beside the same call with one fact changed, which works.
func TestBusRefusals(t *testing.T) {
	x := newCancelRig(t)
	for _, a := range []string{"third", "fourth", "fifth"} {
		x.agent(t, a)
	}
	line := []string{x.person(t, "claude", 0)}
	for _, a := range []string{"codex", "third", "fourth", "fifth"} { // the fourth task sends, too
		line = append(line, x.runs(t, line[len(line)-1], to(a)))
	}
	if m := x.members(line[4]); len(m) != 6 {
		t.Fatalf("the deepest chain is %q, want a person and five agents", m)
	}
	var kid string
	for range 4 { // four more children, the fifth is the last that one task may have
		kid = x.runs(t, line[0], to("codex"))
	}
	cancel := map[string]any{"taskId": kid}
	for _, c := range []struct {
		what, task, op string
		args           map[string]any
		want           string
	}{
		{"the fifth agent sends", line[4], "bus.task.send", to("codex"), "BUS_REFUSED{hop} cedar"},
		{"a sixth child", line[0], "bus.task.send", to("codex"), "BUS_REFUSED{children} floor"},
		{"a send to an agent of the chain", line[1], "bus.task.send", to("claude"), "BUS_REFUSED{cycle} floor"},
		{"a send to one outside it", line[1], "bus.task.send", to("fifth"), ""},
		{"a cancel of an open child", line[0], "bus.task.cancel", cancel, ""},
		{"a cancel of one that has ended", line[0], "bus.task.cancel", cancel, "BUS_REFUSED{not_cancelable} gate"},
	} {
		before := x.left()
		out, got, _ := x.call(t, c.task, c.op, c.args)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
		if child := str(out, "taskId"); child != "" {
			x.until(t, child, "start T: ok") // it starts after the answer, and needs the rig until then
		}
		if after := x.left(); (after != before) != (c.want == "" && c.op == "bus.task.send") {
			t.Errorf("%s: rootd had %+v, and now %+v", c.what, before, after)
		}
	}
	x.until(t, kid, "stop T canceled: ok")
	if got := x.ended(kid); got != "canceled/canceled" {
		t.Errorf("the canceled child ended %s", got)
	}
}

// #957: a cancel that comes while rootd starts the task leaves nothing of it. rootd lists no such task, the gate has no
// socket for it, and each launch has a podman rm after it. Before rootd's registry row the stop finds no task, which ends
// the tries, and it ends the task's delegation: the start gets no row then, and comes to no later step (#1031).
func TestCancelDuringStart(t *testing.T) {
	for _, c := range []struct {
		step     string
		stop     string // rootd's answer to the cancel's stop
		register string // and the gate's to the start's register, if it comes to that
		start    string // and rootd's to the start
		launched bool
	}{
		{"space", "no_task", "", "no_delegation", false},
		{"dir", "ok", "the task has ended (canceled)", "launch_failed", false},
		{"launch", "ok", "ok", "ok", true},
		{"started", "ok", "ok", "ok", true},
	} {
		t.Run(c.step, func(t *testing.T) {
			x := newCancelRig(t)
			p := x.person(t, "claude", 0)
			x.on(c.step, func(id string) {
				out, refused, _ := x.call(t, p, "bus.task.cancel", map[string]any{"taskId": id})
				if refused != "" || out["state"] != "TASK_STATE_CANCELED" {
					t.Errorf("the cancel: %v %s", out, refused)
				}
				if c.step == "space" {
					x.until(t, id, "stop T canceled: no_task")
				} else { // its stop is on the way, and has to wait for the start
					x.until(t, id, "stop T canceled")
				}
			})
			id := x.sent(t, p, to("codex"))
			x.until(t, id, "stop T canceled: "+c.stop)
			if c.register != "" {
				x.until(t, id, "register T: "+c.register)
			}
			x.until(t, id, "start T: "+c.start)
			saw := x.log(id)
			if c.register == "" {
				if want := []string{"stop T canceled", "stop T canceled: " + c.stop, "start T: " + c.start}; !slices.Equal(saw, want) {
					t.Errorf("a start without a delegation: %q, want %q", saw, want)
				}
			} else if up, rm := slices.Index(saw, "launch T"), slices.Index(saw, "podman rm T"); (up >= 0) != c.launched || rm < up || rm < 0 {
				t.Errorf("launched %v, and a podman rm after it: %q", c.launched, saw)
			}
			live, err := x.s.tasks.live()
			if err != nil || slices.ContainsFunc(live, func(r liveRow) bool { return r.Task == id }) {
				t.Errorf("rootd still lists the task (%v): %q", err, saw)
			}
			if _, err := os.Lstat(x.sock(id)); !errors.Is(err, fs.ErrNotExist) || x.agentboxd.Live(id) {
				t.Errorf("the gate still has a socket for the task (%v): %q", err, saw)
			}
			// without a row in rootd's registry it reads as live there, and rootd lists no such task
			if got := x.ended(id); !strings.HasPrefix(got, "canceled/") || (got == "canceled/live") != (c.register == "") {
				t.Errorf("the task ended %s", got)
			}
			if got := x.ended(p); got != "working/live" {
				t.Errorf("the task that sent it is %s", got)
			}
		})
	}
}

// #957: a post after the cancel changes nothing, neither the canceled task's own nor that of the task below it, which comes
// first here. rootd hears only of the cancel, so it ends both for what they were ended for, and denies the asks of both: a
// task that completed would have kept its own.
func TestPostAfterCancel(t *testing.T) {
	x := newCancelRig(t)
	if _, err := x.s.db.Exec(`INSERT INTO remotes VALUES('mirror','app','codex','https://github.com/acme/app','R_1','private',1)`); err != nil {
		t.Fatal(err)
	}
	p := x.person(t, "claude", 2)
	mid := x.runs(t, p, to("codex", "asks", 2))
	low := x.runs(t, mid, to("codex", "asks", 1))
	asks := map[string]string{}
	for i, id := range []string{mid, low} {
		_, refused, ask := x.call(t, id, "gh.pr.comment", map[string]any{"remote": "mirror", "number": i + 1, "body": "hello"})
		if state, _ := x.busRig.gitRig.state(ask); state != "pending" {
			t.Fatalf("no open ask: %s, %q", refused, state)
		}
		asks[id] = ask
	}
	held, release := make(chan struct{}), make(chan struct{})
	x.on("stop", func(string) { close(held); <-release })
	if out, refused, _ := x.call(t, p, "bus.task.cancel", map[string]any{"taskId": mid}); refused != "" {
		t.Fatalf("the cancel: %v %s", out, refused)
	}
	<-held
	for _, id := range []string{low, mid} {
		if out, refused, _ := x.call(t, id, "task.result", map[string]any{"exit": 0, "output": "done", "outputLen": 4}); out == nil {
			t.Errorf("the post: %s", refused)
		}
	}
	close(release)
	x.until(t, mid, "stop T canceled: ok")
	for id, want := range map[string]string{mid: "canceled/canceled", low: "canceled parent_stopped/parent_stopped"} {
		if got := x.ended(id); got != want {
			t.Errorf("it ended %s, want %s", got, want)
		}
		if row, err := bus.Get(x.state.Read(), id); err != nil || row.Result != nil {
			t.Errorf("%s: its row has the result %s (%v)", want, row.Result, err)
		}
		if state, reason := x.busRig.gitRig.state(asks[id]); state != "denied" || reason != "TASK_ENDED" {
			t.Errorf("%s: its ask is %s %s", want, state, reason)
		}
	}
	if saw := x.log(low); slices.ContainsFunc(saw, func(l string) bool { return strings.HasPrefix(l, "stop") }) {
		t.Errorf("agentboxd had the task below stopped: %q", saw)
	}
	if saw := x.log(mid); slices.ContainsFunc(saw, func(l string) bool { return strings.HasPrefix(l, "stop T completed") }) {
		t.Errorf("agentboxd had the canceled task stopped as completed: %q", saw)
	}
}

// #1098: agentboxd dies while rootd stops a task: after it answered rootd's revoke and before it stored the end, or before it
// answered. The next one asks for the live tasks while rootd still waits for another service, so this task is among them. It
// ends in agentboxd's row too, with rootd's reason, and gets no socket. A task beside it goes on and gets its own.
func TestStopDuringRestart(t *testing.T) {
	for _, c := range []struct{ reason, row string }{
		{"canceled", "canceled"}, {"timeout", "failed timeout"}, {"completed", "completed"},
	} {
		for _, answered := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, answered %v", c.reason, answered), func(t *testing.T) {
				x := newCancelRig(t)
				beside, id := x.person(t, "claude", 0), x.person(t, "codex", 0)
				x.deaf = !answered
				dead, second, during := make(chan struct{}), make(chan reply, 1), "no restart"
				x.on("revoke gate", func(string) { // the one write connection is taken, so agentboxd stores nothing from here on
					held := make(chan struct{})
					go x.state.Write(context.Background(), func(*sql.Tx) error { close(held); <-dead; return errors.New("agentboxd is dead") })
					<-held
				})
				x.on("revoke proxy", func(string) {
					go func() { second <- x.s.tasks.stop(id, "failed") }() // it waits for this one, and its reason counts for nothing
					time.Sleep(20 * time.Millisecond)
					x.state.Close()
					close(dead)
					err := x.boot()
					line, _ := json.Marshal(x.s.handle(sockGate, peer{}, request{Op: "task.list_live"}))
					if err := errors.Join(err, x.agentboxd.Rebind(line)); err != nil {
						t.Error(err)
					}
					x.deaf, during = false, x.ended(id)
				})
				if rep := x.s.tasks.stop(id, c.reason); rep["ok"] != true || rep["stopped"] != true {
					t.Fatalf("the stop: %v", rep)
				}
				if rep := <-second; rep["ok"] != true || rep["stopped"] != false {
					t.Errorf("the second stop: %v", rep)
				}
				if want := c.row + "/live"; during != want {
					t.Errorf("after the restart the task is %s, want %s", during, want)
				}
				if got, want := x.ended(id), c.row+"/"+c.reason; got != want {
					t.Errorf("after the stop the task is %s, want %s", got, want)
				}
				if got := x.ended(beside); got != "working/live" || !x.agentboxd.Live(beside) || x.agentboxd.Live(id) {
					t.Errorf("the task beside it is %s, with a socket: %v; the stopped one has a socket: %v", got, x.agentboxd.Live(beside), x.agentboxd.Live(id))
				}
				if _, kept := x.s.tasks.stopping.Load(id); kept {
					t.Error("rootd keeps the reason of a stop that is over")
				}
			})
		}
	}
}
