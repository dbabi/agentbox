package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

// osOp has claude, in a new task, ask for the os op name with args.
func (m *osSim) osOp(t *testing.T, name, args string) reply {
	t.Helper()
	return m.s.taskOp(runOp(m.s, request{Op: "task.op", Name: name, Task: m.taskFor(t, "claude", 5), Agent: "claude", Args: json.RawMessage(args)}))
}

// asked is osOp's pending row.
func (m *osSim) asked(t *testing.T, name, args string) string {
	t.Helper()
	d := denial(m.osOp(t, name, args))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s %s: %+v", name, args, d)
	}
	return d.ID
}

// withOSBox gives s a box where the binds of os.unit.* and os.rollback pass (#743), for the tests over every op: x.service
// can be enabled and y.service disabled, and each generation is kept.
func withOSBox(t *testing.T, s *server, dir string) {
	t.Helper()
	saved, savedC, ctl := unitRoot, committedEntry, s.cfg.Systemctl
	t.Cleanup(func() { unitRoot, committedEntry = saved, savedC })
	unitRoot = filepath.Join(dir, "root")
	if err := os.MkdirAll(filepath.Join(unitRoot, "etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	committedEntry = func() (string, error) { return gens.Entry("gen-3", genKernel), nil }
	s.osb = &osBox{pending: func() (*gens.Pending, error) { return nil, nil }, target: func(string) (string, string, error) { return genKernel, "", nil }}
	s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		if st := map[string]string{"x.service": "disabled", "y.service": "enabled"}[args[len(args)-1]]; st != "" {
			return []byte("UnitFileState=" + st + "\n"), nil
		}
		return ctl(args...)
	}
}

// bound is row id's bound inputs.
func (m *osSim) bound(id string) (b string) {
	m.s.db.QueryRow(`SELECT bound FROM pending WHERE id=?`, id).Scan(&b)
	return b
}

// TestOSUnitFloor is PLAN-5's rootd half (#743): an agent's ask, an admin's os.plan and root's apply of a change to a
// protected unit, by its own name or an alias's, and of an enable of a masked one, are each FLOOR_NEVER{protected_unit}.
// The bind refuses it, before any row, lock, INTENT, generation or alert, and the DENY record names the unit. A removal of
// nftables is FLOOR_NEVER{protected_package} the same three ways, and a rollback to a generation whose kernel is below the
// release's floor FLOOR_NEVER{kernel_floor} (#116).
func TestOSUnitFloor(t *testing.T) {
	m := newOSSim(t)
	m.s.cfg.KernelFloor = "7.0.0-44"
	status, _ := os.ReadFile(m.s.osp.status)
	os.WriteFile(m.s.osp.status, append(status, "\nPackage: nftables\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.1.6-1\n"...), 0o644)
	n := m.left(t)
	for _, tc := range []struct{ name, args, what, detail string }{
		{"os.unit.disable", `{"unit":"nftables.service"}`, "protected_unit", "to disable nftables.service"},
		{"os.unit.disable", `{"unit":"agentbox-firewall.service"}`, "protected_unit", "to disable agentbox-firewall.service"},
		{"os.unit.disable", `{"unit":"sshd.service"}`, "protected_unit", "to disable sshd.service, an alias of ssh.service"},
		{"os.unit.enable", `{"unit":"nftables.service"}`, "protected_unit", "to enable nftables.service"},
		{"os.unit.enable", `{"unit":"debug-shell.service"}`, "protected_unit", "to enable debug-shell.service"},
		{"os.unit.enable", `{"unit":"agentbox-new.timer"}`, "protected_unit", "to enable agentbox-new.timer"}, // not there, and still agentbox's
		{"os.pkg.remove", `{"packages":["nftables"]}`, "protected_package", "nftables"},
		{"os.rollback", `{"gen":1}`, "kernel_floor", "gen-1: kernel 7.0.0-43-generic is below this release's floor 7.0.0-44"},
	} {
		for who, rep := range map[string]reply{
			"an agent's ask": m.osOp(t, tc.name, tc.args),
			"a human's plan": m.plan(uint32(os.Getuid()), request{Target: tc.name, Args: json.RawMessage(tc.args)}),
			"root's apply":   m.plan(0, request{Target: tc.name, Args: json.RawMessage(tc.args), Now: true}),
		} {
			if d := denial(rep); d.Code != "FLOOR_NEVER" || d.What != tc.what || d.By != "floor" {
				t.Errorf("%s of %s %s: %v", who, tc.name, tc.args, rep)
			}
			if said := strings.Contains(fmt.Sprint(rep), tc.detail); said != (who != "an agent's ask") {
				t.Errorf("%s of %s %s: the reply names what the floor keeps: %v: %v", who, tc.name, tc.args, said, rep)
			}
		}
		if !eventually(func() bool { // it goes to auditd on a goroutine of its own
			return slices.ContainsFunc(m.records("DENY", 0), func(r map[string]any) bool {
				return r["agent"] == "claude" && r["op"] == tc.name && strings.Contains(fmt.Sprint(r["detail"]), tc.detail)
			})
		}) {
			t.Errorf("%s %s: no DENY record of the agent's says %q", tc.name, tc.args, tc.detail)
		}
	}
	m.wait()
	if m.left(t) != n || len(m.did()) != 0 || m.lock(t).op != "" || len(m.records("INTENT", 0)) != 0 || m.alerted("") != 0 {
		t.Error("a refusal left a row, a lock, a number or an INTENT, ran a unit or alerted")
	}
}

// TestOSUnitBind: what os.unit.enable and os.unit.disable bind (#743), and the names each refuses at /unit: another unit's
// alias, a template, a unit that is not there, masked, static or linked from outside the unit dirs, and one that is already
// as asked. A quote reads none of it.
func TestOSUnitBind(t *testing.T) {
	m := newOSSim(t)
	m.unitState["indirect.socket"], m.unitState["runtime.service"] = "indirect", "enabled-runtime"
	for _, tc := range []struct{ action, unit, why string }{
		{"disable", "crond.service", "an alias of cron.service: name that unit"},
		{"enable", "getty@.service", "a template: name an instance of it"},
		{"enable", "nosuch.timer", "not there: nothing to enable"},
		{"disable", "nosuch.timer", "not there: nothing to disable"},
		{"enable", "masked.timer", "masked: nothing to enable"},
		{"enable", "rescue.service", "static: nothing to enable"},
		{"enable", "cron.service", "enabled: nothing to enable"},
		{"disable", "fstrim.timer", "disabled: nothing to disable"},
		{"disable", "runtime.service", "enabled-runtime: nothing to disable"},
		{"enable", "linked.service", "a link in /etc/systemd/system: its file is outside the unit dirs"},
		{"disable", "linked.service", "a link in /etc/systemd/system: its file is outside the unit dirs"},
		{"enable", "fstrim.timer", ""},
		{"enable", "getty@tty2.service", ""},
		{"enable", "indirect.socket", ""},
		{"enable", "runtime.service", ""},
		{"disable", "cron.service", ""},
	} {
		name, args := "os.unit."+tc.action, `{"unit":"`+tc.unit+`"}`
		rep := m.osOp(t, name, args)
		if tc.why == "" {
			id := denial(rep).ID
			var b gens.UnitBound
			json.Unmarshal([]byte(m.bound(id)), &b)
			status, _ := os.ReadFile(m.s.osp.status)
			if denial(rep).Code != "NEEDS_SIGNATURE" || b != (gens.UnitBound{Unit: tc.unit, BaseGen: 3, BaseDpkg: gens.Hash(status)}) {
				t.Errorf("%s %s: %v binds %s", name, tc.unit, rep, m.bound(id))
			}
			continue
		}
		if d := denial(rep); d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/unit" {
			t.Errorf("%s %s: %v", name, tc.unit, rep)
		}
		rep = m.plan(0, request{Target: name, Args: json.RawMessage(args), Now: true})
		if want := "INVALID_ARGS: " + tc.unit + " is " + tc.why; rep["error"] != want {
			t.Errorf("root's %s %s: %v, want %q", name, tc.unit, rep["error"], want)
		}
	}
	for _, args := range []string{`{"unit":"ssh"}`, `{"unit":"/usr/lib/systemd/system/cron.service"}`, `{"unit":"a.slice"}`, `{}`} {
		if d := denial(m.osOp(t, "os.unit.enable", args)); d.Code != "INVALID_ARGS" {
			t.Errorf("os.unit.enable %s: %+v", args, d)
		}
	}
	if len(m.did()) != 0 || m.n(t, `SELECT count(*) FROM cas_reservations`) != 0 || m.lock(t).op != "" {
		t.Error("a bind ran a unit, reserved content or took the lock")
	}
	// what can't be read is no reason to go on
	m.gen = "" // the root is no generation
	if d := denial(m.osOp(t, "os.unit.enable", `{"unit":"fstrim.timer"}`)); d.Code != "EFFECT_FAILED" {
		t.Errorf("no base generation: %+v", d)
	}
	st := m.s.osp.status
	m.gen, m.s.osp.status = "gen-3", filepath.Join(m.dir, "none")
	if d := denial(m.osOp(t, "os.unit.enable", `{"unit":"fstrim.timer"}`)); d.Code != "EFFECT_FAILED" {
		t.Errorf("no dpkg status: %+v", d)
	}
	m.s.osp.status, m.ctlErr["show"] = st, errors.New("Failed to connect to bus")
	if d := denial(m.osOp(t, "os.unit.enable", `{"unit":"fstrim.timer"}`)); d.Code != "EFFECT_FAILED" {
		t.Errorf("no answer from systemd: %+v", d)
	}
	unitRoot = filepath.Join(m.dir, "none")
	if d := denial(m.osOp(t, "os.unit.disable", `{"unit":"nftables.service"}`)); d.Code != "EFFECT_FAILED" {
		t.Errorf("no unit dirs: %+v", d)
	}
}

// TestOSRollbackBind: a rollback binds a generation that retention keeps, but not the committed one, with its newest
// kernel, its boot entry and the committed generation (#743). Any other is INVALID_ARGS at /gen.
func TestOSRollbackBind(t *testing.T) {
	m := newOSSim(t)
	for _, tc := range []struct{ args, why string }{
		{`{"gen":3}`, "gen-3: the committed generation"},
		{`{"gen":4}`, "gen-4: not kept"},
		{`{"gen":9007199254740991}`, "gen-9007199254740991: not kept"},
	} {
		rep := m.osOp(t, "os.rollback", tc.args)
		if d := denial(rep); d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/gen" {
			t.Errorf("os.rollback %s: %v", tc.args, rep)
		}
		if rep := m.plan(0, request{Target: "os.rollback", Args: json.RawMessage(tc.args), Now: true}); rep["error"] != "INVALID_ARGS: "+tc.why {
			t.Errorf("root's os.rollback %s: %v, want %q", tc.args, rep["error"], tc.why)
		}
	}
	for _, args := range []string{`{"gen":0}`, `{"gen":-1}`, `{"gen":"gen-1"}`, `{}`} {
		if d := denial(m.osOp(t, "os.rollback", args)); d.Code != "INVALID_ARGS" {
			t.Errorf("os.rollback %s: %+v", args, d)
		}
	}
	id := m.asked(t, "os.rollback", `{"gen":1}`)
	if got, want := m.bound(id), `{"baseGen":3,"entry":"agentbox-gen-1-7.0.0-43-generic","gen":1,"kernel":"7.0.0-43-generic"}`; got != want {
		t.Errorf("bound %s, want %s", got, want)
	}
	was := committedEntry
	for _, c := range []string{"", "agentbox-gen-3"} { // none, and one that names no kernel
		committedEntry = func() (string, error) { return c, map[bool]error{true: os.ErrNotExist}[c == ""] }
		if d := denial(m.osOp(t, "os.rollback", `{"gen":1}`)); d.Code != "EFFECT_FAILED" {
			t.Errorf("the committed entry is %q: %+v", c, d)
		}
	}
	committedEntry = was
	m.s.osb.target = func(string) (string, string, error) { return "", "", errors.New("grub.cfg") }
	if d := denial(m.osOp(t, "os.rollback", `{"gen":1}`)); d.Code != "EFFECT_FAILED" {
		t.Errorf("an unreadable grub.cfg: %+v", d)
	}
	if len(m.did()) != 0 || m.lock(t).op != "" {
		t.Error("a bind ran a unit or took the lock")
	}
}

// TestOSUnitQuote: a quote of the three ops is not exact and reads nothing: not the unit dirs, systemd or the generations
// (#743). It is an ask, whatever the unit is, until a human denied the same words in the task: that holds for a retry too,
// also on another base.
func TestOSUnitQuote(t *testing.T) {
	m := newOSSim(t)
	held := m.taskFor(t, "claude", 5)
	disable := request{Op: "task.op", Name: "os.unit.disable", Task: held, Agent: "claude", Args: []byte(`{"unit":"cron.service"}`)}
	id := denial(m.s.taskOp(runOp(m.s, disable))).ID
	m.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, id)
	os.WriteFile(m.s.osp.status, []byte("Package: x\n"), 0o644)
	if d := denial(m.s.taskOp(runOp(m.s, disable))); d.Code != "ASK_DENIED" || d.Pending != id {
		t.Errorf("the same change on another base after a denial: %+v", d)
	}
	unitRoot = filepath.Join(m.dir, "none")
	m.ctlErr["show"] = errors.New("no bus")
	m.s.osb.target = func(string) (string, string, error) { t.Error("a quote read the generations"); return "", "", nil }
	for _, tc := range []struct{ task, name, args, want string }{
		{m.taskFor(t, "claude", 5), "os.unit.enable", `{"unit":"nftables.service"}`, `"cost":"ask_cli","reason":"signed","exact":false`},
		{m.taskFor(t, "claude", 5), "os.unit.disable", `{"unit":"cron.service"}`, `"cost":"ask_cli","reason":"signed","exact":false`},
		{m.taskFor(t, "claude", 5), "os.rollback", `{"gen":1}`, `"cost":"ask_cli","reason":"signed","exact":false`},
		{held, "os.unit.disable", `{"unit":"cron.service"}`, `"cost":"deny","reason":"ASK_DENIED","exact":false`},
	} {
		q := `{"ops":[{"name":"` + tc.name + `","args":` + tc.args + `}]}`
		b, _ := json.Marshal(m.s.taskOp(runOp(m.s, request{Op: "task.op", Name: "ask.quote", Task: tc.task, Agent: "claude", Args: []byte(q)})))
		if !strings.Contains(string(b), tc.want) {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.args, b, tc.want)
		}
	}
}

// TestOSUnitStored is PLAN-5's "even when signed" at the last step (#743): a stored P that disables nftables, which an
// approver signs, is refused FLOOR_NEVER{protected_unit} when it runs, with no lock, INTENT or unit.
func TestOSUnitStored(t *testing.T) {
	m := newOSSim(t)
	protected := ops.ProtectedUnits
	t.Cleanup(func() { ops.ProtectedUnits = protected })
	ops.ProtectedUnits = nil // as a release that did not protect it would bind it
	id := m.asked(t, "os.unit.disable", `{"unit":"nftables.service"}`)
	ops.ProtectedUnits = protected
	if rep := m.approve(t, id); rep["state"] != "refused" || rep["reason"] != "FLOOR_NEVER:protected_unit" {
		t.Errorf("the signed P: %v", rep)
	}
	if m.lock(t).op != "" || m.intents(id) != 0 || len(m.did()) != 0 || m.n(t, `SELECT last FROM gen_counter`) != 0 {
		t.Error("it took the lock or a number, wrote an INTENT or ran a unit")
	}
}

// TestOSUnitRecheck: the re-check of a signed unit change and of a signed rollback, before the lock and any INTENT (#743).
// A unit that became a protected one's alias is FLOOR_NEVER{protected_unit}, and a target below the floor of a release
// newer than the row FLOOR_NEVER{kernel_floor} (#116); a unit or a kept generation that is not as the row bound it, or
// another base, is STALE{stale_base}; no room for one more boot dir is BUSY.
func TestOSUnitRecheck(t *testing.T) {
	enable, back := [2]string{"os.unit.enable", `{"unit":"fstrim.timer"}`}, [2]string{"os.rollback", `{"gen":1}`}
	status := func(m *osSim) { os.WriteFile(m.s.osp.status, []byte("Package: x\n"), 0o644) }
	for _, tc := range []struct {
		name string
		op   [2]string
		set  func(m *osSim)
		want string // "": it takes the lock
	}{
		{"the unit is an alias of a protected one now", enable, func(m *osSim) {
			os.WriteFile(filepath.Join(unitRoot, "usr/lib/systemd/system/agentbox-health.timer"), []byte("[Timer]\n"), 0o644)
			os.Symlink("/usr/lib/systemd/system/agentbox-health.timer", filepath.Join(unitRoot, "etc/systemd/system/fstrim.timer"))
		}, "FLOOR_NEVER:protected_unit"},
		{"someone enabled it", enable, func(m *osSim) { m.unitState["fstrim.timer"] = "enabled" }, "STALE:stale_base"},
		{"systemd does not answer", enable, func(m *osSim) { m.ctlErr["show"] = errors.New("no bus") }, "EFFECT_FAILED"},
		{"the quota fence", enable, func(m *osSim) { m.s.fenced.Store(true) }, "BUSY"},
		{"another trial", enable, func(m *osSim) { m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"} }, "BUSY"},
		{"no room for a boot dir", enable, func(m *osSim) { m.bootFree = m.bootDir - 1 }, "BUSY"},
		{"room for one boot dir", enable, func(m *osSim) { m.bootFree = m.bootDir }, ""},
		{"below the reserve", enable, func(m *osSim) { m.free = 1 << 30 }, "BUSY"},
		{"the dpkg status changed", enable, status, "STALE:stale_base"},
		{"another generation is committed", enable, func(m *osSim) { m.gen, m.committed = "gen-2", gens.Entry("gen-2", genKernel) }, "STALE:stale_base"},
		{"another generation is committed under a rollback", back, func(m *osSim) { m.gen, m.committed = "gen-2", gens.Entry("gen-2", genKernel) }, "STALE:stale_base"},
		{"the booted generation is not the committed one", back, func(m *osSim) { m.gen = "gen-2" }, "STALE:stale_base"},
		{"its target was pruned", back, func(m *osSim) { m.disk = []int{2, 3} }, "STALE:stale_base"},
		{"its target has another kernel", back, func(m *osSim) { m.kernel = "7.0.0-44-generic" }, "STALE:stale_base"},
		{"a release raised the floor past its target", back, func(m *osSim) { m.s.cfg.KernelFloor = "7.0.0-44" }, "FLOOR_NEVER:kernel_floor"},
		{"its target is at the floor", back, func(m *osSim) { m.s.cfg.KernelFloor = "7.0.0-43" }, ""},
		{"a rollback behind the quota fence", back, func(m *osSim) { m.s.fenced.Store(true) }, "BUSY"},
		{"the dpkg status changed and a rollback has no base there", back, status, ""},
		{"a rollback builds nothing and needs no room", back, func(m *osSim) { m.bootFree, m.free = 0, 0 }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			id := m.asked(t, tc.op[0], tc.op[1])
			release := m.gitRig.hold(t)
			if rep := m.approveOnly(t, m.key, id); rep["state"] != "approved" {
				t.Fatal(rep)
			}
			m.during = func(string) { m.s.stopping.Store(true) }
			m.mu.Lock() // the runner is held already, and only a file lets it go on
			tc.set(m)
			m.mu.Unlock()
			release()
			m.wait()
			st, reason := m.state(id)
			if tc.want == "" {
				if l := m.lock(t); st != "executing" || l.op != id || l.plan != id || m.intents(id) != 1 {
					t.Errorf("%s %s with the lock %+v", st, reason, l)
				}
				return
			}
			if st != "refused" || reason != tc.want || m.intents(id) != 0 {
				t.Errorf("%s %s with %d INTENTs, want refused %s with none", st, reason, m.intents(id), tc.want)
			}
			if l := m.lock(t); l.op != "" || m.n(t, `SELECT last FROM gen_counter`) != 0 || len(m.did()) != 0 {
				t.Errorf("a refusal took %+v or ran a unit", l)
			}
		})
	}
}

// TestOSUnitExecute: a signed unit change and a signed rollback run to their end (#743), each in one reboot step and with
// no download, CAS object or service snapshot: the first builds gen-M with systemctl's change, the second only arms the
// kept generation, which takes no number. The lock and the trial name the row as their plan. Once the trial commits the
// row is executed with its generation, and a rollback leaves the one it came from on disk.
func TestOSUnitExecute(t *testing.T) {
	for _, tc := range []struct {
		op, args string
		did      []string
		gen      int
		states   string
		disk     []int
		last     int // the generation counter
	}{
		{"os.unit.enable", `{"unit":"fstrim.timer"}`, []string{"build gen-4 enable fstrim.timer", "arm gen-4", "systemctl reboot"}, 4, "build:build arm:built reboot:armed ", []int{1, 2, 3, 4}, 4},
		{"os.unit.disable", `{"unit":"cron.service"}`, []string{"build gen-4 disable cron.service", "arm gen-4", "systemctl reboot"}, 4, "build:build arm:built reboot:armed ", []int{1, 2, 3, 4}, 4},
		{"os.rollback", `{"gen":1}`, []string{"rollback gen-1", "systemctl reboot"}, 1, "rollback:built reboot:armed ", []int{1, 2, 3}, 0},
	} {
		t.Run(tc.op, func(t *testing.T) {
			m := newOSSim(t)
			m.active["ntfy.service"], m.active["tailscaled.service"] = true, true
			m.net = gens.Net{Route: true, DNS: true} // the base's, without which no trial commits (#741)
			id := m.asked(t, tc.op, tc.args)
			states := ""
			m.during = func(step string) {
				states += step + ":" + m.lock(t).state + " "
				if step == "reboot" {
					m.s.stopping.Store(true)
				}
			}
			if rep := m.approve(t, id); rep["state"] != "executing" {
				t.Fatalf("the approved row: %v", rep)
			}
			if got := m.did(); !slices.Equal(got, tc.did) || states != tc.states {
				t.Errorf("ran %q with the lock %s, want %q with %s", got, states, tc.did, tc.states)
			}
			gen := gens.Gen(tc.gen)
			if l := m.lock(t); l.op != id || l.plan != id || l.gen != tc.gen || m.trial == nil || m.trial.Op != id || m.trial.Plan != id || m.trial.Gen != gen ||
				m.trial.Replaces != "gen-3" || m.trial.Base == nil || *m.trial.Base != m.net || m.trial.ServiceState || !m.active["ntfy.service"] {
				t.Errorf("the lock %+v, the trial %+v", l, m.trial)
			}
			// a signed unit change writes a boot loader that waits, and a rollback leaves it to the next change (#742)
			if want := (gens.BootMarks{Signed: tc.op != "os.rollback"}); m.trial.BootMarks != want {
				t.Errorf("the trial's marks %+v, want %+v", m.trial.BootMarks, want)
			}
			if m.n(t, `SELECT (SELECT count(*) FROM cas) + (SELECT count(*) FROM cas_reservations)`) != 0 || m.count(osplan.ModePlan)+m.count(osplan.ModeDebs) != 0 {
				t.Error("it planned, downloaded or stored something")
			}
			m.during = nil
			m.reboot(gen, "boot-2")
			m.s.reconcileStart()
			if st, _ := m.state(id); st != "executing" {
				t.Fatalf("the row in its trial: %s", st)
			}
			if rep := m.s.admin(request{Op: "os.healthy", Gen: gen}, peer{uid: 0}); rep["ok"] != true {
				t.Fatalf("os.healthy: %v", rep)
			}
			if st := m.row(id); st != "executed" || m.lock(t).op != "" || !slices.Equal(m.disk, tc.disk) || m.n(t, `SELECT last FROM gen_counter`) != tc.last {
				t.Errorf("the committed row: %s, the lock %+v, disk %v", st, m.lock(t), m.disk)
			}
			if r := m.body("RESULT", id); r["status"] != "executed" || fmt.Sprint(r["outputs"]) != fmt.Sprintf("map[gen:%d]", tc.gen) {
				t.Errorf("RESULT %v", r)
			}
		})
	}
}

// TestOSUnitFails: a unit change or a rollback that fails before its reboot, or whose trial falls back, ends EFFECT_FAILED
// (#743): the new generation goes, and the one a rollback goes back to stays.
func TestOSUnitFails(t *testing.T) {
	const enable, back = `os.unit.enable {"unit":"fstrim.timer"}`, `os.rollback {"gen":1}`
	for _, tc := range []struct {
		name, op string
		set      func(m *osSim)
		did      []string
		detail   string
	}{
		{"the build finds an Also", enable, func(m *osSim) { m.buildErr = "systemctl enable fstrim.timer also changes links" },
			[]string{"build gen-4 enable fstrim.timer", "disarm gen-4"}, "also changes links"},
		{"the dpkg status during the build", enable, func(m *osSim) {
			m.during = func(string) { os.WriteFile(m.s.osp.status, []byte("Package: x\n"), 0o644) }
		}, []string{"build gen-4 enable fstrim.timer", "disarm gen-4"}, "stale_base: the dpkg status hashes to"},
		{"another kernel in a rollback's target by its arm", back, func(m *osSim) {
			net := m.s.osb.net // read right before the arm
			m.s.osb.net = func() gens.Net { m.mu.Lock(); m.kernel = "7.0.0-99-generic"; m.mu.Unlock(); return net() }
		}, []string{"disarm gen-1"}, "stale_base: gen-1 boots agentbox-gen-1-7.0.0-99-generic"},
		{"the arm of a rollback", back, func(m *osSim) { m.applyErr[gens.ApplyRollback] = errors.New("no entry") }, []string{"rollback gen-1", "disarm gen-1"}, "no entry"},
		{"a rollback whose reboot never comes", back, func(m *osSim) { m.s.osb.rebootWait = 10 * time.Millisecond },
			[]string{"rollback gen-1", "systemctl reboot", "disarm gen-1"}, "no reboot came within"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			name, args, _ := strings.Cut(tc.op, " ")
			id := m.asked(t, name, args)
			tc.set(m)
			rep := m.approve(t, id)
			if rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || !strings.Contains(fmt.Sprint(rep["error"]), tc.detail) {
				t.Errorf("%v, want failed EFFECT_FAILED with %q", rep, tc.detail)
			}
			if got := m.did(); !slices.Equal(got, tc.did) || !slices.Equal(m.disk, []int{1, 2, 3}) || m.lock(t).op != "" || m.trial != nil {
				t.Errorf("ran %q, want %q; disk %v, the lock %+v, the trial %+v", got, tc.did, m.disk, m.lock(t), m.trial)
			}
		})
	}
	// a rollback across a stop of rootd: before its arm it is taken back, and once the box fell back it failed
	for _, tc := range []struct {
		name, at, gen, boot string
		did                 []string
	}{
		{"rootd stopped before the arm", "rollback", "gen-3", "boot-1", []string{"disarm gen-1"}},
		{"the box fell back", "reboot", "gen-3", "boot-3", []string{"settle gen-1", "disarm gen-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			id := m.asked(t, "os.rollback", `{"gen":1}`)
			goOn := make(chan struct{})
			t.Cleanup(func() { close(goOn) })
			m.during = func(step string) {
				if step == tc.at {
					m.s.stopping.Store(true)
				}
				if step == tc.at && step == "rollback" { // its unit has armed nothing yet
					<-goOn
				}
			}
			if rep := m.approve(t, id); rep["state"] != "executing" {
				t.Fatal(rep)
			}
			m.did()
			m.during = nil
			m.reboot(tc.gen, tc.boot)
			m.s.reconcileStart()
			m.s.settleOS()
			if st := m.row(id); st != "failed EFFECT_FAILED" || !slices.Equal(m.disk, []int{1, 2, 3}) || m.lock(t).op != "" {
				t.Errorf("%s, disk %v, the lock %+v", st, m.disk, m.lock(t))
			}
			if got := m.did(); !slices.Equal(got, tc.did) {
				t.Errorf("ran %q, want %q", got, tc.did)
			}
		})
	}
}

// TestOSRollbackNow: root's own rollback runs at once with an alert that says where the box goes, and noReboot leaves the
// reboot to root (#743).
func TestOSRollbackNow(t *testing.T) {
	m := newOSSim(t)
	rep := m.plan(0, request{Target: "os.rollback", Args: json.RawMessage(`{"gen":2}`), Now: true, NoReboot: true})
	id := str(rep, "op")
	m.wait()
	if rep["ok"] != true || rep["gen"] != int64(2) || m.alerted("os.rollback "+id+" goes back to gen-2") != 1 {
		t.Fatalf("root's rollback: %v, alerts %q", rep, m.alerts)
	}
	if got := m.did(); !slices.Equal(got, []string{"rollback gen-2"}) || m.trial == nil || !m.trial.NoReboot || m.lock(t).state != "armed" {
		t.Errorf("ran %q, the trial %+v, the lock %+v", got, m.trial, m.lock(t))
	}
}
