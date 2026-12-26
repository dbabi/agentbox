package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

// plan sends os.plan with r's fields as uid; pkgs are its packages, unless r has args.
func (m *osSim) plan(uid uint32, r request, pkgs ...string) reply {
	if r.Args == nil {
		r.Args, _ = json.Marshal(map[string]any{"packages": pkgs})
	}
	r.Op = "os.plan"
	return m.s.admin(r, peer{uid: uid})
}

// left is every row, reservation and object, and the numbers taken: what a refusal must not add to.
func (m *osSim) left(t *testing.T) int {
	return m.n(t, `SELECT (SELECT count(*) FROM pending) + (SELECT count(*) FROM cas_reservations) + (SELECT count(*) FROM cas) + (SELECT last FROM gen_counter)`)
}

func (m *osSim) alerted(has string) (n int) {
	m.gitRig.mu.Lock()
	defer m.gitRig.mu.Unlock()
	for _, a := range m.alerts {
		if strings.Contains(a, has) {
			n++
		}
	}
	return n
}

// row waits for row id to leave executing, and returns its state and reason.
func (m *osSim) row(id string) string {
	for i := 0; i < 500; i++ {
		if st, _ := m.state(id); st != "executing" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, reason := m.state(id)
	return strings.TrimSpace(st + " " + reason)
}

// TestOSPlan: os.plan from an admin peer runs the target's binder, admission and floor as an agent's ask does, and stores
// a human-started P (#740): no build, no lock, no number and no alert until an approver signs it, which runs it as any os
// row. The human sees the whole of a refusal, which leaves nothing but its DENY record.
func TestOSPlan(t *testing.T) {
	m := newOSSim(t)
	uid := uint32(os.Getuid())
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	rep := m.plan(uid, request{Target: "os.pkg.install"}, "hello")
	id := str(rep, "pending")
	var task, agent, kind, human, state, h, op, bound string
	m.s.db.QueryRow(`SELECT task, agent, kind, human, state, h, op, bound FROM pending WHERE id=?`, id).Scan(&task, &agent, &kind, &human, &state, &h, &op, &bound)
	if rep["ok"] != true || len(rep) != 3 || h == "" || rep["h"] != h {
		t.Fatalf("os.plan: %v", rep)
	}
	if state != "pending" || kind != "ask" || task+agent != "" || human != me.Username || !strings.Contains(op, `"chain":["human:`+me.Username+`"]`) ||
		!strings.Contains(op, `"name":"os.pkg.install"`) || !strings.Contains(bound, sha5("hello6")) {
		t.Errorf("the row: %s %s task %q agent %q human %q, op %s", state, kind, task, agent, human, op)
	}
	if len(m.did()) != 0 || m.lock(t).op != "" || m.n(t, `SELECT last FROM gen_counter`) != 0 || m.count(osplan.ModePlan) != 1 || m.count(osplan.ModeDebs) != 0 ||
		m.n(t, `SELECT bytes FROM cas_reservations WHERE holder=? AND agent=''`, id) != 6 || m.alerted("") != 0 {
		t.Error("a plan built, took the lock or a number, downloaded, alerted, or reserved nothing")
	}
	// an agent's one CAS-binding ask, and the box's three, are not taken by a human's
	m.askFor(t, "claude", "hello")
	m.during = func(step string) {
		if step == "reboot" {
			m.s.stopping.Store(true)
		}
	}
	if rep := m.approve(t, id); rep["state"] != "executing" {
		t.Fatalf("the signed plan: %v", rep)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) {
		t.Errorf("ran %q", got)
	}
	if in := m.body("INTENT", id); in["origin"] != "admin" || in["signer"] != "boxadmin:ssh" || in["h"] != h {
		t.Errorf("INTENT %v", in)
	}

	m = newOSSim(t)
	m.pkgs["ubuntu/resolute"] += pkgStanza("podman", "5.7.0", "podman")
	m.vers["podman"] = [2]string{"5.7.0", "podman"}
	if err := m.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	m.plans["jq"] = [2]string{"", ""}
	n := m.left(t)
	for i, tc := range []struct{ target, args, denial, reason, err string }{
		{"os.pkg.install", `{"packages":["podman"]}`, "FLOOR_NEVER protected_package", "", "FLOOR_NEVER: Inst podman: a protected package"},
		{"os.pkg.install", `{"packages":["hello","nosuch"]}`, "INVALID_ARGS ", "", "INVALID_ARGS: nosuch: the apt lists have no such package or version"},
		{"os.pkg.remove", `{"packages":["big"]}`, "INVALID_ARGS ", "", "INVALID_ARGS: big: no such package is installed"},
		{"os.pkg.install", `{"packages":["jq"]}`, "INVALID_ARGS ", "", "INVALID_ARGS: nothing to install or remove"},
		{"os.rollback", `{"gen":3}`, "INVALID_ARGS ", "", "INVALID_ARGS: gen-3: the committed generation"},
		{"os.unit.enable", `{"unit":"debug-shell.service"}`, "FLOOR_NEVER protected_unit", "", "FLOOR_NEVER: the protected floor refuses to enable debug-shell.service"},
		{"os.unit.disable", `{"unit":"sshd.service"}`, "FLOOR_NEVER protected_unit", "", "FLOOR_NEVER: the protected floor refuses to disable sshd.service, an alias of ssh.service"},
		{"os.update", `{}`, "INVALID_ARGS ", "", "INVALID_ARGS: nothing to update"},
		{"os.pkg.install", `{"packages":["curl"]}`, "BUSY ", "busy", "busy: the trial of agentbox-gen-4-k is pending"},
	} {
		if tc.reason == "busy" {
			m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"}
		}
		rep := m.plan(uid, request{Target: tc.target, Args: json.RawMessage(tc.args)})
		d := denial(rep)
		if rep["ok"] != false || d.Code+" "+d.What != tc.denial || str(rep, "reason") != tc.reason || rep["error"] != tc.err {
			t.Errorf("%s %s: %v, want %s: %s", tc.target, tc.args, rep, tc.denial, tc.err)
		}
		l := m.records("DENY", i+1)
		if len(l) != i+1 || l[i]["id"] != d.ID || l[i]["task"] != nil || l[i]["agent"] != nil || !strings.HasSuffix(tc.err, fmt.Sprint(l[i]["detail"])) {
			t.Errorf("%s %s: DENY records %v", tc.target, tc.args, l[min(i, len(l)):])
		}
	}
	if m.left(t) != n || len(m.did()) != 0 {
		t.Error("a refusal left a row, a reservation, an object or a number, or ran a unit")
	}
}

// TestOSPlanBadRequest: os.plan takes the six targets with their own args, now from uid 0 alone, noReboot only with now
// and reinstall only for os.pkg.install (#740). A bad request says why, and starts nothing.
func TestOSPlanBadRequest(t *testing.T) {
	m := newOSSim(t)
	n, units := m.left(t), m.count(osplan.ModePlan)
	good := json.RawMessage(`{"packages":["hello"]}`)
	for _, tc := range []struct {
		uid uint32
		r   request
		err string
	}{
		{0, request{Args: good}, "target"},
		{0, request{Target: "os.plan", Args: good}, "target"},
		{0, request{Target: "os.generations", Args: json.RawMessage(`{}`)}, "target"},
		{0, request{Target: "file.write", Args: good}, "target"},
		{0, request{Target: "os.pkg.install", Args: json.RawMessage(`null`)}, "args"},
		{0, request{Target: "os.pkg.install", Args: json.RawMessage(`{"packages":["-hello"]}`)}, "args"},
		{0, request{Target: "os.pkg.install", Args: json.RawMessage(`{"packages":["hello"],"now":true}`)}, "args"},
		{0, request{Target: "os.rollback", Args: good}, "args"},
		{1000, request{Target: "os.pkg.install", Args: good, Now: true}, "only root"},
		{1000, request{Target: "os.pkg.install", Args: good, Now: true, NoReboot: true}, "only root"},
		{0, request{Target: "os.pkg.install", Args: good, NoReboot: true}, "noReboot"},
		{0, request{Target: "os.pkg.remove", Args: good, Now: true, Reinstall: true}, "reinstall"},
	} {
		rep := m.plan(tc.uid, tc.r)
		if rep["ok"] != false || rep["reason"] != "bad_request" || !strings.Contains(str(rep, "error"), tc.err) {
			t.Errorf("uid %d %+v: %v, want bad_request about %q", tc.uid, tc.r, rep, tc.err)
		}
	}
	if m.left(t) != n || m.count(osplan.ModePlan) != units || len(m.did()) != 0 {
		t.Error("a bad request ran a unit or left something")
	}
	for _, line := range []string{`{"op":"os.plan","target":"os.pkg.install","args":{"packages":["hello"]},"approve":"x"}`, `{"op":"os.status","x":1}`} {
		if out := string(m.s.lineFrom(sockAdmin, peer{uid: 0}, []byte(line))); !strings.Contains(out, "bad_request") {
			t.Errorf("%s: %s", line, out)
		}
	}
}

// TestOSPlanNow: root's os.plan with now runs at once, with no signature (#740): a run row with the chain human:root, its
// re-check, an INTENT whose ACK is the reply's time, one ALERT os_root_apply and one ntfy alert, and then the build, the
// arm and the reboot that any os row gets. The trial it boots commits by os.healthy, and the row ends executed {gen}.
func TestOSPlanNow(t *testing.T) {
	m := newOSSim(t)
	m.marks = gens.BootMarks{BootChain: true}
	building, goOn := make(chan struct{}), make(chan struct{})
	m.during = func(step string) {
		switch step {
		case gens.ApplyBuild:
			close(building)
			<-goOn
		case "reboot":
			m.s.stopping.Store(true)
		}
	}
	rep := m.plan(0, request{Target: "os.pkg.install", Now: true}, "hello")
	id := str(rep, "op")
	if rep["ok"] != true || rep["gen"] != int64(4) || len(rep) != 3 {
		t.Fatalf("root's os.plan: %v", rep)
	}
	<-building // the reply came first
	m.s.sweep()
	m.s.settleOS() // health asks for it while the build runs: neither ends a row that this rootd runs
	var task, agent, kind, human, state, h, op, bound, signer string
	m.s.db.QueryRow(`SELECT task, agent, kind, human, state, h, op, bound, coalesce(signer, '') FROM pending WHERE id=?`, id).
		Scan(&task, &agent, &kind, &human, &state, &h, &op, &bound, &signer)
	if state != "executing" || kind != "run" || task+agent+signer != "" || human != "root" || !strings.Contains(op, `"chain":["human:root"]`) {
		t.Errorf("the row: %s %s task %q agent %q human %q signer %q, op %s", state, kind, task, agent, human, signer, op)
	}
	if l := m.lock(t); l.op != id || l.gen != 4 || l.state != "build" {
		t.Errorf("the lock %+v", l)
	}
	if in := m.body("INTENT", id); m.intents(id) != 1 || in["origin"] != "admin" || in["signer"] != nil || fmt.Sprint(in["chain"]) != "[human:root]" || in["h"] != h || in["bound"] == nil || in["name"] != "os.pkg.install" {
		t.Errorf("INTENT %v", in)
	}
	if m.alerted("") != 1 || m.alerted(id) != 1 || m.alerted("hello") != 0 {
		t.Errorf("alerts %q", m.alerts)
	}
	if l := m.records("ALERT", 1); len(l) != 1 || l[0]["reason"] != "os_root_apply" || l[0]["op"] != id {
		t.Errorf("ALERT records %v", l)
	}
	close(goOn)
	m.wait()
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) || m.trial == nil || m.trial.NoReboot || m.trial.Op != id ||
		m.trial.BootMarks != m.marks { // not signed: its commit writes no boot loader (#742)
		t.Errorf("ran %q, the trial %+v", got, m.trial)
	}
	m.during = nil
	m.reboot("gen-4", "boot-2")
	m.s.reconcileStart()
	m.s.settleOS()
	if st, _ := m.state(id); st != "executing" {
		t.Fatalf("the row in its trial: %s", st)
	}
	if rep := m.s.admin(request{Op: "os.healthy", Gen: "gen-4"}, peer{uid: 0}); rep["ok"] != true {
		t.Fatalf("os.healthy: %v", rep)
	}
	if st := m.row(id); st != "executed" || m.lock(t).op != "" || m.held(t, id) != 0 {
		t.Errorf("the committed row: %s, the lock %+v", st, m.lock(t))
	}
	if r := m.body("RESULT", id); r["status"] != "executed" || fmt.Sprint(r["outputs"]) != "map[gen:4]" {
		t.Errorf("RESULT %v", r)
	}
}

// TestOSPlanNoReboot: root's noReboot leaves the trial armed and its row executing, quietly, whatever looks at it, until
// root reboots (#740): then it commits once healthy or the box falls back, as any trial.
func TestOSPlanNoReboot(t *testing.T) {
	for _, tc := range []struct {
		name, gen string
		cut       bool // rootd died between the arm and the lock's move
		did       []string
		state     string
	}{
		{"it commits", "gen-4", false, []string{"commit gen-4"}, "executed"},
		{"it falls back", "gen-3", true, []string{"settle gen-4", "disarm gen-4"}, "failed EFFECT_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			rep := m.plan(0, request{Target: "os.pkg.install", Now: true, NoReboot: true}, "hello")
			id := str(rep, "op")
			if rep["ok"] != true || rep["gen"] != int64(4) {
				t.Fatal(rep)
			}
			m.wait()
			if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4"}) || m.trial == nil || !m.trial.NoReboot {
				t.Fatalf("ran %q, the trial %+v", got, m.trial)
			}
			if tc.cut {
				m.s.db.Exec(`DROP TRIGGER os_lock_move`)
				m.s.db.Exec(`UPDATE os_lock SET state='built'`)
			}
			var logs logBuf
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })
			m.s.reconcileStart()
			m.s.settleOS()
			m.s.sweep()
			if st, _ := m.state(id); st != "executing" || m.lock(t).state != "armed" || len(m.did()) != 0 || strings.Contains(logs.String(), "left executing") {
				t.Fatalf("the armed row: %s, the lock %+v\n%s", st, m.lock(t), logs.String())
			}
			m.reboot(tc.gen, "boot-2")
			if tc.gen == "gen-4" {
				m.s.admin(request{Op: "os.healthy", Gen: "gen-4"}, peer{uid: 0})
			} else {
				m.s.admin(request{Op: "os.settled", Gen: "gen-3"}, peer{uid: 0})
			}
			if st := m.row(id); st != tc.state || m.lock(t).op != "" {
				t.Errorf("the row: %s, the lock %+v, want %s", st, m.lock(t), tc.state)
			}
			if got := m.did(); !slices.Equal(got, tc.did) {
				t.Errorf("ran %q, want %q", got, tc.did)
			}
		})
	}
}

// TestOSPlanNowRefused: whatever stops root's row before its INTENT's ACK ends it refused, or makes none, with no unit, no
// lock and no alert (#740); a failed build ends it failed, as an approved row's does.
func TestOSPlanNowRefused(t *testing.T) {
	now := request{Target: "os.pkg.install", Now: true}
	for _, tc := range []struct {
		name          string
		set           func(m *osSim)
		row, reason   string
		err           string
		alerts, units int
	}{
		{"rootd is stopping", func(m *osSim) { m.s.reqs.Lock() }, "", "", "rootd is stopping", 0, 0},
		{"the quota fence", func(m *osSim) { m.s.fenced.Store(true) }, "", "busy", "busy: ", 0, 0},
		{"no room", func(m *osSim) { m.free = 1 << 30 }, "refused BUSY", "busy", "busy: the closure takes", 0, 0},
		{"the base changed", func(m *osSim) { m.committed = gens.Entry("gen-2", genKernel) }, "refused STALE:stale_base", "STALE:stale_base", "is not the committed", 0, 0},
		{"auditd refuses the INTENT", func(m *osSim) {
			audit := m.s.audit
			m.s.audit = func(r map[string]any) error {
				if r["type"] == "INTENT" {
					return &auditNACK{code: "DISK_FULL"}
				}
				return audit(r)
			}
		}, "refused AUDIT_UNAVAILABLE", "AUDIT_UNAVAILABLE", "INTENT not ACKed", 0, 0},
		{"no audit head", func(m *osSim) {
			m.s.auditQ = func(map[string]any) (map[string]any, error) { return nil, errors.New("auditd is down") }
		}, "", "", "no audit head", 0, 0},
		{"the build fails", func(m *osSim) { m.buildErr = "initrd gate: no btrfs.ko" }, "failed EFFECT_FAILED", "", "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			tc.set(m)
			rep := m.plan(0, now, "hello")
			if tc.name == "rootd is stopping" {
				m.s.reqs.Unlock()
			}
			m.wait()
			if ok := rep["ok"] == true; ok != (tc.err == "") || !strings.Contains(str(rep, "error"), tc.err) || !ok && str(rep, "reason") != tc.reason {
				t.Errorf("reply %v, want %q %q", rep, tc.reason, tc.err)
			}
			var id string
			m.s.db.QueryRow(`SELECT id FROM pending`).Scan(&id)
			st, reason := m.state(id)
			if got := strings.TrimSpace(st + " " + reason); got != tc.row || m.lock(t).op != "" || m.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
				t.Errorf("the row %q, the lock %+v, want %q", got, m.lock(t), tc.row)
			}
			if m.alerted("") != tc.alerts || len(m.did()) != tc.units {
				t.Errorf("%d alerts, want %d, or another number of units", m.alerted(""), tc.alerts)
			}
		})
	}
}

// TestOSPlanReinstall: reinstall has apt plan and download --reinstall, so a package at its version is in the closure as an
// Inst of that same version (#740).
func TestOSPlanReinstall(t *testing.T) {
	m := newOSSim(t)
	m.pkgs["ubuntu/resolute"] += pkgStanza("jq", "1.6", "jq16")
	m.vers["jq"] = [2]string{"1.6", "jq16"}
	if err := m.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pkg  string
		re   bool
		want string
	}{{"jq", true, "plan debs"}, {"hello", false, ""}} {
		m.reinst = nil
		rep := m.plan(0, request{Target: "os.pkg.install", Now: true, NoReboot: true, Reinstall: tc.re}, tc.pkg)
		m.wait()
		var bound string
		m.s.db.QueryRow(`SELECT bound FROM pending WHERE id=?`, rep["op"]).Scan(&bound)
		if got := strings.Join(m.reinst, " "); rep["ok"] != true || got != tc.want {
			t.Errorf("%s: %v, --reinstall in %q, want %q", tc.pkg, rep, got, tc.want)
		}
		if same := strings.Contains(bound, `"old":"1.6"`) && strings.Contains(bound, `"version":"1.6"`); same != tc.re {
			t.Errorf("%s: bound %s", tc.pkg, bound)
		}
		m.trial = nil
		m.s.settleOS() // the row ends
		m.did()
	}
}

// TestOSProtectedHook: on a test box AGENTBOX_TEST_OS_PROTECTED lets root's now (#740) and a human's P (#742) change a
// protected package, and nothing else: no agent's ask, and no other floor rule.
func TestOSProtectedHook(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hook, now bool
		pkg       string
		want      string
	}{
		{"the hook", true, true, "podman", ""},
		{"no hook", false, true, "podman", "Inst podman: a protected package"},
		{"a P", true, false, "podman", ""},
		{"a P with no hook", false, false, "podman", "Inst podman: a protected package"},
		{"a downgrade", true, true, "hello=2.10-4", "a downgrade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			m.pkgs["ubuntu/resolute"] += pkgStanza("podman", "5.7.0", "podman") + pkgStanza("hello", "2.10-4", "hello4")
			m.vers["podman"] = [2]string{"5.7.0", "podman"}
			if err := m.s.refreshLists(); err != nil {
				t.Fatal(err)
			}
			m.s.cfg.OSProtected = tc.hook
			rep := m.plan(0, request{Target: "os.pkg.install", Now: tc.now, NoReboot: tc.now}, tc.pkg)
			m.wait()
			if ok := rep["ok"] == true; ok != (tc.want == "") || !strings.Contains(str(rep, "error"), tc.want) {
				t.Errorf("%v, want %q", rep, tc.want)
			}
			if d := denial(m.osRig.ask(m.taskFor(t, "claude", 5), "claude", "os.pkg.install", "podman")); tc.hook && !tc.now && d.Code+" "+d.What != "FLOOR_NEVER protected_package" {
				t.Errorf("an agent's ask: %+v", d)
			}
		})
	}
}

// TestOSHealthy: health's os.healthy{gen} from uid 0 has rootd start the one unit that commits, and only for the trial this
// boot runs (#740). A commit that fails leaves the row and the trial for the next report, or the boot deadline.
func TestOSHealthy(t *testing.T) {
	m := newOSSim(t)
	healthy := func(uid uint32, gen string) reply {
		return m.s.admin(request{Op: "os.healthy", Gen: gen}, peer{uid: uid})
	}
	rep := m.plan(0, request{Target: "os.pkg.install", Now: true, NoReboot: true}, "hello")
	id := str(rep, "op")
	m.wait()
	m.did()
	for _, b := range [][2]string{{"gen-3", "boot-1"}, {"gen-4", "boot-1"}, {"gen-3", "boot-2"}} { // no reboot yet, the boot that armed it, a fallback
		m.reboot(b[0], b[1])
		if rep := healthy(0, "gen-4"); rep["ok"] != false || !strings.Contains(str(rep, "error"), "gen-4 is not the trial that this boot runs") {
			t.Errorf("%v: %v", b, rep)
		}
	}
	m.reboot("gen-4", "boot-2")
	for _, tc := range []struct {
		uid uint32
		gen string
	}{{1000, "gen-4"}, {0, ""}, {0, "gen-0x4"}, {0, "4"}} {
		if rep := healthy(tc.uid, tc.gen); rep["reason"] != "bad_request" {
			t.Errorf("os.healthy %q from %d: %v", tc.gen, tc.uid, rep)
		}
	}
	if rep := healthy(0, "gen-3"); rep["ok"] != false || rep["reason"] != nil {
		t.Errorf("another generation: %v", rep)
	}
	if len(m.did()) != 0 {
		t.Error("a refused report ran a unit")
	}
	// the commit fails: the row waits, and the next report tries again
	m.applyErr[gens.ApplyCommit] = errors.New("with its own GRUB settings")
	m.s.commitOS("gen-4")
	if st, _ := m.state(id); st != "executing" || !slices.Equal(m.did(), []string{"commit gen-4"}) || m.trial == nil {
		t.Errorf("after a failed commit: %s", st)
	}
	// a later report while the commit of an earlier one runs starts no second unit, the row ends while that commit still
	// prunes, and what the commit leaves to repair comes after it
	delete(m.applyErr, gens.ApplyCommit)
	running, goOn := make(chan struct{}), make(chan struct{})
	m.during = func(mode string) {
		if mode == gens.ApplyCommit {
			close(running)
			<-goOn
		}
	}
	if rep := healthy(0, "gen-4"); rep["ok"] != true {
		t.Errorf("os.healthy: %v", rep)
	}
	<-running
	m.s.commitOS("gen-4")
	m.committed, m.trial, m.stale = gens.Entry("gen-4", genKernel), nil, "x" // the unit committed, and tells rootd so before its prune
	m.s.settleOS()
	if st, _ := m.state(id); st != "executed" {
		t.Errorf("the row while its commit prunes: %s", st)
	}
	close(goOn)
	var ran []string
	for i := 0; i < 5000 && len(ran) < 2; i++ { // the repair is the last thing the report's goroutine does
		time.Sleep(time.Millisecond)
		ran = append(ran, m.did()...)
	}
	m.s.osUnit.Lock() // it has ended
	if !slices.Equal(ran, []string{"commit gen-4", "fixgrub gen-4"}) {
		t.Errorf("ran %q", ran)
	}
}

// TestTendOS: with no row, os.settled from health has rootd start the unit that the state on disk calls for (#740): --settle
// after a fallback or for a saved_entry that is not the committed entry, --fixgrub for a stale grub.cfg. It leaves a
// running trial, a boot that is not the committed one, and a box another unit works on alone, and a unit that fails alerts
// once.
func TestTendOS(t *testing.T) {
	trial := func(op, boot string) *gens.Pending {
		return &gens.Pending{Gen: "gen-4", Kernel: genKernel, Entry: gens.Entry("gen-4", genKernel), BootID: boot, Op: op, Replaces: "gen-3"}
	}
	for _, tc := range []struct {
		name string
		set  func(m *osSim)
		did  []string
	}{
		{"nothing to do", func(m *osSim) {}, nil},
		{"an emptied grubenv", func(m *osSim) { m.emptied = true }, []string{"settle gen-3"}},
		{"a stale grub.cfg", func(m *osSim) { m.stale = "grub.cfg lists agentbox-gen-2-k" }, []string{"fixgrub gen-3"}},
		{"both", func(m *osSim) { m.emptied, m.stale = true, "x" }, []string{"settle gen-3", "fixgrub gen-3"}},
		{"a new boot loader", func(m *osSim) { m.loader = true }, []string{"settle gen-3"}},
		{"a fallback of a trial with no row", func(m *osSim) { m.trial, m.boot = trial("", "boot-1"), "boot-2" }, []string{"settle gen-4"}},
		{"an armed trial and an emptied grubenv", func(m *osSim) { m.trial, m.emptied = trial("", "boot-1"), true }, []string{"settle gen-3"}},
		{"a trial that runs", func(m *osSim) {
			m.trial, m.gen, m.boot, m.emptied, m.loader, m.stale = trial("", "boot-1"), "gen-4", "boot-2", true, true, "x"
		}, nil},
		{"a boot that is not the committed one", func(m *osSim) { m.gen, m.emptied, m.loader, m.stale = "gen-2", true, true, "x" }, nil},
		{"another os command holds the flock", func(m *osSim) { m.flocked, m.emptied = true, true }, nil},
		{"rootd is stopping", func(m *osSim) { m.s.stopping.Store(true); m.emptied = true }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			tc.set(m)
			m.s.settleOS()
			if got := m.did(); !slices.Equal(got, tc.did) {
				t.Errorf("ran %q, want %q", got, tc.did)
			}
			m.s.settleOS()
			if got := m.did(); len(got) != 0 {
				t.Errorf("a second look ran %q", got)
			}
		})
	}
	m := newOSSim(t)
	m.emptied, m.applyErr[gens.ApplySettle] = true, errors.New("no space left on device")
	if rep := m.s.admin(request{Op: "os.settled", Gen: "gen-3"}, peer{uid: 1000}); rep["reason"] != "bad_request" {
		t.Errorf("os.settled from an admin: %v", rep)
	}
	m.flocked = true
	m.s.settleOS() // another os command works: this look runs nothing, and the next ones do
	m.flocked = false
	m.during = func(string) { m.s.stopping.Store(true) }
	m.s.settleOS() // a stop of rootd ends its systemd-run, not the unit: no failure to alert on
	if got := m.did(); len(got) != 1 || m.alerted("boot state") != 0 {
		t.Errorf("rootd stopped while the unit ran: ran %q, alerts %q", got, m.alerts)
	}
	m.during = nil
	m.s.stopping.Store(false)
	for range 3 {
		m.s.settleOS()
	}
	if got := m.did(); len(got) != 3 || m.alerted("boot state") != 1 {
		t.Errorf("a unit that fails: ran %q, alerts %q", got, m.alerts)
	}
	delete(m.applyErr, gens.ApplySettle)
	m.s.settleOS()
	m.emptied, m.applyErr[gens.ApplySettle] = true, errors.New("again")
	m.s.settleOS()
	if m.alerted("boot state") != 2 {
		t.Errorf("a new failure: alerts %q", m.alerts)
	}
}

// TestOSStatusReply: os.status answers any admin peer with the generations, the OS lock, how far behind the kernel is
// (#116), the update policy and the last maintenance run (#744), which is null before the first (#740).
func TestOSStatusReply(t *testing.T) {
	m := newOSSim(t)
	saved, savedF := gensDir, failedDir
	t.Cleanup(func() { gensDir, failedDir = saved, savedF })
	gensDir, failedDir = filepath.Join(m.dir, "gens"), filepath.Join(m.dir, "failed")
	for _, g := range []string{"gen-2", "gen-3"} {
		os.MkdirAll(filepath.Join(gensDir, g), 0o755)
		os.WriteFile(filepath.Join(gensDir, g, "vmlinuz-"+genKernel), nil, 0o644)
		os.WriteFile(filepath.Join(gensDir, g, "initrd.img-"+genKernel), nil, 0o644)
	}
	status := func() string {
		return string(m.s.lineFrom(sockAdmin, peer{uid: 1000}, []byte(`{"op":"os.status"}`)))
	}
	want := `"generations":[{"booted":false,"committed":false,"gen":2,"kernel":"` + genKernel + `"},{"booted":true,"committed":true,"gen":3,"kernel":"` + genKernel + `"}],` +
		`"kernelLag":{"days":0,"kernel":"` + genKernel + `","newest":null},"lastMaint":null,"ok":true,"osLock":`
	const off = `,"updatePolicy":"off","updatePolicyWhy":"no approver has signed it"}`
	if got := strings.TrimSpace(status()); got != `{`+want+`null`+off {
		t.Errorf("a free box: %s", got)
	}
	c := m.clocked()
	rep := m.plan(0, request{Target: "os.pkg.install", Now: true, NoReboot: true}, "hello")
	m.wait()
	lock := fmt.Sprintf(`{"gen":4,"name":"os.pkg.install","op":"%s","state":"armed","time":%d}`, rep["op"], c.now().UnixMilli())
	if got := strings.TrimSpace(status()); got != `{`+want+lock+off {
		t.Errorf("an armed trial: %s", got)
	}
	booted = func() (string, string, error) { return "", "", os.ErrPermission } // withPlanner restores it
	if got := status(); !strings.Contains(got, `"kernelLag":null`) || !strings.Contains(got, `"ok":true`) {
		t.Errorf("a boot it can't read: %s", got)
	}
}
