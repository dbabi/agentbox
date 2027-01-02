package rootd

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

const genKernel = "7.0.0-43-generic"

// osSim is the box under the OS executor, on the planner's rig: its boot, its generations and a trial's records, with
// the osbuild-apply@ units and systemctl standing in. log holds each unit run and systemctl verb, in order.
type osSim struct {
	*osRig
	mu        sync.Mutex
	gen, boot string // the booted generation and its boot id
	committed string
	disk      []int
	trial     *gens.Pending
	failed    map[string]*gens.Failed
	free      uint64
	bootDir   uint64
	bootFree  uint64
	active    map[string]bool // units that run
	log       []string
	buildErr  string           // what the next build's result says
	entry     string           // the boot entry it names; "" is gen-M's
	noResult  bool             // the build's unit dies before it writes one
	applyErr  map[string]error // each mode's unit error
	armed     bool             // an arm with an error still armed the trial
	during    func(mode string)
	flocked   bool
	onFlock   func()            // runs as the flock is taken: another OS change was faster
	emptied   bool              // a cut left grubenv empty: no saved_entry
	stale     string            // what gens.StaleGrub says
	loader    bool              // a new boot loader waits for this boot's --settle
	marks     gens.BootMarks    // what the next build's result says of the boot loader
	services  bool              // the next build's plan has ntfy: its result says serviceState
	ctlErr    map[string]error  // each systemctl verb's error
	qgroups   string            // "bad" once a snapshot leaves them inconsistent, for good
	runs      string            // the ActiveState of the active units; "" is active
	unitState map[string]string // each unit's UnitFileState (#743)
	kernel    string            // the newest kernel of each kept generation
	net       gens.Net
	netAfter  string // the last line of log when rootd read net
}

func (m *osSim) add(l string) { m.mu.Lock(); m.log = append(m.log, l); m.mu.Unlock() }

// locked is gens' flock: an osbuild-apply@ unit holds it for its whole run. The caller holds mu.
func (m *osSim) locked() bool {
	for u := range m.active {
		if strings.HasPrefix(u, "osbuild-apply@") {
			return true
		}
	}
	return m.flocked
}

// did is what ran since the last did.
func (m *osSim) did() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.log
	m.log = nil
	return l
}

func newOSSim(t *testing.T) *osSim {
	t.Helper()
	m := &osSim{osRig: newOSRig(t), gen: "gen-3", boot: "boot-1", disk: []int{1, 2, 3}, failed: map[string]*gens.Failed{}, free: 50 << 30, bootDir: 200 << 20,
		bootFree: 3 << 30, active: map[string]bool{}, applyErr: map[string]error{}, ctlErr: map[string]error{}}
	m.committed, m.kernel = gens.Entry("gen-3", genKernel), genKernel
	savedC, savedR := committedEntry, unitRoot
	t.Cleanup(func() { committedEntry, unitRoot = savedC, savedR })
	m.unitDirs(t)
	booted = func() (string, string, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.gen, genKernel, nil } // withPlanner restores it
	committedEntry = func() (string, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.committed, nil }
	m.s.osb = &osBox{dir: filepath.Join(m.dir, "os"),
		pending: func() (*gens.Pending, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.trial, nil },
		failed:  func(g string) (*gens.Failed, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.failed[g], nil },
		bootID:  func() (string, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.boot, nil },
		saved: func() (string, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.emptied {
				return "", nil
			}
			return m.committed, nil
		},
		stale:  func() (string, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.stale, nil },
		loader: func() (bool, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.loader, nil },
		last:   func() (int, error) { m.mu.Lock(); defer m.mu.Unlock(); return slices.Max(m.disk), nil },
		doomed: func(all []int) ([]int, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			return gens.Prune(all, []int{m.committedGen()}, nil), nil
		},
		target: func(g string) (string, string, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			switch n, _ := gens.GenNum(g); {
			case n == m.committedGen():
				return "", g + ": the committed generation", nil
			case !slices.Contains(m.disk, n):
				return "", g + ": not kept", nil
			}
			return m.kernel, "", nil
		},
		flock: func(bool) (func(), error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.locked() {
				return nil, gens.ErrLocked
			}
			if m.onFlock != nil {
				m.onFlock()
			}
			m.flocked = true
			return func() { m.mu.Lock(); m.flocked = false; m.mu.Unlock() }, nil
		},
		free: func() (uint64, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.free, nil },
		boot: func(string) (uint64, uint64, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.bootDir, m.bootFree, nil
		},
		net: func() gens.Net {
			m.mu.Lock()
			defer m.mu.Unlock()
			if n := len(m.log); n > 0 { // a rollback builds nothing before
				m.netAfter = m.log[n-1]
			}
			return m.net
		},
		zone:      func() (*time.Location, error) { return time.UTC, nil },
		apply:     m.apply,
		flockWait: 10 * time.Millisecond, rebootWait: time.Minute}
	m.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		if args[0] == "show" {
			st, unit := "inactive", args[len(args)-1]
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.active[unit] {
				st = cmp.Or(m.runs, "active")
			}
			return []byte("ActiveState=" + st + "\nUnitFileState=" + m.unitState[unit] + "\n"), m.ctlErr["show"]
		}
		m.add("systemctl " + strings.Join(args, " "))
		m.mu.Lock()
		err := m.ctlErr[args[0]]
		for _, u := range args[1:] {
			if args[0] != "start" {
				delete(m.active, u)
			} else if err == nil {
				m.active[u] = true
			}
		}
		m.mu.Unlock()
		if args[0] != "start" && m.during != nil {
			m.during(args[0])
		}
		return nil, err
	}
	m.s.inconsistent = func() (bool, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.qgroups == "bad", nil }
	m.s.qrescan = func() error { return nil }
	if err := m.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	return m
}

// committedGen is the committed generation's number. The caller holds mu.
func (m *osSim) committedGen() int {
	g, _, _ := gens.ParseEntry(m.committed)
	n, _ := gens.GenNum(g)
	return n
}

// unitDirs makes the running generation's unit dirs, with what enables each unit as systemd says it (#743).
func (m *osSim) unitDirs(t *testing.T) {
	t.Helper()
	unitRoot = filepath.Join(m.dir, "root")
	for _, u := range []string{"ssh.service", "nftables.service", "agentbox-firewall.service", "debug-shell.service", "fstrim.timer", "e2scrub_all.timer", "cron.service",
		"getty@.service", "rescue.service", "linked.service"} {
		p := filepath.Join(unitRoot, "usr/lib/systemd/system", u)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(unitRoot, "etc/systemd/system"), 0o755)
	for l, to := range map[string]string{"usr/lib/systemd/system/sshd.service": "ssh.service", "usr/lib/systemd/system/crond.service": "cron.service",
		"etc/systemd/system/linked.service": "/opt/linked.service", "etc/systemd/system/masked.timer": "/dev/null"} {
		if err := os.Symlink(to, filepath.Join(unitRoot, l)); err != nil {
			t.Fatal(err)
		}
	}
	m.unitState = map[string]string{"ssh.service": "enabled", "nftables.service": "enabled", "agentbox-firewall.service": "enabled", "debug-shell.service": "disabled",
		"fstrim.timer": "disabled", "e2scrub_all.timer": "enabled", "cron.service": "enabled", "getty@tty2.service": "disabled", "rescue.service": "static",
		"linked.service": "enabled", "masked.timer": "masked"}
}

// apply is an osbuild-apply@ unit on the stand-in box.
func (m *osSim) apply(u gens.ApplyUnit) error {
	m.add(strings.TrimSpace(strings.Join([]string{u.Mode, u.Gen, u.Action, u.Unit}, " ")))
	if _, err := u.Argv(); err != nil {
		return err
	}
	if m.during != nil {
		m.during(u.Mode)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked() {
		return errors.New("gens' flock is held: the unit would wait for it")
	}
	n, _ := gens.GenNum(u.Gen)
	switch u.Mode {
	case gens.ApplyBuild:
		raw, err := os.ReadFile(filepath.Join(m.s.osb.dir, gens.JobFile(u.Op)))
		if err != nil {
			return err
		}
		if u.Unit != "" {
			var b gens.UnitBound
			if err := json.Unmarshal(raw, &b); err != nil || b.Unit != u.Unit || b.BaseGen != 3 || b.BaseDpkg == "" {
				return fmt.Errorf("the job's unit %+v (%v)", b, err)
			}
		} else if err := m.closureJob(raw, u); err != nil {
			return err
		}
		if m.noResult {
			return errors.New("the unit was killed")
		}
		r := gens.Result{OK: m.buildErr == "", Error: m.buildErr, ServiceState: m.services, BootMarks: m.marks}
		if r.OK {
			r.Entry = cmp.Or(m.entry, gens.Entry(u.Gen, genKernel))
			m.disk = append(m.disk, n)
		}
		j, _ := json.Marshal(r)
		p := filepath.Join(m.s.osb.dir, gens.ResultFile(u.Op))
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, j, 0o600); err != nil {
			return err
		}
		if !r.OK {
			return errors.New("exit status 1")
		}
	case gens.ApplyArm, gens.ApplyRollback:
		if err := m.applyErr[u.Mode]; err != nil && !m.armed {
			return err
		}
		m.trial = &gens.Pending{Gen: u.Gen, Kernel: genKernel, Entry: u.Entry, Plan: cmp.Or(u.Closure, u.Op), BootID: m.boot, Op: u.Op, Replaces: m.gen, NoReboot: u.NoReboot, Base: u.Base, ServiceState: u.ServiceState, BootMarks: u.BootMarks}
	case gens.ApplyServiceSnapshots:
		if m.active["ntfy.service"] || m.active["tailscaled.service"] {
			return errors.New("a snapshot of a service that runs")
		}
	case gens.ApplyCommit:
		if err := m.applyErr[u.Mode]; err != nil {
			return err
		}
		if m.trial == nil || m.trial.Gen != u.Gen || m.gen != u.Gen {
			return fmt.Errorf("no trial of %s is pending", u.Gen)
		}
		m.committed, m.trial, m.emptied = m.trial.Entry, nil, false
	case gens.ApplySettle:
		if err := m.applyErr[u.Mode]; err != nil {
			return err
		}
		if t := m.trial; t != nil && t.BootID != m.boot && t.Gen != m.gen {
			m.failed[t.Gen], m.trial = &gens.Failed{Entry: t.Entry, Op: t.Op, Booted: gens.Entry(m.gen, genKernel)}, nil
		}
		m.emptied, m.loader = false, false
	case gens.ApplyFixGrub:
		if err := m.applyErr[u.Mode]; err != nil {
			return err
		}
		m.stale = ""
	case gens.ApplyDisarm:
		if err := m.applyErr[u.Mode]; err != nil {
			return err
		}
		if m.trial != nil {
			m.failed[u.Gen], m.trial = &gens.Failed{Entry: m.trial.Entry, Op: m.trial.Op, Booted: gens.Entry(m.gen, genKernel)}, nil
		}
		m.disk = slices.DeleteFunc(m.disk, func(d int) bool { return d == n && n > m.committedGen() }) // retention keeps a rollback's
	}
	return m.applyErr[u.Mode]
}

// closureJob checks a package build's unit against its job file and its .debs.
func (m *osSim) closureJob(raw []byte, u gens.ApplyUnit) error {
	b, err := osplan.ParseBound(raw)
	if err != nil || b.ClosureHash != u.Closure {
		return fmt.Errorf("the job's closure %s (%v)", b.ClosureHash, err)
	}
	for _, d := range b.Debs {
		if _, err := os.Stat(filepath.Join(u.Debs, d.File)); err != nil {
			return err
		}
	}
	if u.Reserve != 2<<30 {
		return fmt.Errorf("the build stops at %d bytes free, not at disk.reserve_bytes", u.Reserve)
	}
	return nil
}

// ask has agent ask for an install of pkg in a new task, and returns the ask's id.
func (m *osSim) askFor(t *testing.T, agent, pkg string) string {
	t.Helper()
	d := denial(m.osRig.ask(m.taskFor(t, agent, 5), agent, "os.pkg.install", pkg))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s's os.pkg.install %s: %+v", agent, pkg, d)
	}
	return d.ID
}

func (m *osSim) lock(t *testing.T) osHeld {
	t.Helper()
	l, err := readOSLock(m.s.db)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// reboot is the box down and up again as gen: rootd stops and starts, and a trial's boot id is another boot's.
func (m *osSim) reboot(gen, boot string) {
	m.mu.Lock()
	m.gen, m.boot = gen, boot
	m.mu.Unlock()
	m.s.stopping.Store(false)
}

// TestOSLock: rootd.db holds one OS lock (#29). A row takes it only while it executes, it moves only build, built,
// armed, it goes with the row's final move and not before, and an indeterminate row keeps it. The generation counter only
// grows, whatever is on disk, so no number comes back.
func TestOSLock(t *testing.T) {
	g := newGitRig(t)
	row := func(state string) string {
		t.Helper()
		id := ids.New(ids.Pending)
		if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
			VALUES(?,'t','a','{"name":"os.pkg.install"}','{}',?,?,'executing','',2,1,'run')`, id, id, id); err != nil {
			t.Fatal(err)
		}
		if state != "executing" {
			if _, err := g.s.db.Exec(`UPDATE pending SET state=? WHERE id=?`, state, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	take := func(id, state string) error {
		_, err := g.s.db.Exec(`INSERT INTO os_lock(id, op, plan, gen, state, taken_at) VALUES(1, ?, 'h', 4, ?, 1)`, id, state)
		return err
	}
	held := func() string { l, _ := readOSLock(g.s.db); return l.op + " " + l.state }
	for _, st := range []string{"executed", "indeterminate"} {
		if take(row(st), "build") == nil {
			t.Errorf("a row %s took the lock", st)
		}
	}
	if take("pnd_none", "build") == nil {
		t.Error("no row took the lock")
	}
	id := row("executing")
	if take(id, "armed") == nil {
		t.Error("a lock was taken armed")
	}
	if err := take(id, "build"); err != nil {
		t.Fatal(err)
	}
	if take(row("executing"), "build") == nil {
		t.Error("a second row took the lock")
	}
	if why := g.s.osBusy(); why != id+" holds the OS lock for gen-4 (build)" {
		t.Errorf("osBusy under a held lock: %q", why)
	}
	for _, bad := range []string{`UPDATE os_lock SET state='armed'`, `UPDATE os_lock SET gen=5`, `UPDATE os_lock SET op='pnd_x'`, `DELETE FROM os_lock`} {
		if _, err := g.s.db.Exec(bad); err == nil {
			t.Errorf("%s passed", bad)
		}
	}
	for _, st := range []string{"built", "armed"} {
		if err := g.s.moveOS(id, st); err != nil || held() != id+" "+st {
			t.Errorf("move to %s: %v, %s", st, err, held())
		}
	}
	if g.s.moveOS(id, "built") == nil || g.s.moveOS("pnd_x", "built") == nil {
		t.Error("a move back, or of no holder, passed")
	}
	g.s.db.Exec(`UPDATE pending SET state='indeterminate' WHERE id=?`, id)
	if _, err := g.s.db.Exec(`DELETE FROM os_lock`); err == nil || held() != id+" armed" {
		t.Errorf("an indeterminate row lost its lock: %s (%v)", held(), err)
	}
	for _, st := range []string{"failed", "executed"} { // each a final move, from indeterminate and from executing
		if _, err := g.s.db.Exec(`UPDATE pending SET state=? WHERE id=?`, st, id); err != nil || held() != " " {
			t.Errorf("%s kept the lock: %s (%v)", st, held(), err)
		}
		id = row("executing")
		if err := take(id, "build"); err != nil {
			t.Fatal(err)
		}
	}
	g.s.finish(id, "refused", "BUSY", nil)
	if held() != " " {
		t.Error("a refused row kept the lock")
	}
	gen := func(db *sql.DB, last int) int {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		m, err := nextGen(tx, last)
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct{ last, want int }{{3, 4}, {3, 5}, {0, 6}, {9, 10}, {2, 11}} {
		if m := gen(g.s.db, tc.last); m != tc.want {
			t.Errorf("after %d on disk: gen-%d, want gen-%d", tc.last, m, tc.want)
		}
	}
	for _, bad := range []string{`UPDATE gen_counter SET last=11`, `UPDATE gen_counter SET last=3`, `DELETE FROM gen_counter`, `INSERT INTO gen_counter(id, last) VALUES(2, 1)`} {
		if _, err := g.s.db.Exec(bad); err == nil {
			t.Errorf("%s passed", bad)
		}
	}
	// a second open keeps both
	db, err := OpenDB(filepath.Join(g.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if m := gen(db, 0); m != 12 {
		t.Errorf("after a second open: gen-%d", m)
	}
}

// TestSubvolGens: gen-M is above every subvolume's number too, which rootd reads in btrfs's list (#29).
func TestSubvolGens(t *testing.T) {
	list := "ID 256 gen 9 top level 5 path @gen-1\nID 257 gen 9 top level 5 path @home\nID 300 gen 99 top level 5 path @gen-12\n" +
		"ID 301 gen 99 top level 5 path @gen-07\nID 302 gen 99 top level 300 path @gen-12/var/lib/machines\nID 303 gen 9 top level 5 path @snapshots/gen-40\n"
	if got := subvolGens(list); !slices.Equal(got, []int{1, 12}) {
		t.Errorf("subvolGens = %v", got)
	}
}

// TestOSBusy: while a row holds the OS lock, or a trial is pending, an agent's os ask is BUSY before anything else (#29):
// no P, no admission, no unit, and the reason only in its DENY record. maint.run says busy and changes nothing past its
// lists. A quote reads neither.
func TestOSBusy(t *testing.T) {
	m := newOSSim(t)
	quote := func(task string) string {
		q, _ := json.Marshal(map[string]any{"ops": []any{map[string]any{"name": "os.pkg.install", "args": map[string]any{"packages": []string{"hello"}}}}})
		b, _ := json.Marshal(m.s.taskOp(runOp(m.s, request{Op: "task.op", Name: "ask.quote", Task: task, Agent: "claude", Args: q})))
		return string(b)
	}
	if rep := m.s.maintRun(peer{uid: 0}); rep["os"] != "off" || rep["lists"] != "refreshed" {
		t.Errorf("maint.run on a free box: %v", rep)
	}
	busy := func(name, why string) {
		t.Helper()
		task := m.taskFor(t, "claude", 5)
		rows, units := m.n(t, `SELECT count(*) FROM pending`), m.count(osplan.ModePlan)
		for op, args := range map[string]string{"os.pkg.install": `{"packages":["hello"]}`, "os.pkg.remove": `{"packages":["hello"]}`,
			"os.unit.enable": `{"unit":"fstrim.timer"}`, "os.unit.disable": `{"unit":"cron.service"}`, "os.rollback": `{"gen":1}`} {
			rep := m.s.taskOp(runOp(m.s, request{Op: "task.op", Name: op, Task: task, Agent: "claude", Args: json.RawMessage(args)}))
			if d := denial(rep); d.Code != "BUSY" || d.What != "" {
				t.Errorf("%s: %s: %+v", name, op, d)
			}
			if b, _ := json.Marshal(rep); strings.Contains(string(b), "gen-") {
				t.Errorf("%s: the agent's denial says why: %s", name, b)
			}
		}
		if m.n(t, `SELECT count(*) FROM pending`) != rows || m.count(osplan.ModePlan) != units || m.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
			t.Errorf("%s: a busy ask left a row, a reservation or a unit", name)
		}
		said := map[any]bool{} // of each op's DENY record, which goes to auditd on a goroutine of its own
		eventually(func() bool {
			for _, r := range m.records("DENY", 0) {
				if r["task"] == task {
					said[r["op"]] = strings.Contains(fmt.Sprint(r["detail"]), why)
				}
			}
			return len(said) == 5
		})
		if len(said) != 5 || slices.Contains(slices.Collect(maps.Values(said)), false) {
			t.Errorf("%s: whose DENY record says %q: %v", name, why, said)
		}
		if q := quote(task); !strings.Contains(q, `"cost":"ask_cli"`) {
			t.Errorf("%s: a quote: %s", name, q)
		}
		if rep := m.s.maintRun(peer{uid: 0}); rep["os"] != "busy" || rep["ok"] != true {
			t.Errorf("%s: maint.run: %v", name, rep)
		}
	}
	m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"} // root's own, with no row
	busy("root's trial", "the trial of agentbox-gen-4-k is pending")
	m.trial = nil
	id := m.askFor(t, "codex", "hello")
	m.during = func(mode string) {
		if mode == gens.ApplyBuild {
			m.during = nil
			m.s.db.Exec(`DELETE FROM cas_reservations`) // the asker's own row's
			busy("a build", id+" holds the OS lock for gen-4 (build)")
			m.mu.Lock()
			m.buildErr = "x"
			m.mu.Unlock()
		}
	}
	if rep := m.approve(t, id); rep["state"] != "failed" {
		t.Errorf("the build: %v", rep)
	}
	m.s.osb.pending = func() (*gens.Pending, error) { return nil, errors.New("pending.json: unexpected end") }
	busy("an unreadable pending.json", "is unknown: pending.json")
}

// TestOSRecheck: an approved os row's re-check, in its order (#29): the fence or another OS change is BUSY, too little
// room is BUSY, another base is STALE{stale_base}, and only then does the row take the lock, with gen-M's number, or end
// BUSY. Each refusal takes nothing: no lock, no number, no INTENT, no download.
func TestOSRecheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(m *osSim)
		want string
	}{
		{"the quota fence", func(m *osSim) { m.s.fenced.Store(true) }, "BUSY"},
		{"a trial on another base", func(m *osSim) {
			m.trial, m.gen = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-0"}, "gen-4"
		}, "BUSY"},
		{"no room for the .debs and their files", func(m *osSim) { m.free = 2<<30 + 11 }, "BUSY"},
		{"below the reserve", func(m *osSim) { m.free = 1 << 30 }, "BUSY"},
		{"no room for two boot dirs", func(m *osSim) { m.bootFree = 2*m.bootDir - 1 }, "BUSY"},
		{"no room on another base", func(m *osSim) { m.free, m.gen = 0, "gen-2" }, "BUSY"},
		{"a budgets.toml that does not parse", func(m *osSim) { os.WriteFile(m.s.cfg.Budgets, []byte("x"), 0o644) }, "BUSY"},
		{"the booted generation is not committed", func(m *osSim) { m.committed = gens.Entry("gen-2", genKernel) }, "STALE:stale_base"},
		{"the booted kernel is not the committed one", func(m *osSim) { m.committed = gens.Entry("gen-3", "7.0.0-42-generic") }, "STALE:stale_base"},
		{"another generation is committed and booted", func(m *osSim) { m.gen, m.committed = "gen-2", gens.Entry("gen-2", genKernel) }, "STALE:stale_base"},
		{"apt-mark hold changed the dpkg status", func(m *osSim) {
			b, _ := os.ReadFile(m.s.osp.status)
			os.WriteFile(m.s.osp.status, []byte(strings.Replace(string(b), "install ok", "hold ok", 1)), 0o644)
		}, "STALE:stale_base"},
		{"a build of root holds the flock", func(m *osSim) { m.flocked = true }, "BUSY"},
		{"root armed a trial while the row waited for the flock", func(m *osSim) {
			m.onFlock = func() { m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"} }
		}, "BUSY"},
		{"the bound snapshot is gone", func(m *osSim) {
			m.s.osp.snap = nil
			os.RemoveAll(m.s.osp.dir)
		}, "EFFECT_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			id := m.askFor(t, "claude", "hello")
			release := m.gitRig.hold(t)
			if rep := m.approveOnly(t, m.key, id); rep["state"] != "approved" {
				t.Fatal(rep)
			}
			m.mu.Lock() // the runner is held already, and only a file lets it go on
			m.s.osp.mu.Lock()
			tc.set(m)
			m.s.osp.mu.Unlock()
			m.mu.Unlock()
			release()
			m.wait()
			st, reason := m.state(id)
			if st != "refused" || reason != tc.want || m.intents(id) != 0 {
				t.Errorf("%s %s with %d INTENTs, want refused %s with none", st, reason, m.intents(id), tc.want)
			}
			if l := m.lock(t); l.op != "" || m.n(t, `SELECT last FROM gen_counter`) != 0 {
				t.Errorf("a refusal took %+v", l)
			}
			if len(m.did()) != 0 || m.count(osplan.ModeDebs) != 0 || m.n(t, `SELECT count(*) FROM cas`) != 0 {
				t.Error("a refusal ran a unit or downloaded")
			}
		})
	}
	// the room: 6 bytes of .deb and 6 more installed, as the stanza gives no Installed-Size
	m := newOSSim(t)
	m.free = 2<<30 + 12
	m.disk = []int{3, 8} // a number on disk, above the counter
	id := m.askFor(t, "claude", "hello")
	m.during = func(string) { m.s.stopping.Store(true) }
	if rep := m.approve(t, id); rep["state"] != "executing" {
		t.Errorf("with just enough room: %v", rep)
	}
	if l := m.lock(t); l.op != id || l.gen != 9 || l.state != "built" || l.plan == "" || m.n(t, `SELECT last FROM gen_counter`) != 9 {
		t.Errorf("the lock %+v", l)
	}
}

// TestOSExecute: an approved os.pkg.install runs to its end (#29): its INTENT, the download, the build, then the arm and
// the reboot, in that order, with the lock at each step. The arm records what the network gives the base, read right
// after the build, before anything on the base stops (#741). The row stays executing across the reboot, holding the OS,
// until the trial committed: then it is executed with {gen: M}, the lock and the .debs go, and the next row
// builds the next number.
func TestOSExecute(t *testing.T) {
	m := newOSSim(t)
	m.net = gens.Net{Route: true, Tailscale: true}
	m.marks = gens.BootMarks{BootChain: true, NewKernel: true}
	id := m.askFor(t, "claude", "hello")
	old := []string{filepath.Join(m.s.osb.dir, gens.ResultFile("pnd_old")), filepath.Join(m.s.osb.dir, gens.JobFile("pnd_old"))} // an ended row's
	for _, f := range old {
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, nil, 0o600)
	}
	states := map[string]string{}
	m.during = func(step string) {
		states[step] = m.lock(t).state
		if m.intents(id) != 1 || m.count(osplan.ModeDebs) != 1 {
			t.Errorf("at %s: %d INTENTs, %d downloads", step, m.intents(id), m.count(osplan.ModeDebs))
		}
		if step == "reboot" {
			m.s.stopping.Store(true) // the shutdown stops rootd
		}
	}
	rep := m.approve(t, id)
	if rep["state"] != "executing" || rep["ok"] != false {
		t.Fatalf("the approved row: %v", rep)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) {
		t.Errorf("ran %q", got)
	}
	if want := map[string]string{"build": "build", "arm": "built", "reboot": "armed"}; !maps.Equal(states, want) {
		t.Errorf("the lock at each step %v, want %v", states, want)
	}
	if l := m.lock(t); l.op != id || l.state != "armed" || m.trial == nil || m.trial.Op != id || m.trial.Plan != l.plan || m.trial.Replaces != "gen-3" {
		t.Errorf("the lock %+v, the trial %+v", l, m.trial)
	}
	if want := (gens.BootMarks{BootChain: true, NewKernel: true, Signed: true}); m.trial.BootMarks != want {
		t.Errorf("a signed row's trial: %+v, want %+v", m.trial.BootMarks, want)
	}
	if b := m.trial.Base; b == nil || *b != m.net || m.netAfter != "build gen-4" {
		t.Errorf("the trial's base %+v, want %+v; read after %q, want right after the build", b, m.net, m.netAfter)
	}
	for _, f := range append(old, filepath.Join(m.s.osb.dir, gens.JobFile(id))) {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s stayed", f)
		}
	}
	// the trial boots: rootd's start, the sweep and health's first settle all find it waiting
	m.during = nil
	m.reboot("gen-4", "boot-2")
	m.s.reconcileStart()
	m.s.settleOS()
	m.s.sweep()
	if st, _ := m.state(id); st != "executing" || m.lock(t).state != "armed" || len(m.did()) != 0 {
		t.Fatalf("the row in its trial: %s", st)
	}
	other := m.taskFor(t, "codex", 5)
	if d := denial(m.osRig.ask(other, "codex", "os.pkg.install", "jq")); d.Code != "BUSY" {
		t.Errorf("an ask during the trial: %+v", d)
	}
	// the trial commits: committed names gen-4, pending.json goes, os.settled
	m.committed, m.trial = gens.Entry("gen-4", genKernel), nil
	if rep := m.s.admin(request{Op: "os.settled", Gen: "gen-4"}, peer{uid: 1000}); rep["reason"] != "bad_request" {
		t.Errorf("os.settled from an admin: %v", rep)
	}
	if st, _ := m.state(id); st != "executing" {
		t.Fatalf("an admin's os.settled settled the row: %s", st)
	}
	if out := string(m.s.lineFrom(sockAdmin, peer{uid: 0}, []byte(`{"op":"os.settled","gen":"gen-99"}`))); !strings.Contains(out, `"ok":true`) {
		t.Errorf("os.settled: %s", out)
	}
	for i := 0; i < 500; i++ {
		if st, _ := m.state(id); st != "executing" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var result string
	m.s.db.QueryRow(`SELECT state || ' ' || coalesce(result, '') FROM pending WHERE id=?`, id).Scan(&result)
	if result != `executed {"gen":4}` || m.lock(t).op != "" || m.held(t, id) != 0 || len(m.did()) != 0 {
		t.Errorf("the row %s, the lock %+v, %d CAS holds", result, m.lock(t), m.held(t, id))
	}
	if r := m.body("RESULT", id); r["status"] != "executed" || fmt.Sprint(r["outputs"]) != "map[gen:4]" {
		t.Errorf("RESULT %v", r)
	}
	// the next one: its base is gen-4 now
	next := m.askFor(t, "codex", "jq")
	m.during = func(string) { m.s.stopping.Store(true) }
	m.approve(t, next)
	if l := m.lock(t); l.op != next || l.gen != 5 {
		t.Errorf("the next lock %+v", l)
	}
}

// TestOSUnsigned: a row that runs without an approver's signature, as the nightly update's does (#744), arms a trial that
// is not signed either, so its commit writes no boot loader (#742).
func TestOSUnsigned(t *testing.T) {
	m := newOSSim(t)
	m.marks = gens.BootMarks{BootChain: true}
	m.during = func(step string) {
		if step == "reboot" {
			m.s.stopping.Store(true) // the shutdown stops rootd
		}
	}
	id := m.askFor(t, "claude", "hello")
	if _, err := m.s.db.Exec(`UPDATE pending SET state='approved', signer='boxadmin:ssh', approved_at=? WHERE id=?`, time.Now().UnixMilli(), id); err != nil {
		t.Fatal(err)
	}
	m.s.execute(id)
	if m.trial == nil || m.trial.BootMarks != m.marks {
		t.Errorf("the trial %+v, want its marks as the build's: %+v", m.trial, m.marks)
	}
}

// TestOSEffectFails: whatever stops an os row between its INTENT and the reboot discards gen-M, fails the row
// EFFECT_FAILED and frees the lock, with no reboot (#29): a failed download, a failed build, whose reason only the DENY
// record and the admin see, a base that changed since the re-check, an arm that failed, also one that may have landed,
// and a reboot that never came. While gen-M may still be armed the row stays executing, and the next sweep ends it.
func TestOSEffectFails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		set    func(m *osSim)
		did    []string
		detail string
	}{
		{"the download", func(m *osSim) { m.debs = map[string]string{"hello_2.10-6_arm64.deb": "hello7"} }, []string{"disarm gen-4"}, "does not match the signed index"},
		{"the dpkg status before the download", func(m *osSim) {
			m.s.cfg.OSHold = filepath.Join(m.dir, "hold")
			os.MkdirAll(m.s.cfg.OSHold, 0o700)
			os.WriteFile(filepath.Join(m.s.cfg.OSHold, "fetch"), nil, 0o600)
			go func() {
				for m.lock2() == "" {
					time.Sleep(time.Millisecond)
				}
				os.WriteFile(m.s.osp.status, []byte("Package: x\n"), 0o644)
				os.Remove(filepath.Join(m.s.cfg.OSHold, "fetch"))
			}()
		}, []string{"disarm gen-4"}, "dpkg status is not the one its plan bound"},
		{"the build", func(m *osSim) { m.buildErr = "initrd gate: no btrfs.ko\x1b[2J" }, []string{"build gen-4", "disarm gen-4"}, `initrd gate: no btrfs.ko\x1b[2J`},
		{"a build killed before its result", func(m *osSim) { m.noResult = true }, []string{"build gen-4", "disarm gen-4"}, "the unit was killed"},
		{"a unit that fails after its result", func(m *osSim) { m.applyErr[gens.ApplyBuild] = errors.New("RuntimeMaxSec") }, []string{"build gen-4", "disarm gen-4"}, "RuntimeMaxSec"},
		{"a build that names another generation's entry", func(m *osSim) { m.entry = gens.Entry("gen-2", genKernel) }, []string{"build gen-4", "disarm gen-4"}, "as gen-4's entry"},
		{"the dpkg status during the build", func(m *osSim) {
			m.during = func(mode string) {
				if mode == gens.ApplyBuild {
					os.WriteFile(m.s.osp.status, []byte("Package: x\n"), 0o644)
				}
			}
		}, []string{"build gen-4", "disarm gen-4"}, "stale_base: the dpkg status hashes to"},
		{"the arm", func(m *osSim) { m.applyErr[gens.ApplyArm] = errors.New("no entry") }, []string{"build gen-4", "arm gen-4", "disarm gen-4"}, "no entry"},
		{"an arm that may have landed", func(m *osSim) { m.applyErr[gens.ApplyArm], m.armed = errors.New("cut"), true },
			[]string{"build gen-4", "arm gen-4", "disarm gen-4"}, "cut"},
		{"no reboot comes", func(m *osSim) { m.s.osb.rebootWait = 10 * time.Millisecond }, []string{"build gen-4", "arm gen-4", "systemctl reboot", "disarm gen-4"}, "no reboot came within"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			id := m.askFor(t, "claude", "hello")
			tc.set(m)
			rep := m.approve(t, id)
			if rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || !strings.Contains(fmt.Sprint(rep["error"]), tc.detail) {
				t.Errorf("%v, want failed EFFECT_FAILED with %q", rep, tc.detail)
			}
			if got := m.did(); !slices.Equal(got, tc.did) {
				t.Errorf("ran %q, want %q", got, tc.did)
			}
			if l := m.lock(t); l.op != "" || m.trial != nil || slices.Contains(m.disk, 4) || m.held(t, id) != 0 {
				t.Errorf("the lock %+v, the trial %+v, disk %v, %d CAS holds", l, m.trial, m.disk, m.held(t, id))
			}
			if r := m.body("RESULT", id); r["status"] != "failed" || r["errorCode"] != "EFFECT_FAILED" || r["detail"] != nil {
				t.Errorf("RESULT %v", r)
			}
			if m.n(t, `SELECT last FROM gen_counter`) != 4 {
				t.Error("the discarded number may come back")
			}
		})
	}
	// a disarm that fails while the trial is armed keeps the row and the lock, and the next sweep ends both
	m := newOSSim(t)
	m.s.osb.rebootWait = 10 * time.Millisecond
	id := m.askFor(t, "claude", "hello")
	m.applyErr[gens.ApplyDisarm] = errors.New("the flock")
	if rep := m.approve(t, id); rep["state"] != "executing" || m.lock(t).op != id {
		t.Errorf("a row whose trial may still boot: %v, the lock %+v", rep, m.lock(t))
	}
	m.s.sweep()
	if st, _ := m.state(id); st != "executing" {
		t.Errorf("after a sweep whose disarm fails: %s", st)
	}
	delete(m.applyErr, gens.ApplyDisarm)
	m.s.sweep()
	if st, reason := m.state(id); st != "failed" || reason != "EFFECT_FAILED" || m.lock(t).op != "" || m.trial != nil {
		t.Errorf("after a sweep: %s %s, the lock %+v", st, reason, m.lock(t))
	}
	// one that fails once nothing is armed ends the row: the next build's prune deletes what is left. A line break in what
	// the build says, as a file a package made can have in its name, starts no line of rootd's log
	m = newOSSim(t)
	id = m.askFor(t, "claude", "hello")
	m.buildErr, m.applyErr[gens.ApplyDisarm] = "a unit\npending pnd_x: approved", errors.New("btrfs")
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if rep := m.approve(t, id); rep["state"] != "failed" || m.lock(t).op != "" {
		t.Errorf("a leftover that can't boot: %v, the lock %+v", rep, m.lock(t))
	}
	if l := logs.String(); strings.Contains(l, "\npending pnd_x") || !strings.Contains(l, `gen-4: a unit\npending pnd_x: approved`) {
		t.Errorf("the log of a build whose error has a line break:\n%s", l)
	}
}

// lock2 is the lock's holder, read with no test to fail: for a goroutine.
func (m *osSim) lock2() string { l, _ := readOSLock(m.s.reader()); return l.op }

// TestOSReconcile: an executing os row settles from the lock, the units and the records on disk that name it, at rootd's
// start and each sweep (#29). It never builds, arms or reboots: a built or armed generation whose reboot never came is
// discarded, after what still builds it stops; a trial that runs waits; one the box fell back from is settled and pruned
// (#740), once no other unit works; a committed one is executed.
func TestOSReconcile(t *testing.T) {
	type sim = osSim
	entry4 := gens.Entry("gen-4", genKernel)
	arm := func(m *sim, op string) {
		m.trial = &gens.Pending{Gen: "gen-4", Kernel: genKernel, Entry: entry4, BootID: "boot-1", Op: op, Replaces: "gen-3"}
	}
	runs := func(m *sim) { m.active["osbuild-apply@gen-4.service"] = true }
	stopped := []string{"systemctl stop osbuild-apply@gen-4.service", "disarm gen-4"}
	for _, tc := range []struct {
		name, lock string
		set        func(m *sim, id string)
		did        []string
		state      string // the row's: executing waits
		after      string // the lock's, when it stays
		detail     string
	}{
		{"rootd stopped before the build ended", "build", func(m *sim, id string) {
			runs(m)
			m.active["osbuild-fetch@debs-"+id+".service"] = true
		}, []string{"systemctl stop osbuild-fetch@debs-ID.service", "systemctl stop osbuild-apply@gen-4.service", "disarm gen-4"}, "failed", "", "never armed"},
		{"a power cut after the INTENT", "build", func(m *sim, _ string) { m.boot = "boot-2" }, []string{"disarm gen-4"}, "failed", "", "never armed"},
		{"rootd stopped before the arm", "built", func(m *sim, _ string) {}, []string{"disarm gen-4"}, "failed", "", "never armed"},
		{"rootd stopped while the arm's unit runs", "built", func(m *sim, _ string) { runs(m) }, stopped, "failed", "", "never armed"},
		{"rootd stopped while the arm's unit ends", "built", func(m *sim, id string) { arm(m, id); runs(m) }, stopped, "failed", "", "no reboot came"},
		{"armed and rootd stopped before the reboot", "armed", func(m *sim, id string) { arm(m, id) }, []string{"disarm gen-4"}, "failed", "", "no reboot came"},
		{"armed and rootd stopped before the lock moved", "built", func(m *sim, id string) { arm(m, id) }, []string{"disarm gen-4"}, "failed", "", "no reboot came"},
		{"the trial runs", "armed", func(m *sim, id string) { arm(m, id); m.gen, m.boot = "gen-4", "boot-2" }, nil, "executing", "armed", ""},
		{"the trial runs after a cut before the lock moved", "built", func(m *sim, id string) { arm(m, id); m.gen, m.boot = "gen-4", "boot-2" }, nil, "executing", "armed", ""},
		{"the box fell back", "armed", func(m *sim, id string) { arm(m, id); m.boot = "boot-3" }, []string{"settle gen-4", "disarm gen-4"}, "failed", "", "the box ran agentbox-gen-3-" + genKernel + " instead"},
		{"the box fell back and another unit works", "armed", func(m *sim, id string) { arm(m, id); m.boot, m.flocked = "boot-3", true }, nil, "executing", "armed", ""},
		{"the box fell back and the settle fails", "armed", func(m *sim, id string) {
			arm(m, id)
			m.boot, m.applyErr[gens.ApplySettle] = "boot-3", errors.New("no space left on device")
		}, []string{"settle gen-4"}, "executing", "armed", ""},
		{"never armed and another unit works", "built", func(m *sim, _ string) { m.flocked = true }, nil, "executing", "built", ""},
		{"a commit is under way", "armed", func(m *sim, id string) {
			arm(m, id)
			runs(m)
			m.gen, m.boot, m.committed = "gen-4", "boot-2", entry4
		}, nil, "executing", "armed", ""},
		{"the trial failed", "armed", func(m *sim, id string) {
			m.boot, m.failed["gen-4"] = "boot-3", &gens.Failed{Entry: entry4, Op: id, Booted: "agentbox-gen-3-k"}
		}, []string{"disarm gen-4"}, "failed", "", "the box ran agentbox-gen-3-k instead"},
		{"the trial failed and its settle's unit still runs", "armed", func(m *sim, id string) {
			m.boot, m.failed["gen-4"] = "boot-3", &gens.Failed{Entry: entry4, Op: id, Booted: "agentbox-gen-3-k"}
			runs(m)
		}, nil, "executing", "armed", ""},
		{"the trial committed", "armed", func(m *sim, _ string) { m.gen, m.boot, m.committed = "gen-4", "boot-2", entry4 }, nil, "executed", "", ""},
		{"the trial committed and its commit's unit still prunes", "armed", func(m *sim, _ string) {
			m.gen, m.boot, m.committed = "gen-4", "boot-2", entry4
			runs(m)
		}, nil, "executed", "", ""},
		{"the trial committed and a later boot fell elsewhere", "armed", func(m *sim, _ string) { m.boot, m.committed = "boot-4", entry4 }, nil, "executed", "", ""},
		{"a failed record of another row", "built", func(m *sim, _ string) { m.failed["gen-4"] = &gens.Failed{Entry: entry4, Op: "pnd_x"} }, []string{"disarm gen-4"}, "failed", "", "never armed"},
		{"another trial is pending", "built", func(m *sim, _ string) { arm(m, "") }, nil, "executing", "built", ""},
		{"rootd is stopping", "built", func(m *sim, _ string) { m.s.stopping.Store(true) }, nil, "executing", "built", ""},
		{"the records can not be read", "built", func(m *sim, _ string) {
			m.s.osb.failed = func(string) (*gens.Failed, error) { return nil, errors.New("failed/gen-4.json") }
		}, nil, "executing", "built", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			id := m.askFor(t, "claude", "hello")
			goOn := make(chan struct{})
			m.during = func(string) { // the rootd that builds it stops: while its unit runs, or once it ended
				m.s.stopping.Store(true)
				if tc.lock == "build" {
					<-goOn
				}
			}
			if rep := m.approve(t, id); rep["state"] != "executing" {
				t.Fatal(rep)
			}
			t.Cleanup(func() { close(goOn) })
			m.during = nil
			m.s.stopping.Store(false)
			if tc.lock == "armed" {
				if err := m.s.moveOS(id, "armed"); err != nil {
					t.Fatal(err)
				}
			}
			m.did()
			m.disk = []int{1, 2, 3, 4}
			tc.set(m, id)
			m.s.settleOS()
			for i := range tc.did {
				tc.did[i] = strings.Replace(tc.did[i], "debs-ID", "debs-"+id, 1)
			}
			if got := m.did(); !slices.Equal(got, tc.did) {
				t.Errorf("ran %q, want %q", got, tc.did)
			}
			st, reason := m.state(id)
			l := m.lock(t)
			if st != tc.state || l.state != tc.after || st == "failed" && (reason != "EFFECT_FAILED" || slices.Contains(m.disk, 4) || m.trial != nil) {
				t.Errorf("%s %s, the lock %+v, disk %v; want %s with the lock %q", st, reason, l, m.disk, tc.state, tc.after)
			}
			if tc.detail != "" && !eventually(func() bool { // the DENY record goes to auditd on its own goroutine
				m.s.denyTask.Flush(ids.Task)
				return slices.ContainsFunc(m.records("DENY", 0), func(r map[string]any) bool { return strings.Contains(fmt.Sprint(r["detail"]), tc.detail) })
			}) {
				t.Errorf("no DENY record says %q", tc.detail)
			}
		})
	}
	// an INTENT with no lock, which no rootd writes: failed, and nothing runs
	m := newOSSim(t)
	id := m.askFor(t, "claude", "hello")
	m.during = func(string) { m.s.stopping.Store(true) }
	m.approve(t, id)
	m.s.stopping.Store(false)
	m.did()
	m.s.db.Exec(`DROP TRIGGER os_lock_free`)
	m.s.db.Exec(`DELETE FROM os_lock`)
	m.s.settleOS() // no row holds the lock: the sweep looks at each executing row
	m.s.sweep()
	if st, reason := m.state(id); st != "failed" || reason != "EFFECT_FAILED" || len(m.did()) != 0 {
		t.Errorf("no lock: %s %s", st, reason)
	}
}

// TestArmedAlert: a trial that waits for root's reboot, also an earlier release's, which has no row, alerts once a day
// until a reboot tries it (#29, #740). Any other row's trial, and one a boot already tried, alert nothing.
func TestArmedAlert(t *testing.T) {
	m := newOSSim(t)
	c := m.clocked()
	alerts := func() (n int) {
		m.gitRig.mu.Lock()
		defer m.gitRig.mu.Unlock()
		for _, a := range m.alerts {
			if strings.Contains(a, "waits for a reboot") {
				n++
			}
		}
		return n
	}
	at := filepath.Join(m.s.osb.dir, "pending.json")
	os.MkdirAll(m.s.osb.dir, 0o700)
	os.WriteFile(at, nil, 0o600)
	os.Chtimes(at, c.now(), c.now())
	hour := time.Hour.Milliseconds()
	m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"}
	for _, tc := range []struct{ add, want int64 }{{0, 0}, {23, 0}, {2, 1}, {1, 1}, {22, 1}, {2, 2}} {
		c.add(tc.add * hour)
		m.s.sweep()
		if got := alerts(); int64(got) != tc.want {
			t.Errorf("%d h later: %d alerts, want %d", tc.add, got, tc.want)
		}
	}
	want := 2
	for _, tc := range []struct {
		p      *gens.Pending
		alerts int
	}{
		{&gens.Pending{Gen: "gen-4", BootID: "boot-1", Op: "pnd_1"}, 0},
		{&gens.Pending{Gen: "gen-4", BootID: "boot-1", Op: "pnd_1", NoReboot: true}, 1},
		{&gens.Pending{Gen: "gen-4", BootID: "boot-0"}, 0},
		{&gens.Pending{Gen: "gen-4", BootID: "boot-0", Op: "pnd_1", NoReboot: true}, 0},
		{nil, 0},
	} {
		c.add(48 * hour)
		m.trial = tc.p
		m.s.armedAlert()
		if want += tc.alerts; alerts() != want {
			t.Errorf("%+v: %d alerts, want %d", tc.p, alerts(), want)
		}
	}
}

// TestOSStatus: agentbox status and the login banner say what holds the OS and what is lost with it (§3.2, #29), and the
// banner says nothing while nothing does, or when rootd.db can't be read, which it never makes.
func TestOSStatus(t *testing.T) {
	m := newOSSim(t)
	saved := hostOS
	t.Cleanup(func() { hostOS = saved })
	hostOS = *m.s.osb
	path := filepath.Join(m.dir, "rootd.db")
	status := func() map[string]any {
		s, _ := m.s.admin(request{Op: "status"}, peer{uid: 0})["os"].(map[string]any)
		return s
	}
	if s := status(); s["lock"] != "free" || len(s) != 1 || OSBanner(path) != "" {
		t.Errorf("a free box: %v, banner %q", s, OSBanner(path))
	}
	m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"}
	if s, b := status(), OSBanner(path); s["lock"] != "free, but the trial of agentbox-gen-4-k is pending" ||
		b != "OS lock\n  free, but the trial of agentbox-gen-4-k is pending\n  edits in /etc and manual apt runs made now are lost when gen-4 commits\n" {
		t.Errorf("root's trial: %v, banner %q", s, b)
	}
	m.trial = nil
	id := m.askFor(t, "claude", "hello")
	m.during = func(string) { m.s.stopping.Store(true) }
	m.approve(t, id)
	s, b := status(), OSBanner(path)
	if !strings.HasPrefix(fmt.Sprint(s["lock"]), id+" (os.pkg.install) holds it for gen-4: built, since 20") || s["warning"] != "edits in /etc and manual apt runs made now are lost when gen-4 commits" ||
		!strings.Contains(b, id) || !strings.Contains(b, fmt.Sprint(s["warning"])) {
		t.Errorf("a build: %v, banner %q", s, b)
	}
	m.gen = "gen-4"
	if s := status(); s["warning"] != "edits in /etc and manual apt runs made now are lost if gen-4 falls back" {
		t.Errorf("the trial's boot: %v", s)
	}

	// the last trial that failed was an update of agentbox (#1167), until a later change is kept
	m.gen = "gen-3"
	for _, tc := range []struct {
		committed, plan, want string
	}{
		{"gen-3", "agentbox 0.0.2", "the update to agentbox 0.0.2 failed at 2027-01-02T03:04:05Z, and the release from before runs again, with its data"},
		{"gen-3", "pnd_1", ""},
		{"gen-6", "agentbox 0.0.2", ""},
	} {
		for _, g := range []string{"gen-4", "gen-5"} { // 4 is an older one
			os.MkdirAll(filepath.Join(m.dir, "os/failed"), 0o700)
			os.WriteFile(filepath.Join(m.dir, "os/failed", g+".json"), nil, 0o600)
		}
		m.committed = gens.Entry(tc.committed, genKernel)
		m.failed["gen-4"], m.failed["gen-5"] = &gens.Failed{Plan: "agentbox 0.0.1"}, &gens.Failed{Plan: tc.plan, At: "2027-01-02T03:04:05Z"}
		if s := status(); tc.want != "" && s["update"] != tc.want || tc.want == "" && s["update"] != nil {
			t.Errorf("%+v: %v", tc, s)
		}
	}

	none := filepath.Join(m.dir, "none.db")
	if b := OSBanner(none); b != "" {
		t.Errorf("no rootd.db: %q", b)
	}
	if _, err := os.Stat(none); err == nil {
		t.Error("the banner made a rootd.db")
	}
}
