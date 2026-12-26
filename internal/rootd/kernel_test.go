package rootd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/secrets"
)

// kernelRig is the OS executor's rig on a box that runs genKernel, whose linux-image-generic brings it the next one, and
// that has read no lists yet, with a clock.
type kernelRig struct {
	*osSim
	c     *fakeClock
	t0    time.Time
	stale bool // the lists keep the Date they have
}

func newKernelRig(t *testing.T) *kernelRig {
	t.Helper()
	r := &kernelRig{osSim: newOSSim(t), t0: time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)}
	r.c = r.clocked()
	r.s.tasks.kernel, r.s.tasks.alert, r.s.tasks.boot = r.s.kernelWhy, r.s.cfg.Alert, "boot-1"
	r.s.osp.snap, r.s.osp.idx, r.s.osp.dates = nil, nil, nil
	r.date = r.t0.Format(time.RFC1123)
	r.meta(t, true)
	r.lists("7.0.0-43")
	return r
}

const kernelStatus = "Package: linux-image-generic\nStatus: install ok installed\nArchitecture: arm64\nVersion: 7.0.0-43.43\n" +
	"Depends: linux-image-7.0.0-43-generic, linux-main-modules-zfs-7.0.0-43-generic, linux-firmware\n\n"

// meta installs linux-image-generic on the box, or removes it.
func (r *kernelRig) meta(t *testing.T, on bool) {
	t.Helper()
	b, err := os.ReadFile(r.s.osp.status)
	st := strings.ReplaceAll(string(b), kernelStatus, "")
	if on {
		st += kernelStatus
	}
	must(t, err, os.WriteFile(r.s.osp.status, []byte(st), 0o644))
}

// kernelStanza is linux-image-generic in a Packages file, at the version that brings kernel abi.
func kernelStanza(abi string) string {
	return strings.Replace(pkgStanza("linux-image-generic", abi+"."+abi[strings.LastIndex(abi, "-")+1:], abi), "\nFilename:",
		fmt.Sprintf("\nSource: linux-meta\nDepends: linux-image-%s-generic, linux-main-modules-zfs-%s-generic, linux-firmware\nFilename:", abi, abi), 1)
}

// lists makes abi the kernel that resolute-security brings.
func (r *kernelRig) lists(abi string) {
	r.pkgs[kernelSuite] = pkgStanza("hello", "2.10-6", "hello6") + kernelStanza(abi)
}

// night is maint.run d days after t0, on lists of that moment unless they are stale, and what it says of the kernel step.
func (r *kernelRig) night(t *testing.T, d float64) string {
	t.Helper()
	now := r.t0.Add(time.Duration(d * float64(day)))
	r.c.set(now.UnixMilli())
	if !r.stale {
		r.date = now.Format(time.RFC1123)
	}
	rep := r.s.maintRun(peer{uid: 0})
	if rep["ok"] != true {
		t.Fatalf("day %v: maint.run: %v", d, rep)
	}
	return fmt.Sprint(rep["kernel"])
}

// sent are the ALERT records of reason, each as its other keys, and the count of queued ntfy alerts that hold has.
func (r *kernelRig) sent(t *testing.T, reason, has string) (recs []string, ntfy int) {
	t.Helper()
	for _, a := range r.records("ALERT", 0) {
		if a["reason"] == reason {
			delete(a, "reason")
			recs = append(recs, fmt.Sprint(a))
		}
	}
	return recs, r.n(t, `SELECT count(*) FROM alert_outbox WHERE title='agentbox: kernel' AND instr(msg, ?)`, has)
}

// refused checks that starting an agent is refused as kernel_stale with a why that holds each of has, or with no has that
// it isn't.
func (r *kernelRig) refused(t *testing.T, name string, has ...string) {
	t.Helper()
	rep := r.s.tasks.kernelGate()
	if (rep != nil) != (len(has) > 0) || rep != nil && (rep["ok"] != false || rep["reason"] != "kernel_stale") ||
		slices.ContainsFunc(has, func(h string) bool { return !strings.Contains(fmt.Sprint(rep["error"]), h) }) {
		t.Errorf("%s: a start: %v, want %q", name, rep, has)
	}
}

// TestKernelStale: a kernel is behind from the box's first sight of any newer signed one, whatever newer ones come after
// it and however often it looks. At 7 days that alerts, once for each kernel the box runs. Past 14 no agent starts, and the
// refusal names the way out. A boot into the newest kernel ends it, and the next newer one counts and alerts afresh.
func TestKernelStale(t *testing.T) {
	r := newKernelRig(t)
	var alerts []string // the days of each so far
	step := func(d float64, has ...string) {
		t.Helper()
		if k := r.night(t, d); k != "checked" {
			t.Errorf("day %v: maint.run's kernel step: %s", d, k)
		}
		if recs, ntfy := r.sent(t, "kernel_stale", "Run agentbox os update"); !slices.Equal(recs, alerts) || ntfy != len(alerts) {
			t.Errorf("day %v: ALERT kernel_stale %v and %d ntfy alerts, want %v", d, recs, ntfy, alerts)
		}
		r.refused(t, fmt.Sprint("day ", d), has...)
	}
	step(0) // resolute-security has the kernel that runs
	r.lists("7.0.0-48")
	step(1)
	r.lists("7.0.0-56")
	step(5)
	step(7.99)
	alerts = []string{"map[days:7]"}
	step(8)
	step(9)
	step(15)
	step(15.01, "kernel 7.0.0-43-generic is old", "14 days ago", "agentbox os update")
	r.s.cfg.KernelFloor = "7.0.0-44"
	r.refused(t, "below the floor too", "below this release's floor 7.0.0-44: no agent starts until agentbox os update")
	r.s.cfg.KernelFloor = ""
	var rows string
	must(t, r.s.db.QueryRow(`SELECT group_concat(flavor || ' ' || version || ' ' || ((first_seen_ms - ?) / 86400000), ', ' ORDER BY first_seen_ms) FROM kernel_seen`,
		r.t0.UnixMilli()).Scan(&rows))
	if rows != "generic 7.0.0-43 0, generic 7.0.0-48 1, generic 7.0.0-56 5" {
		t.Errorf("kernel_seen, each with the day of its first sight: %s", rows)
	}
	if lag := fmt.Sprint(r.s.kernelLag()); lag != "map[days:14 kernel:7.0.0-43-generic newest:7.0.0-56]" {
		t.Errorf("os.status's kernelLag: %s", lag)
	}
	st := r.s.kernelStatus()
	if st["running"] != genKernel || st["newest"] != "7.0.0-56" || st["daysBehind"] != int64(14) || st["lists"] != "2027-01-03T04:14:24Z" || st["agents"] != r.s.kernelWhy() {
		t.Errorf("status's kernel section: %v", st)
	}

	was, boot := booted, func(k string) {
		booted = func() (string, string, error) { return "gen-3", k, nil }
		r.committed = gens.Entry("gen-3", k)
	}
	t.Cleanup(func() { booted = was })
	boot("7.0.0-48-generic") // newer, and behind by itself since day 5
	alerts = append(alerts, "map[days:10]")
	step(15.5)
	step(16)
	boot("7.0.0-56-generic")
	step(17)
	if n := r.n(t, `SELECT count(*) FROM task_alerts`); n != 0 {
		t.Errorf("a current kernel leaves %d task_alerts rows", n)
	}
	r.lists("7.0.0-57")
	step(20)
	alerts = append(alerts, "map[days:7]")
	step(27)
	_, err := r.s.db.Exec(`DROP TABLE kernel_seen`)
	must(t, err)
	r.refused(t, "no kernel_seen", "kernel_seen can't be read")
}

// TestKernelClock: a time that a wrong clock gave corrects itself. A first sight dated ahead moves back once the clock is
// right, or that kernel would never count. A clock behind the lists' own signed Date, as at a boot with a dead battery,
// dates nothing: it would make a kernel, or lists that say nothing of one, look old at once.
func TestKernelClock(t *testing.T) {
	r := newKernelRig(t)
	r.lists("7.0.0-48")
	r.date, r.stale = r.t0.Format(time.RFC1123), true
	r.night(t, 400)
	r.night(t, 1)
	r.night(t, -200)
	r.night(t, 16)
	r.refused(t, "15 days after the clock was right", "15 days ago")

	for _, x := range []struct {
		name   string
		set    func(r *kernelRig)
		nights []float64 // the last one alerts, 7 days after the first right one
	}{
		{"no lists, and a clock that was ahead", func(r *kernelRig) { r.fail = errors.New("no route") }, []float64{400, 1, 7.9, 8.1}},
		{"no kernel in them, and a clock that was behind", func(r *kernelRig) {
			r.date, r.stale = r.t0.Format(time.RFC1123), true
			r.meta(t, false)
		}, []float64{-200, 1, 6.9, 7.1}},
	} {
		r := newKernelRig(t)
		x.set(r)
		for i, d := range x.nights {
			r.night(t, d)
			if recs, _ := r.sent(t, "lists_stale", ""); len(recs) != i/3 || len(recs) > 0 && recs[0] != "map[days:7]" {
				t.Errorf("%s, day %v: ALERT lists_stale %v", x.name, d, recs)
			}
		}
	}
}

// TestKernelDays: both limits are budgets.toml's, or the defaults while it doesn't parse. An alert never comes later than
// the refusals it warns of.
func TestKernelDays(t *testing.T) {
	for _, x := range []struct {
		toml           string
		behind         float64
		alert, refused bool
	}{
		{"kernel.stale_alert_days = 3\nkernel.stale_deny_days = 30\n", 2.9, false, false},
		{"kernel.stale_alert_days = 3\nkernel.stale_deny_days = 30\n", 30, true, false},
		{"kernel.stale_alert_days = 3\nkernel.stale_deny_days = 30\n", 30.1, true, true},
		{"kernel.stale_alert_days = 30\n", 13.9, false, false},
		{"kernel.stale_alert_days = 30\n", 14, true, false},
		{"kernel.stale_deny_days = 0\n", 0, true, false},
		{"kernel.stale_deny_days = 0\n", 0.1, true, true},
		{"kernel.stale_deny_days = 91\n", 14, true, false},
		{"kernel.stale_deny_days = 91\n", 14.1, true, true},
	} {
		r := newKernelRig(t)
		r.budgets(t, x.toml)
		r.lists("7.0.0-48")
		r.night(t, 0)
		r.night(t, x.behind)
		recs, ntfy := r.sent(t, "kernel_stale", "Kernel 7.0.0-43-generic is old")
		if (len(recs) == 1) != x.alert || (ntfy == 1) != x.alert || (r.s.kernelWhy() != "") != x.refused {
			t.Errorf("%q, %v days behind: records %v, %d ntfy alerts, %q; want an alert %v, a refusal %v", x.toml, x.behind, recs, ntfy, r.s.kernelWhy(), x.alert, x.refused)
		}
	}
	// with no newer kernel, limits of 0 days alert and refuse nothing
	r := newKernelRig(t)
	r.budgets(t, "kernel.stale_alert_days = 0\nkernel.stale_deny_days = 0\n")
	r.lists("7.0.0-43")
	r.night(t, 0)
	r.night(t, 1)
	if recs, ntfy := r.sent(t, "kernel_stale", "Kernel 7.0.0-43-generic is old"); len(recs) != 0 || ntfy != 0 || r.s.kernelWhy() != "" {
		t.Errorf("limits of 0 days on the newest kernel: records %v, %d ntfy alerts, %q", recs, ntfy, r.s.kernelWhy())
	}
}

// TestListsStale: a box that can't tell which kernel is newest alerts once that is over 7 days old: by the Date of the
// lists it verified, or with none that name a kernel for it, from the first run that found so. New lists end it.
func TestListsStale(t *testing.T) {
	for _, x := range []struct {
		name         string
		set          func(r *kernelRig, bad bool)
		first, later string // what maint.run then says of the kernel step, before any good lists and after
		again        int    // the second alert's days: from the last good lists, or the first run without
	}{
		{"lists that stay the same", func(r *kernelRig, bad bool) { r.stale = bad }, "checked", "checked", 9},
		{"no mirror that answers", func(r *kernelRig, bad bool) { r.fail = map[bool]error{true: errors.New("no route")}[bad] }, "failed", "checked", 9},
		{"no kernel metapackage", func(r *kernelRig, bad bool) { r.meta(t, !bad) }, "failed", "failed", 8},
	} {
		r := newKernelRig(t)
		step := func(d float64, want string, days ...int) {
			t.Helper()
			if k := r.night(t, d); k != want {
				t.Errorf("%s, day %v: maint.run's kernel step: %s, want %s", x.name, d, k, want)
			}
			var all []string
			for _, n := range days {
				all = append(all, fmt.Sprintf("map[days:%d]", n))
			}
			if recs, ntfy := r.sent(t, "lists_stale", "read no new signed list"); !slices.Equal(recs, all) || ntfy != len(all) {
				t.Errorf("%s, day %v: ALERT lists_stale %v and %d ntfy alerts, want %v", x.name, d, recs, ntfy, all)
			}
		}
		x.set(r, true)
		step(0, x.first)
		step(6.9, x.first)
		step(7.1, x.first, 7)
		step(8, x.first, 7)
		x.set(r, false)
		step(9, "checked", 7)
		if n := r.n(t, `SELECT count(*) FROM task_alerts`); n != 0 {
			t.Errorf("%s: new lists leave %d task_alerts rows", x.name, n)
		}
		x.set(r, true)
		step(10, x.later, 7)
		step(16, x.later, 7)
		step(18, x.later, 7, x.again)
		r.refused(t, x.name) // the box says it can't tell; only a kernel it saw stops agents
	}
}

// TestKernelFloor: agents run on the committed entry and on a trial's own, with a kernel at or above the release's floor.
// On any other boot none starts, nor on one that rootd can't read. ALERT kernel_floor names the entry and says why, once
// for each boot, and so does one ntfy alert. rootd's start checks it, with no planner too.
func TestKernelFloor(t *testing.T) {
	entry := func(gen string) string { return gens.Entry(gen, genKernel) }
	unread := func() (*gens.Pending, error) { return nil, errors.New("pending.json: EOF") }
	for _, x := range []struct {
		name       string
		set        func(r *kernelRig)
		entry, why string // of the alert; "" for a boot that may run agents
	}{
		{"the committed entry", func(r *kernelRig) {}, "", ""},
		{"a trial's own", func(r *kernelRig) { r.gen, r.trial = "gen-4", &gens.Pending{Gen: "gen-4", Entry: entry("gen-4")} }, "", ""},
		{"a trial's own, which health commits while rootd looks", func(r *kernelRig) {
			r.gen, r.trial = "gen-4", &gens.Pending{Gen: "gen-4", Entry: entry("gen-4")}
			committedEntry = func() (string, error) { // the whole commit runs right after this look
				r.mu.Lock()
				defer r.mu.Unlock()
				was := r.committed
				r.committed, r.trial = entry("gen-4"), nil
				return was, nil
			}
		}, "", ""},
		{"the committed entry beside a pending.json it can't read", func(r *kernelRig) { r.s.osb.pending = unread }, "", ""},
		{"below the floor", func(r *kernelRig) { r.s.cfg.KernelFloor = "7.0.0-44" }, entry("gen-3"), "kernel 7.0.0-43-generic is below this release's floor 7.0.0-44"},
		{"a trial below the floor", func(r *kernelRig) {
			r.gen, r.trial, r.s.cfg.KernelFloor = "gen-4", &gens.Pending{Gen: "gen-4", Entry: entry("gen-4")}, "7.0.0-44"
		}, entry("gen-4"), "kernel 7.0.0-43-generic is below this release's floor 7.0.0-44"},
		{"an older generation", func(r *kernelRig) { r.gen = "gen-2" }, entry("gen-2"), "the box booted " + entry("gen-2") + ", not the committed " + entry("gen-3")},
		{"the committed generation's older kernel", func(r *kernelRig) { r.committed = "agentbox-gen-3-7.0.0-48-generic" }, entry("gen-3"),
			"the box booted " + entry("gen-3") + ", not the committed agentbox-gen-3-7.0.0-48-generic"},
		{"another boot beside a pending.json it can't read", func(r *kernelRig) { r.gen, r.s.osb.pending = "gen-4", unread }, entry("gen-4"), "the boot can't be checked: pending.json: EOF"},
		{"no committed entry", func(r *kernelRig) { committedEntry = func() (string, error) { return "", fs.ErrNotExist } }, entry("gen-3"), "the boot can't be checked: file does not exist"},
		{"no /proc", func(r *kernelRig) { booted = func() (string, string, error) { return "", "", fs.ErrPermission } }, "", "the boot can't be checked: permission denied"},
	} {
		r := newKernelRig(t)
		r.s.osp = nil
		x.set(r)
		for i, boot := range []string{"boot-1", "boot-1", "boot-2"} {
			r.s.tasks.boot = boot
			r.s.watchKernel()
			var want []string
			for range min(1, len(x.why)) * (1 + i/2) {
				want = append(want, fmt.Sprintf("map[entry:%s why:%s]", x.entry, x.why))
			}
			if recs, ntfy := r.sent(t, "kernel_floor", "Agents are stopped: "+x.why); !slices.Equal(recs, want) || ntfy != len(want) {
				t.Errorf("%s, look %d: ALERT kernel_floor %q and %d ntfy alerts, want %q", x.name, i+1, recs, ntfy, want)
			}
		}
		switch {
		case x.why == "":
			r.refused(t, x.name)
		case strings.Contains(x.why, "floor"):
			r.refused(t, x.name, x.why, "agentbox os update")
		default:
			r.refused(t, x.name, x.why, "on this boot")
		}
	}
}

// TestKernelGate: while the kernel is too old, neither task.start nor task.new starts a task: each says kernel_stale and
// why, before anything the start would do, and leaves no row, no launch and no record. A task that runs keeps running.
func TestKernelGate(t *testing.T) {
	r := newRig(t)
	r.t.cfg.Accounts = imageAgents{"claude": 70001, "codex": 70002}
	s := &server{db: r.db, tasks: r.t, cfg: Config{Budgets: filepath.Join(t.TempDir(), "none.toml")}}
	runs := ids.New(ids.Task)
	if rep := r.t.start(runs, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	req, err := r.t.newRequest("boxadmin", "codex", 3, time.Hour)
	must(t, err)
	left := func() string {
		var rows, reqs int
		must(t, r.db.QueryRow(`SELECT (SELECT count(*) FROM task_registry), (SELECT count(*) FROM task_requests WHERE task IS NULL)`).Scan(&rows, &reqs))
		return fmt.Sprint(rows, reqs, len(r.launch), len(r.recs()), len(r.calls))
	}
	before := left()
	why := "kernel 7.0.0-43-generic is old"
	r.t.kernel = func() string { return why }
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) {
		t.Error("a refused start scanned the workspace")
		return nil, 0, nil
	}
	for name, start := range map[string]func() reply{
		"a daemon's task.start": func() reply { return r.t.start(ids.New(ids.Task), "codex", "daemon") },
		"an admin's task.start": func() reply { return r.t.start(ids.New(ids.Task), "codex", "admin:"+req) },
		"agentbox task new": func() reply {
			return s.taskAdmin(request{Op: "task.new", Agent: "codex"}, peer{uid: uint32(os.Getuid())})
		},
		"a task new past a scan": func() reply {
			return s.taskAdmin(request{Op: "task.new", Agent: "codex", AckSecrets: 1}, peer{uid: uint32(os.Getuid())})
		},
	} {
		if rep := start(); rep["ok"] != false || rep["reason"] != "kernel_stale" || rep["error"] != why || !slices.Contains(ops.StartRefusals, "kernel_stale") {
			t.Errorf("%s: %v", name, rep)
		}
		if after := left(); after != before {
			t.Errorf("%s left rows, unused requests, launches, records and calls %s, want %s", name, after, before)
		}
	}
	r.t.cfg.SecretScan = nil
	var ended int
	if err := r.db.QueryRow(`SELECT count(*) FROM task_registry WHERE task=? AND ended_at IS NOT NULL`, runs).Scan(&ended); err != nil || ended != 0 {
		t.Errorf("the task that ran has ended: %v", err)
	}
	why = ""
	if rep := r.t.start(ids.New(ids.Task), "codex", "admin:"+req); rep["ok"] != true {
		t.Errorf("a start on a current kernel: %v", rep)
	}
}

// TestKernelTestIndex: AGENTBOX_TEST_KERNEL_INDEX's index stands in for resolute-security's in the kernel step alone. Its
// lists unit fetches from no other origin, and one it can't read is the step's error, with no row.
func TestKernelTestIndex(t *testing.T) {
	r := newKernelRig(t)
	r.lists("7.0.0-48")
	r.tests = []osplan.TestOrigin{{URI: "http://t.example/ubuntu", Suite: "resolute-security", KeyFile: "osplan/testdata/test-key.gpg", Packages: []string{"linux-image-generic"}}}
	r.pkgs["test/resolute-security"] = kernelStanza("7.0.0-99")
	r.s.osp.kernelIndex = &r.tests[0]
	run, last, bad := r.s.osp.run, "", false
	r.s.osp.run = func(u osplan.Unit) error {
		b, err := os.ReadFile(filepath.Join(u.Etc, "sources.list"))
		tb, _ := os.ReadFile(filepath.Join(u.Etc, "sources.list.d", "agentbox-test.list"))
		last = string(b) + string(tb)
		if bad && len(b) == 0 {
			err = errors.New("the test index does not answer")
		}
		return errors.Join(err, run(u))
	}
	bad = true
	if k := r.night(t, 0); k != "failed" || r.n(t, `SELECT count(*) FROM kernel_seen`) != 0 {
		t.Errorf("an index that doesn't answer: the kernel step %s", k)
	}
	bad = false
	if k := r.night(t, 1); k != "checked" || r.n(t, `SELECT count(*) FROM kernel_seen`) != 1 || r.n(t, `SELECT count(*) FROM kernel_seen WHERE version='7.0.0-99'`) != 1 {
		t.Errorf("the test index's kernel is not the one kernel_seen has: the kernel step %s", k)
	}
	r.stale = true
	r.night(t, 9)
	if recs, ntfy := r.sent(t, "lists_stale", "For 8 days"); !slices.Equal(recs, []string{"map[days:8]"}) || ntfy != 1 {
		t.Errorf("a test index 8 days old: ALERT lists_stale %v and %d ntfy alerts", recs, ntfy)
	}
	if n := strings.Count(last, "deb "); n != 1 || !strings.Contains(last, "http://t.example/ubuntu resolute-security main") {
		t.Errorf("the kernel step's lists unit reads %q", last)
	}
	if es, err := os.ReadDir(r.s.osp.work); err != nil || len(es) != 0 {
		t.Errorf("the kernel step leaves %v in the work dir, %v", es, err)
	}
}
