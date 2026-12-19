package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
)

// #79: inconsistent qgroups freeze every agent slice and refuse writing ops BUSY with one alert; a failed rescan keeps
// the fence; only a rescan that leaves the flag at 0 thaws, and reads still pass while it is up. #311: agentbox-git
// freezes too, and the admin ops whose effect runs in it, an approval and remote.set, are BUSY with no call to it.
// #746: so does every live app's slice, and a retired app's is left alone.
func TestQuotaFence(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cg := t.TempDir()
	a, err := accounts.Add(db, "claude", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	web := testApp(t, db, "claude", "a") // the app the fence test's write names
	accounts.Add(db, "gone", 0, time.Now())
	old := testApp(t, db, "gone", "old")
	if _, err := accounts.Retire(db, "gone", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	sliceOf := func(uid int) string { return filepath.Join(cg, "user.slice", "user-"+strconv.Itoa(uid)+".slice") }
	slice, appSlice, oldSlice := sliceOf(a.UID()), sliceOf(web.UID()), sliceOf(old.UID())
	for _, d := range []string{slice, appSlice, oldSlice} {
		if err := os.MkdirAll(d, 0o755); err != nil || os.WriteFile(filepath.Join(d, "cgroup.freeze"), []byte("0"), 0o644) != nil {
			t.Fatal(err)
		}
	}
	proxy := filepath.Join(cg, "system.slice", ProxyUnit) // the proxy fills data/cache (§6.2), so it freezes too
	gitcg := filepath.Join(cg, "system.slice", GitUnit)   // and agentbox-git writes git/ (#311)
	for _, d := range []string{proxy, gitcg} {
		if err := os.MkdirAll(d, 0o755); err != nil || os.WriteFile(filepath.Join(d, "cgroup.freeze"), []byte("0"), 0o644) != nil {
			t.Fatal(err)
		}
	}
	frozen := func() string {
		b, _ := os.ReadFile(filepath.Join(slice, "cgroup.freeze"))
		p, _ := os.ReadFile(filepath.Join(proxy, "cgroup.freeze"))
		w, _ := os.ReadFile(filepath.Join(appSlice, "cgroup.freeze"))
		if o, _ := os.ReadFile(filepath.Join(oldSlice, "cgroup.freeze")); string(o) != "0" {
			return "the retired app's slice " + string(o)
		}
		if g, _ := os.ReadFile(filepath.Join(gitcg, "cgroup.freeze")); string(p) != string(b) || string(g) != string(b) || string(w) != string(b) {
			return "slice " + string(b) + ", app " + string(w) + ", proxy " + string(p) + ", git " + string(g)
		}
		return string(b)
	}
	flag, rescanErr, rescans, limits := true, errors.New("no space"), 0, 0
	var alerts atomic.Int32
	var gitCalls []any
	clean := func(map[string]any) (*auditReply, error) {
		return &auditReply{OK: true, View: &struct {
			Subjects []taintSubject `json:"subjects"`
		}{}}, nil
	}
	s := &server{db: db, tasks: &tasks{query: clean}, cfg: Config{Tasks: TaskConfig{Cgroup: cg}, Alert: func(_, _ string) error { alerts.Add(1); return nil },
		TestWrite: func(string, map[string]any) (map[string]any, error) { return nil, nil }, Version: "0.6.0", UpdatePolicy: filepath.Join(cg, "update-policy")},
		audit: func(map[string]any) error { return nil },
		auditQ: func(map[string]any) (map[string]any, error) { // the head a run row's P names (#351)
			return map[string]any{"ok": true, "head": map[string]any{"segment": 1, "seq": 1, "hash": strings.Repeat("a", 64)}}, nil
		},
		inconsistent: func() (bool, error) { return flag, nil },
		qrescan:      func() error { rescans++; return rescanErr },
		qlimit:       func() error { limits++; return nil },
		git: func(m map[string]any, _ time.Duration) (map[string]any, error) {
			gitCalls = append(gitCalls, m["call"])
			return map[string]any{"ok": true, "nodeId": "R_1", "visibility": "private"}, nil
		}}
	// a BUSY that passes the denial schema and names no reason (§5.6 leak rule 6)
	busy := func(rep reply) bool {
		d, ok := rep["denial"].(ops.Denial)
		_, err := ops.ParseDenial(d.JSON())
		return ok && d.Code == "BUSY" && err == nil && d.Rule == "" && d.What == ""
	}
	t1 := ids.New(ids.Task) // a task id P takes (#351)
	register(t, db, t1, "claude", "human:boxadmin", "agent:claude")
	s.policy.Store(mustLoad(t, ""))
	write := runOp(s, request{Op: "task.op", Name: "file.write", Task: t1, Agent: "claude", Args: json.RawMessage(`{"path":"/srv/a/x","content":"x"}`)})

	if f, err := s.checkQuota(); !f || err == nil || frozen() != "1" || !s.fenced.Load() {
		t.Fatalf("inconsistent, rescan fails: fenced %v %v, freeze %q", f, err, frozen())
	}
	if !busy(s.taskOp(write)) || !busy(s.handle(sockGate, peer{}, request{Op: "task.start", Task: t1, Agent: "claude"})) ||
		!busy(s.admin(request{Op: "task.new", Agent: "claude"}, peer{})) || !busy(s.admin(request{Op: "task.undo", Task: t1}, peer{})) {
		t.Fatal("writing ops not refused BUSY while fenced")
	}
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if d, _ := s.taskOp(runOp(s, request{Op: "task.op", Name: "disk.usage", Task: t1, Agent: "claude", Args: json.RawMessage(`{}`)}))["denial"].(ops.Denial); d.Code != "FLOOR_NEVER" ||
		strings.Contains(logs.String(), "rule=floor.quota_fence") {
		t.Fatalf("a read must pass the fence (and stop at not_built), with no fence DENY logged (#512): %+v\n%s", d, logs.String())
	}
	// #311: an approval and remote.set run in the frozen agentbox-git, so both are refused instead of waiting
	approve := request{Op: "pending.approve", ID: ids.New(ids.Pending)}
	set := request{Op: "remote.set", Args: json.RawMessage(`{"id":"up","agent":"claude","project":"web","url":"https://github.com/acme/web"}`)}
	if !busy(s.admin(approve, peer{})) || !busy(s.admin(set, peer{})) || len(gitCalls) != 0 {
		t.Fatalf("pending.approve and remote.set not refused BUSY while fenced: agentbox-git calls %v", gitCalls)
	}
	s.checkQuota()
	if rescans != 2 || alerts.Load() != 1 {
		t.Fatalf("a retry: %d rescans, %d alerts (want 2 and 1)", rescans, alerts.Load())
	}

	rescanErr = nil // the rescan succeeds but the flag stays set: still fenced
	if f, _ := s.checkQuota(); !f || frozen() != "1" {
		t.Fatalf("flag still 1 after the rescan: fenced %v, freeze %q", f, frozen())
	}
	if limits != 0 { // #209: 2/0's referenced count is wrong while the flag is set
		t.Fatalf("2/0's limit moved %d times while qgroups were inconsistent", limits)
	}
	s.qrescan = func() error { flag = false; return nil }
	if f, err := s.checkQuota(); f || err != nil || frozen() != "0" || s.fenced.Load() || limits != 1 {
		t.Fatalf("repaired: fenced %v %v, freeze %q, %d limit moves", f, err, frozen(), limits)
	}
	if rep := s.taskOp(write); rep["ok"] != true {
		t.Fatalf("after the thaw: %v", rep)
	}
	if rep := s.admin(approve, peer{}); busy(rep) || rep["reason"] == "quota_fence" {
		t.Fatalf("pending.approve after the thaw: %v", rep)
	}
	if rep := s.admin(set, peer{}); rep["ok"] != true || fmt.Sprint(gitCalls) != "[remote.lookup repo.create]" {
		t.Fatalf("remote.set after the thaw: %v, agentbox-git calls %v", rep, gitCalls)
	}
	for _, d := range []string{slice, appSlice, proxy, gitcg} { // someone else's freeze: a consistent check keeps it
		os.WriteFile(filepath.Join(d, "cgroup.freeze"), []byte("1"), 0o644)
	}
	s.checkQuota()
	if frozen() != "1" || alerts.Load() != 1 || limits != 2 {
		t.Fatalf("consistent check: freeze %q, %d alerts, %d limit moves", frozen(), alerts.Load(), limits)
	}
	s.fenced.Store(true) // rootd's start: the first consistent check thaws a freeze a dead rootd left
	if f, _ := s.checkQuota(); f || frozen() != "0" {
		t.Fatalf("start: fenced %v, freeze %q", f, frozen())
	}
}

// #209: a check that reads the flag 0 ends the episode, also when a rescan rootd did not run cleared it, so the next
// one alerts again. A flag that can't be read (quotas off) fences as a set one does: slices frozen, writing ops BUSY,
// one ALERT; the rescan fails while quotas are off, so the fence holds until a check reads the flag 0.
func TestQuotaFenceUnreadable(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := accounts.Add(db, "claude", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cg := t.TempDir()
	slice := filepath.Join(cg, "user.slice", "user-"+strconv.Itoa(a.UID())+".slice")
	if err := os.MkdirAll(slice, 0o755); err != nil || os.WriteFile(filepath.Join(slice, "cgroup.freeze"), []byte("0"), 0o644) != nil {
		t.Fatal(err)
	}
	frozen := func() string { b, _ := os.ReadFile(filepath.Join(slice, "cgroup.freeze")); return string(b) }
	flag, readErr := true, error(nil)
	var alerts atomic.Int32
	s := &server{db: db, cfg: Config{Tasks: TaskConfig{Cgroup: cg}, Alert: func(_, _ string) error { alerts.Add(1); return nil }},
		audit:        func(map[string]any) error { return nil },
		inconsistent: func() (bool, error) { return flag, readErr },
		qrescan:      func() error { return errors.New("btrfs quota rescan: quota not enabled") }}
	s.checkQuota()
	flag = false // a rescan rootd did not run
	if f, _ := s.checkQuota(); f || frozen() != "0" {
		t.Fatalf("flag cleared: fenced %v, freeze %q", f, frozen())
	}
	flag = true
	if s.checkQuota(); alerts.Load() != 2 {
		t.Errorf("the next episode: %d alerts, want 2", alerts.Load())
	}
	flag = false
	s.checkQuota()

	readErr = errors.New("open /sys/fs/btrfs/x/qgroups/inconsistent: no such file or directory")
	for i := 0; i < 2; i++ {
		if f, err := s.checkQuota(); !f || err == nil || !s.fenced.Load() || frozen() != "1" || s.fenceDeny("file.write") == nil {
			t.Fatalf("check %d with the flag unreadable: fenced %v %v, freeze %q", i, f, err, frozen())
		}
	}
	if alerts.Load() != 3 {
		t.Errorf("flag unreadable: %d alerts, want 3", alerts.Load())
	}
	readErr = nil // reconcile turned quotas back on
	if f, err := s.checkQuota(); f || err != nil || s.fenced.Load() || frozen() != "0" {
		t.Fatalf("readable and 0 again: fenced %v %v, freeze %q", f, err, frozen())
	}
}

// #516: on Linux 7.0 a rescan can leave qgroup accounting off with qgroups/inconsistent at 0, so nothing written
// counts and no limit holds. quota.Rescan checks its own rescans; a check that finds the flag 0 while the fence is up,
// as rootd's start does, probes before it thaws, since a rescan rootd didn't run may have left accounting off. Off,
// it alerts and repairs; a probe that fails holds the fence too. A Rescan that still finds accounting off fails, and
// the fence holds. With the fence down, a check probes nothing, except the 5-minute timer's, which fences and repairs
// when its probe goes uncounted.
func TestQuotaFenceCounting(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := accounts.Add(db, "claude", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cg := t.TempDir()
	slice := filepath.Join(cg, "user.slice", "user-"+strconv.Itoa(a.UID())+".slice")
	if err := os.MkdirAll(slice, 0o755); err != nil || os.WriteFile(filepath.Join(slice, "cgroup.freeze"), []byte("1"), 0o644) != nil {
		t.Fatal(err) // a freeze a dead rootd left
	}
	frozen := func() string { b, _ := os.ReadFile(filepath.Join(slice, "cgroup.freeze")); return string(b) }
	counted, rescans, probes := false, 0, 0
	var rescanErr, probeErr error
	var alerts []string
	s := &server{db: db, cfg: Config{Tasks: TaskConfig{Cgroup: cg}, Alert: func(_, m string) error { alerts = append(alerts, m); return nil }},
		audit:        func(map[string]any) error { return nil },
		inconsistent: func() (bool, error) { return false, nil },
		qrescan: func() error {
			rescans++
			if rescanErr == nil {
				counted = true
			}
			return rescanErr
		},
		qcounting: func() (bool, error) { probes++; return counted, probeErr }}
	s.fenced.Store(true) // rootd's start
	if f, err := s.checkQuota(); f || err != nil || probes != 1 || rescans != 1 || frozen() != "0" || s.fenced.Load() || len(alerts) != 1 ||
		!strings.Contains(alerts[0], "a test write was not counted") {
		t.Fatalf("start with accounting off: fenced %v %v, %d probes, %d rescans, freeze %q, alerts %q", f, err, probes, rescans, frozen(), alerts)
	}
	if f, _ := s.checkQuota(); f || probes != 1 || rescans != 1 {
		t.Fatalf("fence down: fenced %v, %d probes, %d rescans", f, probes, rescans)
	}
	// a probe that fails holds the fence as accounting that is off does; so does a Rescan that finds it still off
	counted, probeErr, rescanErr = false, errors.New("open /var/lib/agentbox/control/qgroup-probe: no space left on device"), quota.ErrAccountingOff
	s.fenced.Store(true)
	if f, err := s.checkQuota(); !f || !errors.Is(err, quota.ErrAccountingOff) || rescans != 2 || frozen() != "1" || s.fenceDeny("file.write") == nil {
		t.Fatalf("accounting still off: fenced %v %v, %d rescans, freeze %q", f, err, rescans, frozen())
	}
	probeErr, rescanErr = nil, nil
	if f, err := s.checkQuota(); f || err != nil || rescans != 3 || frozen() != "0" {
		t.Fatalf("the next check: fenced %v %v, %d rescans, freeze %q", f, err, rescans, frozen())
	}
	// the 5-minute timer probes with the fence down too: a rescan root ran by hand left accounting off
	counted, probes = false, 0
	if f, err := s.check(true); f || err != nil || probes != 1 || rescans != 4 || frozen() != "0" || len(alerts) != 3 ||
		!strings.Contains(alerts[2], "a test write was not counted") {
		t.Fatalf("timer, accounting off: fenced %v %v, %d probes, %d rescans, freeze %q, alerts %q", f, err, probes, rescans, frozen(), alerts)
	}
	if f, err := s.check(true); f || err != nil || probes != 2 || rescans != 4 {
		t.Fatalf("timer, accounting on: fenced %v %v, %d probes, %d rescans", f, err, probes, rescans)
	}
}

// #516: rootd's first check runs before READY=1, and a repair can take minutes. A flag at 0 whose probe write goes
// uncounted needs one, so it runs after the start returns, as a set flag's does, with writing ops refused until a
// probe counts. With accounting on, the start's own check thaws a freeze a dead rootd left before it returns.
func TestQuotaStartRepairsLate(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := accounts.Add(db, "claude", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cg := t.TempDir()
	slice := filepath.Join(cg, "user.slice", "user-"+strconv.Itoa(a.UID())+".slice")
	left := func() {
		if err := os.WriteFile(filepath.Join(slice, "cgroup.freeze"), []byte("1"), 0o644); err != nil {
			t.Fatal(err) // a freeze a dead rootd left
		}
	}
	if err := os.MkdirAll(slice, 0o755); err != nil {
		t.Fatal(err)
	}
	left()
	frozen := func() string { b, _ := os.ReadFile(filepath.Join(slice, "cgroup.freeze")); return string(b) }
	var counted atomic.Bool
	release := make(chan struct{})
	s := &server{db: db, cfg: Config{Tasks: TaskConfig{Cgroup: cg}},
		audit:        func(map[string]any) error { return nil },
		inconsistent: func() (bool, error) { return false, nil },
		qrescan:      func() error { <-release; counted.Store(true); return nil },
		qcounting:    func() (bool, error) { return counted.Load(), nil }}
	done := make(chan struct{})
	go func() { s.startQuota(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("accounting off: the start waited for the repair")
	}
	if !s.fenced.Load() || s.fenceDeny("file.write") == nil || frozen() != "1" {
		t.Fatalf("accounting off, after the start: fenced %v, freeze %q", s.fenced.Load(), frozen())
	}
	close(release)
	for end := time.Now().Add(5 * time.Second); s.fenced.Load() || frozen() != "0"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the repair after the start: fenced %v, freeze %q", s.fenced.Load(), frozen())
		}
	}
	for !s.fenceMu.TryLock() { // the repair's last steps after the thaw
		time.Sleep(10 * time.Millisecond)
	}
	s.fenceMu.Unlock()
	left() // accounting on
	if s.startQuota(); s.fenced.Load() || frozen() != "0" {
		t.Fatalf("accounting on: fenced %v, freeze %q", s.fenced.Load(), frozen())
	}
}

type fakeDelete struct{ Btrfs }

func (fakeDelete) Delete(string) error { return nil }

// #79: a subvolume delete (a snapshot prune, an undo) is followed by a qgroup check.
func TestCheckedDeleteChecks(t *testing.T) {
	done := make(chan struct{})
	d := checkedBtrfs{fakeDelete{}, func() { close(done) }}
	if err := d.Delete(filepath.Join(t.TempDir(), "snap")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("no check after the delete")
	}
}

// #205: a task-start snapshot that leaves qgroups inconsistent (an agent reflinked a file from outside 1/N) raises the
// fence before the snapshot call returns: the task is refused BUSY with no launch, and the background repair runs.
// A flag that can't be read fences too, and so does a set flag whose fence a check that read the flag before the
// snapshot lowered again before the repair queued behind it ran. The hold file keeps the repair from ending before the
// launch looks.
func TestSnapshotFences(t *testing.T) {
	for _, c := range []struct {
		name    string
		readErr error
		lowered bool
	}{{"flag set", nil, false}, {"flag unreadable", errors.New("no uuid"), false}, {"fence lowered by a stale check", nil, true}} {
		r, fb, _ := snapRig(t)
		var flag atomic.Bool
		rescanned := make(chan struct{}, 1)
		hold := filepath.Join(t.TempDir(), "hold")
		os.WriteFile(hold, nil, 0o600)
		s := &server{db: r.db, tasks: r.t, cfg: Config{Tasks: TaskConfig{Cgroup: t.TempDir()}, QuotaHold: hold},
			audit:        func(map[string]any) error { return nil },
			inconsistent: func() (bool, error) { return flag.Load(), c.readErr },
			qrescan:      func() error { flag.Store(false); rescanned <- struct{}{}; return nil }}
		fence := s.fenceAfter
		if c.lowered { // the stale check holds fenceMu, so the repair waits, and lowers the fence on its way out
			s.fenceMu.Lock()
			fence = func() { s.fenceAfter(); s.fenced.Store(false) }
		}
		r.t.fenced = s.fencedNow
		r.t.cfg.Btrfs = checkedBtrfs{hookBtrfs{fb, func() { flag.Store(true) }}, fence}
		req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
		rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req)
		if c.lowered {
			s.fenceMu.Unlock()
		}
		d, ok := rep["denial"].(ops.Denial)
		if rep["ok"] != false || !ok || d.Code != "BUSY" || rep["reason"] != "quota_fence" || len(r.launch) != 0 {
			t.Fatalf("%s: start %v, launches %d", c.name, rep, len(r.launch))
		}
		os.Remove(hold)
		if c.readErr == nil {
			select {
			case <-rescanned:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: no repair after the snapshot", c.name)
			}
		}
	}
	// a consistent flag after the snapshot: the task launches
	r, fb, _ := snapRig(t)
	s := &server{inconsistent: func() (bool, error) { return false, nil }}
	r.t.fenced = s.fencedNow
	r.t.cfg.Btrfs = checkedBtrfs{fb, s.fenceAfter}
	r.adminTask(t)
	if len(r.launch) != 1 || s.fenced.Load() {
		t.Fatalf("consistent: launches %d, fenced %v", len(r.launch), s.fenced.Load())
	}
}

// #425: while the quota fence is up, the proxy and agentbox-git are frozen and answer nothing until the thaw.
// task.stop doesn't wait for them: it sends each its revoke, which the broker runs at the thaw, and replies first.
func TestFenceStopSkipsFrozen(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	thaw, sent := make(chan struct{}), make(chan string, 2)
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(thaw) }) })
	r.t.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc == "proxy" || svc == "git" {
			sent <- svc + " " + fmt.Sprint(req["call"])
			<-thaw
		}
		return map[string]any{"ok": true}, nil
	}
	r.t.fenced = func() bool { return true }
	done := make(chan reply, 1)
	go func() { done <- r.t.stop(id, "canceled") }()
	select {
	case rep := <-done:
		if rep["ok"] != true || rep["stopped"] != true {
			t.Fatalf("stop: %v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("task.stop waits for the frozen brokers")
	}
	if l := r.t.listLive(false, false)["tasks"].([]liveRow); len(l) != 0 {
		t.Fatalf("stopped, but still live: %+v", l)
	}
	var got []string
	for range 2 {
		select {
		case c := <-sent:
			got = append(got, c)
		case <-time.After(5 * time.Second):
			t.Fatalf("the frozen brokers got %v, want both revokes", got)
		}
	}
	if slices.Sort(got); !slices.Equal(got, []string{"git revoke", "proxy revoke"}) {
		t.Fatalf("the frozen brokers got %v", got)
	}
}

// #425: cache.purge runs in the proxy, agent.remove purges through it and has agentbox-git move the agent's repos, and
// an agent.add of a removed agent's name has agentbox-git move the old repos first. While the quota fence freezes both
// services, each is refused BUSY at once, with no INTENT and no call to either. An add of a new name calls neither and
// runs. After the thaw each runs.
func TestFenceRefusesFrozenWork(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	thaw := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(thaw) }) })
	var proxyCalls atomic.Int32
	s.proxyActive = func() bool { return true }
	s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc == "proxy" {
			proxyCalls.Add(1)
			<-thaw
		}
		return map[string]any{"ok": true}, nil
	}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "agent.retire" {
			<-thaw
		}
		return g.fakeGit(m)
	}
	within := func(what string, f func() reply) reply {
		t.Helper()
		ch := make(chan reply, 1)
		go func() { ch <- f() }()
		select {
		case rep := <-ch:
			return rep
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits for a frozen broker", what)
		}
		return nil
	}
	busy := func(rep reply) bool {
		d, ok := rep["denial"].(ops.Denial)
		return ok && d.Code == "BUSY" && rep["reason"] == "quota_fence"
	}
	intents := func(op string) int {
		return strings.Count(g.chain(), `"name":"`+op+`"`)
	}
	purge := func() reply { return s.admin(request{Op: "cache.purge", Agent: "claude"}, peer{}) }

	s.fenced.Store(true)
	if rep := within("agent.remove", func() reply { return agentCall(s, "agent.remove", "claude") }); !busy(rep) || intents("agent.remove") != 0 {
		t.Fatalf("agent.remove while fenced: %v, %d INTENTs", rep, intents("agent.remove"))
	}
	if a, err := accounts.Lookup(s.db, "claude"); err != nil || !a.Active {
		t.Fatalf("a refused removal retired claude: %+v %v", a, err)
	}
	if rep := within("cache.purge", purge); !busy(rep) || intents("cache.purge") != 0 {
		t.Fatalf("cache.purge while fenced: %v, %d INTENTs", rep, intents("cache.purge"))
	}
	if proxyCalls.Load() != 0 || len(g.retires()) != 0 {
		t.Fatalf("while fenced: %d proxy calls, agent.retire calls %v", proxyCalls.Load(), g.retires())
	}

	s.fenced.Store(false)
	once.Do(func() { close(thaw) })
	if rep := purge(); rep["ok"] != true || proxyCalls.Load() != 1 {
		t.Fatalf("cache.purge after the thaw: %v, %d proxy calls", rep, proxyCalls.Load())
	}
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true || !slices.Equal(g.retires(), []string{"claude#1"}) {
		t.Fatalf("agent.remove after the thaw: %v, agent.retire calls %v", rep, g.retires())
	}

	s.fenced.Store(true)
	if rep := within("agent.add of a removed name", func() reply { return agentCall(s, "agent.add", "claude") }); !busy(rep) || intents("agent.add") != 0 {
		t.Fatalf("agent.add of a removed agent's name while fenced: %v, %d INTENTs", rep, intents("agent.add"))
	}
	if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) || len(g.retires()) != 1 {
		t.Fatalf("a refused add: claude %v, agent.retire calls %v", err, g.retires())
	}
	if rep := within("agent.add of a new name", func() reply { return agentCall(s, "agent.add", "codex") }); rep["ok"] != true {
		t.Fatalf("agent.add of a new name while fenced: %v", rep)
	}
	s.fenced.Store(false)
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || len(g.retires()) != 2 {
		t.Fatalf("agent.add of the removed name after the thaw: %v, agent.retire calls %v", rep, g.retires())
	}
}

// logBuf takes the log's lines in a test; String reads them while other goroutines still log.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// #512: while the quota fence is up, the admin ops it lets run log no DENY: task.list, task.stop and pending.list
// answer as usual. A refused task.new logs one DENY, which names task.new, though a denial's op slot holds only Cedar
// actions.
func TestFenceDenyLogs(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s := &server{db: r.db, tasks: r.t}
	s.fenced.Store(true)
	r.t.fenced = s.fenced.Load
	fenceLines := func() []string {
		var out []string
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, "rule=floor.quota_fence") {
				out = append(out, l)
			}
		}
		return out
	}
	for _, req := range []request{{Op: "task.list"}, {Op: "task.stop", Task: id}, {Op: "pending.list"}} {
		if rep := s.admin(req, peer{}); rep["ok"] != true {
			t.Fatalf("%s while fenced: %v", req.Op, rep)
		}
	}
	if l := fenceLines(); len(l) != 0 {
		t.Fatalf("ops that ran while fenced logged %q", l)
	}
	rep := s.admin(request{Op: "task.new", Agent: "claude"}, peer{})
	d, _ := rep["denial"].(ops.Denial)
	if l := fenceLines(); d.Code != "BUSY" || len(l) != 1 || !strings.HasSuffix(l[0], "DENY by=floor op=task.new code=BUSY rule=floor.quota_fence id="+d.ID) {
		t.Fatalf("task.new while fenced: %v; logged %q", rep, l)
	}
}
