package rootd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/llm"
)

// fakeUnits is systemd for llm.recycle: each start gives the unit a new InvocationID and its cgroup a process, and each
// stop empties the cgroup, unless hang leaves a process the final SIGKILL could not end there.
type fakeUnits struct {
	mu       sync.Mutex
	root     string // the cgroup tree
	inv      map[string]int
	active   map[string]string
	calls    []string
	hang     bool   // the stop leaves a process in the cgroup
	startErr error  // the start job fails
	startAs  string // the state a start leaves, "" for active
	sameInv  bool   // the start keeps the old InvocationID
}

const llmCG = "/system.slice/system-agentbox\\x2dllm.slice/agentbox-llm@task.service"

func newFakeUnits(t *testing.T) *fakeUnits {
	return &fakeUnits{root: t.TempDir(), inv: map[string]int{}, active: map[string]string{}}
}

func (f *fakeUnits) systemctl(args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	unit := args[len(args)-1]
	cg := filepath.Join(f.root, llmCG)
	switch args[0] {
	case "show":
		f.calls = append(f.calls, "show "+unit)
		var b strings.Builder
		for i := 1; i < len(args)-2; i += 2 {
			switch args[i+1] {
			case "InvocationID":
				if f.inv[unit] > 0 {
					b.WriteString("InvocationID=inv" + strconv.Itoa(f.inv[unit]) + "\n")
				} else {
					b.WriteString("InvocationID=\n")
				}
			case "ControlGroup":
				if f.active[unit] == "active" {
					b.WriteString("ControlGroup=" + llmCG + "\n")
				} else {
					b.WriteString("ControlGroup=\n")
				}
			case "ActiveState":
				st := f.active[unit]
				if st == "" {
					st = "inactive"
				}
				b.WriteString("ActiveState=" + st + "\n")
			}
		}
		return []byte(b.String()), nil
	case "stop":
		f.calls = append(f.calls, "stop "+unit)
		f.active[unit] = "inactive"
		if !f.hang {
			os.RemoveAll(cg)
		}
		return nil, nil
	case "reset-failed":
		f.calls = append(f.calls, "reset-failed "+unit)
		return nil, nil
	case "start":
		f.calls = append(f.calls, "start "+unit)
		if f.startErr != nil {
			return nil, f.startErr
		}
		if !f.sameInv {
			f.inv[unit]++
		}
		f.active[unit] = "active"
		if f.startAs != "" {
			f.active[unit] = f.startAs
		}
		os.MkdirAll(cg, 0o755)
		os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("4242\n"), 0o644)
		return nil, nil
	}
	return nil, errors.New("unexpected systemctl " + strings.Join(args, " "))
}

// llm.recycle (#287) restarts only the task instance, as a stop and a start, at most once a minute, and answers ok
// only once the old instance's cgroup is empty and the unit runs with a new InvocationID after a start job that ended:
// the unit's ExecStartPost holds that job until /health answers 200. A stop that leaves a process, a failed start, a
// start that leaves the unit inactive (its model gone) and an unchanged InvocationID each answer unavailable, and
// keys then keeps the instance dirty.
func TestLLMRecycle(t *testing.T) {
	f := newFakeUnits(t)
	s := &server{cfg: Config{Systemctl: f.systemctl, CgroupRoot: f.root}}
	f.systemctl("start", "--", LLMUnit) // the instance ran: keys sent it a tainted request
	f.calls = nil
	if rep := s.llmRecycle(); rep["ok"] != true {
		t.Fatalf("recycle: %v", rep)
	}
	if want := []string{"show " + LLMUnit, "stop " + LLMUnit, "reset-failed " + LLMUnit, "start " + LLMUnit, "show " + LLMUnit}; !slices.Equal(f.calls, want) {
		t.Errorf("calls %q, want %q", f.calls, want)
	}
	if f.inv[LLMUnit] != 2 || f.inv[llm.DecideUnit] != 0 {
		t.Errorf("invocations %v: only the task instance restarts", f.inv)
	}
	start := time.Now()
	s.llm.last = time.Now().Add(-59*time.Second - 700*time.Millisecond) // as if the first restart was 59.3 s ago
	if rep := s.llmRecycle(); rep["ok"] != true || time.Since(start) < 250*time.Millisecond {
		t.Errorf("a second recycle inside the minute did not wait: %v after %v", rep, time.Since(start))
	}
	llmStopWait = 300 * time.Millisecond
	defer func() { llmStopWait = 30 * time.Second }()
	for _, tc := range []struct {
		name  string
		set   func()
		start bool // the recycle got as far as a start
	}{
		{"a process outlives the stop's SIGKILL", func() { f.hang = true }, false},
		{"the start job fails", func() { f.startErr = errors.New("systemctl start: Job for agentbox-llm@task.service failed") }, true},
		{"the start leaves the unit inactive", func() { f.startAs = "inactive" }, true},
		{"the same InvocationID", func() { f.sameInv = true }, true},
	} {
		f.hang, f.startErr, f.startAs, f.sameInv = false, nil, "", false
		f.systemctl("start", "--", LLMUnit)
		tc.set()
		f.calls = nil
		s.llm.last = time.Time{}
		if rep := s.llmRecycle(); rep["ok"] != false || rep["reason"] != "unavailable" {
			t.Errorf("%s: %v", tc.name, rep)
		}
		if got := slices.Contains(f.calls, "start "+LLMUnit); got != tc.start {
			t.Errorf("%s: started %v, calls %q", tc.name, got, f.calls)
		}
		os.RemoveAll(filepath.Join(f.root, llmCG))
	}
	// an instance that never ran (no cgroup, no InvocationID) starts
	f2 := newFakeUnits(t)
	s2 := &server{cfg: Config{Systemctl: f2.systemctl, CgroupRoot: f2.root}}
	if rep := s2.llmRecycle(); rep["ok"] != true || f2.inv[LLMUnit] != 1 {
		t.Errorf("a first start: %v %v", rep, f2.inv)
	}
}

// task.tainted (§6.3, #287) is auditd's effective taint of a live task or a live attach session; one that is not live
// is not_live, and auditd's failure is unavailable, which keys answers with AUDIT_UNAVAILABLE.
func TestTaskTainted(t *testing.T) {
	r := newRig(t)
	s := &server{tasks: r.t}
	id := ids.New(ids.Task)
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(id, "claude", "admin:"+req); rep["ok"] != true {
		t.Fatal(rep)
	}
	if rep := s.taskTainted(id); rep["ok"] != true || rep["tainted"] != false {
		t.Errorf("clean: %v", rep)
	}
	r.wsTaint = true
	if rep := s.taskTainted(id); rep["tainted"] != true {
		t.Errorf("tainted workspace: %v", rep)
	}
	if rep := s.taskTainted(ids.New(ids.Task)); rep["ok"] != false || rep["reason"] != "not_live" {
		t.Errorf("a task that isn't live: %v", rep)
	}
	ses := ids.New(ids.Session)
	if rep := s.taskTainted(ses); rep["ok"] != false || rep["reason"] != "not_live" {
		t.Errorf("a session that isn't live: %v", rep)
	}
	var holders []string
	query := r.t.query
	r.t.query = func(m map[string]any) (*auditReply, error) {
		holders = append(holders, m["holder"].(string))
		return query(m)
	}
	r.t.sessions.Store(ses, liveRow{Task: ses, Agent: "claude"})
	if rep := s.taskTainted(ses); rep["ok"] != true || rep["tainted"] != true || !slices.Equal(holders, []string{"session:" + ses}) {
		t.Errorf("a live session: %v, holders %v", rep, holders)
	}
	r.t.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd: connection refused") }
	if rep := s.taskTainted(id); rep["ok"] != false || rep["reason"] != "unavailable" {
		t.Errorf("auditd down: %v", rep)
	}
}

// The model watch (#287): the pinned model missing for an hour sends one ALERT model_missing, with no keys but its
// reason, and one ntfy alert, then again only a day later while it stays missing; once it is in place the watch starts
// over. agentbox status's model section shows the pin, the state and the instances'.
func TestModelWatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_900_000_000, 0)
	var mu sync.Mutex
	var recs []map[string]any
	var alerts []string
	f := newFakeUnits(t)
	s := &server{now: func() time.Time { return now }, cfg: Config{Model: filepath.Join(dir, "m.gguf"), Systemctl: f.systemctl,
		Alert: func(title, msg string) error {
			mu.Lock()
			defer mu.Unlock()
			alerts = append(alerts, title+": "+msg)
			return nil
		}},
		audit: func(r map[string]any) error { mu.Lock(); defer mu.Unlock(); recs = append(recs, r); return nil }}
	count := func(want int) (a, n int) {
		untilEnough(func() bool { // the alert goes out on its own goroutine
			mu.Lock()
			defer mu.Unlock()
			a, n = len(recs), len(alerts)
			return min(a, n) >= want
		})
		return a, n
	}
	for _, step := range []struct {
		after  time.Duration
		alerts int
	}{{0, 0}, {59 * time.Minute, 0}, {time.Minute, 1}, {time.Hour, 1}, {23 * time.Hour, 2}} {
		now = now.Add(step.after)
		s.checkModel()
		if a, n := count(step.alerts); a != step.alerts || n != step.alerts {
			t.Fatalf("after %v more: %d records, %d alerts, want %d", step.after, a, n, step.alerts)
		}
	}
	if b, _ := json.Marshal(recs[0]); string(b) != `{"reason":"model_missing","type":"ALERT"}` || !strings.Contains(alerts[0], "agentbox: local LLM model missing: ") {
		t.Errorf("record %s, alert %q", b, alerts[0])
	}
	st := s.modelStatus()
	if st["state"] != "missing" || st["missingSince"] == nil || st["task"] != "inactive" || st["decide"] != "inactive" || st["sha256"] != llm.ModelSHA256 {
		t.Errorf("status while missing: %v", st)
	}
	m, _ := os.Create(s.cfg.Model)
	m.Truncate(llm.ModelBytes)
	m.Close()
	f.systemctl("start", "--", llm.DecideUnit)
	s.checkModel()
	if st := s.modelStatus(); st["state"] != "installed" || st["missingSince"] != nil || st["decide"] != "active" {
		t.Errorf("status once in place: %v", st)
	}
	os.Remove(s.cfg.Model)
	for _, d := range []time.Duration{0, 59 * time.Minute} {
		now = now.Add(d)
		s.checkModel()
	}
	if a, _ := count(2); a != 2 {
		t.Errorf("missing again for 59 min: %d records, want still 2", a)
	}
}
