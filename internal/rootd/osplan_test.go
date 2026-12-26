package rootd

import (
	"cmp"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/image"
	"agentbox/internal/image/pull"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/fetchunit"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/rmtree"
)

// osUnits stand in for the osbuild-fetch@ units, and count each mode's runs. A lists unit writes the lists of pkgs
// (each origin's main Packages, and plain InRelease files, which the test's gpgv passes as signed by the origin's key);
// a plan unit writes plans' simulation and URIs for its words, else an Inst of each word's newest listed version over the
// base's and a Remv of each name-, but nothing for a word the base has in that version; a debs unit writes each
// name=version word's .deb, then debs' files over them, and apt's partial dir and lock.
type osUnits struct {
	mu     sync.Mutex
	runs   map[string]int
	pkgs   map[string]string
	sims   map[string]string                // what an upgrade and a full unit say apt would change
	plans  map[string][2]string             // words joined by a space: sim.txt, uris.txt
	vers   map[string][2]string             // a word's version and .deb bytes for the plan it makes
	snap   func(etc string) []osplan.Source // the sources of a unit on an image's base, by its apt config dir; nil: the host's (#758)
	tests  []osplan.TestOrigin              // the planner's test origins, whose lists a lists unit writes too
	debs   map[string]string                // a file name and the bytes a debs unit writes there
	words  []string                         // the last debs unit's words
	reinst []string                         // the mode of each unit with --reinstall
	hold   chan struct{}                    // a lists unit waits for it to close
	date   string                           // each InRelease's Date, "" for listsAt
	fail   error
}

func sha5(b string) string { h := sha512.Sum512([]byte(b)); return hex.EncodeToString(h[:]) }

func pkgStanza(name, ver, body string) string {
	return fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: arm64\nFilename: pool/%s.deb\nSize: %d\nSHA256: %s\nSHA512: %s\n\n", name, ver, name,
		len(body), sha(body), sha5(body))
}

// planBase is the dpkg status of withPlanner's base.
const planBase = "Package: hello\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.10-5\n\n" +
	"Package: curl\nStatus: install ok installed\nArchitecture: arm64\nVersion: 7.0\n\n" +
	"Package: jq\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.6\n\n"

// withPlanner gives s a planner whose units are osUnits, a gpgv, a dpkg and a booted generation for the test, and a
// content store if it has none. Its snapshot lists hello (2.10-5, and 2.10-6 in resolute-security), curl, jq and big; its base
// has hello 2.10-5, curl 7.0 and jq 1.6, so every word D-G4's cases send passes (quote_prop_test.go).
func withPlanner(t *testing.T, s *server, dir string) *osUnits {
	t.Helper()
	u := &osUnits{runs: map[string]int{}, plans: map[string][2]string{},
		pkgs: map[string]string{"ubuntu/resolute": pkgStanza("hello", "2.10-5", "hello5") + pkgStanza("big", "1.0", "0123456789") +
			pkgStanza("curl", "8.0", "curl8") + pkgStanza("jq", "1.7", "jq17"), "ubuntu/resolute-security": pkgStanza("hello", "2.10-6", "hello6")},
		vers: map[string][2]string{"hello": {"2.10-6", "hello6"}, "big": {"1.0", "0123456789"}, "curl": {"8.0", "curl8"}, "jq": {"1.7", "jq17"}}}
	saved, savedOlder, savedBooted := osplan.Gpgv, osfloor.Older, booted
	t.Cleanup(func() { osplan.Gpgv, osfloor.Older, booted = saved, savedOlder, savedBooted })
	osfloor.Older = func(a, b string) (bool, error) { return osplan.CompareVersions(a, b) < 0, nil }
	osplan.Gpgv = func(keyring, file string) ([]byte, []byte, error) {
		kb, _ := os.ReadFile(keyring)
		fp, err := osplan.Fingerprints(kb)
		if err != nil {
			return nil, nil, err
		}
		b, err := os.ReadFile(file)
		return b, []byte("[GNUPG:] VALIDSIG " + fp[0] + " d 1 0 4 0 1 10 01 " + fp[0] + "\n"), err
	}
	booted = func() (string, string, error) { return "gen-3", "7.0.0-43-generic", nil }
	status := filepath.Join(dir, "base", "dpkg", "status")
	ext := filepath.Join(dir, "base", "apt", "extended_states")
	os.MkdirAll(filepath.Dir(status), 0o755)
	os.MkdirAll(filepath.Dir(ext), 0o755)
	os.WriteFile(ext, []byte("Package: jq\nArchitecture: arm64\nAuto-Installed: 1\n\n"), 0o644)
	os.WriteFile(status, []byte(planBase), 0o644)
	if s.cas == nil {
		d := filepath.Join(dir, "cas")
		os.Mkdir(d, 0o755)
		s.cas = &cas.Store{DB: s.db, Dir: d, Budgets: func() (budgets.Budgets, error) { return budgets.Read(s.budgetsPath()) },
			Space: func() (uint64, uint64, error) { return 100 << 30, 50 << 30, nil }, Fenced: s.fenced.Load, Full: s.casFull}
		if err := s.cas.Init(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
				if err == nil && e.IsDir() {
					os.Chmod(p, 0o700)
				}
				return nil
			})
		})
	}
	p := newPlanner(filepath.Join(dir, "os", "lists"), filepath.Join(dir, "os", "fetch"), "../../apt", "/bin/agentbox", "arm64", nil)
	p.status, p.run = status, u.unit
	s.osp = p
	return u
}

// osRig is the CAS rig with a planner.
type osRig struct {
	*casRig
	*osUnits
}

func newOSRig(t *testing.T) *osRig {
	t.Helper()
	r := &osRig{casRig: newCASRig(t)}
	r.osUnits = withPlanner(t, r.s, r.dir)
	return r
}

func (r *osUnits) unit(u osplan.Unit) error {
	r.mu.Lock()
	r.runs[u.Mode]++
	if u.Reinstall {
		r.reinst = append(r.reinst, u.Mode)
	}
	fail, hold := r.fail, r.hold
	r.mu.Unlock()
	if hold != nil && u.Mode == osplan.ModeLists {
		<-hold
	}
	if _, err := u.Argv(); err != nil {
		return err
	}
	srcs, err := osplan.Sources(u.Etc, u.Arch, r.tests)
	base := []string{"status", "extended_states"} // each mode's apt reads the base it was given
	if r.snap != nil {
		if ss := r.snap(u.Etc); ss != nil {
			srcs, base = ss, base[:1] // an image keeps no extended_states
		}
	}
	if err != nil {
		return err
	}
	var status []byte
	for i, f := range base {
		b, err := os.ReadFile(filepath.Join(u.Work, "state", f))
		if err != nil || len(b) == 0 {
			return fmt.Errorf("%s unit: the base's %s: %q, %v", u.Mode, f, b, err)
		}
		if i == 0 {
			status = b
		}
	}
	if _, err := os.Stat(filepath.Join(u.Work, "state", "extended_states")); err == nil && len(base) == 1 {
		return fmt.Errorf("%s unit: an image's base has the host's extended_states", u.Mode)
	}
	if fail != nil {
		return fail
	}
	switch u.Mode {
	case osplan.ModeLists:
		r.lists(filepath.Join(u.Work, "state", "lists"), srcs)
	case osplan.ModeUpgrade, osplan.ModeFull:
		os.WriteFile(filepath.Join(u.Work, osplan.SimFile), []byte(r.sims[u.Mode]), 0o644)
	case osplan.ModePlan:
		inst, err := gens.Installed(status)
		if err != nil {
			return err
		}
		out, ok := r.plans[strings.Join(u.Words, " ")]
		if !ok {
			for _, w := range u.Words {
				if name, rm := strings.CutSuffix(w, "-"); rm {
					out[0] += fmt.Sprintf("Remv %s [%s]\n", name, inst[name+":arm64"])
					continue
				}
				name := strings.Split(w, "=")[0]
				v, ok := r.vers[name]
				if !ok {
					return fmt.Errorf("no plan for %q", u.Words)
				}
				old := ""
				if o := inst[name+":arm64"]; o == v[0] && !u.Reinstall {
					continue
				} else if o != "" {
					old = "[" + o + "] "
				}
				out[0] += fmt.Sprintf("Inst %s %s(%s x [arm64])\n", name, old, v[0])
				out[1] += fmt.Sprintf("'http://m/pool/%s.deb' %s_%s_arm64.deb %d SHA512:%s\n", name, name, v[0], len(v[1]), sha5(v[1]))
			}
		}
		os.WriteFile(filepath.Join(u.Work, osplan.SimFile), []byte(out[0]), 0o644)
		os.WriteFile(filepath.Join(u.Work, osplan.URIsFile), []byte(out[1]), 0o644)
	case osplan.ModeDebs:
		d := filepath.Join(u.Work, "debs")
		os.MkdirAll(filepath.Join(d, "partial"), 0o700)
		os.WriteFile(filepath.Join(d, "lock"), nil, 0o640)
		for _, w := range u.Words {
			if name, ver, ok := strings.Cut(w, "="); ok {
				os.WriteFile(filepath.Join(d, fmt.Sprintf("%s_%s_arm64.deb", name, ver)), []byte(r.vers[name][1]), 0o644)
			}
		}
		r.mu.Lock()
		r.words = u.Words
		for f, b := range r.debs {
			os.WriteFile(filepath.Join(d, f), []byte(b), 0o644)
		}
		r.mu.Unlock()
	}
	return nil
}

// listsAt is an hour before the tests began. rootd alerts about lists that are over listsStale old, so a fixed Date ran out.
var listsAt = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

// lists writes the lists of pkgs from srcs into dir, as apt names them.
func (r *osUnits) lists(dir string, srcs []osplan.Source) {
	for _, s := range srcs {
		var sums strings.Builder
		for _, c := range s.Components {
			body := ""
			if c == "main" {
				body = r.pkgs[s.Suite]
			}
			p := c + "/binary-arm64/Packages"
			fmt.Fprintf(&sums, " %s %d %s\n", sha(body), len(body), p)
			os.WriteFile(filepath.Join(dir, osplan.ListName(s, p)), []byte(body), 0o644)
		}
		rel := fmt.Sprintf("Suite: %s\nDate: %s\nSHA256:\n%s", s.Dist(), cmp.Or(r.date, listsAt.Format(time.RFC1123)), sums.String())
		os.WriteFile(filepath.Join(dir, osplan.ListName(s, "InRelease")), []byte(rel), 0o644)
	}
}

// refreshed waits for p's running refresh, if one runs, to end.
func refreshed(p *osPlanner) {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
}

func (r *osUnits) count(mode string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runs[mode]
}

// ask is agent's os op of packages in task, which the floor asks about (SigAlways).
func (r *osRig) ask(task, agent, op string, pkgs ...string) reply {
	b, _ := json.Marshal(map[string]any{"packages": pkgs})
	return r.s.taskOp(runOp(r.s, request{Op: "task.op", Name: op, Task: task, Agent: agent, Args: b}))
}

func denial(rep reply) ops.Denial { d, _ := rep["denial"].(ops.Denial); return d }

// TestOSPkgBind: an os.pkg ask binds the closure rootd's index gives (#739): each entry's suite and key, each .deb's
// SHA-512 (else SHA-256) and size, the base, the lists and the snapshot, in a P the floor asks about. Words that name
// nothing are INVALID_ARGS at their pointer, and an agent's second ask is own_cas_pending, each before any unit. The
// closure's size goes to Ticket.Add: over os.plan_max_bytes it is closure_too_large. A third plan unit at once is
// BUSY, and so is a plan that ends once agentboxd may have stopped waiting. No snapshot is BUSY and starts one refresh,
// at most once in 5 min. A quote starts no unit and writes nothing.
func TestOSPkgBind(t *testing.T) {
	r := newOSRig(t)
	task := r.taskFor(t, "claude", 5)
	// no snapshot yet: BUSY, and a refresh, once
	if d := denial(r.ask(task, "claude", "os.pkg.install", "hello")); d.Code != "BUSY" {
		t.Fatalf("no snapshot: %+v", d)
	}
	for i := 0; i < 100 && r.count(osplan.ModeLists) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	refreshed(r.s.osp) // the kicked refresh has ended
	if r.count(osplan.ModeLists) != 1 || r.count(osplan.ModePlan) != 0 {
		t.Fatalf("units %v", r.runs)
	}
	// a quote: no unit, no row, no reservation
	q, _ := json.Marshal(map[string]any{"ops": []any{map[string]any{"name": "os.pkg.install", "args": map[string]any{"packages": []string{"hello"}}}}})
	if rep := r.s.taskOp(runOp(r.s, request{Op: "task.op", Name: "ask.quote", Task: task, Agent: "claude", Args: q})); rep["ok"] != true {
		t.Fatalf("quote: %v", rep)
	}
	if r.count(osplan.ModePlan) != 0 || r.n(t, `SELECT count(*) FROM cas_reservations`) != 0 || r.n(t, `SELECT count(*) FROM pending`) != 0 {
		t.Fatal("a quote ran a unit or wrote")
	}
	// a word that names nothing, before any unit
	if d := denial(r.ask(task, "claude", "os.pkg.install", "hello", "nosuch")); d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/packages/1" {
		t.Errorf("an unlisted word: %+v", d)
	}
	if d := denial(r.ask(task, "claude", "os.pkg.remove", "big", "curl")); d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/packages/0" {
		t.Errorf("a removal of a package not installed: %+v", d)
	}
	if r.count(osplan.ModePlan) != 0 {
		t.Fatal("a refused word started a unit")
	}
	// a third plan unit at once
	r.s.osp.slots <- struct{}{}
	r.s.osp.slots <- struct{}{}
	if d := denial(r.ask(task, "claude", "os.pkg.install", "hello")); d.Code != "BUSY" || r.count(osplan.ModePlan) != 0 {
		t.Errorf("a third plan unit: %+v", d)
	}
	<-r.s.osp.slots
	<-r.s.osp.slots
	// a plan unit that ends 51 s after the receipt: no ask, and no slot held
	var late atomic.Bool
	r.s.now = func() time.Time {
		if late.Load() {
			return time.Now().Add(51 * time.Second)
		}
		return time.Now()
	}
	r.s.osp.run = func(u osplan.Unit) error { late.Store(true); return r.unit(u) }
	if d := denial(r.ask(task, "claude", "os.pkg.install", "hello")); d.Code != "BUSY" || r.count(osplan.ModePlan) != 1 ||
		r.n(t, `SELECT count(*) FROM pending`) != 0 || r.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("a plan past receipt + 50 s: %+v", d)
	}
	// ... and one whose floor check does, which asks dpkg about each upgrade (#126)
	late.Store(false)
	r.s.osp.run = r.unit
	older := osfloor.Older
	osfloor.Older = func(a, b string) (bool, error) { late.Store(true); return older(a, b) }
	if d := denial(r.ask(task, "claude", "os.pkg.install", "hello")); d.Code != "BUSY" || r.count(osplan.ModePlan) != 2 ||
		r.n(t, `SELECT count(*) FROM pending`) != 0 || r.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("a floor check past receipt + 50 s: %+v", d)
	}
	r.s.now, osfloor.Older = nil, older
	r.mu.Lock()
	r.runs[osplan.ModePlan] = 0
	r.mu.Unlock()
	// the ask
	rep := r.ask(task, "claude", "os.pkg.install", "hello")
	d := denial(rep)
	if d.Code != "NEEDS_SIGNATURE" || r.count(osplan.ModePlan) != 1 {
		t.Fatalf("ask: %v", rep)
	}
	var bound string
	r.s.db.QueryRow(`SELECT bound FROM pending WHERE id=?`, d.ID).Scan(&bound)
	var b map[string]any
	json.Unmarshal([]byte(bound), &b)
	es, _ := json.Marshal(b["entries"])
	debs, _ := json.Marshal(b["debs"])
	if !strings.Contains(string(es), `"suite":"ubuntu/resolute-security"`) || !strings.Contains(string(es), `"key":"`+ops.UbuntuArchiveKey+`"`) ||
		!strings.Contains(string(debs), `"algo":"sha512"`) || !strings.Contains(string(debs), `"hash":"`+sha5("hello6")+`"`) || b["baseGen"] != float64(3) ||
		!strings.HasPrefix(fmt.Sprint(b["snapshot"]), "lists-") || len(b["lists"].(map[string]any)) != 4 {
		t.Errorf("bound %s", bound)
	}
	if r.n(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, d.ID) != 6 {
		t.Error("the closure's 6 bytes are not reserved for its row")
	}
	// the agent's second ask, from another task: own_cas_pending, before any unit
	task2 := r.taskFor(t, "claude", 5)
	if d := denial(r.ask(task2, "claude", "os.pkg.install", "big")); d.Code != "ADMISSION_REJECTED" || d.What != "own_cas_pending" || r.count(osplan.ModePlan) != 1 {
		t.Errorf("a second ask: %+v", d)
	}
	// another agent's closure over os.plan_max_bytes
	os.WriteFile(r.s.cfg.Budgets, []byte("os.plan_max_bytes = 8\n"), 0o644)
	other := r.taskFor(t, "codex", 5)
	if d := denial(r.ask(other, "codex", "os.pkg.install", "big")); d.Code != "ADMISSION_REJECTED" || d.What != "closure_too_large" || d.Limit == nil || *d.Limit != 8 {
		t.Errorf("over os.plan_max_bytes: %+v", d)
	}
	if r.n(t, `SELECT count(*) FROM cas_reservations WHERE agent LIKE 'codex#%'`) != 0 {
		t.Error("a refused closure kept its reservation")
	}
	// a stale snapshot: BUSY, and a refresh once in 5 min, whose lists unit waits until the asks are done
	r.s.osp.mu.Lock()
	r.s.osp.fetched = time.Now().Add(-8 * 24 * time.Hour)
	r.s.osp.tried = time.Now().Add(-6 * time.Minute)
	r.s.osp.mu.Unlock()
	n := r.count(osplan.ModeLists)
	hold := make(chan struct{})
	r.mu.Lock()
	r.hold = hold
	r.mu.Unlock()
	for i := 0; i < 3; i++ {
		if d := denial(r.ask(other, "codex", "os.pkg.install", "hello")); d.Code != "BUSY" {
			t.Errorf("a stale snapshot: %+v", d)
		}
	}
	close(hold)
	for i := 0; i < 500 && r.count(osplan.ModeLists) == n; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	refreshed(r.s.osp)
	if r.count(osplan.ModeLists) != n+1 {
		t.Errorf("%d refreshes for a stale snapshot, want 1", r.count(osplan.ModeLists)-n)
	}
	// the 5 min hold once the last refresh has ended too, whatever became of it: kick notes each start in tried
	for _, c := range []struct {
		ago    time.Duration
		starts bool
	}{{4 * time.Minute, false}, {6 * time.Minute, true}} {
		at := time.Now().Add(-c.ago)
		r.s.osp.mu.Lock()
		r.s.osp.tried = at
		r.s.osp.mu.Unlock()
		r.s.osp.kick()
		r.s.osp.mu.Lock()
		if started := !r.s.osp.tried.Equal(at); started != c.starts {
			t.Errorf("a refresh %v after the last: started %v, want %v", c.ago, started, c.starts)
		}
		r.s.osp.mu.Unlock()
	}
	for i := 0; i < 500 && r.count(osplan.ModeLists) == n+1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	refreshed(r.s.osp)
}

// TestOSPkgFloor: the protected floor refuses an os.pkg ask FLOOR_NEVER{protected_package} (#126), before any unit for a
// package or a downgrade the request itself names, else once a plan unit shows what apt would change with it: nftables
// with the library a removal names, an Essential package, a downgrade. A refusal leaves no pending row, no
// reservation, no object and no download; its DENY record names each refused entry, and the agent's denial none. A
// closure the floor can't judge is EFFECT_FAILED. A test origin's package asks on a test box.
func TestOSPkgFloor(t *testing.T) {
	r := newOSRig(t)
	st, _ := os.ReadFile(r.s.osp.status)
	st = append(st, "Package: nftables\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.1.6-1\nDepends: libnftables1 (= 1.1.6-1)\n\n"+
		"Package: libnftables1\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.1.6-1\n\n"+
		"Package: libc-bin\nEssential: yes\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.43\n\n"...)
	os.WriteFile(r.s.osp.status, st, 0o644)
	r.pkgs["ubuntu/resolute"] += pkgStanza("podman", "5.7.0", "podman") + pkgStanza("hello", "2.10-4", "hello4") + pkgStanza("libssl", "3", "ssl") +
		pkgStanza("nftables", "1.1.6-2", "nft2")
	r.tests = []osplan.TestOrigin{{URI: "http://t.example/ubuntu", Suite: "proposed", KeyFile: "osplan/testdata/test-key.gpg", Packages: []string{"tree"}}}
	r.s.osp.tests = r.tests
	r.pkgs["test/proposed"] = pkgStanza("tree", "2.3", "tree23")
	r.vers["tree"] = [2]string{"2.3", "tree23"}
	r.plans["libnftables1-"] = [2]string{"Remv nftables [1.1.6-1]\nRemv libnftables1 [1.1.6-1]\n", ""}
	r.plans["curl-"] = [2]string{"Remv libc-bin [2.43]\nRemv curl [7.0]\n", ""}
	hello4 := fmt.Sprintf("'http://m/h' hello_2.10-4_arm64.deb 6 SHA512:%s\n", sha5("hello4"))
	libssl := fmt.Sprintf("'http://m/s' libssl_3_arm64.deb 3 SHA512:%s\n", sha5("ssl"))
	r.plans["libssl"] = [2]string{"Inst hello [2.10-5] (2.10-4 x [arm64])\nInst libssl (3 x [arm64])\n", hello4 + libssl}
	r.plans["libssl=3"] = [2]string{"Inst libssl [2] (3 x [arm64])\n", libssl}
	r.plans["hello=2.10-6"] = [2]string{"Inst nftables [1.1.6-1] (1.1.6-2 x [arm64])\nInst hello [2.10-5] (2.10-6 x [arm64])\n",
		fmt.Sprintf("'http://m/n' nftables_1.1.6-2_arm64.deb 4 SHA512:%s\n'http://m/h' hello_2.10-6_arm64.deb 6 SHA512:%s\n", sha5("nft2"), sha5("hello6"))}
	if err := r.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	refuse := func(op, pkg, code, detail string, units int) {
		t.Helper()
		task := r.taskFor(t, "claude", 1) // its own: a task's repeats of one denial share a DENY record
		n, recs := r.count(osplan.ModePlan), len(r.records("DENY", 0))
		rep := r.ask(task, "claude", op, pkg)
		d := denial(rep)
		// its message is about these packages: another removal of the same op asks
		if d.Code != code || code == "FLOOR_NEVER" && (d.What != "protected_package" || d.Msg != op+" needs a package change that this box never allows.") ||
			r.count(osplan.ModePlan)-n != units {
			t.Errorf("%s %s: %+v after %d plan units", op, pkg, d, r.count(osplan.ModePlan)-n)
		}
		out, _ := json.Marshal(rep)
		if strings.Contains(string(out), "nftables") || strings.Contains(string(out), "libc-bin") || strings.Contains(string(out), "apt-get") || strings.Contains(string(out), "detail") {
			t.Errorf("%s %s: the agent's denial names what the floor refused, or what failed: %s", op, pkg, out)
		}
		if l := r.records("DENY", recs+1); len(l) != recs+1 || l[recs]["detail"] != detail {
			t.Errorf("%s %s: DENY records %v, want one more, with detail %q", op, pkg, l[min(recs, len(l)):], detail)
		}
		if r.n(t, `SELECT (SELECT count(*) FROM pending) + (SELECT count(*) FROM cas_reservations) + (SELECT count(*) FROM cas)`) != 0 || r.count(osplan.ModeDebs) != 0 {
			t.Errorf("%s %s: a refusal left a row, a reservation, an object or a download", op, pkg)
		}
	}
	refuse("os.pkg.remove", "nftables", "FLOOR_NEVER", "Remv nftables 1.1.6-1: a protected package", 0)
	refuse("os.pkg.install", "podman", "FLOOR_NEVER", "Inst podman: a protected package", 0)
	refuse("os.pkg.remove", "libc-bin", "FLOOR_NEVER", "Remv libc-bin 2.43: an Essential package", 0)
	refuse("os.pkg.remove", "libnftables1", "FLOOR_NEVER", "Remv nftables 1.1.6-1: a protected package", 1)
	refuse("os.pkg.remove", "curl", "FLOOR_NEVER", "Remv libc-bin 2.43: an Essential package", 1)
	refuse("os.pkg.install", "hello=2.10-4", "FLOOR_NEVER", "Inst hello 2.10-5 -> 2.10-4: a downgrade", 0)
	refuse("os.pkg.install", "libssl", "FLOOR_NEVER", "Inst hello 2.10-5 -> 2.10-4: a downgrade", 1)
	refuse("os.pkg.install", "hello=2.10-6", "FLOOR_NEVER", "Inst nftables 1.1.6-1 -> 1.1.6-2: a protected package", 1)
	refuse("os.pkg.install", "libssl=3", "EFFECT_FAILED", `osfloor: Inst libssl:arm64 [2]: the base has ""`, 1)
	r.fail = &fetchunit.Failed{Unit: "osbuild-fetch@plan-1.service", Detail: "plan mode, apt-get call 1: exit status 100"} // #919
	refuse("os.pkg.install", "jq", "EFFECT_FAILED", r.fail.Error(), 1)
	r.fail = nil
	osfloor.Older = func(a, b string) (bool, error) { return false, errors.New("no dpkg") }
	refuse("os.pkg.install", "hello", "EFFECT_FAILED", "no dpkg", 1)
	refuse("os.pkg.install", "hello=2.10-6", "EFFECT_FAILED", "no dpkg", 0)
	if d := denial(r.ask(r.taskFor(t, "claude", 1), "claude", "os.pkg.install", "tree")); d.Code != "NEEDS_SIGNATURE" {
		t.Errorf("a test origin's package on a test box: %+v", d)
	}
}

// TestOSPkgDebs: after approval, a debs unit downloads a row's closure at its bound versions into the row's pin's
// staging dir, and the tree goes into CAS as the row's debs object, its bytes off the row's reservation (#739). A .deb
// that is not its bound bytes, or a file the closure doesn't name, stores nothing; a base changed since the plan runs
// no unit; a removal downloads nothing.
func TestOSPkgDebs(t *testing.T) {
	r := newOSRig(t)
	if err := r.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	ask := func(agent, op, pkg string) (string, pendingP) {
		t.Helper()
		d := denial(r.ask(r.taskFor(t, agent, 5), agent, op, pkg))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s %s: %+v", op, pkg, d)
		}
		_, p, err := r.s.loadRow(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return d.ID, p
	}
	id, p := ask("claude", "os.pkg.install", "hello")
	stage := filepath.Join(r.s.cas.Dir, ".stage", id+".p")
	for _, bad := range []map[string]string{{"hello_2.10-6_arm64.deb": "hello7"}, {"evil_1.0_arm64.deb": "x"}} {
		r.debs = bad
		if _, err := r.s.debs(id, p); err == nil {
			t.Errorf("%v: stored", bad)
		}
		if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) || r.n(t, `SELECT count(*) FROM cas WHERE kind='debs'`) != 0 {
			t.Errorf("%v: a staging dir or an object stayed", bad)
		}
	}
	r.debs = nil
	digest, err := r.s.debs(id, p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.words, " ") != "hello=2.10-6" {
		t.Errorf("the debs unit's words %q", r.words)
	}
	es, _ := os.ReadDir(r.s.cas.Path(cas.Debs, digest))
	b, _ := os.ReadFile(filepath.Join(r.s.cas.Path(cas.Debs, digest), "hello_2.10-6_arm64.deb"))
	if len(es) != 2 || es[0].Name() != "hello_2.10-6_arm64.deb" || es[1].Name() != "partial" || string(b) != "hello6" {
		t.Errorf("the debs object holds %v", es) // the .deb and apt's empty partial dir, as a build reads it
	}
	if r.n(t, `SELECT count(*) FROM cas_refs WHERE kind='debs' AND digest=? AND holder=?`, digest, id) != 1 ||
		r.n(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, id) != 0 {
		t.Error("the row does not keep its debs, or still reserves their bytes")
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Error("the staging dir stayed")
	}
	// a removal: nothing to download, and an empty tree
	n := r.count(osplan.ModeDebs)
	rid, rp := ask("codex", "os.pkg.remove", "curl")
	if d, err := r.s.debs(rid, rp); err != nil || r.count(osplan.ModeDebs) != n {
		t.Errorf("a removal: %q %v, %d debs units", d, err, r.count(osplan.ModeDebs)-n)
	}
	// the base changed since the plan: no unit
	os.WriteFile(r.s.osp.status, []byte("Package: hello\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.10-6\n\n"), 0o644)
	if _, err := r.s.debs(id, p); err == nil || r.count(osplan.ModeDebs) != n {
		t.Errorf("a changed base: %v", err)
	}
}

// TestOSPkgEntries: a closure of more than 1024 entries is closure_too_large, with no row, as P binds at most 1024.
func TestOSPkgEntries(t *testing.T) {
	r := newOSRig(t)
	var pk, sim, uris, words strings.Builder
	for i := 0; i < 1025; i++ {
		name := fmt.Sprintf("p%04d", i)
		pk.WriteString(pkgStanza(name, "1.0", name))
		fmt.Fprintf(&sim, "Inst %s (1.0 x [arm64])\n", name)
		fmt.Fprintf(&uris, "'http://m/%s' %s_1.0_arm64.deb 5 SHA512:%s\n", name, name, sha5(name))
	}
	words.WriteString("p0000")
	r.pkgs["ubuntu/resolute"] = pk.String()
	r.plans["p0000"] = [2]string{sim.String(), uris.String()}
	if err := r.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	task := r.taskFor(t, "claude", 5)
	if d := denial(r.ask(task, "claude", "os.pkg.install", words.String())); d.Code != "ADMISSION_REJECTED" || d.What != "closure_too_large" || *d.Limit != 1024 {
		t.Errorf("1025 entries: %+v", d)
	}
	if r.n(t, `SELECT count(*) FROM pending`) != 0 || r.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Error("a refused closure left a row or a reservation")
	}
}

// TestOSReads: os.generations lists the generations on disk (a failed trial and a dir with no kernel left out), and
// pkg.search at most 50 rows of the snapshot's index, each of its kind; neither writes an INTENT.
func TestOSReads(t *testing.T) {
	r := newOSRig(t)
	d := filepath.Join(r.dir, "gens")
	for g, files := range map[string][]string{"gen-1": {"vmlinuz-7.0.0-40-generic"}, "gen-2": {"vmlinuz-7.0.0-40-generic", "vmlinuz-7.0.0-43-generic"},
		"gen-3": {"vmlinuz-7.0.0-44-generic"}, "gen-4": {"initrd.img-x"}, "junk": {"vmlinuz-1"}} {
		os.MkdirAll(filepath.Join(d, g), 0o755)
		for _, f := range files {
			os.WriteFile(filepath.Join(d, g, f), nil, 0o644)
		}
	}
	savedG, savedC := gensDir, committedEntry
	gensDir = d
	committedEntry = func() (string, error) { return "agentbox-gen-2-7.0.0-43-generic", nil }
	booted = func() (string, string, error) { return "gen-2", "7.0.0-43-generic", nil }
	t.Cleanup(func() { gensDir, committedEntry = savedG, savedC })
	r.s.osb = &osBox{doomed: func(all []int) ([]int, error) { return gens.Prune(all, []int{2}, nil), nil }} // gen-3 is a failed trial
	task := r.taskFor(t, "claude", 5)
	list := func() string {
		rep := r.s.taskOp(runOp(r.s, request{Op: "task.op", Name: "os.generations", Task: task, Agent: "claude", Args: []byte("{}")}))
		b, _ := json.Marshal(rep["result"])
		return string(b)
	}
	const kept = `{"generations":[{"booted":false,"committed":false,"gen":1,"kernel":"7.0.0-40-generic"},{"booted":true,"committed":true,"gen":2,"kernel":"7.0.0-43-generic"}`
	if got := list(); got != kept+"]}" {
		t.Errorf("os.generations = %s", got)
	}
	committedEntry = func() (string, error) { return "agentbox-gen-2-7.0.0-40-generic", nil } // apt put 7.0.0-43 there since
	booted = func() (string, string, error) { return "gen-2", "7.0.0-40-generic", nil }
	if got, want := list(), strings.Replace(kept, "7.0.0-43", "7.0.0-40", 1)+"]}"; got != want {
		t.Errorf("os.generations with a newer kernel in the committed generation = %s, want %s", got, want)
	}
	committedEntry = func() (string, error) { return "agentbox-gen-2-7.0.0-43-generic", nil }
	booted = func() (string, string, error) { return "gen-2", "7.0.0-43-generic", nil }
	r.s.osb.doomed = func([]int) ([]int, error) { return nil, errors.New("grubenv") } // unknown: it lists each one there is
	if got := list(); got != kept+`,{"booted":false,"committed":false,"gen":3,"kernel":"7.0.0-44-generic"}]}` {
		t.Errorf("os.generations with an unreadable grubenv = %s", got)
	}
	if err := r.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	rep := r.s.taskOp(runOp(r.s, request{Op: "task.op", Name: "pkg.search", Task: task, Agent: "claude", Args: []byte(`{"query":"hel"}`)}))
	got, _ := json.Marshal(rep["result"])
	if rep["ok"] != true || string(got) != `{"packages":[{"arch":"arm64","name":"hello","suite":"ubuntu/resolute-security","version":"2.10-6"}]}` {
		t.Errorf("pkg.search = %v %s", rep, got)
	}
	if n := len(r.records("INTENT", 0)); n != 0 {
		t.Errorf("%d INTENTs for reads", n)
	}
}

// TestMaintRun: maint.run is uid 0's; its lists refresh may fail, and the run still answers ok, so no unit fails.
func TestMaintRun(t *testing.T) {
	r := newOSRig(t)
	if rep := r.s.admin(request{Op: "maint.run"}, peer{uid: 1000}); rep["ok"] != false {
		t.Errorf("an admin's maint.run: %v", rep)
	}
	if rep := r.s.admin(request{Op: "maint.run"}, peer{uid: 0}); rep["ok"] != true || rep["lists"] != "refreshed" || r.count(osplan.ModeLists) != 1 {
		t.Errorf("maint.run: %v", rep)
	}
	r.fail = errors.New("the mirror does not answer")
	if rep := r.s.admin(request{Op: "maint.run"}, peer{uid: 0}); rep["ok"] != true || rep["lists"] != "failed" {
		t.Errorf("maint.run with no mirror: %v", rep)
	}
	if _, _, _, ok := r.s.osp.current(); !ok {
		t.Error("a failed refresh dropped the snapshot")
	}
	// a refresh whose lists moved keeps the snapshot it replaced, which a binding that read it may still plan from,
	// until the next one moves them again
	r.fail = nil
	var ids []string
	for _, add := range []string{pkgStanza("tree", "2.1", "tree21"), pkgStanza("vim", "9.1", "vim91")} {
		s1, _, _, _ := r.s.osp.current()
		r.pkgs["ubuntu/resolute"] += add
		if rep := r.s.admin(request{Op: "maint.run"}, peer{uid: 0}); rep["lists"] != "refreshed" {
			t.Fatalf("maint.run: %v", rep)
		}
		s2, _, _, _ := r.s.osp.current()
		if s2.ID == s1.ID {
			t.Fatal("new lists, the same snapshot")
		}
		ids = append(ids, s1.ID)
	}
	for i, want := range []bool{false, true} {
		if _, err := os.Stat(filepath.Join(r.s.osp.dir, ids[i])); (err == nil) != want {
			t.Errorf("snapshot %d of 3: kept %v, want %v", i+1, err == nil, want)
		}
	}
}

// TestWorkDirStays: each cleanup of a unit's work dir names in the journal what it can't delete (#903), here a file in a
// 0500 dir, as in a read-only subvolume. The unit chose the file's name, which can't start a line of its own there, and a
// long name is cut.
func TestWorkDirStays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes a file in a 0500 dir")
	}
	r, b := newOSRig(t), newBaseRig(t)
	task := r.taskFor(t, "claude", 5)
	if err := r.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	writeBases(b.list, []image.Ref{b.serve(t, image.Config{})})
	_, _, pulls := b.s.basePaths()
	t.Cleanup(func() { // for t.TempDir's own
		for _, d := range []string{r.s.osp.work, r.s.osp.dir, pulls} {
			filepath.WalkDir(d, func(p string, d fs.DirEntry, _ error) error {
				if d.IsDir() {
					os.Chmod(p, 0o700)
				}
				return nil
			})
		}
	})
	leave := func(work string) error {
		d := filepath.Join(work, "sub")
		return errors.Join(os.Mkdir(d, 0o700), os.WriteFile(filepath.Join(d, "a\nb"+strings.Repeat("\x01", 250)), nil, 0o600), os.Chmod(d, 0o500), errors.New("the unit failed"))
	}
	r.s.osp.run = func(u osplan.Unit) error { return leave(u.Work) }
	b.s.basePull = func(_ context.Context, u pull.Unit) error { return leave(u.Work) }
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, tc := range []struct {
		name, dir string
		clean     func()
	}{
		{"a plan", r.s.osp.work, func() { r.ask(task, "claude", "os.pkg.install", "hello") }},
		{"a lists refresh", r.s.osp.dir, func() { r.s.osp.refreshLocked() }},
		{"the prune after it", r.s.osp.dir, func() { r.s.osp.prune(nil) }},
		{"a pull", pulls, func() { b.s.pullMissing(context.Background()) }},
		{"the next start's sweep of the pulls", pulls, b.s.sweepPulls},
	} {
		from := len(logs.String())
		tc.clean()
		stays := regexp.MustCompile(`(?m) rmtree: "` + regexp.QuoteMeta(filepath.Join(tc.dir, rmtree.Aside)) + `\w+" stays: "a\\nb(\\x01)+": permission denied$`)
		eventually(func() bool { return stays.MatchString(logs.String()[from:]) }) // on a busy machine it can outlast clean
		if l := logs.String()[from:]; !stays.MatchString(l) || strings.Contains(l, strings.Repeat(`\x01`, 250)) {
			t.Errorf("%s: want %s in the journal, which says:\n%s", tc.name, stays, l)
		}
	}
}
