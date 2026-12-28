package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/rootd/accounts"

	"golang.org/x/sys/unix"
)

// depRig is a rootd whose depcheck unit is a script in place of systemd-run, with what it asked systemctl for.
type depRig struct {
	*server
	dir, control string
	mu           sync.Mutex
	asked        []string
	stopped      func(unit string) error // what a stop does to the script
}

// rootdLog is what the code logs while the test runs, without the times.
func rootdLog(t *testing.T) *logBuf {
	says, flags := &logBuf{}, log.Flags()
	log.SetOutput(says)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	})
	return says
}

func newDepRig(t *testing.T, sh string) *depRig {
	t.Helper()
	r := &depRig{dir: t.TempDir(), control: t.TempDir(), stopped: func(string) error { return nil }}
	r.server = &server{cfg: Config{Systemctl: func(args ...string) ([]byte, error) {
		err := r.stopped(args[len(args)-1])
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asked = append(r.asked, strings.Join(args, " "))
		return nil, err
	}}}
	r.depcheck, r.history = r.depcheckUnit(r.control), r.historyUnit(r.control)
	r.runs(t, sh)
	t.Setenv("PATH", r.dir+":"+os.Getenv("PATH"))
	t.Setenv("DIR", r.dir)
	return r
}

// runs makes sh the script. It has the name of its unit in $1, after --unit=.
func (r *depRig) runs(t *testing.T, sh string) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(r.dir, "systemd-run"), []byte("#!/bin/sh\n"+sh+"\n"), 0o755))
}

// #35: the unit has the binary, the two trees and the agent's Go modules, read-only. It has no network, no process of anyone else's, no
// place to write, one capability, and not the call that would open any file of the disk with it.
func TestDepcheckArgv(t *testing.T) {
	want := []string{"systemd-run", "--unit=agentbox-depcheck@snap_2.service", "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec",
		"-p", "DynamicUser=yes", "-p", "PrivateNetwork=yes", "-p", "NoNewPrivileges=yes", "-p", "RootDirectory=/r", "-p", "MountAPIVFS=yes",
		"-p", "BindReadOnlyPaths=/bin/agentbox:/agentbox", "-p", "RuntimeMaxSec=300", "-p", "PrivateDevices=yes", "-p", "PrivatePIDs=yes", "-p", "PrivateIPC=yes",
		"-p", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "-p", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
		"-p", "SystemCallFilter=~open_by_handle_at", "-p", "SystemCallArchitectures=native",
		"-p", "InaccessiblePaths=-+/tmp -+/var/tmp -+/run -+/sys -+/dev/shm -+/dev/mqueue -+/dev/hugepages -+/dev/pts", "-p", "MemoryMax=2G", "-p", "TasksMax=256",
		"-p", "BindReadOnlyPaths=/s/snap_2:/snapshot", "-p", "BindReadOnlyPaths=-/c/claude:/cache", "-p", "BindReadOnlyPaths=/s/snap_1:/base",
		"/agentbox", "depcheck", "--base", "/base", "--snapshot", "/snapshot", "--cache", "/cache"}
	if got := depcheckArgv("/r", "/bin/agentbox", "snap_2", "/s/snap_1", "/s/snap_2", "/c/claude"); !slices.Equal(got, want) {
		t.Errorf("argv\n got %q\nwant %q", got, want)
	}
	// with no base there is an empty directory in its place
	at := slices.Index(want, "BindReadOnlyPaths=/s/snap_1:/base")
	if got := depcheckArgv("/r", "/bin/agentbox", "snap_2", "", "/s/snap_2", "/c/claude"); !slices.Equal(got, slices.Delete(want, at-1, at+1)) {
		t.Errorf("without a base: %q", got)
	}
}

// #964: the unit that reads the git dirs is the same one, but for what git needs: the programs of the box and a /tmp in memory. It gets no
// Go modules, and none of the programs that somebody put into /usr/local.
func TestHistoryArgv(t *testing.T) {
	want := depcheckArgv("/r", "/bin/agentbox", "snap_2-history", "/s/snap_1", "/s/snap_2", "/c/claude")
	swap := func(was string, now ...string) {
		t.Helper()
		at := slices.Index(want, was)
		if at < 0 {
			t.Fatalf("%q is no argument of the report's unit", was)
		}
		want = slices.Replace(want, at, at+1, now...)
	}
	swap("InaccessiblePaths=-+/tmp -+/var/tmp -+/run -+/sys -+/dev/shm -+/dev/mqueue -+/dev/hugepages -+/dev/pts",
		"InaccessiblePaths=-+/usr/local -+/var/tmp -+/run -+/sys -+/dev/shm -+/dev/mqueue -+/dev/hugepages -+/dev/pts")
	swap("BindReadOnlyPaths=-/c/claude:/cache", "SecureBits=no-setuid-fixup", "-p", "PrivateTmp=disconnected", "-p", "BindReadOnlyPaths=/usr /lib -/lib64")
	swap("--cache", "--history")
	at := slices.Index(want, "/cache")
	want = slices.Delete(want, at, at+1)
	if got := historyArgv("/r", "/bin/agentbox", "snap_2-history", "/s/snap_1", "/s/snap_2", nil); !slices.Equal(got, want) {
		t.Errorf("argv\n got %q\nwant %q", got, want)
	}
	if got := historyArgv("/r", "/bin/agentbox", "snap_2-history", "/s/snap_1", "/s/snap_2", []string{"1", "2"}); !slices.Equal(got, append(want, "--cleared", "1,2")) {
		t.Errorf("with two cleared commits: %q", got)
	}
}

// #964: it runs as the report's unit does, with a name and an output of its own.
func TestHistoryUnit(t *testing.T) {
	says := rootdLog(t)
	r := newDepRig(t, `printf '%s\n' "$@"`)
	exe, err := os.Executable()
	must(t, err)
	want := historyArgv(filepath.Join(r.control, "depcheck-root"), exe, "snap_2-history", "/s/snap_1", "/s/snap_2", []string{"1", "2"})[1:]
	if out, failed := r.history(t.Context(), "snap_2-history", "/s/snap_1", "/s/snap_2", []string{"1", "2"}); string(out) != strings.Join(want, "\n")+"\n" || failed != "" {
		t.Errorf("%q, and it got\n%s\nwant\n%s", failed, out, strings.Join(want, "\n"))
	}
	lower(t, &depTime, 0)
	lower(t, &depMore, time.Millisecond)
	r.runs(t, "echo no >&2; exec sleep 1000")
	if out, failed := r.history(t.Context(), "snap_2-history", "", "/s/snap_2", nil); out != nil || failed != "timeout" || !slices.Contains(r.asked, "stop agentbox-depcheck@snap_2-history.service") {
		t.Errorf("%q, %q, and systemctl got %q; the journal has %q", out, failed, r.asked, says)
	}
}

// #35: what the unit writes comes back as it is, up to 16 MiB. Else one word says why there is no report, and the journal what the unit
// said, with nothing in it that a terminal acts on. A unit that is still there once its time is up is stopped by its name.
func TestDepcheckUnit(t *testing.T) {
	says := rootdLog(t)
	r := newDepRig(t, "")
	stop := "stop agentbox-depcheck@snap_2.service"
	for _, c := range []struct {
		name, sh    string
		limit, more time.Duration
		size        int // of what comes back, all of it
		failed, log string
		asked       []string
	}{
		{"a report that took all the time", `printf '{}'`, 0, time.Hour, 2, "", "", nil},
		{"a report", `printf '{}'`, time.Hour, time.Hour, 2, "", "", nil},
		{"one of 16 MiB", "head -c 16777216 /dev/zero", time.Hour, time.Hour, 16 << 20, "", "", nil},
		{"a byte more", "head -c 16777217 /dev/zero", time.Hour, time.Hour, 0, "size", "", nil},
		{"an error", `printf 'no \033[2J\n' >&2; exit 1`, time.Hour, time.Hour, 0, "exit", `depcheck of snap_2 said "no \x1b[2J\n"` + "\ndepcheck of snap_2: exit status 1\n", nil},
		{"one with a credential", `printf 'ghp_0123456789abcdefghijABCDEFGHIJ012345' >&2; exit 1`, time.Hour, time.Hour, 0, "exit", `depcheck of snap_2 said "(a name holding a github-pat)"` + "\ndepcheck of snap_2: exit status 1\n", nil},
		{"a report of a unit that says more than the journal takes", `head -c 20000 /dev/zero | tr '\0' x >&2; printf '{}'`, time.Hour, time.Hour, 2, "", // #964: a line for each git dir
			`depcheck of snap_2 said "` + strings.Repeat("x", 4096) + "\"\n", nil},
		{"a report, and then an error", `printf '{}'; exit 1`, time.Hour, time.Hour, 0, "exit", "depcheck of snap_2: exit status 1\n", nil},
		{"a unit that its limit ended", "exit 1", 0, time.Hour, 0, "timeout", "", nil},
		{"one that nothing ends", "exec sleep 1000", 0, time.Millisecond, 0, "timeout", "", []string{stop, stop}},
	} {
		lower(t, &depTime, c.limit)
		lower(t, &depMore, c.more)
		r.runs(t, c.sh)
		says.Reset()
		r.asked = nil
		out, failed := r.depcheck(t.Context(), accounts.Agent{Name: "claude"}, "snap_2", "/s/snap_1", "/s/snap_2")
		if len(out) != c.size || failed != c.failed || says.String() != c.log {
			t.Errorf("%s: %d bytes, %q, and the journal has %q", c.name, len(out), failed, says.String())
		}
		if !slices.Equal(r.asked, c.asked) && !(len(c.asked) == 2 && slices.Equal(r.asked, c.asked[:1])) { // the second one is for a unit that starts late, or not at all
			t.Errorf("%s: systemctl got %q, want %q", c.name, r.asked, c.asked)
		}
	}
	// the root it runs in has what a unit mounts on, which its uid can enter, and the places of what it reads
	for name, mode := range map[string]os.FileMode{"proc": 0o755, "sys": 0o755, "dev": 0o755, "var": 0o755, "tmp": 0o777, "var/tmp": 0o777, "base": 0o755, "snapshot": 0o755, "cache": 0o755,
		"usr": 0o755, "lib": 0o755, "lib64": 0o755} {
		if fi, err := os.Stat(filepath.Join(r.control, "depcheck-root", name)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	if es, err := os.ReadDir(filepath.Join(r.control, "depcheck-root")); err != nil || len(es) != 12 {
		t.Errorf("the unit's root: %v %v", es, err)
	}
}

// #35: the unit goes on without systemd-run, and holds its output. So once the caller goes away, rootd stops it by its name at once, and
// again when systemd-run is gone: a unit that systemd was about to start wasn't there the first time. If nothing stops it, rootd waits
// depMore and no longer, and a systemctl that hangs gets depStop once, not for each stop. The unit here is what the script leaves behind.
// It says that it runs in a FIFO, which waits for the test.
func TestDepcheckStopped(t *testing.T) {
	says := rootdLog(t)
	r := newDepRig(t, `sleep 1000 &
echo $! > "$DIR/started"
wait`)
	must(t, unix.Mkfifo(filepath.Join(r.dir, "started"), 0o600))
	must(t, os.WriteFile(filepath.Join(r.dir, "systemctl"), []byte("#!/bin/sh\nexec sleep 1000\n"), 0o755))
	lower(t, &depTime, time.Hour)
	const stop, killed = "stop agentbox-depcheck@snap_2.service", "depcheck of snap_2: signal: killed\n"
	fake := r.cfg.Systemctl
	for _, c := range []struct {
		name      string
		systemctl func(...string) ([]byte, error)
		more      time.Duration
		refuse    error // of a stop
		asked     []string
		log       string
	}{
		{"a stop that works", fake, time.Hour, nil, []string{stop, stop}, killed},
		{"one that doesn't", fake, time.Millisecond, errors.New("busy"), []string{stop, stop}, strings.Repeat("depcheck of snap_2: stopping its unit: busy\n", 2) + killed},
		{"one that hangs", nil, time.Millisecond, nil, nil, strings.Repeat("depcheck of snap_2: stopping its unit: systemctl "+stop+": context deadline exceeded: \n", 2) + killed},
	} {
		r.cfg.Systemctl = c.systemctl
		if c.systemctl == nil {
			lower(t, &depStop, 100*time.Millisecond)
		}
		lower(t, &depMore, c.more)
		says.Reset()
		r.asked = nil
		ctx, hangUp := context.WithCancel(t.Context())
		unit := make(chan int, 1)
		kill := sync.OnceFunc(func() { unix.Kill(<-unit, unix.SIGKILL) })
		r.stopped = func(string) error {
			if c.refuse == nil {
				kill()
			}
			return c.refuse
		}
		go func() {
			b, err := os.ReadFile(filepath.Join(r.dir, "started"))
			pid, err2 := strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil || err2 != nil {
				t.Errorf("%s: the unit is %q: %v", c.name, b, err)
			}
			unit <- pid
			hangUp()
		}()
		out, failed := r.depcheck(ctx, accounts.Agent{Name: "claude"}, "snap_2", "", "/s/snap_2")
		kill()
		said := strings.Replace(says.String(), "signal: killed: ", "context deadline exceeded: ", 1) // the first one that hangs is killed, if it got to run at all
		if out != nil || failed != "exit" || !slices.Equal(r.asked, c.asked) || said != c.log {
			t.Errorf("%s: %q, %q, systemctl got %q, and the journal has %q", c.name, out, failed, r.asked, says.String())
		}
	}
}

// depFiles is rootd's own list of three changed files of two packages, and depGood depcheck's report of them.
var (
	npmA, goZ = depreport.Package{Eco: "npm", Name: "a", Dir: "node_modules/a"}, depreport.Package{Eco: "go", Name: "x.example/z", Dir: "vendor/x.example/z"}
	depFiles  = []depreport.File{{Path: "node_modules/a/1.js", Verb: "change", Of: &npmA}, {Path: "node_modules/a/2.js", Verb: "add", Of: &npmA}, {Path: "vendor/x.example/z/z.go", Verb: "add", Of: &goZ}}
)

func depGood() *depreport.Report {
	return &depreport.Report{V: "agentbox-depreport/v1", By: "depcheck",
		High: []depreport.Item{
			{Class: "drift", Eco: "npm", Name: "a", Version: "1.0.0", Dir: "node_modules/a", Files: 1, Changed: 1, Why: "files changed, same version", Paths: []string{"node_modules/a/1.js"}},
			{Class: "new", Eco: "npm", Name: "b", Dir: "node_modules/a", Files: 1, Added: 1, Why: "new code", Paths: []string{"node_modules/a/2.js"}}},
		Routine: depreport.Routine{Direct: []depreport.Item{}, Rest: []depreport.Item{{Eco: "go", Name: "x.example/z", Dir: "vendor/x.example/z", Files: 1, Added: 1, Why: "same as the cached zip"}}, Count: 1}}
}

// #35: rootd fills in the two snapshots of a report that fits its own list. Anything else is no report: each package with a changed file is
// a high-risk item then, by rootd's list alone, after one for the check itself. Each of the reports that are refused differs from the good
// one in one place.
func TestDepReport(t *testing.T) {
	const dir = "/data/snapshots/claude/"
	count := func(base, why string) depreport.Report {
		const read = "changed since the last review; no lockfile was read"
		return depreport.Report{V: "agentbox-depreport/v1", Base: base, Snapshot: "snap_2", By: "count", Failed: why, High: []depreport.Item{
			{Class: "anomaly", Name: "depcheck", Why: "check failed"},
			{Class: "tree", Eco: "npm", Name: "a", Dir: "node_modules/a", Files: 2, Added: 1, Changed: 1, Why: read},
			{Class: "tree", Eco: "go", Name: "x.example/z", Dir: "vendor/x.example/z", Files: 1, Added: 1, Why: read}}, Routine: depreport.Routine{Direct: []depreport.Item{}}}
	}
	good := *depGood()
	good.Base, good.Snapshot = "snap_1", "snap_2"
	says := rootdLog(t)
	of := func(change func(*depreport.Report)) string {
		r := depGood()
		change(r)
		b, err := json.Marshal(r)
		must(t, err)
		return string(b)
	}
	for _, c := range []struct {
		name, base, out, failed string
		want                    depreport.Report
	}{
		{"good", dir + "snap_1", of(func(*depreport.Report) {}), "", good},
		{"a path dropped", dir + "snap_1", of(func(r *depreport.Report) { r.High = r.High[:1] }), "", count("snap_1", "schema")},
		{"a path in two items", dir + "snap_1", of(func(r *depreport.Report) { r.High[1].Paths[0] = "node_modules/a/1.js" }), "", count("snap_1", "schema")},
		{"a routine entry with a file less", dir + "snap_1", of(func(r *depreport.Report) { r.Routine.Rest[0].Files, r.Routine.Rest[0].Added = 0, 0 }), "", count("snap_1", "schema")},
		{"a path that didn't change", dir + "snap_1", of(func(r *depreport.Report) { r.High[1].Paths[0] = "node_modules/a/3.js" }), "", count("snap_1", "schema")},
		{"its own names of the snapshots", dir + "snap_1", of(func(r *depreport.Report) { r.Base = "snap_1" }), "", count("snap_1", "schema")},
		{"two reports", dir + "snap_1", of(func(*depreport.Report) {}) + of(func(*depreport.Report) {}), "", count("snap_1", "schema")},
		{"nothing", dir + "snap_1", "", "", count("snap_1", "schema")},
		{"no base", "", of(func(*depreport.Report) {}), "timeout", count("", "timeout")},
		{"a failed unit", dir + "snap_1", "", "exit", count("snap_1", "exit")},
		{"too much", dir + "snap_1", "", "size", count("snap_1", "size")},
	} {
		s := &server{depcheck: func(_ context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
			if a.Name != "claude" || id != "snap_2" || base != c.base || snapshot != dir+"snap_2" {
				t.Errorf("%s: the unit is for %s, %s, %q and %q", c.name, a.Name, id, base, snapshot)
			}
			return []byte(c.out), c.failed
		}}
		says.Reset()
		got, err := s.depReport(t.Context(), accounts.Agent{Name: "claude"}, "snap_2", c.base, dir+"snap_2", depFiles)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", c.name, err, got, c.want)
		}
		line := `depcheck of snap_2: 2 high-risk items, 1 of them don't match their lockfile, 1 routine changes, in \d+ ms`
		if got.Failed != "" {
			line = "depcheck of snap_2 failed: " + got.Failed + `\. Every package with a changed file is a high-risk item`
		}
		if got.Failed == "schema" {
			line = "depcheck of snap_2: its report is refused: .+\n" + line
		}
		if !regexp.MustCompile("^" + line + "\n$").MatchString(says.String()) {
			t.Errorf("%s: the journal has %q, want %q", c.name, says.String(), line)
		}
		if m := got.Mismatch(); m != 1 {
			t.Errorf("%s: %d signs of an attack", c.name, m)
		}
	}
}

// #35: one depcheck runs at a time on the box, and the next one waits for its end. If the caller of the one that runs goes away, its unit is
// stopped by its name, because without systemd-run it would go on. The script here is a unit that ends once the test says so. It starts by
// writing its name into a FIFO, which waits for the test to read it.
func TestDepcheckOneAtATime(t *testing.T) {
	r := newDepRig(t, `unit=${1#--unit=}
mkdir "$DIR/runs" || echo "$unit starts while another one runs" >> "$DIR/two"
echo "$unit" > "$DIR/started"
read end < "$DIR/end"
rmdir "$DIR/runs"
printf '{}'`)
	must(t, unix.Mkfifo(filepath.Join(r.dir, "started"), 0o600), unix.Mkfifo(filepath.Join(r.dir, "end"), 0o600))
	r.stopped = func(string) error { return os.Remove(filepath.Join(r.dir, "runs")) }
	started := func(want string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(r.dir, "started"))
		if unit := strings.TrimSpace(string(b)); err != nil || unit != "agentbox-depcheck@"+want+".service" {
			t.Fatalf("%q starts, want %s (%v)", unit, want, err)
		}
	}
	type ended struct {
		rep depreport.Report
		err error
	}
	run := func(ctx context.Context, id string) chan ended {
		end := make(chan ended, 1)
		go func() {
			rep, err := r.depReport(ctx, accounts.Agent{Name: "claude"}, id, "", "/s/"+id, nil)
			end <- ended{rep, err}
		}()
		return end
	}
	waits := func(n int) { // until so many calls run or wait
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
			r.deps.mu.Lock()
			l := r.deps.m[""]
			ok := l != nil && l.n == n
			r.deps.mu.Unlock()
			if ok {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("no %d calls wait for one another", n)
			}
		}
	}

	gone := errors.New("the client is gone")
	ctx, hangUp := context.WithCancelCause(t.Context())
	first := run(ctx, "one")
	started("one")
	second := run(t.Context(), "two")
	waits(2)
	third, giveUp := context.WithCancelCause(t.Context())
	idle := run(third, "three")
	waits(3)
	giveUp(gone) // one that never got its turn runs nothing
	if e := <-idle; e.err != gone {
		t.Errorf("a caller that goes away while it waits: %+v", e)
	}
	hangUp(gone)
	if e := <-first; e.err != gone || !reflect.DeepEqual(e.rep, depreport.Report{}) {
		t.Errorf("a caller that goes away: %+v", e)
	}
	started("two")
	r.mu.Lock()
	asked := slices.Compact(slices.Clone(r.asked))
	r.mu.Unlock()
	if want := []string{"stop agentbox-depcheck@one.service"}; !slices.Equal(asked, want) {
		t.Errorf("systemctl got %q, want %q", asked, want)
	}
	must(t, os.WriteFile(filepath.Join(r.dir, "end"), []byte("now\n"), 0o600))
	if e := <-second; e.err != nil || e.rep.Snapshot != "two" || e.rep.Failed != "schema" { // {} is no report
		t.Errorf("the second one: %+v", e)
	}
	if b, err := os.ReadFile(filepath.Join(r.dir, "two")); err == nil {
		t.Errorf("%s", b)
	}

	// a rootd that starts stops what an earlier one left, whatever its name is
	says := rootdLog(t)
	for _, err := range []error{nil, errors.New("busy")} {
		r.asked, r.stopped = nil, func(string) error { return err }
		r.sweepDepchecks()
		if want := []string{"stop agentbox-depcheck@*.service"}; !slices.Equal(r.asked, want) || err == nil && says.String() != "" {
			t.Errorf("systemctl got %q at the start, want %q, and the journal has %q", r.asked, want, says)
		}
	}
	if want := "depcheck: stopping an earlier rootd's run: busy\n"; says.String() != want {
		t.Errorf("the journal has %q, want %q", says, want)
	}
}

// #35: if rootd can't make the unit's root, there is no report either.
func TestDepcheckNoRoot(t *testing.T) {
	r := newDepRig(t, "touch $DIR/ran")
	must(t, os.WriteFile(filepath.Join(r.control, "depcheck-root"), nil, 0o600))
	says := rootdLog(t)
	if out, failed := r.depcheck(t.Context(), accounts.Agent{Name: "claude"}, "snap_2", "", "/s/snap_2"); out != nil || failed != "exit" {
		t.Errorf("%q, %q", out, failed)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "ran")); err == nil {
		t.Error("it ran all the same")
	}
	if !strings.HasPrefix(says.String(), "depcheck of snap_2: mkdir ") {
		t.Errorf("the journal has %q", says)
	}
}
