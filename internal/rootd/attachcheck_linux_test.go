package rootd

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/ids"
	"agentbox/internal/proxy/gocache/goproxytest"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/secrets"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// attachRig is a clearRig whose rootd attaches a human to claude's workspace (#453): session, if set, is what runs in the container.
type attachRig struct {
	*clearRig
	session func() error
	ran     atomic.Int32 // sessions
}

func newAttachRig(t *testing.T) *attachRig {
	t.Helper()
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	r := &attachRig{clearRig: newClearRig(t)}
	quickStop(t, os.Getuid(), os.Getgid())
	r.s.cfg.Tasks.Cgroup = r.s.tasks.cfg.Cgroup
	r.s.cfg.Attach = ctxRunner(func(context.Context, attach.Session) error {
		if r.ran.Add(1); r.session != nil {
			return r.session()
		}
		return nil
	})
	return r
}

// attached is rootd's answer to an attach.
type attached struct {
	attachAnswer
	Code, Reason string
	says         string // what comes after it
}

// attachAnswer is what agentbox attach reads of it.
type attachAnswer struct {
	OK, WasClean                    bool
	Error, Digest, DependencyDigest string
	Look                            string
	Report                          depreport.Report
}

// ask is an attach of claude's with these two digests, from its request until rootd is done with it. It has taken one snapshot, and has
// left no task block and no snapshot but the reviewed one.
func (r *attachRig) ask(t *testing.T, control, deps string) (a attached) {
	t.Helper()
	snaps, ran := r.fb.count("snapshot"), r.ran.Load()
	a = r.askOnly(t, control, deps)
	if n := r.fb.count("snapshot") - snaps; n != 1 || a.OK != (r.ran.Load() == ran+1) || r.block() != "" {
		t.Errorf("an attach took %d snapshots, ran %d sessions and left the block %q: %+v", n, r.ran.Load()-ran, r.block(), a)
	}
	r.reviewed(t)
	return a
}

// askOnly is ask without a look at what it left.
func (r *attachRig) askOnly(t *testing.T, control, deps string) (a attached) {
	t.Helper()
	cli, srv := pair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srv.Close()
		r.s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: "bash", AckControlChanges: control, AckDependencyChanges: deps}, nil)
	}()
	b, err := io.ReadAll(cli)
	cli.Close()
	<-done
	line, rest, _ := bytes.Cut(b, []byte("\n"))
	must(t, err, json.Unmarshal(line, &a))
	a.says = string(rest)
	return a
}

// digests are what attach status --changes gives for the two flags. It has taken one snapshot and has left none but the reviewed one.
func (r *attachRig) digests(t *testing.T) (control, deps string) {
	t.Helper()
	snaps := r.fb.count("snapshot")
	rep := r.s.changes("claude", nil)
	if rep["ok"] != true {
		t.Fatalf("attach.changes: %v", rep)
	}
	if n := r.fb.count("snapshot") - snaps; n != 1 {
		t.Errorf("attach status --changes took %d snapshots", n)
	}
	r.reviewed(t)
	control, _ = rep["digest"].(string)
	deps, _ = rep["dependencyDigest"].(string)
	return control, deps
}

// accepts is an attach that accepts all that the checks find. It returns the reviewed snapshot from then on.
func (r *attachRig) accepts(t *testing.T) string {
	t.Helper()
	control, deps := r.digests(t)
	if a := r.ask(t, control, deps); !a.OK {
		t.Fatalf("an attach with both digests: %+v", a)
	}
	return r.reviewed(t)
}

// reviewed is claude's reviewed snapshot, which has to be there, "" for none. Any other snapshot in the directory has to have a row.
func (r *attachRig) reviewed(t *testing.T) string {
	t.Helper()
	keep, err := attach.Reviewed(r.s.db, "claude")
	rows, dirs := r.kept(t)
	must(t, err)
	if keep != "" && !slices.Contains(dirs, keep) {
		t.Errorf("the reviewed snapshot %s is gone: %q", keep, dirs)
	}
	for _, id := range dirs {
		if id != keep && !slices.Contains(rows, id) {
			t.Errorf("%s is left, which nothing names (the reviewed one is %q)", id, keep)
		}
	}
	return keep
}

// attaches is how many INTENTs of an attach the audit log has.
func (r *attachRig) attaches() int { return strings.Count(r.chain(), `"name":"agent.attach"`) }

// intended is the args of the newest one.
func (r *attachRig) intended() (args map[string]string) {
	for _, l := range strings.Split(r.chain(), "\n") {
		var rec struct {
			Type string
			Body struct {
				Name string
				Args map[string]string
			}
		}
		if json.Unmarshal([]byte(l), &rec) == nil && rec.Type == "INTENT" && rec.Body.Name == "agent.attach" {
			args = rec.Body.Args
		}
	}
	return args
}

// installed puts left-pad into claude's workspace as npm does, with the lockfile that pins it.
func (r *attachRig) installed(t *testing.T) {
	t.Helper()
	r.put(t, "package.json", `{"dependencies": {"left-pad": "^1.3.0"}}`+"\n")
	r.put(t, "package-lock.json", npmLock("node_modules/left-pad 1.3.0"))
	r.put(t, leftPad, "module.exports = 1\n")
}

const (
	leftPad    = "node_modules/left-pad/index.js"
	padChanged = `"left-pad" 1.3.0 (files changed, same version)`
	lookReview = "agentbox taint review claude shows what changed in the packages since the last clear"
)

// #453, A-G18: a changed control path and a changed package each refuse an attach until their own digest comes with it. Each refusal has
// exactly the parts of what is still open, and ends with each flag that the next try needs, also one that was right this time. A flag that
// nothing needs is ignored: the INTENT has only what the attach accepted.
func TestAttachFlags(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.put(t, ".mcp.json", "{}\n")
	n := 0
	for _, what := range []string{"none", "control", "package", "both"} {
		r.accepts(t)
		for i := range 16 {
			if n++; what == "control" || what == "both" {
				r.put(t, ".mcp.json", fmt.Sprintf("{\"n\": %d}\n", n))
			}
			if what == "package" || what == "both" {
				r.put(t, leftPad, fmt.Sprintf("module.exports = %d\n", n+1))
			}
			control, deps := r.digests(t)
			if (control != "") != (what == "control" || what == "both") || (deps != "") != (what == "package" || what == "both") {
				t.Fatalf("%s: the digests %q and %q", what, control, deps)
			}
			wrong := strings.Repeat("0", 64)
			ackControl, ackDeps := []string{"", control, wrong, deps}[i%4], []string{"", deps, wrong, control}[i/4]
			var parts, flags []string
			var want attachAnswer
			accepts := map[string]string{"name": "claude", "workspace": "claude"}
			if control != "" {
				flags, accepts["ackControlChanges"] = append(flags, " --ack-control-changes="+control), control
			}
			if deps != "" {
				flags, accepts["ackDependencyChanges"] = append(flags, " --ack-dependency-changes="+deps), deps
			}
			if control != "" && ackControl != control {
				if parts, want.Digest = append(parts, asksControl+`".mcp.json"`), control; ackControl != "" {
					parts = append(parts, "the --ack-control-changes digest does not match this list")
				}
			}
			next := "review them"
			if deps != "" && ackDeps != deps {
				if parts, want.DependencyDigest = append(parts, asksPackages+padChanged), deps; ackDeps != "" {
					parts = append(parts, "the --ack-dependency-changes digest does not match this check")
				}
				next += " (" + lookReview + ")"
			}
			if want.OK = len(parts) == 0; !want.OK {
				want.Error = strings.Join(append(parts, next+", then attach with"+strings.Join(flags, "")), "; ")
			}
			got := r.ask(t, ackControl, ackDeps)
			if (len(got.Report.High) == 1) != (want.DependencyDigest != "") {
				t.Errorf("%s, %.8q and %.8q: the report %+v", what, ackControl, ackDeps, got.Report)
			}
			if got.Look != map[bool]string{true: lookReview}[want.DependencyDigest != ""] {
				t.Errorf("%s, %.8q and %.8q: the hint %q", what, ackControl, ackDeps, got.Look)
			}
			got.Report, got.WasClean, got.Look = want.Report, false, ""
			if !reflect.DeepEqual(got.attachAnswer, want) {
				t.Errorf("%s changed, the digests %.8q and %.8q:\n got %+v\nwant %+v", what, ackControl, ackDeps, got.attachAnswer, want)
			}
			if in := r.intended(); want.OK && !maps.Equal(in, accepts) {
				t.Errorf("%s changed, the digests %.8q and %.8q: the INTENT has %v, want %v", what, ackControl, ackDeps, in, accepts)
			}
		}
	}
}

// #453, #969: the digest of the packages is over their files and lockfiles, so an edit that leaves the report as it was needs a new one. The
// same trees give the same digest at each try, in a snapshot of its own, and at agentbox attach status --changes. Why a check failed isn't
// in it, but that it did is: its report is one that nobody has seen yet.
func TestAttachDigest(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	line := func(digit string) string { return "six==1.17.0 --hash=sha256:" + strings.Repeat(digit, 64) + "\n" }
	r.put(t, "requirements.txt", "-r deps/base.in\n")
	r.put(t, "deps/base.in", line("1"))
	r.accepts(t)
	lock := npmLock("node_modules/left-pad 1.3.0")
	at := strings.Index(lock, "sha512-") + len("sha512-")
	hash := func(b string) string { return lock[:at] + strings.Repeat(b, 8) + lock[at+8:] }
	same := func(a, b attached) bool {
		a.Report.Snapshot, b.Report.Snapshot = "", ""
		return len(a.Report.High) > 0 && reflect.DeepEqual(a.Report, b.Report)
	}
	for _, c := range []struct{ name, file, first, second string }{
		{"a file of a package", leftPad, "module.exports = 2\n", "module.exports = 3\n"},
		{"the hash of a version", "package-lock.json", hash("A"), hash("B")},
		{"a hash in a file that a requirements file includes", "deps/base.in", line("2"), line("3")},
	} {
		r.put(t, c.file, c.first)
		one, again := r.ask(t, "", ""), r.ask(t, "", "")
		if one.DependencyDigest == "" || one.DependencyDigest != again.DependencyDigest || one.Report.Snapshot == again.Report.Snapshot || !same(one, again) {
			t.Errorf("%s: a retry with nothing changed:\n%+v\n%+v", c.name, one, again)
		}
		r.put(t, c.file, c.second)
		two := r.ask(t, "", one.DependencyDigest)
		if !same(one, two) || two.DependencyDigest == one.DependencyDigest || two.OK {
			t.Errorf("%s: a second edit, with the digest of the first:\n%+v\n%+v", c.name, one, two)
		}
		if _, deps := r.digests(t); deps != two.DependencyDigest {
			t.Errorf("%s: attach status --changes gives %s, the attach %s", c.name, deps, two.DependencyDigest)
		}
	}
	_, whole := r.digests(t)
	var failed []string
	for _, why := range []string{"oom", "timeout"} {
		r.s.depcheck = func(context.Context, accounts.Agent, string, string, string) ([]byte, string) { return nil, why }
		a := r.ask(t, "", "")
		if a.Report.Failed != why || !strings.Contains(a.Error, "the check of the packages failed ("+why+"), so every one that changed is high-risk") {
			t.Errorf("a check that failed with %s: %+v", why, a)
		}
		failed = append(failed, a.DependencyDigest)
	}
	if failed[0] != failed[1] || failed[0] == "" || failed[0] == whole {
		t.Errorf("two failures give the digests %q, the check of the same files that didn't fail gives %s", failed, whole)
	}
}

// boxStamp is treediff's own stamp, which each file has another one of in a copy.
var boxStamp = treediff.Stamp

// #453: a file that rootd had no room left to compare is as it was only if the report has it. Else the check failed, and all that changed
// or that nobody compared is asked about.
func TestAttachNoRoom(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.accepts(t)
	lower(t, &treediff.Stamp, boxStamp)
	nothing, err := json.Marshal(&depreport.Report{V: "agentbox-depreport/v1", By: "depcheck", High: []depreport.Item{}, Routine: depreport.Routine{Direct: []depreport.Item{}}})
	must(t, err)
	r.s.depcheck = func(context.Context, accounts.Agent, string, string, string) ([]byte, string) { return nothing, "" }
	if a := r.ask(t, "", ""); !a.OK {
		t.Errorf("a report of nothing, and rootd compared each file: %+v", a)
	}
	lower(t, &reviewContent, 0)
	if a := r.ask(t, "", ""); a.OK || !strings.HasPrefix(a.Error, asksPackages+`"depcheck" (check failed), "left-pad" (1 file); the check of the packages failed (size), so every one that changed is high-risk; `) {
		t.Errorf("a report of nothing, and no room for a file: %+v", a)
	}
}

// #453: the list of the accepted state says which control paths a human was shown, so one that it lacks is asked about although the
// reviewed snapshot has the same file: a later release can have more of them. What is in session-home is in no snapshot, and the list has
// its state.
func TestAttachNamesFromList(t *testing.T) {
	r := newAttachRig(t)
	r.put(t, "AGENTS.md", "be brief\n")
	r.put(t, ".mcp.json", "{}\n")
	npmrc := filepath.Join(r.home(), ".npmrc")
	must(t, os.WriteFile(npmrc, []byte("a=1\n"), 0o600))
	snap := r.accepts(t)
	if a := r.ask(t, "", ""); !a.OK {
		t.Fatalf("nothing changed: %+v", a)
	}
	_, err := r.s.db.Exec(`UPDATE attach_baseline SET manifest=json_remove(manifest, '$."AGENTS.md"')`)
	now, err1 := os.ReadFile(filepath.Join(r.ws, "AGENTS.md"))
	was, err2 := os.ReadFile(filepath.Join(r.snaps, snap, "AGENTS.md"))
	if must(t, err, err1, err2); !bytes.Equal(now, was) {
		t.Fatalf("the two files: %q and %q", now, was)
	}
	a := r.ask(t, "", "")
	if want := asksControl + `"AGENTS.md"; review them, then attach with --ack-control-changes=` + a.Digest; a.OK || a.Error != want {
		t.Errorf("a control path that the list lacks: %+v, want %s", a, want)
	}
	if a = r.ask(t, a.Digest, ""); !a.OK {
		t.Errorf("once it is accepted: %+v", a)
	}
	must(t, os.WriteFile(npmrc, []byte("a=2\n"), 0o600))
	if a = r.ask(t, "", ""); a.OK || !strings.HasPrefix(a.Error, asksControl+`"/home/agent/.npmrc"; `) {
		t.Errorf("a change in session-home: %+v", a)
	}
}

// #453: only an attach that needed an acknowledgement, got it and has its INTENT in the audit log changes the accepted state, list and
// snapshot. Each attach takes a snapshot, and none leaves another one than the accepted one.
func TestAttachKeeps(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.put(t, ".mcp.json", "{}\n")
	if snap := r.reviewed(t); snap != "" {
		t.Fatalf("a reviewed snapshot before the first attach: %s", snap)
	}
	first := r.accepts(t)
	state := func() string {
		var s string
		must(t, r.s.db.QueryRow(`SELECT manifest || snapshot FROM attach_baseline WHERE agent='claude'`).Scan(&s))
		return s
	}
	was, says := state(), rootdLog(t)
	unchanged := func(name string, a attached, ok bool) {
		t.Helper()
		if a.OK != ok || state() != was || r.reviewed(t) != first {
			t.Errorf("%s: %+v; the accepted state was %s, is %s", name, a, was, state())
		}
	}
	r.put(t, leftPad, "module.exports = 2\n")
	unchanged("a refused one", r.ask(t, "", ""), false)
	if want := "agent.attach claude: compared with " + first + ": 0 control paths, 1 high-risk, 0 routine\n"; !strings.Contains(says.String(), want) {
		t.Errorf("the journal of a refused one lacks %q:\n%s", want, says)
	}
	control, deps := r.digests(t)
	ack := r.s.audit
	r.s.audit = func(m map[string]any) error {
		if m["type"] == "INTENT" {
			return errors.New("the disk is full")
		}
		return ack(m)
	}
	unchanged("one whose INTENT isn't ACKed", r.ask(t, control, deps), false)
	r.s.audit = ack
	r.put(t, leftPad, "module.exports = 1\n")
	unchanged("one with nothing to accept", r.ask(t, "", ""), true)
	// a pin that nothing is installed for is routine: it needs no flag, and is not accepted either
	r.put(t, "package-lock.json", npmLock("node_modules/left-pad 1.3.0", "node_modules/chalk 5.3.0"))
	says.Reset()
	unchanged("one with a routine change", r.ask(t, "", ""), true)
	if want := "agent.attach claude: compared with " + first + ": 0 control paths, 0 high-risk, 1 routine\n"; !strings.Contains(says.String(), want) {
		t.Errorf("the journal of a routine one lacks %q:\n%s", want, says)
	}
	r.put(t, leftPad, "module.exports = 2\n")
	_, deps = r.digests(t)
	n := r.attaches()
	if a := r.ask(t, "", deps); !a.OK || state() == was || r.reviewed(t) == first || r.reviewed(t) == "" {
		t.Errorf("one that is acknowledged: %+v, the reviewed snapshot %s, was %s", a, r.reviewed(t), first)
	}
	if c := r.chain(); r.attaches() != n+1 || !strings.Contains(c, `"ackDependencyChanges":"`+deps+`"`) {
		t.Errorf("no INTENT has the digest %s that it accepted", deps)
	}
}

// #453 gate 1: a control path that changed since the reviewed snapshot refuses the attach, and once it is accepted the next attach compares
// with the new snapshot. It is the snapshot that counts and not the list: an edit there alone is asked about too.
func TestAttachReviewedSnapshot(t *testing.T) {
	r := newAttachRig(t)
	r.put(t, ".mcp.json", "{}\n")
	first := r.accepts(t)
	r.put(t, ".mcp.json", "{ }\n")
	a := r.ask(t, "", "")
	if a.OK || !strings.HasPrefix(a.Error, asksControl+`".mcp.json"; `) {
		t.Fatalf("a control path that changed: %+v", a)
	}
	if a = r.ask(t, a.Digest, ""); !a.OK || r.reviewed(t) == first {
		t.Fatalf("once it is accepted: %+v, the reviewed snapshot %s as before", a, r.reviewed(t))
	}
	if a = r.ask(t, "", ""); !a.OK {
		t.Errorf("the attach after that: %+v", a)
	}
	must(t, os.WriteFile(filepath.Join(r.snaps, r.reviewed(t), ".mcp.json"), []byte("{}\n"), 0o644))
	if a = r.ask(t, "", ""); a.OK || !strings.HasPrefix(a.Error, asksControl+`".mcp.json"; `) {
		t.Errorf("another file in the reviewed snapshot: %+v", a)
	}
}

// #453: the checks read the attach's snapshot, so what a human accepts is what they saw. An edit of the workspace that comes after it is
// asked about at the next attach.
func TestAttachChecksSnapshot(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	control, deps := r.digests(t)
	edits := 0
	lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
		if edits++; edits == 1 { // at the first file that rootd compares, which isn't this one
			r.put(t, leftPad, "module.exports = 2\n")
		}
		return contentStamp(e)
	})
	if a := r.ask(t, control, deps); !a.OK || edits == 0 {
		t.Errorf("an edit once the snapshot is made, after %d looks: %+v", edits, a)
	}
	if a := r.ask(t, "", ""); a.OK || !strings.HasPrefix(a.Error, asksPackages+padChanged) {
		t.Errorf("the next attach: %+v", a)
	}
}

// #453: two routine steps can't hide a risky one. A task moves the pin of a module, which needs no flag. Then it vendors that version, with
// the bytes that the pin has. The attach asks about that code, also if a human accepted the pin with something else in between: depdiff takes
// a file as routine only if a human saw code of its version before. Once one did, another file of it needs no flag, if it is as in the zip.
func TestAttachTwoRoutineSteps(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		r := newAttachRig(t)
		one := goproxytest.Module{Path: "example.com/one", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/one\n\ngo 1.26\n", "one.go": "package one\n"}}
		next := one
		next.Version, next.Files = "v1.1.0", map[string]string{"go.mod": one.Files["go.mod"], "one.go": "package one\n\nconst More = 1\n", "two.go": "package one\n\nconst Two = 2\n"}
		both := goCache(t, one, next)
		pin := func(m goproxytest.Module, sum string) {
			r.put(t, "go.mod", "module app\n\ngo 1.26\n\nrequire example.com/one "+m.Version+"\n")
			r.put(t, "go.sum", sum)
		}
		vendor := func(m goproxytest.Module) {
			r.put(t, "vendor/modules.txt", "# example.com/one "+m.Version+"\n## explicit; go 1.26\nexample.com/one\n")
			r.put(t, "vendor/example.com/one/one.go", m.Files["one.go"])
		}
		r.put(t, "main.go", "package main\n\nimport _ \"example.com/one\"\n")
		pin(one, strings.Join(slices.DeleteFunc(strings.SplitAfter(both, "\n"), func(l string) bool { return strings.Contains(l, " "+next.Version) }), ""))
		vendor(one)
		r.accepts(t)
		pin(next, both) // as go get leaves it
		if a := r.ask(t, "", ""); !a.OK {
			t.Fatalf("the pin alone: %+v", a)
		}
		if accepted {
			r.put(t, "AGENTS.md", "be brief\n")
			a := r.ask(t, "", "")
			if want := asksControl + `"AGENTS.md"; an acknowledgement also accepts 1 routine dependency change; review them, then attach with --ack-control-changes=` + a.Digest; a.Error != want {
				t.Errorf("a control path beside the pin:\n got %s\nwant %s", a.Error, want)
			}
			if a = r.ask(t, a.Digest, ""); !a.OK {
				t.Fatalf("with its digest: %+v", a)
			}
		}
		vendor(next)
		a := r.ask(t, "", "")
		if a.OK || !strings.HasPrefix(a.Error, asksPackages+`"example.com/one" v1.0.0 to v1.1.0 (new version, changed code); `) {
			t.Errorf("the first code of the new pin, which a human accepted (%v): %+v", accepted, a)
		}
		if a = r.ask(t, "", a.DependencyDigest); !a.OK {
			t.Errorf("with the digest of its code: %+v", a)
		}
		r.put(t, "vendor/example.com/one/two.go", next.Files["two.go"])
		says := rootdLog(t)
		if a = r.ask(t, "", ""); !a.OK || !strings.Contains(says.String(), ": 0 control paths, 0 high-risk, 1 routine\n") {
			t.Errorf("another file of that version, as in its zip: %+v\n%s", a, says)
		}
	}
}

// #453: rootd can stop at any time of an attach. During the check no session has run, so its next start lifts the task block and deletes the
// snapshot. The same holds until the block has the session's name, right after auditd has the INTENT. From then on it stays until a rescan.
func TestAttachCrash(t *testing.T) {
	for _, c := range []struct {
		name  string
		stops func(r *attachRig, die func()) // has die called where rootd stops
		block bool
	}{
		{"during the check of the packages", func(r *attachRig, die func()) {
			here := r.s.depcheck
			r.s.depcheck = func(ctx context.Context, a accounts.Agent, id, base, snap string) ([]byte, string) {
				die()
				return here(ctx, a, id, base, snap)
			}
		}, false},
		{"once auditd has the INTENT", func(r *attachRig, die func()) {
			ack := r.s.audit
			r.s.audit = func(m map[string]any) error {
				err := ack(m)
				if m["type"] == "INTENT" {
					die()
				}
				return err
			}
		}, false},
		{"once the block has the session's name", func(r *attachRig, die func()) {
			ack := r.s.audit
			r.s.audit = func(m map[string]any) error {
				if m["type"] == "WRITER_ADD" {
					die()
				}
				return ack(m)
			}
		}, true},
	} {
		r := newAttachRig(t)
		r.budgets(t, "")
		r.installed(t)
		kept := r.accepts(t)
		check, ack := r.s.depcheck, r.s.audit
		dead := false
		c.stops(r, func() {
			dead = true
			runtime.Goexit()
		})
		_, srv := pair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: "bash"}, nil)
		}()
		<-done
		if _, dirs := r.kept(t); !dead || r.block() == "" || len(dirs) != 2 {
			t.Fatalf("%s: rootd stopped (%v) with the block %q and the snapshots %q", c.name, dead, r.block(), dirs)
		}
		r.s.depcheck, r.s.audit = check, ack
		r.restart()
		r.s.tasks.sweepSnapshots()
		if got := r.reviewed(t); (r.block() != "") != c.block || got != kept {
			t.Errorf("%s, then the next start: the block %q, the reviewed snapshot %s, was %s", c.name, r.block(), got, kept)
		}
		if _, rep := r.startTaskOf(t); (rep["ok"] == true) == c.block {
			t.Errorf("%s, then the next start: a task: %v", c.name, rep)
		}
	}
}

// lost is the item of a check whose comparison with the reviewed snapshot ended in why.
func lost(why string) string {
	return `"accepted snapshot" (agentbox can't compare with it, so a changed lockfile may be missing here: ` + why + ")"
}

// #453: a reviewed snapshot that is gone, or that rootd can't read, counts as none, as on a box that an older release set up. Then each
// installed package is new, and the refusal says why. The list still knows the control paths. One that was there is an item of its own,
// also with no package left: no error lets an attach through.
func TestAttachSnapshotGone(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.put(t, ".mcp.json", "{}\n")
	r.accepts(t)
	const pad = `"left-pad" 1.3.0 (new code)`
	const isGone, noDir = "open the snapshot: no such file or directory", "open the snapshot: not a directory"
	for _, c := range []struct {
		name  string
		lose  func(dir string) error
		items []string
	}{
		{"none, as after an upgrade", func(string) error {
			var file string
			_, err := r.s.db.Exec(`ALTER TABLE attach_baseline DROP COLUMN snapshot`)
			must(t, err, r.s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&file))
			db, err := OpenDB(file)
			must(t, err, db.Close())
			r.s.tasks.sweepSnapshots()
			return nil
		}, []string{pad}},
		{"one that is gone", os.RemoveAll, []string{lost(isGone), pad}},
		{"one that is no directory any more", func(dir string) error { return cmp.Or(os.RemoveAll(dir), os.WriteFile(dir, nil, 0o600)) }, []string{lost(noDir), pad}},
		{"one that is gone, and no package is left", func(dir string) error {
			return cmp.Or(os.RemoveAll(dir), os.RemoveAll(filepath.Join(r.ws, "node_modules")), os.Remove(filepath.Join(r.ws, "package-lock.json")))
		}, []string{lost(isGone)}},
	} {
		keep, err := attach.Reviewed(r.s.db, "claude")
		must(t, err, c.lose(filepath.Join(r.snaps, keep)))
		says := rootdLog(t)
		a := r.askOnly(t, "", "")
		want := asksPackages + strings.Join(c.items, ", ") + "; " + noAccepted + "; review them (" + lookReview + "), then attach with --ack-dependency-changes=" + a.DependencyDigest
		if a.OK || a.Error != want || a.Digest != "" || !strings.Contains(says.String(), fmt.Sprintf("agent.attach claude: compared with no accepted snapshot: 0 control paths, %d high-risk, 0 routine\n", len(c.items))) {
			t.Errorf("%s:\n got %+v\nwant %s\nthe journal:\n%s", c.name, a, want, says)
		}
		if a = r.askOnly(t, "", a.DependencyDigest); !a.OK {
			t.Errorf("%s, once it is accepted: %+v", c.name, a)
		}
		if a = r.ask(t, "", ""); !a.OK {
			t.Errorf("%s, the attach after that: %+v", c.name, a)
		}
	}
}

// #453: a clear makes its snapshot S the reviewed one, so the next attach needs no flag for what it accepted, and attach's own older
// snapshot goes. S stays on the disk when a later attach accepts another state: the next review still compares with it. rootd's start keeps
// the reviewed snapshot too, and deletes one that nothing names.
func TestAttachAfterClear(t *testing.T) {
	r := newAttachRig(t)
	r.budgets(t, "")
	r.installed(t)
	r.put(t, ".mcp.json", "{}\n")
	first := r.accepts(t)
	r.put(t, ".mcp.json", "{ }\n")
	r.put(t, leftPad, "module.exports = 2\n")
	id, clean := r.waits(t)
	if a := r.ask(t, "", ""); a.OK || a.Digest == "" || a.DependencyDigest == "" || a.WasClean {
		t.Fatalf("before the clear: %+v", a)
	}
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatal(rep)
	}
	if got := r.reviewed(t); got != clean || exists(filepath.Join(r.snaps, first)) {
		t.Errorf("after the clear the reviewed snapshot is %s, want %s; attach's own is there: %v", got, clean, exists(filepath.Join(r.snaps, first)))
	}
	for _, wasClean := range []bool{true, false} {
		if a := r.ask(t, "", ""); !a.OK || a.WasClean != wasClean {
			t.Errorf("an attach after it, want one that says that the workspace was clean: %v: %+v", wasClean, a)
		}
	}
	r.put(t, leftPad, "module.exports = 3\n")
	kept := r.accepts(t)
	if kept == clean || !exists(filepath.Join(r.snaps, clean)) {
		t.Errorf("the next state that a human accepted is %s; the clear's %s is there: %v", kept, clean, exists(filepath.Join(r.snaps, clean)))
	}

	half := ids.New(ids.Snap)
	must(t, r.fb.Snapshot(r.ws, filepath.Join(r.snaps, half), "", true))
	r.restart()
	r.s.tasks.sweepSnapshots()
	if got := r.reviewed(t); got != kept || exists(filepath.Join(r.snaps, half)) {
		t.Errorf("after rootd's next start the reviewed snapshot is %s, want %s; the one without a name is there: %v", got, kept, exists(filepath.Join(r.snaps, half)))
	}
	if a := r.ask(t, "", ""); !a.OK {
		t.Errorf("an attach after that: %+v", a)
	}

	// neither an agent nor a review ever gets the reviewed snapshot: it has no row
	v := r.review(t)
	if v.head.Base != clean {
		t.Errorf("the next review compares with %s, want the last clear's %s", v.head.Base, clean)
	}
	v.hangUp()
	task := r.live(t)
	_, own := r.snapOf(task)
	r.restoreAsk(t, task, own)
	args := map[string]any{"id": kept}
	if d := denialOf(t, "workspace.restore", args, r.opIn(task, "workspace.restore", args)); d.Code != "NOT_FOUND_OR_NOT_OWNED" {
		t.Errorf("an agent's restore of the reviewed snapshot: %s", d.JSON())
	}
}

// #453, #741: on a nearly full disk a person frees space in the session. So there an attach's own snapshot goes before the session, unless it
// is to be the reviewed one, and rootd waits until Linux has given the space back. It waits before a refusal's answer too, which can say what
// to delete. If the delete raises the quota fence, no session starts.
func TestAttachLowDisk(t *testing.T) {
	r := newAttachRig(t)
	left, unread := uint64(lowRoom), error(nil)
	r.s.bench.room = func(int) (uint64, error) { return left, unread }
	bad := false
	r.s.inconsistent = func() (bool, error) { return bad, nil }
	var steps []string
	r.s.freed = func() error { steps = append(steps, "freed"); return nil }
	r.fb.before = func(call string) {
		if id, ok := strings.CutPrefix(call, "delete "); ok {
			if _, err := os.Lstat(filepath.Join(r.snaps, id)); err == nil {
				steps = append(steps, "delete")
			}
		}
	}
	r.session = func() error {
		_, dirs := r.kept(t)
		steps = append(steps, fmt.Sprintf("session, %d snapshots", len(dirs)))
		return nil
	}
	const line = "[agentbox] claude has less than 1 GiB of disk left. The reviewed snapshot keeps the space of each file in it, also of one that you delete here. " +
		"A clear frees it: agentbox taint review claude\r\n"
	accepting := func() (deps string) { // the digest, from an attach status --changes whose own steps don't count
		_, deps = r.digests(t)
		steps = nil
		return deps
	}
	is := func(what string, a attached, ok, told bool, want ...string) {
		t.Helper()
		if a.OK != ok || strings.Contains(a.says, line) != told || strings.Contains(a.says, "disk left") != told || !slices.Equal(steps, want) {
			t.Errorf("%s: %q, want %q; %+v\n%s", what, steps, want, a.attachAnswer, a.says)
		}
		steps = nil
	}
	is("1 GiB left", r.ask(t, "", ""), true, false, "session, 1 snapshots", "delete")
	left--
	is("less than that", r.ask(t, "", ""), true, false, "delete", "freed", "session, 0 snapshots")
	unread = errors.New("btrfs qgroup show: exit status 1")
	is("no word on what is left", r.ask(t, "", ""), true, false, "session, 1 snapshots", "delete")
	unread = nil
	r.installed(t)
	is("a refusal", r.ask(t, "", ""), false, false, "delete", "freed")
	if _, deps := r.digests(t); deps == "" || !slices.Equal(steps, []string{"delete", "freed"}) {
		t.Errorf("attach status --changes: %q, the digest %q", steps, deps)
	}
	is("the first accepted state", r.ask(t, "", accepting()), true, true, "session, 1 snapshots")
	is("nothing to accept", r.ask(t, "", ""), true, true, "delete", "freed", "session, 1 snapshots")
	r.put(t, leftPad, "module.exports = 2\n")
	is("another accepted state", r.ask(t, "", accepting()), true, true, "session, 2 snapshots", "delete", "freed")
	left = lowRoom
	is("1 GiB left again", r.ask(t, "", ""), true, false, "session, 2 snapshots", "delete")

	left = 0
	r.s.freed = func() error { steps = append(steps, "freed"); bad = true; return nil }
	n := r.attaches()
	a := r.ask(t, "", "")
	if is("the delete raises the fence", a, false, false, "delete", "freed"); a.Reason != "quota_fence" || r.attaches() != n {
		t.Errorf("a fence after the delete: %+v, %d INTENTs", a, r.attaches()-n)
	}
	bad = false
	r.s.freed = func() error {
		steps = append(steps, "freed")
		return errors.New("btrfs filesystem sync: exit status 1")
	}
	is("a wait that fails", r.ask(t, "", ""), true, true, "delete", "freed", "session, 1 snapshots")
}

// #30, #453: a restore that a human approves while rootd checks the workspace waits for the task block of that attach. No session starts,
// also if the check finds nothing: it would keep the block for hours. The restore runs right after the refusal.
func TestAttachRefusedRestore(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		r := newAttachRig(t)
		r.budgets(t, "")
		r.installed(t)
		task := r.live(t)
		_, snap := r.snapOf(task)
		r.put(t, "a.txt", "two\n")
		_, id := r.restoreAsk(t, task, snap)
		r.end(t, task)
		control, deps, reason := "", "", ""
		if accepted {
			control, deps = r.digests(t)
			reason = "restore_pending"
		}
		here, ran := r.s.depcheck, make(chan reply, 1)
		r.s.depcheck = func(ctx context.Context, a accounts.Agent, unit, base, now string) ([]byte, string) {
			if rep := r.approve(t, id); rep["state"] != "approved" {
				t.Errorf("approved during the check: %v", rep)
			}
			r.mu.Lock()
			r.undoRig.waits[id] = ran
			r.mu.Unlock()
			return here(ctx, a, unit, base, now)
		}
		if a := r.askOnly(t, control, deps); a.OK || a.Reason != reason || (a.DependencyDigest == "") != accepted || r.ran.Load() != 0 || r.attaches() != 0 {
			t.Errorf("the attach, its check passes (%v): %+v; %d sessions, %d INTENTs", accepted, a, r.ran.Load(), r.attaches())
		}
		select {
		case rep := <-ran:
			if b, err := os.ReadFile(filepath.Join(r.ws, "a.txt")); rep["state"] != "executed" || string(b) != "one\n" {
				t.Errorf("the restore after that: %v; the file: %q %v", rep, b, err)
			}
		case <-time.After(30 * time.Second):
			t.Error("nothing runs the restore after that")
		}
	}
}

// #453: a write that a full quota refused gives the live file a time that no snapshot gets (onDisk). attach status --changes reads a snapshot,
// as an attach does, so the attach takes its digest.
func TestAttachRefusedWrite(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.refusedWrite(t, leftPad)
	control, deps := r.digests(t)
	if a := r.ask(t, control, deps); deps == "" || !a.OK {
		t.Errorf("an attach with the digest %q: %+v", deps, a)
	}
}

// #453: a refusal that lists many packages is larger than what the socket holds. An admin can stop the CLI before it reads that, and the attach
// ends all the same: while it is there, agent.remove and the nightly take it for a session.
func TestAttachUnreadRefusal(t *testing.T) {
	r := newAttachRig(t)
	var pins []string
	for i := range 200 {
		pins = append(pins, fmt.Sprintf("node_modules/p%03d 1.0.0", i))
		r.put(t, fmt.Sprintf("node_modules/p%03d/index.js", i), "one\n")
	}
	r.put(t, "package-lock.json", npmLock(pins...))
	lower(t, &replyTimeout, 100*time.Millisecond)
	cli, srv := pair(t)
	must(t, srv.SetWriteBuffer(1)) // Linux's least, a few KiB
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: "bash"}, nil)
	}()
	select {
	case <-done:
		srv.Close()
	case <-time.After(20 * time.Second):
		t.Error("the attach waits for a CLI that doesn't read")
	}
	got, _ := io.ReadAll(cli)
	<-done
	if _, live := r.s.live.Load("claude"); live || r.block() != "" || r.reviewed(t) != "" || bytes.HasSuffix(got, []byte("\n")) || len(got) == 0 {
		t.Errorf("after it the agent has a session (%v), the block %q; the CLI got %d bytes, up to %q", live, r.block(), len(got), got[max(0, len(got)-20):])
	}
}

// #453: a refusal says how to see the files of the changed packages, and so does attach status --changes. The review of a tainted workspace has
// them. A clean one has no review: there it is a diff with the reviewed snapshot, which names them. Without that snapshot nothing does. A
// workspace that auditd doesn't call clean counts as tainted.
func TestAttachLook(t *testing.T) {
	r := newAttachRig(t)
	r.budgets(t, "")
	r.installed(t)
	want := func(what, look string, a attached) {
		t.Helper()
		next := "review them, then attach with "
		if look != "" {
			next = "review them (" + look + "), then attach with "
		}
		if a.OK || a.Look != look || !strings.HasSuffix(a.Error, "; "+next+"--ack-dependency-changes="+a.DependencyDigest) {
			t.Errorf("%s: want %q: %+v", what, look, a)
		}
		if rep := r.s.changes("claude", nil); rep["look"] != look || rep["dependencyDigest"] != a.DependencyDigest {
			t.Errorf("%s: attach status --changes: want %q: %v", what, look, rep)
		}
	}
	want("a tainted workspace, and no reviewed snapshot", lookReview, r.ask(t, "", ""))
	id, clean := r.waits(t)
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatal(rep)
	}
	r.put(t, leftPad, "module.exports = 2\n") // someone else than a task: nothing taints the workspace
	was := filepath.Join(r.snaps, clean)
	a := r.ask(t, "", "")
	const names = " names the files whose content changed"
	want("a clean one", "sudo diff -rq --no-dereference "+was+" "+r.ws+" | cat -v"+names, a)
	cmd, _, _ := strings.Cut(strings.TrimPrefix(a.Look, "sudo "), names)
	if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil || string(out) != fmt.Sprintf("Files %s/%s and %s/%[2]s differ\n", was, leftPad, r.ws) {
		t.Errorf("%s: %q, %v", cmd, out, err)
	}
	socket := r.s.cfg.AuditSocket
	r.s.cfg.AuditSocket += "-none"
	want("one of which auditd doesn't say if it is clean", lookReview, r.ask(t, "", ""))
	r.s.cfg.AuditSocket = socket
	must(t, os.RemoveAll(was))
	a = r.askOnly(t, "", "")
	want("a clean one whose reviewed snapshot is gone", "", a)
	if a := r.askOnly(t, "", a.DependencyDigest); !a.OK {
		t.Fatalf("with the digest of the packages: %+v", a)
	}
	if rep := r.s.changes("claude", nil); rep["ok"] != true || rep["look"] != nil {
		t.Errorf("attach status --changes with nothing to accept: %v", rep)
	}
}

// #453: rootd compares once more without the reviewed snapshot, unless the workspace alone is in the way. That snapshot has a part in how
// long a comparison takes and in how many changed files it finds, so the second one has its own time and list, for the workspace alone.
func TestAttachSecondComparison(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.put(t, "b.txt", "one\n")
	r.put(t, "c.txt", "one\n")
	base := r.accepts(t)
	const second = ": it counts as none\n" // in the journal
	all := func(why string) string {
		return asksPackages + lost(why) + `, "left-pad" 1.3.0 (new code); ` + noAccepted + "; "
	}
	digests := map[string]string{} // of the packages, by why the first comparison ended
	// asks is an attach that is refused with an answer that starts with want, after a second comparison or not. Else it says what came.
	asks := func(t *testing.T, want string, twice bool) (wrong string) {
		t.Helper()
		says := rootdLog(t)
		a := r.ask(t, "", "")
		if a.OK || !strings.HasPrefix(a.Error, want) || strings.Contains(a.Error, "snap_") || strings.Contains(says.String(), second) != twice || r.reviewed(t) != base {
			return fmt.Sprintf("want %q, and a second comparison: %v: %+v\n%s", want, twice, a, says)
		}
		digests[want] = a.DependencyDigest
		return ""
	}
	gone := func(t *testing.T, names ...string) {
		t.Helper()
		for _, n := range names {
			must(t, os.RemoveAll(filepath.Join(r.ws, n)))
		}
	}

	t.Run("entries", func(t *testing.T) {
		entries := -1 // the root is none
		must(t, filepath.WalkDir(filepath.Join(r.snaps, base), func(string, fs.DirEntry, error) error { entries++; return nil }))
		lower(t, &reviewEntries, entries)
		if a := r.ask(t, "", ""); !a.OK {
			t.Fatalf("two trees of %d entries: %+v", entries, a)
		}
		r.put(t, "d.txt", "")
		if wrong := asks(t, stepPackages+": '"+r.ws+"' "+wsfs.TooMuch, false); wrong != "" {
			t.Errorf("one too many in the workspace: %s", wrong)
		}
		gone(t, "b.txt", "c.txt", "d.txt")
		reviewEntries = entries - 1
		if wrong := asks(t, all("the snapshot "+wsfs.TooMuch), true); wrong != "" {
			t.Errorf("one too many in the reviewed snapshot: %s", wrong)
		}
	})

	t.Run("time", func(t *testing.T) {
		r.put(t, "d.txt", "")
		stamp := treediff.Stamp
		nap := func() { time.Sleep(2 * reviewTime) }
		for _, c := range []struct {
			name, want string
			stamps     func() func(wsfs.Entry) (string, error) // of one attach
		}{
			{"the reviewed snapshot takes it", all("the snapshot " + wsfs.TooSlow), func() func(wsfs.Entry) (string, error) {
				return func(e wsfs.Entry) (string, error) {
					if e.Rel == "c.txt" { // which only that has
						nap()
					}
					return stamp(e)
				}
			}},
			{"the content of a file that npm wrote again takes it", all(`"` + leftPad + `" ` + wsfs.TooSlow), func() func(wsfs.Entry) (string, error) {
				n := 0
				return func(e wsfs.Entry) (string, error) {
					if e.Rel == leftPad {
						if n++; n == 2 { // in the workspace, right before rootd reads both
							nap()
							return "again", nil
						}
					}
					return stamp(e)
				}
			}},
			{"the workspace takes it", stepPackages + ": '" + r.ws + "' " + wsfs.TooSlow, func() func(wsfs.Entry) (string, error) {
				return func(e wsfs.Entry) (string, error) {
					if e.Rel == "d.txt" { // which only that has
						nap()
					}
					return stamp(e)
				}
			}},
		} {
			// on a busy machine the time can run out in a comparison that should fit, so each has a few tries, with more of it
			for d := 100 * time.Millisecond; ; d *= 2 {
				lower(t, &reviewTime, d)
				lower(t, &treediff.Stamp, c.stamps())
				wrong := asks(t, c.want, true)
				if wrong == "" {
					break
				} else if d > 2*time.Second {
					t.Errorf("%s: %s", c.name, wrong)
					break
				}
			}
		}
	})

	t.Run("attributes", func(t *testing.T) { // of a file that both have, since rootd reads no other's
		const tooMany = "has too many extended attributes, or too large ones"
		stamp, n := treediff.Stamp, 0
		lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
			if e.Rel == leftPad {
				if n++; n == 2 { // in the workspace, and as wsfs says it, with the file's name
					var te *wsfs.TreeError
					errors.As(e.Stop(tooMany), &te)
					te.Path = e.Rel
					return "", te
				}
			}
			return stamp(e)
		})
		if wrong := asks(t, all(`"`+leftPad+`" `+tooMany), true); wrong != "" {
			t.Error(wrong)
		}
	})

	// one try can end in another error than the next, and what the admin accepts is the same
	if all := slices.Compact(slices.Sorted(maps.Values(digests))); len(digests) != 6 || len(all) != 2 || all[0] != "" {
		t.Errorf("the digests of the packages so far: %q", digests)
	}

	t.Run("list", func(t *testing.T) {
		many := func(dir string) {
			for i := range 40 {
				r.put(t, fmt.Sprintf("%s/f%02d.js", dir, i), "one\n")
			}
		}
		many("node_modules/old")
		base = r.accepts(t)
		gone(t, "node_modules/old")
		lower(t, &reviewListed, 40*(len("node_modules/old/f00.js")+listCost)-1) // one byte too short for 40 files, and left-pad fits
		if wrong := asks(t, all(`"node_modules/old" `+tooManyListed), true); wrong != "" {
			t.Errorf("the files that only the reviewed snapshot has fill it: %s", wrong)
		}
		many("node_modules/new")
		if wrong := asks(t, stepPackages+`: "node_modules/new" `+tooManyListed, true); wrong != "" {
			t.Errorf("the workspace fills it: %s", wrong)
		}

		// only the reviewed snapshot shows that a pin has another hash whose package isn't installed
		gone(t, "node_modules/new")
		const pin = "node_modules/lodash 4.17.21"
		lock := npmLock("node_modules/left-pad 1.3.0", pin)
		r.put(t, "package-lock.json", lock)
		base = r.accepts(t)
		sum := func(s string) string { h := sha512.Sum512([]byte(s)); return base64.StdEncoding.EncodeToString(h[:]) }
		r.put(t, "package-lock.json", strings.Replace(lock, sum(pin), sum("another"), 1))
		if wrong := asks(t, asksPackages+`"lodash" 4.17.21 (same version, other hash); `, false); wrong != "" {
			t.Errorf("another hash: %s", wrong)
		}
		gone(t, "node_modules")
		reviewListed = 0
		if wrong := asks(t, asksPackages+lost(`"node_modules/left-pad" `+tooManyListed)+"; "+noAccepted+"; ", true); wrong != "" {
			t.Errorf("another hash, and files whose deletion fills the list: %s", wrong)
		}
		base = r.accepts(t)
		if a := r.ask(t, "", ""); !a.OK {
			t.Errorf("the attach after the one that accepted it: %+v", a)
		}
	})

	// rootd holds an item for each package, and puts all of them into the digest and the answer. So it takes as many as a review does
	t.Run("packages", func(t *testing.T) {
		all := []string{"node_modules/a", "node_modules/b", "node_modules/c"}
		write := func(text string) {
			for _, dir := range all {
				r.put(t, dir+"/index.js", text)
				r.put(t, dir+"/LICENSE", text) // a package counts once, however many files it has
			}
			for i := range 5 { // so the one with most of the files isn't what takes the room
				r.put(t, fmt.Sprintf("%s/lib/%d.js", all[0], i), text)
			}
		}
		write("one\n")
		base = r.accepts(t)
		write("two\n")
		three := func() int { return 3 * countOf(depreport.Package{Eco: "npm", Name: "a", Dir: all[0]}.Item(0, 0, 0)) }
		lower(t, &reviewLines, three())
		if wrong := asks(t, asksPackages+`"a" (`, false); wrong != "" {
			t.Errorf("as many as fit: %s", wrong)
		}
		reviewLines--
		if wrong := asks(t, stepPackages+`: "node_modules" `+wsfs.TooLong, true); wrong != "" {
			t.Errorf("one byte too many in the workspace: %s", wrong)
		}
		gone(t, all[1:]...)
		if wrong := asks(t, asksPackages+lost(`"node_modules" `+wsfs.TooLong)+`, "a" (`, true); wrong != "" {
			t.Errorf("two of them only in the reviewed snapshot: %s", wrong)
		}

		// if no directory has more than half of them, the refusal names the workspace, and no command that would delete all of it
		gone(t, "node_modules")
		all = []string{"a/node_modules/a", "b/node_modules/a", "c/node_modules/a"}
		write("one\n")
		reviewLines = three() - 1
		if wrong := asks(t, stepPackages+": '"+r.ws+"' "+wsfs.TooLong+": delete what it doesn't need", true); wrong != "" {
			t.Errorf("packages of three trees: %s", wrong)
		}
		reviewLines++
		base = r.accepts(t)
		write("two\n")
		gone(t, "b", "c")
		reviewLines--
		if wrong := asks(t, asksPackages+lost("the workspace "+wsfs.TooLong)+`, "a" (`, true); wrong != "" {
			t.Errorf("packages of three trees, two of them only in the reviewed snapshot: %s", wrong)
		}
		reviewLines++
		write("two\n")
		gone(t, all[0]+"/lib") // the files count here
		lower(t, &reviewListed, 3*(len(all[0]+"/index.js")+len(all[0]+"/LICENSE")+2*listCost)-1)
		if wrong := asks(t, stepPackages+": '"+r.ws+"' "+tooManyListed+": delete what it doesn't need", true); wrong != "" {
			t.Errorf("files of three trees: %s", wrong)
		}
	})
}

// #453: agent.remove leaves neither the accepted state nor its snapshot, also while an attach is live or the workspace's lock is held, and
// before the archive would take them. So the next agent of the name is asked about a file that the old one had accepted, also if an attach
// that was past its last look wrote a row after that.
func TestAttachAgentRemoved(t *testing.T) {
	lower(t, &looseWait, 10*time.Millisecond)
	for _, during := range []string{"nothing", "an attach", "a step that has the workspace's lock"} {
		live := during == "an attach"
		r := newAttachRig(t)
		r.s.nested = func(string) ([]string, error) { return nil, nil }
		r.s.tasks.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return nil, 0, nil }
		r.put(t, ".mcp.json", "{}\n")
		r.accepts(t)
		left := func() string {
			var rows int
			must(t, r.s.db.QueryRow(`SELECT count(*) FROM attach_baseline`).Scan(&rows))
			_, dirs := r.kept(t)
			return fmt.Sprintf("%d rows, %d snapshots", rows, len(dirs))
		}
		archived := "no archive"
		killed, removed := make(chan struct{}), make(chan struct{})
		kill := sync.OnceFunc(func() { close(killed) }) // as on a box: the removal ends the agent's processes, before the archive
		r.s.applyOS = func() error { kill(); archived = left(); return nil }
		remove := func() {
			if rep := agentCall(r.s, "agent.remove", "claude"); rep["ok"] != true {
				t.Errorf("during %s: agent.remove: %v", during, rep)
			}
			close(removed)
		}
		unlock := func() {}
		if during == "a step that has the workspace's lock" {
			unlock = r.s.tasks.wsLock(undoWS, time.Second)
		}
		began := time.Now()
		if live {
			r.session = func() error { go remove(); <-killed; return nil }
			if a := r.askOnly(t, "", ""); !a.OK {
				t.Fatalf("the attach that is live: %+v", a)
			}
			<-removed
		} else {
			remove()
		}
		unlock()
		if d := time.Since(began); d > startWait/2 {
			t.Errorf("during %s: agent.remove took %v", during, d)
		}
		if archived != "0 rows, 0 snapshots" || left() != archived || r.block() != "" {
			t.Errorf("during %s: when the archive is made there are %s, after it %s, block %q", during, archived, left(), r.block())
		}
		r.session = nil
		must(t, attach.SaveBaseline(r.s.db, "claude", map[string]string{".mcp.json": "x"}, ids.New(ids.Snap)))
		if rep := agentCall(r.s, "agent.add", "claude"); rep["ok"] != true || left() != "0 rows, 0 snapshots" {
			t.Fatalf("during %s: agent.add: %v; left %s", during, rep, left())
		}
		if a := r.askOnly(t, "", ""); a.OK || !strings.HasPrefix(a.Error, asksControl+`".mcp.json"; `) {
			t.Errorf("during %s: the first attach of the next claude: %+v", during, a)
		}
	}
}

// rowAccounts is a rig's Accounts behind rootd's ids table: a removed agent isn't there, and the next one of its name has another uid.
// While broken is set, no look succeeds. then, if set, happens once, after a look and before its answer.
type rowAccounts struct {
	Accounts
	db     *sql.DB
	broken atomic.Bool
	then   atomic.Pointer[func()]
}

func (a *rowAccounts) Lookup(name string) (Account, error) {
	if a.broken.Load() {
		return Account{}, errors.New("disk I/O error")
	}
	row, err := accounts.Lookup(a.db, name)
	if err != nil {
		return Account{}, err
	}
	acct, err := a.Accounts.Lookup(name)
	acct.UID = uint32(row.UID())
	if then := a.then.Swap(nil); then != nil {
		(*then)()
	}
	return acct, err
}

// replaceRunner is a ctxRunner that calls stop once rootd ends its session, or stops one that an earlier rootd left.
type replaceRunner struct {
	ctxRunner
	stop  func()
	asked *atomic.Int32 // how often rootd stopped a session once its run was over
}

func (s replaceRunner) Run(ctx context.Context, x attach.Session) error {
	defer context.AfterFunc(ctx, s.stop)()
	return s.ctxRunner.Run(ctx, x)
}

func (s replaceRunner) Stop(string, string) error { s.asked.Add(1); s.stop(); return nil }

// replaceRig is an attachRig whose claude can be removed and added again as on a box: its user goes, and its workspace and session-home go
// into the archive. The first one's session-home has a login, so the end of a session of it has a token to look for.
type replaceRig struct {
	*attachRig
	accts *rowAccounts
	stop  func() // what rootd's stop of a session does
	asked atomic.Int32
}

func newReplaceRig(t *testing.T) *replaceRig {
	t.Helper()
	r := &replaceRig{attachRig: newAttachRig(t), stop: func() {}}
	r.s.cfg.Attach = replaceRunner{r.s.cfg.Attach.(ctxRunner), func() { r.stop() }, &r.asked}
	here := func() error { _, err := accounts.Lookup(r.s.db, "claude"); return err }
	lower(t, &lookupAgent, func(name string) (int, int, error) {
		if here() != nil {
			return 0, 0, user.UnknownUserError("ag-" + name)
		}
		return os.Getuid(), os.Getgid(), nil
	})
	r.s.nested = func(string) ([]string, error) { return nil, nil }
	r.accts = &rowAccounts{Accounts: r.s.tasks.cfg.Accounts, db: r.s.db}
	r.s.tasks.cfg.Accounts = r.accts
	r.s.tasks.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return nil, 0, nil }
	login := filepath.Join(r.home(), ".claude", ".credentials.json")
	must(t, os.MkdirAll(filepath.Dir(login), 0o700), os.WriteFile(login, []byte(`{"claudeAiOauth":{"accessToken":"`+leaked+`"}}`), 0o600))
	archive := t.TempDir()
	r.s.applyOS = func() error {
		if here() == nil {
			return errors.Join(os.MkdirAll(r.ws, 0o700), os.MkdirAll(r.home(), 0o700))
		}
		return errors.Join(os.Rename(r.ws, filepath.Join(archive, "workspace")), os.Rename(r.home(), filepath.Join(archive, "session-home")))
	}
	return r
}

// does runs agent.remove or agent.add of claude.
func (r *replaceRig) does(t *testing.T, op string) {
	t.Helper()
	if rep := agentCall(r.s, op, "claude"); rep["ok"] != true {
		t.Errorf("%s: %v", op, rep)
	}
}

// opens is an attach of claude's whose session is open, and goes on until rootd stops it. The answer comes once the attach is over.
func (r *replaceRig) opens(t *testing.T) <-chan attached {
	t.Helper()
	open, over, end := make(chan struct{}), make(chan struct{}), make(chan attached, 1)
	r.stop = sync.OnceFunc(func() { close(over) })
	r.session = func() error {
		close(open)
		select {
		case <-over:
		case <-time.After(20 * time.Second):
			t.Error("nothing stops the session")
		}
		return nil
	}
	go func() { end <- r.askOnly(t, "", "") }()
	select {
	case <-open:
	case a := <-end:
		t.Fatalf("no session: %+v", a)
	}
	return end
}

// refused is agent.remove or agent.add of claude that says why the old session isn't over. No agent has the name then.
func (r *replaceRig) refused(t *testing.T, op, why string) {
	t.Helper()
	rep := agentCall(r.s, op, "claude")
	if _, err := accounts.Lookup(r.s.db, "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), why) || !errors.Is(err, accounts.ErrNotFound) {
		t.Errorf("%s: %v, want %q; the agent: %v", op, rep, why, err)
	}
}

// next adds a new claude, which has nothing of the one before it: a task of it starts.
func (r *replaceRig) next(t *testing.T) {
	t.Helper()
	r.does(t, "agent.add")
	if why := r.starts(t); why != "" {
		t.Errorf("a task of the next claude: %s", why)
	}
	if ts, err := r.s.agentSeen("claude").All(); err != nil || len(ts) > 0 {
		t.Errorf("the next claude has %d token versions of the old one: %v", len(ts), err)
	}
}

// starts is why a task of claude's doesn't start, "" if it does. It ends at once.
func (r *replaceRig) starts(t *testing.T) string {
	t.Helper()
	id, rep := r.startTaskOf(t)
	if rep["ok"] != true {
		return fmt.Sprint(rep["reason"])
	}
	_, err := r.s.db.Exec(`UPDATE task_registry SET ended_at=1 WHERE task=?`, id)
	must(t, err)
	return ""
}

// alerted is the alerts of attaches.
func (r *replaceRig) alerted() (out []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.alerts {
		if strings.HasPrefix(a, "agentbox: attach ") {
			out = append(out, a)
		}
	}
	return out
}

// writers is how many sessions auditd has as writers of a workspace.
func (r *replaceRig) writers() (n int) {
	for l := range strings.Lines(r.chain()) {
		switch {
		case !strings.Contains(l, `"holder":"session:`):
		case strings.Contains(l, `"WRITER_ADD"`):
			n++
		case strings.Contains(l, `"WRITER_DEL"`):
			n--
		}
	}
	return n
}

// #1084: an agent is removed while a session of it is open, or about to start. That session ends, and only then does a new agent get the
// name. It has no task block then, and no alert says that tasks stay blocked. An agent that is still there keeps its block when its
// workspace can't be scanned.
func TestAttachAgentReplaced(t *testing.T) {
	const removed, failed = "session ended; the agent was removed", "token scan failed, tasks stay blocked"
	ends := func(t *testing.T, r *replaceRig, a attached) {
		t.Helper()
		if al, n := r.alerted(), r.writers(); !a.OK || !strings.Contains(a.says, removed) || strings.Contains(a.says, "blocked") || len(al) > 0 || n != 0 {
			t.Errorf("the end of the removed agent's session: %+v, alerts %q, writers %d", a, al, n)
		}
	}

	t.Run("a session that is open", func(t *testing.T) {
		r := newReplaceRig(t)
		end := r.opens(t)
		r.does(t, "agent.remove")
		if b := r.block(); b != "" {
			t.Errorf("the agent is removed, and its session still has the block %q", b)
		}
		if n := r.asked.Load(); n != 0 { // the removal ends the user, and with it the systemd that would stop it (#1115)
			t.Errorf("the removed agent's session was over, and rootd stopped it %d times", n)
		}
		r.next(t)
		ends(t, r, <-end)
		r.s.ends.Range(func(id, _ any) bool { t.Errorf("%v is over, and rootd could still end it", id); return true })
	})

	t.Run("a session that begins after the removal's first look", func(t *testing.T) {
		lower(t, &attachEnd, 5*time.Second)
		r, id := newReplaceRig(t), ids.New(ids.Session)
		_, err := r.s.db.Exec(`INSERT INTO task_block(agent, session, reason, started_ms) VALUES('claude', ?, ?, 1)`, id, attach.Live)
		must(t, err)
		r.s.live.Store("claude", id)
		r.s.applyOS = func() error { // right after it, the removal looks for the session
			time.AfterFunc(300*time.Millisecond, func() {
				r.s.ends.Store(id, context.CancelFunc(func() { attach.End(r.s.db, "claude", id, nil) }))
			})
			return nil
		}
		r.does(t, "agent.remove")
	})

	t.Run("a session whose processes need longer", func(t *testing.T) {
		r := newReplaceRig(t)
		lower(t, &removedWait, 30*time.Second) // sessionWait is 0
		end := r.opens(t)
		cg, over := sessionCgroup(r.s.cfg.Tasks.Cgroup, os.Getuid(), r.block()), r.stop
		populate(t, cg, "populated 1")
		r.stop = func() { over(); time.AfterFunc(200*time.Millisecond, func() { populate(t, cg, "populated 0") }) }
		r.does(t, "agent.remove")
		ends(t, r, <-end)
	})

	t.Run("a session that doesn't end in time", func(t *testing.T) {
		lower(t, &attachEnd, 20*time.Millisecond)
		r := newReplaceRig(t)
		end := r.opens(t)
		id, over := r.block(), r.stop
		r.stop = func() {}
		for _, op := range []string{"agent.remove", "agent.add"} {
			r.refused(t, op, "attach session "+id+" has not ended")
		}
		if b := r.block(); b != id {
			t.Errorf("the session that is open has the block %q, want %q", b, id)
		}
		over()
		ends(t, r, <-end)
		r.next(t)
	})

	t.Run("a session whose processes stay", func(t *testing.T) {
		r := newReplaceRig(t)
		old, err := accounts.Lookup(r.s.db, "claude")
		must(t, err)
		end := r.opens(t)
		id := r.block()
		for _, uid := range []int{os.Getuid(), old.UID()} { // the rig's attach has the first
			populate(t, sessionCgroup(r.s.cfg.Tasks.Cgroup, uid, id), "populated 1")
		}
		r.refused(t, "agent.remove", "still has processes")
		if a, al := <-end, r.alerted(); !strings.Contains(a.says, "the session's processes did not end") || len(al) != 1 || r.block() != id || r.writers() != 1 {
			t.Errorf("the end of a session whose processes stay: %+v, alerts %q, block %q, writers %d", a, al, r.block(), r.writers())
		}
		r.refused(t, "agent.add", "still has processes")
		populate(t, sessionCgroup(r.s.cfg.Tasks.Cgroup, old.UID(), id), "populated 0")
		if r.s.cleanupAgain(); r.block() != "" { // a round of cleanupLoop, if nobody adds the agent again
			t.Errorf("after a round of the retries the removed agent has the block %q", r.block())
		}
		r.next(t)
		if !eventually(func() bool { return r.writers() == 0 }) {
			t.Error("the session is still a writer")
		}
	})

	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("an attach without a session yet, after rootd's last look: %v", late), func(t *testing.T) {
			r := newReplaceRig(t)
			replace := func() { r.does(t, "agent.remove"); r.next(t) }
			check, want := r.s.depcheck, "agent claude was removed during the check"
			r.s.depcheck = func(ctx context.Context, a accounts.Agent, id, base, snap string) ([]byte, string) {
				defer func() {
					if late {
						r.accts.then.Store(&replace)
					} else {
						replace()
					}
				}()
				return check(ctx, a, id, base, snap)
			}
			if late {
				want = "the task block of claude is gone"
			}
			if a := r.askOnly(t, "", ""); a.OK || a.Error != want || r.ran.Load() != 0 || r.block() != "" || r.writers() != 0 {
				t.Errorf("the old claude's attach: %+v, sessions %d, block %q, writers %d; want %q", a, r.ran.Load(), r.block(), r.writers(), want)
			}
		})
	}

	for _, when := range []string{"its brokers answer", "its unit waits for the image"} {
		t.Run("a session that is about to start, while "+when, func(t *testing.T) {
			r := newReplaceRig(t)
			gone := make(chan reply, 1)
			remove := sync.OnceFunc(func() {
				go func() { gone <- agentCall(r.s, "agent.remove", "claude") }()
				if !eventually(func() bool { _, err := os.Stat(r.home()); return errors.Is(err, fs.ErrNotExist) }) {
					t.Error("claude is not removed")
				}
				if time.Sleep(200 * time.Millisecond); len(gone) > 0 {
					t.Error("the removal didn't wait for the attach")
				}
			})
			brokers := when == "its brokers answer"
			if brokers {
				r.s.tasks.cfg.MakeDir = func(string, string, uint32) error { remove(); return nil }
			}
			r.session = func() error {
				remove()
				r.s.agentMu.Lock() // podmanReset takes it on the way
				defer r.s.agentMu.Unlock()
				return accounts.ErrNotFound // as on a box, whose agent has no user any more
			}
			a := r.askOnly(t, "", "")
			if rep := <-gone; rep["ok"] != true {
				t.Errorf("agent.remove: %v", rep)
			}
			r.next(t)
			if !brokers {
				ends(t, r, a)
			} else if al, n := r.alerted(), r.writers(); a.OK || !strings.Contains(a.Error, "no session-home") || r.ran.Load() != 0 || len(al) > 0 || n != 0 {
				t.Errorf("the removed agent's attach: %+v, sessions %d, alerts %q, writers %d", a, r.ran.Load(), al, n)
			}
			r.s.tasks.sessions.Range(func(id, _ any) bool { t.Errorf("the sockets of %v are still open", id); return true })
		})
	}

	for _, by := range []string{"rootd's start", "attach rescan", "agent.add"} {
		t.Run("a session that an earlier rootd left, which ends at "+by, func(t *testing.T) {
			r := newReplaceRig(t)
			r.does(t, "agent.remove")
			id, stopped := ids.New(ids.Session), atomic.Bool{}
			r.stop = func() { stopped.Store(true) }
			must(t, attach.Begin(r.s.db, "claude", id, time.Now()), r.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "session:" + id, "workspace": undoWS}))
			r.s.agentSeen("claude").Add([]string{leaked})
			switch by {
			case "rootd's start":
				if r.s.sweepSessions(); !eventually(func() bool { return r.block() == "" }) {
					t.Errorf("the removed agent has the block %q", r.block())
				}
			case "attach rescan":
				if rep := r.s.rescan("claude", false); rep["ok"] != true || rep["blocked"] != false || r.block() != "" {
					t.Errorf("attach rescan: %v; the removed agent has the block %q", rep, r.block())
				}
			default:
				must(t, attach.BlockTask(r.s.db, "claude", ids.New(ids.Task), time.Now())) // a task that the removal couldn't end
			}
			r.next(t)
			if !stopped.Load() || !eventually(func() bool { return r.writers() == 0 }) {
				t.Errorf("the session was stopped: %v; writers %d", stopped.Load(), r.writers())
			}
		})
	}

	for _, what := range []string{"an agent that is still there", "an agent that rootd can't look up"} {
		t.Run(what, func(t *testing.T) {
			r := newReplaceRig(t)
			r.session = func() error {
				r.accts.broken.Store(what != "an agent that is still there")
				return os.Rename(r.ws, r.ws+".away")
			}
			a := r.askOnly(t, "", "")
			r.accts.broken.Store(false)
			if al := r.alerted(); !strings.Contains(a.says, failed) || len(al) != 1 || !strings.HasSuffix(al[0], "tasks stay blocked") {
				t.Errorf("the end of a session whose workspace can't be scanned: %+v, alerts %q", a, al)
			}
			must(t, os.Rename(r.ws+".away", r.ws))
			if why := r.starts(t); why != "attach_blocked" {
				t.Errorf("a task after it: %q", why)
			}
		})
	}
}

// An attach that starts right after an attach.rescan keeps its block: the rescan looks for a live attach once it has read the block, so that
// one is no session that an earlier rootd left.
func TestRescanLive(t *testing.T) {
	r := newAttachRig(t)
	conn, err := r.s.db.Conn(t.Context()) // rootd.db's only one: the rescan waits for it to read the block
	must(t, err)
	waits, got, id := r.s.db.Stats().WaitCount, make(chan reply, 1), ids.New(ids.Session)
	go func() { got <- r.s.rescan("claude", true) }()
	if !eventually(func() bool { return r.s.db.Stats().WaitCount > waits }) {
		t.Fatal("the rescan doesn't read the block")
	}
	r.s.live.Store("claude", id)
	_, err = conn.ExecContext(t.Context(), `INSERT INTO task_block(agent, session, reason, started_ms) VALUES('claude', ?, ?, 1)`, id, attach.Live)
	must(t, err, conn.Close())
	if rep := <-got; rep["ok"] != false || r.block() != id {
		t.Errorf("attach rescan --ack-restart: %v; the attach has the block %q, want %q", rep, r.block(), id)
	}
}

// goneAt is an Accounts in whose Lookup the human hangs up. It answers once rootd knows, whose watch of the connection then ends.
type goneAt struct {
	Accounts
	hangUp func()
}

func (g goneAt) Lookup(name string) (Account, error) {
	g.hangUp()
	stacks := make([]byte, 4<<20)
	if !eventually(func() bool {
		return !bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("rootd.(*server).attach.func"))
	}) {
		return Account{}, errors.New("rootd still watches a connection that hung up")
	}
	return g.Accounts.Lookup(name)
}

// #453: whatever stops an attach before its session leaves nothing: no INTENT, no session, no task block and no snapshot. It says what was
// wrong, with the paths of the workspace, and once that is gone the same attach starts.
func TestAttachFailures(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	kept := r.accepts(t)
	shortWaits(t, 50*time.Millisecond)
	here, accts := r.s.depcheck, r.s.tasks.cfg.Accounts
	// after gives what happens right after the check of the packages
	after := func(then func()) (gone func()) {
		r.s.depcheck = func(ctx context.Context, a accounts.Agent, id, base, snap string) ([]byte, string) {
			defer then()
			return here(ctx, a, id, base, snap)
		}
		return func() {
			r.s.depcheck, r.s.tasks.cfg.Accounts = here, accts
			for _, flag := range []*atomic.Bool{&r.s.rebooting, &r.s.fenced, &r.s.stopping} {
				flag.Store(false)
			}
		}
	}
	const wentAway = "the client is gone" // which only the journal says
	// imports makes a memory file in dir that imports too much. The refusal has to give the command that deletes it.
	imports := func(dir, name string) (want string, fault func(func()) func()) {
		at := filepath.Join(dir, name)
		return fmt.Sprintf("control paths: %q has more than 1000 different imports: take out what it doesn't need, or delete it, from a shell on the box, "+
				"also while the agent's tasks are blocked: sudo -u ag-claude rm -rf -- '%s' ", name, at), func(func()) func() {
				var b strings.Builder
				for i := range 1001 {
					fmt.Fprintf(&b, "@%d/../CLAUDE.md\n", i)
				}
				must(t, os.MkdirAll(filepath.Dir(at), 0o700), os.WriteFile(at, []byte(b.String()), 0o600))
				return func() { must(t, os.Remove(at)) }
			}
	}
	inTree, tooMuch := imports(r.ws, "CLAUDE.md")
	inHome, tooMuchHome := imports(r.home(), ".claude/CLAUDE.md")
	for _, c := range []struct {
		name, reason string
		want         string // the start of what it says
		fault        func(cli func()) (gone func())
	}{
		{"the check of the packages fails, and nothing changed", "", asksPackages + `"depcheck" (check failed); the check of the packages failed (oom), so every one that changed is high-risk; review them`, func(func()) func() {
			r.s.depcheck = func(context.Context, accounts.Agent, string, string, string) ([]byte, string) { return nil, "oom" }
			return func() { r.s.depcheck = here }
		}},
		{"a nested subvolume", "nested_subvolume", `NESTED_SUBVOLUME: the workspace holds nested subvolumes ["sub"]`, func(func()) func() {
			was := r.s.tasks.nested
			r.s.tasks.nested = func(string) ([]string, error) { return []string{"sub"}, nil }
			return func() { r.s.tasks.nested = was }
		}},
		{"the workspace's lock is held", "workspace_lock", "", func(func()) func() { return r.s.tasks.wsLock(undoWS, time.Second) }},
		{"the snapshot raises the quota fence", "quota_fence", "qgroups are inconsistent", func(func()) func() {
			r.fb.before = func(call string) {
				if strings.HasPrefix(call, "snapshot") {
					r.s.fenced.Store(true)
				}
			}
			return func() { r.fb.before = nil; r.s.fenced.Store(false) }
		}},
		{"btrfs fails", "", "the workspace's snapshot: ", func(func()) func() {
			r.fb.fail = func(call string) error {
				if strings.HasPrefix(call, "snapshot") {
					return syscall.EIO
				}
				return nil
			}
			return func() { r.fb.fail = nil }
		}},
		{"more files than the check reads", "", "installed packages: ", func(func()) func() {
			was := reviewEntries
			reviewEntries = 2
			return func() { reviewEntries = was }
		}},
		{"a memory file of the workspace that imports too much", "", inTree, tooMuch},
		{"one of session-home", "", inHome, tooMuchHome},
		{"a control path that leads into /proc", "", "control paths: ", func(func()) func() {
			at := filepath.Join(r.ws, "CLAUDE.md")
			must(t, os.Symlink("/proc/self/environ", at))
			return func() { os.Remove(at) }
		}},
		{"the nightly update waits to reboot the box once the check is done", "os_reboot_pending", "the box reboots for its nightly OS update", func(func()) func() {
			return after(func() { r.s.rebooting.Store(true) })
		}},
		{"the quota fence is up once the check is done", "quota_fence", "qgroups are inconsistent", func(func()) func() {
			return after(func() { r.s.fenced.Store(true) })
		}},
		{"rootd stops once the check is done", "stopping", "rootd is stopping, so nothing ran", func(func()) func() {
			return after(func() { r.s.stopping.Store(true) })
		}},
		{"another claude is there once the check is done", "", "agent claude was removed during the check", func(func()) func() {
			return after(func() { r.s.tasks.cfg.Accounts = newUID{accts} })
		}},
		{"the human hangs up once the check is done", "", wentAway, func(hangUp func()) func() {
			return after(func() { r.s.tasks.cfg.Accounts = goneAt{accts, hangUp} })
		}},
		{"the human hangs up during the check", "", "installed packages: " + wentAway, func(hangUp func()) func() {
			r.s.depcheck = func(ctx context.Context, _ accounts.Agent, _, _, _ string) ([]byte, string) {
				hangUp()
				<-ctx.Done()
				return nil, "stopped"
			}
			return func() { r.s.depcheck = here }
		}},
	} {
		n, ran, says := r.attaches(), r.ran.Load(), rootdLog(t)
		var cli io.Closer
		gone := c.fault(func() { cli.Close() })
		a, silent := r.askHere(t, &cli)
		if silent != strings.HasSuffix(c.want, wentAway) || a.OK || a.Reason != c.reason || strings.Contains(a.Error, "snap_") {
			t.Errorf("%s: %+v, no answer: %v", c.name, a, silent)
		}
		if !silent && !strings.HasPrefix(a.Error, c.want) || silent && !strings.Contains(says.String(), "agent.attach claude: refused: "+c.want+"\n") {
			t.Errorf("%s: want it to say %q: %+v\nthe journal:\n%s", c.name, c.want, a, says)
		}
		if r.attaches() != n || r.ran.Load() != ran || r.block() != "" || r.reviewed(t) != kept {
			t.Errorf("%s: %d INTENTs, %d sessions, block %q, the reviewed snapshot %s, was %s", c.name, r.attaches()-n, r.ran.Load()-ran, r.block(), r.reviewed(t), kept)
		}
		gone()
		if a := r.ask(t, "", ""); !a.OK {
			t.Errorf("%s, once that is gone: %+v", c.name, a)
		}
	}

	runs := make(chan struct{})
	r.s.depcheck = func(ctx context.Context, _ accounts.Agent, _, _, _ string) ([]byte, string) {
		runs <- struct{}{}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
		return nil, "stopped"
	}
	if rep := r.s.changes("claude", func(<-chan struct{}) bool { <-runs; return true }); rep["ok"] != false || rep["error"] != "installed packages: the client is gone" {
		t.Errorf("attach status --changes, whose human hangs up: %v", rep)
	}
	go func() { <-runs; r.s.drain(time.Second) }()
	if rep := r.s.changes("claude", nil); !maps.Equal(rep, cutOff) {
		t.Errorf("attach status --changes, while rootd stops: %v", rep)
	}
	n := r.fb.count("snapshot")
	if rep := r.s.changes("claude", nil); !maps.Equal(rep, stopped(sockAdmin, request{Op: "attach.changes"})) || r.fb.count("snapshot") != n {
		t.Errorf("one that begins once rootd is stopping, with %d snapshots: %v", r.fb.count("snapshot")-n, rep)
	}
	if _, dirs := r.kept(t); len(dirs) != 1 {
		t.Errorf("they left %v", dirs)
	}
}

// #453: a look at the packages can take as much memory as a review, so rootd does one of these at a time on the box. What comes second waits
// before it reads a file, and then ends as it would alone. A look gives up while it waits once its human does, or once rootd stops.
func TestAttachTurn(t *testing.T) {
	r := newAttachRig(t)
	r.s.tasks.cfg.Accounts = codexToo{dirAccounts{r.ws, r.snaps}}
	r.installed(t)
	of := filepath.Join(r.ws+".codex", leftPad)
	must(t, os.MkdirAll(filepath.Dir(of), 0o700), os.WriteFile(of, []byte("module.exports = 1\n"), 0o600),
		os.MkdirAll(attach.AgentPaths(r.s.attachRoot(), "codex", "").SessionHome, 0o700),
		r.s.audit(map[string]any{"type": "TAINT", "subject": "workspace:codex#2", "source": "web"}))
	turn := &r.s.reviews.turn
	wants := func(n int) func() bool { // n have the turn or wait for it
		return func() bool {
			turn.mu.Lock()
			defer turn.mu.Unlock()
			return n == 0 && turn.m[""] == nil || turn.m[""] != nil && turn.m[""].n == n
		}
	}
	// each starts one, whose end says what was wrong
	look := func(agent string, gone func(<-chan struct{}) bool) (end func() string) {
		c := make(chan reply, 1)
		go func() { c <- r.s.changes(agent, gone) }()
		return func() string {
			select {
			case rep := <-c:
				if rep["ok"] == true && rep["dependencyDigest"] != nil {
					return ""
				}
				return fmt.Sprint(rep["error"])
			case <-time.After(20 * time.Second):
				return "it never ended"
			}
		}
	}
	claudes := func() func() string { return look("claude", nil) }
	codexs := func() func() string { return look("codex", nil) }
	review := func() func() string {
		v := r.start(t, "codex")
		return func() string { defer v.hangUp(); return v.read() }
	}

	stamp := treediff.Stamp
	for _, c := range []struct {
		name          string
		first, second func() func() string
	}{
		{"a look, while one of another agent reads", codexs, claudes},
		{"a look, while a review reads", review, claudes},
		{"a review, while a look reads", claudes, review},
	} {
		var files atomic.Int32
		reading, free := make(chan struct{}), make(chan struct{})
		lower(t, &treediff.Stamp, func(e wsfs.Entry) (string, error) {
			if files.Add(1) == 1 {
				close(reading)
				<-free
			}
			return stamp(e)
		})
		first := c.first()
		select {
		case <-reading:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the first read nothing: %s", c.name, first())
		}
		second := c.second()
		if waits := eventually(wants(2)); !waits || files.Load() != 1 {
			t.Errorf("%s: it waits: %v, and %d files were read", c.name, waits, files.Load())
		}
		close(free)
		if a, b := first(), second(); a != "" || b != "" || !eventually(wants(0)) {
			t.Fatalf("%s: the first: %s; the second: %s; the turn is free: %v", c.name, a, b, wants(0)())
		}
	}

	// the wait is no part of the 10 minutes. On a busy machine they can run out in the look itself, so it has a few tries, with more of it
	free := turn.take("", nil)
	for d := 100 * time.Millisecond; ; d *= 2 {
		lower(t, &reviewTime, d)
		end := claudes()
		if !eventually(wants(2)) {
			t.Fatal("it doesn't wait")
		}
		time.Sleep(2 * d)
		free()
		wrong := end()
		free = turn.take("", nil)
		if wrong == "" {
			break
		} else if d > 2*time.Second {
			t.Errorf("it waited longer than it may look: %s", wrong)
			break
		}
	}
	if got := look("claude", func(<-chan struct{}) bool { return eventually(wants(2)) })(); got != "installed packages: the client is gone" {
		t.Errorf("the human hangs up while it waits: %s", got)
	}
	free()

	// a stop of rootd tells it so at once, also if the review ahead of it takes long to clean up
	in, cleaned := make(chan struct{}), make(chan struct{})
	r.s.depcheck = func(ctx context.Context, _ accounts.Agent, _, _, _ string) ([]byte, string) {
		close(in)
		<-ctx.Done()
		<-cleaned
		return nil, "stopped"
	}
	review()
	<-in
	end, all := claudes(), make(chan bool, 1)
	eventually(wants(2))
	go func() { all <- r.s.drain(20 * time.Second) }()
	if got := end(); got != cutOff["error"] || len(all) != 0 {
		t.Errorf("rootd stops while it waits, and all is done: %v: %s", len(all) != 0, got)
	}
	if close(cleaned); !<-all || !eventually(wants(0)) {
		t.Error("the stop waited in vain, or one still waits for its turn")
	}
}

// #453: the attach's session takes over the task block of its check, which rootd's next start would lift with no token scan. If that is
// gone, no session starts.
func TestAttachBlockGone(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	r.accepts(t)
	here, ran := r.s.depcheck, r.ran.Load()
	r.s.depcheck = func(ctx context.Context, a accounts.Agent, id, base, snap string) ([]byte, string) {
		_, err := r.s.db.Exec(`DELETE FROM task_block WHERE agent='claude'`)
		must(t, err)
		return here(ctx, a, id, base, snap)
	}
	if a := r.ask(t, "", ""); a.OK || a.Error != "the task block of claude is gone" || r.ran.Load() != ran {
		t.Errorf("%d sessions: %+v", r.ran.Load()-ran, a)
	}
	r.reviewed(t) // it leaves no other snapshot
}

// #453: the sweep at rootd's start deletes no snapshot if it can't read which one is the reviewed one.
func TestSweepKeepsReviewed(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	keep := r.accepts(t)
	rename := func(from, to string) {
		_, err := r.s.db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to)
		must(t, err)
	}
	rename("attach_baseline", "away")
	r.s.tasks.sweepSnapshots()
	rename("away", "attach_baseline")
	if _, err := os.Stat(filepath.Join(r.snaps, keep)); err != nil {
		t.Error(err)
	}
}

// #453: attach status --changes reads a snapshot too. So what keeps an attach from one refuses it as well, for the same reason, and leaves none.
func TestChangesRefused(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	shortWaits(t, 50*time.Millisecond)
	fence := func() (gone func()) { r.s.fenced.Store(true); return func() { r.s.fenced.Store(false) } }
	btrfs := func(does func() error) (gone func()) {
		r.fb.fail = func(call string) error {
			if strings.HasPrefix(call, "snapshot") {
				return does()
			}
			return nil
		}
		return func() { r.fb.fail = nil; r.s.fenced.Store(false) }
	}
	for _, c := range []struct {
		name, reason, want string // the start of what it says
		snaps              int    // that btrfs is asked for
		fault              func() (gone func())
	}{
		{"the quota fence is up", "quota_fence", "qgroups are inconsistent", 0, fence},
		{"the snapshot raises it", "quota_fence", "qgroups are inconsistent", 1, func() func() { return btrfs(func() error { fence(); return nil }) }},
		{"the workspace's lock is held", "workspace_lock", errBusy.Error() + ": try again", 0, func() func() { return r.s.tasks.wsLock(undoWS, time.Second) }},
		{"a nested subvolume", "nested_subvolume", `NESTED_SUBVOLUME: the workspace holds nested subvolumes ["sub"]`, 0, func() func() {
			was := r.s.tasks.nested
			r.s.tasks.nested = func(string) ([]string, error) { return []string{"sub"}, nil }
			return func() { r.s.tasks.nested = was }
		}},
		{"btrfs fails", "", "the workspace's snapshot: ", 1, func() func() { return btrfs(func() error { return syscall.EIO }) }},
	} {
		snaps, gone := r.fb.count("snapshot"), c.fault()
		rep := r.s.changes("claude", nil)
		gone()
		reason, _ := rep["reason"].(string)
		if rep["ok"] != false || reason != c.reason || !strings.HasPrefix(fmt.Sprint(rep["error"]), c.want) || r.fb.count("snapshot")-snaps != c.snaps || r.reviewed(t) != "" {
			t.Errorf("%s: %v, after %d snapshots", c.name, rep, r.fb.count("snapshot")-snaps)
		}
		if _, deps := r.digests(t); deps == "" {
			t.Errorf("%s, once that is gone: no digest", c.name)
		}
	}
}

// askHere is askOnly whose end of the connection is at cli, for someone who closes it. silent is whether rootd gave no answer.
func (r *attachRig) askHere(t *testing.T, cli *io.Closer) (a attached, silent bool) {
	t.Helper()
	c, srv := pair(t)
	*cli = c
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srv.Close()
		r.s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: "bash"}, nil)
	}()
	b, _ := io.ReadAll(c)
	c.Close()
	<-done
	line, _, ok := bytes.Cut(b, []byte("\n"))
	if ok {
		must(t, json.Unmarshal(line, &a))
	}
	return a, !ok
}

// #453, #741: an agent that fills its disk quota doesn't keep a human out, who frees the space in an attach. The snapshot is made and
// deleted past the limits, each in a step of its own: a step of another agent's review ends before one of an attach begins.
func TestAttachFullQuota(t *testing.T) {
	r := newAttachRig(t)
	r.installed(t)
	var mu sync.Mutex
	holder := ""
	set := func(to string) { mu.Lock(); defer mu.Unlock(); holder = to }
	r.s.past = func(step func() error) error { // as quota.Past
		set("claude")
		defer set("")
		return step()
	}
	r.s.tasks.over = r.s.overQuota
	r.fb.fail = func(call string) error {
		mu.Lock()
		defer mu.Unlock()
		if holder != "claude" {
			t.Errorf("%s: outside a step of its own, in that of %q", call, holder)
			return syscall.EDQUOT
		}
		return nil
	}
	control, deps := r.digests(t)
	snaps, gone := r.fb.count("snapshot"), r.fb.count("delete")
	in, release, codex := make(chan struct{}), make(chan struct{}), make(chan error)
	go func() {
		codex <- r.s.overQuota(func() error {
			set("codex")
			close(in)
			<-release
			return nil
		})
	}()
	<-in
	over := make(chan attached)
	go func() { over <- r.ask(t, control, deps) }()
	for r.block() == "" {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := r.fb.count("snapshot") - snaps; n != 0 {
		t.Errorf("%d snapshots while another agent's step is open", n)
	}
	close(release)
	if a := <-over; !a.OK || <-codex != nil {
		t.Errorf("an attach of an agent that fills its quota: %+v", a)
	}
	if a := r.ask(t, "", ""); !a.OK || r.fb.count("snapshot")-snaps != 2 || r.fb.count("delete")-gone != 1 {
		t.Errorf("the next one: %+v, btrfs %q", a, r.fb.calls)
	}
}

// #453, #210: a refusal names the first 50 changed packages and then has no digest, which would accept the others too. agentbox attach
// status --changes has them all, and its digest starts the attach. Each name is the agent's, so it is one quoted word.
func TestAttachLongLists(t *testing.T) {
	r := newAttachRig(t)
	r.put(t, ".mcp.json", "{}\n")
	r.accepts(t)
	var pins []string
	for i := range 50 {
		pins = append(pins, fmt.Sprintf("node_modules/p%02d 1.0.0", i))
		r.put(t, fmt.Sprintf("node_modules/p%02d/index.js", i), "one\n")
	}
	r.put(t, "package-lock.json", npmLock(pins...))
	r.put(t, "node_modules/a\x1b[2K\n\", \"b/index.js", "one\n") // npm takes no such name, so no lockfile has it
	a := r.ask(t, "", "")
	named, rest, _ := strings.Cut(strings.TrimPrefix(a.Error, asksPackages), "; ")
	items := strings.Split(named, "), ")
	if a.OK || len(items) != 51 || items[0] != `"!a\\u{001B}[2K\\u{000A}\", \"b" (files changed, in no lockfile` || items[49] != `"p48" 1.0.0 (new code` || items[50] != "... 1 more" ||
		rest != `agentbox attach status --agent claude --changes lists all 51, with the digest for --ack-dependency-changes` {
		t.Errorf("51 changed packages: %d items, then %q: %q", len(items), rest, items)
	}
	rep := r.s.changes("claude", nil)
	report := rep["report"].(depreport.Report)
	all, _ := DependencyChanges(report)
	digest, _ := rep["dependencyDigest"].(string)
	if len(all) != 51 || all[50] != `"p49" 1.0.0 (new code)` || digest != a.DependencyDigest || report.Snapshot != "" {
		t.Errorf("attach status --changes: %d items, the last %q, digest %s, that of the refusal %s", len(all), all[len(all)-1], digest, a.DependencyDigest)
	}
	r.put(t, "node_modules/p49/index.js", "two\n")
	if a := r.ask(t, "", digest); a.OK || a.DependencyDigest == digest {
		t.Errorf("a change in the 51st, with the digest from before: %+v", a)
	}
	r.put(t, "node_modules/p49/index.js", "one\n")
	if a := r.ask(t, "", digest); !a.OK {
		t.Errorf("with the digest of all 51: %+v", a)
	}
}
