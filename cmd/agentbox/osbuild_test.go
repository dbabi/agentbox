package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

// TestOsbuildApply: each mode of agentbox osbuild apply first checks that it runs in a private mount namespace, then has
// gens.Mounts' view of the box, then gens' flock, and only then works (#29): in the host's namespace it mounts nothing.
// Words rootd would not send are refused before any of it, and a build reads only the closure its row binds.
func TestOsbuildApply(t *testing.T) {
	saved := applyBox
	defer func() { applyBox = saved }()
	ad, al, st, re := gens.AfterDelete, gens.Alert, gens.Settled, gens.Record
	defer func() { gens.AfterDelete, gens.Alert, gens.Settled, gens.Record = ad, al, st, re }()
	gens.AfterDelete, gens.Alert, gens.Settled, gens.Record = nil, nil, nil, nil // an earlier test's os command left them set
	var steps []string
	step := func(s string) { steps = append(steps, s) }
	var private, mount, lock, work error
	applyBox.private = func() error { step("private"); return private }
	applyBox.mount = func() (string, error) { step("mount"); return "/top", mount }
	applyBox.lock = func(wait bool) (func(), error) {
		if !wait {
			t.Error("a health run's lock would fail the unit")
		}
		step("lock")
		return func() { step("unlock") }, lock
	}
	applyBox.build = func(u gens.ApplyUnit, top string) error {
		step(strings.Join(strings.Fields("build "+u.Gen+" "+u.Op+" "+u.Action+" "+u.Unit+" "+top), " "))
		return work
	}
	applyBox.arm = func(b gens.Built, op, plan string, noReboot bool, top string) (*gens.Pending, error) {
		s := strings.TrimSpace(fmt.Sprintf("%s %s %s %s %s %.5s %v %v %s %s", map[bool]string{true: "back to", false: "arm"}[b.Rollback], b.Gen, b.Kernel, b.Entry, op, plan, *b.Base, noReboot, top,
			map[bool]string{true: "with its services' state"}[b.ServiceState]))
		if b.BootMarks != (gens.BootMarks{}) {
			s += fmt.Sprintf(" %+v", b.BootMarks)
		}
		step(s)
		return nil, work
	}
	applyBox.disarm = func(gen, op, top string) error { step("disarm " + gen + " " + op + " " + top); return work }
	applyBox.commit = func(gen, top string) error { step("commit " + gen + " " + top); return work }
	applyBox.settle = func(top string) error { step("settle " + top); return work }
	applyBox.fixGrub = func() error { step("fixgrub"); return work }
	applyBox.save = func(gen string) error { step("save " + gen); return work }
	h := strings.Repeat("ab", 32)
	id := []string{"osbuild", "apply", "--gen", "gen-4", "--op", "pnd_1"}
	build := append(id[:6:6], "--closure", h, "--debs", "/cas/debs/"+h, "--reserve", "5")
	arm := append(id[:6:6], "--arm", "--closure", h, "--entry", "agentbox-gen-4-7.0-1")
	unit := append(id[:6:6], "--enable", "a.service")
	back := []string{"osbuild", "apply", "--rollback", "gen-1", "--op", "pnd_1", "--entry", "agentbox-gen-1-7.0-1"}
	disarm := append(id[:6:6], "--disarm")
	commit := append(id[:4:4], "--commit")
	for _, tc := range []struct {
		name string
		args []string
		set  func()
		want string
	}{
		{"build", build, nil, "private, mount, lock, build gen-4 pnd_1 /top, unlock"},
		{"arm", arm, nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {false false false} false /top, unlock"},
		{"arm for root's own reboot", append(arm[:len(arm):len(arm)], "--no-reboot"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {false false false} true /top, unlock"},
		{"arm on a base with a network", append(arm[:len(arm):len(arm)], "--base-route", "--base-dns", "--base-tailscale"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {true true true} false /top, unlock"},
		{"arm on a base that lacks DNS", append(arm[:len(arm):len(arm)], "--base-route", "--base-tailscale"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {true false true} false /top, unlock"},
		{"arm of a plan that has ntfy", append(arm[:len(arm):len(arm)], "--service-state"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {false false false} false /top with its services' state, unlock"},
		{"arm of a signed plan that has shim", append(arm[:len(arm):len(arm)], "--boot-chain", "--signed"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {false false false} false /top {BootChain:true NewKernel:false Signed:true}, unlock"},
		{"arm of an unsigned plan that has a kernel", append(arm[:len(arm):len(arm)], "--new-kernel"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 ababa {false false false} false /top {BootChain:false NewKernel:true Signed:false}, unlock"},
		{"build that enables a unit", unit, nil, "private, mount, lock, build gen-4 pnd_1 enable a.service /top, unlock"},
		{"build that disables a unit", append(id[:6:6], "--disable", "a.service"), nil, "private, mount, lock, build gen-4 pnd_1 disable a.service /top, unlock"},
		{"arm of a unit's build", append(id[:6:6], "--arm", "--entry", "agentbox-gen-4-7.0-1"), nil, "private, mount, lock, arm gen-4 7.0-1 agentbox-gen-4-7.0-1 pnd_1 pnd_1 {false false false} false /top, unlock"},
		{"rollback", back, nil, "private, mount, lock, back to gen-1 7.0-1 agentbox-gen-1-7.0-1 pnd_1 pnd_1 {false false false} false /top, unlock"},
		{"rollback on a base with a network, for root's own reboot", append(back[:len(back):len(back)], "--base-route", "--base-dns", "--base-tailscale", "--no-reboot"), nil, "private, mount, lock, back to gen-1 7.0-1 agentbox-gen-1-7.0-1 pnd_1 pnd_1 {true true true} true /top, unlock"},
		{"disarm", disarm, nil, "private, mount, lock, disarm gen-4 pnd_1 /top, unlock"},
		{"commit", commit, nil, "private, mount, lock, commit gen-4 /top, unlock"},
		{"settle", append(id[:4:4], "--settle"), nil, "private, mount, lock, settle /top, unlock"},
		{"fixgrub", append(id[:4:4], "--fixgrub"), nil, "private, mount, lock, fixgrub, unlock"},
		{"service snapshots", append(id[:4:4], "--service-snapshots"), nil, "private, mount, lock, save gen-4, unlock"},
		{"build in the host's namespace", build, func() { private = gens.ErrHostMounts }, "private"},
		{"arm in the host's namespace", arm, func() { private = gens.ErrHostMounts }, "private"},
		{"rollback in the host's namespace", back, func() { private = gens.ErrHostMounts }, "private"},
		{"disarm in the host's namespace", disarm, func() { private = gens.ErrHostMounts }, "private"},
		{"commit in the host's namespace", commit, func() { private = gens.ErrHostMounts }, "private"},
		{"service snapshots in the host's namespace", append(id[:4:4], "--service-snapshots"), func() { private = gens.ErrHostMounts }, "private"},
		{"no mounts", build, func() { mount = errors.New("x") }, "private, mount"},
		{"no lock", build, func() { lock = errors.New("x") }, "private, mount, lock"},
		{"the work fails", disarm, func() { work = errors.New("x") }, "private, mount, lock, disarm gen-4 pnd_1 /top, unlock"},
		{"two modes and a build's words", append(build[:len(build):len(build)], "--arm", "--disarm"), nil, ""},
		{"a commit that names a row", append(id[:6:6], "--commit"), nil, ""},
		{"a commit that is off", append(id[:4:4], "--commit=false"), nil, ""},
		{"no reboot without an arm", append(disarm[:len(disarm):len(disarm)], "--no-reboot"), nil, ""},
		{"a base without an arm", append(disarm[:len(disarm):len(disarm)], "--base-dns"), nil, ""},
		{"services' state without an arm", append(disarm[:len(disarm):len(disarm)], "--service-state"), nil, ""},
		{"a signed commit", append(commit[:len(commit):len(commit)], "--signed"), nil, ""},
		{"service snapshots that name a row", append(id[:6:6], "--service-snapshots"), nil, ""},
		{"two units", append(unit[:len(unit):len(unit)], "--disable", "b.service"), nil, ""},
		{"a unit and a closure", append(build[:len(build):len(build)], "--enable", "a.service"), nil, ""},
		{"a unit and an arm", append(arm[:len(arm):len(arm)], "--enable", "a.service"), nil, ""},
		{"a unit's path", append(id[:6:6], "--enable", "/etc/a.service"), nil, ""},
		{"a rollback and --gen", append(back[:len(back):len(back)], "--gen", "gen-1"), nil, ""},
		{"a rollback and an arm", append(back[:len(back):len(back)], "--arm"), nil, ""},
		{"a signed rollback", append(back[:len(back):len(back)], "--signed"), nil, ""},
		{"a rollback with no entry", back[:6], nil, ""},
		{"no words", id[:2], nil, ""},
		{"a build with no closure", id, nil, ""},
		{"another generation's entry", append(id[:6:6], "--arm", "--closure", h, "--entry", "agentbox-gen-5-7.0-1"), nil, ""},
		{"a stray word", append(disarm[:len(disarm):len(disarm)], "x"), nil, ""},
	} {
		steps, private, mount, lock, work = nil, nil, nil, nil, nil
		if tc.set != nil {
			tc.set()
		}
		err := run(tc.args)
		ok := tc.set == nil && tc.want != ""
		if got := strings.Join(steps, ", "); got != tc.want || (err == nil) != ok {
			t.Errorf("%s: %v, steps %q; want %q", tc.name, err, got, tc.want)
		}
	}
	if gens.AfterDelete == nil || gens.Alert == nil || gens.Settled == nil || gens.Record == nil {
		t.Error("the modes tell rootd of no delete, alert, settled trial or audit record")
	}
	// the closure on disk is not the one the row binds: nothing is built, and rootd reads why in the result
	defer func(d string) { gens.StateDir = d }(gens.StateDir)
	gens.StateDir = t.TempDir()
	m, err := (&osplan.Plan{BaseGen: 3, Snapshot: "lists-0", Entries: []osplan.Entry{{Op: "Remv", Package: "hello", Arch: "arm64", Old: "1"}}}).Bound()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	job := filepath.Join(gens.StateDir, gens.JobFile("pnd_1"))
	os.MkdirAll(filepath.Dir(job), 0o700)
	os.WriteFile(job, raw, 0o600)
	err = buildRow(gens.ApplyUnit{Gen: "gen-4", Op: "pnd_1", Closure: h}, t.TempDir())
	var r gens.Result
	res, rerr := os.ReadFile(filepath.Join(gens.StateDir, gens.ResultFile("pnd_1")))
	json.Unmarshal(res, &r)
	if err == nil || rerr != nil || r.OK || !strings.HasSuffix(r.Error, "not the bound "+h) {
		t.Errorf("another closure than the bound one: %v; result %s (%v)", err, res, rerr)
	}
	// nor is a unit's
	raw, _ = json.Marshal(gens.UnitBound{Unit: "b.service", BaseGen: 3})
	os.WriteFile(job, raw, 0o600)
	err = buildRow(gens.ApplyUnit{Gen: "gen-4", Op: "pnd_1", Action: "enable", Unit: "a.service"}, t.TempDir())
	if res, _ := os.ReadFile(filepath.Join(gens.StateDir, gens.ResultFile("pnd_1"))); err == nil || !strings.Contains(string(res), `"ok":false`) || !strings.Contains(err.Error(), `is "b.service", not "a.service"`) {
		t.Errorf("another unit than the bound one: %v; result %s", err, res)
	}
}

// TestNoGrubReboot: nothing agentbox runs, on the box or in its gates, is grub-reboot or grub-set-default, which rewrite
// grubenv in place, so a power cut could leave it empty (§3.3 step 8, #29). The words may stand in comments, in docs and
// in the list of the GRUB writers that a build looks for.
func TestNoGrubReboot(t *testing.T) {
	word := regexp.MustCompile(`grub-reboot|grub-set-default`)
	root := "../.."
	n := 0
	for _, dir := range []string{"cmd", "internal", "systemd", "install", "hack", "image", "apt", ".github"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "testdata") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			n++
			for i, l := range strings.Split(string(b), "\n") {
				if !word.MatchString(l) {
					continue
				}
				comment := "#"
				if strings.HasSuffix(p, ".go") {
					comment = "//"
				}
				code, _, _ := strings.Cut(l, comment)
				if !word.MatchString(code) {
					continue
				}
				if rel, _ := filepath.Rel(root, p); rel == "internal/rootd/gens/units.go" { // the build's list of GRUB writers: data, and no exec
					if strings.Contains(string(b), "exec.Command") || strings.Contains(string(b), "run(") {
						t.Errorf("%s runs commands beside its list of GRUB writers", rel)
					}
					continue
				}
				t.Errorf("%s:%d: %s", p, i+1, strings.TrimSpace(l))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 300 {
		t.Errorf("only %d files read", n)
	}
}

// TestAuditRecord: a unit's ALERT waits in rootd.db's audit outbox, from which rootd sends it to the audit log (#742).
func TestAuditRecord(t *testing.T) {
	defer func(db string) { alertDB = db }(alertDB)
	alertDB = filepath.Join(t.TempDir(), "rootd.db")
	auditRecord(map[string]any{"type": "ALERT", "reason": "bootchain_retired", "gen": 7})
	db, err := rootd.OpenDB(alertDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var recs string
	if err := db.QueryRow(`SELECT group_concat(rec) FROM audit_outbox`).Scan(&recs); err != nil || recs != `{"gen":7,"reason":"bootchain_retired","type":"ALERT"}` {
		t.Errorf("the outbox has %s, %v", recs, err)
	}
}
