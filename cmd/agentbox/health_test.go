package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/onfailure"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
)

// unitState is one unit as the stand-in for systemctl knows it.
type unitState struct {
	load, active, file, result string
	unmet                      bool          // ConditionResult=no
	checked                    bool          // it has a ConditionTimestamp
	restarts                   int           // NRestarts
	up                         time.Duration // since ActiveEnterTimestamp, 0 for none; under 0 once the clock went back
}

// show prints u as systemd 259's systemctl show does.
func (u unitState) show(name string) string {
	stamp := func(d time.Duration, ok bool) string {
		if !ok {
			return ""
		}
		return time.Now().Add(-d).UTC().Format("Mon 2006-01-02 15:04:05.000000 MST")
	}
	cond := "yes"
	if u.unmet {
		cond = "no"
	}
	return fmt.Sprintf("Id=%s\nLoadState=%s\nActiveState=%s\nUnitFileState=%s\nConditionResult=%s\nConditionTimestamp=%s\nResult=%s\nNRestarts=%d\nActiveEnterTimestamp=%s\nInactiveEnterTimestamp=\n",
		name, u.load, u.active, u.file, cond, stamp(time.Hour, u.checked), u.result, u.restarts, stamp(u.up, u.up != 0))
}

// fakeSystemctl stands in for systemctl on a box with these units.
type fakeSystemctl struct {
	t     *testing.T
	units map[string]unitState
	looks int            // how often the units were shown
	then  map[string]int // the look from which a unit is up again
	fail  string         // a verb that fails
	out   string         // printed in place of show's output
}

// newBoxUnits is a healthy box with the release's own unit files: an enabled unit runs, but those that wait for the local
// LLM's model, which this box has not fetched.
func newBoxUnits(t *testing.T) *fakeSystemctl {
	t.Helper()
	es, err := os.ReadDir("../../systemd")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSystemctl{t: t, units: map[string]unitState{
		ntfyUnit:      {"loaded", "active", "enabled", "success", false, true, 0, time.Hour},
		tailscaledSvc: {"not-found", "inactive", "", "success", false, false, 0, 0},
		// neither the release's nor the box's worry
		"apt-daily.service": {"loaded", "failed", "static", "exit-code", false, true, 0, time.Hour},
	}}
	for _, e := range es {
		b, err := os.ReadFile(filepath.Join("../../systemd", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		u := unitState{"loaded", "inactive", "static", "success", false, false, 0, 0}
		if strings.Contains(string(b), "\n[Install]\n") {
			u = unitState{"loaded", "active", "enabled", "success", false, true, 0, time.Hour}
			if strings.Contains(string(b), "\nConditionPathExists=/") {
				u = unitState{"loaded", "inactive", "enabled", "success", true, true, 0, 0}
			}
		}
		f.units[e.Name()] = u
	}
	return f
}

func (f *fakeSystemctl) run(args ...string) ([]byte, error) {
	if args[0] == f.fail {
		return nil, errors.New("exit status 1")
	}
	var opts []string
	i := slices.Index(args, "--")
	if i < 0 {
		f.t.Fatalf("systemctl %q names its units with no --", args)
	}
	opts, names := args[1:i], args[i+1:]
	var out []string
	switch {
	case args[0] == "is-enabled":
		for _, n := range names {
			u, ok := f.units[n]
			if !ok {
				u.file = "not-found"
			}
			out = append(out, u.file+"\n")
		}
		return []byte(strings.Join(out, "")), errors.New("exit status 1") // as with a masked one: the words count
	case f.out != "":
		return []byte(f.out), nil
	case slices.Contains(opts, "--state=failed"):
		if !slices.Equal(names, []string{"agentbox*"}) {
			f.t.Fatalf("systemctl %q", args)
		}
		for n, u := range f.units {
			if u.active == "failed" && strings.HasPrefix(n, "agentbox") {
				out = append(out, u.show(n))
			}
		}
	default:
		f.looks++
		for _, n := range names {
			if strings.Contains(n, "@.") {
				return nil, fmt.Errorf("Unit name %s is missing the instance name.", n)
			}
			u, ok := f.units[n]
			if !ok {
				u = unitState{"not-found", "inactive", "", "success", false, false, 0, 0}
			}
			if from, ok := f.then[n]; ok && f.looks >= from {
				u.active, u.up = "active", time.Second
			}
			out = append(out, u.show(n))
		}
	}
	return []byte(strings.Join(out, "\n")), nil
}

// healthStandIn puts a stand-in for each thing the health checks read, for one test.
func healthStandIn(t *testing.T) *fakeSystemctl {
	t.Helper()
	saved := healthReads
	t.Cleanup(func() { healthReads = saved })
	f := newBoxUnits(t)
	healthReads.systemctl, healthReads.unitWait = f.run, 0
	healthReads.unitDir = func() (string, error) { return "../../systemd", nil }
	healthReads.stopped = func() ([]string, error) { return nil, nil }
	healthReads.space = func() (uint64, uint64, error) { return 100 << 30, 50 << 30, nil }
	healthReads.budgets = filepath.Join(t.TempDir(), "budgets.toml")
	healthReads.net = func() gens.Net { t.Error("the network was read"); return gens.Net{} }
	healthReads.fits = func() error { t.Error("the databases' sizes were read"); return nil }
	healthReads.root = func() (bool, string, time.Duration, error) { return false, "boot", time.Hour, nil }
	return f
}

// #741: every unit the release ships is loaded and not masked, an enabled one runs, one that is started on demand or that
// systemd skipped has not failed, no other agentbox* unit has failed, ntfy runs, and tailscaled does where it is enabled. A
// unit that dies at each start never counts as up, and one that is down for a moment does not count as down. States that
// can't be read fail the check.
func TestHealthUnits(t *testing.T) {
	const (
		keys, git = "agentbox-keys.service", "agentbox-git.service"
		decide    = "agentbox-llm@decide.service"
		ingress   = "agentbox-ingress@.socket"
	)
	starting := unitState{"loaded", "activating", "enabled", "success", false, true, 0, 0}
	down := unitState{"loaded", "inactive", "enabled", "success", false, true, 0, 0}
	for _, tc := range []struct {
		name  string
		unit  string
		state *unitState // nil: systemd has not got the unit
		want  string     // the one problem, "" for none
		trial string     // the one a trial has, where it is another
	}{
		{"a new box", "agentbox-none.service", nil, "", ""},
		{"masked", keys, &unitState{"masked", "inactive", "masked", "success", false, false, 0, 0}, keys + " is masked, not loaded", ""},
		{"masked while it runs", keys, &unitState{"masked", "active", "masked", "success", false, true, 0, time.Hour}, keys + " is masked, not loaded", ""},
		{"not installed", keys, nil, keys + " is not-found, not loaded", ""},
		{"a unit file systemd refuses", git, &unitState{"bad-setting", "inactive", "static", "success", false, false, 0, 0}, git + " is bad-setting, not loaded", ""},
		{"enabled, not started", keys, &unitState{"loaded", "inactive", "enabled", "success", true, false, 0, 0}, keys + " is inactive, not active", ""},
		{"enabled, stopped", keys, &down, keys + " is inactive, not active", ""},
		{"enabled, failed", keys, &unitState{"loaded", "failed", "enabled", "exit-code", false, true, 0, time.Hour}, keys + " failed (exit-code)", ""},
		{"enabled, skipped, then failed", decide, &unitState{"loaded", "failed", "enabled", "timeout", true, true, 0, 0}, decide + " failed (timeout)", ""},
		{"disabled", keys, &unitState{"loaded", "inactive", "disabled", "success", false, false, 0, 0}, "", ""},
		{"on demand, runs", git, &unitState{"loaded", "active", "static", "success", false, true, 0, time.Second}, "", ""},
		{"on demand, starts again", git, &unitState{"loaded", "activating", "static", "protocol", false, true, 7, 0}, "", ""},
		{"on demand, failed", git, &unitState{"loaded", "failed", "static", "signal", false, true, 0, 0}, git + " failed (signal)", ""},
		{"starting", decide, &starting, "", decide + " is activating, not active"},
		{"dies at each start, while it waits", keys, &unitState{"loaded", "activating", "enabled", "exit-code", false, true, 7, 0}, keys + " does not stay up: systemd restarted it 7 times", ""},
		{"dies at each start, while it is up", keys, &unitState{"loaded", "active", "enabled", "success", false, true, 7, time.Second}, keys + " does not stay up: systemd restarted it 7 times", ""},
		{"restarted once, long ago", keys, &unitState{"loaded", "active", "enabled", "success", false, true, 1, time.Minute}, "", ""},
		{"restarted, then the clock went back", keys, &unitState{"loaded", "active", "enabled", "success", false, true, 1, -time.Hour}, "", ""},
		{"ntfy not enabled, and down", ntfyUnit, &unitState{"loaded", "inactive", "disabled", "success", false, true, 0, 0}, ntfyUnit + " is inactive, not active", ""},
		{"ntfy skipped", ntfyUnit, &unitState{"loaded", "inactive", "enabled", "success", true, true, 0, 0}, ntfyUnit + " is inactive, not active", ""},
		{"ntfy not installed", ntfyUnit, nil, ntfyUnit + " is not-found, not loaded", ""},
		{"ntfy dies at each start", ntfyUnit, &unitState{"loaded", "activating", "enabled", "exit-code", false, true, 3, 0}, ntfyUnit + " does not stay up: systemd restarted it 3 times", ""},
		{"tailscaled enabled, and down", tailscaledSvc, &down, tailscaledSvc + " is inactive, not active", ""},
		{"tailscaled enabled, runs", tailscaledSvc, &unitState{"loaded", "active", "enabled", "success", false, true, 0, time.Hour}, "", ""},
		{"tailscaled not enabled, and failed", tailscaledSvc, &unitState{"loaded", "failed", "disabled", "exit-code", false, true, 0, 0}, "", ""},
		{"tailscaled masked", tailscaledSvc, &unitState{"masked", "inactive", "masked", "success", false, false, 0, 0}, "", ""},
		{"an app's socket failed", "agentbox-ingress@3.socket", &unitState{"loaded", "failed", "static", "resources", false, true, 0, 0}, "agentbox-ingress@3.socket failed (resources)", ""},
		{"the seed's unit failed", deadlineUnit, &unitState{"loaded", "failed", "enabled", "exit-code", false, true, 0, 0}, deadlineUnit + " failed (exit-code)", ""},
		{"a masked template", ingress, &unitState{file: "masked"}, ingress + " is masked, not loaded", ""},
		{"a template not installed", ingress, nil, ingress + " is not-found, not loaded", ""},
	} {
		f := healthStandIn(t)
		if delete(f.units, tc.unit); tc.state != nil {
			f.units[tc.unit] = *tc.state
		}
		if tc.trial == "" {
			tc.trial = tc.want
		}
		for trial, want := range map[bool]string{false: tc.want, true: tc.trial} {
			if got := strings.Join(unitHealth(trial), "; "); got != want {
				t.Errorf("%s (trial %v): %q, want %q", tc.name, trial, got, want)
			}
		}
	}

	now := time.Now()
	for up, want := range map[time.Duration]string{10*time.Second - time.Microsecond: "does not stay up: systemd restarted it 1 times", 10 * time.Second: ""} {
		u := onfailure.Unit{ID: keys, LoadState: "loaded", ActiveState: "active", UnitFileState: "enabled", NRestarts: 1, ActiveEnter: now.Add(-up).UnixMicro()}
		if got := unitDown(u, false, now); got != want {
			t.Errorf("restarted once, up for %v: %q, want %q", up, got, want)
		}
	}

	f := healthStandIn(t)
	f.units[keys], f.then = down, map[string]int{keys: 3}
	if bad := unitHealth(true); len(bad) != 0 || f.looks != 3 {
		t.Errorf("a unit that is up again at the third look: %q after %d", bad, f.looks)
	}
	f = healthStandIn(t)
	f.units[ntfyUnit], f.units[tailscaledSvc], f.units[keys] = down, down, down
	healthReads.stopped = func() ([]string, error) { return []string{ntfyUnit, tailscaledSvc}, nil }
	if bad := unitHealth(false); !slices.Equal(bad, []string{keys + " is inactive, not active"}) {
		t.Errorf("with ntfy and tailscaled stopped for a reboot into a trial: %q", bad)
	}
	for name, set := range map[string]func(f *fakeSystemctl){
		"what rootd stopped is unknown": func(*fakeSystemctl) { healthReads.stopped = func() ([]string, error) { return nil, os.ErrPermission } },
		"show fails":                    func(f *fakeSystemctl) { f.fail = "show" },
		"show prints no units":          func(f *fakeSystemctl) { f.out = "Id=x\n" },
		"is-enabled fails":              func(f *fakeSystemctl) { f.fail = "is-enabled" },
		"the release has no unit dir":   func(*fakeSystemctl) { healthReads.unitDir = func() (string, error) { return "/nonexistent", nil } },
		"the release can't be located":  func(*fakeSystemctl) { healthReads.unitDir = func() (string, error) { return "", os.ErrNotExist } },
	} {
		set(healthStandIn(t))
		if bad := unitHealth(false); len(bad) != 1 || !strings.HasPrefix(bad[0], "units not checked: ") {
			t.Errorf("%s: %q", name, bad)
		}
	}
	healthStandIn(t).out = "Id=other.service\nLoadState=loaded\nActiveState=active\nResult=success\n"
	if bad := unitHealth(false); !slices.Contains(bad, keys+" is another unit's name") {
		t.Errorf("no unit under its own name: %q", bad)
	}
}

// #741: health looks at the firewall itself, after agentbox-health.service had fwcheck repair it: what is still wrong
// fails the trial and the committed generation, and a boot in which fwcheck repaired it commits no trial. ntfy's unit
// counts once the first boot is done.
func TestHealthFirewall(t *testing.T) {
	check, mark, done := fwCheck, fwRepaired, firstbootDone
	defer func() { fwCheck, fwRepaired, firstbootDone = check, mark, done }()
	dir := t.TempDir()
	fwRepaired, firstbootDone = filepath.Join(dir, "repaired"), filepath.Join(dir, "done")
	const altered, repaired = "firewall: set confined: missing element", "firewall: fwcheck repaired it in this boot, so no trial commits in it"
	for _, tc := range []struct {
		name            string
		bad             []string
		err             error
		mark            bool
		want, wantTrial string
	}{
		{"intact", nil, nil, false, "", ""},
		{"altered", []string{"set confined: missing element"}, nil, false, altered, altered},
		{"not checked", nil, errors.New("nft: exit status 1"), false, "firewall: nft: exit status 1", "firewall: nft: exit status 1"},
		{"repaired", nil, nil, true, "", repaired},
		{"repaired, and altered again", []string{"set confined: missing element"}, nil, true, altered, altered + "; " + repaired},
	} {
		os.Remove(fwRepaired)
		if tc.mark {
			os.WriteFile(fwRepaired, nil, 0o600)
		}
		for _, first := range []bool{true, false} {
			os.Remove(firstbootDone)
			if !first {
				os.WriteFile(firstbootDone, nil, 0o600)
			}
			fwCheck = func(ntfyToo bool) ([]string, error) {
				if ntfyToo == first {
					t.Errorf("%s: checks ntfy's unit %v, and the first boot goes on %v", tc.name, ntfyToo, first)
				}
				return slices.Clone(tc.bad), tc.err
			}
			for trial, want := range map[bool]string{false: tc.want, true: tc.wantTrial} {
				if got := strings.Join(fwHealth(trial), "; "); got != want {
					t.Errorf("%s (trial %v): %q, want %q", tc.name, trial, got, want)
				}
			}
		}
	}
}

// #741: a trial has to have each thing its base had, and nothing more, so an offline or IPv6-only box still commits. The
// committed generation is not compared, and a trial with no record of its base does not pass.
func TestHealthNetwork(t *testing.T) {
	healthStandIn(t)
	if bad := netHealth(nil); bad != nil {
		t.Errorf("no trial: %q", bad)
	}
	if bad := netHealth(&gens.Pending{}); len(bad) != 1 {
		t.Errorf("a trial with no base: %q", bad)
	}
	all := gens.Net{Route: true, DNS: true, Tailscale: true}
	for _, tc := range []struct {
		name      string
		base, now gens.Net
		want      []string
	}{
		{"all as before", all, all, nil},
		{"offline, as before", gens.Net{}, gens.Net{}, nil},
		{"back online", gens.Net{}, all, nil},
		{"no route", all, gens.Net{DNS: true, Tailscale: true}, []string{"network: the base had a default route, and this trial has none"}},
		{"no DNS", gens.Net{Route: true, DNS: true}, gens.Net{Route: true}, []string{"network: the base had a DNS answer, and this trial has none"}},
		{"logged out of the tailnet", all, gens.Net{Route: true, DNS: true}, []string{"network: the base had a running Tailscale, and this trial has none"}},
	} {
		healthReads.net = func() gens.Net { return tc.now }
		if bad := netHealth(&gens.Pending{Base: &tc.base}); !slices.Equal(bad, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, bad, tc.want)
		}
	}
}

// #1167: in an update's trial the databases share their data with the copies from before it, so none of them is at its limit. Each
// has to fit without that too, or the commit would stop its service. No other trial is held to this, and no other boot.
func TestHealthUpdate(t *testing.T) {
	healthStandIn(t)
	saved := fwCheck
	defer func() { fwCheck = saved }()
	fwCheck = func(bool) ([]string, error) { return nil, nil }
	fakeAdmin(t, `{"ok":true,"state":"off"}`)
	healthReads.net = func() gens.Net { return gens.Net{} }
	big := errors.New("state/ is too big")
	for _, tc := range []struct {
		name  string
		trial *gens.Pending
		fits  error
		bad   bool
	}{
		{"no trial", nil, big, false},
		{"another change's trial", &gens.Pending{Base: &gens.Net{}}, big, false},
		{"an update's trial, and all fits", &gens.Pending{Base: &gens.Net{}, Release: "0.4.0"}, nil, false},
		{"an update's trial, and something doesn't fit", &gens.Pending{Base: &gens.Net{}, Release: "0.4.0"}, big, true},
	} {
		healthReads.fits = func() error { return tc.fits }
		if bad := boxHealth(tc.trial); slices.Contains(bad, "the databases after the update: state/ is too big") != tc.bad {
			t.Errorf("%s: %q", tc.name, bad)
		}
	}
}

// #741: os health alerts once while the pool is 85% full or more, also on a run that another os command's lock skips, sends
// no more while it stays at 80% or more, and ends the condition below that. Health wants disk.reserve_bytes free, budgets.toml's
// or its default, and fails when it can't read either side.
func TestOSHealthDisk(t *testing.T) {
	healthStandIn(t)
	saved, marks, sock, tok, db, psi := healthBox, alertDir, alertSock, alertToken, alertDB, memPressure
	defer func() {
		healthBox, alertDir, alertSock, alertToken, alertDB, memPressure = saved, marks, sock, tok, db, psi
	}()
	dir := t.TempDir()
	// ntfy is not there, so rootd.db's outbox takes each alert
	alertSock, alertToken, alertDB = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token"), filepath.Join(dir, "rootd.db")
	alertDir, memPressure = filepath.Join(dir, "alerts"), filepath.Join(dir, "memory")
	healthBox.lock = func(bool) (func(), error) { return nil, gens.ErrLocked }
	for i, s := range []struct {
		free uint64 // of 1000
		err  error
		want int // disk alerts queued so far
	}{{1000, nil, 0}, {151, nil, 0}, {150, nil, 1}, {0, nil, 1}, {200, nil, 1}, {150, nil, 1}, {201, nil, 1}, {150, nil, 2}, {900, errors.New("statfs"), 2}, {150, nil, 2}} {
		healthReads.space = func() (uint64, uint64, error) { return 1000, s.free, s.err }
		if err := osHealth(); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		d, err := rootd.OpenDB(alertDB)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		err = d.QueryRow(`SELECT count(*) FROM alert_outbox WHERE title = 'agentbox: disk'`).Scan(&n)
		d.Close()
		if err != nil || n != s.want {
			t.Fatalf("run %d, %d of 1000 bytes free: %d disk alerts (%v), want %d", i, s.free, n, err, s.want)
		}
	}

	const gib = 1 << 30
	for _, tc := range []struct {
		name    string
		budgets string // "" for no file
		free    uint64
		err     error
		ok      bool
	}{
		{"the default reserve", "", 2 * gib, nil, true},
		{"under the default reserve", "", 2*gib - 1, nil, false},
		{"1.5 GiB free, a 1 GiB reserve", "disk.reserve_bytes = 1073741824\n", 3 * gib / 2, nil, true},
		{"a reserve above what is free", "disk.reserve_bytes = 1125899906842624\n", 900 * gib, nil, false},
		{"a budgets.toml that doesn't parse", "disk.reserve_bytes\n", 900 * gib, nil, false},
		{"a budgets.toml with an unknown key", "disk.reserve = 1\n", 900 * gib, nil, false},
		{"no reading of the pool", "", 900 * gib, errors.New("statfs"), false},
	} {
		healthReads.budgets = filepath.Join(t.TempDir(), "budgets.toml")
		if tc.budgets != "" {
			os.WriteFile(healthReads.budgets, []byte(tc.budgets), 0o644)
		}
		healthReads.space = func() (uint64, uint64, error) { return 1000 * gib, tc.free, tc.err }
		if bad := spaceHealth(); (len(bad) == 0) != tc.ok {
			t.Errorf("%s: %q", tc.name, bad)
		}
	}
}

// #936: a disk that turned read-only restarts the box, on each run until it goes down, and leaves the boot's ID and the
// kernel's words on /bootpart. The next boots report it once, as an alert and an audit record, and forget it after an hour.
// Within that hour the box doesn't restart itself again. Nor does it when /bootpart takes no write.
func TestOSHealthReadOnly(t *testing.T) {
	healthStandIn(t)
	saved, marks, sock, tok, db, psi, mark := healthBox, alertDir, alertSock, alertToken, alertDB, memPressure, roMark
	defer func() {
		healthBox, alertDir, alertSock, alertToken, alertDB, memPressure, roMark = saved, marks, sock, tok, db, psi, mark
	}()
	dir := t.TempDir()
	// ntfy is not there, so rootd.db's outbox takes each alert
	alertSock, alertToken = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token")
	memPressure = filepath.Join(dir, "memory")
	os.WriteFile(memPressure, []byte("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"), 0o600)
	healthBox.lock = func(bool) (func(), error) { return nil, gens.ErrLocked }
	reboots := 0
	healthBox.fallBack = func() error { reboots++; return nil }
	kernel := "[    1.0] usb 1-1: new device\n" + strings.Repeat("[    2.0] BTRFS warning (device vda2): old\n", 40) + "[    3.0] oom-kill:task=hog\n" +
		"[    3.0] BTRFS error (dev invoked oom-killer: order=0\n[    3.0] Tasks state: I/O error, dev\n[    3.0] BTRFS: device fsid 9 scanned by mount (423)\n" +
		"[    3.0] Memory cgroup out of memory: Killed process 7 (hog, UID:0 ) total-vm:9kB, UID:70001 pgtables:9kB\n" +
		"[    3.1] BTRFS warning (device vda2): checksum error at logical 9 on dev /dev/vda2 (path: secret)\n" +
		"[    3.1] BTRFS critical (device vda2): failed to delete reference to secret, root 5 inode 9 parent 9\n" +
		"[    3.1] BTRFS warning (device vda2): btrfs_lookup_dentry gets something invalid in DIR_ITEM (name secret, directory ino 9\n" +
		"[    3.1] BTRFS error (device vda2): error adding delayed dir index item, name: secret, index: 9, root: 5\n" +
		"[    3.1] BTRFS info (device vda2): device stats zeroed by secret (9)\n" +
		"[    3.2] I/O error, dev vda, sector 9 op 0x1:(WRITE)\n[    3.2] critical medium error, dev vda, sector 9\n[    3.2] Buffer I/O error on dev vda2, logical block 9\n" +
		"[    3.3] BTRFS: error (device vda2 state A) in btrfs_sync_log:9: errno=-5 IO failure\n[12345.3] BTRFS info (device vda2 state EA): forced readonly\n[    3.4] hog[7]: BTRFS info (device vda2): fake\n"
	const words = "[    3.0] Memory cgroup out of memory: Killed process 7 UID:70001\n" +
		"[    3.2] I/O error, dev vda, sector 9 op 0x1:(WRITE)\n[    3.2] critical medium error, dev vda, sector 9\n[    3.2] Buffer I/O error on dev vda2, logical block 9\n" +
		"[    3.3] BTRFS: error (device vda2 state A) in btrfs_sync_log:9: errno=-5 IO failure\n[12345.3] BTRFS info (device vda2 state EA): forced readonly\n"
	healthReads.kernelLog = func() ([]byte, error) { return []byte(kernel), nil }
	bootpart, rootdDB := filepath.Join(dir, "bootpart"), filepath.Join(dir, "rootd.db")
	os.Mkdir(bootpart, 0o755)
	const min = time.Minute
	ok, gone, junk := filepath.Join(bootpart, "readonly-boot"), filepath.Join(dir, "gone", "readonly-boot"), filepath.Join(bootpart, "junk")
	os.Mkdir(junk, 0o755) // can't be read, and nothing can take its place
	for i, s := range []struct {
		boot   string
		up     time.Duration
		ro     bool
		err    error
		at     string // roMark
		noDB   bool   // rootd.db can't be opened
		mark   string // the boot that roMark names then
		boots  int    // restarts so far
		alerts int    // alerts so far
		audits int    // ALERT disk_readonly records so far
	}{
		{"A", 5 * min, false, nil, ok, false, "", 0, 0, 0},
		{"A", 6 * min, true, errors.New("mountinfo"), ok, false, "", 0, 0, 0},
		{"A", 7 * min, true, nil, ok, false, "A", 1, 0, 0},
		{"A", 8 * min, true, nil, ok, false, "A", 2, 0, 0},
		{"B", 1 * min, false, nil, ok, true, "A", 2, 0, 0}, // the next run tries again
		{"B", 61 * min, false, nil, ok, true, "A", 2, 0, 0},
		{"C", 1 * min, false, nil, ok, false, "A", 2, 1, 1},
		{"C", 2 * min, false, nil, ok, false, "A", 2, 1, 1},
		{"D", 1 * min, false, nil, ok, false, "A", 2, 1, 1}, // a person restarted it once more
		{"D", 58 * min, true, nil, ok, false, "A", 2, 2, 1},
		{"D", 59 * min, true, nil, ok, false, "A", 2, 2, 1},
		{"D", 60 * min, true, nil, ok, false, "D", 3, 2, 1}, // the hour is over
		{"E", 1 * min, false, nil, ok, false, "D", 3, 3, 2},
		{"E", 60 * min, false, nil, ok, false, "", 3, 3, 2},
		{"E", 61 * min, true, nil, gone, false, "", 3, 4, 2},
		{"F", 1 * min, false, nil, gone, false, "", 3, 4, 2},
		{"F", 2 * min, true, nil, junk, false, "", 3, 5, 2}, // no one knows if the box restarted within the hour
		{"F", 60 * min, true, nil, junk, false, "", 3, 6, 2},
		{"G", 2 * min, true, nil, ok, false, "G", 4, 6, 2},
	} {
		alertDir, alertDB, roMark = filepath.Join(dir, "alerts"+s.boot), rootdDB, s.at // alertDir is on tmpfs
		if s.noDB {
			alertDB = filepath.Join(memPressure, "rootd.db") // under a file
		}
		healthReads.root = func() (bool, string, time.Duration, error) { return s.ro, s.boot, s.up, s.err }
		if err := osHealth(); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		b, _ := os.ReadFile(roMark)
		boot, said, _ := strings.Cut(string(b), "\n")
		if want := strings.Repeat("[    2.0] BTRFS warning (device vda2): old\n", 34) + words; boot != s.mark || boot != "" && said != want {
			t.Errorf("run %d: roMark is %q, want boot %q and %q", i, b, s.mark, want)
		}
		d, err := rootd.OpenDB(rootdDB)
		if err != nil {
			t.Fatal(err)
		}
		var alerts, audits int
		err = errors.Join(d.QueryRow(`SELECT count(*) FROM alert_outbox WHERE title = 'agentbox: disk'`).Scan(&alerts),
			d.QueryRow(`SELECT count(*) FROM audit_outbox WHERE rec = '{"reason":"disk_readonly","type":"ALERT"}'`).Scan(&audits))
		d.Close()
		if err != nil || reboots != s.boots || alerts != s.alerts || audits != s.audits {
			t.Errorf("run %d: %d restarts, %d alerts, %d records (%v); want %d, %d, %d", i, reboots, alerts, audits, err, s.boots, s.alerts, s.audits)
		}
	}
}

// #936: only the kernel leaves / writable as a mount on a filesystem that is not.
func TestTurnedReadOnly(t *testing.T) {
	line := func(mount, fs string) string {
		return "29 1 0:26 /@gen-1 / " + mount + " shared:1 - btrfs /dev/mapper/luks " + fs + ",compress=zstd:1,subvolid=259\n"
	}
	const other = "36 29 0:26 /@data /var/lib/agentbox rw,noatime shared:5 - btrfs /dev/mapper/luks ro,subvolid=260\n24 29 0:22 / /proc rw - proc proc rw\n"
	for _, c := range []struct {
		name, in string
		want     bool
	}{
		{"as booted", line("rw,noatime", "rw") + other, false},
		{"the kernel's doing", other + line("rw,noatime", "ro") + other, true},
		{"remounted by a person", line("ro,noatime", "ro") + other, false},
		{"in a unit's own namespace", line("ro,noatime", "rw") + other, false},
		{"one on top of another", line("rw", "ro") + line("rw", "rw"), false},
		{"no optional fields", "29 1 0:26 /@gen-1 / rw - btrfs /dev/vda2 ro\n", true},
	} {
		if got, err := turnedReadOnly(c.in); got != c.want || err != nil {
			t.Errorf("%s: %v, %v; want %v", c.name, got, err, c.want)
		}
	}
	for _, in := range []string{"", other, "29 1 0:26 /@gen-1 / rw,noatime\n"} {
		if got, err := turnedReadOnly(in); got || err == nil {
			t.Errorf("%q: %v, %v; want an error", in, got, err)
		}
	}
}

// #741: something falls back from the running trial while the boot deadline runs. Once it ended, only a boot state that names
// the trial, as a commit that was cut short leaves it, says that it ended as it should.
func TestTrialDeadline(t *testing.T) {
	f := healthStandIn(t)
	committed, grub := gens.Committed, gens.GrubDir
	defer func() { gens.Committed, gens.GrubDir = committed, grub }()
	dir := t.TempDir()
	const base, trial = "agentbox-gen-2-7.0-1", "agentbox-gen-3-7.0-1"
	for _, tc := range []struct {
		name             string
		active           string
		saved, committed string // "" for no file
		want             bool
	}{
		{"it runs", "active", base, base, true},
		{"it exited", "inactive", base, base, false},
		{"it failed", "failed", base, base, false},
		{"it exited, saved_entry names the trial", "inactive", trial, base, true},
		{"it exited, committed names the trial", "inactive", "", trial, true},
		{"it exited, and the boot state is gone", "inactive", "", "", false},
	} {
		f.units[deadlineUnit] = unitState{"loaded", tc.active, "enabled", "success", false, true, 0, time.Minute}
		gens.GrubDir = filepath.Join(dir, tc.name)
		gens.Committed = filepath.Join(gens.GrubDir, "committed")
		os.MkdirAll(gens.GrubDir, 0o755)
		if tc.saved != "" {
			os.WriteFile(filepath.Join(gens.GrubDir, "grubenv"), []byte("# GRUB Environment Block\nsaved_entry="+tc.saved+"\n"), 0o644)
		}
		if tc.committed != "" {
			os.WriteFile(gens.Committed, []byte(tc.committed+"\n"), 0o644)
		}
		if on, err := deadlineOn(trial); err != nil || on != tc.want {
			t.Errorf("%s: %v %v, want %v", tc.name, on, err, tc.want)
		}
	}
	delete(f.units, deadlineUnit)
	if on, err := deadlineOn(trial); err != nil || on {
		t.Errorf("a box with no deadline unit: %v %v", on, err)
	}
	f.out = "Id=x\n"
	if on, err := deadlineOn(trial); err == nil {
		t.Errorf("an answer that doesn't parse: %v", on)
	}
	f.fail = "show"
	if on, err := deadlineOn(trial); err == nil {
		t.Errorf("no answer from systemd: %v", on)
	}
}
