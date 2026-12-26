package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

const helloUp = "Inst hello [2.10-5] (2.10-6 x [arm64])\n" // resolute-security's

// offer has suite list name at ver, and apt upgrade it from old for both of an os.update's requests. The base has old
// installed, unless it is "": then name is new. The caller refreshes the lists.
func (m *osSim) offer(t *testing.T, suite, name, old, ver string) {
	t.Helper()
	body, was := name+ver, ""
	m.pkgs[suite] += pkgStanza(name, ver, body)
	m.vers[name] = [2]string{ver, body}
	if old != "" {
		was = "[" + old + "] "
		f, err := os.OpenFile(m.s.osp.status, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, "Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\n\n", name, old)
		f.Close()
	}
	m.upgrades(fmt.Sprintf("Inst %s %s(%s x [arm64])\n", name, was, ver))
}

// upgrades adds sim to what apt says for both requests.
func (m *osSim) upgrades(sim string) {
	if m.sims == nil {
		m.sims = map[string]string{}
	}
	m.sims[osplan.ModeUpgrade] += sim
	m.sims[osplan.ModeFull] += sim
}

// stopAtReboot stops rootd as the shutdown does, so an update ends armed.
func (m *osSim) stopAtReboot() {
	m.during = func(step string) {
		if step == "reboot" {
			m.s.stopping.Store(true)
		}
	}
}

func (m *osSim) refresh(t *testing.T) {
	t.Helper()
	if err := m.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
}

// testOrigin has the box take pkgs from a test origin, test/proposed.
func (m *osSim) testOrigin(pkgs ...string) {
	m.tests = []osplan.TestOrigin{{URI: "http://t.example/ubuntu", Suite: "proposed", KeyFile: "osplan/testdata/test-key.gpg", Packages: pkgs}}
	m.s.osp.tests = m.tests
}

// update is os.plan of os.update: root's own with now, or a human's, for an approver to sign.
func (m *osSim) update(now bool) reply {
	uid := uint32(os.Getuid())
	if now {
		uid = 0
	}
	return m.plan(uid, request{Target: "os.update", Args: json.RawMessage(`{}`), Now: now})
}

// closure is each entry of row id's closure, and whether the delta covers them all.
func (m *osSim) closure(t *testing.T, id string) (string, bool) {
	t.Helper()
	raw := m.bound(id)
	b, err := osplan.ParseBound([]byte(raw))
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	var d struct{ InDelta bool }
	json.Unmarshal([]byte(raw), &d)
	var es []string
	for _, e := range b.Entries {
		es = append(es, e.Op+" "+e.Package)
	}
	return strings.Join(es, ", "), d.InDelta
}

// TestOSUpdate: agentbox os update plans apt's dist-upgrade and the old kernels' removal, and makes a P that only the
// CLI signs (#744). Once signed it is built, armed and booted at once, as any os row, and may write the boot loader. What
// the update delta doesn't cover, here a test archive's hello and a removal, is a signed update's too, and P says so.
func TestOSUpdate(t *testing.T) {
	m := newOSSim(t)
	m.sims = map[string]string{osplan.ModeUpgrade: helloUp, osplan.ModeFull: helloUp + "Inst curl [7.0] (8.0 x [arm64])\n"}
	rep := m.update(false)
	id := str(rep, "pending")
	if rep["ok"] != true || id == "" {
		t.Fatalf("os.update: %v", rep)
	}
	if es, in := m.closure(t, id); es != "Inst curl, Inst hello" || !in {
		t.Errorf("the closure: %s, in the delta: %v", es, in)
	}
	if m.count(osplan.ModeFull) != 1 || m.count(osplan.ModeUpgrade) != 0 || m.count(osplan.ModeDebs) != 0 || len(m.did()) != 0 {
		t.Errorf("a human's update is apt's dist-upgrade, and downloads and builds nothing: %v", m.runs)
	}
	if m.s.eligible(m.s.db, id) {
		t.Error("a phone may sign an os.update")
	}
	m.stopAtReboot()
	if rep := m.approve(t, id); rep["state"] != "executing" {
		t.Fatalf("the signed update: %v", rep)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) || m.trial == nil || m.trial.Op != id {
		t.Errorf("ran %q", got)
	}
	m.during = nil
	m.s.stopping.Store(false)
	m.reboot("gen-4", "boot-2")
	m.s.reconcileStart()
	m.s.admin(request{Op: "os.healthy", Gen: "gen-4"}, peer{uid: 0})
	if st := m.row(id); st != "executed" || m.lock(t).op != "" {
		t.Errorf("the committed update: %s", st)
	}

	m = newOSSim(t)
	m.testOrigin("hello")
	m.pkgs["test/proposed"] = pkgStanza("hello", "9.9", "hello99")
	m.vers["hello"] = [2]string{"9.9", "hello99"}
	m.upgrades("Inst hello [2.10-5] (9.9 x [arm64])\nRemv jq [1.6]\n")
	m.refresh(t)
	m.stopAtReboot()
	rep = m.update(true) // root's own, at once
	id = str(rep, "op")
	m.wait()
	if es, in := m.closure(t, id); rep["ok"] != true || es != "Inst hello, Remv jq" || in {
		t.Errorf("root's update outside the delta: %v, %s, in the delta: %v", rep, es, in)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) {
		t.Errorf("ran %q", got)
	}
}

// TestOSUpdateRefused: an update that changes nothing, that the floor refuses or that can't be planned makes no row, and
// says why (#744). The floor lets a protected package change only under a rule of the delta, whoever signs.
func TestOSUpdateRefused(t *testing.T) {
	for _, tc := range []struct {
		name, denial, err string
		set               func(m *osSim)
	}{
		{"nothing to update", "INVALID_ARGS ", "INVALID_ARGS: nothing to update", func(m *osSim) {}},
		{"only Tailscale's own upgrade", "INVALID_ARGS ", "INVALID_ARGS: nothing to update", func(m *osSim) {
			m.offer(t, "tailscale/resolute", "tailscale", "1.90.1", "1.92.0")
		}},
		{"a protected package goes", "FLOOR_NEVER protected_package", "FLOOR_NEVER: Remv podman 5.7.0: a protected package", func(m *osSim) {
			m.offer(t, "ubuntu/resolute", "podman", "5.7.0", "5.7.0")
			m.sims = map[string]string{osplan.ModeFull: helloUp + "Remv podman [5.7.0]\n"}
		}},
		{"a protected package from a test archive", "FLOOR_NEVER protected_package",
			"FLOOR_NEVER: Inst podman 5.7.0 -> 5.8.0: a protected package, and no rule of the update delta covers this change", func(m *osSim) {
				m.testOrigin("podman")
				m.offer(t, "test/proposed", "podman", "5.7.0", "5.8.0")
			}},
		{"a package that the floor never takes", "FLOOR_NEVER protected_package", "FLOOR_NEVER: Inst kdump-tools 1.10 -> 1.11: it reserves memory for a crash kernel", func(m *osSim) {
			m.offer(t, "ubuntu/resolute-updates", "kdump-tools", "1.10", "1.11")
		}},
		{"apt fails", "EFFECT_FAILED ", "EFFECT_FAILED: exit status 100", func(m *osSim) {
			run := m.s.osp.run
			m.s.osp.run = func(u osplan.Unit) error {
				if u.Mode == osplan.ModeFull {
					return errors.New("exit status 100")
				}
				return run(u)
			}
		}},
		{"two plan units run", "BUSY ", "busy: two plan units run", func(m *osSim) { m.s.osp.slots <- struct{}{}; m.s.osp.slots <- struct{}{} }},
		{"another change runs", "BUSY ", "busy: the trial of agentbox-gen-4-k is pending", func(m *osSim) {
			m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"}
		}},
		{"over os.plan_max_bytes", "ADMISSION_REJECTED closure_too_large", "ADMISSION_REJECTED: 0 and 6 more bytes, over the debs cap", func(m *osSim) {
			os.WriteFile(m.s.cfg.Budgets, []byte("os.plan_max_bytes = 5\n"), 0o644)
			m.upgrades(helloUp)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			tc.set(m)
			m.refresh(t)
			n := m.left(t)
			rep := m.update(false)
			d := denial(rep)
			if rep["ok"] != false || d.Code+" "+d.What != tc.denial || !strings.HasPrefix(str(rep, "error"), tc.err) {
				t.Errorf("%v, want %s: %s", rep, tc.denial, tc.err)
			}
			if m.left(t) != n || len(m.did()) != 0 || m.count(osplan.ModeDebs) != 0 {
				t.Error("a refusal left a row, a reservation or a number, or ran a unit")
			}
		})
	}
}

// TestUpdatePrefix: an update over what P holds, 1024 entries or 512 KiB, is the longest start of the list that fits:
// what resolute-security gives, then the protected packages, then by name (#744). The rest waits for the next one.
func TestUpdatePrefix(t *testing.T) {
	long := strings.Repeat("9", 50) // 900 changes with such names and versions take over 512 KiB
	for _, tc := range []struct {
		name, pad   string
		n           int
		least, most int
	}{
		{"1024 entries", "", 1100, 1024, 1024},
		{"512 KiB", long, 900, 500, 899},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			for i := range tc.n {
				m.offer(t, "ubuntu/resolute-updates", fmt.Sprintf("p%04d%s", i, tc.pad), "1.0"+tc.pad, "2.0"+tc.pad)
			}
			m.offer(t, "ubuntu/resolute-updates", "udev", "1", "2")
			m.upgrades(helloUp)
			m.refresh(t)
			b, rep := m.s.readUpdateBase()
			if rep != nil {
				t.Fatal(rep)
			}
			u, err := m.s.planUpdate(b, osplan.ModeUpgrade)
			if err != nil {
				t.Fatal(err)
			}
			total := tc.n + 2
			if n := len(u.Entries); n < tc.least || n > tc.most || u.more != total-n {
				t.Fatalf("%d entries of %d, %d more", n, total, u.more)
			}
			var names []string
			for _, e := range u.Entries {
				names = append(names, e.Package)
			}
			if !slices.Contains(names, "hello") || !slices.Contains(names, "udev") || !slices.Contains(names, "p0000"+tc.pad) ||
				slices.Contains(names, fmt.Sprintf("p%04d%s", len(names)-2, tc.pad)) {
				t.Errorf("not the start of the list: %s ... %s", names[0], names[len(names)-1])
			}
			// it fits in P with what else P holds, and one change more would not
			o, _ := ops.Lookup("os.update")
			if rep := m.s.humanP(o, "boxadmin", "", map[string]any{}, u.bound, nil); rep["ok"] != true {
				t.Errorf("P with %d entries: %v", len(u.Entries), rep)
			}
			words, err := m.s.osp.upgrades(b, osplan.ModeUpgrade)
			if err != nil || len(words) != total || words[0] != "hello=2.10-6" || words[1] != "udev=2" {
				t.Fatalf("%d words, %v", len(words), err)
			}
			if tc.pad != "" {
				if u, err := m.s.planWords(b, words[:len(u.Entries)+1]); u != nil || err != nil {
					t.Errorf("one more fits too (%v)", err)
				}
				j, _ := json.Marshal(u.bound)
				if c, _ := jcs.Canonical(j); len(c) < approval.MaxP-restOfP-2048 {
					t.Errorf("the bound inputs take only %d bytes", len(c))
				}
			}
		})
	}
	// one change alone that is too large is an error, and not an empty update
	m := newOSSim(t)
	b, rep := m.s.readUpdateBase()
	if rep != nil {
		t.Fatal(rep)
	}
	m.upgrades(helloUp)
	var sim strings.Builder
	for i := range 1100 {
		fmt.Fprintf(&sim, "Remv r%04d [1]\n", i)
		b.inst[fmt.Sprintf("r%04d:arm64", i)] = "1"
	}
	m.plans["hello=2.10-6"] = [2]string{sim.String(), ""}
	if u, err := m.s.planUpdate(b, osplan.ModeUpgrade); err == nil {
		t.Errorf("an update that never fits: %+v", u)
	}
}
