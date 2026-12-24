package rootd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/rootd/gens"
)

// servicesSim is the box under a build whose plan has ntfy, with units running.
func servicesSim(t *testing.T, units ...string) *osSim {
	m := newOSSim(t)
	m.services = true
	for _, u := range units {
		m.active[u] = true
	}
	return m
}

func (m *osSim) up(units ...string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range units {
		if !m.active[u] {
			return false
		}
	}
	return true
}

func (m *osSim) note() string {
	b, _ := os.ReadFile(m.s.stoppedNote())
	return strings.TrimSpace(string(b))
}

const bothUnits = "ntfy.service tailscaled.service"

// TestOSServices: the reboot step of a plan that has ntfy or tailscale stops both, once a note names them, snapshots their
// state, checks the qgroups and then arms, with the trial marked (#573). A unit that doesn't run is not stopped, but its
// state is saved too. The next boot starts nothing again, and root's noReboot stops and saves nothing: its trial does.
func TestOSServices(t *testing.T) {
	for _, tc := range []struct {
		name  string
		units []string
		did   []string
		note  string
	}{
		{"both run", strings.Fields(bothUnits), []string{"build gen-4", "systemctl stop " + bothUnits, "service-snapshots gen-4", "arm gen-4", "systemctl reboot"},
			`{"bootId":"boot-1","units":["ntfy.service","tailscaled.service"]}`},
		{"a box without Tailscale", []string{"ntfy.service"}, []string{"build gen-4", "systemctl stop ntfy.service", "service-snapshots gen-4", "arm gen-4", "systemctl reboot"},
			`{"bootId":"boot-1","units":["ntfy.service"]}`},
		{"neither runs", nil, []string{"build gen-4", "service-snapshots gen-4", "arm gen-4", "systemctl reboot"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := servicesSim(t, tc.units...)
			checks := 0
			m.s.inconsistent = func() (bool, error) { checks++; return false, nil }
			id := m.askFor(t, "claude", "hello")
			m.during = func(step string) {
				if step == "stop" && m.note() != tc.note {
					t.Errorf("stopped with the note %s", m.note())
				}
				if step == gens.ApplyArm && checks != 1 {
					t.Errorf("armed after %d quota checks", checks)
				}
				if step == "reboot" {
					m.s.stopping.Store(true)
				}
			}
			if rep := m.approve(t, id); rep["state"] != "executing" {
				t.Fatal(rep)
			}
			if got := m.did(); !slices.Equal(got, tc.did) || m.note() != tc.note {
				t.Errorf("ran %q, want %q; the note %s", got, tc.did, m.note())
			}
			if l := m.lock(t); l.state != "armed" || m.trial == nil || !m.trial.ServiceState || m.trial.NoReboot {
				t.Errorf("the lock %+v, the trial %+v", l, m.trial)
			}
			m.during = nil
			m.reboot("gen-4", "boot-2")
			m.s.startServices()
			if got := m.did(); len(got) != 0 || m.note() != "" || m.alerted("did not start again") != 0 {
				t.Errorf("the next boot ran %q, with the note %s", got, m.note())
			}
		})
	}
	m := servicesSim(t, strings.Fields(bothUnits)...)
	m.plan(0, request{Target: "os.pkg.install", Now: true, NoReboot: true}, "hello")
	m.wait()
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4"}) || m.note() != "" || m.trial == nil || !m.trial.ServiceState || !m.trial.NoReboot {
		t.Errorf("noReboot ran %q, the note %s, the trial %+v", got, m.note(), m.trial)
	}
}

// TestOSServicesFail: whatever ends the reboot step with no reboot starts again what it stopped, then discards gen-M and
// fails the row EFFECT_FAILED (#573).
func TestOSServicesFail(t *testing.T) {
	stop, start := "systemctl stop "+bothUnits, "systemctl start "+bothUnits
	for _, tc := range []struct {
		name   string
		set    func(m *osSim)
		did    []string
		detail string
	}{
		{"the stop", func(m *osSim) { m.ctlErr["stop"] = errors.New("ntfy.service: timeout") }, []string{stop}, "ntfy.service: timeout"},
		{"the snapshots", func(m *osSim) { m.applyErr[gens.ApplyServiceSnapshots] = errors.New("no space left on device") },
			[]string{stop, "service-snapshots gen-4"}, "no space left on device"},
		{"the qgroups after them", func(m *osSim) {
			m.during = func(step string) {
				if step == gens.ApplyServiceSnapshots {
					m.mu.Lock()
					m.qgroups = "bad"
					m.mu.Unlock()
				}
			}
		}, []string{stop, "service-snapshots gen-4"}, "the qgroups after the snapshots of ntfy's and Tailscale's state: they stay inconsistent"},
		{"a rescan of them", func(m *osSim) {
			m.s.qrescan = func() error { return errors.New("rescan: EIO") }
			m.during = func(step string) {
				if step == gens.ApplyServiceSnapshots {
					m.mu.Lock()
					m.qgroups = "bad"
					m.mu.Unlock()
				}
			}
		}, []string{stop, "service-snapshots gen-4"}, "rescan: EIO"},
		{"the arm", func(m *osSim) { m.applyErr[gens.ApplyArm] = errors.New("no entry") }, []string{stop, "service-snapshots gen-4", "arm gen-4"}, "no entry"},
		{"no reboot comes", func(m *osSim) { m.s.osb.rebootWait = 10 * time.Millisecond },
			[]string{stop, "service-snapshots gen-4", "arm gen-4", "systemctl reboot"}, "no reboot came within"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := servicesSim(t, strings.Fields(bothUnits)...)
			id := m.askFor(t, "claude", "hello")
			tc.set(m)
			if rep := m.approve(t, id); rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || !strings.Contains(fmt.Sprint(rep["error"]), tc.detail) {
				t.Errorf("%v, want failed EFFECT_FAILED with %q", rep, tc.detail)
			}
			if got, want := m.did(), slices.Concat([]string{"build gen-4"}, tc.did, []string{start, "disarm gen-4"}); !slices.Equal(got, want) {
				t.Errorf("ran %q, want %q", got, want)
			}
			if !m.up(strings.Fields(bothUnits)...) || m.note() != "" || m.trial != nil || m.lock(t).op != "" {
				t.Errorf("the units run: %v; the note %s, the trial %+v, the lock %+v", m.active, m.note(), m.trial, m.lock(t))
			}
		})
	}
}

// TestOSServicesRestart: a rootd that stops or dies between the stop and the reboot starts nothing itself. The next one
// finds the note, starts what it names, and ends the row (#573).
func TestOSServicesRestart(t *testing.T) {
	for _, at := range []string{"stop", gens.ApplyServiceSnapshots, gens.ApplyArm} {
		t.Run(at, func(t *testing.T) {
			m := servicesSim(t, strings.Fields(bothUnits)...)
			id := m.askFor(t, "claude", "hello")
			m.during = func(step string) {
				if step == at {
					m.s.stopping.Store(true)
				}
			}
			if rep := m.approve(t, id); rep["state"] != "executing" {
				t.Fatal(rep)
			}
			m.s.startServices() // a rootd that stops starts nothing
			if m.up("ntfy.service") || m.up("tailscaled.service") || m.note() == "" {
				t.Errorf("%v run, the note %s", m.active, m.note())
			}
			m.did()
			m.during = nil
			m.reboot("gen-3", "boot-1") // no reboot: the same boot, and the next rootd
			m.s.startServices()
			m.s.settleOS()
			if got := m.did(); !slices.Equal(got, []string{"systemctl start " + bothUnits, "disarm gen-4"}) || m.note() != "" {
				t.Errorf("the next rootd ran %q, the note %s", got, m.note())
			}
			if st := m.row(id); st != "failed EFFECT_FAILED" {
				t.Errorf("the row %s", st)
			}
		})
	}
}

// TestStartServices: a unit that does not start again alerts and keeps the note, so rootd's next start tries once more, and
// the next stop keeps it in the note although it does not run (#573).
func TestStartServices(t *testing.T) {
	m := servicesSim(t, "ntfy.service")
	m.s.startServices()   // no note: nothing
	m.runs = "activating" // ntfy waits for its next restart: only a stop keeps it from its state
	if err := m.s.stopServices(); err != nil {
		t.Fatal(err)
	}
	m.ctlErr["start"] = errors.New("ntfy.service: exit status 1")
	m.s.startServices()
	if m.alerted("did not start again: ntfy.service: exit status 1") != 1 || !strings.Contains(m.note(), "ntfy.service") {
		t.Errorf("alerts %q, the note %s", m.alerts, m.note())
	}
	m.active["tailscaled.service"] = true
	if err := m.s.stopServices(); err != nil || m.note() != `{"bootId":"boot-1","units":["ntfy.service","tailscaled.service"]}` {
		t.Errorf("a second stop: %v, the note %s", err, m.note())
	}
	delete(m.ctlErr, "start")
	m.s.startServices()
	if !m.up("ntfy.service", "tailscaled.service") || m.note() != "" {
		t.Errorf("the next start: %v run, the note %s", m.active, m.note())
	}
	if got := m.did(); !slices.Equal(got, []string{"systemctl stop ntfy.service", "systemctl start ntfy.service", "systemctl stop " + bothUnits, "systemctl start " + bothUnits}) {
		t.Errorf("ran %q", got)
	}
	// a note that can't be read stops nothing, and is no reason to be silent
	if err := os.WriteFile(filepath.Join(m.s.osb.dir, "stopped.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.s.startServices()
	if err := m.s.stopServices(); err == nil || m.alerted("stopped.json: ") != 1 || len(m.did()) != 0 {
		t.Errorf("an unreadable note: %v, alerts %q", err, m.alerts)
	}
}
