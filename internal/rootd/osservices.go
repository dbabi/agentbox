package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"

	"agentbox/internal/rootd/gens"
)

// ntfy and Tailscale around an OS change that moves either (ARCHITECTURE.md §3.3 step 5, #573): rootd stops both before
// the reboot, osbuild-apply@ snapshots their state, and a trial that fails gets it back (gens.SettleServices). The note of
// the stop is there before anything stops, so whatever keeps the reboot from coming, a crash of rootd too, starts them again.

// osStopped is os/stopped.json, that note: the units that ran, and the boot they ran in.
type osStopped struct {
	BootID string   `json:"bootId"`
	Units  []string `json:"units"`
}

func (s *server) stoppedNote() string { return filepath.Join(s.box().dir, "stopped.json") }

// readStopped returns this boot's note, and one with no units if it has none: an earlier boot's units started with this one.
func (s *server) readStopped() (n osStopped, err error) {
	bid, err := s.box().bootID()
	if err != nil {
		return n, err
	}
	b, err := os.ReadFile(s.stoppedNote())
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return n, fmt.Errorf("stopped.json: %v", err)
	}
	if n.BootID != bid {
		n = osStopped{BootID: bid}
	}
	return n, nil
}

// StoppedUnits names the services that rootd stopped in this boot for an OS change, for the health check: each is down on
// purpose, and rootd alerts about one that it can't start again (#741).
func StoppedUnits() ([]string, error) { n, err := new(server).readStopped(); return n.Units, err }

// osSaveServices is the reboot step's part before the arm of gen, whose plan has ntfy or tailscale. An armed trial can boot
// at any reboot, so their snapshots come first, and only of what is stopped. The caller runs startServices after an error.
func (s *server) osSaveServices(id, gen string) error {
	if err := s.osStep(id, "stop", s.stopServices); err != nil {
		return err
	}
	return s.osStep(id, "snapshots", func() error {
		if err := s.applyNow(gens.ApplyUnit{Mode: gens.ApplyServiceSnapshots, Gen: gen}); err != nil {
			return err
		}
		s.fenceMu.Lock() // waits out a check that may have read the flag before the snapshots
		defer s.fenceMu.Unlock()
		fenced, err := s.checkLocked(false)
		if err == nil && fenced {
			err = errors.New("they stay inconsistent")
		}
		if err != nil {
			return fmt.Errorf("the qgroups after the snapshots of ntfy's and Tailscale's state: %w", err)
		}
		return nil
	})
}

// stopServices stops those of gens.Services that run, once the note names them. It keeps the units of an earlier note of
// this boot: their start failed, and they are still to start.
func (s *server) stopServices() error {
	s.svcMu.Lock()
	defer s.svcMu.Unlock()
	n, err := s.readStopped()
	if err != nil {
		return err
	}
	for _, sv := range gens.Services {
		st, err := s.unitRuns(sv.Unit)
		if err != nil {
			return err
		}
		if st != "" && !slices.Contains(n.Units, sv.Unit) {
			n.Units = append(n.Units, sv.Unit)
		}
	}
	if len(n.Units) == 0 {
		return nil
	}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := gens.WriteAtomic(s.stoppedNote(), append(b, '\n'), 0o600); err != nil {
		return err
	}
	_, err = s.systemctl(append([]string{"stop"}, n.Units...)...)
	return err
}

// startServices starts what the note says rootd stopped in this boot, and then removes it. The reboot step runs it when no
// reboot comes, and so does each start of rootd, for one that a crash or a stop of rootd cut off. A unit that doesn't start
// keeps the note for the next of those.
func (s *server) startServices() {
	s.svcMu.Lock()
	defer s.svcMu.Unlock()
	if _, err := os.Lstat(s.stoppedNote()); errors.Is(err, fs.ErrNotExist) || s.stopping.Load() {
		return
	}
	n, err := s.readStopped()
	if err == nil && len(n.Units) > 0 {
		log.Printf("os: no reboot came: %v start again", n.Units)
		_, err = s.systemctl(append([]string{"start"}, n.Units...)...)
	}
	if err == nil {
		err = os.Remove(s.stoppedNote())
	}
	if err != nil {
		s.alertOS("a service that rootd stopped for an OS change did not start again: " + err.Error())
	}
}
