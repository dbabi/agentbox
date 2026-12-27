package rootd

import "fmt"

// slowDisk tells the person, once a boot, that the disk took ms for one audit record (#878): an ALERT and an ntfy alert.
// No setting of the box makes such a disk fast enough, and the box shows it in no other way: each audited action waits.
func (s *server) slowDisk(ms int64) {
	if !s.slowTold.CompareAndSwap(false, true) { // every ACK says it from then on
		return
	}
	if err := s.tasks.alertWhile(true, s.tasks.boot, "agentbox: slow disk", fmt.Sprintf("The disk took %.1f s to store one audit record. "+
		"Every audited action waits for its record, and one that waits 5 s fails. An agent that writes a lot causes this on a slow "+
		"disk: an SD card, a USB stick, or a VM's disk behind its host's page cache. This alert comes once a boot.", float64(ms)/1000),
		map[string]any{"type": "ALERT", "reason": "slow_disk", "ms": ms}); err != nil {
		s.slowTold.Store(false) // the next ACK tries again
	}
}
