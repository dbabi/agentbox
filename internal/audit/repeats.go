package audit

import (
	"encoding/json"
	"strconv"
	"time"
)

const (
	// repeatMs is how long a TAINT or CONNECT record stands for its repeats, on CLOCK_BOOTTIME: a DENY's minute.
	repeatMs = int64(denyWindow / time.Millisecond)
	// maxRepeats and maxRepeatLen bound what auditd remembers for a broker that sends no two alike: how many, and the
	// bytes of each. Past either, each request gets a record.
	maxRepeats   = 4096
	maxRepeatLen = 4 << 10
)

// sent is a TAINT or CONNECT as a producer's process sent it. A task or an app has the proxy send the same one each time
// it connects to a host, in a loop if it wants, so a repeat within a minute of the last record, one that moves no taint,
// gets none of its own (#892).
type sent struct {
	typ, producer string
	uid           uint32
	pid           int32
	body          string
}

// repeats is when the newest record of one sent went out, and how many repeats auditd ACKed since, which the next record
// counts.
type repeats struct{ at, n int64 }

// counted is a record's body with n, the requests it stands for, if that is more than one.
func counted(body json.RawMessage, n int64) json.RawMessage {
	if n == 1 {
		return body
	}
	var m map[string]json.RawMessage
	json.Unmarshal(body, &m)
	m["count"] = json.RawMessage(strconv.FormatInt(n, 10))
	b, _ := json.Marshal(m)
	return b
}

// EndRepeats writes the count of each sent that repeated and whose last record is a minute old, so the chain has it even
// if no other repeat comes, and forgets the ones that did not repeat. The daemon calls it every few seconds. A stop of
// auditd loses the counts since each one's last record, about a minute's, and never a record that repeats stand behind.
func (s *Server) EndRepeats() {
	s.mu.Lock()
	var ended []sent
	now := s.Boot()
	for k, w := range s.repeats {
		switch {
		case now-w.at < repeatMs:
		case w.n == 0:
			delete(s.repeats, k)
		default:
			ended = append(ended, k)
		}
	}
	s.mu.Unlock()
	for _, k := range ended {
		if !s.endRepeat(k) {
			return // the chain takes no record now: the counts wait for the next call
		}
	}
}

// endRepeat writes k's count. It holds the lock for that one record, so a producer never waits for all of them.
func (s *Server) endRepeat(k sent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.repeats[k]
	if w == nil || w.n == 0 || s.Boot()-w.at < repeatMs {
		return true // a request that came first has them in its record
	}
	if s.checkSpace(); s.diskFull {
		return false
	}
	err := s.ready()
	if err == nil {
		_, err = s.append(k.typ, k.producer, k.uid, k.pid, counted(json.RawMessage(k.body), w.n))
	}
	if err != nil {
		s.failed(err)
		return false
	}
	*w = repeats{at: s.Boot()}
	return true
}
