package rootd

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/rootd/accounts"
)

// cleanupSchema is agent_cleanup: each removed agent n that svc, agentbox-git or agentboxd (gate), hasn't cleaned up after yet
// (#1014).
const cleanupSchema = `CREATE TABLE IF NOT EXISTS agent_cleanup(n INTEGER NOT NULL CHECK(n BETWEEN 1 AND 999),
  svc TEXT NOT NULL CHECK(svc IN ('git','gate')), PRIMARY KEY(n, svc)) STRICT`

// queueCleanup writes both rows of the newest agent of a name.
const queueCleanup = `INSERT OR IGNORE INTO agent_cleanup SELECT n, column1 FROM (VALUES('git'),('gate')),
  (SELECT max(n) n FROM ids WHERE kind='agent' AND name=?) WHERE n IS NOT NULL`

// cleanup has svc clean up after removed agent a, then drops its row. The caller holds agentOpMu, since the call takes what is
// under the name: no new agent may have it meanwhile, and none may get it while the row is there.
func (s *server) cleanup(a accounts.Agent, svc string) error {
	retire := s.gitRetire
	if svc == "gate" {
		retire = s.gateRetire
	}
	if err := retire(a); err != nil && !fault.On("retire-lost") {
		return err
	}
	return s.cleanedUp(a.N, svc)
}

// cleanedUp drops svc's row of agent n.
func (s *server) cleanedUp(n int, svc string) error {
	_, err := s.db.Exec(`DELETE FROM agent_cleanup WHERE n=? AND svc=?`, n, svc)
	return err
}

// cleanupLoop does the clean-ups that aren't done (#1014): at rootd's start, when both services may not be up yet, then after
// a minute, and each time after twice as long, up to a day. A removal starts that from the minute again.
func (s *server) cleanupLoop(ctx context.Context) {
	s.cleanupAgain()
	for wait := time.Minute; ; {
		select {
		case <-ctx.Done():
			return
		case <-s.removed:
			wait = time.Minute
		case <-time.After(wait):
			s.cleanupAgain()
			wait = min(2*wait, day)
		}
	}
}

// cleanupAgain is one round of cleanupLoop.
func (s *server) cleanupAgain() {
	if fault.On("retire-once") {
		return
	}
	left, err := s.cleanups()
	if err != nil {
		log.Printf("clean-up after removed agents: %v", err)
	}
	for _, c := range left {
		if err := s.cleanupRow(c); err != nil {
			log.Printf("clean-up after a removed agent: %s", escaped(err.Error()))
		}
	}
}

// cleanupRow is one row's clean-up. It holds agentOpMu for this row alone, so an agent.add or agent.remove waits for one clean-up
// at most. While the quota fence is up it asks nothing: the git service is frozen (#425).
func (s *server) cleanupRow(c cleanupRow) error {
	s.agentOpMu.Lock()
	defer s.agentOpMu.Unlock()
	left, err := s.cleanups()
	if err != nil || !slices.Contains(left, c) || s.fenced.Load() { // no row: an agent.remove or agent.add did it meanwhile
		return err
	}
	old, err := s.removedOf(c.agent.Name)
	if err != nil {
		return err
	}
	if old.N != c.agent.N { // the name is a newer agent's, which a rootd older than this table added: that one asked both
		return s.cleanedUp(c.agent.N, c.svc)
	}
	// a rootd killed in agent.remove can have left its tasks running, and they write to its repos
	s.agentMu.Lock()
	err = s.stopRemoved(old)
	s.agentMu.Unlock()
	if err != nil || s.fenced.Load() { // the stops can take long enough for the fence to come up
		return err
	}
	if err := s.cleanup(old, c.svc); err != nil {
		return err
	}
	log.Printf("agent %s (n %d): %s has cleaned up after it now", old.Name, old.N, c.svc)
	return nil
}

type cleanupRow struct {
	agent accounts.Agent
	svc   string
	since int64 // Unix ms
}

// cleanups are agent_cleanup's rows, by N.
func (s *server) cleanups() ([]cleanupRow, error) {
	rows, err := s.reader().Query(`SELECT n, name, svc, retired_at FROM agent_cleanup JOIN ids USING(n) WHERE kind='agent' ORDER BY n, svc DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []cleanupRow
	for rows.Next() {
		var c cleanupRow
		if err := rows.Scan(&c.agent.N, &c.agent.Name, &c.svc, &c.since); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// cleanupStatus is agentbox status's cleanup section (#1014): a line for each removed agent with a row, or nil when there is
// none.
func (s *server) cleanupStatus() map[string]string {
	left, err := s.cleanups()
	if fault.On("retire-quiet") {
		left = nil
	}
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	why := map[string][]string{}
	for _, c := range left {
		k := fmt.Sprintf("%s#%d", c.agent.Name, c.agent.N)
		if why[k] == nil {
			why[k] = []string{"removed " + time.UnixMilli(c.since).UTC().Format(time.RFC3339)}
		}
		what := "the git service has not confirmed that its repos are moved away"
		if c.svc == "gate" {
			what = "agentboxd has not confirmed that its facts and messages are deleted"
		}
		why[k] = append(why[k], what)
	}
	var st map[string]string
	for k, w := range why {
		if st == nil {
			st = map[string]string{}
		}
		st[k] = w[0] + ", but " + strings.Join(w[1:], ", and ") + "; rootd keeps trying"
	}
	return st
}
