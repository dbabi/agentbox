package rootd

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"agentbox/internal/rootd/accounts"
)

// cleanupSchema is agent_cleanup: each removed agent that svc, agentbox-git or agentboxd (gate), hasn't cleaned up after yet
// (#1014). agent.remove's retire writes the rows.
const cleanupSchema = `CREATE TABLE IF NOT EXISTS agent_cleanup(n INTEGER NOT NULL CHECK(n BETWEEN 1 AND 999), name TEXT NOT NULL,
  svc TEXT NOT NULL CHECK(svc IN ('git','gate')), since INTEGER NOT NULL, PRIMARY KEY(n, svc)) STRICT`

// cleanup has svc clean up after removed agent a, and drops its row once it has. The caller holds agentOpMu: an agent.add of
// the name waits, or the call would take what the new agent has.
func (s *server) cleanup(a accounts.Agent, svc string) error {
	retire := s.gitRetire
	if svc == "gate" {
		retire = s.gateRetire
	}
	if err := retire(a); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM agent_cleanup WHERE n=? AND svc=?`, a.N, svc); err != nil {
		log.Printf("agent %s (n %d): %s has cleaned up after it, and rootd asks once more: %v", a.Name, a.N, svc, err)
	}
	return nil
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

// cleanupAgain is one round of cleanupLoop. While the quota fence is up it asks nothing: the git service is frozen (#425).
func (s *server) cleanupAgain() {
	s.agentOpMu.Lock()
	defer s.agentOpMu.Unlock()
	if s.fenced.Load() {
		return
	}
	left, err := s.cleanups()
	if err != nil {
		log.Printf("clean-up after removed agents: %v", err)
	}
	for _, c := range left {
		if err := s.cleanup(c.agent, c.svc); err != nil {
			log.Printf("clean-up after a removed agent: %s", escaped(err.Error()))
			continue
		}
		log.Printf("agent %s (n %d): %s has cleaned up after it now", c.agent.Name, c.agent.N, c.svc)
	}
}

type cleanupRow struct {
	agent accounts.Agent
	svc   string
	since int64 // Unix ms
}

// cleanups are agent_cleanup's rows, by N.
func (s *server) cleanups() ([]cleanupRow, error) {
	rows, err := s.db.Query(`SELECT n, name, svc, since FROM agent_cleanup ORDER BY n, svc DESC`)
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

// cleanupStatus is agentbox status's cleanup section (#1014): a line for each removed agent that isn't cleaned up after yet,
// or nil when there is none.
func (s *server) cleanupStatus() map[string]string {
	left, err := s.cleanups()
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	why := map[string][]string{}
	for _, c := range left {
		k := fmt.Sprintf("%s#%d", c.agent.Name, c.agent.N)
		if why[k] == nil {
			why[k] = []string{"removed " + time.UnixMilli(c.since).UTC().Format(time.RFC3339)}
		}
		what := "the git service has not moved its repos away"
		if c.svc == "gate" {
			what = "agentboxd has not deleted its facts"
		}
		why[k] = append(why[k], what)
	}
	var st map[string]string
	for k, w := range why {
		if st == nil {
			st = map[string]string{}
		}
		st[k] = w[0] + ", but " + strings.Join(w[1:], ", and ") + "; rootd tries again within a day"
	}
	return st
}
