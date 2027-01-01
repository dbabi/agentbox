package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

// The Go module cache's rootd half (ARCHITECTURE.md §4.1, §5.3, §6.2): cache.purge, cache.alert from the proxy, the
// hourly nested-subvolume sweep of data/cache/<name>, and budget.set with the per-agent day shares (§6.3).

// cacheAlertSchema keeps the cache alerts' rate limit across restarts: one ntfy alert per agent per 24 h, with a count
// per reason since the last one.
const cacheAlertSchema = `CREATE TABLE IF NOT EXISTS cache_alerts(agent TEXT PRIMARY KEY, sent_at INTEGER NOT NULL,
  counts TEXT NOT NULL CHECK(json_valid(counts))) STRICT;`

// CacheAlertReasons are the events no task can cause (§6.2 Alerts).
var CacheAlertReasons = []string{"sum_mismatch", "sumdb_security", "blob_corrupt"}

const cacheAlertEvery = 24 * time.Hour

// ProxyUnit is the proxy's service: stopped, rootd itself empties a store for a purge.
const ProxyUnit = "agentbox-proxy.service"

// GitUnit is the git service, which writes git/ inside 2/0: the quota fence freezes it with the proxy (§4.1, #311).
const GitUnit = "agentbox-git.service"

// errPurgeFailed is CACHE_PURGE_FAILED, a human CLI reply (§5.6): a running proxy gave no answer to the purge.
var errPurgeFailed = errors.New("CACHE_PURGE_FAILED")

// cachePurge is the admin op cache.purge{agent}. It needs no approver signature: it only deletes cached public files. It holds
// agentMu from its lookup to its RESULT (#402): a purge with the proxy stopped makes the agent's stores again
// (EnsureStore), so it runs before or after an agent.add, agent.remove or budget.set, never between their steps. Only while an
// agent.remove or agent.add stops the work of a removed agent, whose stores are gone by then, may the purge of another
// agent run (stopRemoved).
func (s *server) cachePurge(r request) reply {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if err := s.purge(r.Agent, svcWait(nil)); err != nil {
		rep := reply{"ok": false, "error": err.Error()}
		if errors.Is(err, errPurgeFailed) {
			rep["code"] = errPurgeFailed.Error()
		}
		return rep
	}
	return reply{"ok": true}
}

// purge is cache.purge{agent} with its records: INTENT, the purge, RESULT. The caller, which holds agentMu, is cachePurge or a
// clear (#910). wait is for a running proxy's answer.
func (s *server) purge(agent string, wait time.Duration) error {
	a, err := accounts.Lookup(s.db, agent)
	if err != nil {
		return fmt.Errorf("cache.purge: %w", err)
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "cache.purge", "origin": "admin",
		"args": map[string]string{"agent": a.Name}}); err != nil {
		return fmt.Errorf("%w: the INTENT was not ACKed, nothing changed: %v", errNoACK, err)
	}
	err = s.purgeCache(a, wait)
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	if err == nil && aerr != nil {
		err = fmt.Errorf("the cache was purged, but the %w RESULT was not ACKed: %v", errNoACK, aerr)
	}
	return err
}

// purgeCache empties a's store: a running proxy does it, cancelling the agent's fills first. With the proxy stopped, or one that
// says that it failed, as at a full quota or with a damaged index (#910), rootd deletes the subvolume and makes it again,
// empty: the proxy has cancelled the fills by then, and opens the new store at the agent's next request.
func (s *server) purgeCache(a accounts.Agent, wait time.Duration) error {
	if done, err := s.proxyPurge(a.Name, wait); done || err != nil {
		return err
	}
	if s.recreateCache == nil {
		return errors.New("no cache store on this box")
	}
	return s.recreateCache(a)
}

// proxyPurge sends cache.purge{agent} on svc-proxy.sock when the proxy runs, and reports whether it emptied the store. A
// running proxy that gives no answer within wait is errPurgeFailed: it may still fill the store. So is a systemd that doesn't
// say whether one runs.
func (s *server) proxyPurge(agent string, wait time.Duration) (bool, error) {
	if s.proxyActive == nil || s.tasks == nil {
		return false, nil
	}
	if active, err := s.proxyActive(); err != nil {
		return false, fmt.Errorf("%w: systemd doesn't say whether the proxy runs: %v", errPurgeFailed, err)
	} else if !active {
		return false, nil
	}
	rep, err := s.tasks.svcWithin("proxy", map[string]any{"call": "cache.purge", "agent": agent}, wait)
	switch {
	case errors.Is(err, ErrNoSvc):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("%w: the proxy did not confirm the purge of %s: %v", errPurgeFailed, agent, err)
	case rep["ok"] != true:
		log.Printf("cache.purge %s: the proxy could not empty the store: %v", agent, rep["error"])
		return false, nil
	}
	return true, nil
}

// recreateCacheStore is purgeCache without the proxy: the store's subvolume goes, by name in the root-owned data/cache, and
// EnsureStore makes it again in 1/N, owned by the proxy, with its limit. A rootd that ends in between leaves none (remakeCaches).
func (s *server) recreateCacheStore(a accounts.Agent) error {
	if _, err := os.Lstat(cacheOf(a)); err == nil {
		if err := s.overQuota(func() error { return s.deleteSubvol(cacheOf(a)) }); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) { // what can't be seen can't be called empty
		return err
	}
	return s.overQuota(func() error { return s.store(a, 0) })
}

// cacheOf is an agent's Go store. A var: tests have theirs elsewhere.
var cacheOf = accounts.Agent.Cache

// remakeCaches makes the Go store of each active agent that has none, or one that root still owns, at rootd's start and in the sweep
// (#910): a rootd that ended in recreateCacheStore left that, and the agent's module requests fail until the proxy has a store. An
// account step that runs right now makes its agent's itself, and an agent that it retires gets none.
func (s *server) remakeCaches() {
	if s.store == nil || !s.agentMu.TryLock() {
		return
	}
	defer s.agentMu.Unlock()
	all, err := accounts.List(s.db)
	if err != nil {
		log.Printf("the Go caches: agents: %v", err)
		return
	}
	for _, a := range all {
		uid, err := ownerOf(cacheOf(a))
		if made := err == nil && uid != 0; made || !a.Active || err != nil && !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := s.overQuota(func() error { return s.store(a, 0) }); err != nil {
			log.Printf("the Go cache of %s is gone or half made, and can't be made again: %v", a.Name, err)
			continue
		}
		log.Printf("the Go cache of %s was gone or half made, and is made again, empty", a.Name)
	}
}

// deleteSubvol deletes a subvolume rootd made and runs the qgroup check after it (#79).
func (s *server) deleteSubvol(p string) error {
	if s.tasks != nil && s.tasks.cfg.Btrfs != nil {
		return s.tasks.cfg.Btrfs.Delete(p)
	}
	_, err := quota.Run("btrfs", "subvolume", "delete", p)
	return err
}

// cacheAlert is the proxy's cache.alert{agent, reason} on resolve-proxy.sock (§6.2 Alerts): an ALERT record each time,
// and at most one ntfy alert per agent per 24 h from a fixed template, with a count per reason. Details stay in audit.
func (s *server) cacheAlert(r request) reply {
	if !accounts.ValidName(r.Agent) || !slices.Contains(CacheAlertReasons, r.Reason) {
		return fail("bad_request")
	}
	if err := s.audit(map[string]any{"type": "ALERT", "source": "cache", "agent": r.Agent, "reason": r.Reason}); err != nil {
		log.Printf("cache.alert %s %s: ALERT not audited: %v", r.Agent, r.Reason, err)
	}
	s.alertMu.Lock() // the proxy sends each alert on its own goroutine: a burst sends one and keeps every count
	defer s.alertMu.Unlock()
	now := time.Now()
	var sent int64
	var raw string
	counts := map[string]int{}
	err := s.db.QueryRow(`SELECT sent_at, counts FROM cache_alerts WHERE agent=?`, r.Agent).Scan(&sent, &raw)
	if err == nil {
		json.Unmarshal([]byte(raw), &counts)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return reply{"ok": false, "error": err.Error()}
	}
	counts[r.Reason]++
	if now.Sub(time.UnixMilli(sent)) >= cacheAlertEvery && s.cfg.Alert != nil {
		var parts []string
		for _, k := range CacheAlertReasons {
			if counts[k] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
			}
		}
		if err := s.cfg.Alert("agentbox: Go module cache", "agent "+r.Agent+": "+strings.Join(parts, ", ")+" (details in audit)"); err != nil {
			log.Printf("cache.alert %s: %v", r.Agent, err)
		} else {
			sent, counts = now.UnixMilli(), map[string]int{}
		}
	}
	b, _ := json.Marshal(counts)
	if _, err := s.db.Exec(`INSERT INTO cache_alerts VALUES(?,?,?) ON CONFLICT(agent) DO UPDATE SET sent_at=excluded.sent_at, counts=excluded.counts`,
		r.Agent, sent, string(b)); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	return reply{"ok": true}
}

// sweepCaches is the hourly sweep (§4.1): a subvolume nested in an agent's cache store alerts. The service filter
// should make one impossible, so a hit means it failed or root made one.
func (s *server) sweepCaches() {
	all, err := accounts.List(s.db)
	if err != nil {
		log.Printf("cache sweep: %v", err)
		return
	}
	for _, a := range all {
		if !a.Active {
			continue
		}
		n, err := s.nested(a.Cache())
		if err != nil {
			log.Printf("cache sweep %s: %v", a.Name, err)
			continue
		}
		if len(n) == 0 {
			continue
		}
		log.Printf("cache sweep %s: NESTED_SUBVOLUME in %s: %q", a.Name, a.Cache(), n)
		if err := s.audit(map[string]any{"type": "ALERT", "source": "cache_sweep", "agent": a.Name, "reason": "nested_subvolume"}); err != nil {
			log.Printf("cache sweep %s: ALERT not audited: %v", a.Name, err)
		}
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: nested subvolume", fmt.Sprintf("agent %s: %d nested subvolume(s) in its Go module cache", a.Name, len(n))); err != nil {
				log.Printf("cache sweep %s: %v", a.Name, err)
			}
		}
	}
}

// budgetSet is the admin op budget.set{budgets}: the whole budgets.toml, checked (known keys, integers, explicit day
// shares no more than the box cap), INTENT, then the file, the caches' limits and the day shares, RESULT. The INTENT
// carries the file as rootd renders it, an integer per key, not the text it was sent, which can pass the sink's 1 KiB
// keep cap. budget.set{limits} changes only these keys of the file, and its reply's was has the values that the file had for them, and for a day
// share also the day cap that it is a part of (#1132).
// budget.set{task, asks} sets one live task's ask budget instead (taskBudgetSet).
func (s *server) budgetSet(r request) reply {
	if r.Task != "" || r.Asks != nil {
		return s.taskBudgetSet(r)
	}
	if (r.Budgets == nil) == (len(r.Limits) == 0) {
		return reply{"ok": false, "error": "budget.set needs budgets, or limits, or task and asks"}
	}
	s.agentMu.Lock() // the day shares follow the last file, whatever agent.add or agent.remove runs beside it, and no change of a key is lost
	defer s.agentMu.Unlock()
	rep := reply{"ok": true}
	var b budgets.Budgets
	var err error
	if r.Budgets != nil {
		b, err = budgets.Parse(*r.Budgets)
	} else if b, err = budgets.Read(s.budgetsPath()); err == nil {
		was := map[string]int64{}
		for k := range r.Limits {
			if v, set := b[k]; set {
				was[k] = v
			}
			if v, set := b["keys.day_cap_cents"]; set && strings.HasPrefix(k, budgets.SharePrefix) {
				was["keys.day_cap_cents"] = v
			}
		}
		rep["was"] = was
		if err = s.sharesHaveAgents(r.Limits); err == nil {
			b, err = b.With(r.Limits)
		}
	}
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "budget.set", "origin": "admin",
		"args": map[string]any{"budgets": b}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	err = gens.WriteAtomic(s.budgetsPath(), []byte(b.Render()), 0o644)
	if err == nil {
		if err = s.applyBudgets(b); err != nil {
			err = fmt.Errorf("the budgets changed, but not everything follows them yet, and the next budget.set tries that again: %w", err)
		}
	}
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", trunc(err.Error(), 1024)
	}
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	if aerr != nil {
		return reply{"ok": false, "error": "the budgets changed, but the audit RESULT was not ACKed: " + aerr.Error()}
	}
	return rep
}

// taskBudgetSet is budget.set{task, asks} (§4.2, #349): a live task's ask budget, from what it used and granted up to
// 10. INTENT, then one UPDATE that checks the task and the range again, RESULT.
func (s *server) taskBudgetSet(r request) reply {
	if r.Budgets != nil || r.Limits != nil || r.Asks == nil || !ids.Is(ids.Task, r.Task) {
		return reply{"ok": false, "error": "budget.set takes budgets, or limits, or a task id and asks"}
	}
	n := *r.Asks
	var used, granted int
	if err := s.db.QueryRow(`SELECT asks_used, asks_granted FROM task_registry WHERE task=? AND ended_at IS NULL`, r.Task).Scan(&used, &granted); err != nil {
		return reply{"ok": false, "error": "budget.set: no live task " + r.Task}
	}
	if n < used+granted || n > 10 {
		return reply{"ok": false, "error": fmt.Sprintf("budget.set: the task's asks must be %d (%d used, %d granted) to 10", used+granted, used, granted)}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "budget.set", "origin": "admin",
		"args": map[string]any{"task": r.Task, "asks": n}}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	res, err := s.db.Exec(`UPDATE task_registry SET asks_budget=? WHERE task=? AND ended_at IS NULL AND asks_used + asks_granted <= ?`, n, r.Task, n)
	if err == nil {
		if k, _ := res.RowsAffected(); k != 1 {
			err = errors.New("the task ended, or used more asks, since the check")
		}
	}
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", trunc(err.Error(), 1024)
	}
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	if err != nil {
		return reply{"ok": false, "error": "budget.set: " + err.Error()}
	}
	if aerr != nil {
		return reply{"ok": false, "error": "the task's budget changed, but the audit RESULT was not ACKed: " + aerr.Error()}
	}
	log.Printf("task %s: ask budget %d", r.Task, n)
	return reply{"ok": true, "task": r.Task, "asks": n}
}

func (s *server) budgetsPath() string {
	if s.cfg.Budgets != "" {
		return s.cfg.Budgets
	}
	return budgets.Path
}

func (s *server) sharesPath() string {
	if s.cfg.Shares != "" {
		return s.cfg.Shares
	}
	return budgets.SharesPath
}

// applyBudgets applies b, the budgets.toml just written: each active agent's cache limit, cas/'s limit
// (cas.max_bytes, #738), and the day shares keys reads. The caller holds agentMu.
func (s *server) applyBudgets(b budgets.Budgets) error {
	all, err := accounts.List(s.db)
	if err != nil {
		return err
	}
	var errs []error
	if s.limitCAS != nil {
		if err := s.limitCAS(b); err != nil {
			errs = append(errs, fmt.Errorf("cas/: %v", err))
		}
	}
	if s.limitCache != nil {
		for _, a := range all {
			if a.Active {
				if err := s.limitCache(a.Cache(), uint64(b.Get("cache.agent_max_bytes"))); err != nil {
					errs = append(errs, fmt.Errorf("%s: %v", a.Name, err))
				}
			}
		}
	}
	return errors.Join(append(errs, s.writeShares(b, all))...)
}

// writeShares recomputes the per-agent day shares from the box cap and the active agents (§6.3), at rootd start,
// agent.add, agent.remove and budget.set.
func (s *server) writeShares(b budgets.Budgets, all []accounts.Agent) error {
	var active []string
	for _, a := range all {
		if a.Active {
			active = append(active, a.Name)
		}
	}
	sh, err := b.Shares(active)
	if err != nil {
		return err
	}
	// keys keeps each agent's spend before a split made during the day (#364). The same shares again (a rootd start, a
	// budget.set that leaves them alone) are no new split, so they keep its time.
	sh.At = time.Now().UnixMilli()
	if old, err := budgets.ReadShares(s.sharesPath()); err == nil && old.CapCents == sh.CapCents && maps.Equal(old.Agents, sh.Agents) {
		sh.At = old.At
	}
	return gens.WriteAtomic(s.sharesPath(), sh.JSON(), 0o644)
}

// refreshShares is writeShares from the files, at rootd start and after an agent.add or agent.remove. The caller holds
// agentMu, so no budget.set writes the file in between.
func (s *server) refreshShares() {
	b, err := budgets.Read(s.budgetsPath())
	if err == nil {
		var all []accounts.Agent
		if all, err = accounts.List(s.db); err == nil {
			err = s.writeShares(b, all)
		}
	}
	if err != nil {
		log.Printf("day shares: %v", err)
	}
}
