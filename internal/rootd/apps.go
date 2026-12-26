package rootd

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// appStatus is app.status{app} (§5.3, #746): rootd's own read of the caller's app row, with no INTENT, as ask.status
// is, so it taints nothing: every field it returns is agentbox's, and none is the app's M, uid or port. Cedar's Deny
// and another policy set refuse it first, as they refuse any op (bindOp), and a read never asks. The app resolves in
// the caller's namespace only, so another agent's app and a missing one are one NOT_FOUND_OR_NOT_OWNED, which leaves
// at receipt + 200 ms (hold).
func (s *server) appStatus(row taskRow, args map[string]any, cedar cedarOutcome, digest string) reply {
	if rep := s.ownRead("app.status", cedar, digest); rep != nil {
		return rep
	}
	c := &bindCtx{row: row}
	if rep := s.resolve(c, "app.status", args); rep != nil {
		return rep
	}
	f := appFields(c.res.app)
	f["state"] = s.appState(c.res.app) // the live state, from the pod's cgroups (apprun.go)
	return reply{"ok": true, "result": f}
}

// ownRead is the Cedar check of an op rootd answers with no executor, a read of its own such as app.status and
// system.info, or bus.task.send (#953): Cedar's Deny refuses it, and a request decided by another policy set is BUSY.
func (s *server) ownRead(op string, cedar cedarOutcome, digest string) reply {
	switch set := s.policy.Load(); {
	case cedar.v == verdictDeny:
		return deny(cedar.d, "cedar")
	case set == nil || digest != set.Digest():
		return deny(floor(ops.Busy, "", op), "floor.policy_digest")
	case cedar.v == verdictAsk:
		// Cedar never asks about a read or a coordination op (policy.Authorize): agentboxd's Ask is a lie, refused as the
		// floor refuses an op it can't run
		return deny(floor(ops.FloorNever, "never_available", op), "floor.cedar_read_ask")
	}
	return nil
}

// appFields are app.status's seven agentbox-written fields of app a, the optional ones only once they are set.
func appFields(a accounts.App) map[string]any {
	m := map[string]any{"state": a.State, "exposure": a.Exposure, "updatedAt": a.UpdatedAt}
	for k, v := range map[string]string{"image": a.Image, "previous": a.Previous, "context": a.Context} {
		if v != "" {
			m[k] = v
		}
	}
	if a.DeployedAt != 0 {
		m["deployedAt"] = a.DeployedAt
	}
	return m
}

// appStep is the account step of a new app, once its row is committed (Alloc, #746): its stores in its owner's 1/N,
// with the limit the owner's agent.add kept, then, with withOS, the OS half in agentbox-accounts.service: its user,
// sub-ids, drop-ins and linger. #748's effect runs it after its Alloc, and the AGENTBOX_TEST_APPS hook after its own.
// A failure leaves the row for reconcile, which makes the same stores and account.
func (s *server) appStep(a accounts.App, withOS bool) error {
	owner, err := accounts.Lookup(s.db, a.Owner)
	if err == nil && owner.N != a.OwnerN {
		// a new agent of the name: the app's owner is retired, and so is the app, whose stores reconcile archives
		err = accounts.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("app %s of %s: its owner: %v", a.User(), a.Owner, err)
	}
	if s.storeApp != nil {
		if err := s.storeApp(a, owner.Disk); err != nil {
			return fmt.Errorf("%s's stores: %v", a.User(), err)
		}
	}
	if !withOS || s.applyOS == nil {
		return nil
	}
	return s.applyOS()
}

// testApps is the AGENTBOX_TEST_APPS hook (#746), on test boxes only (hookGuard): each <agent>/<app> pair of
// cfg.TestApps whose agent is active, and is agent unless agent is "", gets the app if it has none of that name, as
// #748's effect makes a new app: Alloc, then the account step. Its row then reads stopped, with no image: no build runs
// for it, and a build's settle at reconcile never takes it for one. rootd runs it at start for every agent, and in each
// agent.add for the new agent, under agentMu; withOS runs the account step's OS half once for them all, which
// agent.add runs itself. It reports whether it made an app. A failure is logged, never fatal: a gate that needs the
// app sees it missing.
func (s *server) testApps(agent string, withOS bool) bool {
	made := false
	for _, p := range s.cfg.TestApps {
		owner, name, _ := strings.Cut(p, "/")
		if agent != "" && owner != agent {
			continue
		}
		a, err := s.testApp(owner, name)
		if errors.Is(err, accounts.ErrNotFound) || errors.Is(err, accounts.ErrAppExists) {
			continue // no such agent yet, or the app is there
		}
		if err == nil {
			made = true
			log.Printf("AGENTBOX_TEST_APPS: %s's app %s is %s", owner, name, a.User())
			err = s.appStep(a, false)
		}
		if err != nil {
			log.Printf("AGENTBOX_TEST_APPS: %s's app %s: %v", owner, name, err)
		}
	}
	if made && withOS && s.applyOS != nil {
		if err := s.applyOS(); err != nil {
			log.Printf("AGENTBOX_TEST_APPS: %s: %v", accounts.Unit, err)
		}
	}
	return made
}

// testApp allocates owner's app name in one transaction and moves its row to stopped.
func (s *server) testApp(owner, name string) (accounts.App, error) {
	o, err := accounts.Lookup(s.db, owner)
	if err != nil {
		return accounts.App{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return accounts.App{}, err
	}
	defer tx.Rollback()
	a, err := accounts.Alloc(tx, o.N, owner, name)
	if err != nil {
		return a, err
	}
	if _, err := tx.Exec(`UPDATE apps SET state='stopped' WHERE m=?`, a.M); err != nil {
		return a, err
	}
	a.State = "stopped"
	return a, tx.Commit()
}
