package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strconv"
	"strings"

	"agentbox/internal/applog"
	"agentbox/internal/ids"
	"agentbox/internal/ntfy"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/wsfs"
)

// App logs, rollback and removal (ARCHITECTURE.md §4.1, §5.3, §5.4, #752), and the admin's apps.list, apps.stop and
// apps.remove. A rollback and a removal are an agent's ask that a human signs on the laptop; a human starts a removal too.

// appLogs is app.logs' read of app a, which the resolver found in the caller's own namespace: the ends of its last
// build's log and of its container's, redacted (applog.Lines). auditd taints the task as it takes the INTENT, so a read
// that fails, as one of a log that is a link does, leaves it tainted too. It takes no lock: a build holds the app's for
// its run, and the reader may want to know why it takes so long.
func (s *server) appLogs(a accounts.App) Effect {
	return func(_ string, args map[string]any) (map[string]any, error) {
		n := applog.MaxLines
		if _, ok := args["lines"]; ok {
			n = int(num(args, "lines"))
		}
		var logs [2]applog.File
		for i, name := range []string{"logs/build.log", "logs/app.log"} {
			b, cut, err := wsfs.ReadTail(s.appImages(a), name, applog.ReadMax)
			if err != nil && !errors.Is(err, fs.ErrNotExist) { // none before the first build, or the first start
				return nil, err
			}
			logs[i] = applog.File{B: b, Cut: cut}
		}
		box, _ := boxOf(s.readTailscale().status)
		if box == "" { // tailscaled is down: the name phone setup recorded, if it ran
			rec, _ := ntfy.ReadPhone(ntfy.PhonePath)
			box = rec.Box
		}
		_, tailnet, _ := strings.Cut(strings.TrimSuffix(box, ".ts.net"), ".")
		port, _ := strconv.Atoi(serveEntry{m: a.M}.port())
		return map[string]any{"log": applog.Lines(logs[0], logs[1], applog.App{App: a, ServePort: port, Tailnet: tailnet}, n)}, nil
	}
}

// appRecheck is what a rollback and a removal both check again: no quota fence, which froze the app's user manager, and
// the app P binds, which its agent's removal may have retired since.
func (s *server) appRecheck(id string, p pendingP) (accounts.App, reply) {
	if s.fenced.Load() {
		return accounts.App{}, s.refusal(id, floor(ops.Busy, "", p.Name), "the quota fence is up: the app's user manager is frozen until the rescan ends")
	}
	a, err := s.boundApp(p)
	switch {
	case errors.Is(err, accounts.ErrNoApp):
		return a, s.refusal(id, floor(ops.NotFoundOrNotOwned, "", p.Name), err.Error())
	case err != nil:
		return a, s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	return a, nil
}

// effectFailed is row id's effect of op that failed with err, which the human reads and the task doesn't.
func effectFailed(id, op string, err error) effectOut {
	log.Printf("pending %s: %s: %v", id, op, err)
	return effectOut{d: floor(ops.EffectFailed, failWhat(err), op), detail: trunc(escaped(err.Error()), 1024), err: err}
}

// appRollback is app.rollback's executor (§5.3, #752): it swaps the app's deployed revision, its image, context,
// Containerfile and base digests, with the previous one, which the app keeps in turn, and restarts the pod on the same
// /srv data. Both revisions must have the same manifest: a human signed the port, exposure and egress for each deploy, so
// a rollback that would change one is a deploy of the older context.
type appRollback struct{}

// rollsBack reports whether live app m runs image from and can go back to image to: its previous one, with the same
// manifest.
func rollsBack(q cas.Querier, m int, from, to string) (ok bool, err error) {
	err = q.QueryRow(`SELECT count(*) FROM apps WHERE m=? AND state!='retired' AND image_digest=? AND prev_image_digest=?
		AND manifest_hash=prev_manifest_hash`, m, from, to).Scan(&ok)
	return ok, err
}

func (appRollback) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const op = "app.rollback"
	a, to := c.res.app, str(args, "imageDigest")
	b := binding{args: args, bound: map[string]any{"app": a.Name, "appId": int64(a.M), "imageDigest": to, "fromDigest": a.Image}}
	if c.absent(args, "imageDigest") || a.M == 0 { // a quote of a part of the args
		return b, nil
	}
	ok, err := rollsBack(s.reader(), a.M, a.Image, to)
	if err != nil {
		log.Printf("%s task %s: %s's row: %v", op, c.row.task, a.User(), err)
		return b, deny(floor(ops.EffectFailed, "", op), "floor.db")
	}
	if !ok {
		return b, denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: op, By: "floor", Subject: ops.Subject{Pointer: "/imageDigest"}, Expect: "valid"}),
			"floor.rollback", "it is not the previous image of "+a.User()+", or its deploy had another manifest")
	}
	return b, nil
}

// Recheck refuses a rollback whose app got another image since it was bound: STALE{cas_changed}.
func (appRollback) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	a, rep := s.appRecheck(id, p)
	if rep != nil {
		return rep
	}
	ok, err := rollsBack(s.db, a.M, str(p.bound, "fromDigest"), str(p.bound, "imageDigest"))
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), a.User()+"'s row: "+err.Error())
	}
	if !ok {
		return s.refusal(id, ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: p.Name, By: "floor"}), a.User()+"'s images are not the ones the rollback was bound to")
	}
	return nil
}

// Effect rolls the app back. While it still runs, podman must have the older image; then its egress goes off, its pod
// stops and one transaction swaps the revisions. The row then says running, whatever it said, so a rootd that stops
// right after starts the app when it is back. A start that fails is the app's failure (appFailure), not the rollback's,
// and one that fails before the swap leaves the app as it was.
func (appRollback) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	from, to := str(p.bound, "fromDigest"), str(p.bound, "imageDigest")
	a, err := s.boundApp(p)
	if err == nil {
		older := a
		older.Image = to
		_, err = s.appArgv(older)
	}
	if err != nil {
		return effectFailed(id, p.Name, err)
	}
	s.egressOff(a)
	if err = s.appDown(a); err == nil {
		err = s.swapRevisions(a.M, from, to)
	}
	if err != nil {
		if a.State == "running" {
			if serr := s.appResume(a); serr != nil {
				log.Printf("pending %s: %v", id, serr)
			}
		}
		return effectFailed(id, p.Name, err)
	}
	s.crash("app.rollback.swapped") // the older image is the app's, with no RESULT and no pod: rootd's start starts it
	if a, err = accounts.AppByM(s.db, a.M); err == nil {
		err = s.appStart(a)
	}
	if err != nil {
		log.Printf("pending %s: %v", id, err)
	}
	log.Printf("pending %s: %s's app %s (%s) is back at image %s, from %s", id, p.Agent, a.Name, a.User(), to, from)
	return effectOut{}
}

// swapRevisions is a rollback's one transaction: app m's image, context, Containerfile and base digests with their
// previous values, and the two contexts' CAS holders with them. The manifest hash is the same in both.
func (s *server) swapRevisions(m int, from, to string) error {
	return s.inTx(func(tx *sql.Tx) error {
		var ctx, prev string
		if ok, err := rollsBack(tx, m, from, to); err != nil || !ok {
			return fmt.Errorf("app %d's images are not the ones the rollback was bound to (%v)", m, err)
		}
		if err := tx.QueryRow(`SELECT coalesce(ctx_digest, ''), coalesce(prev_ctx_digest, '') FROM apps WHERE m=?`, m).Scan(&ctx, &prev); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE apps SET image_digest=prev_image_digest, prev_image_digest=image_digest, ctx_digest=prev_ctx_digest, prev_ctx_digest=ctx_digest,
			containerfile_digest=prev_containerfile_digest, prev_containerfile_digest=containerfile_digest, base_digest=prev_base_digest, prev_base_digest=base_digest,
			state='running', updated_at=? WHERE m=?`, s.clock().UnixMilli(), m); err != nil {
			return err
		}
		holder := "app:" + strconv.Itoa(m)
		return errors.Join(cas.Unref(tx, cas.Ctx, ctx, holder), cas.Unref(tx, cas.Ctx, prev, holder+":prev"),
			cas.Ref(tx, cas.Ctx, prev, holder), cas.Ref(tx, cas.Ctx, ctx, holder+":prev"))
	})
}

// Reconcile settles a rollback whose INTENT has no RESULT by the app's row: executed once the revisions are swapped, else
// failed. rootd's start runs it before anything can deploy the app again (reconcileStart), and then starts the app.
func (appRollback) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var swapped bool
	if err := s.db.QueryRow(`SELECT count(*) FROM apps WHERE m=? AND image_digest=? AND prev_image_digest=?`, num(p.bound, "appId"),
		str(p.bound, "imageDigest"), str(p.bound, "fromDigest")).Scan(&swapped); err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the apps table: " + err.Error()}
	}
	if !swapped {
		return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "rootd stopped before the images were swapped: the app keeps the one it had")
	}
	return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
}

// appRemove is app.remove's executor (§4.1, #752), for an agent's ask and a human's P alike. The app's row retires for
// good, so its M is never used again and a new app of the name gets the next one; what the app had is archived.
type appRemove struct{}

func (appRemove) Bind(_ *server, c *bindCtx, args map[string]any) (binding, reply) {
	return binding{args: args, bound: map[string]any{"app": c.res.app.Name, "appId": int64(c.res.app.M)}}, nil
}

func (appRemove) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	_, rep := s.appRecheck(id, p)
	return rep
}

// Effect retires the app in one transaction, which queues its teardown, then runs the teardown. From the transaction on
// nothing brings the app back, so a step of the teardown that fails fails the op, with a detail that says what is left,
// and rootd's next start runs the teardown again.
func (appRemove) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	s.agentMu.Lock() // every account step's, and agent.remove's, which may have retired the app since the re-check
	defer s.agentMu.Unlock()
	a, err := s.boundApp(p)
	if err == nil {
		err = s.retireApps([]accounts.App{a}, func() error {
			return s.inTx(func(tx *sql.Tx) error {
				if err := accounts.RetireApp(tx, a.M, s.clock()); err != nil {
					return err
				}
				return dropApps(tx, `m=?1`, a.M)
			})
		})
	}
	if err != nil {
		return effectFailed(id, p.Name, err)
	}
	log.Printf("pending %s: %s's app %s (%s) is retired", id, p.Agent, a.Name, a.User())
	s.crash("app.remove.retired") // retired, with its teardown queued: rootd's start runs that
	if account, rest := s.teardown([]accounts.App{a}); account != nil || rest != nil {
		return effectFailed(id, p.Name, fmt.Errorf("%s is removed for good, but a step of its teardown failed: %w; rootd's next start runs it again", a.User(),
			errors.Join(account, rest)))
	}
	return effectOut{}
}

// Reconcile settles a removal whose INTENT has no RESULT: failed while the app is still live, for nothing of it is gone;
// else executed once the teardowns in the queue are done, which it runs unless rootd's start already did (appsUp).
func (appRemove) Reconcile(s *server, row pendingRow, p pendingP) reply {
	retry := func(why string) reply {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": why}
	}
	if s.fenced.Load() {
		return retry("the quota fence is up")
	}
	failed := func(why string) reply {
		return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, why)
	}
	_, err := s.boundApp(p)
	switch {
	case err == nil:
		return failed("rootd stopped before the app was retired: nothing of it is gone")
	case !errors.Is(err, accounts.ErrNoApp):
		return retry(err.Error())
	}
	if err := s.teardownQueued(); err != nil {
		return failed("the app is removed for good, but a step of its teardown failed: " + trunc(escaped(err.Error()), 900) + "; rootd's next start runs it again")
	}
	return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
}

// retireApps runs retire, the transaction that retires apps, once each one's egress is off (§2.1 Revocation, #750). When
// it fails, the egress of those that run goes back on.
func (s *server) retireApps(apps []accounts.App, retire func() error) error {
	for _, a := range apps {
		s.egressOff(a)
	}
	err := retire()
	if err == nil {
		return nil
	}
	for _, a := range apps {
		if a.State != "running" {
			continue
		}
		if oerr := s.egressOn(a); oerr != nil {
			log.Printf("%s stays, with no egress: %v", a.User(), oerr)
		}
	}
	return err
}

// dropApps is a retirement's part of rootd.db besides the apps' rows, in the same transaction, for the apps where, in
// which ?1 is arg: what they keep in CAS, the deployed and the previous context (#748) and the files their writes
// replaced (#28); the port tuples that let root and the admins reach their ingress (§6.1); and their triage rows that no
// task started yet (#755).
func dropApps(tx *sql.Tx, where string, arg any) error {
	for _, q := range []string{
		`DELETE FROM cas_refs WHERE EXISTS (SELECT 1 FROM apps WHERE ` + where + ` AND holder IN ('app:' || m, 'app:' || m || ':prev'))`,
		`DELETE FROM cas_refs WHERE EXISTS (SELECT 1 FROM apps WHERE ` + where + ` AND holder GLOB 'file:' || m || ':*')`,
		`DELETE FROM file_writes WHERE m IN (SELECT m FROM apps WHERE ` + where + `)`,
		`DELETE FROM set_elements WHERE set_name='port_allow' AND EXISTS (SELECT 1 FROM apps WHERE ` + where + ` AND element GLOB '* . ' || (45000 + m))`,
	} {
		if _, err := tx.Exec(q, arg); err != nil {
			return err
		}
	}
	return dropTriage(tx, `m IN (SELECT m FROM apps WHERE `+where+`)`, arg)
}

// teardown takes apps down, which a transaction retired and queued (accounts.RetireApp): each one's egress, once more,
// since rootd may have stopped before the revoke, and its serve entries, so no name on the tailnet leads to it; the
// port tuples that dropApps took from rootd.db; then agentbox-accounts.service, which ends their processes, deletes
// their users and ingress sockets and archives their stores (accounts.Reconcile), and takes a removed agent down, so
// it runs with no app too; and last their run dirs. Each step is idempotent. Once all went well the apps leave the
// queue; else rootd's next start runs all of it again (appsUp). The caller holds agentMu.
func (s *server) teardown(apps []accounts.App) (account, rest error) {
	var errs []error
	for _, a := range apps {
		s.egressOff(a)
		errs = append(errs, s.serveRemove(a.M))
	}
	if len(apps) > 0 {
		errs = append(errs, s.refillFW())
	}
	rest = errors.Join(errs...)
	if account = s.applyOS(); account != nil || rest != nil {
		return account, rest
	}
	for _, a := range apps {
		s.dropRunDirs(a)
		if _, err := s.db.Exec(`DELETE FROM app_teardown WHERE m=?`, a.M); err != nil {
			log.Printf("%s: its teardown is done, but stays queued: %v", a.User(), err)
		}
	}
	return nil, nil
}

// teardownQueued runs the teardowns that a failed step or rootd's stop left in the queue.
func (s *server) teardownQueued() error {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	apps, err := accounts.Teardowns(s.db)
	if err != nil || len(apps) == 0 {
		return err
	}
	return errors.Join(s.teardown(apps))
}

// appsList is apps.list on rootd-admin.sock (#752): every live app on the box, with its M and where the tailnet has it,
// which no agent may see (§4.1).
func (s *server) appsList() reply {
	apps, err := accounts.ListApps(s.reader())
	if err != nil {
		return reply{"ok": false, "error": "apps.list: " + err.Error()}
	}
	box, asked := "", false
	out := []map[string]any{}
	for _, a := range apps {
		if !a.Live() {
			continue
		}
		if a.Exposure != "none" && !asked { // one read of Tailscale, and only for a box that exposes an app
			box, _ = boxOf(s.readTailscale().status)
			asked = true
		}
		url := ""
		if box != "" {
			url = serveURL(a, box)
		}
		out = append(out, map[string]any{"owner": a.Owner, "name": a.Name, "m": a.M, "state": s.appState(a), "image": a.Image, "previous": a.Previous, "exposureURL": url})
	}
	return reply{"ok": true, "apps": out}
}

// namedApp is the live app that the {agent, app} args of admin op op name.
func (s *server) namedApp(op string, raw json.RawMessage) (a accounts.App, args map[string]any, rep reply) {
	o, _ := ops.Lookup("apps.stop") // apps.remove takes the same args
	args, aerr := o.ValidateArgs(raw)
	if aerr != nil {
		return a, nil, reply{"ok": false, "error": op + ": args " + aerr.Error()}
	}
	agent, err := accounts.Lookup(s.db, str(args, "agent"))
	if err == nil {
		a, err = accounts.LookupApp(s.db, agent.N, str(args, "app"))
	}
	switch {
	case errors.Is(err, accounts.ErrNotFound) || errors.Is(err, accounts.ErrNoApp):
		return a, nil, reply{"ok": false, "reason": "not_found", "error": op + ": no agent " + str(args, "agent") + " with an app " + str(args, "app")}
	case err != nil:
		return a, nil, reply{"ok": false, "error": op + ": " + err.Error()}
	}
	return a, args, nil
}

// appsStop is apps.stop{agent, app} on rootd-admin.sock (§5.3, #752): app.stop for a human, of any agent's app. It only
// takes capability away, so it doesn't wait for auditd: its INTENT and RESULT go through rootd.db's audit outbox, as
// task.stop's records do (§9), and it runs with auditd down.
func (s *server) appsStop(r request) reply {
	if s.tasks == nil {
		return fail("bad_request")
	}
	a, args, rep := s.namedApp(r.Op, r.Args)
	if rep == nil {
		rep = s.fenceDeny(r.Op) // the fence froze the app's user manager
	}
	if rep != nil {
		return rep
	}
	unlock := s.appLocks.lockWithin(appLockKey(a.Owner, a.Name), appWait)
	if unlock == nil {
		return reply{"ok": false, "reason": "busy", "error": r.Op + ": the app's build or another op on it runs: try again"}
	}
	defer unlock()
	a, err := accounts.AppByM(s.db, a.M) // as the op it waited for left it
	if err != nil {
		return reply{"ok": false, "error": r.Op + ": " + err.Error()}
	}
	o, _ := ops.Lookup(r.Op)
	id := ids.New(ids.Op)
	s.tasks.auditLater(map[string]any{"type": "INTENT", "opId": id, "name": r.Op, "origin": "admin", "args": ops.Classify(o.Args, args), "ts": s.clock().UnixMilli()})
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if err = s.appStop(a); err != nil {
		res["status"], res["detail"] = "failed", trunc(err.Error(), 1024)
	}
	s.tasks.auditLater(res)
	if err != nil {
		log.Printf("%s: %s: %v", r.Op, a.User(), err)
		return reply{"ok": false, "opId": id, "error": r.Op + ": " + err.Error()}
	}
	log.Printf("%s: %s's app %s (%s) is stopped (%s)", r.Op, a.Owner, a.Name, a.User(), id)
	return reply{"ok": true, "opId": id}
}

// appsRemove is apps.remove{agent, app} on rootd-admin.sock from user (#752): the human-started P of app.remove (§5.4),
// {ok, pending, h}, which an approver signs with agentbox approve, as an agent's own ask.
func (s *server) appsRemove(r request, user string) reply {
	a, _, rep := s.namedApp(r.Op, r.Args)
	if rep != nil {
		return rep
	}
	o, _ := ops.Lookup("app.remove")
	return s.humanP(o, user, a.Owner, map[string]any{"app": a.Name}, map[string]any{"app": a.Name, "appId": int64(a.M)}, nil)
}
