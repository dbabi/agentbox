package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"slices"
	"strconv"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

// The human and root paths to an OS change on rootd-admin.sock (ARCHITECTURE.md §3.3, #740): os.plan, os.status, health's
// report of a trial, and the osbuild-apply@ units that rootd starts with no row: a trial's commit, what a boot left to
// settle, and a stale grub.cfg. rootd writes nothing under /bootpart itself: its sandbox keeps it read-only.

// osPlan is os.plan{target, args, now?, noReboot?, reinstall?}: target is one of ops.OSPlanTargets, and its binder, CAS
// admission and protected floor judge the request as they judge an agent's. The answer is a human-started P, which an
// approver signs on the laptop, with nothing built and no lock taken. From uid 0 with now it is osNow's instead. A target
// with no executor yet is FLOOR_NEVER{never_available}. A refusal's error has the whole reason: only an agent's hides it.
func (s *server) osPlan(r request, p peer) reply {
	bad := func(format string, a ...any) reply {
		return reply{"ok": false, "reason": "bad_request", "error": fmt.Sprintf(format, a...)}
	}
	o, _ := ops.Lookup(r.Target)
	if !slices.Contains(ops.OSPlanTargets, r.Target) {
		return bad("target is one of %v", ops.OSPlanTargets)
	}
	args, aerr := o.ValidateArgs(r.Args)
	switch {
	case aerr != nil:
		return bad("%s's args: %v", o.Name, aerr)
	case r.Now && p.uid != 0:
		return bad("only root changes the OS at once: without now, the change waits for an approver's signature")
	case r.NoReboot && !r.Now:
		return bad("noReboot goes with root's now")
	case r.Reinstall && o.Name != "os.pkg.install":
		return bad("reinstall goes with os.pkg.install")
	}
	ex := s.executor(o.Name)
	if ex == nil {
		return s.planRefused("", denyBecause(floor(ops.FloorNever, "never_available", o.Name), "floor.never", "this release has no executor for "+o.Name))
	}
	name := "root"
	if !r.Now {
		u, err := user.LookupId(strconv.Itoa(int(p.uid)))
		if err != nil {
			return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the P can't name its human", p.uid)}
		}
		name = u.Username
	}
	c := &bindCtx{id: s.pendingID(), reinstall: r.Reinstall, protected: s.cfg.OSProtected}
	defer func() { c.ticket.Close() }()
	b, rep := ex.Bind(s, c, args)
	if rep != nil {
		return s.planRefused("", rep)
	}
	if r.Now {
		return s.osNow(o, ex, c, b, osRun{human: "root", noReboot: r.NoReboot})
	}
	return s.humanPRow(c.id, c.ticket, o, name, "", b.args, b.bound, nil, 0)
}

// planRefused is a human's answer when the binder refuses their closure, for agent's workbench or, with "", the OS: the
// denial and its whole reason.
func (s *server) planRefused(agent string, rep reply) reply {
	d, why := s.humanRefused(agent, rep)
	if d.Code == ops.Busy.String() {
		return reply{"ok": false, "denial": d, "reason": "busy", "error": "busy: " + why}
	}
	return reply{"ok": false, "denial": d, "error": d.Code + ": " + why}
}

// osRun is how osNow runs a change of the OS that no approver signs: root's, or the nightly's under the update policy.
type osRun struct {
	human    string          // its chain: root, or the approver who signed the policy
	noReboot bool            // root's: the reboot into the trial is left to root
	by       runner          // the nightly's: the policy's signer, and the P that set it
	night    *nightRun       // the nightly's hours
	ended    func(effectOut) // runs once the effect has ended and the row with it
}

// osNow runs a change of the OS at once. Root can change the box anyway, so it needs no signature, and an ALERT and one ntfy
// alert say that it had none; the nightly's row names the update policy instead (#744). Every other step is an approved
// row's: a run row with the chain human:<human>, the executor's re-check, the INTENT, whose ACK this answers at with
// {ok, op, gen}, and then the effect, whose end is the row's.
func (s *server) osNow(o ops.Op, ex executor, c *bindCtx, b binding, run osRun) reply {
	id := c.id
	if !s.reqs.TryRLock() { // the effect outlives this request, and a stop of rootd waits for it as for an approved row's (executeLater)
		return reply{"ok": false, "error": "rootd is stopping: nothing started"}
	}
	s.inflight.Store(id, true) // from before the row exists, so no sweep inspects it while this runs it (#528)
	end := func() { s.inflight.Delete(id); s.reqs.RUnlock() }
	p, raw, gen, rep := s.osStart(o, ex, c, b, run)
	if rep != nil {
		end()
		return rep
	}
	go func() {
		defer end()
		out := ex.Effect(s, id, p, raw)
		if out.unknown { // rootd stops, or the trial waits for root's reboot
			return
		}
		s.ended(id, p, out)
		if run.ended != nil {
			run.ended(out)
		}
	}()
	return reply{"ok": true, "op": id, "gen": int64(gen)}
}

// osStart is osNow up to the INTENT's ACK: the row, its re-check, which takes the OS lock and gen's number, the INTENT and
// root's alerts. A reply ends it: the row is refused, or left executing for recovery when the ACK is lost, and nothing ran.
func (s *server) osStart(o ops.Op, ex executor, c *bindCtx, b binding, run osRun) (p pendingP, raw json.RawMessage, gen int, rep reply) {
	id := c.id
	st, _, err := s.humanRow(id, "run", "executing", run.by, c.ticket, o, run.human, "", b.args, b.bound, nil, 0)
	if err != nil {
		return p, nil, 0, reply{"ok": false, "error": "nothing started: " + err.Error()}
	}
	raw = json.RawMessage(st.bound)
	if p, err = loadP(st.op, st.h, sql.NullString{String: st.plaintext, Valid: true}, true); err != nil { // buildP made it: a rootd bug
		return p, nil, 0, s.refusal(id, floor(ops.EffectFailed, "", o.Name), "the stored P does not hold: "+err.Error())
	}
	p.noReboot, p.night = run.noReboot, run.night
	if rep := ex.Recheck(s, id, p, raw); rep != nil {
		if rep["reason"] == ops.Busy.String() {
			rep["reason"], rep["error"] = "busy", "busy: "+str(rep, "error")
		}
		return p, nil, 0, rep
	}
	l, err := readOSLock(s.db)
	if err == nil {
		intent := map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "admin", "args": p.P.Args, "h": st.h, "bound": raw,
			"agent": "", "task": "", "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}
		if run.night != nil {
			intent["signer"], intent["policyId"] = run.by.signer, run.by.policyID
		}
		err = s.audit(intent)
	}
	if err != nil {
		return p, nil, 0, s.intentLost(id, o.Name, err)
	}
	if run.night != nil {
		return p, raw, l.gen, nil
	}
	go s.audit(map[string]any{"type": "ALERT", "reason": "os_root_apply", "op": id})
	does := "builds"
	if o.Name == "os.rollback" {
		does = "goes back to"
	}
	s.alertOS(fmt.Sprintf("root changes the OS with no approver's signature: %s %s %s %s", o.Name, id, does, gens.Gen(l.gen)))
	return p, raw, l.gen, nil
}

// alertOS logs msg as an ALERT and queues one ntfy alert of it.
func (s *server) alertOS(msg string) { s.alertTitled("agentbox: os apply", msg) }

func (s *server) alertTitled(title, msg string) {
	log.Printf("ALERT %s", msg)
	if s.cfg.Alert == nil {
		return
	}
	if err := s.cfg.Alert(title, msg); err != nil {
		log.Printf("alert not queued: %v", err)
	}
}

// osState is os.status: the generations as os.generations lists them, what holds the OS, how far behind the kernel is
// (#116), the update policy, with why it is off, and what the last maint.run did (lastMaint).
func (s *server) osState() reply {
	rows, err := s.generations()
	l, lerr := readOSLock(s.reader())
	last, merr := s.lastMaint()
	if err := errors.Join(err, lerr, merr); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	rep := reply{"ok": true, "generations": rows, "osLock": nil, "updatePolicy": "delta", "lastMaint": last, "kernelLag": s.kernelLag()}
	if _, err := s.updatePolicy(); err != nil {
		rep["updatePolicy"], rep["updatePolicyWhy"] = "off", err.Error()
	}
	if l.op != "" {
		rep["osLock"] = map[string]any{"op": l.op, "name": opName(s.reader(), l.op), "gen": int64(l.gen), "state": l.state, "time": l.at}
	}
	return rep
}

// opName is the op of row id, "" when it can't be read.
func opName(q rowQuerier, id string) (name string) {
	q.QueryRow(`SELECT coalesce(json_extract(op, '$.name'), '') FROM pending WHERE id = ?`, id).Scan(&name)
	return name
}

// applyNow runs u, an osbuild-apply@ unit of the running release, and waits for it.
func (s *server) applyNow(u gens.ApplyUnit) error {
	exe, err := os.Executable()
	if s.osp != nil {
		exe, err = s.osp.exe, nil
	}
	if err != nil {
		return err
	}
	u.Exe = exe
	return s.box().apply(u)
}

// osUnits is the leave to start an osbuild-apply@ unit that no row's own build starts: a commit, a settle, a fixgrub, or
// the disarm of a row that is reconciled. One of them runs at a time, and none while a build or an earlier rootd's unit
// holds gens' flock. An error says what works on the box now.
func (s *server) osUnits() (release func(), err error) {
	if s.stopping.Load() {
		return nil, errOSLeft
	}
	if !s.osUnit.TryLock() {
		return nil, gens.ErrLocked
	}
	unlock, err := s.box().flock(false)
	if err != nil {
		s.osUnit.Unlock()
		return nil, err
	}
	unlock() // the unit takes it itself
	return s.osUnit.Unlock, nil
}

// osHealthy is os.healthy{gen} from uid 0: agentbox os health found the trial gen, which this boot runs, healthy. rootd
// starts the unit that commits it, once: while one runs, a later run's report changes nothing.
func (s *server) osHealthy(r request, p peer) reply {
	if _, ok := gens.GenNum(r.Gen); p.uid != 0 || !ok {
		return fail("bad_request")
	}
	b := s.box()
	t, err := b.pending()
	bid, ierr := b.bootID()
	gen, k, gerr := booted()
	if err := errors.Join(err, ierr, gerr); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	if t == nil || t.Gen != r.Gen || t.Entry != gens.Entry(gen, k) || t.BootID == bid {
		return reply{"ok": false, "error": r.Gen + " is not the trial that this boot runs: nothing to commit"}
	}
	go s.commitOS(r.Gen)
	return reply{"ok": true}
}

// commitOS commits the healthy trial gen in osbuild-apply@ --commit, and settles its row. The unit's journal says why one
// failed: a trial that is not committed yet stays one, for health to report again until the boot deadline falls back.
func (s *server) commitOS(gen string) {
	release, err := s.osUnits()
	if err != nil {
		log.Printf("os.healthy: %s: %v: the next health run reports it again", gen, err)
		return
	}
	log.Printf("%s is healthy: osbuild-apply@ commits it", gen)
	err = s.applyNow(gens.ApplyUnit{Mode: gens.ApplyCommit, Gen: gen})
	release()
	if err != nil {
		log.Printf("the commit of %s: %v", gen, err)
	}
	s.settleOS() // also then: a unit whose prune failed committed first
}

// tendOS starts the osbuild-apply@ unit that the state on disk calls for (§3.3 step 8), and waits for it: --settle when
// the box fell back from a trial, when grubenv's saved_entry is not the committed entry, or when an earlier boot's commit
// wrote a new boot loader (#742), and --fixgrub when grub.cfg names a file that is gone. A running trial is left to its
// commit or the boot deadline. With no trial to end, so is a boot of any generation but the committed one. The caller holds
// osUnits' leave.
func (s *server) tendOS() error {
	b := s.box()
	t, err := b.pending()
	bid, ierr := b.bootID()
	bg, bk, gerr := booted()
	c, cerr := committedEntry()
	if err := errors.Join(err, ierr, gerr, cerr); err != nil {
		return err
	}
	e, settle, why := gens.Entry(bg, bk), "", ""
	switch {
	case t != nil && t.Entry == e:
		return nil
	case t != nil && t.BootID != bid:
		settle, why = t.Gen, "the box fell back from "+t.Entry
	case c == e:
		saved, err := b.saved()
		if err != nil {
			return err
		}
		waits, err := b.loader()
		if err != nil {
			return err
		}
		if waits {
			settle, why = bg, "this boot says whether the new boot loader works"
		}
		if saved != c {
			settle, why = bg, fmt.Sprintf("grubenv's saved_entry is %q, not the committed %q", escaped(saved), c)
		}
	}
	if settle != "" {
		if err := s.tend(gens.ApplySettle, settle, why); err != nil {
			return err
		}
	}
	if c != e {
		return nil
	}
	if why, err = b.stale(); err != nil || why == "" {
		return err
	}
	return s.tend(gens.ApplyFixGrub, bg, why)
}

// tend runs one of tendOS's units. The first failure alerts, and so does the next one after a success: the box may boot
// something other than the committed generation until a human looks.
func (s *server) tend(mode, gen, why string) error {
	log.Printf("os: %s: osbuild-apply@%s --%s", why, gen, mode)
	err := s.applyNow(gens.ApplyUnit{Mode: mode, Gen: gen})
	switch {
	case err == nil:
		s.tendFailed = false
	case !s.stopping.Load() && !s.tendFailed: // a stop of rootd ends its systemd-run, not the unit
		s.tendFailed = true
		s.alertOS("the boot state could not be repaired (" + mode + " of " + gen + "): journalctl -u " + gens.UnitName(gen) + " says why")
	}
	return err
}
