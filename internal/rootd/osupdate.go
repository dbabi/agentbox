package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

// The planner and the executor of os.update (ARCHITECTURE.md §3.3 Updates, #744). apt says what to change, for one of two
// requests: upgrade, which removes nothing, and full, its dist-upgrade. A human's update is the full one, and an approver
// signs it on the CLI. The nightly plans both, and runs the first by itself under the update policy (nightly.go).

// updateBase is what an os.update is planned on: the current lists snapshot, at dir, and the packages of generation gen,
// which runs.
type updateBase struct {
	snap   *osplan.Snapshot
	x      *osplan.Index
	dir    string
	gen    int64
	status []byte
	inst   map[string]string
	pkgs   *osfloor.Base
	tests  []osplan.Source // the snapshot's sources: a test box's own origins give their packages
}

func (s *server) readUpdateBase() (b updateBase, rep reply) {
	p := s.osp
	if p == nil {
		return b, deny(floor(ops.EffectFailed, "", "os.update"), "floor.osplan_none")
	}
	var ok bool
	if b.snap, b.x, b.dir, ok = p.current(); !ok {
		p.kick()
		return b, denyBecause(floor(ops.Busy, "", "os.update"), "floor.lists_stale", "no apt lists snapshot, or one over 7 days old: a refresh started")
	}
	gen, _, err := booted()
	n, _ := gens.GenNum(gen)
	if err == nil && n < 1 {
		err = fmt.Errorf("the box runs generation %q", gen)
	}
	b.gen = int64(n)
	if err == nil {
		b.status, err = os.ReadFile(p.status)
	}
	if err == nil {
		b.inst, err = gens.Installed(b.status)
	}
	if err == nil {
		b.pkgs, err = osfloor.ParseStatus(b.status)
	}
	if err == nil {
		b.tests, err = p.sources(filepath.Join(b.dir, "etc"))
	}
	if err != nil {
		return b, denyBecause(floor(ops.EffectFailed, "", "os.update"), "floor.osplan_base", "the base: "+trunc(err.Error(), 900))
	}
	return b, nil
}

// updatePlan is one of os.update's requests, planned. With no entries there is nothing to change.
type updatePlan struct {
	osplan.Plan
	rules []osfloor.Rule   // the rule of the signed delta that covers each entry
	no    osfloor.Refusals // the entries that the floor refuses, signed or not
	bound map[string]any   // P's bound inputs
	more  int              // the changes that P has no room for: they wait for the next update
}

// restOfP is the room that P's other fields take beside its bound inputs, with some to spare.
const restOfP = 4 << 10

// planUpdate plans os.update's request mode, osplan.ModeUpgrade or osplan.ModeFull, on b (§3.3 Updates): apt says what it
// would change, and that exact list, with the removal of the old kernels, is planned again as the closure. Over what P
// holds, 1024 entries or 512 KiB, it is the longest start of the list that fits, and osplan.UpdateWords has what matters
// most there. The floor judges every entry, and also refuses a protected package's change that no rule of the delta covers.
func (s *server) planUpdate(b updateBase, mode string) (*updatePlan, error) {
	words, err := s.osp.upgrades(b, mode)
	if err != nil || len(words) == 0 {
		return &updatePlan{}, err
	}
	fits, over := 0, min(len(words), ops.MaxBoundItems)+1
	var u *updatePlan
	for try := over - 1; over-fits > 1; try = (fits + over) / 2 { // the whole list first
		t, err := s.planWords(b, words[:try])
		switch {
		case err != nil:
			return nil, err
		case t == nil:
			over = try
		default:
			u, fits = t, try
		}
	}
	if u == nil {
		return nil, fmt.Errorf("the change of %s alone is over what an approval holds", words[0])
	}
	if len(u.Entries) == 0 {
		return u, nil
	}
	if u.more = len(words) - fits; u.more > 0 {
		log.Printf("os.update: %s: %d of %d changes fit, and the rest waits for the next update", mode, fits, len(words))
	}
	if u.no, err = osfloor.Check(osfloor.Update, &u.Plan, b.pkgs, b.tests...); err != nil {
		return nil, err
	}
	u.rules = osfloor.InDelta(&u.Plan, b.pkgs, b.x)
	for i, e := range u.Entries {
		refused := slices.ContainsFunc(u.no, func(r osfloor.Refusal) bool { return r.Entry == e })
		if u.rules[i] == osfloor.NoRule && !refused && ops.Listed(ops.ProtectedPackages, e.Package) {
			u.no = append(u.no, osfloor.Refusal{Entry: e, Why: "a protected package, and no rule of the update delta covers this change"})
		}
	}
	u.bound["inDelta"] = !slices.Contains(u.rules, osfloor.NoRule)
	return u, nil
}

// upgrades is what apt would change for mode on b, as the words of a plan unit (osplan.UpdateWords).
func (p *osPlanner) upgrades(b updateBase, mode string) ([]string, error) {
	if err := os.MkdirAll(p.work, 0o700); err != nil {
		return nil, err
	}
	w, err := os.MkdirTemp(p.work, mode+"-")
	if err != nil {
		return nil, err
	}
	defer removeWork("os plan", w)
	if err := p.writeBase(w, b.status, true); err != nil {
		return nil, err
	}
	acts, err := osplan.Upgrades(p.run, osplan.Unit{Mode: mode, ID: unitID(mode), Work: w, Etc: filepath.Join(b.dir, "etc"),
		Lists: filepath.Join(b.dir, "lists"), Exe: p.exe, Arch: p.arch})
	return osplan.UpdateWords(acts, osfloor.OldKernels(b.pkgs), b.x), err
}

// planWords is the closure of words on b, or nil if P can't hold it.
func (s *server) planWords(b updateBase, words []string) (*updatePlan, error) {
	es, debs, acts, err := s.osp.plan(words, planIn{kind: osfloor.Update, status: b.status, x: b.x, dir: b.dir}, b.inst)
	if errors.Is(err, errNothing) {
		return &updatePlan{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(es) > ops.MaxBoundItems {
		return nil, nil
	}
	u := &updatePlan{Plan: osplan.Plan{Kind: osplan.KindHost, BaseGen: b.gen, BaseDpkg: gens.Hash(b.status), Entries: es, Debs: debs,
		Lists: b.snap.Lists(), Snapshot: b.snap.ID}}
	if u.EndState, err = gens.EndState(b.inst, acts, s.osp.arch); err != nil {
		return nil, err
	}
	if u.bound, err = u.Bound(); err != nil {
		return nil, err
	}
	u.bound["inDelta"] = false
	j, err := json.Marshal(u.bound)
	if err != nil || len(j) > approval.MaxP-restOfP {
		return nil, err
	}
	return u, nil
}

// osUpdate is os.update's executor: it binds the full request, for an approver to sign or, from root's os.plan with now, to
// run at once. The rest is any package closure's (osPkg); the nightly's row also re-checks the update policy.
type osUpdate struct{ osPkg }

func (k osUpdate) Recheck(s *server, id string, p pendingP, raw json.RawMessage) reply {
	if p.night != nil {
		var ed *effectDenial
		if errors.As(s.nightPolicy(p), &ed) {
			return s.refusal(id, ed.d, ed.detail)
		}
	}
	return k.osPkg.Recheck(s, id, p, raw)
}

func (k osUpdate) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	b := binding{args: maps.Clone(args)}
	if why := s.osBusy(); why != "" {
		return b, denyBecause(floor(ops.Busy, "", k.name), "floor.os_busy", why)
	}
	base, rep := s.readUpdateBase()
	if rep != nil {
		return b, rep
	}
	t, rep := s.admitCAS(c, k.name, cas.Debs, 0)
	if rep != nil {
		return b, rep
	}
	select {
	case s.osp.slots <- struct{}{}:
		defer func() { <-s.osp.slots }()
	default:
		return b, denyBecause(floor(ops.Busy, "", k.name), "floor.plan_units", "two plan units run")
	}
	u, err := s.planUpdate(base, osplan.ModeFull)
	switch {
	case err != nil:
		log.Printf("%s: plan: %v", k.name, err)
		return b, denyBecause(floor(ops.EffectFailed, "", k.name), "floor.osplan", trunc(err.Error(), 900))
	case len(u.Entries) == 0:
		return b, denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: k.name, By: "floor"}), "floor.os_nothing", "nothing to update")
	case len(u.no) > 0:
		return b, refusedClosure(k.name, u.no, nil)
	}
	if err := t.Add(u.Bytes()); err != nil {
		return b, casRefusal(k.name, err)
	}
	b.bound = u.bound
	return b, nil
}
