package rootd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/kernelfloor"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osfloor/units"
)

// The executors of os.unit.enable, os.unit.disable and os.rollback (ARCHITECTURE.md §3.3, §5.2, §5.3, #743). Each takes an
// os.pkg row's steps under the same lock (osexec.go), but plans and downloads nothing and writes no CAS object: os_lock's
// plan and pending.json's are the row's own id.

// unitRoot is the root whose unit dirs a unit request is judged in, the running generation's; a var for the tests.
var unitRoot = "/"

// osUnitOp is the executor of os.unit.enable and os.unit.disable.
type osUnitOp struct{ action string }

func (k osUnitOp) name() string { return "os.unit." + k.action }

// Bind binds the unit with the generation and the dpkg status its build starts from.
func (k osUnitOp) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		return b, nil
	}
	if why := s.osBusy(); why != "" {
		return b, denyBecause(floor(ops.Busy, "", k.name()), "floor.os_busy", why)
	}
	unit := str(args, "unit")
	if rep := k.check(s, unit); rep != nil {
		return b, rep
	}
	gen, _, err := booted()
	n, _ := gens.GenNum(gen)
	h, herr := s.dpkgHash()
	if err != nil || n < 1 || herr != nil {
		log.Printf("%s: the base: %q %v %v", k.name(), gen, err, herr)
		return b, deny(floor(ops.EffectFailed, "", k.name()), "floor.osplan_base")
	}
	b.bound = map[string]any{"unit": unit, "baseGen": int64(n), "baseDpkg": h}
	return b, nil
}

// check judges the action on unit in the running generation, before its P and again before its INTENT. The protected floor
// refuses it by the name as sent and by the unit that name is there, FLOOR_NEVER{protected_unit}. It is INVALID_ARGS at
// /unit for another unit's alias, for a template, for one the action changes nothing of, as it is enabled or disabled
// already, isn't there, is masked or has no [Install] section, and for a unit whose file lies outside the unit dirs, which
// a disable would unlink. What else the unit's file has systemctl change, the build finds in the clone (gens.Build).
func (k osUnitOp) check(s *server, unit string) reply {
	op := k.name()
	bad := func(why string) reply { return osBadArg(op, "/unit", unit+" is "+why) }
	failed := func(err error) reply {
		log.Printf("%s: %v", op, err)
		return denyBecause(floor(ops.EffectFailed, "", op), "floor.os_unit", trunc(err.Error(), 900))
	}
	name, refused, err := osfloor.CheckUnit(k.action, unit, unitRoot)
	if err != nil {
		return failed(err)
	}
	if refused {
		why := "the protected floor refuses to " + k.action + " " + unit
		if name != unit {
			why += ", an alias of " + name
		}
		log.Printf("%s: %s", op, why)
		return denyBecause(floor(ops.FloorNever, "protected_unit", op), "floor.protected_unit", why)
	}
	if name != unit {
		return bad("an alias of " + name + ": name that unit")
	}
	if inst, at := units.Instance(unit); at && inst == "" {
		return bad("a template: name an instance of it")
	}
	p, err := s.unitProps(unit, "UnitFileState") // systemd's word for what enables it
	if err != nil {
		return failed(err)
	}
	from := []string{"enabled"}
	if k.action == "enable" { // indirect: it has another name, or an Also= alone, which the build refuses
		from = []string{"disabled", "enabled-runtime", "indirect"}
	}
	st := cmp.Or(p["UnitFileState"], "not there")
	if fi, err := os.Lstat(filepath.Join(unitRoot, "etc/systemd/system", unit)); err == nil && fi.Mode()&fs.ModeSymlink != 0 && st != "masked" {
		return bad("a link in /etc/systemd/system: its file is outside the unit dirs")
	}
	if !slices.Contains(from, st) {
		return bad(st + ": nothing to " + k.action)
	}
	return nil
}

// osBadArg is op's INVALID_ARGS at pointer. A human reads why.
func osBadArg(op, pointer, why string) reply {
	return denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: op, By: "floor", Subject: ops.Subject{Pointer: pointer}, Expect: "valid"}), "floor.os_args", why)
}

// Recheck is an os.unit row's: check again, FLOOR_NEVER{protected_unit} also for a P an approver signed; room for one more
// boot dir, BUSY; then the base the row binds. A unit that no longer is as it was bound is a moved base too.
func (k osUnitOp) Recheck(s *server, id string, p pendingP, raw json.RawMessage) reply {
	var b gens.UnitBound
	if err := json.Unmarshal(raw, &b); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	return s.osRecheck(id, p, id, 0,
		func() (ops.Denial, string) {
			rep := k.check(s, b.Unit)
			d, _ := rep["denial"].(ops.Denial)
			if d.Code == ops.InvalidArgs.String() {
				d = staleBase(p.Name)
			}
			return d, str(rep, "detail")
		},
		func() (ops.Denial, string) {
			why, err := s.roomFor("the build", 0, b.BaseGen, 1) // the clone shares its base's files, and its dracut remakes no initrd
			return noRoom(p.Name, why, err)
		},
		func() (ops.Denial, string) { return staleBase(p.Name), s.osStale(b.BaseGen, b.BaseDpkg) })
}

// Effect builds the unit's change as gen-M, arms its trial and reboots the box into it (osEffect).
func (k osUnitOp) Effect(s *server, id string, p pendingP, raw json.RawMessage) effectOut {
	var b gens.UnitBound
	if err := json.Unmarshal(raw, &b); err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: err.Error(), err: err}
	}
	return s.osEffect(id, p, func(gen string) error {
		r, err := s.osBuild(id, gens.ApplyUnit{Gen: gen, Action: k.action, Unit: b.Unit}, raw)
		if err != nil {
			return err
		}
		return s.osReboot(id, p, gens.ApplyUnit{Mode: gens.ApplyArm, Gen: gen, Entry: r.Entry}, func() error { return staleErr(s.osStale(b.BaseGen, b.BaseDpkg)) })
	})
}

func (k osUnitOp) Reconcile(s *server, row pendingRow, p pendingP) reply {
	return s.osReconcile(row, p)
}

// osRollback is the executor of os.rollback: one boot of a kept generation, which health commits as it does a new one.
type osRollback struct{}

// rollbackBound is what a rollback binds: the generation it goes back to, with its kernel and boot entry, and the committed
// one it leaves.
type rollbackBound struct {
	Gen     int64  `json:"gen"`
	Kernel  string `json:"kernel"`
	Entry   string `json:"entry"`
	BaseGen int64  `json:"baseGen"`
}

// Bind binds a generation that retention keeps, but not the committed one, with its kernel and boot entry: any other is
// INVALID_ARGS at /gen (gens.Target). One whose kernel is below the release's floor, which would boot with every agent
// stopped, is FLOOR_NEVER{kernel_floor}, root's own too (#116).
func (osRollback) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const op = "os.rollback"
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		return b, nil
	}
	if why := s.osBusy(); why != "" {
		return b, denyBecause(floor(ops.Busy, "", op), "floor.os_busy", why)
	}
	n := num(args, "gen")
	gen := gens.Gen(int(n))
	k, why, err := s.box().target(gen)
	c0, cerr := committedEntry()
	base, _, ok := gens.ParseEntry(c0)
	m, _ := gens.GenNum(base)
	switch {
	case err != nil || cerr != nil || !ok:
		log.Printf("%s: %s: %v; the committed entry: %q %v", op, gen, err, c0, cerr)
		return b, deny(floor(ops.EffectFailed, "", op), "floor.os_generations")
	case why != "":
		return b, osBadArg(op, "/gen", why)
	}
	if d, why := s.belowFloor(op, gen, k); why != "" {
		log.Printf("%s: %s", op, why)
		return b, denyBecause(d, "floor.kernel_floor", why)
	}
	b.bound = map[string]any{"gen": n, "kernel": k, "entry": gens.Entry(gen, k), "baseGen": int64(m)}
	return b, nil
}

// belowFloor is op's denial of a rollback to gen, whose kernel k is below the release's floor, with why, "" if it isn't.
func (s *server) belowFloor(op, gen, k string) (ops.Denial, string) {
	why := kernelfloor.Below(k, s.kernelMin())
	if why != "" {
		why = gen + ": " + why
	}
	return floor(ops.FloorNever, "kernel_floor", op), why
}

// stale says how the box differs from what b binds, "" if it doesn't: the committed generation runs and is the one b leaves,
// and retention still keeps b's, with the same kernel.
func (b rollbackBound) stale(s *server) string {
	if why := s.osStale(b.BaseGen, ""); why != "" {
		return why
	}
	gen := gens.Gen(int(b.Gen))
	k, why, err := s.box().target(gen)
	switch {
	case err != nil:
		return gen + ": " + err.Error()
	case why == "" && gens.Entry(gen, k) != b.Entry:
		return fmt.Sprintf("%s boots %s, and the P binds %s", gen, gens.Entry(gen, k), b.Entry)
	}
	return why
}

// Recheck is an os.rollback row's: it builds nothing, so the base can refuse it, and the floor, also for a P an approver
// signed before the release that raised it.
func (osRollback) Recheck(s *server, id string, p pendingP, raw json.RawMessage) reply {
	var b rollbackBound
	if err := json.Unmarshal(raw, &b); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	return s.osRecheck(id, p, id, int(b.Gen), func() (ops.Denial, string) { return staleBase(p.Name), b.stale(s) },
		func() (ops.Denial, string) { return s.belowFloor(p.Name, gens.Gen(int(b.Gen)), b.Kernel) })
}

// Effect arms the generation's trial and reboots the box into it (osEffect). It takes no snapshot of a service's state, and
// its arm deletes those of earlier trials, so nothing restores a service's state after a rollback (gens.Arm).
func (osRollback) Effect(s *server, id string, p pendingP, raw json.RawMessage) effectOut {
	var b rollbackBound
	if err := json.Unmarshal(raw, &b); err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: err.Error(), err: err}
	}
	return s.osEffect(id, p, func(gen string) error {
		if err := s.moveOS(id, "built"); err != nil { // there is nothing to build
			return err
		}
		return s.osReboot(id, p, gens.ApplyUnit{Mode: gens.ApplyRollback, Gen: gen, Entry: b.Entry}, func() error { return staleErr(b.stale(s)) })
	})
}

func (osRollback) Reconcile(s *server, row pendingRow, p pendingP) reply {
	return s.osReconcile(row, p)
}
