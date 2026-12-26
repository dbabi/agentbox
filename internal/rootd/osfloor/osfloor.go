// Package osfloor is the protected floor of OS changes (ARCHITECTURE.md §3.3, §5.3, #126): Check applies it to a closure
// before any P, CheckUnit to one unit action, and units.Same, in the build, to the generation a closure leaves. It holds
// whether or not a human signed. InDelta says which rule of the signed update delta allows each entry of a closure.
package osfloor

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor/units"
	"agentbox/internal/rootd/osplan"
)

// Kind is the op a closure is for.
type Kind string

const (
	Pkg       Kind = "os.pkg"    // os.pkg.install and os.pkg.remove
	Workbench Kind = "workbench" // workbench.add_package (#758)
	Update    Kind = "os.update" // whose caller also needs a delta rule for each protected entry (InDelta, #744)
	// PkgTest is an os.pkg that root makes (#740) or a human plans (#742) on a test box with AGENTBOX_TEST_OS_PROTECTED=1:
	// it may change the packages of ops.ProtectedPackages, as the A/B pipeline's gates do. Every other rule holds.
	PkgTest Kind = "os.pkg.test"
)

// Refusal is one entry of a closure the floor refuses, and why.
type Refusal struct {
	Entry osplan.Entry
	Why   string
}

func (r Refusal) String() string {
	vers := strings.Trim(r.Entry.Old+" -> "+r.Entry.Version, " ->") // of an upgrade both, else the one there is
	return strings.TrimSpace(r.Entry.Op+" "+r.Entry.Package+" "+vers) + ": " + r.Why
}

// Refusals are the entries of a closure the floor refuses, for the denial's DENY record and a human's reply. An agent
// sees none of them (§5.6 leak rule 2).
type Refusals []Refusal

// Text is the refusals in at most n bytes: each whole, and then how many more there are.
func (rs Refusals) Text(n int) string {
	s := ""
	for i, r := range rs {
		more := fmt.Sprintf("; and %d more", len(rs)-i)
		if room := n - len(s) - len("; "+r.String()); room < 0 || i < len(rs)-1 && room < len(more) {
			return strings.TrimPrefix(s+more, "; ")
		}
		s += "; " + r.String()
	}
	return strings.TrimPrefix(s, "; ")
}

// Older reports whether version a sorts before b, as dpkg says; a var, so tests can run off Linux.
var Older = func(a, b string) (bool, error) {
	err := exec.Command("dpkg", "--compare-versions", a, "lt", b).Run()
	var x *exec.ExitError
	if errors.As(err, &x) && x.ExitCode() == 1 {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("osfloor: dpkg --compare-versions %s lt %s: %v", a, b, err)
	}
	return true, nil
}

// Check is the floor on closure p, of kind, on base (§3.3): the entries it refuses. An Inst must come from a release
// origin that carries its package, or from one of tests, a test box's own, and may be no unsigned kernel, no kdump-tools
// and no downgrade. A Remv may take no Essential or Protected package and none of ops.ProtectedPackages, but a kernel
// older than the two newest in an os.update (OldKernels); a Purg is always refused. An os.pkg or workbench closure may
// not change a package of ops.ProtectedPackages at all.
//
// It fails if it can't tell: a closure of another base, an entry whose old version is not the base's, an Inst with no
// suite, key or .deb hash, or a dpkg call that fails. The caller then refuses with EFFECT_FAILED.
func Check(kind Kind, p *osplan.Plan, base *Base, tests ...osplan.Source) (Refusals, error) {
	if kind != Pkg && kind != Workbench && kind != Update && kind != PkgTest {
		return nil, fmt.Errorf("osfloor: no kind %q", kind)
	}
	if p.BaseDpkg != base.Dpkg {
		return nil, fmt.Errorf("osfloor: the closure is for dpkg status %.12s, not the base's %.12s", p.BaseDpkg, base.Dpkg)
	}
	hashed := map[string]bool{}
	for _, d := range p.Debs {
		hashed[d.File] = d.Hash != ""
	}
	var rs Refusals
	for _, e := range p.Entries {
		old, was := base.Instance(e.Package, e.Arch)
		why := ""
		switch {
		case old.Version != e.Old || e.Op != "Inst" && (!was || old.Arch != e.Arch):
			return nil, fmt.Errorf("osfloor: %s %s:%s [%s]: the base has %q", e.Op, e.Package, e.Arch, e.Old, old.Version)
		case e.Op == "Purg":
			why = "no OS change purges a package"
		case e.Op == "Remv":
			why = removal(kind, e.Package, old, base)
		case e.Op != "Inst":
			return nil, fmt.Errorf("osfloor: an entry %q of %s", e.Op, e.Package)
		case e.Suite == "" || e.Key == "" || !hashed[gens.DebFile(gens.Action{Package: e.Package, Version: e.Version, Arch: e.Arch})]:
			return nil, fmt.Errorf("osfloor: Inst %s %s has no origin or no bound .deb hash", e.Package, e.Version)
		case !carries(e, tests):
			why = "no origin of this release gives it: " + e.Suite + " " + e.Key
		default:
			var err error
			if why, err = install(kind, e.Package, e.Version, e.Old); err != nil {
				return nil, err
			}
		}
		if why != "" {
			rs = append(rs, Refusal{e, why})
		}
	}
	return rs, nil
}

// Request is the floor on the packages an os.pkg request of kind itself names, before a plan unit runs: what Check would
// refuse of each. apt plans no removal of an Essential package and no downgrade, and finds no way to remove some packages that
// others need, such as rust-coreutils, so no closure would show those to Check.
func Request(kind Kind, remove bool, pkgs []string, base *Base) (Refusals, error) {
	var rs Refusals
	for _, p := range pkgs {
		name, ver, _ := strings.Cut(p, "=")
		old, _ := base.Instance(name, "")
		e := osplan.Entry{Op: "Remv", Package: name, Arch: old.Arch, Old: old.Version}
		why := ""
		if remove {
			why = removal(kind, name, old, base)
		} else {
			var err error
			e.Op, e.Version = "Inst", ver
			if why, err = install(kind, name, ver, old.Version); err != nil {
				return nil, err
			}
		}
		if why != "" {
			rs = append(rs, Refusal{e, why})
		}
	}
	return rs, nil
}

// install is why no closure of kind may install version ver of name over old, the base's, or "". An empty ver or old is
// no downgrade.
func install(kind Kind, name, ver, old string) (string, error) {
	switch {
	case strings.HasPrefix(name, "linux-image-unsigned-"):
		return "an unsigned kernel, which shim refuses under Secure Boot", nil
	case name == "kdump-tools":
		return "it reserves memory for a crash kernel that can't unlock the disk", nil
	case kind != Update && listed(kind, name):
		return "a protected package", nil
	case ver == "" || old == "":
		return "", nil
	}
	if down, err := Older(ver, old); err != nil || !down {
		return "", err
	}
	return "a downgrade", nil
}

// listed reports whether ops.ProtectedPackages keeps name from a closure of kind.
func listed(kind Kind, name string) bool {
	return kind != PkgTest && ops.Listed(ops.ProtectedPackages, name)
}

// removal is why no closure of kind may remove name, which is p in base, or "".
func removal(kind Kind, name string, p Package, base *Base) string {
	switch {
	case p.Essential:
		return "an Essential package"
	case p.Protected:
		return "a package its base marks Protected"
	case !listed(kind, name), kind == Update && slices.Contains(OldKernels(base), name):
		return ""
	}
	return "a protected package"
}

// carries reports whether a release origin, or one of tests, gives e's package under e's suite and key.
func carries(e osplan.Entry, tests []osplan.Source) bool {
	return slices.ContainsFunc(ops.Origins, func(o ops.Origin) bool {
		return o.Suite == e.Suite && o.Key == e.Key && (o.Only == nil || slices.Contains(o.Only, e.Package))
	}) || slices.ContainsFunc(tests, func(s osplan.Source) bool {
		return s.Test && s.Suite == e.Suite && s.Key == e.Key && (s.Only == nil || slices.Contains(s.Only, e.Package))
	})
}

// Actions are what an op may do to a unit.
var Actions = []string{"enable", "disable", "mask", "unmask"}

// CheckUnit is the floor on action on the unit name unit (§5.3), in the generation at root: every action on one of
// ops.ProtectedUnits is refused, and so is an enable or an unmask of one of ops.MaskedUnits. It returns the unit's own
// name, once root's aliases are followed (sshd.service is ssh.service), and whether the floor refuses the action. It
// fails for any name but a whole one, since systemctl also takes ssh, or a path to its file, for ssh.service.
func CheckUnit(action, unit, root string) (name string, refused bool, err error) {
	if !slices.Contains(Actions, action) || !ops.KindUnit.Valid(unit) {
		return "", false, fmt.Errorf("osfloor: no unit action %q %q", action, unit)
	}
	t, err := units.Open(root, units.SystemDirs)
	if err != nil {
		return "", false, err
	}
	if name, _, err = t.Find(unit); err != nil {
		return "", false, err
	}
	in := func(list []string) bool { return ops.Listed(list, unit) || ops.Listed(list, name) }
	return name, in(ops.ProtectedUnits) || (action == "enable" || action == "unmask") && in(ops.MaskedUnits), nil
}
