package gens

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/osfloor/units"
)

// UnitBound is what a row that enables or disables a unit binds (#743): the unit, and the generation and dpkg status its
// build starts from.
type UnitBound struct {
	Unit     string `json:"unit"`
	BaseGen  int64  `json:"baseGen"`
	BaseDpkg string `json:"baseDpkg"`
}

// Job is the build of gen that enables or disables the unit, as action says.
func (b UnitBound) Job(gen, action string) Job {
	return Job{Gen: gen, BaseGen: Gen(int(b.BaseGen)), BaseDpkg: b.BaseDpkg, Action: action, Unit: b.Unit}
}

// changeUnit enables or disables unit in the generation at root. systemctl changes its links there as it would on a host,
// so it also follows the unit file's [Install] section: Also= names other units, Alias= may take another unit's name, and
// WantedBy= may name a protected unit. A change of any link but the unit's own fails the build. Its SysV script's links
// stay: systemd doesn't read them for a unit that has a file.
func changeUnit(root, action, unit string) error {
	logf("systemctl %s %s", action, unit)
	t, err := units.Open(root, units.SystemDirs)
	if err != nil {
		return err
	}
	was := map[string]string{} // each name in the unit dirs before the change, and the unit it was
	for _, d := range t.Dirs {
		es, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			return err
		}
		for _, e := range es {
			if was[e.Name()], _, err = t.Find(e.Name()); err != nil {
				return err
			}
		}
	}
	dir := filepath.Join(root, "etc/systemd/system") // systemctl writes no other unit dir
	before, err := linksIn(dir)
	if err != nil {
		return err
	}
	if _, err := run("env", "SYSTEMCTL_SKIP_SYSV=1", "systemctl", "--root="+root, action, "--", unit); err != nil {
		return err
	}
	changed, err := linksIn(dir)
	if err != nil {
		return err
	}
	for p, to := range before {
		if changed[p] == to {
			delete(changed, p)
		} else {
			changed[p] = to
		}
	}
	if len(changed) == 0 {
		return fmt.Errorf("systemctl %s %s changes nothing", action, unit)
	}
	other := slices.DeleteFunc(slices.Sorted(maps.Keys(changed)), func(p string) bool { return ownLink(p, unit, was) })
	if len(other) > 0 {
		return fmt.Errorf("systemctl %s %s also changes links that are not the unit's own: %q", action, unit, other)
	}
	return nil
}

// linksIn is each symlink below dir, by its path there, and where it leads.
func linksIn(dir string) (map[string]string, error) {
	links := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink == 0 {
			return err
		}
		links[strings.TrimPrefix(p, dir+"/")], err = os.Readlink(p)
		return err
	})
	return links, err
}

// ownLink reports whether the link p in etc/systemd/system is unit's own: one for it, by its name or by an alias it had,
// in the .wants, .requires or .upholds dir of a unit that is not protected; or, right in the dir, such an alias or a new
// one that was no unit's name. was has the names from before the change. A link of the unit's own name there is not: it is
// what `systemctl link` makes, and without it the unit is gone.
func ownLink(p, unit string, was map[string]string) bool {
	by, name, dep := strings.Cut(p, "/")
	if !dep {
		own, there := was[p]
		return p != unit && (own == unit || !there && !strings.Contains(p, "@")) // shortcut: no new alias has an instance, whose name may be a template's
	}
	ext := path.Ext(by)
	by = strings.TrimSuffix(by, ext)
	return slices.Contains([]string{".wants", ".requires", ".upholds"}, ext) && (name == unit || was[name] == unit) &&
		!ops.Listed(ops.ProtectedUnits, by) && !ops.Listed(ops.ProtectedUnits, was[by])
}
