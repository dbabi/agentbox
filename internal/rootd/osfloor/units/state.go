package units

import (
	"cmp"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"agentbox/internal/ops"
)

const (
	byPackage = "its package" // an enabling link in a unit dir outside /etc
	notThere  = "not there"
	masked    = "masked"
	everyUser = " (every user's)" // after the name of a unit of each user's own systemd
)

// State is what enables the unit name n, as one line: masked, not there, disabled, or enabled by which links, after the
// unit's own name if n is an alias. A link in a unit's .wants, .requires or .upholds dir enables the unit it is named
// for, and an alias in /etc its unit. The unit dirs outside /etc belong to packages, whose upgrades may move a link
// there, so those count only as the package's. A masked unit can't start, whatever links to it.
func (t *Tree) State(n string) (string, error) {
	name, k, err := t.Find(n)
	if err == nil && t.links == nil {
		err = t.scan()
	}
	if err != nil {
		return "", err
	}
	own := ""
	if name != n {
		own = "an alias of " + name + ", "
	}
	switch l := t.links[name]; {
	case k == Mask:
		return own + masked, nil
	case k == None:
		return own + notThere, nil
	case len(l) == 0:
		return own + "disabled", nil
	default:
		return own + "enabled by " + strings.Join(l, " and "), nil
	}
}

// scan reads each name in the unit dirs and their .wants, .requires and .upholds dirs into names, and what enables each
// unit into links, by its own name and sorted. Of the links with one name in one unit's .wants dirs PID 1 takes the
// first unit dir's, as it does a unit file, and a link to /dev/null or to an empty file is no dependency.
func (t *Tree) scan() error {
	links := map[string][]string{}
	enable := func(n, by string) error {
		name, _, err := t.Find(n)
		if err == nil && name != by && !slices.Contains(links[name], by) {
			links[name] = append(links[name], by)
		}
		return err
	}
	seen := map[string]bool{}
	for _, d := range t.Dirs {
		etc := strings.HasPrefix(d, "/etc/")
		es, err := os.ReadDir(filepath.Join(t.Root, d))
		if err != nil {
			return err
		}
		for _, e := range es {
			n := e.Name()
			if valid(n) {
				t.names = append(t.names, n)
				if k, _, err := t.Entry(d, n); err != nil {
					return err
				} else if k == Alias && etc {
					if err := enable(n, n); err != nil {
						return err
					}
				}
				continue
			}
			if ext := path.Ext(n); ext != ".wants" && ext != ".requires" && ext != ".upholds" || !valid(strings.TrimSuffix(n, ext)) {
				continue
			}
			wd, err := t.Dir(path.Join(d, n))
			if err != nil {
				return err
			}
			if wd == "" {
				continue
			}
			ws, err := os.ReadDir(filepath.Join(t.Root, wd))
			if err != nil {
				return err
			}
			for _, w := range ws {
				l := n + "/" + w.Name()
				if !valid(w.Name()) || seen[l] {
					continue
				}
				seen[l] = true
				t.names = append(t.names, w.Name())
				if w.Type()&os.ModeSymlink == 0 {
					continue
				}
				if null, err := t.null(path.Join(wd, w.Name())); err != nil {
					return err
				} else if null {
					continue
				}
				if !etc {
					l = byPackage
				}
				if err := enable(w.Name(), l); err != nil {
					return err
				}
			}
		}
	}
	for _, l := range links {
		slices.Sort(l)
	}
	t.links = links
	return nil
}

// null: the link p leads to /dev/null or to an empty file. A dangling link doesn't.
func (t *Tree) null(p string) (bool, error) {
	r, err := resolve(t.Root, p, true)
	if err != nil || r == "/dev/null" {
		return err == nil, ungone(err)
	}
	fi, err := os.Lstat(filepath.Join(t.Root, r))
	return err == nil && fi.Mode().IsRegular() && fi.Size() == 0, ungone(err)
}

// ungone is err, unless gone.
func ungone(err error) error {
	if gone(err) {
		return nil
	}
	return err
}

// Read is the State of each unit of the generation at root that ops.ProtectedUnits, MaskedUnits and MaskedUserUnits
// name: each whole name, and for a prefix each unit that starts with it.
func Read(root string) (map[string]string, error) {
	states := map[string]string{}
	for _, s := range []struct {
		dirs, list []string
		of         string
	}{{SystemDirs, slices.Concat(ops.ProtectedUnits, ops.MaskedUnits), ""}, {UserDirs, ops.MaskedUserUnits, everyUser}} {
		t, err := Open(root, s.dirs)
		if err == nil {
			err = t.scan()
		}
		if err != nil {
			return nil, err
		}
		for _, n := range slices.Concat(s.list, t.names) {
			if !valid(n) || !ops.Listed(s.list, n) {
				continue
			}
			if states[n+s.of], err = t.State(n); err != nil {
				return nil, err
			}
		}
	}
	return states, nil
}

// Same compares what Read found in a generation's clone before the build changed it, base, with what it found after,
// gen: a line for each unit whose own name, mask or enabling links differ, in name order.
func Same(base, gen map[string]string) []string {
	var diffs []string
	for n, was := range base {
		if is := cmp.Or(gen[n], notThere); is != was {
			diffs = append(diffs, n+" was "+was+" and is now "+is)
		}
	}
	for n, is := range gen {
		if _, ok := base[n]; !ok && is != notThere {
			diffs = append(diffs, n+" was "+notThere+" and is now "+is)
		}
	}
	slices.Sort(diffs)
	return diffs
}

// SameButRelease is Same for a build that installs another release of agentbox (#1167): the agentbox units are that
// release's own, and what it masks it may be the first to mask. Every other unit must be as it was.
func SameButRelease(base, gen map[string]string) []string {
	masks := slices.Clone(ops.MaskedUnits)
	for _, n := range ops.MaskedUserUnits {
		masks = append(masks, n+everyUser)
	}
	var diffs []string
	for _, n := range masks {
		if gen[n] != masked {
			diffs = append(diffs, n+" is not masked")
		}
	}
	rest := func(states map[string]string) map[string]string {
		states = maps.Clone(states)
		maps.DeleteFunc(states, func(n, _ string) bool { return strings.HasPrefix(n, "agentbox") || slices.Contains(masks, n) })
		return states
	}
	return append(diffs, Same(rest(base), rest(gen))...)
}
