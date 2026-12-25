// Package kernelfloor says how far a box's kernel is behind and which boots may run agents (ARCHITECTURE.md §3.3 Updates
// and Fallback, #116). Pure functions: rootd reads the box, the signed index and rootd.db's kernel_seen for them.
package kernelfloor

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

// Minimum is the release's floor: the lowest kernel its agents run on, today the one Ubuntu Server 26.04.1's ISO installs.
// A release raises it past a kernel that gives root away, and agents then stop on each box below it until that box updates,
// so it can't pass the ISO's before agentbox os update exists (#744). It is a version as uname -r and a boot entry name it,
// of the generic flavor, which the install has: other flavors count theirs from 1001.
const Minimum = "7.0.0-30"

// Release splits a kernel release as uname -r and a boot entry name it: 7.0.0-43-generic is version 7.0.0-43 of generic.
func Release(k string) (version, flavor string, ok bool) {
	what, version, flavor := osfloor.Kernel("linux-image-" + k)
	return version, flavor, what == "image" && flavor != ""
}

// Newest is the kernel that the box's own update would install for each flavor it follows: the one that the newest version
// of an installed kernel metapackage in suite depends on. A kernel suite lists that no metapackage names is no update's.
// Every kernel metapackage gone from the box, or one that names no kernel, is an error: the box can't tell what is next.
func Newest(base *osfloor.Base, x *osplan.Index, suite string) (map[string]string, error) {
	next, meta := map[string]string{}, false
	for name, ps := range base.Pkgs {
		if _, abi, _ := osfloor.Kernel(name); abi != "" || len(images(ps[0].Depends...)) == 0 {
			continue // a package of one kernel build, or none of the kernel's
		}
		meta = true
		v, ok := x.Newest(name, suite)
		if !ok {
			continue
		}
		st, err := x.Stanza(v)
		if err != nil {
			return nil, err
		}
		ks := images(st.Depends)
		if len(ks) == 0 {
			return nil, fmt.Errorf("%s %s of %s names no kernel", name, v.Version, suite)
		}
		for flavor, version := range ks {
			if osplan.CompareVersions(version, next[flavor]) > 0 {
				next[flavor] = version
			}
		}
	}
	if !meta {
		return nil, errors.New("no installed package brings this box its next kernel")
	}
	return next, nil
}

// images are the kernels that dependency fields name, by flavor.
func images(depends ...string) map[string]string {
	ks := map[string]string{}
	for _, d := range depends {
		for _, n := range strings.FieldsFunc(d, func(r rune) bool { return strings.ContainsRune(" ,|", r) }) {
			if what, version, flavor := osfloor.Kernel(n); what == "image" && flavor != "" {
				ks[flavor] = version
			}
		}
	}
	return ks
}

// Seen is a kernel_seen row: a flavor's kernel, and when this box first saw it in a signed index.
type Seen struct {
	Flavor, Version string
	First           time.Time
}

// Lag is how long kernel release k has been behind at now: since the box first saw any newer kernel of its flavor. newest
// is the newest of them, "" when none is newer.
func Lag(k string, seen []Seen, now time.Time) (newest string, lag time.Duration) {
	version, flavor, _ := Release(k)
	for _, s := range seen {
		if s.Flavor != flavor || osplan.CompareVersions(s.Version, version) <= 0 {
			continue
		}
		lag = max(lag, now.Sub(s.First))
		if osplan.CompareVersions(s.Version, newest) > 0 {
			newest = s.Version
		}
	}
	return newest, lag
}

// Below is why kernel release k is under minimum, "" when it isn't. A release that is no Ubuntu kernel's is under any.
func Below(k, minimum string) string {
	switch version, _, ok := Release(k); {
	case !ok:
		return fmt.Sprintf("kernel %q is no Ubuntu kernel", k)
	case osplan.CompareVersions(version, minimum) < 0:
		return fmt.Sprintf("kernel %s is below this release's floor %s", k, minimum)
	}
	return ""
}

// Floor is why no agent may run on the booted entry, "" if one may: it must be the committed entry or trial, the entry of
// the trial in flight ("" for none), with a kernel at or above minimum.
func Floor(booted, committed, trial, minimum string) string {
	_, k, _ := gens.ParseEntry(booted)
	if why := Below(k, minimum); why != "" {
		return why
	}
	if booted != committed && booted != trial {
		return fmt.Sprintf("the box booted %s, not the committed %s", booted, committed)
	}
	return ""
}
