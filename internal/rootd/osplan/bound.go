package osplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"agentbox/internal/rootd/gens"
)

// Bound is a closure as its row binds it (Plan.Bound), read back for the re-check, the download and the build (#29). A
// workbench's (#758) has BaseImage, the config digest of the image it was planned on, in place of BaseGen, BaseDpkg and
// EndStateDigest.
type Bound struct {
	ClosureHash    string  `json:"closureHash"`
	Entries        []Entry `json:"entries"`
	Debs           []Deb   `json:"debs"`
	BaseGen        int64   `json:"baseGen"`
	BaseDpkg       string  `json:"baseDpkg"`
	EndStateDigest string  `json:"endStateDigest"`
	Snapshot       string  `json:"snapshot"`
	BaseImage      string  `json:"baseImage"`
}

var errNoClosure = errors.New("no closure is bound")

// ParseBound reads P's bound inputs. The entries must hash to the closure hash, which is what a human read and typed,
// and the snapshot must be a plain name: it names a dir.
func ParseBound(raw []byte) (Bound, error) {
	b, err := parseBound(raw)
	if err == nil && b.BaseGen < 1 {
		err = errNoClosure
	}
	return b, err
}

// ParseWorkbench is ParseBound of a workbench.add_package P (#758). Its base image must be 64 hex digits: they name a
// file.
func ParseWorkbench(raw []byte) (Bound, error) {
	b, err := parseBound(raw)
	if err == nil && (len(b.BaseImage) != 64 || !isHex(b.BaseImage)) {
		err = errNoClosure
	}
	return b, err
}

func parseBound(raw []byte) (Bound, error) {
	var b Bound
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("the bound closure: %v", err)
	}
	if len(b.Entries) == 0 || b.Snapshot == "" || b.Snapshot[0] == '.' || filepath.Base(b.Snapshot) != b.Snapshot {
		return b, errNoClosure
	}
	h, err := digest(b.Entries)
	if err != nil {
		return b, err
	}
	if h != b.ClosureHash {
		return b, fmt.Errorf("the entries hash to %s, not to the bound closure hash %s", h, b.ClosureHash)
	}
	return b, nil
}

// LoadPlan is osbuild-apply@'s read of the closure it builds, which rootd wrote for it: it must be the one with closure
// hash approved, which the unit was started with (§3.3 step 2).
func LoadPlan(raw []byte, approved string) (Bound, error) {
	b, err := ParseBound(raw)
	if err == nil && b.ClosureHash != approved {
		err = fmt.Errorf("the closure is %s, not the bound %s", b.ClosureHash, approved)
	}
	return b, err
}

// DebBytes is what the closure's .debs hold.
func (b Bound) DebBytes() int64 { return (&Plan{Debs: b.Debs}).Bytes() }

// InstalledBytes is what the closure's packages take once installed: each Inst's Installed-Size in x, the index of the
// snapshot b binds, or its .deb's size if that is more, as for a stanza that gives no Installed-Size.
func (b Bound) InstalledBytes(x *Index) (int64, error) {
	var n int64
	for _, e := range b.Entries {
		if e.Op != "Inst" {
			continue
		}
		vs := x.Lookup(e.Package, e.Version, e.Arch)
		if len(vs) == 0 {
			return 0, fmt.Errorf("the snapshot lists no %s %s %s", e.Package, e.Version, e.Arch)
		}
		st, err := x.Stanza(vs[0])
		if err != nil {
			return 0, err
		}
		n += max(st.InstalledSize<<10, st.Size) // Installed-Size counts KiB
	}
	return n, nil
}

// Actions are b's entries as apt-get -s prints them (gens.ParseSim).
func (b Bound) Actions() []gens.Action {
	acts := make([]gens.Action, len(b.Entries))
	for i, e := range b.Entries {
		acts[i] = gens.Action{Op: e.Op, Package: e.Package, Old: e.Old, Version: e.Version, Arch: e.Arch}
		if e.Op == "Remv" {
			acts[i].Arch = "" // it names no architecture for a removal
		}
	}
	return acts
}

// Job is the build of b as gen (§3.3 step 3): its .debs lie in debs, its lists and apt config in its snapshot under
// lists, rootd's os/lists.
func (b Bound) Job(gen, debs, lists string) gens.Job {
	snap := filepath.Join(lists, b.Snapshot)
	j := gens.Job{Gen: gen, BaseGen: gens.Gen(int(b.BaseGen)), BaseDpkg: b.BaseDpkg, DebsDir: debs, ListsDir: filepath.Join(snap, "lists"),
		EtcDir: filepath.Join(snap, "etc"), Actions: b.Actions()}
	for _, d := range b.Debs {
		j.Debs = append(j.Debs, gens.DebSum{File: d.File, Algo: aptHash[d.Algo], Hash: d.Hash})
	}
	j.End = func(end []string) bool {
		h, err := digest(end)
		return err == nil && h == b.EndStateDigest
	}
	return j
}
