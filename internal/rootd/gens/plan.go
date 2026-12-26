package gens

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Action is one apt-get -s line.
type Action struct {
	Op      string // Inst or Remv
	Package string
	Old     string // installed version
	Version string // Inst: version to install
	Arch    string // Inst: that version's architecture
}

// URI is one apt-get --print-uris line.
type URI struct {
	URL, File string
	Size      int64
	HashType  string // MD5Sum, SHA1, SHA256 or SHA512; empty where apt prints no hash: the index has only a SHA-512
	Hash      string
}

var (
	rePkg  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?$`)
	reVer  = regexp.MustCompile(`^[A-Za-z0-9.+~:-]+$`)
	reInst = regexp.MustCompile(`^Inst (\S+)(?: \[(\S+)\])? \((\S+) .+ \[([a-z0-9-]+)\]\)`) // apt's origins: rootd's index names them
	reRemv = regexp.MustCompile(`^(Remv|Purg) (\S+)(?: \[(\S+)\])?`)
	reURI  = regexp.MustCompile(`^'([^']+)' ([A-Za-z0-9.+~_%-]+\.deb) ([0-9]+)(?: (MD5Sum|SHA1|SHA256|SHA512):([0-9a-f]+)| ?)$`)
)

// ParseSim reads the Inst/Remv lines of `apt-get -s install`; Purg is refused (week 1 plans never purge).
func ParseSim(out []byte) ([]Action, error) {
	var acts []Action
	for _, l := range strings.Split(string(out), "\n") {
		var a Action
		if m := reInst.FindStringSubmatch(l); m != nil {
			a = Action{Op: "Inst", Package: m[1], Old: m[2], Version: m[3], Arch: m[4]}
		} else if m := reRemv.FindStringSubmatch(l); m != nil {
			if m[1] == "Purg" {
				return nil, fmt.Errorf("apt-get -s: %q: purge is not supported", l)
			}
			a = Action{Op: "Remv", Package: m[2], Old: m[3]}
		} else if strings.HasPrefix(l, "Inst ") || strings.HasPrefix(l, "Remv ") || strings.HasPrefix(l, "Purg ") {
			return nil, fmt.Errorf("apt-get -s: unparsed line %q", l)
		} else {
			continue
		}
		if !rePkg.MatchString(a.Package) || (a.Version != "" && !reVer.MatchString(a.Version)) || (a.Old != "" && !reVer.MatchString(a.Old)) {
			return nil, fmt.Errorf("apt-get -s: unexpected package or version in %q", l)
		}
		acts = append(acts, a)
	}
	slices.SortFunc(acts, func(a, b Action) int { return strings.Compare(a.Package+" "+a.Op, b.Package+" "+b.Op) })
	return acts, nil
}

// ParseURIs reads `apt-get --print-uris install` output.
func ParseURIs(out []byte) ([]URI, error) {
	var us []URI
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if !strings.HasPrefix(l, "'") {
			continue
		}
		m := reURI.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("apt-get --print-uris: unparsed line %q", l)
		}
		size, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return nil, err
		}
		us = append(us, URI{URL: m[1], File: m[2], Size: size, HashType: m[4], Hash: m[5]})
	}
	return us, nil
}

// DebFile is apt's archive file name for a version: pkg_version_arch.deb with ':' quoted as %3a.
func DebFile(a Action) string {
	name, _, _ := strings.Cut(a.Package, ":")
	return name + "_" + strings.ReplaceAll(a.Version, ":", "%3a") + "_" + a.Arch + ".deb"
}

// Installed parses a dpkg status file into package:arch → version for every installed package.
func Installed(status []byte) (map[string]string, error) {
	inst := map[string]string{}
	for _, st := range strings.Split(string(status), "\n\n") {
		f := map[string]string{}
		for _, l := range strings.Split(st, "\n") {
			if k, v, ok := strings.Cut(l, ": "); ok && !strings.HasPrefix(l, " ") {
				f[k] = v
			}
		}
		if s := strings.Fields(f["Status"]); len(s) == 3 && s[2] == "installed" {
			if f["Package"] == "" || f["Architecture"] == "" || f["Version"] == "" {
				return nil, fmt.Errorf("dpkg status: incomplete stanza for %q", f["Package"])
			}
			inst[f["Package"]+":"+f["Architecture"]] = f["Version"]
		}
	}
	return inst, nil
}

// EndState applies acts to the installed set and returns the sorted package:arch=version list. native is dpkg's
// architecture: apt names that slot unqualified, and dpkg keeps one instance in it, arch all or native.
func EndState(inst map[string]string, acts []Action, native string) ([]string, error) {
	end := maps.Clone(inst)
	for _, a := range acts {
		name, arch, _ := strings.Cut(a.Package, ":")
		switch a.Op {
		case "Inst":
			if arch == "" { // an all <-> native upgrade replaces the old instance; foreign Multi-Arch: same ones stay
				delete(end, name+":all")
				delete(end, name+":"+native)
			}
			end[name+":"+a.Arch] = a.Version
		case "Remv":
			var keys []string
			for k := range end {
				if (arch != "" && k == a.Package) || (arch == "" && strings.HasPrefix(k, name+":")) {
					keys = append(keys, k)
				}
			}
			if len(keys) != 1 {
				return nil, fmt.Errorf("remove %s: matches %d installed packages", a.Package, len(keys))
			}
			delete(end, keys[0])
		}
	}
	var s []string
	for k, v := range end {
		s = append(s, k+"="+v)
	}
	slices.Sort(s)
	return s, nil
}

// AptArgs is the exact install list the build runs: pkg=version for every Inst, pkg- for every Remv, and
// --reinstall when an Inst keeps its version (apt otherwise skips it as already the newest).
func AptArgs(acts []Action) []string {
	var args []string
	for _, a := range acts {
		if a.Op == "Inst" && a.Old == a.Version {
			args = []string{"--reinstall"}
		}
	}
	for _, a := range acts {
		if a.Op == "Inst" {
			args = append(args, a.Package+"="+a.Version)
		} else {
			args = append(args, a.Package+"-")
		}
	}
	return args
}

// Hash is the hex SHA-256 of b.
func Hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// SameActions reports whether apt's simulation inside the build equals the approved closure (§3.3 Apply step 2):
// the same packages, actions, versions and architectures. Old versions are informational.
func SameActions(got, want []Action) bool {
	if len(got) != len(want) {
		return false
	}
	for i, g := range got {
		w := want[i]
		if g.Op != w.Op || g.Package != w.Package || g.Version != w.Version || g.Arch != w.Arch {
			return false
		}
	}
	return true
}
