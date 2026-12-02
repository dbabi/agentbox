// Command sigpolicy checks podman's signature config in the containers config dirs it is given for anything that
// makes podman parse an OpenPGP key (#139): Ubuntu's podman links GPGME before 2.3.0, where a crafted key can cause a
// double free (CVE-2026-129975). In each dir it reads policy.json and the .yaml files in registries.d, as podman
// does, and fails on a signedBy requirement, a keyPath, keyPaths or keyData anywhere in policy.json, and a lookaside
// in registries.d (lookaside, lookaside-staging, or their old names sigstore and sigstore-staging). A missing file or
// dir passes: podman reads the next one. hack/accounts-gate.sh runs it on the box, as root, on /etc/containers and an
// agent's HOME and XDG_CONFIG_HOME containers dirs.
//
//	sigpolicy <dir>...
//
// It prints "read <file>" for each file it read and "<file>: <what>" for each finding; exit 1 on a finding, 2 on a
// file it can't read or parse.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sigpolicy <containers config dir>...")
		os.Exit(2)
	}
	read, bad, err := check(os.Args[1:])
	for _, f := range read {
		fmt.Println("read", f)
	}
	for _, b := range bad {
		fmt.Println(b)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sigpolicy:", err)
		os.Exit(2)
	}
	if len(bad) > 0 {
		os.Exit(1)
	}
}

// check returns the files it read in dirs and each finding in them.
func check(dirs []string) (read, bad []string, err error) {
	for _, d := range dirs {
		p := filepath.Join(d, "policy.json")
		b, err := os.ReadFile(p)
		if err == nil {
			read = append(read, p)
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				return read, bad, fmt.Errorf("%s: %v", p, err)
			}
			for _, f := range openpgp(v, "") {
				bad = append(bad, p+": "+f)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return read, bad, err
		}
		ents, err := os.ReadDir(filepath.Join(d, "registries.d"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return read, bad, err
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".yaml") { // podman reads only these
				continue
			}
			p := filepath.Join(d, "registries.d", e.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				return read, bad, err
			}
			read = append(read, p)
			for i, l := range strings.Split(string(b), "\n") {
				if m := lookaside.FindStringSubmatch(uncomment(l)); m != nil {
					bad = append(bad, p+":"+strconv.Itoa(i+1)+": "+m[1])
				}
			}
		}
	}
	return read, bad, nil
}

// openpgp returns each place in v, decoded policy.json at path at, that names an OpenPGP key: a signedBy requirement,
// or a key path or key data in any requirement.
func openpgp(v any, at string) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		if v["type"] == "signedBy" {
			out = append(out, at+" is a signedBy requirement")
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			p := strings.TrimPrefix(at+"."+k, ".")
			if k == "keyPath" || k == "keyPaths" || k == "keyData" {
				out = append(out, p)
			}
			out = append(out, openpgp(v[k], p)...)
		}
	case []any:
		for i, e := range v {
			out = append(out, openpgp(e, at+"["+strconv.Itoa(i)+"]")...)
		}
	}
	return out
}

// lookaside matches a lookaside setting's name as a word on a line of registries.d YAML, so a key in block or flow
// style, quoted or not, or a complex key. shortcut: a line scan, not a YAML parser (the module has none); a key spelled
// with YAML escapes passes. Upgrade to a parser if one comes into go.mod.
var lookaside = regexp.MustCompile(`(?:^|[^\w-])((?:lookaside|sigstore)(?:-staging)?)(?:[^\w-]|$)`)

// uncomment cuts l at a YAML comment: a # at the start of the line or after a space or tab.
func uncomment(l string) string {
	for i, c := range l {
		if c == '#' && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t') {
			return l[:i]
		}
	}
	return l
}
