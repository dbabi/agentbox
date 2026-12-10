package hack

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// pinned are the modules milestone 6 decided on, each at its version (#361). A bump is a decision, not a routine
// update: Dependabot proposes them in a group of their own (TestDependabotGroups).
var pinned = map[string]string{
	"github.com/cedar-policy/cedar-go":   "v1.9.4",
	"github.com/go-json-experiment/json": "v1.27.2",
	"github.com/go-webauthn/webauthn":    "v0.18.2",
}

// platforms are the release's: the laptop CLI's darwin builds and the box's linux ones (hack/release cliTargets).
var platforms = []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64"}

// licenses are the licenses a linked module may have, each told by a phrase only its text holds.
var licenses = map[string][]string{
	"Apache-2.0":   {"Apache License", "Version 2.0, January 2004"},
	"BSD-3-Clause": {"Redistribution and use in source and binary forms", "may be used to endorse or promote products"},
	"MIT":          {"Permission is hereby granted, free of charge"},
}

// TestModules: go.mod's direct requires are exactly the pinned modules at their versions, golang.org/x/crypto at
// v0.59.0 or later, x/mod, x/sys and sqlite, so no other module comes in unnoticed. hack/testdata/modules.txt lists
// every module go list -deps links into agentbox for each platform, with the platforms and its license, and the
// LICENSE of each module's version in use is that license: Apache-2.0, BSD-3-Clause or MIT (#361). The list holds no
// versions, so a routine bump passes, and a new module or a changed license fails.
func TestModules(t *testing.T) {
	b, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := modfile.Parse("go.mod", b, nil)
	if err != nil {
		t.Fatal(err)
	}
	direct := map[string]string{}
	for _, r := range mf.Require {
		if !r.Indirect {
			direct[r.Mod.Path] = r.Mod.Version
		}
	}
	want := []string{"golang.org/x/crypto", "golang.org/x/mod", "golang.org/x/sys", "modernc.org/sqlite"}
	for p, v := range pinned {
		want = append(want, p)
		if direct[p] != v {
			t.Errorf("go.mod requires %s %s, want %s", p, direct[p], v)
		}
	}
	if got := slices.Sorted(maps.Keys(direct)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("go.mod's direct requires are %v, want %v", got, slices.Sorted(slices.Values(want)))
	}
	if v := direct["golang.org/x/crypto"]; semver.Compare(v, "v0.59.0") < 0 {
		t.Errorf("go.mod requires golang.org/x/crypto %s, want v0.59.0 or later", v)
	}

	type mod struct{ version, license, platforms string }
	got := map[string]*mod{}
	for _, pl := range platforms {
		goos, arch, _ := strings.Cut(pl, "/")
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "./cmd/agentbox")
		cmd.Dir = ".."
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=") // the release's build
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", pl, err)
		}
		for _, l := range slices.Compact(slices.Sorted(slices.Values(strings.Fields(strings.ReplaceAll(string(out), " ", "@"))))) {
			p, v, _ := strings.Cut(l, "@") // one line per package: each module once per platform
			if got[p] == nil {
				got[p] = &mod{version: v}
			}
			got[p].platforms += "," + pl
		}
	}
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	for p, m := range got {
		m.platforms = strings.TrimPrefix(m.platforms, ",")
		if m.platforms == strings.Join(platforms, ",") {
			m.platforms = "all"
		}
		ep, _ := module.EscapePath(p)
		ev, _ := module.EscapeVersion(m.version)
		lic, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(cache)), ep+"@"+ev, "LICENSE"))
		if err != nil {
			t.Errorf("%s %s: %v", p, m.version, err)
		}
		for id, phrases := range licenses {
			if !slices.ContainsFunc(phrases, func(s string) bool { return !strings.Contains(string(lic), s) }) {
				m.license = id
			}
		}
		if m.license == "" {
			t.Errorf("%s %s: its LICENSE is not Apache-2.0, BSD-3-Clause or MIT", p, m.version)
		}
	}
	listed, err := os.ReadFile("testdata/modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(listed), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	var wantLines []string
	for _, p := range slices.Sorted(maps.Keys(got)) {
		wantLines = append(wantLines, p+" "+got[p].license+" "+got[p].platforms)
	}
	if !slices.Equal(lines, wantLines) {
		t.Errorf("hack/testdata/modules.txt lists\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(wantLines, "\n"))
	}
}

// TestDependabotGroups: Dependabot proposes a pinned module's bump in a group of its own, ahead of the group of the
// other modules, so no routine update moves a decided version (#361).
func TestDependabotGroups(t *testing.T) {
	y, err := os.ReadFile("../.github/dependabot.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^  - package-ecosystem: gomod\n(?:    .*\n)*?    groups:\n      (\S+):\n        patterns: \[([^\]]*)\]\n      (\S+):\n        patterns: \['\*'\]\n`).FindSubmatch(y)
	if m == nil {
		t.Fatal("dependabot.yml's gomod updates have no group of their own before the catch-all")
	}
	var pats []string
	for _, p := range strings.Split(string(m[2]), ",") {
		pats = append(pats, strings.Trim(strings.TrimSpace(p), `'"`))
	}
	if !slices.Equal(slices.Sorted(slices.Values(pats)), slices.Sorted(maps.Keys(pinned))) {
		t.Errorf("group %s holds %v, want the pinned modules %v", m[1], pats, slices.Sorted(maps.Keys(pinned)))
	}
}
