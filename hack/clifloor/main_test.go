package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"

	"agentbox/internal/taskrun"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// checkout is a repository whose image/task pins these CLI versions, as mise writes its lock.
func checkout(t *testing.T, versions map[string]string) string {
	t.Helper()
	root, sum := t.TempDir(), strings.Repeat("a", 64)
	var lock strings.Builder
	lock.WriteString("lockfile_version = 4\n")
	for _, c := range clis {
		v := versions[c.name]
		fmt.Fprintf(&lock, "\n[[tools.%s]]\nversion = %q\n", c.name, v)
		for _, p := range []string{"linux-arm64", "linux-x64"} {
			fmt.Fprintf(&lock, "\n[tools.%s.\"platforms.%s\"]\nchecksum = \"sha256:%s\"\nurl = %q\n", c.name, p, sum, asset(c, v, p))
		}
	}
	if err := errors.Join(os.MkdirAll(filepath.Join(root, "image/task"), 0o755), os.WriteFile(filepath.Join(root, "image/task/mise.lock"), []byte(lock.String()), 0o644),
		os.WriteFile(filepath.Join(root, "image/task/archives"), []byte(sum+" all https://e.example/npm-1.0.0.tgz\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
	return root
}

func asset(c cli, version, platform string) string {
	return "https://github.com/" + c.repo + "/releases/download/" + c.tag + version + "/" + c.name + "-" + platform + ".tar.gz"
}

// replies serves the advisories saved in dir, and in place of a file in edit its text. Each CLI's release is one of
// version v[name] whose archives and release came out at out.
func replies(dir string, v map[string]string, out time.Time, edit map[string]string) reader {
	return func(file, path string) ([]byte, error) {
		if s, ok := edit[file]; ok {
			return []byte(s), nil
		}
		name, kind, _ := strings.Cut(strings.TrimSuffix(file, ".json"), "-")
		if kind != "release" {
			return os.ReadFile(filepath.Join(dir, file))
		}
		c := clis[slices.IndexFunc(clis, func(c cli) bool { return c.name == name })]
		if want := "repos/" + c.repo + "/releases/tags/" + c.tag + v[name]; path != want {
			return nil, fmt.Errorf("%s asks for %s, want %s", file, path, want)
		}
		r := release{Published: out}
		for _, p := range []string{"linux-arm64", "linux-x64", "darwin-arm64"} {
			r.Assets = append(r.Assets, releaseAsset{URL: asset(c, v[name], p), Updated: out})
		}
		return json.Marshal(r)
	}
}

const saved20261224 = "testdata/2026-12-24" // what GitHub answered that day, cut to the fields clifloor reads

// #122: the check reads both advisory sources, keeps the high and critical ones that concern the CLI on Linux, and
// fails when the pin or the compiled floor is below the highest fix. That day's fixes are 2.1.179 for Claude Code, as
// the one of 2.1.251 is for macOS alone and the one of 1.15962.0 for Claude Desktop, and 0.39.0 for Codex.
func TestAdvisoryFloor(t *testing.T) {
	entry := func(id, severity, pkg, affected, fixed string) string {
		return fmt.Sprintf(`{"ghsa_id":%q,"severity":%q,"withdrawn_at":null,"vulnerabilities":[{"package":{"ecosystem":"npm","name":%q},"vulnerable_version_range":%q,"patched_versions":%q}]}`,
			id, severity, pkg, affected, fixed)
	}
	db := func(id, severity, pkg, affected, fixed string) string {
		return strings.Replace(entry(id, severity, pkg, affected, fixed), "patched_versions", "first_patched_version", 1)
	}
	const cc, id = "@anthropic-ai/claude-code", "GHSA-2222-3333-4444"
	pins, floors := map[string]string{"claude": "2.1.330", "codex": "0.171.0"}, map[string]string{"claude": "2.1.317", "codex": "0.171.0"}
	for _, c := range []struct {
		name         string
		pins, floors map[string]string // the ones above, but for these
		edit         map[string]string // replies in place of the saved ones
		want         []string          // in the errors, one line each; none: the check passes
	}{
		{name: "that day's advisories, today's pins"},
		{name: "pins and floors at the highest fixes", pins: map[string]string{"claude": "2.1.179", "codex": "0.39.0"}, floors: map[string]string{"claude": "2.1.179", "codex": "0.39.0"}},
		{name: "a pin below", pins: map[string]string{"claude": "2.1.178"}, floors: map[string]string{"claude": "2.1.179"},
			want: []string{"claude: image/task pins 2.1.178, below 2.1.179, which fixes GHSA-pq7j-f95f-qfcv"}},
		{name: "a floor below", floors: map[string]string{"codex": "0.38.9"}, want: []string{"codex: taskrun.CLIFloors has 0.38.9, below 0.39.0, which fixes GHSA-w5fx-fh39-j5rw"}},
		{name: "a lower number that sorts higher as text", floors: map[string]string{"claude": "2.1.99"}, want: []string{"claude: taskrun.CLIFloors has 2.1.99, below 2.1.179"}},
		{name: "a new one from the vendor alone", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "high", cc, "< 2.1.331", "2.1.331") + "]"},
			want: []string{"claude: image/task pins 2.1.330, below 2.1.331, which fixes " + id, "claude: taskrun.CLIFloors has 2.1.317, below 2.1.331, which fixes " + id}},
		{name: "a new one in the database alone", edit: map[string]string{"codex-database.json": "[" + db(id, "critical", "@openai/codex", "<= 0.171.0", "0.172.0") + "]"},
			want: []string{"codex: image/task pins 0.171.0, below 0.172.0", "codex: taskrun.CLIFloors has 0.171.0, below 0.172.0"}},
		{name: "with no fixed version yet, one past the last bad one", edit: map[string]string{"codex-database.json": "[" + db(id, "critical", "@openai/codex", "<= 0.171.0", "") + "]"},
			want: []string{"codex: image/task pins 0.171.0, below 0.171.1", "codex: taskrun.CLIFloors has 0.171.0, below 0.171.1"}},
		{name: "a package name the check doesn't know, from the vendor", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "high", "Claude Code", "< 2.1.331", "2.1.331") + "]"},
			want: []string{"claude: image/task pins 2.1.330, below 2.1.331", "claude: taskrun.CLIFloors"}},
		{name: "a severity the check doesn't know", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "", cc, "< 2.1.331", "2.1.331") + "]"},
			want: []string{"claude: image/task pins 2.1.330, below 2.1.331", "claude: taskrun.CLIFloors"}},
		{name: "medium and low", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "medium", cc, "< 9.0.0", "9.0.0") + "," + entry(id, "low", cc, "< 9.0.0", "9.0.0") + "]"}},
		{name: "withdrawn", edit: map[string]string{"claude-vendor.json": "[" + strings.Replace(entry(id, "high", cc, "< 9.0.0", "9.0.0"), `"withdrawn_at":null`, `"withdrawn_at":"2026-12-01T00:00:00Z"`, 1) + "]"}},
		{name: "the vendor's other product", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "high", "Claude Desktop", "< 9.0.0", "9.0.0") + "]"}},
		{name: "another package in a database entry", edit: map[string]string{"claude-database.json": "[" + db(id, "high", "claude-code-helper", "< 9.0.0", "9.0.0") + "]"}},
		{name: "one a person read, for macOS alone", edit: map[string]string{"claude-vendor.json": "[" + entry("GHSA-5xjx-9qx6-jcrv", "high", cc, "< 9.0.0", "9.0.0") + "]"}},
		{name: "a version in no form it reads", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "high", cc, "< 2.1.331-rc.1", "2.1.331-rc.1") + "]"}, want: []string{"claude: vendor advisory " + id + `: "2.1.331-rc.1"`}},
		{name: "no end and no fix", edit: map[string]string{"claude-vendor.json": "[" + entry(id, "high", cc, ">= 2.0.0", "") + "]"}, want: []string{"claude: vendor advisory " + id}},
		{name: "no package", edit: map[string]string{"claude-vendor.json": `[{"ghsa_id":"` + id + `","severity":"critical","vulnerabilities":[]}]`}, want: []string{"claude: vendor advisory " + id}},
		{name: "an id in no form it reads", edit: map[string]string{"codex-database.json": "[" + db("x\n", "high", "@openai/codex", "< 1.0.0", "1.0.0") + "]"}, want: []string{`codex: database advisory "x\n"`}},
		{name: "a reply that is no list", edit: map[string]string{"codex-database.json": `{"message":"Not Found"}`}, want: []string{"codex: database: "}},
		{name: "an empty reply", edit: map[string]string{"codex-vendor.json": ""}, want: []string{"codex: vendor: "}},
		{name: "null", edit: map[string]string{"codex-vendor.json": "null"}, want: []string{"codex: vendor: null, not a list"}},
		{name: "a second page", edit: map[string]string{"codex-vendor.json": "[]\n[" + entry(id, "high", "@openai/codex", "< 0.171.1", "0.171.1") + "]"},
			want: []string{"codex: image/task pins 0.171.0, below 0.171.1", "codex: taskrun.CLIFloors has 0.171.0, below 0.171.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, f := maps.Clone(pins), maps.Clone(floors)
			maps.Copy(p, c.pins)
			maps.Copy(f, c.floors)
			err := check(io.Discard, checkout(t, p), f, replies(saved20261224, p, now.Add(-96*time.Hour), c.edit), now)
			var got []string
			if err != nil {
				got = strings.Split(err.Error(), "\n")
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
			for i, w := range c.want {
				if !strings.HasPrefix(got[i], w) {
					t.Errorf("got %q, want %q", got[i], w)
				}
			}
		})
	}
}

// versionTexts are what advisories say of the versions with a hole and with the fix, as both sources write it, and the
// version clifloor reads as fixed.
var versionTexts = []struct{ affected, fixed, want string }{
	{"< 2.1.331", "2.1.331", "2.1.331"}, {">= 2.1.38, < 2.1.163", "2.1.163", "2.1.163"}, {"< v2.0.57", "v2.0.57", "2.0.57"}, {"<v1.0.93", "v1.0.93", "1.0.93"},
	{"> 0.2.116 < 1.0.24", "1.0.24 and above", "1.0.24"}, {"> 0.1.1 [Beta] < 0.1.9 [Beta]", " 0.1.9 [Beta] and above", "0.1.9"}, {"0.2.0 <= 0.38.0", "0.39.0", "0.39.0"},
	{">=1.14.30", "1.18.22", "1.18.22"},
	{"<= 0.23.0", "", "0.23.1"}, {"= 1.2.3", "", "1.2.4"}, {"1.2.3", "", "1.2.4"}, {"", "> 1.2.3", "1.2.4"}, {"", ">= 1.2.3", "1.2.3"}, // no fix named: the next patch
	{"< 1.0.5, >= 1.1.0, < 1.1.7", "1.0.5, 1.1.7", "1.1.7"}, {">= 1.1.0, < 1.1.7, < 1.0.5", "1.1.7, 1.0.5", "1.1.7"}, {"<= 1.2.9", "1.2.3", "1.2.10"}, // the highest
	{"", "< 1.2.3", ""}, {"", "<= 1.2.3", ""}, {">= 1.2.3", "", ""}, {"", "", ""}, {"*", "", ""}, // no end
	{"< 2.1", "2.1", ""}, {"< 1.2.3.4", "", ""}, {"< 1.2.3-rc.1", "", ""}, {"< 1.2.3", "1.2.3-rc.1", ""}, {"< 99999999999.0.0", "", ""}, {"<= 1.2.999999999", "", "1.2.1000000000"}, // another form
}

func TestFixOf(t *testing.T) {
	for _, c := range versionTexts {
		if got := fixOf(c.fixed, c.affected); got != c.want {
			t.Errorf("%q, fixed %q: %q, want %q", c.affected, c.fixed, got, c.want)
		}
	}
	// this release's floors, against that day's advisories
	for _, c := range clis {
		if fix, id, _, err := c.fix(io.Discard, saved(saved20261224)); err != nil || fix == "" || below(taskrun.CLIFloors[c.name], fix) {
			t.Errorf("%s: floor %s, and %s fixes %s (%v)", c.name, taskrun.CLIFloors[c.name], fix, id, err)
		}
	}
}

// The dispatched run with the fixture (cli-floor.yml): a made-up advisory above every version fails this checkout's
// own pins and floors, for each CLI. The table has each CLI with a floor, and the checkout pins each of them.
func TestBreachFixture(t *testing.T) {
	err := check(io.Discard, "../..", taskrun.CLIFloors, saved("testdata/breach"), now)
	if err == nil {
		t.Fatal("the breach fixture passes")
	}
	var names []string
	for _, c := range clis {
		names = append(names, c.name)
		for _, w := range []string{c.name + ": image/task pins ", c.name + ": taskrun.CLIFloors has " + taskrun.CLIFloors[c.name]} {
			if n := strings.Count(err.Error(), w); n != 1 || !strings.Contains(err.Error(), "below 999.0.0, which fixes GHSA-fake-fake-fake") {
				t.Errorf("%q %d times in:\n%v", w, n, err)
			}
		}
	}
	if slices.Sort(names); !slices.Equal(names, slices.Sorted(maps.Keys(taskrun.CLIFloors))) || strings.Count(err.Error(), "\n")+1 != 2*len(names) {
		t.Errorf("clifloor checks %q, taskrun.CLIFloors has %q:\n%v", names, slices.Sorted(maps.Keys(taskrun.CLIFloors)), err)
	}
}

// #122: a pin waits until its version is 72 hours old, unless it is the lowest version with every fix. The newest of
// the release and its archives counts, as an archive can be put in an old release.
func TestCooldown(t *testing.T) {
	pins := map[string]string{"claude": "2.1.331", "codex": "0.171.0"}
	fix := `[{"ghsa_id":"GHSA-2222-3333-4444","severity":"high","vulnerabilities":[{"package":{"name":"@anthropic-ai/claude-code"},"vulnerable_version_range":"< 2.1.331","patched_versions":"2.1.331"}]}]`
	edit := func(f func(r *release)) map[string]string {
		c := clis[slices.IndexFunc(clis, func(c cli) bool { return c.name == "claude" })]
		b, _ := replies("", pins, now.Add(-96*time.Hour), nil)("claude-release.json", "repos/"+c.repo+"/releases/tags/"+c.tag+pins["claude"])
		var r release
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		f(&r)
		b, _ = json.Marshal(r)
		return map[string]string{"claude-release.json": string(b)}
	}
	for _, c := range []struct {
		name string
		out  time.Duration // how long ago both CLIs' releases came out
		edit map[string]string
		want string // the only error, by its start; "": the check passes
	}{
		{name: "72 hours old", out: 72 * time.Hour},
		{name: "a second younger", out: 72*time.Hour - time.Second, want: "claude: image/task pins 2.1.331, which came out 2026-12-21T12:00:01Z"},
		{name: "an hour old, the lowest fix", out: time.Hour, edit: map[string]string{"claude-vendor.json": fix, "codex-release.json": ""}, want: "codex: "},
		{name: "an archive put in the release an hour ago", edit: edit(func(r *release) { r.Assets[1].Updated = now.Add(-time.Hour) }), want: "claude: image/task pins 2.1.331, which came out 2026-12-24T11:00:00Z"},
		{name: "another file put in it an hour ago", edit: edit(func(r *release) { r.Assets[2].Updated = now.Add(-time.Hour) })},
		{name: "published an hour ago", edit: edit(func(r *release) { r.Published = now.Add(-time.Hour) }), want: "claude: image/task pins 2.1.331, which came out"},
		{name: "tomorrow", edit: edit(func(r *release) { r.Published = now.Add(24 * time.Hour) }), want: "claude: image/task pins 2.1.331, which came out"},
		{name: "never published", edit: edit(func(r *release) { r.Published = time.Time{} }), want: "claude: release: "},
		{name: "an archive with no time", edit: edit(func(r *release) { r.Assets[0].Updated = time.Time{} }), want: "claude: release: "},
		{name: "a pinned archive that isn't in the release", edit: edit(func(r *release) { r.Assets = r.Assets[1:] }), want: "claude: release: "},
		{name: "no release", edit: map[string]string{"claude-release.json": "not json"}, want: "claude: release: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.out == 0 {
				c.out = 96 * time.Hour
			}
			edit := map[string]string{"codex-release.json": string(must(replies("", pins, now.Add(-96*time.Hour), nil)("codex-release.json", "repos/openai/codex/releases/tags/rust-v0.171.0")))}
			maps.Copy(edit, c.edit)
			err := check(io.Discard, checkout(t, pins), map[string]string{"claude": "2.1.331", "codex": "0.171.0"}, replies(saved20261224, pins, now.Add(-c.out), edit), now)
			if (err == nil) != (c.want == "") || err != nil && (!strings.HasPrefix(err.Error(), c.want) || strings.Contains(err.Error(), "\n")) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// The check reads the pins as rootd does, from both architectures' archives: one that is missing, or of another
// version, fails it.
func TestPins(t *testing.T) {
	good := map[string]string{"claude": "2.1.330", "codex": "0.171.0"}
	for name, c := range map[string]struct{ from, to, want string }{
		"two versions":         {"/v2.1.330/claude-linux-x64", "/v2.1.331/claude-linux-x64", "claude: image/task pins 2.1.331 and 2.1.330"},
		"another vendor's":     {"https://github.com/openai/codex/", "https://github.com/someone/codex/", "codex: image/task pins 0 archives"},
		"another product's":    {"/rust-v0.171.0/", "/ts-v0.171.0/", "codex: image/task pins 0 archives"},
		"a version in no form": {"/rust-v0.171.0/", "/rust-v0.171.0-alpha.1/", "codex: image/task pins 0 archives"},
		"one architecture":     {"/rust-v0.171.0/codex-linux-x64", "/x/codex-linux-x64", "codex: image/task pins 1 archives"},
		"no lock at all":       {"", "", "open "},
	} {
		root := checkout(t, good)
		p := filepath.Join(root, "image/task/mise.lock")
		if c.from == "" {
			os.Remove(p)
		} else {
			b := must(os.ReadFile(p))
			if s := strings.ReplaceAll(string(b), c.from, c.to); s == string(b) || os.WriteFile(p, []byte(s), 0o644) != nil {
				t.Fatalf("%s: nothing changed", name)
			}
		}
		if err := check(io.Discard, root, good, replies(saved20261224, good, now.Add(-96*time.Hour), nil), now); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	for name, v := range taskrun.CLIFloors {
		c := clis[slices.IndexFunc(clis, func(c cli) bool { return c.name == name })]
		as, err := archives("../..")
		if err != nil {
			t.Fatal(err)
		}
		if pin, urls, err := c.pin(as); err != nil || len(urls) != 2 || semver.Compare("v"+pin, "v"+v) < 0 {
			t.Errorf("this checkout's %s: %q %q %v, its floor is %s", name, pin, urls, err, v)
		}
	}
}

// gh reads GitHub page by page, and a read that fails is tried again, three times in all.
func TestGitHub(t *testing.T) {
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "log")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	defer func(d []time.Duration) { delays = d }(delays)
	delays = []time.Duration{0, 0}
	for _, c := range []struct {
		fails int
		want  string // "" is an error
	}{{0, "[1][2]"}, {2, "[1][2]"}, {3, ""}} {
		os.Remove(log)
		script := fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\n[ $(wc -l < %q) -gt %d ] || { echo 'gh: HTTP 502' >&2; exit 1; }\nprintf '[1][2]'\n", log, log, c.fails)
		if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := github("x.json", "advisories?affects=@a/b")
		if string(b) != c.want || (err == nil) != (c.want != "") || err != nil && !strings.Contains(err.Error(), "gh: HTTP 502") {
			t.Errorf("%d failures: %q, %v", c.fails, b, err)
		}
		if l := string(must(os.ReadFile(log))); l != strings.Repeat("api --paginate advisories?affects=@a/b\n", min(c.fails+1, 3)) {
			t.Errorf("%d failures: gh ran %q", c.fails, l)
		}
	}
}

// Whatever the two sources say, the check gives a version and the advisory it fixes, or an error: never a fix lower
// than one an entry it counts names, and never a lower one for an entry more.
func FuzzAdvisoryFloor(f *testing.F) {
	for _, dir := range []string{saved20261224, "testdata/breach"} {
		for _, c := range clis {
			f.Add(c.name, must(os.ReadFile(filepath.Join(dir, c.name+"-vendor.json"))), must(os.ReadFile(filepath.Join(dir, c.name+"-database.json"))), "< 2.1.331", "2.1.331")
		}
	}
	for _, c := range versionTexts {
		f.Add("claude", []byte("[]"), []byte("[]"), c.affected, c.fixed)
	}
	f.Fuzz(func(t *testing.T, name string, vendor, database []byte, affected, fixed string) {
		affected, fixed = strings.ToValidUTF8(affected, "?"), strings.ToValidUTF8(fixed, "?") // as JSON carries them
		i := slices.IndexFunc(clis, func(c cli) bool { return c.name == name })
		if i < 0 {
			return
		}
		c := clis[i]
		feeds := map[string][]byte{name + "-vendor.json": vendor, name + "-database.json": database}
		read := func(file, _ string) ([]byte, error) { return feeds[file], nil }
		fix, id, _, err := c.fix(io.Discard, read)
		if err == nil && fix != "" && (!semver.IsValid("v"+fix) || !ghsa.MatchString(id)) {
			t.Fatalf("the fix is %q, by %q", fix, id)
		}
		one := fixOf(fixed, affected)
		if one != "" && !semver.IsValid("v"+one) {
			t.Fatalf("%q, %q: fixed in %q", affected, fixed, one)
		}
		more, err2 := json.Marshal([]any{map[string]any{"ghsa_id": "GHSA-2222-3333-4444", "severity": "high", "vulnerabilities": []any{map[string]any{
			"package": map[string]any{"name": c.npm[0]}, "vulnerable_version_range": affected, "patched_versions": fixed}}}})
		if err != nil || err2 != nil {
			return
		}
		feeds[name+"-vendor.json"] = append(slices.Clone(vendor), more...)
		both, _, _, err := c.fix(io.Discard, read)
		if (err == nil) != (one != "") || err == nil && (semver.Compare("v"+both, "v"+one) < 0 || fix != "" && semver.Compare("v"+both, "v"+fix) < 0) {
			t.Fatalf("%q, %q: %q fixes this one, %q the others, %q both (%v)", affected, fixed, one, fix, both, err)
		}
	})
}
