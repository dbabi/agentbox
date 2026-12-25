package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"

	"agentbox/internal/taskrun"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// checkout is a repository whose image/task pins these CLI versions: in mise.lock, as mise writes it, or in archives.
func checkout(t *testing.T, versions map[string]string) string {
	t.Helper()
	root, sum := t.TempDir(), strings.Repeat("a", 64)
	var lock, pins strings.Builder
	lock.WriteString("lockfile_version = 4\n")
	fmt.Fprintf(&pins, "%s all https://e.example/npm-1.0.0.tgz\n", sum)
	for _, c := range clis {
		v := versions[c.name]
		if c.tag == "" {
			fmt.Fprintf(&pins, "%s arm64 %s\n%s amd64 %s\n", sum, asset(c, v, "linux-arm64"), sum, asset(c, v, "linux-x64-baseline"))
			continue
		}
		fmt.Fprintf(&lock, "\n[[tools.%s]]\nversion = %q\n", c.name, v)
		for _, p := range []string{"linux-arm64", "linux-x64"} {
			fmt.Fprintf(&lock, "\n[tools.%s.\"platforms.%s\"]\nchecksum = \"sha256:%s\"\nurl = %q\n", c.name, p, sum, asset(c, v, p))
		}
	}
	if err := errors.Join(os.MkdirAll(filepath.Join(root, "image/task"), 0o755), os.WriteFile(filepath.Join(root, "image/task/mise.lock"), []byte(lock.String()), 0o644),
		os.WriteFile(filepath.Join(root, "image/task/archives"), []byte(pins.String()), 0o644)); err != nil {
		t.Fatal(err)
	}
	return root
}

func asset(c cli, version, platform string) string {
	if c.tag == "" {
		return registry + c.npm[0] + "-" + platform + "/-/" + path.Base(c.npm[0]) + "-" + platform + "-" + version + ".tgz"
	}
	return "https://github.com/" + c.repo + "/releases/download/" + c.tag + version + "/" + c.name + "-" + platform + ".tar.gz"
}

// replies serves the advisories saved in dir, and in place of a file in edit its text. Each CLI's release is one of
// version v[name] whose archives and release came out at out, or packages that npm got then.
func replies(dir string, v map[string]string, out time.Time, edit map[string]string) reader {
	return func(file, url string) ([]byte, error) {
		if s, ok := edit[file]; ok {
			return []byte(s), nil
		}
		name, kind, _ := strings.Cut(strings.TrimSuffix(file, ".json"), "-")
		pkg, npm := strings.CutPrefix(kind, "npm-")
		if kind != "release" && !npm {
			return os.ReadFile(filepath.Join(dir, file))
		}
		c := clis[slices.IndexFunc(clis, func(c cli) bool { return c.name == name })]
		if npm {
			if want := registry + path.Dir(c.npm[0]) + "/" + pkg; url != want {
				return nil, fmt.Errorf("%s asks for %s, want %s", file, url, want)
			}
			return json.Marshal(map[string]any{"name": pkg, "time": map[string]time.Time{"created": now.Add(-9999 * time.Hour), "0.0.1": now, v[name]: out}})
		}
		if want := "repos/" + c.repo + "/releases/tags/" + c.tag + v[name]; url != want {
			return nil, fmt.Errorf("%s asks for %s, want %s", file, url, want)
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
// the one of 2.1.251 is for macOS alone and the one of 1.15962.0 for Claude Desktop, 0.39.0 for Codex, and 2.2.6 for
// opencode, whose npm package had another name before 2.0.0.
func TestAdvisoryFloor(t *testing.T) {
	entry := func(id, severity, pkg, affected, fixed string) string {
		return fmt.Sprintf(`{"ghsa_id":%q,"severity":%q,"withdrawn_at":null,"vulnerabilities":[{"package":{"ecosystem":"npm","name":%q},"vulnerable_version_range":%q,"patched_versions":%q}]}`,
			id, severity, pkg, affected, fixed)
	}
	db := func(id, severity, pkg, affected, fixed string) string {
		return strings.Replace(entry(id, severity, pkg, affected, fixed), "patched_versions", "first_patched_version", 1)
	}
	const cc, id = "@anthropic-ai/claude-code", "GHSA-2222-3333-4444"
	pins, floors := map[string]string{"claude": "2.1.330", "codex": "0.171.0", "opencode": "2.6.6"}, map[string]string{"claude": "2.1.317", "codex": "0.171.0", "opencode": "2.6.6"}
	for _, c := range []struct {
		name         string
		pins, floors map[string]string // the ones above, but for these
		edit         map[string]string // replies in place of the saved ones
		want         []string          // in the errors, one line each; none: the check passes
	}{
		{name: "that day's advisories, today's pins"},
		{name: "pins and floors at the highest fixes", pins: map[string]string{"claude": "2.1.179", "codex": "0.39.0", "opencode": "2.2.6"},
			floors: map[string]string{"claude": "2.1.179", "codex": "0.39.0", "opencode": "2.2.6"}},
		{name: "a pin below", pins: map[string]string{"claude": "2.1.178"}, floors: map[string]string{"claude": "2.1.179"},
			want: []string{"claude: image/task pins 2.1.178, below 2.1.179, which fixes GHSA-pq7j-f95f-qfcv"}},
		{name: "a floor below", floors: map[string]string{"codex": "0.38.9"}, want: []string{"codex: taskrun.CLIFloors has 0.38.9, below 0.39.0, which fixes GHSA-w5fx-fh39-j5rw"}},
		{name: "a pin below, from npm", pins: map[string]string{"opencode": "2.2.5"}, want: []string{"opencode: image/task pins 2.2.5, below 2.2.6, which fixes GHSA-6rrh-crf8-pfvx"}},
		{name: "a new one under the CLI's old name", edit: map[string]string{"opencode-database.json": "[" + db(id, "high", "opencode-ai", "< 2.6.7", "2.6.7") + "]"},
			want: []string{"opencode: image/task pins 2.6.6, below 2.6.7", "opencode: taskrun.CLIFloors has 2.6.6, below 2.6.7"}},
		{name: "a new one on the package that the image pins", edit: map[string]string{"opencode-database.json": "[" + db(id, "high", "@opencode/cli-linux-arm64", "< 2.6.7", "2.6.7") + "]"},
			want: []string{"opencode: image/task pins 2.6.6, below 2.6.7", "opencode: taskrun.CLIFloors has 2.6.6, below 2.6.7"}},
		{name: "a new one on the amd64 build's package", edit: map[string]string{"claude-database.json": "[" + db(id, "high", cc+"-linux-x64", "< 2.1.331", "2.1.331") + "]"},
			want: []string{"claude: image/task pins 2.1.330, below 2.1.331", "claude: taskrun.CLIFloors has 2.1.317, below 2.1.331"}},
		{name: "a new one on the arm64 build's package", edit: map[string]string{"claude-database.json": "[" + db(id, "high", cc+"-linux-arm64", "< 2.1.331", "2.1.331") + "]"},
			want: []string{"claude: image/task pins 2.1.330, below 2.1.331", "claude: taskrun.CLIFloors has 2.1.317, below 2.1.331"}},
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
		{name: "a range in no form it reads", edit: map[string]string{"codex-database.json": "[" + db(id, "high", "@openai/codex", "0.160.0 and later", "") + "]"}, want: []string{"codex: database advisory " + id + `: "" for "0.160.0 and later"`}},
		{name: "a second range with no fix", edit: map[string]string{"codex-database.json": "[" + db(id, "high", "@openai/codex", "< 0.40.0, >= 0.170.0", "0.40.0") + "]"}, want: []string{"codex: database advisory " + id}},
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
	{"> 0.2.116 < 1.0.24", "1.0.24 and above", "1.0.24"}, {"0.2.0 <= 0.38.0", "0.39.0", "0.39.0"},
	{">=1.14.30", "1.18.22", "1.18.22"}, {">= 1.0.0, < 1.0.5, >= 2.0.0", "2.0.3", "2.0.3"}, {">= 1.0.0 < 1.0.5 || >= 1.1.0 < 1.1.7", "", "1.1.7"},
	{"<= 0.23.0", "", "0.23.1"}, {"= 1.2.3", "", "1.2.4"}, {"1.2.3", "", "1.2.4"}, {"", "> 1.2.3", "1.2.4"}, {"", ">= 1.2.3", "1.2.3"}, // no fix named: the next patch
	{"< 1.0.5, >= 1.1.0, < 1.1.7", "1.0.5, 1.1.7", "1.1.7"}, {">= 1.1.0, < 1.1.7, < 1.0.5", "1.1.7, 1.0.5", "1.1.7"}, {"<= 1.2.9", "1.2.3", "1.2.10"}, // the highest
	{"", "< 1.2.3", ""}, {"", "<= 1.2.3", ""}, {">= 1.2.3", "", ""}, {"", "", ""}, {"*", "", ""}, // no end
	{">= 1.0.0, < 1.0.5, >= 2.0.0", "", ""}, {"< 1.0.5, >= 2.0.0", "1.0.5", ""}, {">= 1.0.5", "1.0.5", ""}, {"> 1.0.5", "1.0.5", ""}, {">= 2.0.0, >= 1.0.0, < 1.0.5", "1.0.5", ""}, // a range that starts at the fix or later
	{"~2.6.0", "", ""}, {"^2.6.0", "", ""}, {"2.6.0 and later", "", ""}, {"2.6.0 and above", "", ""}, {"2.6.0 - 2.6.6", "", ""}, {"!= 2.6.3", "", ""}, {"≥ 2.6.0", "", ""}, {"=> 2.6.0", "", ""}, {"=< 2.6.6", "2.6.6", ""}, // a sign or a word it doesn't know
	{"<= 2.6.6", "none yet", ""}, {"< 2.6.6", "not 2.6.6", ""}, {"> 0.1.1 [Beta] < 0.1.9 [Beta]", " 0.1.9 [Beta] and above", ""},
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
	pins := map[string]string{"claude": "2.1.331", "codex": "0.171.0", "opencode": "2.6.6"}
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
		out  time.Duration // how long ago Claude Code's release came out; the others' came out 96 hours ago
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
		{name: "one platform's package on npm for an hour", edit: map[string]string{"opencode-npm-cli-linux-x64-baseline.json": `{"time":{"2.6.6":"2026-12-24T11:00:00Z"}}`}, want: "opencode: image/task pins 2.6.6, which came out 2026-12-24T11:00:00Z"},
		{name: "a package without that version", edit: map[string]string{"opencode-npm-cli-linux-arm64.json": `{"time":{"2.6.5":"2026-12-01T00:00:00Z"}}`}, want: "opencode: release: https://registry.npmjs.org/@opencode/cli-linux-arm64 has no time for 2.6.6"},
		{name: "no package", edit: map[string]string{"opencode-npm-cli-linux-arm64.json": "not json"}, want: "opencode: release: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.out == 0 {
				c.out = 96 * time.Hour
			}
			old, edit := replies("", pins, now.Add(-96*time.Hour), nil), map[string]string{}
			for file, url := range map[string]string{"codex-release.json": "repos/openai/codex/releases/tags/rust-v0.171.0",
				"opencode-npm-cli-linux-arm64.json":        "https://registry.npmjs.org/@opencode/cli-linux-arm64",
				"opencode-npm-cli-linux-x64-baseline.json": "https://registry.npmjs.org/@opencode/cli-linux-x64-baseline"} {
				edit[file] = string(must(old(file, url)))
			}
			maps.Copy(edit, c.edit)
			err := check(io.Discard, checkout(t, pins), pins, replies(saved20261224, pins, now.Add(-c.out), edit), now)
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
	good := map[string]string{"claude": "2.1.330", "codex": "0.171.0", "opencode": "2.6.6"}
	for name, c := range map[string]struct{ from, to, want string }{
		"two versions, npm":    {"-x64-baseline-2.6.6.tgz", "-x64-baseline-2.6.7.tgz", "opencode: image/task pins 2.6.7 and 2.6.6"},
		"another npm package":  {"/@opencode/cli-linux-arm64/", "/@opencode/sdk-linux-arm64/", "opencode: image/task pins 0 archives of it for arm64"},
		"another system's":     {"/@opencode/cli-linux-arm64/", "/@opencode/cli-darwin-arm64/", "opencode: image/task pins 0 archives of it for arm64"},
		"another registry":     {"https://registry.npmjs.org/@opencode/cli-linux-arm64/", "https://npm.example/@opencode/cli-linux-arm64/", "opencode: image/task pins 0 archives of it for arm64"},
		"a beta, npm":          {"-linux-arm64-2.6.6.tgz", "-linux-arm64-2.6.6-beta.1.tgz", "opencode: image/task pins 0 archives of it for arm64"},
		"two for one, npm":     {" arm64 https://registry.npmjs.org/@opencode/", " amd64 https://registry.npmjs.org/@opencode/", "opencode: image/task pins 2 archives of it for amd64"},
		"two versions":         {"/v2.1.330/claude-linux-x64", "/v2.1.331/claude-linux-x64", "claude: image/task pins 2.1.331 and 2.1.330"},
		"another vendor's":     {"https://github.com/openai/codex/", "https://github.com/someone/codex/", "codex: image/task pins 0 archives"},
		"another product's":    {"/rust-v0.171.0/", "/ts-v0.171.0/", "codex: image/task pins 0 archives"},
		"a version in no form": {"/rust-v0.171.0/", "/rust-v0.171.0-alpha.1/", "codex: image/task pins 0 archives"},
		"one architecture":     {"/rust-v0.171.0/codex-linux-x64", "/x/codex-linux-x64", "codex: image/task pins 0 archives of it for amd64"},
		"no lock at all":       {"", "", "open "},
	} {
		root := checkout(t, good)
		p := filepath.Join(root, "image/task/mise.lock")
		if strings.HasPrefix(c.want, "opencode") {
			p = filepath.Join(root, "image/task/archives")
		}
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
		pin, urls, err := c.pin(as)
		if err != nil || len(urls) != 2 || semver.Compare("v"+pin, "v"+v) < 0 {
			t.Errorf("this checkout's %s: %q %q %v, its floor is %s", name, pin, urls, err, v)
		}
		for _, u := range urls {
			if pkg, _, npm := strings.Cut(strings.TrimPrefix(u, registry), "/-/"); npm && !slices.Contains(c.npm, pkg) {
				t.Errorf("this checkout pins %s, and the check asks the advisory database about %q", pkg, c.npm)
			}
		}
	}
}

// gh reads GitHub page by page, and curl the npm registry. A read that fails is tried again, three times in all.
func TestLive(t *testing.T) {
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "log")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	defer func(d []time.Duration) { delays = d }(delays)
	delays = []time.Duration{0, 0}
	for _, c := range []struct {
		fails            int
		tool, path, args string
		want             string // "" is an error
	}{
		{0, "gh", "advisories?affects=@a/b", "api --paginate advisories?affects=@a/b", "[1][2]"},
		{2, "gh", "advisories?affects=@a/b", "api --paginate advisories?affects=@a/b", "[1][2]"},
		{3, "gh", "advisories?affects=@a/b", "api --paginate advisories?affects=@a/b", ""},
		{2, "curl", "https://registry.npmjs.org/@a/b", "-fsS https://registry.npmjs.org/@a/b", "[1][2]"},
		{3, "curl", "https://registry.npmjs.org/@a/b", "-fsS https://registry.npmjs.org/@a/b", ""},
	} {
		os.Remove(log)
		script := fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\n[ $(wc -l < %q) -gt %d ] || { echo 'HTTP 502' >&2; exit 1; }\nprintf '[1][2]'\n", log, log, c.fails)
		if err := os.WriteFile(filepath.Join(bin, c.tool), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := live("x.json", c.path)
		if string(b) != c.want || (err == nil) != (c.want != "") || err != nil && !strings.Contains(err.Error(), "HTTP 502") {
			t.Errorf("%s, %d failures: %q, %v", c.tool, c.fails, b, err)
		}
		if l := string(must(os.ReadFile(log))); l != strings.Repeat(c.args+"\n", min(c.fails+1, 3)) {
			t.Errorf("%s, %d failures: it ran %q", c.tool, c.fails, l)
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
