// Command clifloor checks the agent CLIs' versions against the security advisories about them (#122, ARCHITECTURE.md
// §13). For each CLI in the task image it reads its vendor's own advisories and GitHub's advisory database, since each
// has some that the other lacks, and finds the highest version that fixes a high or critical one on Linux. It fails
// when the version image/task pins, or the floor compiled into the release (taskrun.CLIFloors), is below that one. It
// also fails when the pinned version came out less than 72 hours ago, so a bad release has time to be found, unless it
// is the lowest version with every fix.
//
//	go run ./hack/clifloor [-fixtures dir]
//
// gh reads GitHub, with the token in GH_TOKEN, and curl the npm registry. With -fixtures, saved replies stand in for
// both: those in testdata/breach hold a made-up advisory above any version for each CLI, so that run must fail.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"agentbox/internal/image/build"
	"agentbox/internal/taskrun"
)

// cli is an agent CLI of the task image, and where its advisories and releases are.
type cli struct {
	name  string   // its key in taskrun.CLIFloors
	repo  string   // the vendor's: its security advisories, and the releases image/task pins archives of
	tag   string   // a release's tag, before the version; "": image/task pins the npm package of each platform
	npm   []string // its packages in the advisory database: today's first, then its builds for the image, and older names
	other []string // the names of other products in the vendor's advisories; any name not here counts as the CLI's
}

var clis = []cli{
	{"claude", "anthropics/claude-code", "v", []string{"@anthropic-ai/claude-code", "@anthropic-ai/claude-code-linux-arm64", "@anthropic-ai/claude-code-linux-x64"},
		[]string{"Claude Desktop", "Claude Code for VSCode", "Claude Code [Beta]"}},
	{"codex", "openai/codex", "rust-v", []string{"@openai/codex"}, []string{"Codex IDE Extension"}}, // its builds are versions of that one package
	{"opencode", "anomalyco/opencode", "", []string{"@opencode/cli", "@opencode/cli-linux-arm64", "@opencode/cli-linux-x64-baseline", "opencode-ai"}, nil},
}

// leftOut are the advisories that don't count, each with the reason, once a person has read them. No advisory has a
// field for the systems it is about, so every other one counts as one for Linux.
var leftOut = map[string]string{
	"GHSA-5xjx-9qx6-jcrv": "macOS alone: a race in the Edit tool, which its text describes on that system only",
}

const cooldown = 72 * time.Hour

// reader gives GitHub's reply to a GET of path, or the npm registry's of a URL there. file is the name the reply has
// among saved ones.
type reader func(file, path string) ([]byte, error)

func main() {
	fixtures := flag.String("fixtures", "", "read the replies saved in this directory, not GitHub and npm")
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	read := live
	if *fixtures != "" {
		read = saved(*fixtures)
	}
	if err := check(os.Stdout, ".", taskrun.CLIFloors, read, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "clifloor: "+strings.ReplaceAll(err.Error(), "\n", "\nclifloor: "))
		os.Exit(1)
	}
}

// check checks each CLI's pin, in the repository at root, and its floor. It joins what is wrong with each of them, one
// line each.
func check(out io.Writer, root string, floors map[string]string, read reader, now time.Time) error {
	as, err := archives(root)
	if err != nil {
		return err
	}
	var bad []error
	for _, c := range clis {
		for _, e := range c.check(out, as, floors[c.name], read, now) {
			bad = append(bad, fmt.Errorf("%s: %w", c.name, e))
		}
	}
	return errors.Join(bad...)
}

func (c cli) check(out io.Writer, as map[string][]build.Archive, floor string, read reader, now time.Time) (bad []error) {
	pin, urls, err := c.pin(as)
	if err != nil {
		return []error{err}
	}
	fix, id, n, err := c.fix(out, read)
	if err != nil {
		return []error{err}
	}
	fmt.Fprintf(out, "clifloor: %s: pin %s, floor %s, high or critical advisories: %d, highest fix %s\n", c.name, pin, floor, n, cmp.Or(fix, "none"))
	if below(pin, fix) {
		bad = append(bad, fmt.Errorf("image/task pins %s, below %s, which fixes %s: pin that version now, without the 72 hours", pin, fix, id))
	}
	if below(floor, fix) {
		bad = append(bad, fmt.Errorf("taskrun.CLIFloors has %s, below %s, which fixes %s: raise the floor to it", floor, fix, id))
	}
	if len(bad) > 0 || pin == fix {
		return bad
	}
	at, err := c.cameOut(read, pin, urls)
	if err != nil {
		return []error{fmt.Errorf("release: %w", err)}
	}
	when := at.UTC().Format(time.RFC3339)
	fmt.Fprintf(out, "clifloor: %s: %s came out %s\n", c.name, pin, when)
	// shortcut: the fix fixOf takes from "<= 1.2.3" may be a version that never came out, and then the next one waits its
	// 72 hours too; read the vendor's list of releases if that ever holds up a fix.
	if now.Sub(at) < cooldown {
		return []error{fmt.Errorf("image/task pins %s, which came out %s: a version waits 72 hours, unless it is the lowest one with every fix", pin, when)}
	}
	return nil
}

func below(v, fix string) bool { return fix != "" && semver.Compare("v"+v, "v"+fix) < 0 }

var arches = []string{"amd64", "arm64"}

// archives are the task image's pinned archives for each architecture, read as rootd reads them.
func archives(root string) (map[string][]build.Archive, error) {
	c := build.Context{Files: map[string][]byte{}}
	for _, f := range []string{"mise.lock", "archives"} {
		b, err := os.ReadFile(filepath.Join(root, build.Dir, f))
		if err != nil {
			return nil, err
		}
		c.Files[f] = b
	}
	all := map[string][]build.Archive{}
	for _, arch := range arches {
		as, err := c.Archives(arch)
		if err != nil {
			return nil, err
		}
		all[arch] = as
	}
	return all, nil
}

// pin is the version of c that as holds, one archive for each architecture, and their URLs.
func (c cli) pin(as map[string][]build.Archive) (version string, urls []string, err error) {
	re := regexp.MustCompile(`^https://github\.com/` + regexp.QuoteMeta(c.repo+"/releases/download/"+c.tag) + `(` + xyz + `)/`)
	if c.tag == "" {
		re = regexp.MustCompile(`^` + regexp.QuoteMeta(registry+c.npm[0]) + `-linux-[a-z0-9-]+/-/[a-z0-9-]+-(` + xyz + `)\.tgz$`)
	}
	for _, arch := range arches {
		n := 0
		for _, a := range as[arch] {
			if m := re.FindStringSubmatch(a.URL); m != nil {
				if version != "" && m[1] != version {
					return "", nil, fmt.Errorf("image/task pins %s and %s", version, m[1])
				}
				n, version, urls = n+1, m[1], append(urls, a.URL)
			}
		}
		if n != 1 {
			return "", nil, fmt.Errorf("image/task pins %d archives of it for %s, want one", n, arch)
		}
	}
	return version, urls, nil
}

// advisory is the part clifloor reads of one in the vendor's list or in the database.
type advisory struct {
	ID        string `json:"ghsa_id"`
	Severity  string `json:"severity"`
	Withdrawn string `json:"withdrawn_at"`
	Vulns     []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Affected string `json:"vulnerable_version_range"`
		Patched  string `json:"patched_versions"`      // the vendor's
		First    string `json:"first_patched_version"` // the database's
	} `json:"vulnerabilities"`
}

var ghsa = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)

// fix is the lowest version of c that has the fix of every high or critical advisory about it, and an advisory that
// needs it, or "" when there is none. n counts them. One with no severity counts, and one that clifloor can't read is
// an error, so a person sees it.
func (c cli) fix(out io.Writer, read reader) (fix, id string, n int, err error) {
	seen := map[string]bool{} // an advisory is often in both
	// By its default, the database leaves out its malware entries. They are about bad releases on npm, which the 72
	// hours and the pins' SHA-256 are for.
	for _, f := range [][2]string{
		{"vendor", "repos/" + c.repo + "/security-advisories?state=published&per_page=100"},
		{"database", "advisories?ecosystem=npm&affects=" + strings.Join(c.npm, ",") + "&per_page=100"},
	} {
		b, err := read(c.name+"-"+f[0]+".json", f[1])
		if err != nil {
			return "", "", 0, fmt.Errorf("%s: %w", f[0], err)
		}
		as, err := lists(b)
		if err != nil {
			return "", "", 0, fmt.Errorf("%s: %w", f[0], err)
		}
		for _, a := range as {
			if a.Severity == "low" || a.Severity == "medium" || a.Withdrawn != "" {
				continue
			}
			if !ghsa.MatchString(a.ID) {
				return "", "", 0, fmt.Errorf("%s advisory %.40q: no id clifloor reads", f[0], a.ID)
			}
			if why := leftOut[a.ID]; why != "" {
				fmt.Fprintf(out, "clifloor: %s: %s advisory %s left out: %s\n", c.name, f[0], a.ID, why)
				continue
			}
			if len(a.Vulns) == 0 {
				return "", "", 0, fmt.Errorf("%s advisory %s: it names no package", f[0], a.ID)
			}
			for _, v := range a.Vulns {
				if f[0] == "vendor" && slices.Contains(c.other, v.Package.Name) || f[0] == "database" && !slices.Contains(c.npm, v.Package.Name) {
					continue
				}
				fixed := v.Patched + v.First
				one := fixOf(fixed, v.Affected)
				if one == "" {
					return "", "", 0, fmt.Errorf("%s advisory %s: %.80q for %.80q: no fixed version clifloor reads", f[0], a.ID, fixed, v.Affected)
				}
				if seen[a.ID] = true; fix == "" || below(fix, one) {
					fix, id = one, a.ID
				}
			}
		}
	}
	return fix, id, len(seen), nil
}

// lists are the advisories in b, one or more JSON lists: gh prints one for each page, or one of all of them.
func lists(b []byte) ([]advisory, error) {
	var all []advisory
	d := json.NewDecoder(bytes.NewReader(b))
	for i := 0; ; i++ {
		var as []advisory
		if err := d.Decode(&as); err == io.EOF && i > 0 {
			return all, nil
		} else if err != nil {
			return nil, err
		} else if as == nil {
			return nil, errors.New("null, not a list of advisories")
		}
		all = append(all, as...)
	}
}

const xyz = `(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}`

// bound is a version in an advisory's text, with the comparison before it.
var bound = regexp.MustCompile(`(<=|>=|<|>|=|)\s*v?(` + xyz + `)`)

// fixOf is the lowest version a vulnerability's own texts say is fixed: the highest of the ones fixed names ("1.2.3" or
// "1.2.3 and above"), and of the ends of the ranges affected gives, each of which is fixed itself ("< 1.2.3") or in the
// next patch ("<= 1.2.3" and a lone "1.2.3"). It is "" when they name none, or a range starts at that version or later,
// and so has no fix. It is "" too when they hold any other word or sign: one can change what a version means
// ("~1.2.3", "1.2.3 and later").
func fixOf(fixed, affected string) string {
	best, start := "", ""
	for i, text := range []string{strings.ReplaceAll(fixed, "and above", ""), affected} {
		if strings.Trim(bound.ReplaceAllString(text, ""), " ,|") != "" {
			return ""
		}
		for _, m := range bound.FindAllStringSubmatch(text, -1) {
			v := m[2]
			switch op := m[1]; {
			case i == 0 && (op == "<" || op == "<="):
				return "" // a fix has no upper end
			case i == 0 && op == ">", i == 1 && (op == "<=" || op == "=" || op == ""):
				v = next(v)
			case i == 1 && op != "<": // where a range starts
				if start == "" || below(start, v) {
					start = v
				}
				continue
			}
			if best == "" || below(best, v) {
				best = v
			}
		}
	}
	if start != "" && !below(start, best) {
		return ""
	}
	return best
}

// next is the patch version after v.
func next(v string) string {
	i := strings.LastIndexByte(v, '.') + 1
	n, _ := strconv.Atoi(v[i:])
	return v[:i] + strconv.Itoa(n+1)
}

// release is the part clifloor reads of one.
type release struct {
	Published time.Time      `json:"published_at"`
	Assets    []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	URL     string    `json:"browser_download_url"`
	Updated time.Time `json:"updated_at"`
}

// cameOut is when version v of c came out with the archives at urls: the newest of its GitHub release's own time and
// theirs, since a vendor's account can put an archive in an old release, or of the packages' times on npm.
func (c cli) cameOut(read reader, v string, urls []string) (time.Time, error) {
	if c.tag == "" {
		return c.onNPM(read, v, urls)
	}
	b, err := read(c.name+"-release.json", "repos/"+c.repo+"/releases/tags/"+c.tag+v)
	if err != nil {
		return time.Time{}, err
	}
	var r release
	if err := json.Unmarshal(b, &r); err != nil {
		return time.Time{}, err
	}
	at := r.Published
	if at.IsZero() {
		return time.Time{}, errors.New("it has no time")
	}
	for _, u := range urls {
		i := slices.IndexFunc(r.Assets, func(a releaseAsset) bool { return a.URL == u })
		if i < 0 || r.Assets[i].Updated.IsZero() {
			return time.Time{}, fmt.Errorf("it has no archive at %s, or no time for it", u)
		}
		if t := r.Assets[i].Updated; t.After(at) {
			at = t
		}
	}
	return at, nil
}

const registry = "https://registry.npmjs.org/"

// onNPM is when npm got the newest of version v of the packages at urls. npm takes a version once, so it is of these bytes.
func (c cli) onNPM(read reader, v string, urls []string) (at time.Time, err error) {
	for _, u := range urls {
		pkg, _, _ := strings.Cut(u, "/-/")
		b, err := read(c.name+"-npm-"+pkg[strings.LastIndexByte(pkg, '/')+1:]+".json", pkg)
		if err != nil {
			return at, err
		}
		var p struct {
			Time map[string]time.Time `json:"time"`
		}
		if err := json.Unmarshal(b, &p); err != nil {
			return at, err
		}
		t := p.Time[v]
		if t.IsZero() {
			return at, fmt.Errorf("%s has no time for %s", pkg, v)
		}
		if t.After(at) {
			at = t
		}
	}
	return at, nil
}

func saved(dir string) reader {
	return func(file, _ string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, file)) }
}

// delays are the waits before a second and a third try.
var delays = []time.Duration{5 * time.Second, 20 * time.Second}

// live reads GitHub with gh, and the npm registry, which wants no token, with curl.
func live(_, path string) ([]byte, error) {
	args := []string{"gh", "api", "--paginate", path}
	if strings.HasPrefix(path, registry) {
		args = []string{"curl", "-fsS", path}
	}
	for i := 0; ; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		b, err := exec.CommandContext(ctx, args[0], args[1:]...).Output()
		cancel()
		if err == nil {
			return b, nil
		}
		if x := (*exec.ExitError)(nil); errors.As(err, &x) {
			err = fmt.Errorf("%s: %w: %.500q", strings.Join(args, " "), err, x.Stderr)
		}
		if i == len(delays) {
			return nil, err
		}
		time.Sleep(delays[i])
	}
}
