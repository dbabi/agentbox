package depcheck

import (
	"cmp"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// npm's rules here are those of npm 11.21.3, which the task image has: arborist 9.9.4, npm-package-arg 13.0.2,
// hosted-git-info 9.0.3, pacote 21.5.2 and ssri 13.0.1.

// npmPackage is an entry of a lockfile's packages, npmDep one of its dependencies. Each has only the names that npm
// reads there: a link in dependencies, for one, means nothing.
type npmPackage struct {
	// npm never writes these three, but it goes by them: it clones a git source in _resolved and checks no integrity
	OldResolved   npmNever `json:"_resolved"`
	OldIntegrity  npmNever `json:"_integrity"`
	OldShrinkwrap npmNever `json:"_hasShrinkwrap"`

	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Resolved      npmText           `json:"resolved"`
	Integrity     string            `json:"integrity"`
	Link          bool              `json:"link"`
	InBundle      bool              `json:"inBundle"`
	HasShrinkwrap bool              `json:"hasShrinkwrap"`
	Requests      map[string]string `json:"dependencies"`
	Dev           map[string]string `json:"devDependencies"`
	Optional      map[string]string `json:"optionalDependencies"`
	Peer          map[string]string `json:"peerDependencies"`
}

type npmDep struct {
	Version      string             `json:"version"`
	Resolved     npmText            `json:"resolved"`
	Integrity    string             `json:"integrity"`
	From         string             `json:"from"`
	Bundled      bool               `json:"bundled"`
	Requests     map[string]string  `json:"requires"`
	Dependencies map[string]*npmDep `json:"dependencies"`
}

// npmNever makes a file that has its name an error.
type npmNever struct{}

func (*npmNever) UnmarshalJSONFrom(*jsontext.Decoder) error {
	return errors.New("npm never writes this name")
}

// npmText is a text that can be missing. false counts as missing, as in npm.
type npmText struct {
	text string
	ok   bool
}

func (t *npmText) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	switch d.PeekKind() {
	case 'f', 'n':
		return d.SkipValue()
	}
	t.ok = true
	return jsonv2.UnmarshalDecode(d, &t.text)
}

// unmarshal decodes b with the module's defaults: names match with their case, and a name twice in an object, a byte
// order mark and bad UTF-8 are errors.
func unmarshal(b []byte, to any) error {
	err := jsonv2.Unmarshal(b, to)
	if err == nil {
		return nil
	}
	var at int64
	var syn *jsontext.SyntacticError
	var sem *jsonv2.SemanticError
	switch {
	case errors.As(err, &syn):
		at = syn.ByteOffset
	case errors.As(err, &sem):
		at = sem.ByteOffset
	}
	return &Error{syntax, lineAt(b, int(at))}
}

// NPMLock reads a package-lock.json or an npm-shrinkwrap.json of version 1, 2 or 3. A package's File is its folder,
// relative to the lockfile's. The source "bundled" is only the lockfile's word that the package comes with another one:
// npm can fetch it if that one doesn't bring it.
//
// A request for anything but a version or a range is a pin of its own, with no File: for a tarball, a folder, a git
// repository or a tag. If the package's entry comes from elsewhere, npm can take what the request names, and "npm ci" goes
// on when the version is the same.
func NPMLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).npmLock) }

func (l *list) npmLock(b []byte) error {
	var v struct {
		LockfileVersion jsontext.Value `json:"lockfileVersion"`
	}
	if err := unmarshal(b, &v); err != nil {
		return err
	}
	switch string(v.LockfileVersion) {
	case "1", "2", "3":
	default:
		return &Error{Reason: badFormat} // before the rest is read, which a newer version can hold in another form
	}
	var in struct {
		Packages     map[string]*npmPackage `json:"packages"`
		Dependencies map[string]*npmDep     `json:"dependencies"`
	}
	if err := unmarshal(b, &in); err != nil {
		return err
	}
	t := &npmTree{list: l, packages: in.Packages, at: map[string]Pin{}, requested: map[Pin]bool{}}
	if err := t.addPackages(); err != nil {
		return err
	}
	return t.addDeps("", nil, in.Dependencies)
}

// npmTree is a lockfile's packages, and the pins so far by their folder, in lower case from its first node_modules on.
// requested has the requests that are pins.
type npmTree struct {
	*list
	packages  map[string]*npmPackage
	at        map[string]Pin
	requested map[Pin]bool
}

// put adds the pin of the package in a folder. Two links to one folder can both list what lies in it, which is then one
// pin. Of two packages in one node_modules whose names differ only in case npm keeps one, so they are an error.
func (t *npmTree) put(folder string, p Pin) error {
	if inside(strings.TrimSuffix(folder, "/")) {
		p.File = folder
	}
	if t.inShrinkwrap(folder) {
		p.Hash = ""
	}
	at := strings.Index("/"+folder, "/node_modules/")
	key := folder[:at] + strings.ToLower(folder[at:])
	if q, ok := t.at[key]; ok {
		if p != q {
			return &Error{Reason: syntax}
		}
		return nil
	}
	t.at[key] = p
	return t.add(0, p)
}

// inShrinkwrap says whether a package around a folder has an npm-shrinkwrap.json in its tarball. npm goes by that one for
// all that lies below the package, and checks no hash of this lockfile there.
func (t *npmTree) inShrinkwrap(folder string) bool {
	for {
		at := strings.LastIndex(folder, "/node_modules/")
		if at < 0 {
			return false
		}
		folder = folder[:at]
		if p := t.packages[folder]; p != nil && p.HasShrinkwrap {
			return true
		}
	}
}

// addRequests adds the requests of a package that aren't for a version or a range, each once.
func (t *npmTree) addRequests(lists ...map[string]string) error {
	for _, requests := range lists {
		for _, name := range slices.Sorted(maps.Keys(requests)) {
			p := Pin{Name: name, Version: from("", requests[name])}
			if isRange(requests[name]) || t.requested[p] {
				continue
			}
			t.requested[p] = true
			if !npmName(name) {
				return &Error{Reason: syntax}
			}
			if err := t.add(0, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// isRange says whether a request is surely for a version or a range, of the package or of another one by an alias. npm
// takes a version of more than 256 bytes for a tag.
func isRange(request string) bool {
	return request == "" || len(request) <= 256 && reRange.MatchString(request) && !reTarball.MatchString(request)
}

// addPackages adds the entries of packages. The key of each is the path of its folder.
func (t *npmTree) addPackages() error {
	bad := &Error{Reason: syntax}
	keys := slices.Sorted(maps.Keys(t.packages))
	for _, key := range keys {
		p := t.packages[key]
		if p == nil || key != "" && path.Clean(key) != key || key == "." || strings.HasPrefix(key, "/") {
			return bad
		}
		if err := t.addRequests(p.Requests, p.Dev, p.Optional, p.Peer); err != nil {
			return err
		}
		at := strings.LastIndex("/"+key, "/node_modules/")
		target := "" // of a link
		if p.Link {
			if target = path.Clean(p.Resolved.text); target == "." {
				target = "" // the project
			}
			// npm fails on a link whose target has no entry or is a link. It installs none outside a node_modules, and it
			// drops an entry below a link: what lies there is below the link's target
			to := t.packages[target]
			if at < 0 || !p.Resolved.ok || to == nil || to.Link || holds(keys, key) {
				return bad
			}
		}
		if at < 0 {
			continue // the project, a workspace or the target of a link: its files are the project's own
		}
		name := key[at+len("node_modules/"):]
		if len(name) <= maxText && reInPackage.MatchString(name) {
			continue // a folder that came with the package around it: npm makes links to it, but never fetches it
		}
		pin := Pin{Name: name, Version: from("", "file:"+target)}
		if !p.Link { // npm reads no name, no version and no integrity in the entry of a link
			pin.Name = cmp.Or(p.Name, name)
			top, _, _ := strings.Cut(key, "/node_modules/")
			outer := t.packages[top] // p itself, if it lies in no other package
			bundled := p.InBundle && (outer == nil || !outer.InBundle)
			source, hash, ok := locked(p.Resolved.text, p.Integrity, pin.Name, p.Version, bundled)
			if !ok || !npmName(pin.Name) || !npmVersion(p.Version) {
				return bad
			}
			pin.Version, pin.Hash = from(p.Version, source), hash
		}
		if !npmName(name) || len(key) >= maxText {
			return bad
		}
		if err := t.put(key+"/", pin); err != nil {
			return err
		}
	}
	return nil
}

// holds says whether one of the sorted keys lies below a folder.
func holds(keys []string, folder string) bool {
	i, _ := slices.BinarySearch(keys, folder+"/")
	return i < len(keys) && strings.HasPrefix(keys[i], folder+"/")
}

// addDeps adds the entries of a dependencies that packages lacks, and those nested in them. They lie in the
// node_modules of the folder in. outer is the project's own entry around them, or nil if they are the project's own.
func (t *npmTree) addDeps(in string, outer *npmDep, deps map[string]*npmDep) error {
	if path.Clean(in) == "." {
		outer = nil // a link can lead back to the project
	}
	for _, name := range slices.Sorted(maps.Keys(deps)) {
		d := deps[name]
		if d == nil || !npmName(name) {
			return &Error{Reason: syntax}
		}
		folder := path.Join(in, "node_modules", name) + "/"
		if len(folder) > maxText {
			return &Error{Reason: syntax}
		}
		below, top := folder, cmp.Or(outer, d)
		if p := t.packages[folder[:len(folder)-1]]; p != nil {
			if p.Link {
				below = p.Resolved.text
			}
		} else {
			pin, err := d.pin(name, d.Bundled && !top.Bundled)
			if err != nil {
				return err
			}
			if err := t.put(folder, pin); err != nil {
				return err
			}
			if isFolder(d.Version) {
				below = strings.TrimPrefix(d.Version, "file:")
			}
		}
		if err := t.addRequests(d.Requests); err != nil {
			return err
		}
		if err := t.addDeps(below, top, d.Dependencies); err != nil {
			return err
		}
	}
	return nil
}

// pin is the entry's pin, without its File. bundled is as in locked.
//
// Four kinds of entry are refused, because what npm takes from them depends on the rest of the entry: a from or a
// resolved beside no version, a resolved beside a source, a from beside a source other than git, and an integrity beside
// git, for which npm drops the commit.
func (d *npmDep) pin(name string, bundled bool) (Pin, error) {
	p, bad := Pin{Name: name}, &Error{Reason: syntax}
	version, source := d.Version, ""
	if alias, ok := strings.CutPrefix(version, "npm:"); ok {
		at := strings.LastIndexByte(alias, '@')
		if at < 0 || !npmName(alias[:at]) || alias[at+1:] == "" || !npmVersion(alias[at+1:]) {
			return p, bad
		}
		p.Name, version = alias[:at], alias[at+1:]
	} else if !npmVersion(version) {
		version, source = "", version
	}
	// then npm goes by the from, unless the version is a git source. It does so for a bundled package too, if the parent's
	// tarball lacks it. Beside a plain version, a from that names the registry is an error here
	byFrom := d.From != "" && d.Resolved.text == "" && d.Integrity == ""
	switch {
	case source == "":
		var ok bool
		source, p.Hash, ok = locked(d.Resolved.text, d.Integrity, p.Name, version, bundled && !byFrom)
		if !ok || isFolder(d.Resolved.text) || version == "" && d.Resolved.text+d.From != "" || byFrom && !isPlainSource(d.From) {
			return p, bad
		}
	case isFolder(source):
		// npm takes /x and C:/x for absolute folders and ~/x for one in the home folder, and it reads \ as /. A : elsewhere
		// is refused with them
		folder := "/" + strings.TrimPrefix(source, "file:")
		if d.Resolved.text != "" || d.From != "" || strings.HasPrefix(folder, "//") || strings.HasPrefix(path.Clean(folder)+"/", "/~/") ||
			strings.ContainsAny(folder, `:\`) {
			return p, bad
		}
	default:
		checked, ok := fetched(source)
		if !ok || d.Resolved.text != "" || checked && d.From != "" || !checked && d.Integrity != "" {
			return p, bad
		}
		p.Hash = hashes(d.Integrity, 0)
	}
	if byFrom {
		source = strings.TrimPrefix(source+" "+d.From, " ")
	}
	p.Version = from(version, source)
	return p, nil
}

const (
	npmPart = `[A-Za-z0-9_~!*'()-][A-Za-z0-9_~!*'().-]*`
	npmNum  = `(?:0|[1-9][0-9]{0,14})` // npm takes a version for a tag if it has a number from 2^53 on
	npmIs   = `(?:~>?|\^|[<>]=?|=)? ?v?(?:(?:` + npmNum + `\.){0,2}(?:` + npmNum + `|[*xX])|` + npmNum + `(?:\.[*xX]){2}|(?:` + npmNum + `\.){2}` + npmNum + `-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)`
)

var (
	reNPMName = regexp.MustCompile(`^(?:@` + npmPart + `/)?` + npmPart + `$`)
	// a path in a package's folder that isn't in a node_modules of its own, with the package's name before it
	reInPackage = regexp.MustCompile(`^(?:@` + npmPart + `/)?` + npmPart + `/`)
	// what a version can look like. A package.json can also say 1.0 or 1.0rc1, which npm looks up in the registry
	reNPMVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	reTarball    = regexp.MustCompile(`(?i)\.(?:tgz|tar\.gz|tar)$`)
	// what npm surely takes for a version or a range. It knows more of them, but 1.x.7 for one is a tag
	reRange = regexp.MustCompile(`^(?:(?i:npm:)(?:@` + npmPart + `/)?` + npmPart + `@)?` + npmIs + `(?:(?: | - | ?\|\| ?)` + npmIs + `)*$`)
)

func npmName(s string) bool { return len(s) <= maxText && reNPMName.MatchString(s) }

// npmVersion says whether s is a plain version, or none. Where npm looks one up, it takes one with the ending of a
// tarball for a file.
func npmVersion(s string) bool {
	return s == "" || len(s) <= maxText && reNPMVersion.MatchString(s) && !reTarball.MatchString(s)
}

// locked is the source and the hash of a package that has a plain version, or none. The source is nothing for npm's own
// registry, the registry for another one, and else all of resolved. bundled is for a package that comes with another one.
// What the project itself bundles, and what lies below that, npm fetches.
func locked(resolved, integrity, name, version string, bundled bool) (source, hash string, ok bool) {
	if resolved == "" && bundled {
		return "bundled", "", true // it comes in its parent's tarball, and npm checks that one's hash
	}
	if resolved == "" {
		// npm asks the registry for the name and the version, and takes the registry's sha512 over a weaker hash
		return "", hashes(integrity, digestSize["sha512"]), true
	}
	checked, ok := fetched(resolved)
	if !ok {
		return "", "", false
	}
	if checked {
		hash = hashes(integrity, 0)
	}
	registry, isForm := strings.CutSuffix(resolved, "/"+name+"/-/"+name[strings.LastIndexByte(name, '/')+1:]+"-"+version+".tgz")
	switch {
	case !isForm || version == "" || !checked || !reHTTP.MatchString(registry) || strings.ContainsAny(registry, "?#"):
		return resolved, hash, true
	case registry == "https://registry.npmjs.org":
		return "", hash, true
	}
	return registry, hash, true
}

var (
	// an address in which every parser sees the same host, 1, and the same path, 3. 2 is the port
	reHTTP = regexp.MustCompile(`^https?://(?:[^/?#\\\s]*@)?([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]*))?(/[^?#\\\s]*)?(?:[?#]\S*)?$`)
	reDots = regexp.MustCompile(`(?i)/(?:\.|%2e){1,2}(?:/|$)`)
)

// fetched says what npm does with a source. checked is whether it compares what it gets with the integrity beside the
// source: it does for a tarball or a folder, and never for git. A hash that npm doesn't check must not reach a pin, where
// it would hide that the source changed. ok is false for a text that npm reads in another way than it looks, such as a
// folder with no "file:", and for a scheme that npm doesn't write, such as npm: or ssh:.
func fetched(source string) (checked, ok bool) {
	scheme, _, isAddress := strings.Cut(source, ":")
	if len(source) > maxText || !isAddress {
		return false, false
	}
	switch scheme {
	case "file":
		return true, true
	case "http", "https":
		m := reHTTP.FindStringSubmatch(source)
		if m == nil || reDots.MatchString(m[3]) {
			return false, false
		}
		if _, err := strconv.ParseUint(cmp.Or(m[2], "0"), 10, 16); err != nil {
			return false, false // npm makes the port a part of the path
		}
		return !isRepository(scheme, strings.TrimPrefix(strings.ToLower(m[1]), "www."), strings.TrimPrefix(m[3], "/")), true
	case "git", "git+ssh", "git+https", "git+http", "git+file", "git+rsync", "git+ftp", "github", "gitlab", "bitbucket", "gist":
		return false, true
	}
	return false, false
}

// isRepository says whether npm takes an address for a git repository. It does on these five hosts, unless the path is
// one of a tarball. npm fetches and checks a few of the others after all, such as one with no user or no project. The
// answer is still true then, which costs the pin its hash and hides nothing.
func isRepository(scheme, host, p string) bool {
	third := append(strings.Split(p, "/"), "", "")[2]
	switch host {
	case "github.com":
		return third == "" || third == "tree"
	case "gitlab.com":
		return scheme == "https" && !strings.Contains(p, "/-/") && !strings.Contains(p, "/archive.tar.gz")
	case "bitbucket.org":
		return scheme == "https" && third != "get"
	case "gist.github.com":
		return scheme == "https" && third != "raw"
	case "git.sr.ht":
		return scheme == "https" && third != "archive"
	}
	return false
}

// isFolder says whether a source is a folder. npm makes a link to one that a version in dependencies names, so what is
// nested below that entry lies in the folder.
func isFolder(source string) bool {
	return len(source) <= maxText && strings.HasPrefix(source, "file:") && !reTarball.MatchString(source)
}

// isPlainSource says whether npm fetches a source, and doesn't make a link to it.
func isPlainSource(source string) bool {
	_, ok := fetched(source)
	return ok && !isFolder(source)
}

// digestSize are the algorithms that a pin's hash can have, weakest first, with the bytes of a digest. sha224 has to be
// here too: for npm it wins over sha1.
var digestSize = map[string]int{"sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64}

// hashes are the parts of an integrity that npm compares a package with: those of its strongest algorithm, sorted and
// without their options. There are none if the digests of that algorithm have fewer bytes than least. There are none
// either if none of them can be right: npm then always fails, or takes the text for no integrity at all. Of another
// kind, such as MD5, there are none too.
func hashes(integrity string, least int) string {
	var out []string
	strongest := least // in bytes of a digest
	for _, s := range strings.FieldsFunc(integrity, jsSpace) {
		s, _, _ = strings.Cut(s, "?")
		algorithm, digest, _ := strings.Cut(s, "-")
		n := digestSize[algorithm]
		if digest == "" || n < strongest {
			continue // npm skips a part with no digest
		}
		if n > strongest {
			out, strongest = nil, n
		}
		if isDigest(digest, n) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

// jsSpace is JavaScript's \s, at which npm splits an integrity. unicode.IsSpace differs from it in two characters.
func jsSpace(r rune) bool { return r == '\ufeff' || r != '\u0085' && unicode.IsSpace(r) }

// PackageJSON reads the names that a package.json depends on. An alias has the name of its folder in node_modules.
func PackageJSON(b []byte) ([]Pin, error) { return read("npm", b, (*list).packageJSON) }

func (l *list) packageJSON(b []byte) error {
	var in struct {
		Dependencies map[string]jsontext.Value `json:"dependencies"`
		Dev          map[string]jsontext.Value `json:"devDependencies"`
		Optional     map[string]jsontext.Value `json:"optionalDependencies"`
		Peer         map[string]jsontext.Value `json:"peerDependencies"`
	}
	if err := unmarshal(b, &in); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, m := range []map[string]jsontext.Value{in.Dependencies, in.Dev, in.Optional, in.Peer} {
		for name := range m {
			names[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if !npmName(name) {
			return &Error{Reason: syntax}
		}
		if err := l.add(0, Pin{Name: name, Direct: true}); err != nil {
			return err
		}
	}
	return nil
}
