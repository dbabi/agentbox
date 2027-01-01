package depcheck

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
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
	// npm never writes these four, but it goes by them: it runs the scripts, and it clones a git source in _resolved and
	// checks no integrity
	Scripts       npmNever `json:"scripts"`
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
	PeerMeta      map[string]struct {
		Optional bool `json:"optional"`
	} `json:"peerDependenciesMeta"`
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
// relative to the lockfile's, or nothing if it lies outside that one. The source "bundled" is only the lockfile's word
// that the package comes with another one: npm can fetch it if that one doesn't bring it.
//
// What a package asks for is a pin of its own too. It has no File, and its source ends with the folder of the package
// that asks, unless that is the project. Left out are only versions and ranges: of the package that the lockfile has
// under that name, and of an optional peer that the lockfile lacks, which npm doesn't install. npm can take what a
// request names and not the entry, and "npm ci" goes on when the version is the same. "npm install" also fetches what has
// no entry. So the pins have every package, and every source but the registry, that the lockfile can make npm take.
//
// Four things change no pin. If nobody asks for the source of an entry from elsewhere, npm can take the registry's
// package of the same name and version. If an entry doesn't fit a range, "npm install" can take another version. The bin
// of an entry says which commands npm links to that package's files. And an entry with neither a resolved nor an
// integrity gets both from a yarn.lock beside the lockfile, if there is one (YarnLock).
func NPMLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).npmLock) }

func (l *list) npmLock(b []byte) error {
	var v struct {
		LockfileVersion jsontext.Value `json:"lockfileVersion"`
	}
	if err := unmarshal(b, &v); err != nil {
		return err
	}
	if bytes.Contains(b, []byte("<<<<<<<")) && bytes.Contains(b, []byte("=======")) && bytes.Contains(b, []byte(">>>>>>>")) {
		return &Error{Reason: syntax} // npm takes such a file for one with a merge conflict, and drops lines of it
	}
	switch string(v.LockfileVersion) {
	case "1", "2", "3":
	default:
		return &Error{Reason: badFormat} // before the rest is decoded, which a newer version can hold in another form
	}
	if bytes.Count(b, []byte("{")) > maxObjects {
		return &Error{Reason: tooMany} // an object can take 200 bytes of memory and more, even an empty one
	}
	var in struct {
		Version      string                 `json:"version"`
		Packages     map[string]*npmPackage `json:"packages"`
		Dependencies map[string]*npmDep     `json:"dependencies"`
	}
	if err := unmarshal(b, &in); err != nil {
		return err
	}
	if in.Packages[""] == nil && !npmVersion(in.Version) {
		// npm takes the file itself for a missing entry of the project. A folder in its version then gives the package in
		// that folder the file's resolved and integrity, and in version 1 all packages lie below that folder
		return &Error{Reason: syntax}
	}
	t := &npmTree{list: l, packages: in.Packages, at: map[[sha256.Size]byte]Pin{}, has: map[string]string{}}
	if err := t.addPackages(); err != nil {
		return err
	}
	if err := t.addDeps("", nil, in.Dependencies); err != nil {
		return err
	}
	return t.addRequests()
}

// NPMRest is what a lockfile that NPMLock takes says beside its pins: texts by the folder of the package that says one, and by the
// name that it is about, "" for none. npm goes by some of them. A bundleDependencies decides what it fetches, and a range that no
// longer fits its entry makes "npm install" take another version. So a change of one that no changed pin explains is one to look at.
// Left out is what a pin has, who needs a package, and what is only for people: an install changes those of others too.
func NPMRest(b []byte) (map[[2]string]string, error) {
	var in npmEntry
	if err := unmarshal(b, &in); err != nil {
		return nil, err
	}
	r := npmRest{}
	if in["packages"] != nil {
		var packages map[string]npmEntry
		if err := unmarshal(in.take("packages"), &packages); err != nil {
			return nil, err
		}
		for folder, e := range packages {
			if err := r.entry(folder, e); err != nil {
				return nil, err
			}
		}
	}
	if in["dependencies"] != nil {
		var deps map[string]npmNested
		if err := unmarshal(in.take("dependencies"), &deps); err != nil {
			return nil, err
		}
		if err := r.nested("", deps); err != nil {
			return nil, err
		}
	}
	return r, r.entry("", in)
}

type (
	npmEntry map[string]jsontext.Value
	npmRest  map[[2]string]string

	// npmNested is an entry of a dependencies of version 1 or 2. One pass over the text reads it with all that is nested in
	// it. With a pass for each level, a long text below 67 packages took 10 s.
	npmNested struct {
		Dependencies map[string]npmNested `json:"dependencies"`
		Rest         npmEntry             `json:",embed"`
	}
)

// take removes a value from e, which is a copy and can be as long as the file.
func (e npmEntry) take(key string) jsontext.Value {
	v := e[key]
	delete(e, key)
	return v
}

// entry adds the entry of the package in a folder.
func (r npmRest) entry(folder string, e npmEntry) error {
	said := map[string][]byte{} // about each name: an entry can have a million keys, so none is added to a string
	for _, key := range slices.Sorted(maps.Keys(e)) {
		names := npmEntry{}
		switch key {
		case "name", "version", "resolved", "integrity", "link", "dev", "optional", "devOptional", "peer", "extraneous",
			"license", "funding", "deprecated", "engines": // in the pin, or for people
		case "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "requires":
			if e[key].Kind() == '{' {
				if err := unmarshal(e[key], &names); err != nil {
					return err
				}
				break
			}
			fallthrough
		default:
			names[""] = e[key]
		}
		for name, v := range names {
			if err := v.Canonicalize(); err != nil {
				return &Error{Reason: syntax}
			}
			said[name] = fmt.Appendf(said[name], "%s %s\n", key, v)
		}
	}
	for name, text := range said {
		r[[2]string{folder, name}] += string(text)
	}
	return nil
}

// nested adds the entries of a dependencies of version 1 or 2, and those nested in them.
func (r npmRest) nested(folder string, deps map[string]npmNested) error {
	for name, e := range deps {
		at := path.Join(folder, "node_modules", name)
		if len(at) >= maxText {
			return &Error{Reason: syntax} // NPMLock takes such a one only below a link
		}
		if err := r.nested(at, e.Dependencies); err != nil {
			return err
		}
		if err := r.entry(at, e.Rest); err != nil {
			return err
		}
	}
	return nil
}

// npmTree is a lockfile's packages, and the pins so far by the hash of their folder, in lower case from its first
// node_modules on. The paths themselves could take 200 MB.
type npmTree struct {
	*list
	packages map[string]*npmPackage
	at       map[[sha256.Size]byte]Pin

	// The packages that can ask for others, and which package each name stands for, "" if it is more than one. Both are
	// of dependencies only if the file has no packages: beside packages npm reads no requires
	askers []npmAsker
	has    map[string]string
}

type npmAsker struct {
	folder string
	*npmPackage
}

// put adds the pin of the package in a folder. Two links to one folder can both list what lies in it, which is then one
// pin. Of two packages in one node_modules whose names differ only in case npm keeps one, so two different pins are an
// error.
func (t *npmTree) put(folder string, p Pin) error {
	if inside(strings.TrimSuffix(folder, "/")) {
		p.File = folder
	}
	if t.inShrinkwrap(folder) {
		p.Hash = ""
	}
	at := strings.Index("/"+folder, "/node_modules/")
	key := sha256.Sum256([]byte(folder[:at] + strings.ToLower(folder[at:])))
	q, again := t.at[key]
	switch {
	case again && p != q:
		return &Error{Reason: syntax}
	case (again || p.File == "") && !t.fits(len(folder)):
		return &Error{Reason: tooMany} // askers can keep a path that no pin has
	case again:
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

// have notes that the lockfile has a package under a name.
func (t *npmTree) have(name, pkg string) {
	if has, ok := t.has[name]; ok && has != pkg {
		pkg = ""
	}
	t.has[name] = pkg
}

// addRequests adds what the packages ask for, each once, as NPMLock says. If a name is in several lists of a package, npm
// goes by one of them, but all count here.
func (t *npmTree) addRequests() error {
	seen := map[[3]string]bool{}
	for _, a := range t.askers {
		for i, requests := range []map[string]string{a.Peer, a.Requests, a.Optional, a.Dev} {
			for _, name := range slices.Sorted(maps.Keys(requests)) {
				request := cmp.Or(requests[name], "*")
				known, ok := t.has[name]
				if !ok && i == 0 && a.PeerMeta[name].Optional {
					known = name
				}
				key := [3]string{a.folder, name, request}
				if seen[key] || known != "" && ranged(name, request) == known {
					continue
				}
				seen[key] = true
				if !npmName(name) || strings.Contains(request+" ", " for ") {
					return &Error{Reason: syntax} // or one text could stand for the requests of two packages
				}
				if a.folder != "" {
					request += " for " + a.folder
				}
				if err := t.add(0, Pin{Name: name, Version: from("", request)}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ranged is the package that a request is for, itself or by an alias, if it is surely for a version or a range. Else it is
// "". npm takes a version of more than 256 bytes for a tag.
func ranged(name, request string) string {
	if len(request) > 256 || !reRange.MatchString(request) || reTarball.MatchString(request) {
		return ""
	}
	if at := strings.LastIndexByte(request, '@'); at > 0 {
		return request[len("npm:"):at]
	}
	return name
}

// addPackages adds the entries of packages. The key of each is the path of its folder.
func (t *npmTree) addPackages() error {
	bad := &Error{Reason: syntax}
	keys := slices.Sorted(maps.Keys(t.packages))
	t.askers = make([]npmAsker, 0, len(keys))
	for _, key := range keys {
		p := t.packages[key]
		if p == nil || len(key) > maxText || key != "" && path.Clean(key) != key || key == "." || strings.HasPrefix(key, "/") {
			return bad
		}
		if strings.Contains(key, `\`) {
			return bad // npm finds an entry by its key and by the same key with / for each \, and the last one wins
		}
		if path.Base(key) == "node_modules" {
			return bad // with such an entry, no package in the folder is the answer to a request any more
		}
		if p.HasShrinkwrap && strings.HasPrefix(key, "../") {
			return bad // in a folder called x, ../x/node_modules/a is node_modules/a, and inShrinkwrap can't know that
		}
		t.askers = append(t.askers, npmAsker{key, p})
		at := strings.LastIndex("/"+key, "/node_modules/")
		target := "" // of a link
		if p.Link {
			if target = path.Clean(p.Resolved.text); target == "." {
				target = "" // the project
			}
			// npm fails on a link whose target has no entry or is a link. It installs none outside a node_modules, and it
			// drops an entry below a link: what lies there is below the link's target. The text of the target has a limit
			// of its own, because addDeps cleans it again for each package below the link
			to := t.packages[target]
			if at < 0 || !p.Resolved.ok || len(p.Resolved.text) > maxText || to == nil || to.Link || holds(keys, key) {
				return bad
			}
		}
		if at < 0 {
			continue // the project, a workspace or the target of a link: npm fetches none of these
		}
		name := key[at+len("node_modules/"):]
		if reInPackage.MatchString(name) {
			continue // a folder that came with the package around it: npm makes links to it, but never fetches it
		}
		pin := Pin{Name: name, Version: from("", "file:"+target)}
		if !p.Link { // npm reads no name, no version and no integrity in the entry of a link
			pin.Name = cmp.Or(p.Name, name)
			top, _, _ := strings.Cut(key, "/node_modules/")
			outer := t.packages[top] // of the outermost package, which can be p, or nil if that one has no entry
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
		t.have(name, pin.Name)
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
			if t.packages == nil {
				t.have(name, pin.Name)
				t.askers = append(t.askers, npmAsker{folder[:len(folder)-1], &npmPackage{Requests: d.Requests}})
			}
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
	// then npm goes by the from, unless the version is a git source, where the pin shows it all the same. npm does so for a
	// bundled package too, if the parent's tarball lacks it. Beside a plain version, a from that names the registry is an
	// error here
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
	// x, 1, 1.x, 1.x.x, 1.2, 1.2.x, 1.2.3 or 1.2.3-a.b, with its sign. Each has one way through, or it would be slow
	npmIs = `(?:~>?|\^|[<>]=?|=)? ?v?(?:[*xX]|` + npmNum + `(?:\.(?:[*xX](?:\.[*xX])?|` + npmNum + `(?:\.(?:[*xX]|` + npmNum + `(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?))?))?)`
)

var (
	reNPMName = regexp.MustCompile(`^(?:@` + npmPart + `/)?` + npmPart + `$`)
	// a path in a package's folder that isn't in a node_modules of its own, with the package's name before it
	reInPackage = regexp.MustCompile(`^(?:@` + npmPart + `/)?` + npmPart + `/`)
	// what a version can look like. A package.json can also say 1.0 or 1.0rc1, which npm looks up in the registry
	reNPMVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	reTarball    = regexp.MustCompile(`(?i)\.(?:tgz|tar\.gz|tar)$`)
	// what npm surely takes for a version or a range. It knows more of them, but 1.x.7 for one is a tag (semver 7.8.6)
	reRange = regexp.MustCompile(`^(?:(?i:npm:)(?:@` + npmPart + `/)?` + npmPart + `@)?` + npmIs + `(?:(?: | - | ?\|\| ?)` + npmIs + `)*$`)
)

func npmName(s string) bool { return len(s) <= maxText && reNPMName.MatchString(s) }

// npmVersion says whether s is a plain version, or none. Where npm looks one up, it takes one with the ending of a
// tarball for a file.
func npmVersion(s string) bool {
	return s == "" || len(s) <= maxText && reNPMVersion.MatchString(s) && !reTarball.MatchString(s)
}

// locked is the source and the hash of a package that has a plain version, or none. The source is nothing for npm's own
// registry, what registryOf gives for another one, and else all of resolved. bundled is for a package that comes with
// another one. What the project itself bundles, and what lies below that, npm fetches.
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
	registry, isForm := registryOf(resolved, name, version)
	switch {
	case version != "" && resolved == npmAddress(name, version):
		return "", hash, true
	case !isForm || version == "" || !checked || !reHTTP.MatchString(registry) || strings.ContainsAny(registry, "?#"):
		return resolved, hash, true
	}
	return registry, hash, true
}

// registryOf is what stands before the name of a package in the address of its tarball: the registry, and there the
// project or the owner if each has packages of its own. So all versions of the package have it in common. ok is false if
// the address has none of these forms, with this name and this version:
//
//	NAME/-/FILE            npm's registry and most others. FILE is the name without its scope, the version and .tgz
//	NAME/-/@SCOPE/FILE     GitLab, and Google's Artifact Registry for a package of one's own
//	NAME/-/VERSION/FILE    Forgejo, and Gitea up to 1.27. The name has %40 and %2F for its two signs
//	NAME/VERSION/DIGITS    GitHub Packages. DIGITS is a sha1 or a sha256 of the tarball
//	~/11/NAME/VERSION.tgz  JSR, for its tarballs up to this revision 11. The later ones have npm's own form
func registryOf(address, name, version string) (registry string, ok bool) {
	at := strings.LastIndexByte(name, '/') + 1
	file := name[at:] + "-" + version + ".tgz"
	ends := []string{
		"/" + name + "/-/" + file,
		"/" + name + "/-/" + name[:at] + file,
		"/" + escaped.Replace(name) + "/-/" + version + "/" + file,
	}
	if digits := reDigits.FindString(address); digits != "" {
		ends = append(ends, "/"+name+"/"+version+digits)
	}
	if revision := reRevision.FindString(address); revision != "" {
		ends = append(ends, revision+name+"/"+version+".tgz")
	}
	for _, end := range ends {
		if registry, ok = strings.CutSuffix(address, end); ok {
			return registry, true
		}
	}
	return "", false
}

var (
	escaped    = strings.NewReplacer("@", "%40", "/", "%2F")
	reDigits   = regexp.MustCompile(`/(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	reRevision = regexp.MustCompile(`/~/[0-9]+/`)
)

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
			return false, false // npm fails on such a port, or makes it a part of the path
		}
		return !isRepository(scheme, strings.TrimPrefix(strings.ToLower(m[1]), "www."), strings.TrimPrefix(m[3], "/")), true
	case "git", "git+ssh", "git+https", "git+http", "git+file", "git+rsync", "git+ftp", "github", "gitlab", "bitbucket", "gist":
		return false, true
	}
	return false, false
}

// isRepository says whether npm takes an address for a git repository. It does on these five hosts, unless the path is
// one of a tarball. npm fetches and checks a few of the others after all, such as one with no user or no project. The
// answer is still true then, and the pin has no hash, as if npm didn't check it.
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
	for s := range strings.FieldsFuncSeq(integrity, jsSpace) {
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

// Manifest is what the package.json of an installed package says of it.
type Manifest struct {
	Name, Version string
	Commands      map[string][]string // the files of each, sorted, as paths from the package's folder. A name such as x/a stands for a too
	Bundled       []string            // the packages that it says are in its archive
	Needs         []string            // and those that it needs
	binDir        string              // if it names no command: the directory whose files are some
}

// Has is whether the package has this command for its file at the path file from its folder.
func (m Manifest) Has(command, file string) bool {
	if m.binDir != "" {
		return command == path.Base(file) && strings.HasPrefix(file, m.binDir+"/")
	}
	_, has := slices.BinarySearch(m.Commands[command], file)
	return has
}

// Installed reads the package.json of an installed package as node does, so a name that stands there twice counts as the last one says. ok is false if
// node can't read it.
func Installed(b []byte) (m Manifest, ok bool) {
	var in struct {
		Name        jsontext.Value `json:"name"`
		Version     jsontext.Value `json:"version"`
		Bin         jsontext.Value `json:"bin"`
		Directories jsontext.Value `json:"directories"`
		Needs       jsontext.Value `json:"dependencies"`
		Optional    jsontext.Value `json:"optionalDependencies"`
		Bundle      jsontext.Value `json:"bundleDependencies"`
		Bundled     jsontext.Value `json:"bundledDependencies"`
	}
	lenient := jsonv2.JoinOptions(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if jsonv2.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &in, lenient) != nil {
		return m, false
	}
	text := func(v jsontext.Value) (s string) {
		if v.Kind() == '"' {
			jsonv2.Unmarshal(v, &s, lenient)
		}
		return s
	}
	m = Manifest{Name: text(in.Name), Version: text(in.Version), Commands: map[string][]string{}}
	parts := func(v jsontext.Value) (of map[string]jsontext.Value) {
		if v.Kind() == '{' {
			jsonv2.Unmarshal(v, &of, lenient)
		}
		return of
	}
	file := func(v jsontext.Value) string { return path.Join("/", text(v))[1:] } // as npm takes it: /x.js is in the package too
	add := func(name string, v jsontext.Value) {
		if f := file(v); f != "" {
			m.Commands[path.Base(name)] = append(m.Commands[path.Base(name)], f)
		}
	}
	add(m.Name, in.Bin)
	for name, v := range parts(in.Bin) {
		add(name, v)
	}
	for _, files := range m.Commands {
		slices.Sort(files)
	}
	if len(m.Commands) == 0 {
		m.binDir = file(parts(in.Directories)["bin"])
	}
	needs := slices.Concat(slices.Sorted(maps.Keys(parts(in.Needs))), slices.Sorted(maps.Keys(parts(in.Optional))))
	m.Needs = slices.DeleteFunc(needs, func(name string) bool { return !npmName(name) })
	for _, v := range []jsontext.Value{in.Bundle, in.Bundled} {
		var names []jsontext.Value
		switch v.Kind() {
		case 't':
			m.Bundled = append(m.Bundled, m.Needs...) // all of them
		case '[':
			jsonv2.Unmarshal(v, &names, lenient)
		}
		for _, v := range names {
			if name := text(v); npmName(name) {
				m.Bundled = append(m.Bundled, name)
			}
		}
	}
	return m, true
}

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
			if names[name] = true; len(names) > MaxPins {
				return &Error{Reason: tooMany} // before they are sorted
			}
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
