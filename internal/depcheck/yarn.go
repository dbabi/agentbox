package depcheck

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

// npmRegistry is where bun, pnpm and npm get a package from if nothing else is said. yarnRegistry is the same one under yarn's own name.
const npmRegistry, yarnRegistry = "https://registry.npmjs.org/", "https://registry.yarnpkg.com/"

var (
	reYarnWord = regexp.MustCompile(`^[A-Za-z][^"\[\]\\]*$`)
	reSHA1     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rePath     = regexp.MustCompile(`^(?:\.{1,2}/|/|~/)`)
)

// yarnNames are the names in an entry of a yarn.lock, and whether each has lines of its own below it.
var yarnNames = map[string]bool{
	"name": false, "version": false, "uid": false, "resolved": false, "integrity": false, "registry": false,
	"dependencies": true, "optionalDependencies": true, "permissions": true, "prebuiltVariants": true,
}

// YarnLock reads a yarn.lock of version 1, which yarn 1 writes. Each entry has the requests that it answers, such as a@^1.0.0, and gives
// one pin for each package name in them. That name is the one of the folder: an alias has the source "npm:" and the package's own name.
//
// The rules are those of yarn 1.22.22. Its own reader stops at the first line that stands too deep, without an error, and the rest of the
// file counts for nothing. So only what yarn writes is taken here. The hash is the integrity, or else the sha1 at the end of the address.
// yarn checks neither for a git source, and it reads no hash of an entry with no address: then it asks the registry again.
//
// What a package asks for and no entry answers is a pin of its own, as in NPMLock, because yarn fetches it, unless it is one of the project's own.
func YarnLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).yarnLock) }

// yarnEntry is an entry of a yarn.lock so far.
type yarnEntry struct {
	line     int
	requests []yarnRequest     // that it answers
	texts    map[string]string // by the names in yarnNames that have one
	block    string            // the last of these names if it has lines of its own
}

// yarnRequest asks for a package: by its name, and for a range or an address of it.
type yarnRequest struct {
	line       int
	name, what string
	by         string // the package that asks, or "" in a head
}

func (l *list) yarnLock(b []byte) error {
	known := false
	for _, s := range lines(b) {
		if s != "" && s[0] != '#' {
			break
		}
		if version, ok := strings.CutPrefix(s, "# yarn lockfile v"); ok {
			if known = version == "1"; !known {
				break
			}
		}
	}
	if !known {
		return &Error{Reason: badFormat} // yarn 2 and newer ones write no such line
	}
	var e *yarnEntry // the one that the next line belongs to
	started, answered := false, map[string]bool{}
	var asked []yarnRequest
	for n, s := range lines(b) {
		bad := &Error{syntax, n}
		text := strings.TrimLeft(s, " ")
		switch depth := len(s) - len(text); {
		case !plain(s):
			return bad
		case s == "":
			if err := l.yarnPins(e); err != nil {
				return err
			}
			e = nil
		case s[0] == '#' && !started:
		case depth == 0:
			if err := l.yarnPins(e); err != nil {
				return err
			}
			started, e = true, &yarnEntry{line: n, texts: map[string]string{}}
			for more := true; more; {
				request, rest, ok := yarnWord(text)
				name, what := nameAndRest(request)
				// with an entry of the name __metadata yarn takes the file for one of yarn 2, and drops all of it
				if !ok || answered[request] || request == "__metadata" || !npmName(name) {
					return bad
				}
				if len(answered) == maxObjects {
					return &Error{tooMany, n}
				}
				answered[request] = true
				e.requests = append(e.requests, yarnRequest{n, name, what, ""})
				if text, more = strings.CutPrefix(rest, ", "); !more && rest != ":" {
					return bad
				}
			}
		case e == nil:
			return bad
		case depth == 2:
			name, rest, ok := yarnWord(text)
			_, again := e.texts[name]
			hasLines, isName := yarnNames[name]
			if !ok || again || !isName {
				return bad
			}
			value := ""
			if e.block = ""; hasLines {
				e.block, ok = name, rest == ":"
			} else {
				value, ok = yarnValue(rest)
			}
			if e.texts[name] = value; !ok {
				return bad
			}
		case depth == 4 && e.block != "":
			name, rest, ok := yarnWord(text)
			what, isText := yarnValue(rest)
			if !ok || !isText || name == "" {
				return bad
			}
			if e.block == "dependencies" || e.block == "optionalDependencies" {
				if len(asked) == maxObjects {
					return &Error{tooMany, n}
				}
				asked = append(asked, yarnRequest{n, name, what, e.requests[0].name})
			}
		default:
			return bad
		}
	}
	if err := l.yarnPins(e); err != nil {
		return err
	}
	for _, r := range asked {
		if answered[r.name+"@"+r.what] {
			continue
		}
		if !npmName(r.name) || strings.Contains(r.what+" ", " for ") {
			return &Error{syntax, r.line}
		}
		if r.what == "" {
			r.what = "*"
		}
		if err := l.once(r.line, Pin{Name: r.name, Version: from("", r.what+" for "+r.by)}); err != nil {
			return err
		}
	}
	return nil
}

// yarnWord takes the first text of a line, which is in quotes or a bare word, and gives what follows it. An escape, a number and true are
// more than a text for yarn, which writes each of them only where it doesn't matter here.
func yarnWord(s string) (word, rest string, ok bool) {
	if quoted, isQuoted := strings.CutPrefix(s, `"`); isQuoted {
		word, rest, ok = strings.Cut(quoted, `"`)
		return word, rest, ok && !strings.Contains(word, `\`)
	}
	if at := strings.IndexAny(s, " ,:"); at >= 0 {
		s, rest = s[:at], s[at:]
	}
	return s, rest, reYarnWord.MatchString(s) && !strings.HasPrefix(s, "true") && !strings.HasPrefix(s, "false")
}

// yarnValue is the text after a name, which ends its line.
func yarnValue(rest string) (string, bool) {
	s, isValue := strings.CutPrefix(rest, " ")
	word, rest, ok := yarnWord(s)
	return word, isValue && ok && rest == ""
}

// yarnPins adds the pins of an entry that is whole, or nothing for nil.
func (l *list) yarnPins(e *yarnEntry) error {
	if e == nil {
		return nil
	}
	version, ok := e.texts["version"]
	if !ok || !npmVersion(version) || len(e.texts["integrity"]) > maxText { // which is read again for each request
		return &Error{syntax, e.line}
	}
	for _, r := range e.requests {
		source, hash, ok := yarnSource(r.name, r.what, version, e.texts["resolved"], e.texts["integrity"])
		if !ok {
			return &Error{syntax, e.line}
		}
		if err := l.once(e.line, Pin{Name: r.name, Version: from(version, source), Hash: hash}); err != nil {
			return err
		}
	}
	return nil
}

// yarnSource is where yarn gets the package from that lies in a folder with this name, and the hash that it checks.
func yarnSource(name, request, version, resolved, integrity string) (source, hash string, ok bool) {
	if resolved == "" {
		switch known := ranged(name, request); {
		case request == "" || known == name:
			return "", "", true
		case known != "":
			return "npm:" + known, "", true
		}
		if folder, isLink := strings.CutPrefix(request, "link:"); isLink || rePath.MatchString(request) {
			request = "file:" + folder
		}
		return request, "", true
	}
	address, end, _ := strings.Cut(resolved, "#")
	checked, _ := fetched(address)
	sha1 := checked && reSHA1.MatchString(end) && !strings.HasSuffix(address, ".git") // of a git source it is the commit
	if !sha1 {
		address = resolved
	}
	if path, isYarn := strings.CutPrefix(address, yarnRegistry); isYarn {
		address = npmRegistry + path
	}
	if integrity == "" && sha1 {
		digest, _ := hex.DecodeString(end)
		integrity = "sha1-" + base64.StdEncoding.EncodeToString(digest)
	}
	own := cmp.Or(ranged(name, request), name) // the package's own name
	if path, isNPM := strings.CutPrefix(address, npmRegistry); isNPM {
		if s, _, isForm := strings.Cut(path, "/-/"); isForm && npmName(s) {
			own = s
		}
	}
	return lockedAs(name, own, address, integrity, version)
}

// lockedAs is locked for the package own in a folder with this name. The source of an alias has the package's own name.
func lockedAs(name, own, address, integrity, version string) (source, hash string, ok bool) {
	source, hash, ok = locked(address, integrity, own, version, false)
	switch {
	case name == own:
	case source == "":
		source = "npm:" + own
	case source != address:
		source += "/" + own
	}
	return source, hash, ok
}

// npmAddress is where npm's registry has a package.
func npmAddress(name, version string) string {
	return npmRegistry + name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz"
}

// nameAndRest splits a text such as a@1.0.0 or @scope/a@1.0.0 after the name.
func nameAndRest(s string) (name, rest string) {
	at := 1 + strings.IndexByte(s[min(1, len(s)):], '@')
	if at == 0 {
		return s, ""
	}
	return s[:at], s[at+1:]
}
