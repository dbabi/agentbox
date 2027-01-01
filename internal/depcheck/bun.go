package depcheck

import (
	"bytes"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

var (
	// the key of a package: the names of the folders that lead to it. 1 is the last one
	reBunKey = regexp.MustCompile(`^(?:(?:@` + npmPart + `/)?` + npmPart + `/)*((?:@` + npmPart + `/)?` + npmPart + `)$`)
	reGitHub = regexp.MustCompile(`^github:([^/#]+)/([^/#]+)#([^#]+)$`)
)

// BunLock reads a bun.lock of version 1, 2 or 3. The key of a package is the path of its folder, such as a/b for the b that only a gets. Its pin
// has the last name of it, also for an alias (Alias).
//
// The rules are those of bun 1.3.14 and 1.5.0, which check the hash of a package from the registry, from GitHub and in a tarball. The three
// versions have the same packages: from 2 on bun refuses more in them, and in 3 an override can be a map.
func BunLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).bunLock) }

func (l *list) bunLock(b []byte) error {
	b = withoutLastCommas(b)
	var v struct {
		LockfileVersion jsontext.Value `json:"lockfileVersion"`
	}
	if err := unmarshal(b, &v); err != nil {
		return err
	}
	if version := string(v.LockfileVersion); version != "1" && version != "2" && version != "3" {
		return &Error{Reason: badFormat}
	}
	if bytes.Count(b, []byte("{"))+bytes.Count(b, []byte("[")) > maxObjects {
		return &Error{Reason: tooMany}
	}
	var in struct {
		Packages map[string]*bunPackage `json:"packages"`
	}
	if err := unmarshal(b, &in); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(in.Packages)) {
		p := in.Packages[key]
		names := reBunKey.FindStringSubmatch(key[:min(len(key), maxText+1)])
		if p == nil || len(key) > maxText || names == nil {
			return &Error{Reason: syntax}
		}
		p.bundled = p.bundled && in.Packages[strings.TrimSuffix(strings.TrimSuffix(key, names[1]), "/")].isFetched()
		version, hash, ok := p.pin(names[1])
		if !ok {
			return &Error{Reason: syntax}
		}
		if err := l.once(0, Pin{Name: names[1], Version: version, Hash: hash}); err != nil {
			return err
		}
	}
	return nil
}

// withoutLastCommas is b with a blank for each comma between a value and a "}" or a "]". bun writes them, and JSON has none.
func withoutLastCommas(b []byte) []byte {
	b = bytes.Clone(b)
	comma, last := -1, byte(0) // the last comma, if only white space came since, and what stands before it
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case ' ', '\n', '\r', '\t':
			continue
		case ',':
			if comma = i; last != '{' && last != '[' {
				continue
			}
		case '}', ']':
			if comma >= 0 {
				b[comma] = ' '
			}
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		}
		comma, last = -1, c
	}
	return b
}

// bunPackage is the list of values of a package. Which ones it has depends on where the package comes from:
//
//	name@1.0.0                  address or "", object, hash
//	name@github:owner/repo#ref  object, tag, and a hash in newer versions
//	name@git+address#commit     object, tag, and a hash in newer versions
//	name@address of a tarball   object, and a hash in newer versions
//	name@file:folder            object; for name@link:folder and name@root: too
//	name@workspace:folder
type bunPackage struct {
	texts   []string
	form    string // of all its values: t for a text, o for the object
	bundled bool   // it comes in the tarball of the package around it
}

// isFetched is whether bun gets the package from elsewhere: it isn't the project, nor one of its workspaces. bun looks for "bundled" only at what such
// a package needs. pin has to take p first.
func (p *bunPackage) isFetched() bool {
	if p == nil {
		return false
	}
	_, what := nameAndRest(p.texts[0])
	return !strings.HasPrefix(what, "workspace:") && !strings.HasPrefix(what, "root:")
}

func (p *bunPackage) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	odd := errors.New("bun writes no such package")
	if d.PeekKind() != '[' {
		return odd
	}
	if _, err := d.ReadToken(); err != nil {
		return err
	}
	for len(p.form) <= len("ttot") {
		switch d.PeekKind() {
		case '"':
			s := ""
			if err := jsonv2.UnmarshalDecode(d, &s); err != nil {
				return err
			}
			p.texts, p.form = append(p.texts, s), p.form+"t"
		case '{':
			var needs struct {
				Bundled bool `json:"bundled"`
			}
			if err := jsonv2.UnmarshalDecode(d, &needs); err != nil {
				return err
			}
			p.bundled, p.form = needs.Bundled, p.form+"o"
		case ']':
			_, err := d.ReadToken()
			return err
		default:
			return odd
		}
	}
	return odd
}

// pin is the version and the hash of the package in a folder with this name.
func (p *bunPackage) pin(name string) (version, hash string, ok bool) {
	if !strings.HasPrefix(p.form, "t") {
		return "", "", false
	}
	own, what := nameAndRest(p.texts[0])
	kind, folder, _ := strings.Cut(what, ":")
	source, address, integrity := "", "", "" // the source of a package without an address
	switch {
	case !npmName(own):
		return "", "", false
	case p.form == "ttot" && what != "" && npmVersion(what):
		if version, address, integrity = what, p.texts[1], p.texts[2]; address == "" {
			address = npmAddress(own, version)
		}
	case p.form == "t" && kind == "workspace", p.form == "to" && (kind == "file" || kind == "link" || kind == "root"):
		source = "file:" + folder
	case (p.form == "tot" || p.form == "tott") && (strings.HasPrefix(what, "git+") || reGitHub.MatchString(what)):
		_, usual, _ := strings.Cut(what, "#")
		if at := reGitHub.FindStringSubmatch(what); at != nil {
			usual = strings.Join(at[1:], "-")
		}
		if source = tagged(what, p.texts[1], usual); own != name {
			source = alias(own, source)
		}
		if p.form == "tott" {
			integrity = p.texts[2]
		}
	case (p.form == "to" || p.form == "tot") && (kind == "http" || kind == "https" || reTarball.MatchString(what)):
		if address = what; kind == what {
			address = "file:" + what
		}
		if p.form == "tot" {
			integrity = p.texts[1]
		}
	default:
		return "", "", false
	}
	if hash = integrity; !isHash(hash) {
		return "", "", false
	}
	if p.bundled {
		return from(version, "bundled"), "", true // it isn't fetched, so nothing checks its hash
	}
	if ok = true; address != "" {
		source, hash, ok = lockedAs(name, own, address, integrity, version)
	}
	return from(version, source), hash, ok
}

// tagged is a git source, with the tag beside it unless that is the usual one: by the tag bun finds a package that it has fetched before.
func tagged(source, tag, usual string) string {
	if strings.EqualFold(tag, usual) {
		return source
	}
	return source + "@" + tag
}
