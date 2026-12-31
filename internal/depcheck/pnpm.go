package depcheck

import (
	"bytes"
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// The names in a pnpm-lock.yaml: of its parts, in an entry of packages, and in one of snapshots. pnpm lays the two entries of a package over
// each other, so a name of the one counts in the other too.
var (
	pnpmParts = []string{
		"lockfileVersion", "settings", "catalogs", "overrides", "packageExtensionsChecksum", "pnpmfileChecksum", "patchedDependencies",
		"ignoredOptionalDependencies", "time", "importers", "packages", "snapshots",
	}
	pnpmPackage = []string{
		"resolution", "version", "name", "engines", "cpu", "os", "libc", "deprecated", "hasBin", "bundledDependencies", "peerDependencies", "peerDependenciesMeta",
	}
	pnpmSnapshot = []string{"dependencies", "optionalDependencies", "transitivePeerDependencies", "optional"}
)

// PnpmLock reads a pnpm-lock.yaml of version 9.0, which pnpm 9 and 10 write: one pin for each entry of its packages. pnpm keeps a package
// in a folder with the package's own name and makes links to it, so an alias shows nowhere here.
//
// The rules are those of pnpm 10.34.11. It gets a package from what the entry's resolution says, and not from its key, and checks the hash of
// all but a git source and a folder.
func PnpmLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).pnpmLock) }

// pnpmEntry is an entry of packages so far.
type pnpmEntry struct {
	line   int
	key    string
	values map[string]string // by the names in it, as they stand in the file
}

func (l *list) pnpmLock(b []byte) error {
	if first, _, _ := bytes.Cut(b, []byte("\n")); string(bytes.TrimSuffix(first, []byte("\r"))) != "lockfileVersion: '9.0'" {
		return &Error{Reason: badFormat}
	}
	part, e := "", (*pnpmEntry)(nil) // what the next line belongs to; e is nil outside of packages
	parts, keys := map[string]bool{}, map[string]bool{}
	end := func() error {
		if e == nil {
			return nil
		}
		p, ok := e.pin()
		if !ok {
			return &Error{syntax, e.line}
		}
		return l.once(e.line, p)
	}
	err := yamlLines(b, func(y yamlLine) error {
		if y.depth < 2 {
			if err := end(); err != nil {
				return err
			}
			e = nil
		}
		ok := true
		switch isPackage := part == "packages"; {
		case y.depth == 0:
			part, ok = y.name, !parts[y.name] && slices.Contains(pnpmParts, y.name)
			parts[part] = true
			if part == "packages" || part == "snapshots" {
				ok = ok && (y.value == "" || y.value == "{}") // the entries are on lines of their own
			}
		case !isPackage && part != "snapshots" || y.depth > 2:
		case y.depth == 1 && isPackage:
			ok = !keys[y.name] && y.value == ""
			keys[y.name], e = true, &pnpmEntry{line: y.number, key: y.name, values: map[string]string{}}
		case y.depth == 1:
			ok = y.value == "" || y.value == "{}"
		case isPackage:
			_, again := e.values[y.name]
			ok = !again && slices.Contains(pnpmPackage, y.name)
			e.values[y.name] = y.value
		default:
			ok = slices.Contains(pnpmSnapshot, y.name)
		}
		if !ok {
			return &Error{syntax, y.number}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return end()
}

// pin is the pin of e. ok is false if pnpm writes no such entry.
func (e *pnpmEntry) pin() (p Pin, ok bool) {
	name, version := nameAndRest(e.key)
	if !npmName(name) || strings.Contains(version, "(") { // only in snapshots a key has the peers of a package, in brackets
		return p, false
	}
	if own, there := e.values["name"]; there {
		if own, rest, ok := yamlText(own, false); !ok || rest != "" || own != name {
			return p, false
		}
	}
	given, there := e.values["version"]
	if there {
		rest := ""
		if given, rest, ok = yamlText(given, false); !ok || rest != "" || !npmVersion(given) {
			return p, false
		}
	}
	switch {
	case !npmVersion(version):
		version = given // the key has an address
	case there && given != version:
		return p, false
	}
	text := map[string]string{} // of the resolution
	rest, ok := yamlFlow(e.values["resolution"], 1, func(name, value string) bool {
		_, again := text[name]
		text[name] = value
		return !again && value != ""
	})
	if !ok || rest != "" {
		return p, false
	}
	var names []string // which ones a resolution of its type can have
	switch text["type"] {
	case "":
		names = []string{"integrity", "tarball", "gitHosted", "path"}
	case "git":
		names = []string{"type", "repo", "commit", "path"}
	case "directory":
		names = []string{"type", "directory"}
	}
	for name := range text {
		if !slices.Contains(names, name) { // also for the type of a runtime, which has a file for each system
			return p, false
		}
	}
	source, hash, address := "", "", text["tarball"]
	switch integrity := text["integrity"]; {
	case text["repo"] != "" && text["commit"] != "":
		if source = text["repo"] + "#" + text["commit"]; !strings.HasPrefix(source, "git") {
			source = "git+" + source
		}
	case text["directory"] != "":
		source = "file:" + text["directory"]
	case text["type"] != "", !isHash(integrity), address == "" && (integrity == "" || version == ""):
		return p, false
	default:
		address = cmp.Or(address, npmAddress(name, version))
		if source, hash, ok = locked(address, integrity, name, version, false); !ok {
			return p, false
		}
	}
	if path := text["path"]; path != "" {
		source = cmp.Or(source, address) + "&path:" + path
	}
	return Pin{Name: name, Version: from(version, source), Hash: hash}, true
}

// isHash says whether integrity is "" or in the form that bun and pnpm write. They take one that they can't read for none.
func isHash(integrity string) bool {
	return hashes(integrity, 0) == integrity && !strings.HasPrefix(integrity, "sha224-")
}

// The part of YAML that pnpm writes: two spaces for each step, and on a line a name or an item of a list. Behind it stands a text, or a map
// or a list on the same line. All else is refused, such as a comment, an anchor, a text that goes on in the next line and a second document:
// with one of these the lines after it could stand for something else than they seem to.

// yamlLine is a line of a YAML file.
type yamlLine struct {
	number int
	depth  int    // in steps
	name   string // "" for an item
	value  string // as it stands in the file; "" for a name with lines of its own
}

var reYAMLBlock = regexp.MustCompile(`^[|>]2?[-+]?$`) // a text on lines of its own follows

// yamlLines calls f with each line of b, but for the empty ones and those of a text.
func yamlLines(b []byte, f func(yamlLine) error) error {
	last := yamlLine{depth: -1} // the file itself
	for n, s := range lines(b) {
		text := strings.TrimLeft(s, " ")
		y := yamlLine{number: n, depth: (len(s) - len(text)) / 2}
		ok := plain(s)
		if ok && (s == "" || reYAMLBlock.MatchString(last.value) && (text == "" || y.depth > last.depth)) {
			continue
		}
		item, isItem := strings.CutPrefix(text, "- ")
		switch {
		case !ok || len(s)-len(text) != 2*y.depth:
			ok = false
		case isItem:
			y.value, ok = item, isYAMLValue(item)
		default:
			rest, isName, isSpace := "", false, false
			y.name, rest, ok = yamlText(text, false)
			if rest, isName = strings.CutPrefix(rest, ":"); rest != "" {
				y.value, isSpace = strings.CutPrefix(rest, " ")
				ok = ok && isSpace && (isYAMLValue(y.value) || reYAMLBlock.MatchString(y.value))
			}
			ok = ok && isName && y.name != ""
		}
		if last.value == "" {
			ok = ok && y.depth == last.depth+1
		} else { // an item comes only after another one, and all items of a list are at one depth
			ok = ok && y.depth <= last.depth && isItem == (last.name == "" && y.depth == last.depth)
		}
		if !ok {
			return &Error{syntax, n}
		}
		if err := f(y); err != nil {
			return err
		}
		last = y
	}
	if last.value == "" {
		return &Error{syntax, last.number} // YAML's null, which pnpm doesn't write
	}
	return nil
}

func isYAMLValue(s string) bool {
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		rest, ok := yamlFlow(s, 4, nil)
		return ok && rest == ""
	}
	_, rest, ok := yamlText(s, false)
	return ok && rest == ""
}

// yamlFlow reads the map or the list at the start of s, with at most deep ones in each other, and gives what follows it. It calls f with
// each name in it, "" in a list, and the text of that, "" for another map or list.
func yamlFlow(s string, deep int, f func(name, text string) bool) (rest string, ok bool) {
	end, isMap := "}", strings.HasPrefix(s, "{")
	if !isMap {
		end = "]"
	}
	if deep == 0 || !isMap && !strings.HasPrefix(s, "[") {
		return "", false
	}
	s = s[1:]
	for first := true; ; first = false {
		if rest, ok = strings.CutPrefix(s, end); ok {
			return rest, true
		}
		if !first {
			if s, ok = strings.CutPrefix(s, ", "); !ok {
				return "", false
			}
		}
		name, text := "", ""
		if isMap {
			isText := false
			name, s, isText = yamlText(s, true)
			if s, ok = strings.CutPrefix(s, ": "); !ok || !isText || name == "" {
				return "", false
			}
		}
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			s, ok = yamlFlow(s, deep-1, nil)
		} else {
			text, s, ok = yamlText(s, true)
		}
		if !ok || f != nil && !f(name, text) {
			return "", false
		}
	}
}

// yamlText reads the text at the start of s and gives what follows it: at the end of a name the ":", and inFlow, in a map or a list, a comma
// or a bracket too. A text in double quotes counts as "". pnpm writes them only for what no pin has.
func yamlText(s string, inFlow bool) (text, rest string, ok bool) {
	i := 0
	switch {
	case strings.HasPrefix(s, "'"):
		for i = 1; i < len(s); i++ {
			if s[i] != '\'' {
				continue
			}
			if i++; !strings.HasPrefix(s[i:], "'") { // two of them stand for one
				return strings.ReplaceAll(s[1:i-1], "''", "'"), s[i:], true
			}
		}
		return "", "", false
	case strings.HasPrefix(s, `"`):
		for i = 1; i < len(s) && s[i] != '"'; i++ {
			if s[i] == '\\' {
				i++
			}
		}
		if i >= len(s) {
			return "", "", false
		}
		return "", s[i+1:], true
	}
	for i < len(s) && !(s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ')) && !(inFlow && strings.IndexByte(",[]{}", s[i]) >= 0) {
		i++
	}
	text, rest = s[:i], s[i:]
	ok = text != "" && text != "<<" && strings.IndexByte("-?:,[]{}#&*!|=>'\"%@` ", text[0]) < 0
	return text, rest, ok && !strings.Contains(text, " #") && !strings.HasSuffix(text, " ") && !strings.HasSuffix(text, ":")
}
