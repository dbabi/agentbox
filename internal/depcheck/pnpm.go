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
		"ignoredOptionalDependencies", "time", "importers", "packages", "snapshots", "untrackedPnpmfileReadPackageHook",
	}
	pnpmPackage = []string{
		"resolution", "version", "name", "engines", "cpu", "os", "libc", "deprecated", "hasBin", "bundledDependencies", "peerDependencies", "peerDependenciesMeta",
	}
	pnpmSnapshot = []string{"dependencies", "optionalDependencies", "transitivePeerDependencies", "optional"}
	pnpmNeeds    = []string{"dependencies", "devDependencies", "optionalDependencies"}
	pnpmFile     = []string{"type", "archive", "url", "integrity", "bin", "prefix"} // of a runtime for one system
)

// PnpmLock reads a pnpm-lock.yaml of version 9.0, which pnpm 9 to 12 write: one pin for each entry of its packages, and one more for each other name
// that a package has for one that needs it. Such an alias has the source "npm:" and the package's own name.
//
// The rules are those of pnpm 10.34.11. It gets a package from what the entry's resolution says, and not from its key, and checks the hash of
// all but a git source and a folder. So a folder in a repository that only the key names isn't in the pin: pnpm then installs the whole one.
//
// A runtime, such as the Node that a project asks for, has a file for each system. Its pin has the hashes of all of them, and as the source the folders
// that they are in, with a * for the version.
//
// From pnpm 11 on the file can have a YAML document before the usual one, for the version of pnpm that the project asks for and for pnpm's
// plugins. It has packages of the same form, and pnpm runs their code, so their pins count too.
func PnpmLock(b []byte) ([]Pin, error) { return read("npm", b, (*list).pnpmLocks) }

var reYAMLDocument = regexp.MustCompile(`(?m)^---\r?(?:\n|\z)`) // the line before a document

func (l *list) pnpmLocks(b []byte) error {
	if !bytes.HasPrefix(b, []byte("---")) {
		return l.pnpmLock(b, 0)
	}
	at := append(reYAMLDocument.FindAllIndex(b, 2), []int{len(b), len(b)})
	if len(at) == 1 || at[0][0] > 0 {
		return &Error{syntax, 1}
	}
	first, usual := b[at[0][1]:at[1][0]], b[at[1][1]:]
	err := l.pnpmLock(first, 1)
	if err == nil && len(usual) > 0 { // a project without packages can have only the first one
		err = l.pnpmLock(usual, 2+bytes.Count(first, []byte("\n")))
	}
	return err
}

// pnpmEntry is an entry of packages so far: its texts by their names, "" for what is no text, and those of its resolution.
type pnpmEntry struct {
	line               int
	key                string
	values, resolution map[string]string

	files  []map[string]string // the same of each file of a runtime
	inFile bool                // the line is one of these, and not one of the systems that a file is for
}

// pnpmAlias is a name that a package can have for one that needs it, and the key of that package.
type pnpmAlias struct {
	line      int
	name, key string
}

// pnpmLock reads one document of the file, which has before lines before it.
func (l *list) pnpmLock(b []byte, before int) error {
	if first, _, _ := bytes.Cut(b, []byte("\n")); string(bytes.TrimSuffix(first, []byte("\r"))) != "lockfileVersion: '9.0'" {
		return &Error{Reason: badFormat}
	}
	part, e := "", (*pnpmEntry)(nil) // what the next line belongs to; e is nil outside of packages
	var above [4]string              // the names of the last line at each of these depths
	pins, aliases := map[string]Pin{}, []pnpmAlias(nil)
	end := func() error {
		if e == nil {
			return nil
		}
		p, ok := e.pin()
		if !ok {
			return &Error{syntax, e.line}
		}
		pins[e.key] = p
		return l.once(e.line, p)
	}
	err := yamlLines(b, before, func(y yamlLine) error {
		if y.depth < len(above) {
			above[y.depth] = y.name
		}
		if y.depth < 2 {
			if err := end(); err != nil {
				return err
			}
			e = nil
		}
		ok := true
		switch isNeed := y.depth > 1 && slices.Contains(pnpmNeeds, above[2]); {
		case y.depth == 0:
			part, ok = y.name, slices.Contains(pnpmParts, y.name)
			ok = ok && !(y.isText && (part == "importers" || part == "packages" || part == "snapshots"))
		case part == "packages" && y.depth == 1:
			e, ok = &pnpmEntry{line: y.number, key: y.name, values: map[string]string{}, resolution: map[string]string{}}, !y.isText
		case part == "packages":
			ok = e.read(y, above[2])
		case part == "snapshots" && y.depth == 1:
			ok = !y.isText
		case part == "snapshots" && y.depth == 2:
			ok = slices.Contains(pnpmSnapshot, y.name) && !(isNeed && y.isText)
		case part == "snapshots" && isNeed, part == "importers" && isNeed && y.depth == 4 && y.name == "version":
			key, isAlias := aliasIn(above[3], y.value)
			if ok = y.name != "" && y.value != "" && (!isAlias || npmName(above[3])); isAlias {
				aliases = append(aliases, pnpmAlias{y.number, above[3], key})
			}
		case part == "importers" && isNeed && y.depth < 4:
			ok = y.name != "" && !y.isText
		}
		if !ok {
			return &Error{syntax, y.number}
		}
		return nil
	})
	if err == nil {
		err = end()
	}
	for _, a := range aliases {
		p, there := pins[a.key]
		if err != nil || !there { // pnpm fails on one that isn't there
			continue
		}
		if p.Eco = l.eco; NeedsHash(p) { // else it is a folder, and an alias of one needs none either
			version, _ := Split(p.Version)
			p.Version = from(version, "npm:"+p.Name)
		}
		p.Name = a.name
		err = l.once(a.line, p)
	}
	return err
}

// aliasIn is whether value makes the name of a package that another one needs an alias, and the key of the package that it is for. The rule is pnpm's:
// value is a version, an address or a folder of the package with this name, or the key of any package.
func aliasIn(name, value string) (key string, ok bool) {
	at := strings.IndexByte(value, '@')
	if other := strings.IndexAny(value, ":("); at < 0 || at > 0 && other >= 0 && other < at {
		return "", false
	}
	key, _, _ = strings.Cut(value, "(") // the peers that the package has there follow
	own, _ := nameAndRest(key)
	return key, own != name
}

// read takes a line of the entry, which stands in the part of it with the name in. ok is false if pnpm writes no such line.
func (e *pnpmEntry) read(y yamlLine, in string) (ok bool) {
	switch {
	case y.depth == 2:
		e.values[y.name] = y.value
		return slices.Contains(pnpmPackage, y.name) && !(y.name == "resolution" && y.isText)
	case in != "resolution":
	case y.depth == 3:
		e.resolution[y.name] = y.value
		return y.value != "" || y.name == "variants" && !y.isText
	case y.depth == 4: // only a runtime has more: its files
		e.files = append(e.files, map[string]string{})
		return y.name == "" && !y.isText
	case y.depth == 5:
		e.inFile = y.name == "resolution"
		return !y.isText && (e.inFile || y.name == "targets")
	case y.depth == 6 && e.inFile:
		e.files[len(e.files)-1][y.name] = y.value
		return slices.Contains(pnpmFile, y.name)
	}
	return true // a system, a command, or what no pin has
}

// runtimePin is the source and the hash of a runtime. The hash is "" if one of its files has none.
func (e *pnpmEntry) runtimePin(version string) (source, hash string, ok bool) {
	var sources, sums []string
	for _, f := range e.files {
		address, sum := f["url"], f["integrity"]
		at := reHTTP.FindStringSubmatch(address)
		if _, ok := fetched(address); !ok || at == nil || at[3] == "" || f["type"] != "binary" || !isHash(sum) {
			return "", "", false
		}
		sources = append(sources, strings.ReplaceAll(address[:strings.LastIndexByte(address, '/')], version, "*"))
		if sum != "" {
			sums = append(sums, sum)
		}
	}
	if len(sums) < len(e.files) {
		sums = nil
	}
	slices.Sort(sources)
	slices.Sort(sums)
	return strings.Join(slices.Compact(sources), " "), strings.Join(sums, " "), true
}

// pin is the pin of e. ok is false if pnpm writes no such entry.
func (e *pnpmEntry) pin() (p Pin, ok bool) {
	name, version := nameAndRest(e.key)
	if !npmName(name) || strings.Contains(version, "(") { // only in snapshots a key has the peers of a package, in brackets
		return p, false
	}
	if own, there := e.values["name"]; there && own != name {
		return p, false
	}
	given, there := e.values["version"]
	switch {
	case there && (given == "" || !npmVersion(given)):
		return p, false
	case !npmVersion(version):
		version = given // the key has an address
	case there && given != version:
		return p, false
	}
	text := e.resolution
	var names []string // which ones a resolution of its type can have
	switch text["type"] {
	case "":
		names = []string{"integrity", "tarball", "gitHosted", "path"}
	case "git":
		names = []string{"type", "repo", "commit", "path"}
	case "directory":
		names = []string{"type", "directory"}
	case "variations":
		names = []string{"type", "variants"}
	}
	for name := range text {
		if !slices.Contains(names, name) {
			return p, false
		}
	}
	source, hash, address := "", "", text["tarball"]
	switch integrity := text["integrity"]; {
	case len(e.files) > 0 && version != "":
		source, hash, ok = e.runtimePin(version)
		return Pin{Name: name, Version: from(version, source), Hash: hash}, ok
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

// isHash says whether integrity is "" or one hash in the form that bun and pnpm write. bun checks nothing else: no sha224, and none of two.
func isHash(integrity string) bool {
	return hashes(integrity, 0) == integrity && !strings.HasPrefix(integrity, "sha224-")
}

// The part of YAML that pnpm writes: two spaces for each step, and on a line a name or an item of a list. Behind it stands a text, or a map
// or a list on the same line. An item can also be a map on lines of its own, which begins on the line of the item. All else is refused, such as a
// comment, an anchor, a text that goes on in the next line and another document: with one of these the lines after it could stand for something else
// than they seem to. A map with a name twice is no YAML.

// yamlLine is a name or an item in a YAML file. One in a map or a list on one line counts as if it had a line of its own: for YAML the two are the same.
type yamlLine struct {
	number int
	depth  int    // in steps
	name   string // "" for an item
	value  string // its text; "" for a map, for a list, and for a text that no pin has (yamlText)
	isText bool   // that is a text
}

var reYAMLBlock = regexp.MustCompile(`^[|>](2?)[-+]?$`) // a text on lines of its own follows, which begins with a blank if there is a 2

// yamlLines calls f with each line of b, but for the empty ones and those of a text. b has before lines before it in its file.
func yamlLines(b []byte, before int, f func(yamlLine) error) error {
	last, value := yamlLine{depth: -1}, "" // the file itself, and what stands behind the last name or item in its line
	var names []map[string]bool            // so far, of the map at each depth that the line is in; nil for a list
	inBlock := false                       // a line of the text after last has come
	for n, s := range lines(b) {
		n += before
		text := strings.TrimLeft(s, " ")
		y := yamlLine{number: n, depth: (len(s) - len(text)) / 2}
		ok := plain(s) && !strings.ContainsAny(s, "\u00a0\ufeff") // pnpm writes a text with one of these in double quotes, as an escape
		if ok && s == "" {
			continue
		}
		if block := reYAMLBlock.FindStringSubmatch(value); ok && block != nil && (text == "" || y.depth > last.depth) {
			if !inBlock && block[1] == "" && (text == "" || len(s)-len(text) != 2*(last.depth+1)) {
				return &Error{syntax, n} // this line says how deep the others have to be
			}
			inBlock = true
			continue
		}
		item, isItem := strings.CutPrefix(text, "- ")
		ok = ok && len(s)-len(text) == 2*y.depth
		if value == "" {
			ok = ok && y.depth == last.depth+1
		} else {
			ok = ok && y.depth <= last.depth && isItem == (names[y.depth] == nil)
		}
		if !ok {
			return &Error{syntax, n}
		}
		if names = names[:min(len(names), y.depth+1)]; isItem {
			names, value = append(names[:y.depth], nil), ""
			if _, rest, isText := yamlText(item, false); isText && rest == "" || isYAMLFlow(item) {
				value = item
			}
			if err := y.give(value, f); err != nil {
				return err
			}
			if last, inBlock = y, false; value != "" {
				continue
			}
			y.depth, text = y.depth+1, item
		}
		if len(names) == y.depth {
			names = append(names, map[string]bool{})
		}
		isSpace := true
		y.name, value, ok = yamlName(text, false, names[y.depth])
		if value != "" {
			value, isSpace = strings.CutPrefix(value, " ")
		}
		if !ok || !isSpace {
			return &Error{syntax, n}
		}
		if err := y.give(value, f); err != nil {
			return err
		}
		last, inBlock = y, false
	}
	if value == "" {
		return &Error{syntax, last.number} // YAML's null, which pnpm doesn't write
	}
	return nil
}

func isYAMLFlow(s string) bool { return strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") }

// give calls f with y, whose value stands in the file as s, and then with each name and item in that.
func (y yamlLine) give(s string, f func(yamlLine) error) error {
	rest, ok := "", true
	if y.isText = s != "" && !isYAMLFlow(s); y.isText && !reYAMLBlock.MatchString(s) {
		y.value, rest, ok = yamlText(s, false)
	}
	if !ok || rest != "" {
		return &Error{syntax, y.number}
	}
	err := f(y)
	if err == nil && isYAMLFlow(s) {
		if rest, err = y.flow(s, 4, f); rest != "" {
			err = &Error{syntax, y.number}
		}
	}
	return err
}

// flow reads the map or the list at the start of s, which is the value of y and has at most deep ones in each other, and gives what follows it. It calls f
// with each name and item in it.
func (y yamlLine) flow(s string, deep int, f func(yamlLine) error) (rest string, err error) {
	end, isMap := "}", s[0] == '{'
	if !isMap {
		end = "]"
	}
	s = s[1:]
	bad, names := &Error{syntax, y.number}, map[string]bool{}
	for first := true; ; first = false {
		if rest, ok := strings.CutPrefix(s, end); ok {
			return rest, nil
		}
		in, ok := yamlLine{number: y.number, depth: y.depth + 1}, true
		if !first {
			s, ok = strings.CutPrefix(s, ", ")
		}
		if ok && isMap {
			if in.name, s, ok = yamlName(s, true, names); ok {
				s, ok = strings.CutPrefix(s, " ")
			}
		}
		if in.isText = !isYAMLFlow(s); ok && in.isText {
			in.value, s, ok = yamlText(s, true)
		}
		if !ok || deep == 1 && !in.isText {
			return "", bad
		}
		if err := f(in); err != nil {
			return "", err
		}
		if !in.isText {
			if s, err = in.flow(s, deep-1, f); err != nil {
				return "", err
			}
		}
	}
}

// yamlName reads the name at the start of s and its ":", and gives what follows. ok is false if the map has it already, which had says, and for the name <<:
// it stands for all that another map has, and pnpm doesn't write it.
func yamlName(s string, inFlow bool, had map[string]bool) (name, rest string, ok bool) {
	name, rest, ok = yamlText(s, inFlow)
	rest, isName := strings.CutPrefix(rest, ":")
	ok = ok && isName && name != "" && name != "<<" && !had[name]
	had[name] = true
	return name, rest, ok
}

// reYAMLOther is what YAML takes for a number, a date or nothing, in small letters, if it has no quotes.
var reYAMLOther = regexp.MustCompile(`^(?:[-+]?(?:0b[01_]+|0x[0-9a-f_]+|0o[0-7_]+|[0-9][0-9_]*(?:\.[0-9_]*)?(?:e[-+]?[0-9]+)?|\.[0-9_]+(?:e[-+]?[0-9]+)?|\.inf|\.nan)|` +
	`[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[t \t].*)?|~|null)$`)

// yamlText reads the text at the start of s and gives what follows it: at the end of a name the ":", and inFlow, in a map or a list, a comma
// or a bracket too. A text in double quotes counts as "", and so does what is no text for YAML, but for true and false. pnpm writes them only
// for what no pin has.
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
	ok = text != "" && strings.IndexByte("-?:,[]{}#&*!|=>'\"%@` ", text[0]) < 0
	ok = ok && !strings.Contains(text, " #") && !strings.HasSuffix(text, " ") && !strings.HasSuffix(text, ":")
	if reYAMLOther.MatchString(strings.ToLower(text)) {
		text = ""
	}
	return text, rest, ok
}
