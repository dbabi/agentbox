package depcheck

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The rules here are those of pip 25.1.1 and uv 0.14.0, which a task has both. Nobody can say which one read the file, so a line that they
// read in two ways is refused.

var (
	reCoding  = regexp.MustCompile(`coding[:=]\s*[-\w.]`)
	reComment = regexp.MustCompile(`(?:^|[ \t]+)#.*$`)
	// a package's name, its extras, and what is asked of it. With a "/" in the extras pip takes the line for a folder, if there is one
	reRequirement = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)[ \t]*(\[[A-Za-z0-9._, \t-]*\])?[ \t]*(.*)$`)
	reEquals      = regexp.MustCompile(`^===?[ \t]*([^ \t]+)$`)
	reAround      = regexp.MustCompile(` *([,<>=!~()]+) *`)
	reExtras      = regexp.MustCompile(`\[[^\]]+\]$`)
	reFileHash    = regexp.MustCompile(`^(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$`)
)

// archives are the ends of the names that pip takes for a file, whatever stands before: a==1.0+x.zip is one.
var archives = []string{".zip", ".whl", ".tar.bz2", ".tbz", ".tar.gz", ".tgz", ".tar", ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"}

// pyOption is an option that a requirements file may have: its long name, and whether a value follows.
type pyOption struct {
	long  string
	value bool
}

var pyOptions = map[string]pyOption{
	"-r": {requirement, true}, "-c": {constraint, true}, "-e": {editable, true}, "-i": {"--index-url", true}, "-f": {"--find-links", true},
	requirement: {requirement, true}, constraint: {constraint, true}, editable: {editable, true}, "--index-url": {"--index-url", true}, "--find-links": {"--find-links", true},
	"--extra-index-url": {"--extra-index-url", true}, "--trusted-host": {"--trusted-host", true}, "--no-binary": {"--no-binary", true}, "--only-binary": {"--only-binary", true},
	"--use-feature": {"--use-feature", true}, "--no-index": {"--no-index", false}, "--pre": {"--pre", false}, "--prefer-binary": {"--prefer-binary", false},
	"--require-hashes": {"--require-hashes", false},
}

const requirement, constraint, editable = "--requirement", "--constraint", "--editable"

// anyVersion is the source of a requirement that names no version. The source of one that names some has no white space: ">=2,<3".
const anyVersion = "*"

// ranges are what can stand before a version, or before a list of them in brackets.
const ranges = "<>=!~("

// IsRequirements is whether the file at path is a requirements file by its name. Any other one is, too, if one of these includes it.
func IsRequirements(path string) bool {
	name := path[strings.LastIndexByte(path, '/')+1:]
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// Requirements reads a requirements file: one pin for each line. Only a name with one "==" and a version has that version, without its
// extras and its marker. Any other line has its text as the source: ">=2", "*" for any version, an address, or the value of an option. An
// option has its long name, and an address or a path alone is its own name. The project names each of them itself.
func Requirements(b []byte) ([]Pin, error) { return read("python", b, (*list).requirements) }

func (l *list) requirements(b []byte) error {
	text := string(b)
	if at := badAt(text, func(c rune) bool { return unicode.IsControl(c) || unicode.IsSpace(c) }); at >= 0 {
		return &Error{syntax, lineAt(b, at)}
	}
	var line strings.Builder // so far, over more than one line of the file
	first, open := 0, false  // where it starts, and whether the last one ended in a backslash
	for n, s := range lines(b) {
		if n > maxLines {
			return &Error{tooMany, n}
		}
		comment := strings.HasPrefix(strings.TrimLeft(s, " \t"), "#")
		if n <= 2 && s != "" && s[0] == '#' && reCoding.MatchString(s) {
			return &Error{syntax, n} // pip goes by it
		}
		if open && !comment && s != "" && !strings.ContainsAny(s[:1], " \t") && !strings.ContainsAny(line.String()[max(0, line.Len()-1):], " \t") {
			return &Error{syntax, n} // one word for pip and two for uv
		}
		if !open {
			first = n
			line.Reset()
		}
		rest, more := strings.CutSuffix(s, `\`)
		if open = more && !comment; open {
			if s = rest; reComment.MatchString(s) {
				return &Error{syntax, n} // pip takes the next line for a part of the comment
			}
		}
		if comment {
			s = " " + s
		}
		if line.WriteString(s); open {
			continue
		}
		if err := l.requirementLine(first, strings.Trim(reComment.ReplaceAllString(line.String(), ""), " \t")); err != nil {
			return err
		}
	}
	if open {
		return &Error{syntax, first}
	}
	return nil
}

// requirementLine reads one line, without its comment and the white space around it.
func (l *list) requirementLine(n int, s string) error {
	if s == "" {
		return nil
	}
	bad := &Error{syntax, n}
	if strings.Contains(s, `\`) || strings.Contains(s, "${") {
		return bad
	}
	var words, options []string // and the first option with all that follows
	size := 0                   // of the words
	for w := range strings.FieldsFuncSeq(s, func(c rune) bool { return c == ' ' || c == '\t' }) {
		if len(options) > 0 || w[0] == '-' {
			options = append(options, w)
			continue
		}
		words = append(words, w)
		if size += len(w) + 1; size > maxLine {
			return bad
		}
	}
	p, ok := Pin{Direct: true}, false
	if len(words) == 0 {
		p.Name, p.Version, ok = option(options)
	} else if p.Hash, ok = lineHashes(options); ok {
		p.Name, p.Version = asked(strings.Join(words, " "))
		ok = p.Name != "" && !strings.Contains(p.Name, "=>") // which stands between a version and its source
	}
	if !ok {
		return bad
	}
	if p.Eco = l.eco; l.seen[p] {
		return nil
	}
	if l.seen == nil {
		l.seen = map[Pin]bool{}
	}
	l.seen[p] = true
	return l.add(n, p)
}

// option reads a line with one option and its value.
func option(words []string) (name, version string, ok bool) {
	word, value, with := strings.Cut(words[0], "=")
	if s := words[0]; len(s) > 2 && s[1] != '-' {
		word, value, with = s[:2], s[2:], true // -rfile. In -r=file the "=" is a part of the name for pip, but not for uv
	}
	o, known := pyOptions[word]
	if !known {
		return "", "", false
	}
	if !o.value {
		return o.long, "", !with && len(words) == 1
	}
	switch {
	case !with && len(words) == 2:
		value = words[1]
	case !with || len(words) > 1:
		return "", "", false
	}
	if value == "" || value[0] == '=' || strings.ContainsAny(value, `"'`) || strings.Contains(value, "#") && o.long != editable {
		return "", "", false
	}
	return o.long, from("", value), true
}

// lineHashes reads the options after a requirement, which can only be hashes.
func lineHashes(words []string) (string, bool) {
	var hashes []string
	for i := 0; i < len(words); i++ {
		value, ok := strings.CutPrefix(words[i], "--hash=")
		if !ok && words[i] == "--hash" && i+1 < len(words) {
			i++
			value, ok = words[i], true
		}
		if !ok || !reFileHash.MatchString(value) {
			return "", false
		}
		hashes = append(hashes, value)
	}
	slices.Sort(hashes)
	return strings.Join(slices.Compact(hashes), " "), true
}

// asked gives the name and the Version for the text of a requirement, or no name if it is none for pip and for uv.
func asked(s string) (name, version string) {
	head, _, _ := strings.Cut(s, ";")
	head = strings.TrimRight(head, " ")
	m := reRequirement.FindStringSubmatch(head)
	file := strings.ToLower(reExtras.ReplaceAllString(head, ""))
	if m == nil || slices.ContainsFunc(archives, func(end string) bool { return strings.HasSuffix(file, end) }) && !strings.HasPrefix(m[3], "@") {
		return s, from("", s)
	}
	name = pyName(m[1])
	switch what := m[3]; {
	case what == "":
		return name, from("", anyVersion)
	case what[0] == '@':
		_, address, _ := strings.Cut(s, "@")
		if address = strings.Trim(address, " "); address == "" || strings.ContainsAny(address[:1], ranges+anyVersion) {
			return "", "" // else IsRange could take it for a version
		}
		return name, from("", address)
	case strings.ContainsAny(what[:1], ranges):
		if v := reEquals.FindStringSubmatch(what); v != nil {
			if _, ok := parsePy(v[1]); ok {
				return name, v[1]
			}
		}
		return name, from("", reAround.ReplaceAllString(what, "$1"))
	}
	return s, from("", s)
}

// IsRange is whether p, a pin of a requirements file, is a package with no version of its own: its source says which ones it can have.
func IsRange(p Pin) bool {
	_, source := Split(p.Version)
	return pyName(p.Name) != "" && (source == anyVersion || source != "" && strings.ContainsAny(source[:1], ranges))
}

// Include gives the path of the file that p, a pin of the requirements file at the path file, names with -r or -c. ok is false if p names
// none, if the file isn't below the root, and if a ".." comes after the name of a folder: where that leads depends on whether the folder is
// a link, and pip and uv open different files then.
func Include(file string, p Pin) (at string, ok bool) {
	_, to := Split(p.Version)
	if p.Eco != "python" || p.Name != requirement && p.Name != constraint || path.IsAbs(to) || strings.Contains(to, ":") {
		return "", false
	}
	down := false
	for _, name := range strings.Split(to, "/") {
		if name == ".." && down {
			return "", false
		}
		down = down || name != ".." && name != "." && name != ""
	}
	at = path.Join(path.Dir(file), to)
	return at, inside(at)
}
