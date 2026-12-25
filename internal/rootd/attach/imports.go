package attach

import (
	"bytes"
	"cmp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// imports passes to try each name that the text b of an instruction file in dir can import, as Claude Code 2.1.330 reads
// one: the table it was checked against is in TestImportNames (#921). try says whether the name can be a dir.
//
// Claude Code takes the imports of a CLAUDE.md or a rule from its Markdown, once the HTML comments are out, and those of a
// command or a skill from its text, once the placeholders are filled. Which of these b is, and what a Markdown parser
// makes of it, is not worked out here. Each "@" starts an import, also one in a mail address: Claude Code's parser can cut
// a text in the middle of a word. A name ends at white space, at a "/", and at each character that ends it somewhere. So a
// name can come here that Claude Code doesn't take: if no file has it, it costs a look, and if one has, the file is a
// control path that needn't be one.
//
// shortcut: a command's or a skill's import isn't seen if its name depends on what a person types after the command, on
// the arguments it declares, on what a shell command in it prints, on the session's id, or on a "[" after an "@" in quotes.
// Nor is one whose name is in both the text and the path of the skill's dir, if white space, a "#", a quote, U+FFFE or
// U+FFFF is in that path, or if a link leads to the dir and the name doesn't start with it. Nor is one that a session
// takes from another working dir than follow tries. Then a change to what it imports asks nothing, though the command or
// the skill itself did. Add those once a session needs it.
func imports(b []byte, dir string, spend func(n int) error, try func(name []byte) (dir bool, err error)) error {
	if err := spend(4 * len(b)); err != nil {
		return err
	}
	has := func(s string) bool { return bytes.Contains(b, []byte(s)) }
	raw := view{up: has("/..")}
	bare, quoted := []view{raw}, []view{raw}
	if has(`\[`) || has(`\]`) {
		bare = append(bare, view{up: raw.up, brackets: true})
	}
	if has("$ARGUMENTS") || has("${CLAUDE_") || has(`\$`) || has("\ufffe") || has("\uffff") {
		skill := has(skillDir)
		for _, e := range efforts {
			fill := view{up: true, fill: true, dir: []byte(dir), effort: []byte(e)}
			bare, quoted = append(bare, fill), append(quoted, fill)
			if skill {
				fill.dir = nil // a command has none, and keeps the placeholder
				bare, quoted = append(bare, fill), append(quoted, fill)
			}
			if !has(effort) {
				break
			}
		}
	}
	s := scan{spend: spend, try: try}
	for _, v := range bare {
		if err := s.bare(v, b); err != nil {
			return err
		}
	}
	if has("-->") { // a comment that goes on in the next line is not one of those that Claude Code takes out of a name
		for line := range bytes.FieldsFuncSeq(b, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if end := bytes.LastIndex(line, []byte("-->")); end >= 0 {
				if err := s.bare(view{up: true, comments: end}, line); err != nil {
					return err
				}
			}
		}
	}
	for _, v := range quoted {
		v.quoted = true
		if err := s.inQuotes(v, b); err != nil {
			return err
		}
	}
	return nil
}

// view is a way to read a text for its imports.
type view struct {
	up       bool // a "/.." can follow, so a name goes on where its dir isn't there: Claude Code cleans it before it opens it
	comments int  // unless 0: without the HTML comments, the last of which ends here
	brackets bool // with "\[" and "\]" as "[" and "]", as in a link's text
	fill     bool // with nothing for $ARGUMENTS, and these two for the skill's dir, unless nil, and the session's effort
	dir      []byte
	effort   []byte
	quoted   bool // between quotes, where white space is part of the name
}

// The placeholders of a command or a skill whose values are known here.
const (
	projectDir = "${CLAUDE_PROJECT_DIR}"
	skillDir   = "${CLAUDE_SKILL_DIR}"
	effort     = "${CLAUDE_EFFORT}"
)

var efforts = []string{"low", "medium", "high", "xhigh", "max"}

// maxName is past the text of any file that Claude Code takes imports from: 4 MiB, or 4,000,000 characters filled.
const maxName = 4 << 20

var (
	replacement = []byte("\ufffd")
	workspace   = []byte(Workspace)
)

// next is what the view has in place of the n bytes of b from j on. n is 0 where white space ends a name.
func (v *view) next(b []byte, j int) (c []byte, n int) {
	if j == len(b) {
		return nil, 0
	}
	rest := b[j:]
	starts := func(s string) bool { return bytes.HasPrefix(rest, []byte(s)) }
	switch {
	case rest[0] == '\\' && !v.quoted && (v.comments > 0 || starts(`\ `)):
		n := 1
		for j+n+4 <= v.comments && bytes.HasPrefix(rest[n:], []byte("<!--")) { // comments in the "\ "
			n += 4 + bytes.Index(rest[n+4:], []byte("-->")) + 3
		}
		if n < len(rest) && rest[n] == ' ' {
			return rest[n : n+1], n + 1
		}
		return rest[:1], 1
	case rest[0] == '\\' && v.brackets:
		n := len(rest) - len(bytes.TrimLeft(rest, `\`))
		if n < len(rest) && (rest[n] == '[' || rest[n] == ']') {
			return rest[n : n+1], n + 1
		}
		return rest[:n], n
	case rest[0] == '\\' && v.fill && (j == 0 || b[j-1] != '\\') && len(rest) > 2 && rest[1] == '$' && (isDigit(rest[2]) || bytes.HasPrefix(rest[2:], []byte("ARGUMENTS"))):
		return rest[1:2], 2
	case rest[0] == '<' && j+4 <= v.comments && starts("<!--"):
		return nil, 4 + bytes.Index(rest[4:], []byte("-->")) + 3
	case rest[0] != '$' || !v.fill:
	case starts(projectDir):
		return workspace, len(projectDir)
	case v.dir != nil && starts(skillDir):
		return v.dir, len(skillDir)
	case starts(effort):
		return v.effort, len(effort)
	case starts("$ARGUMENTS"):
		n := argument(rest)
		return rest[:n], cmp.Or(n, len("$ARGUMENTS"))
	}
	r, n := utf8.DecodeRune(rest)
	switch {
	case r == utf8.RuneError && n == 1: // one for each start of a character that goes on wrong, as JavaScript's decoder has it
		for n = min(3, len(rest)); n > 1 && utf8.FullRune(rest[:n]); n-- {
		}
		return replacement, n
	case v.fill && (r == '\ufffe' || r == '\uffff'): // Claude Code marks with these what it fills in
		return replacement, n
	case !v.quoted && isSpace(r):
		return nil, 0
	}
	return rest[:n], n
}

// isSpace is JavaScript's \s.
func isSpace(r rune) bool { return r == '\ufeff' || r != '\u0085' && unicode.IsSpace(r) }

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

func isWord(c byte) bool { return isDigit(c) || 'a' <= c|0x20 && c|0x20 <= 'z' || c == '_' }

// argument is how long the "$ARGUMENTS[n]" is that b starts with, or 0. It stays as it is if nobody typed that argument.
func argument(b []byte) int {
	b, ok := bytes.CutPrefix(b, []byte("$ARGUMENTS["))
	n := len(b) - len(bytes.TrimLeft(b, "0123456789"))
	if !ok || n == 0 || n == len(b) || b[n] != ']' {
		return 0
	}
	return len("$ARGUMENTS[") + n + 1
}

// ends reports whether a name can end before c.
func ends(c []byte) bool { return len(c) > 0 && strings.IndexByte(" /\\*_`[]<!#", c[0]) >= 0 }

type scan struct {
	spend func(n int) error
	try   func(name []byte) (dir bool, err error)
	name  []byte
}

// bare tries the names that no quotes hold.
func (s *scan) bare(v view, b []byte) error {
	for j := 0; ; {
		n := bytes.IndexByte(b[j:], '@')
		if n < 0 {
			return nil
		}
		j += n + 1
		if err := s.at(v, b, j); err != nil {
			return err
		}
	}
}

// at tries the names that b has from j on.
func (s *scan) at(v view, b []byte, j int) error {
	s.name = s.name[:0]
	part, dir := 0, true // where the last part of the name starts, and whether there can be a dir before it
	for {
		c, n := v.next(b, j)
		if err := s.spend(16 + n); err != nil {
			return err
		}
		slash := n > 0 && len(c) > 0 && c[0] == '/'
		if (n == 0 || ends(c)) && len(s.name) > part && (dir || slash) {
			d, err := s.try(s.name)
			// a command's import ends with a letter, a digit or a "_"
			t := len(s.name)
			for t > part && !isWord(s.name[t-1]) {
				t--
			}
			if err == nil && t > part && t < len(s.name) {
				_, err = s.try(s.name[:t])
			}
			if err != nil {
				return err
			}
			if slash {
				dir = d
			}
		}
		if n == 0 {
			return nil
		}
		// a name can end at a part of the path of the skill's dir, if no isWord comes after it or a "/.." leads back to it
		for i := 1; dir && i < len(c); i++ {
			if c[i] == '/' {
				var err error
				if dir, err = s.try(append(s.name, c[:i]...)); err != nil {
					return err
				}
			}
		}
		s.name, j = append(s.name, c...), j+n
		if i := bytes.LastIndexByte(c, '/'); i >= 0 {
			part = len(s.name) - len(c) + i + 1
		}
		dir = dir && len(s.name)-part <= 255 // Linux's NAME_MAX
		if !dir && !v.up || len(s.name) > maxName {
			return nil
		}
	}
}

// inQuotes tries the names in quotes, as in @"a b.md", which only a command or a skill can import.
func (s *scan) inQuotes(v view, b []byte) error {
	for {
		_, rest, ok := bytes.Cut(b, []byte("@"))
		if !ok {
			return nil
		}
		b = rest
		for c, n := v.next(rest, 0); n > 0 && len(c) == 0; c, n = v.next(rest, 0) {
			rest = rest[n:] // $ARGUMENTS, which is nothing
		}
		if rest, ok = bytes.CutPrefix(rest, []byte(`"`)); !ok {
			continue
		}
		end := bytes.IndexByte(rest, '"')
		if end < 0 {
			return nil
		}
		s.name = s.name[:0]
		for j := 0; j < end && len(s.name) <= maxName; {
			c, n := v.next(rest[:end], j)
			if err := s.spend(16 + n); err != nil {
				return err
			}
			s.name, j = append(s.name, c...), j+n
		}
		file, _, _ := bytes.Cut(s.name, []byte("#")) // as in @"a b.md#L1-9"
		for _, name := range [][]byte{s.name, file} {
			for _, name := range [][]byte{name, bytes.TrimFunc(name, isSpace)} {
				if len(name) == 0 {
					continue
				}
				if _, err := s.try(name); err != nil {
					return err
				}
			}
		}
	}
}
