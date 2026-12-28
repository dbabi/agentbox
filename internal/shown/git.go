package shown

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agentbox/internal/escape"
	"agentbox/internal/gitdir"
	"agentbox/internal/secrets"
)

const (
	Recodes = "can recode files at checkout"
	oddMode = "in a form git never writes"
	inName  = "a name that isn't shown in full"
	padded  = "directory, with other zeros before a mode in its list"
	gone    = "its content isn't here"

	maxTarget = 4095 // bytes of a link's target that shows: the kernel makes no longer one
)

// Blob is a blob of git's. One that is too large to show has no text here, and no sum either if that would take too long.
type Blob struct {
	Size      int64
	Sum, Text string
	Large     bool // it is too large to show, whatever Text has
	Gone      bool // the repo names it and doesn't have it
}

// Recodes is whether b, as a .gitattributes, can name an encoding in which a checkout writes a file: a text that means nothing on the
// page can be plain English there. One that nobody can read can.
func (b Blob) Recodes() bool {
	return b.Large || b.Gone || strings.Contains(b.Text, "working-tree-encoding")
}

// IsAttributes is whether a checkout of the old side, 0, or the new side, 1, of c can take it for a .gitattributes: a link too, and on
// some disks one in capitals.
func IsAttributes(c gitdir.Change, side int) bool {
	mode, _ := c.Side(side)
	kind := mode & gitdir.ModeType
	return (kind == gitdir.ModeFile || kind == gitdir.ModeLink) && strings.EqualFold(path.Base(c.Path.Text), ".gitattributes")
}

// Mode is a mode of a git tree as a page takes one: of a file, a directory, a link, or else a submodule.
func Mode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	for i, b := range []fs.FileMode{fs.ModeSticky, fs.ModeSetgid, fs.ModeSetuid} {
		if m&(0o1000<<i) != 0 {
			mode |= b
		}
	}
	switch m & gitdir.ModeType {
	case gitdir.ModeFile:
		return mode
	case gitdir.ModeDir:
		return mode | fs.ModeDir
	case gitdir.ModeLink:
		return mode | fs.ModeSymlink
	}
	return fs.ModeIrregular
}

// Change is what a page shows of a path that two trees of a repo don't have alike.
type Change struct {
	Verb   string // add, change or delete
	Words  string // what its line says before the path, if it has no Sides
	More   string // lines below that: a link's target
	Text   string // and then the diff of its content
	Sides  *Sides // of a file that git has whole
	Dir    bool
	Hidden bool   // the content doesn't show
	Item   string // why somebody has to look at it, even if its text shows
	Bytes  int64  // of its new side, once that is read
}

// ChangeOf reads the two sides of c with read, which leaves out the sum of a large blob if it isn't asked for one. The new side of a
// file or a link shows whole, or as what it changed. The id of a submodule is a commit's in some other repo: nothing here knows what
// that holds.
func ChangeOf(c gitdir.Change, read func(id string, sum bool) (Blob, error)) (*Change, error) {
	out := &Change{Verb: "change"}
	var ms [2]*Meta
	var modes [2]uint32
	var ids [2]string
	for t := range ms {
		if modes[t], ids[t] = c.Side(t); ids[t] != "" {
			ms[t] = &Meta{Mode: Mode(modes[t])}
			out.Dir = ms[t].Mode.IsDir() // the new side's comes last
		}
	}
	switch {
	case ms[0] == nil:
		out.Verb = "add"
	case ms[1] == nil:
		out.Verb = "delete"
	}
	if c.Path.Cut() {
		out.Words, out.Hidden = fmt.Sprintf("the start of a path of %d bytes, %s", c.Path.Size, Not), true
		return out, nil
	}
	if ms[1] == nil {
		return out, nil
	}
	if modes[1]&gitdir.ModeOdd != 0 {
		out.Item = oddMode
	}
	reads := func(new Blob) {
		if IsAttributes(c, 1) && new.Recodes() {
			out.Item = Comma(out.Item, Recodes)
		}
	}
	missing := func(words string) (*Change, error) {
		out.Words, out.More, out.Sides, out.Hidden = Comma(words, gone), "", nil, true
		return out, nil
	}
	for t, m := range ms {
		switch {
		case m == nil:
		case m.Mode.Type() == fs.ModeIrregular:
			m.Target = ids[t]
		case m.Mode.Type() == fs.ModeSymlink:
			b, err := read(ids[t], true)
			if err != nil {
				return nil, err
			}
			if t == 1 {
				reads(b)
			}
			if b.Gone {
				words, _, _ := Said(ms[0], ms[1], [2]uint32{})
				return missing(words)
			}
			if b.Size > 0 && b.Size <= maxTarget {
				m.Target = b.Text
			} else if t == 1 { // no link can have it
				out.Bytes, out.Hidden = b.Size, true
				out.Sides = &Sides{Size: [2]int64{-1, b.Size}, Sum: [2]string{1: b.Sum}}
			}
		}
	}
	if whole := func(name string) bool { return secrets.Clean(name) == name }; !whole(c.Path.Text) || !whole(ms[1].Target) {
		out.Item = Comma(out.Item, inName)
	}
	words, more, moved := Said(ms[0], ms[1], [2]uint32{})
	if out.Words, out.More = words, more; !moved && ms[1].Target != "" {
		out.More = LinkTo(ms[1].Target) // only its mode is another one, which means nothing
	}
	switch mode := ms[1].Mode; {
	case mode.Type() == fs.ModeIrregular:
		out.Words, out.Hidden = Comma(words, Not), true
		return out, nil
	case mode.IsDir() && modes[0] == modes[1]:
		out.Words = padded
		return out, nil
	case !mode.IsRegular():
		if out.Sides != nil {
			out.Sides.Words = words
		}
		return out, nil
	case ms[0] != nil && ms[0].Mode.IsRegular() && ids[0] == ids[1]:
		out.Words = Comma(words, "same bytes")
		if IsAttributes(c, 1) {
			b, err := read(ids[1], false)
			if err != nil {
				return nil, err
			}
			reads(b)
		}
		return out, nil
	}
	out.Sides = &Sides{Words: words, Size: [2]int64{-1, -1}}
	var text [2]string
	for t, m := range ms {
		if m == nil || !m.Mode.IsRegular() {
			continue
		}
		b, err := read(ids[t], true)
		if err != nil {
			return nil, err
		}
		if t == 1 {
			reads(b)
		}
		if b.Gone {
			return missing(words)
		}
		out.Sides.Size[t], out.Sides.Sum[t], text[t] = b.Size, b.Sum, b.Text
		out.Hidden = out.Hidden || b.Large || !utf8.ValidString(b.Text)
	}
	if out.Bytes = out.Sides.Size[1]; !out.Hidden {
		out.Text = Diff(text[0], text[1])
	}
	return out, nil
}

// Lines are the lines of c, the change of rel.
func (c *Change) Lines(rel string) string {
	words := Comma(c.Words, c.Item)
	if c.Sides != nil {
		s := *c.Sides
		s.Words = Comma(s.Words, c.Item)
		words = s.Line(c.Verb, c.Hidden)
	}
	return Line(c.Verb, words, rel, c.Dir) + c.More + c.Text
}

// Commit is what a commit says of itself.
type Commit struct {
	Author             gitdir.Text  // less the time
	When               string       // the time, as gitdir.Ident has it: "" if git doesn't write it so
	Committer, Headers *gitdir.Text // the whole committer line and the other header lines; nil for one that says nothing more
	Message            gitdir.Text
}

// CommitOf is what c says of itself.
func CommitOf(c gitdir.Commit) Commit {
	who, when := c.Who()
	out := Commit{Author: who, When: when, Message: c.Message}
	if c.Committer != c.Author {
		out.Committer = &c.Committer
	}
	if c.Headers.Size > 0 {
		out.Headers = &c.Headers
	}
	return out
}

// Own is the text of c. All of that is a task's, so each text is indented, below a line of the page's. bytes is how much c says, cut is
// whether the page has only the start of some of that, and coded whether git log shows other texts than these.
func (c *Commit) Own() (text string, bytes int64, cut, coded bool) {
	author := "author, with no time as git writes it"
	if at, ok := Time(c.When); ok {
		author = "author, at " + at
	}
	var b strings.Builder
	for _, t := range []struct {
		title string
		text  *gitdir.Text
	}{{author, &c.Author}, {"committer", c.Committer}, {"other header lines", c.Headers}, {"message", &c.Message}} {
		if t.text == nil {
			continue
		}
		bytes += t.text.Size
		switch {
		case t.text.Cut():
			cut = true
			fmt.Fprintf(&b, "%s, the first %d of %d bytes:\n", t.title, len(t.text.Text), t.text.Size)
		case t.text.Size == 0:
			b.WriteString(t.title + ": none\n")
		default:
			b.WriteString(t.title + ":\n")
		}
		b.WriteString(Indent(t.text.Text))
		if t.text == c.Headers && Recoded(t.text.Text) {
			coded = true
			b.WriteString("git log reads the whole commit in the encoding above, so it can show other texts than this page\n")
		}
	}
	return b.String(), bytes, cut, coded
}

// Indent is a text of a task's below a line of the page's.
func Indent(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		b.WriteString("    " + escape.Text(strings.TrimSuffix(line, "\n")) + "\n")
	}
	return b.String()
}

// commitTime is a time as git writes it: seconds since 1970, and a time zone.
var commitTime = regexp.MustCompile(`^(-?[0-9]{1,20}) ([+-][0-9]{4})$`)

// Time is a commit's time in words. ok is false for one that git doesn't write so.
func Time(when string) (words string, ok bool) {
	parts := commitTime.FindStringSubmatch(when)
	if parts == nil {
		return "", false
	}
	at := parts[1] + " seconds after 1970 began"
	if sec, err := strconv.ParseInt(parts[1], 10, 64); err == nil && sec >= 0 && sec < 253402300800 { // the year 10000
		at = time.Unix(sec, 0).UTC().Format(time.RFC3339)
	}
	return at + ", time zone " + parts[2], true
}

// Recoded is whether a commit with these header lines names an encoding that isn't UTF-8. git goes by the first such line.
func Recoded(headers string) bool {
	for line := range strings.Lines(headers) {
		if name, is := strings.CutPrefix(line, "encoding "); is {
			name = strings.TrimSuffix(name, "\n")
			return !strings.EqualFold(name, "UTF-8") && !strings.EqualFold(name, "UTF8")
		}
	}
	return false
}

// Against says what a commit with that many parents is compared with: parent, its first one.
func Against(parents int64, parent string) string {
	switch parents {
	case 0:
		return "patch against the empty tree"
	case 1:
		return "patch against its parent " + parent
	}
	return fmt.Sprintf("patch against the first of its %d parents, %s", parents, parent)
}
