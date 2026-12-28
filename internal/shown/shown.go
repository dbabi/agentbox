// Package shown is what a page of a review says of a path, of the two sides of a file and of a commit (ARCHITECTURE.md §7 step 1).
// rootd makes the pages of a workspace and of a branch with it, and agentbox depcheck the text of the commits that only a git dir of
// the workspace holds (#964), so the same change reads alike in all three. Whatever a task wrote ends its line or is indented by four
// spaces, and has gone through escape, so it never passes for a line of agentbox's.
package shown

import (
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"syscall"

	"agentbox/internal/escape"
	"agentbox/internal/linediff"
	"agentbox/internal/secrets"
)

// Not is what the line of a path says whose content the page leaves out.
const Not = "content not shown"

// Path is a path as a line shows it: escaped, "!" before it if anything was, and no name that holds a credential.
func Path(rel string) string { return escape.Name(secrets.Clean(rel)) }

// Line is the line of the path rel: what became of it, the words for that, and at its end the path.
func Line(verb, words, rel string, dir bool) string {
	p := Path(rel)
	if dir {
		p += "/"
	}
	return strings.Trim(verb+" "+words, " ") + ": " + p + "\n"
}

// Comma joins those of words that aren't empty.
func Comma(words ...string) string {
	return strings.Join(slices.DeleteFunc(words, func(w string) bool { return w == "" }), ", ")
}

// Many is n of a thing.
func Many(n int64, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	if s, y := strings.CutSuffix(thing, "y"); y && thing != "day" {
		thing = s + "ie"
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

// Diff is the diff of two texts as a page shows it.
func Diff(old, new string) string { return indented(linediff.Diff(old, new), false) }

// Added is the lines alone that new has and old lacks.
func Added(old, new string) string { return indented(linediff.Diff(old, new), true) }

func indented(diff string, added bool) string {
	var b strings.Builder
	for line := range strings.Lines(diff) {
		mark, line := line[:1], strings.TrimSuffix(line[1:], "\n")
		if added && mark != "+" {
			continue
		}
		if b.WriteString("    "); !added {
			b.WriteString(mark)
		}
		b.WriteString(escape.Text(line))
		b.WriteByte('\n')
	}
	return b.String()
}

// Sides are the size and the SHA-256 of a file in the old tree and in the new one: size -1 for no file, no sum for one that wasn't read.
type Sides struct {
	Words string // what the file's line says beside these
	Size  [2]int64
	Sum   [2]string // its bytes, not in hex: a review can hold a million
}

func (s *Sides) String() string {
	one := func(t int, was string) string {
		if s.Size[t] < 0 {
			return ""
		}
		if size := was + Many(s.Size[t], "byte"); s.Sum[t] == "" {
			return size
		} else {
			return fmt.Sprintf("%s, sha256 %x", size, s.Sum[t])
		}
	}
	return Comma(one(1, ""), one(0, "was "))
}

// Line is what the file's line says of it: the sizes and the sums if the content doesn't show, or else how large a new file is.
func (s *Sides) Line(verb string, hidden bool) string {
	switch {
	case hidden:
		return Comma(s.Words, s.String(), Not)
	case verb == "add":
		return Comma(s.Words, Many(s.Size[1], "byte"))
	}
	return s.Words
}

// Meta is what a line shows of an entry beside its content.
type Meta struct {
	Mode     fs.FileMode // with the type and the setuid, setgid and sticky bits
	UID, GID uint32
	Links    uint64 // how many names a control path's file has, 0 for anything else
	Target   string // of a link, or the commit of a submodule
	Attrs    []Attribute
	held     int // bytes of Attrs
}

// Attribute is an extended attribute.
type Attribute struct{ Name, Value string }

const maxAttrs = 1 << 20 // bytes of one path's extended attributes, all of which show

// Attr adds an extended attribute.
func (m *Meta) Attr(name string, v []byte) error {
	if m.held += len(name) + len(v); m.held > maxAttrs {
		return syscall.E2BIG
	}
	m.Attrs = append(m.Attrs, Attribute{name, string(v)})
	return nil
}

// Said is what a review says of a path beside its content, whose metadata is old in the old tree, nil if it isn't there, and new in the
// new one: the words of its line and the lines below it. A new path's owner shows unless it is owner. moved is whether the two differ.
func Said(old, new *Meta, owner [2]uint32) (words, more string, moved bool) {
	var ws []string
	say := func(format string, args ...any) { ws = append(ws, fmt.Sprintf(format, args...)) }
	var b strings.Builder
	below := func(format string, args ...any) { fmt.Fprintf(&b, "    "+format+"\n", args...) }
	kind := kindOf(new.Mode)
	other := old != nil && old.Mode.Type() != new.Mode.Type()
	switch {
	case other:
		say("now a %s", kind)
	case kind != "file":
		say("%s", kind)
	}
	moved = old == nil || other
	switch {
	case kind == "link", kind == "submodule": // whose mode means nothing
	case moved:
		say("mode %s", octal(new.Mode))
	case old.Mode != new.Mode:
		say("mode %s, was %s", octal(new.Mode), octal(old.Mode))
		moved = true
	}
	switch at := [2]uint32{new.UID, new.GID}; {
	case old == nil && at != owner:
		say("owner %d:%d", new.UID, new.GID)
	case old != nil && at != [2]uint32{old.UID, old.GID}:
		say("owner %d:%d, was %d:%d", new.UID, new.GID, old.UID, old.GID)
		moved = true
	}
	if other {
		say("was a %s", kindOf(old.Mode))
	}
	if old == nil {
		old = &Meta{}
	}
	switch {
	case old.Links > 0 && new.Links > 0 && old.Links != new.Links:
		say("%s, was %d", Many(int64(new.Links), "hard link"), old.Links)
		moved = true
	case new.Links > 1:
		say("%d hard links", new.Links)
	}
	if old.Target != new.Target {
		if moved = true; new.Target != "" {
			below("to: %s", Path(new.Target))
		}
		if old.Target != "" {
			below("was to: %s", Path(old.Target))
		}
	}
	had := map[string]Attribute{}
	for _, a := range old.Attrs {
		had[a.Name] = a
	}
	n := b.Len()
	for _, a := range new.Attrs {
		was, changed := had[a.Name]
		delete(had, a.Name)
		if changed && was == a {
			continue
		}
		if changed {
			below("attribute, changed: %s", Path(a.Name))
		} else {
			below("attribute, new: %s", Path(a.Name))
		}
		value, _ := escape.Exact(a.Value)
		below("    %s: %s", Many(int64(len(a.Value)), "byte"), value)
	}
	for _, name := range slices.Sorted(maps.Keys(had)) {
		below("attribute, gone: %s", Path(name))
	}
	if b.Len() > n {
		if moved = true; old.Mode != 0 {
			say("attributes")
		}
	}
	return strings.Join(ws, ", "), b.String(), moved
}

// LinkTo is the line below that of a link whose target didn't change.
func LinkTo(target string) string { return "    to: " + Path(target) + "\n" }

func kindOf(m fs.FileMode) string {
	switch m.Type() {
	case 0:
		return "file"
	case fs.ModeDir:
		return "directory"
	case fs.ModeSymlink:
		return "link"
	case fs.ModeNamedPipe:
		return "FIFO"
	case fs.ModeSocket:
		return "socket"
	case fs.ModeIrregular: // of a commit (Mode): a file system has none
		return "submodule"
	}
	return "device"
}

// octal is a mode as chmod takes it.
func octal(m fs.FileMode) string {
	n := uint32(m.Perm())
	for i, b := range []fs.FileMode{fs.ModeSticky, fs.ModeSetgid, fs.ModeSetuid} {
		if m&b != 0 {
			n |= 0o1000 << i
		}
	}
	return fmt.Sprintf("%04o", n)
}
