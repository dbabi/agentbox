package depcheck

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The part of TOML 1.0 that cargo and uv write (#969): comments, [a.b], [[a.b]] and key = value. A key has only letters, digits, "-" and
// "_". A value is a text on one line, a whole number, true, false, a list or an inline table. All else is refused, so what is read here means
// the same to every reader of TOML. No module does this: two that we tried ran out of memory or time on a small hostile file.

const (
	maxDeep   = 8         // lists and inline tables in each other, and the names of a header
	maxValues = 1_000_000 // the values and tables of one file
	maxDigits = 18        // of a number, so each one fits an int64
)

// table is a table of the file. A value of it is a string, an int64, a bool, a list ([]any), a *table, or the *tables of [[a]].
type table struct {
	at     int // its offset in the file
	values map[string]any
	named  bool // by a header of its own, which can come only once
	inline bool // no header adds to it
}

type tables []*table

// toml is a file that is being read.
type toml struct {
	text   string
	at     int // the offset of the next byte
	values int // and tables, so far
	root   *table
}

// readTOML gives the table of all that b says.
func readTOML(b []byte) (*table, error) {
	r := &toml{text: string(b), root: &table{named: true}}
	if r.at = badAt(r.text, unicode.IsControl); r.at >= 0 {
		return nil, r.bad()
	}
	r.at = 0
	for t := r.root; ; {
		r.blank()
		switch {
		case r.at == len(r.text):
			return r.root, nil
		case r.next("["):
			var err error
			if t, err = r.header(); err != nil {
				return nil, err
			}
		default:
			if err := r.pair(t, 0); err != nil {
				return nil, err
			}
		}
		if !r.lineEnd() {
			return nil, r.bad()
		}
	}
}

// fail is an error at the next byte. Only here a line is counted: to count it for each package took over a minute.
func (r *toml) fail(reason string) error {
	return &Error{reason, 1 + strings.Count(r.text[:r.at], "\n")}
}

func (r *toml) bad() error { return r.fail(syntax) }

// badAt is the offset of the first character that no line of a text file may hold, in a comment too, or -1: one that isn't UTF-8, a byte
// order mark at the start, and what bad says of any but a tab, a line end and a space.
func badAt(text string, bad func(rune) bool) int {
	if strings.HasPrefix(text, "\ufeff") {
		return 0
	}
	for at, n := 0, 0; at < len(text); at += n {
		var c rune
		if c, n = utf8.DecodeRuneInString(text[at:]); c == utf8.RuneError && n == 1 || bad(c) && !strings.ContainsRune("\t\n ", c) && !strings.HasPrefix(text[at:], "\r\n") {
			return at
		}
	}
	return -1
}

// next takes s if it comes next.
func (r *toml) next(s string) bool {
	if !strings.HasPrefix(r.text[r.at:], s) {
		return false
	}
	r.at += len(s)
	return true
}

// spaces takes the white space of a line, and lineEnd a comment and the end of a line, or of the file.
func (r *toml) spaces() {
	for r.at < len(r.text) && (r.text[r.at] == ' ' || r.text[r.at] == '\t') {
		r.at++
	}
}

func (r *toml) lineEnd() bool {
	if r.spaces(); r.next("#") {
		if n := strings.IndexByte(r.text[r.at:], '\n'); n >= 0 {
			r.at += n
		} else {
			r.at = len(r.text)
		}
	}
	return r.next("\n") || r.next("\r\n") || r.at == len(r.text)
}

// blank takes the empty lines and those with only a comment, and the white space after them.
func (r *toml) blank() {
	for r.at < len(r.text) && r.lineEnd() {
	}
}

// word takes a key, a number, true or false: all have only these characters. It is "" for anything else.
func (r *toml) word() string {
	from := r.at
	for r.at < len(r.text) && isKey(r.text[r.at]) {
		r.at++
	}
	return r.text[from:r.at]
}

func isKey(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// count counts one more value or table.
func (r *toml) count() error {
	if r.values++; r.values > maxValues {
		return r.fail(tooMany)
	}
	return nil
}

// header reads what follows the "[" of a header, and gives the table that it opens.
func (r *toml) header() (*table, error) {
	at, many := r.at, r.next("[")
	var names []string
	for more := true; more; more = r.next(".") {
		r.spaces()
		name := r.word()
		if name == "" || len(names) == maxDeep {
			return nil, r.bad()
		}
		names = append(names, name)
		r.spaces()
	}
	if !r.next("]") || many && !r.next("]") {
		return nil, r.bad()
	}
	t, last := r.root, len(names)-1
	for i, name := range names {
		switch v := t.values[name].(type) {
		case nil:
			if err := r.count(); err != nil {
				return nil, err
			}
			next := &table{at: at, named: i == last}
			if i == last && many {
				t.set(name, &tables{next})
			} else {
				t.set(name, next)
			}
			t = next
		case *table:
			if v.inline || i == last && (many || v.named) {
				return nil, r.bad()
			}
			if t = v; i == last {
				t.at, t.named = at, true
			}
		case *tables:
			if i == last {
				if !many {
					return nil, r.bad()
				}
				if err := r.count(); err != nil {
					return nil, err
				}
				*v = append(*v, &table{at: at, named: true})
			}
			t = (*v)[len(*v)-1]
		default:
			return nil, r.bad()
		}
	}
	return t, nil
}

func (t *table) set(name string, v any) {
	if t.values == nil {
		t.values = map[string]any{}
	}
	t.values[name] = v
}

// pair reads "key = value" into t. deep is how many lists and inline tables it is in.
func (r *toml) pair(t *table, deep int) error {
	name := r.word()
	if _, twice := t.values[name]; twice || name == "" {
		return r.bad()
	}
	if r.spaces(); !r.next("=") {
		return r.bad()
	}
	r.spaces()
	v, err := r.value(deep)
	if err == nil {
		t.set(name, v)
	}
	return err
}

// value reads a value. One over more lines starts with three quotes: the first two are an empty text here, and nothing takes the third.
func (r *toml) value(deep int) (any, error) {
	if err := r.count(); err != nil {
		return nil, err
	}
	switch {
	case r.next(`"`):
		return r.quoted()
	case r.next("'"):
		s, _, ok := strings.Cut(r.text[r.at:], "'")
		if !ok || strings.Contains(s, "\n") {
			return nil, r.bad()
		}
		r.at += len(s) + 1
		return s, nil
	case deep == maxDeep && (r.next("[") || r.next("{")):
		return nil, r.bad()
	case r.next("["):
		return r.list(deep + 1)
	case r.next("{"):
		return r.inline(deep + 1)
	}
	at := r.at
	switch w := r.word(); {
	case w == "true", w == "false":
		return w == "true", nil
	case w != "" && len(w) <= maxDigits && strings.Trim(w, "0123456789") == "" && (w[0] != '0' || len(w) == 1):
		return strconv.ParseInt(w, 10, 64) // what goes on, as 1.5 and 12:30 do, has no end that fits
	}
	r.at = at
	return nil, r.bad()
}

// escapes are the ones that a text in "…" may have.
var escapes = map[byte]byte{'"': '"', '\\': '\\', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

// quoted reads what follows the first " of a text.
func (r *toml) quoted() (any, error) {
	var b strings.Builder
	for from := r.at; r.at < len(r.text); r.at++ {
		switch r.text[r.at] {
		case '\n':
			return nil, r.bad()
		case '"':
			s := r.text[from:r.at]
			if r.at++; b.Len() == 0 {
				return s, nil // a part of the file's own text
			}
			return b.String() + s, nil
		case '\\':
			b.WriteString(r.text[from:r.at])
			r.at++
			if r.at == len(r.text) || escapes[r.text[r.at]] == 0 {
				return nil, r.bad()
			}
			b.WriteByte(escapes[r.text[r.at]])
			from = r.at + 1
		}
	}
	return nil, r.bad()
}

// list reads what follows the "[" of a list, which can go over many lines.
func (r *toml) list(deep int) (any, error) {
	l := []any{}
	for {
		if r.blank(); r.next("]") {
			return slices.Clip(l), nil
		}
		v, err := r.value(deep)
		if err != nil {
			return nil, err
		}
		l = append(l, v)
		if r.blank(); !r.next(",") && !strings.HasPrefix(r.text[r.at:], "]") {
			return nil, r.bad()
		}
	}
}

// inline reads what follows the "{" of an inline table: one line, and no comma at its end.
func (r *toml) inline(deep int) (any, error) {
	t := &table{at: r.at, inline: true}
	if r.spaces(); r.next("}") {
		return t, nil
	}
	for {
		if err := r.pair(t, deep); err != nil {
			return nil, err
		}
		if r.spaces(); r.next("}") {
			return t, nil
		}
		if !r.next(",") {
			return nil, r.bad()
		}
		r.spaces()
	}
}
