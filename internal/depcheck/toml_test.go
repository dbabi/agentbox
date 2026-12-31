package depcheck

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// written is t as plain TOML: its values, each on a line, then its tables. Two tables with the same content are one text.
func written(t *table) string {
	var b strings.Builder
	write(&b, t, "")
	return b.String()
}

func write(b *strings.Builder, t *table, path string) {
	names := slices.Sorted(maps.Keys(t.values))
	below := map[string][]*table{}
	for _, name := range names {
		switch v := t.values[name].(type) {
		case *tables:
			below[name] = *v
		case *table:
			if !v.inline {
				below[name] = []*table{v}
				continue
			}
			fmt.Fprintf(b, "%s = %s\n", name, value(v))
		default:
			fmt.Fprintf(b, "%s = %s\n", name, value(v))
		}
	}
	for _, name := range names {
		for _, u := range below[name] {
			header := "[" + path + name + "]"
			if _, many := t.values[name].(*tables); many {
				header = "[" + header + "]"
			}
			b.WriteString(header + "\n")
			write(b, u, path+name+".")
		}
	}
}

// value is v as it stands behind a "=".
func value(v any) string {
	switch v := v.(type) {
	case string:
		return `"` + strings.NewReplacer(`"`, `\"`, `\`, `\\`, "\b", `\b`, "\f", `\f`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(v) + `"`
	case []any:
		var all []string
		for _, one := range v {
			all = append(all, value(one))
		}
		return "[" + strings.Join(all, ", ") + "]"
	case *table:
		var all []string
		for _, name := range slices.Sorted(maps.Keys(v.values)) {
			all = append(all, name+" = "+value(v.values[name]))
		}
		return "{" + strings.Join(all, ", ") + "}"
	case int64:
		return strconv.FormatInt(v, 10)
	}
	return fmt.Sprint(v)
}

// tomlOf reads text, and gives it in its plain form, or the error.
func tomlOf(text string) string {
	t, err := readTOML([]byte(text))
	if err != nil {
		if t != nil {
			return fmt.Sprintf("a table and %v", err)
		}
		return err.Error()
	}
	return written(t)
}

// everyForm has each form that is read, and everyPlain is what it says (#969).
const everyForm = "# comment with é, a tab\tand [a] = 1\n\na = 1\r\nB-_9 = \"x\" # y\n  c\t=\ttrue\t\n1=false\nnone = \"\"\nsingle = '\\u \"x\" # é'\nescapes = \"\\\"\\\\\\b\\f\\n\\r\\t#é\"\n" +
	"most = 999999999999999999\nzero = 0\nlist = [ 1, 'x', # comment ]\n\n  true ,[\"]\",[]],\r\n{a=1}, ]\nempty = []\ntable = { a = 1, b = {} }\n" +
	"[ x . y ]\nz = 1\n[x]\nw = 1\n[[l]]\na = 1\n[l.m]\nb = 2\n[[l.n]]\n[l.n.o]\n[[l.n]]\nc = 3\n[[l]] # comment\n[l.m]\n[[p.q]]"

const everyPlain = `1 = false
B-_9 = "x"
a = 1
c = true
empty = []
escapes = "\"\\\b\f\n\r\t#é"
list = [1, "x", true, ["]", []], {a = 1}]
most = 999999999999999999
none = ""
single = "\\u \"x\" # é"
table = {a = 1, b = {}}
zero = 0
[[l]]
a = 1
[l.m]
b = 2
[[l.n]]
[l.n.o]
[[l.n]]
c = 3
[[l]]
[l.m]
[p]
[[p.q]]
[x]
w = 1
[x.y]
z = 1
`

// TestTOML: a file gives its values, and each form that isn't read has a reason and a line. Each row has a twin that differs in one thing and is
// read, so a row can't pass because of something else (#969).
func TestTOML(t *testing.T) {
	if got := tomlOf(everyForm); got != everyPlain {
		t.Errorf("the file with every form gives\n%s\nwant\n%s", got, everyPlain)
	}
	if got := tomlOf(everyPlain); got != everyPlain {
		t.Errorf("its plain form gives\n%s", got)
	}
	for _, text := range []string{"", "\n", "\r\n", " ", "#", "# x", "\t\n #\n"} {
		if got := tomlOf(text); got != "" {
			t.Errorf("%q gives %s", text, got)
		}
	}

	lists := func(n int) string { return "a = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + "\n" }
	inlines := func(n int) string { return "a = " + strings.Repeat("{a = ", n) + "1" + strings.Repeat("}", n) + "\n" }
	header := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("a.", n), ".") + "]\nb = 1\n" }
	values := func(n int) string { return "a = [\n" + strings.Repeat("1,\n", n-1) + "]\n" }
	for _, c := range []struct{ name, twin, text, want string }{
		{"a key twice", "a = 1\nb = 1\n", "a = 1\na = 1\n", "syntax at line 2"},
		{"a key twice in a table", "a = 1\n[x]\na = 1\nb = 1\n", "a = 1\n[x]\na = 1\na = 1\n", "syntax at line 4"},
		{"a key twice in an inline table", "x = {a = 1, b = 1}\n", "x = {a = 1, a = 1}\n", "syntax at line 1"},
		{"a key in another case", "a = 1\nA = 2\n", "a = 1\na = 2\n", "syntax at line 2"},
		{"a table twice", "[a]\n[b]\n", "[a]\n[a]\n", "syntax at line 2"},
		{"a table twice after one below it", "[a.b]\n[a]\n", "[a.b]\n[a]\n[a]\n", "syntax at line 3"},
		{"a table below another twice", "[a.b]\n[a.c]\n", "[a.b]\n[a.b]\n", "syntax at line 2"},
		{"a table with the name of a value", "a = 1\n[b]\n", "a = 1\n[a]\n", "syntax at line 2"},
		{"a value with the name of a table below", "[a.b]\n[a]\nc = 1\n", "[a.b]\n[a]\nb = 1\n", "syntax at line 3"},
		{"a table below a value", "a = 1\n[b.c]\n", "a = 1\n[a.c]\n", "syntax at line 2"},
		{"a table with the name of a list of tables", "[[a]]\n[[a]]\n", "[[a]]\n[a]\n", "syntax at line 2"},
		{"a list of tables with the name of a table", "[a]\n[[b]]\n", "[a]\n[[a]]\n", "syntax at line 2"},
		{"a list of tables with the name of a table around another", "[a.b]\n[[b]]\n", "[a.b]\n[[a]]\n", "syntax at line 2"},
		{"a header that adds to an inline table", "a = {}\n[b.c]\n", "a = {}\n[a.c]\n", "syntax at line 2"},
		{"a header with the name of an inline table", "a = {}\n[b]\n", "a = {}\n[a]\n", "syntax at line 2"},
		{"a header that adds to an inline list", "a = []\n[[b]]\n", "a = []\n[[a]]\n", "syntax at line 2"},
		{"a header below an inline list", "a = [{}]\n[b.c]\n", "a = [{}]\n[a.c]\n", "syntax at line 2"},

		{"a string of more lines", "a = \"x\"\n", "a = \"\"\"x\"\"\"\n", "syntax at line 1"},
		{"an empty string of more lines", "a = \"\"\n", "a = \"\"\"\"\"\"\n", "syntax at line 1"},
		{"a string of more lines in single quotes", "a = 'x'\n", "a = '''x'''\n", "syntax at line 1"},
		{"a line end in a string", "a = \"x y\"\n", "a = \"x\ny\"\n", "syntax at line 1"},
		{"a line end in single quotes", "b = 1\na = 'x y'\n", "b = 1\na = 'x\ny'\n", "syntax at line 2"},
		{"an open string", "a = \"x\"\n", "a = \"x\n", "syntax at line 1"},
		{"an open string at the end", "a = \"x\"", "a = \"x", "syntax at line 1"},
		{"an open string in single quotes", "a = 'x'\n", "a = 'x\n", "syntax at line 1"},
		{"a string that ends in an escaped quote", `a = "x\\"`, `a = "x\"`, "syntax at line 1"},
		{"an escape of four digits", `a = "\t0041"`, `a = "\u0041"`, "syntax at line 1"},
		{"an escape of eight digits", `a = "\t00000041"`, `a = "\U00000041"`, "syntax at line 1"},
		{"an escape of two digits", `a = "\t41"`, `a = "\x41"`, "syntax at line 1"},
		{"the escape e", `a = "\r"`, `a = "\e"`, "syntax at line 1"},
		{"the escape of a slash", `a = "\\/"`, `a = "\/"`, "syntax at line 1"},
		{"an escaped line end", "a = \"\\n\"\n", "a = \"\\\n\"\n", "syntax at line 1"},

		{"a key with dots", "a_b = 1\n", "a.b = 1\n", "syntax at line 1"},
		{"a key with dots in an inline table", "x = {a_b = 1}\n", "x = {a.b = 1}\n", "syntax at line 1"},
		{"a key in quotes", "a = 1\n", "\"a\" = 1\n", "syntax at line 1"},
		{"a key in single quotes", "a = 1\n", "'a' = 1\n", "syntax at line 1"},
		{"a key with another letter", "e = 1\n", "é = 1\n", "syntax at line 1"},
		{"no key", "a = 1\n", " = 1\n", "syntax at line 1"},
		{"no value", "a = 1\n", "a = \n", "syntax at line 1"},
		{"no =", "a = 1\n", "a 1\n", "syntax at line 1"},
		{"a : for the =", "a = 1\n", "a : 1\n", "syntax at line 1"},
		{"a line end before the =", "a = 1\n", "a\n= 1\n", "syntax at line 1"},
		{"a line end after the =", "a = 1\n", "a =\n1\n", "syntax at line 1"},
		{"two pairs on a line", "a = 1\nb = 2\n", "a = 1 b = 2\n", "syntax at line 1"},

		{"a date", "a = \"1979-05-27\"\n", "a = 1979-05-27\n", "syntax at line 1"},
		{"a time", "a = 12\n", "a = 12:30:00\n", "syntax at line 1"},
		{"a fraction", "a = 1\n", "a = 1.5\n", "syntax at line 1"},
		{"an exponent", "a = 15\n", "a = 1e5\n", "syntax at line 1"},
		{"a minus", "a = 1\n", "a = -1\n", "syntax at line 1"},
		{"a plus", "a = 1\n", "a = +1\n", "syntax at line 1"},
		{"a zero before a number", "a = 10\n", "a = 01\n", "syntax at line 1"},
		{"a hexadecimal number", "a = 10\n", "a = 0x1\n", "syntax at line 1"},
		{"a _ in a number", "a = 1000\n", "a = 1_000\n", "syntax at line 1"},
		{"a number of 19 digits", "a = 123456789012345678\n", "a = 1234567890123456789\n", "syntax at line 1"},
		{"inf", "a = true\n", "a = inf\n", "syntax at line 1"},
		{"True", "a = true\n", "a = True\n", "syntax at line 1"},
		{"a word", "a = \"x\"\n", "a = x\n", "syntax at line 1"},

		{"a comma before }", "a = {b = 1}\n", "a = {b = 1,}\n", "syntax at line 1"},
		{"a comma alone in {}", "a = {}\n", "a = {,}\n", "syntax at line 1"},
		{"a line end after {", "a = {b = 1}\n", "a = {\nb = 1}\n", "syntax at line 1"},
		{"a line end before }", "a = {b = 1}\n", "a = {b = 1\n}\n", "syntax at line 1"},
		{"a line end after the comma in {}", "a = {b = 1, c = 1}\n", "a = {b = 1,\nc = 1}\n", "syntax at line 1"},
		{"a comment in {}", "a = {b = 1} # x\n", "a = {b = 1 # x\n}\n", "syntax at line 1"},
		{"no comma in {}", "a = {b = 1, c = 1}\n", "a = {b = 1 c = 1}\n", "syntax at line 1"},
		{"an open {", "a = {b = 1}", "a = {b = 1", "syntax at line 1"},
		{"no comma in []", "a = [1, 2]\n", "a = [1 2]\n", "syntax at line 1"},
		{"two commas in []", "a = [1,\n2,]\n", "a = [1,\n2,,]\n", "syntax at line 2"},
		{"a comma alone in []", "a = []\n", "a = [,]\n", "syntax at line 1"},
		{"an open [", "a = [1]", "a = [1", "syntax at line 1"},
		{"a ] in a comment", "a = [1 # ]\n]\n", "a = [1 # ]\n", "syntax at line 2"},

		{"no name in a header", "[a]\n", "[]\n", "syntax at line 1"},
		{"a dot at the end of a header", "[a.b]\n", "[a.]\n", "syntax at line 1"},
		{"a dot at the start of a header", "[a.b]\n", "[.b]\n", "syntax at line 1"},
		{"a header in quotes", "[a]\n", "[\"a\"]\n", "syntax at line 1"},
		{"a header with a space in its name", "[a . b]\n", "[a b]\n", "syntax at line 1"},
		{"a header over two lines", "[a]\n", "[a\n]\n", "syntax at line 1"},
		{"a header with one ] too few", "[[a]]\n", "[[a]\n", "syntax at line 1"},
		{"a header with a ] too many", "[a]\n", "[a]]\n", "syntax at line 1"},
		{"a space between two [", "[[ a ]]\n", "[ [ a ]]\n", "syntax at line 1"},
		{"a space between two ]", "[[ a ]]\n", "[[ a ] ]\n", "syntax at line 1"},
		{"a value behind a header", "[a]\nb = 1\n", "[a] b = 1\n", "syntax at line 1"},

		{"a control character in a comment", "a = 1 #\tx\n", "a = 1 #\ax\n", "syntax at line 1"},
		{"a control character in a string", "\na = \"\tx\"\n", "\na = \"\ax\"\n", "syntax at line 2"},
		{"a NUL", "# x\n", "# \x00\n", "syntax at line 1"},
		{"a DEL", "# x\n", "# \x7f\n", "syntax at line 1"},
		{"a lone CR", "a = 1\r\nb = 1\n", "a = 1\rb = 1\n", "syntax at line 1"},
		{"a lone CR in a comment", "# x\r\n", "# x\r y\n", "syntax at line 1"},
		{"a CR at the end", "a = 1\r\n", "a = 1\r", "syntax at line 1"},
		{"a byte order mark", "a = 1\n", "\ufeffa = 1\n", "syntax at line 1"},
		{"a byte order mark elsewhere", "# \ufeff\n", "\ufeff# \n", "syntax at line 1"},
		{"text that isn't UTF-8", "a = \"é\"\n", "a = \"\xe9\"\n", "syntax at line 1"},
		{"a replacement character", "# \ufffd\n", "# \xef\xbf\n", "syntax at line 1"},
		{"a space outside ASCII", "a = 1 \n", "a = 1\u00a0\n", "syntax at line 1"},
		{"a form feed", "a = 1\n", "a = 1\f\n", "syntax at line 1"},

		{"nine lists", lists(8), lists(9), "syntax at line 1"},
		{"nine inline tables", inlines(8), inlines(9), "syntax at line 1"},
		{"nine names in a header", header(8), header(9), "syntax at line 1"},
		{"a million values and one", values(1_000_000), values(1_000_001), "too_many at line 1000001"},
	} {
		if _, err := readTOML([]byte(c.twin)); err != nil {
			t.Errorf("%s: the twin gives %v", c.name, err)
		}
		if got := tomlOf(c.text); got != c.want {
			t.Errorf("%s: %.200s, want %s", c.name, got, c.want)
		}
	}
}
