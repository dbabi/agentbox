package depreport

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var one, two = strings.Repeat("1", 40), strings.Repeat("2", 40)

func goodHistory() (*History, []string) {
	return &History{Dirs: []GitDir{
		{Dir: ".git", Alone: &Commits{2, "commit " + one + "\n    <a> & \\u{202e}word \\n\n"}, Other: &Commits{3, "commit " + two + "\n"}, Covered: 12, Left: []LeftOut{{two, 2 << 20}, {one, 0}}},
		{Dir: "site/.git", Unread: BadObjects, At: "objects/12/799c"},
	}, NotShown: 1}, []string{".git", "site/.git"}
}

func encoded(t testing.TB, h *History) []byte {
	t.Helper()
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// #964: rootd takes only an answer that is whole, in the one form that depcheck writes, and about the git dirs that rootd itself saw.
func TestHistory(t *testing.T) {
	h, dirs := goodHistory()
	if b := encoded(t, h); !bytes.Contains(b, []byte("<a> & ")) {
		t.Errorf("a patch takes more room than it needs: %s", b)
	}
	for name, change := range map[string]func(h *History){
		"as it is":            func(*History) {},
		"none left out":       func(h *History) { h.Dirs[0].Left = nil },
		"nothing at all":      func(h *History) { h.Dirs[0] = GitDir{Dir: ".git", Alone: &Commits{}, Other: &Commits{}} },
		"unread, and no file": func(h *History) { h.Dirs[1].Unread, h.Dirs[1].At = GitFailed, "" },
		"unread for a table":  func(h *History) { h.Dirs[1].Unread, h.Dirs[1].At = BadTable, "objects/info/commit-graph" },
		"as many left out as may be, and more in another git dir": func(h *History) {
			h.Dirs[0].Alone.Commits, h.Dirs[0].Left = MaxLeft, slices.Repeat([]LeftOut{{one, 1}}, MaxLeft)
			h.Dirs[1] = GitDir{Dir: "site/.git", Alone: &Commits{Commits: 7}, Other: &Commits{}, More: 7}
		},
	} {
		h, dirs := goodHistory()
		change(h)
		if got, err := ParseHistory(encoded(t, h), dirs); err != nil || !reflect.DeepEqual(got, h) {
			t.Errorf("%s: %v\n%+v\n%+v", name, err, got, h)
		}
	}
	if got, err := ParseHistory(encoded(t, &History{Dirs: []GitDir{}}), nil); err != nil || len(got.Dirs) != 0 {
		t.Errorf("no git dir: %+v, %v", got, err)
	}

	for name, change := range map[string]func(h *History){
		"a git dir too few":           func(h *History) { h.Dirs = h.Dirs[:1] },
		"a git dir too many":          func(h *History) { h.Dirs = append(h.Dirs, h.Dirs[0]) },
		"another order":               func(h *History) { slices.Reverse(h.Dirs) },
		"another git dir":             func(h *History) { h.Dirs[1].Dir = "site/x.git" },
		"a reason that nobody knows":  func(h *History) { h.Dirs[1].Unread = "tired" },
		"a file outside":              func(h *History) { h.Dirs[1].At = "../x" },
		"unread, with a first list":   func(h *History) { h.Dirs[1].Alone = &Commits{} },
		"unread, with a second list":  func(h *History) { h.Dirs[1].Other = &Commits{} },
		"unread, with covered ones":   func(h *History) { h.Dirs[1].Covered = 1 },
		"unread, and one left out":    func(h *History) { h.Dirs[1].Left = []LeftOut{{one, 1}} },
		"unread, and more left out":   func(h *History) { h.Dirs[1].More = 1 },
		"a file, and no reason":       func(h *History) { h.Dirs[0].At = "index" },
		"no first list":               func(h *History) { h.Dirs[0].Alone = nil },
		"no second list":              func(h *History) { h.Dirs[0].Other = nil },
		"fewer than none, first":      func(h *History) { h.Dirs[0].Alone.Commits = -1 },
		"fewer than none, second":     func(h *History) { h.Dirs[0].Other.Commits = -1 },
		"fewer than none, covered":    func(h *History) { h.Dirs[0].Covered = -1 },
		"fewer than none, more":       func(h *History) { h.Dirs[0].More = -1 },
		"fewer than none, not shown":  func(h *History) { h.NotShown = -1 },
		"more than a box can hold":    func(h *History) { h.Dirs[0].Other.Commits = 1 << 38 },
		"more left out than there":    func(h *History) { h.Dirs[0].Left = slices.Repeat([]LeftOut{{one, 1}}, 6) },
		"more, and room for the name": func(h *History) { h.Dirs[0].More = 1 },
		"a short commit":              func(h *History) { h.Dirs[0].Left[0].OID = one[1:] },
		"a commit in capitals":        func(h *History) { h.Dirs[0].Left[0].OID = strings.Repeat("A", 40) },
		"a size below nothing":        func(h *History) { h.Dirs[0].Left[0].Size = -1 },
		"no end of a line":            func(h *History) { h.Dirs[0].Alone.Text += "x" },
		"a control character":         func(h *History) { h.Dirs[0].Alone.Text += "\x1b[2J\n" },
		"a character that turns text": func(h *History) { h.Dirs[0].Other.Text += "\u202e\n" },
		"a return":                    func(h *History) { h.Dirs[0].Other.Text += "\r\n" },
		"too many left out": func(h *History) {
			h.Dirs[0].Alone.Commits, h.Dirs[0].Left = MaxLeft+1, slices.Repeat([]LeftOut{{one, 1}}, MaxLeft+1)
		},
		"over 16 MiB": func(h *History) { h.Dirs[0].Alone.Text = strings.Repeat("x\n", MaxReport/3) },
	} {
		h, dirs := goodHistory()
		change(h)
		if got, err := ParseHistory(encoded(t, h), dirs); err == nil || got != nil {
			t.Errorf("%s: accepted", name)
		}
	}

	good := string(encoded(t, h))
	for name, text := range map[string]string{
		"another version":     strings.Replace(good, "history/v1", "history/v2", 1),
		"an unknown field":    strings.Replace(good, `"notShown":1`, `"notShown":1,"x":1`, 1),
		"a field twice":       strings.Replace(good, `"covered":12`, `"covered":12,"covered":12`, 1),
		"a field in capitals": strings.Replace(good, `"covered":12`, `"Covered":12`, 1),
		"a space":             strings.Replace(good, `,"notShown"`, `, "notShown"`, 1),
		"a number for none":   strings.Replace(good, `,"covered":12`, `,"covered":12,"leftMore":0`, 1),
		"a second document":   good + "{}\n",
		"no last line feed":   strings.TrimSpace(good),
		"half":                good[:len(good)/2],
		"none":                "",
		"null":                "null\n",
		"no list":             `{"v":"agentbox-history/v1","dirs":null,"notShown":0}` + "\n",
	} {
		if got, err := ParseHistory([]byte(text), dirs); err == nil || got != nil || text == good {
			t.Errorf("%s: accepted", name)
		}
	}
}
