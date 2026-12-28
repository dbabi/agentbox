package shown

import (
	"errors"
	"strings"
	"testing"

	"agentbox/internal/gitdir"
)

const (
	idA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idL = "cccccccccccccccccccccccccccccccccccccccc" // of a large blob
	idU = "dddddddddddddddddddddddddddddddddddddddd" // of one that isn't UTF-8
	idG = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" // of one that isn't there
	idE = "ffffffffffffffffffffffffffffffffffffffff" // of an empty one
	idR = "1111111111111111111111111111111111111111" // of attributes that recode
)

func blobs(id string, sum bool) (Blob, error) {
	of := map[string]Blob{idA: {Size: 2, Sum: "\x01", Text: "a\n"}, idB: {Size: 2, Sum: "\x02", Text: "b\n"}, idL: {Size: 1 << 21, Sum: "\x03", Large: true}, idU: {Size: 1, Sum: "\x04", Text: "\xff"},
		idG: {Gone: true}, idE: {Sum: "\x05"}, idR: {Size: 1, Sum: "\x06", Text: "* working-tree-encoding=UTF-16\n"}}
	b, ok := of[id]
	if !ok {
		return b, errors.New("no blob has the id " + id)
	}
	return b, nil
}

// #956, #964: the lines of a path that two trees of a repo don't have alike, and what counts it as one that somebody has to look at.
func TestChange(t *testing.T) {
	const file, run, link, dir, repo = gitdir.ModeFile | 0o644, gitdir.ModeFile | 0o755, gitdir.ModeLink, gitdir.ModeDir, gitdir.ModeRepo
	at := func(path string, sides ...any) gitdir.Change {
		c := gitdir.Change{Path: gitdir.Text{Text: path, Size: int64(len(path))}}
		if sides[0] != nil {
			c.OldMode, c.OldID = uint32(sides[0].(int)), sides[1].(string)
		}
		if sides[2] != nil {
			c.NewMode, c.NewID = uint32(sides[2].(int)), sides[3].(string)
		}
		return c
	}
	for _, c := range []struct {
		name, want string
		change     gitdir.Change
		hidden     bool
		item       string
	}{
		{name: "a new file", change: at("x/a", nil, nil, file, idA), want: "add mode 0644, 2 bytes: x/a\n    @@ -0,0 +1,1 @@\n    +a\n"},
		{name: "a changed one", change: at("a", file, idA, file, idB), want: "change: a\n    @@ -1,1 +1,1 @@\n    -a\n    +b\n"},
		{name: "one that can run now", change: at("a", file, idA, run, idA), want: "change mode 0755, was 0644, same bytes: a\n"},
		{name: "a deleted one", change: at("a", file, idA, nil, nil), want: "delete: a\n"},
		{name: "an empty one", change: at("a", nil, nil, file, idE), want: "add mode 0644, 0 bytes: a\n"},
		{name: "a large one", change: at("a", file, idA, file, idL), want: "change 2097152 bytes, sha256 03, was 2 bytes, sha256 01, content not shown: a\n", hidden: true},
		{name: "one that isn't UTF-8", change: at("a", nil, nil, file, idU), want: "add mode 0644, 1 byte, sha256 04, content not shown: a\n", hidden: true},
		{name: "one that isn't there", change: at("a", nil, nil, file, idG), want: "add mode 0644, its content isn't here: a\n", hidden: true},
		{name: "one whose old side isn't", change: at("a", file, idG, file, idA), want: "change its content isn't here: a\n", hidden: true},
		{name: "a link", change: at("a", nil, nil, link, idA), want: "add link: a\n    to: !a\\u{000A}\n"},
		{name: "a link to nothing", change: at("a", nil, nil, link, idE), want: "add link, 0 bytes, sha256 05, content not shown: a\n", hidden: true},
		{name: "a link that isn't there", change: at("a", nil, nil, link, idG), want: "add link, its content isn't here: a\n", hidden: true},
		{name: "a file for a link", change: at("a", link, idA, file, idB), want: "change now a file, mode 0644, was a link: a\n    was to: !a\\u{000A}\n    @@ -0,0 +1,1 @@\n    +b\n"},
		{name: "a submodule", change: at("a", repo, idA, repo, idB), want: "change submodule, content not shown: a\n    to: " + idB + "\n    was to: " + idA + "\n", hidden: true},
		{name: "an empty directory", change: at("a", nil, nil, dir, idE), want: "add directory, mode 0000: a/\n"},
		{name: "one with other zeros", change: at(".", dir, idA, dir, idB), want: "change directory, with other zeros before a mode in its list: ./\n"},
		{name: "an odd mode", change: at("a", nil, nil, file|gitdir.ModeOdd, idA), want: "add mode 0644, in a form git never writes, 2 bytes: a\n    @@ -0,0 +1,1 @@\n    +a\n", item: oddMode},
		{name: "attributes that recode", change: at("x/.gitattributes", nil, nil, file, idR), want: "add mode 0644, can recode files at checkout, 1 byte: x/.gitattributes\n    @@ -0,0 +1,1 @@\n    +* working-tree-encoding=UTF-16\n", item: Recodes},
		{name: "attributes that nobody can read", change: at(".GitAttributes", nil, nil, file, idG), want: "add mode 0644, its content isn't here, can recode files at checkout: .GitAttributes\n", hidden: true, item: Recodes},
		{name: "other files with that text", change: at("gitattributes", nil, nil, file, idR), want: "add mode 0644, 1 byte: gitattributes\n    @@ -0,0 +1,1 @@\n    +* working-tree-encoding=UTF-16\n"},
		{name: "a name with a credential", change: at("ghp_"+strings.Repeat("aB3dE6gH9k", 3)+"mN0pQr", nil, nil, file, idA), item: inName},
		{name: "the start of a path", change: gitdir.Change{Path: gitdir.Text{Text: "aa", Size: 5000}, NewMode: file, NewID: idA}, want: "add the start of a path of 5000 bytes, content not shown: aa\n", hidden: true},
	} {
		got, err := ChangeOf(c.change, blobs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		lines := got.Lines(c.change.Path.Text)
		if c.want != "" && lines != c.want || got.Hidden != c.hidden || got.Item != c.item {
			t.Errorf("%s: hidden %v, item %q\n%s\nwant %v, %q\n%s", c.name, got.Hidden, got.Item, lines, c.hidden, c.item, c.want)
		}
		if c.item == inName && strings.Contains(lines, c.change.Path.Text) {
			t.Errorf("%s: %s", c.name, lines)
		}
	}
	for _, c := range []gitdir.Change{at("a", nil, nil, file, "none"), at("a", nil, nil, link, "none"), at(".gitattributes", file, "none", run, "none")} {
		if got, err := ChangeOf(c, blobs); err == nil || got != nil {
			t.Errorf("%+v has no blob: %+v, %v", c, got, err)
		}
	}
}

// #956, #964: what a commit says of itself is indented, below lines of the page's that say how much there is.
func TestCommit(t *testing.T) {
	text := func(s string) gitdir.Text { return gitdir.Text{Text: s, Size: int64(len(s))} }
	who := text("a <a@b> 0 +0000")
	for _, c := range []struct {
		name       string
		commit     gitdir.Commit
		want       string
		bytes      int64
		cut, coded bool
	}{
		{name: "plain", commit: gitdir.Commit{Author: who, Committer: who, Message: text("one\n\ntwo")}, bytes: 15,
			want: "author, at 1970-01-01T00:00:00Z, time zone +0000:\n    a <a@b>\nmessage:\n    one\n    \n    two\n"},
		{name: "everything", commit: gitdir.Commit{Author: who, Committer: text("c <c@d> 1 +0000"), Headers: text("encoding x\n"), Message: gitdir.Text{Text: "m", Size: 9}}, bytes: 42, cut: true, coded: true,
			want: "author, at 1970-01-01T00:00:00Z, time zone +0000:\n    a <a@b>\ncommitter:\n    c <c@d> 1 +0000\nother header lines:\n    encoding x\n" +
				"git log reads the whole commit in the encoding above, so it can show other texts than this page\nmessage, the first 1 of 9 bytes:\n    m\n"},
		{name: "nothing", commit: gitdir.Commit{Committer: text("c")}, bytes: 1, want: "author, with no time as git writes it: none\ncommitter:\n    c\nmessage: none\n"},
		{name: "a cut author", commit: gitdir.Commit{Author: gitdir.Text{Text: who.Text, Size: 99}, Committer: gitdir.Text{Text: who.Text, Size: 99}}, bytes: 99, cut: true,
			want: "author, with no time as git writes it, the first 15 of 99 bytes:\n    a <a@b> 0 +0000\nmessage: none\n"},
	} {
		says := CommitOf(c.commit)
		got, bytes, cut, coded := says.Own()
		if got != c.want || bytes != c.bytes || cut != c.cut || coded != c.coded {
			t.Errorf("%s: %d bytes, cut %v, coded %v\n%s\nwant %d, %v, %v\n%s", c.name, bytes, cut, coded, got, c.bytes, c.cut, c.coded, c.want)
		}
	}
	for parents, want := range map[int64]string{0: "patch against the empty tree", 1: "patch against its parent " + idA, 3: "patch against the first of its 3 parents, " + idA} {
		if got := Against(parents, idA); got != want {
			t.Errorf("%d parents: %s", parents, got)
		}
	}
	for headers, want := range map[string]bool{"": false, "gpgsig x\n encoding UTF-7\n": false, "encoding UTF-8\n": false, "encoding utf8\n": false, "encoding UTF-8": false,
		"encoding UTF-7": true, "encoding \n": true, "encoding UTF-8 \n": true, "x y\nencoding latin1\nencoding UTF-8\n": true, "encoding UTF-8\nencoding UTF-7\n": false, "encodings a\n": false} {
		if got := Recoded(headers); got != want {
			t.Errorf("Recoded(%q) = %v", headers, got)
		}
	}
}
