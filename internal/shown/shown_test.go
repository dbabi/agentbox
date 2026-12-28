package shown

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"agentbox/internal/escape"
)

// #165: what a review says of an entry beside its content. An attribute's name and value end their lines, escaped, and a value
// shows whole, however long it is. A path with more than 1 MiB of them has no review.
func TestSaid(t *testing.T) {
	owner := [2]uint32{2003, 2003}
	of := func(mode fs.FileMode, target string, attrs ...string) *Meta {
		m := &Meta{Mode: mode, UID: owner[0], GID: owner[1], Target: target}
		for i := 0; i < len(attrs); i += 2 {
			if err := m.Attr(attrs[i], []byte(attrs[i+1])); err != nil {
				t.Fatal(err)
			}
		}
		return m
	}
	root := func(m *Meta) *Meta { m.UID, m.GID = 0, 0; return m }
	names := func(n uint64, m *Meta) *Meta { m.Links = n; return m } // as a control path's file has them
	const dir, link, hostile = fs.ModeDir | 0o755, fs.ModeSymlink | 0o777, "\x1b[2J\u202e\n== files ==\xff"
	safe, _ := escape.String(hostile)
	for _, c := range []struct {
		name        string
		old, new    *Meta
		words, more string
		same        bool
	}{
		{name: "nothing", old: of(0o644, "", "user.a", "1"), new: of(0o644, "", "user.a", "1"), same: true},
		{name: "a new file", new: of(0o644, ""), words: "mode 0644"},
		{name: "a new file of root's", new: root(of(0o644, "")), words: "mode 0644, owner 0:0"},
		{name: "setuid", old: of(0o755, ""), new: of(0o755|fs.ModeSetuid, ""), words: "mode 4755, was 0755"},
		{name: "setgid", old: of(dir, ""), new: of(dir|fs.ModeSetgid, ""), words: "directory, mode 2755, was 0755"},
		{name: "sticky", old: of(dir|fs.ModeSticky, ""), new: of(dir, ""), words: "directory, mode 0755, was 1755"},
		{name: "owner", old: of(0o644, ""), new: root(of(0o644, "")), words: "owner 0:0, was 2003:2003"},
		{name: "a second name", old: names(1, of(0o644, "")), new: names(2, of(0o600, "")), words: "mode 0600, was 0644, 2 hard links, was 1"},
		{name: "one name again", old: names(2, of(0o644, "")), new: names(1, of(0o644, "")), words: "1 hard link, was 2"},
		{name: "two names as before", old: names(2, of(0o644, "")), new: names(2, of(0o644, "")), words: "2 hard links", same: true},
		{name: "a new file with two names", new: names(2, of(0o644, "")), words: "mode 0644, 2 hard links"},
		{name: "a new file with one", new: names(1, of(0o644, "")), words: "mode 0644"},
		{name: "a new link", new: of(link, hostile), words: "link", more: "    to: !" + safe + "\n"},
		{name: "a moved link", old: of(link, "a"), new: of(link, hostile), words: "link", more: "    to: !" + safe + "\n    was to: a\n"},
		{name: "a file for a link", old: of(link, "a"), new: of(0o600, ""), words: "now a file, mode 0600, was a link", more: "    was to: a\n"},
		{name: "a FIFO for a directory", old: of(dir, ""), new: of(fs.ModeNamedPipe|0o644, ""), words: "now a FIFO, mode 0644, was a directory"},
		{name: "a new socket", new: of(fs.ModeSocket|0o600, ""), words: "socket, mode 0600"},
		{name: "a new device", new: of(fs.ModeDevice|fs.ModeCharDevice|0o600, ""), words: "device, mode 0600"},
		{name: "attributes", old: of(0o644, "", "user.gone", "1", "user.same", "2", "user.was", "3"), new: of(0o644, "", "user."+hostile, hostile, "user.same", "2", "user.was", "4"), words: "attributes",
			more: "    attribute, new: !user." + safe + "\n        " + fmt.Sprint(len(hostile)) + " bytes: " + safe + "\n    attribute, changed: user.was\n        1 byte: 4\n    attribute, gone: user.gone\n"},
		{name: "one that reads as if escaped", new: of(0o644, "", `user.\u{41}`, `\u{41}`), words: "mode 0644", more: "    attribute, new: !user.\\u{005C}u{41}\n        6 bytes: \\u{005C}u{41}\n"},
		{name: "a long value that differs at its end", old: of(0o644, "", "user.a", strings.Repeat("x", 9000)+"y"), new: of(0o644, "", "user.a", strings.Repeat("x", 9000)+"z"), words: "attributes",
			more: "    attribute, changed: user.a\n        9001 bytes: " + strings.Repeat("x", 9000) + "z\n"},
	} {
		if words, more, moved := Said(c.old, c.new, owner); words != c.words || more != c.more || moved == c.same {
			t.Errorf("%s: %q, %v, and below it\n%s\nwant %q\n%s", c.name, words, moved, more, c.words, c.more)
		}
	}
	if got, want := LinkTo(hostile), "    to: !"+safe+"\n"; got != want {
		t.Errorf("a link that is as it was: %q, want %q", got, want)
	}
	full := of(0o644, "", "user.a", strings.Repeat("x", 1<<20-12), "user.b", "") // 1 MiB with the names
	if err := full.Attr("", []byte{0}); err != unix.E2BIG {
		t.Errorf("attributes of more than 1 MiB: %v", err)
	}
}
