// Package treediff walks two trees that a task can write, in step, and says which paths differ (ARCHITECTURE.md §5.3, §7). A restore's
// diff and the review of a workspace compare snapshots with it, and depcheck compares the same two in its sandbox (#35): so both have
// the same list of changed files. The walk compares metadata only and reads no file.
package treediff

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"iter"
	"strconv"
	"strings"

	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// Node is one entry of a walk as a diff compares it and the digests take it: the path, and the metadata.
// A directory's own size and ctime move with its entries, which are compared one by one, and a swap moves the root's,
// so a directory's metadata is its type, mode and owner, and if it has any, its setuid, setgid and sticky bits and its
// extended attributes, ACLs among them. Without one it is what it was before #165, so a snapshot that was digested then
// still restores. Anything else's adds its size, its inode number, which a btrfs snapshot keeps
// and a file written anew and renamed into place doesn't, its ctime, which no session can set back and every other change
// moves, and a link's target. So a false difference adds a line, and nothing changes unseen.
type Node struct {
	Rel  string // slash-separated; "." for the root
	Dir  bool
	Meta string
	E    wsfs.Entry // good until the walk goes on
}

// Stamp is what moves whenever an entry that is not a directory changes: its inode number and its ctime. A var: tests
// copy trees, which keeps neither, so they stamp a file's content.
var Stamp = func(e wsfs.Entry) (string, error) {
	return strconv.FormatUint(e.Ino, 10) + " " + strconv.FormatInt(e.Ctime.UnixNano(), 10), nil
}

// Nodes walks root with wsfs, within the limit l: every entry, depth first in lexical order, with its metadata. A link's target is
// read, never followed. see gets each entry first, unless it is nil. An error's path shows each name in it that holds a credential as
// the credential scan shows it, so none reaches a reply or the journal (#224).
func Nodes(l *wsfs.Limit, root string, see func(wsfs.Entry) error) iter.Seq2[Node, error] {
	return func(yield func(Node, error) bool) {
		stopped := errors.New("stopped")
		err := l.Walk(root, func(e wsfs.Entry) error {
			if see != nil {
				if err := see(e); err != nil {
					return err
				}
			}
			n, err := NodeOf(e)
			if err == nil && !yield(n, nil) {
				err = stopped
			}
			return err
		})
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Path = secrets.Clean(pe.Path)
		}
		if err != nil && err != stopped {
			yield(Node{}, err)
		}
	}
}

// NodeOf is e with its metadata.
func NodeOf(e wsfs.Entry) (Node, error) {
	n := Node{Rel: e.Rel, Dir: e.IsDir(), Meta: fmt.Sprintf("%x %d %d", uint32(e.Mode&^wsfs.Special), e.UID, e.GID), E: e}
	if n.Dir {
		if bits := e.Mode & wsfs.Special; bits != 0 {
			n.Meta += fmt.Sprintf(" special %x", uint32(bits))
		}
		return n, e.Attrs(func(name string, v []byte) error {
			n.Meta += fmt.Sprintf(" attribute %q %x", name, sha256.Sum256(v))
			return nil
		})
	}
	st, err := Stamp(e)
	if err != nil {
		return n, err
	}
	n.Meta += fmt.Sprintf(" %d %s", e.Size, st)
	if e.Mode&fs.ModeSymlink != 0 {
		l, err := e.Readlink()
		if err != nil {
			return n, err
		}
		n.Meta += "\x00" + l // a target holds no NUL
	}
	return n, nil
}

// feed adds n to a tree digest: its path and its metadata, each ended by a NUL. No path holds one, and the metadata's
// one NUL comes before a link's target, which holds none, so two different trees never feed the same bytes.
func feed(h hash.Hash, n Node) {
	io.WriteString(h, n.Rel)
	h.Write([]byte{0})
	io.WriteString(h, n.Meta)
	h.Write([]byte{0})
}

// Digest is the digest of the tree at root, as InStep takes each side's, within the limit l.
func Digest(l *wsfs.Limit, root string) (string, error) {
	h := sha256.New()
	for n, err := range Nodes(l, root, nil) {
		if err != nil {
			return "", err
		}
		feed(h, n)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// InStep walks two trees in step, comparing metadata only (Node), and gives fn each path that differs, in the order of a walk:
// its entry in the first tree and in the second, nil where that tree has none. Where one tree has a directory and the other
// something else, all of the first tree's comes first. It returns the digest of each tree.
func InStep(first, second iter.Seq2[Node, error], fn func(a, b *Node) error) (digests [2]string, err error) {
	type side struct {
		next func() (Node, error, bool)
		h    hash.Hash
		n    Node
		ok   bool
	}
	na, stopA := iter.Pull2(first)
	defer stopA()
	nb, stopB := iter.Pull2(second)
	defer stopB()
	a, b := &side{next: na, h: sha256.New()}, &side{next: nb, h: sha256.New()}
	pull := func(x *side) error {
		n, err, ok := x.next()
		if err != nil {
			return err
		}
		if x.n, x.ok = n, ok; ok {
			feed(x.h, n)
		}
		return nil
	}
	oneA := func() error { return cmp.Or(fn(&a.n, nil), pull(a)) }
	oneB := func() error { return cmp.Or(fn(nil, &b.n), pull(b)) }
	err = cmp.Or(pull(a), pull(b))
	for err == nil && (a.ok || b.ok) {
		switch same := a.ok && b.ok && a.n.Rel == b.n.Rel; {
		case same && a.n.Dir == b.n.Dir:
			if a.n.Meta != b.n.Meta {
				err = fn(&a.n, &b.n)
			}
			err = cmp.Or(err, pull(a), pull(b))
		case same: // a directory on one side, anything else on the other
			in := a.n.Rel + "/"
			for err = oneA(); err == nil && a.ok && strings.HasPrefix(a.n.Rel, in); {
				err = oneA()
			}
			err = cmp.Or(err, oneB())
		case !b.ok || a.ok && Before(a.n.Rel, b.n.Rel):
			err = oneA()
		default:
			err = oneB()
		}
	}
	return [2]string{hex.EncodeToString(a.h.Sum(nil)), hex.EncodeToString(b.h.Sum(nil))}, err
}

// Before reports whether path a comes before b in a wsfs walk: by name, one segment at a time, so a dir's entries
// come right after it, as if a "/" came before every other byte.
func Before(a, b string) bool {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return b[i] != '/' && (a[i] == '/' || a[i] < b[i])
		}
	}
	return len(a) < len(b)
}
