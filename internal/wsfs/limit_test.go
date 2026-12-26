package wsfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// #165: a job that reads trees ends at one entry, one line or one moment too many, and not before, with the dir that more
// than half of the entries are in.
func TestLimit(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{"a", "b/big/x", "b/big/y", "c"} {
		os.MkdirAll(filepath.Join(ws, d), 0o755)
	}
	for i := range 20 {
		os.WriteFile(filepath.Join(ws, "b/big/y", fmt.Sprint(i)), nil, 0o644)
	}
	os.WriteFile(filepath.Join(ws, "c/last"), nil, 0o644)
	seen := 0
	count := func(Entry) error { seen++; return nil }
	const all = 27 // 6 dirs and 21 files; the root is none
	if err := Walk(ws, count); err != nil || seen != all+1 {
		t.Fatalf("Walk: %d entries, %v", seen, err)
	}
	bg := t.Context()
	if err := (&Limit{Ctx: bg, Entries: all}).Walk(ws, count); err != nil {
		t.Errorf("as many entries as the limit: %v", err)
	}
	for limit, want := range map[int]string{all - 1: "b/big/y", 4: "b", 0: "."} { // the fifth is b/big/y, after a, b, b/big and b/big/x
		var te *TreeError
		if err := (&Limit{Ctx: bg, Entries: limit}).Walk(ws, count); !errors.As(err, &te) || *te != (TreeError{ws, want, TooMuch}) {
			t.Errorf("%d entries: %v, want %s", limit, err, want)
		}
	}

	late, cancel := context.WithDeadline(bg, time.Now().Add(-time.Second))
	defer cancel()
	var te *TreeError
	if err := (&Limit{Ctx: late, Entries: 100}).Walk(ws, count); !errors.As(err, &te) || *te != (TreeError{ws, ".", TooSlow}) {
		t.Errorf("past its time: %v", err)
	}
	gone, stop := context.WithCancelCause(bg)
	bye := errors.New("bye")
	seen = 0
	err := (&Limit{Ctx: gone, Entries: 100}).Walk(ws, func(e Entry) error {
		if seen++; e.Rel == "b/big/y/3" {
			stop(bye)
		}
		return nil
	})
	if err != bye || seen != 20 { // names sort as text: 3 comes after 0, 1, 10 to 19 and 2
		t.Errorf("cancelled: %v after %d entries", err, seen)
	}
	if err := (*Limit)(nil).Walk(ws, count); err != nil {
		t.Errorf("no limit: %v", err)
	}

	l := &Limit{Lines: 100}
	blame := func() string { return "b" }
	if err := errors.Join(l.Line(ws, 60, blame), l.Line(ws, 40, blame)); err != nil {
		t.Errorf("as many bytes of lines as the limit: %v", err)
	}
	if err := l.Line(ws, 1, blame); !errors.As(err, &te) || *te != (TreeError{ws, "b", TooLong}) {
		t.Errorf("one byte more: %v", err)
	}
}

// #165: a walk gives the setuid, setgid and sticky bits apart from Mode, whose value digests of earlier releases hold.
func TestSpecialBits(t *testing.T) {
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "suid"), nil, 0o644)
	os.Mkdir(filepath.Join(ws, "both"), 0o755)
	os.Mkdir(filepath.Join(ws, "plain"), 0o755)
	if err := errors.Join(os.Chmod(filepath.Join(ws, "suid"), 0o755|fs.ModeSetuid), os.Chmod(filepath.Join(ws, "both"), 0o755|fs.ModeSetgid|fs.ModeSticky)); err != nil {
		t.Fatal(err)
	}
	want := map[string]fs.FileMode{"suid": fs.ModeSetuid, "both": fs.ModeSetgid | fs.ModeSticky, "plain": 0}
	if err := Walk(ws, func(e Entry) error {
		if w, ok := want[e.Rel]; ok && (e.Special != w || e.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 || e.Mode.Perm() != 0o755) {
			t.Errorf("%s: %v and %v, want %v", e.Rel, e.Mode, e.Special, w)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
