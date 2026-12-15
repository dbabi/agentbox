package witness

// diag only, never merged: the tests as on main, beside the new ones (#520 group)

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDiagOld427(t *testing.T) {
	root := t.TempDir()
	chunk := []byte(strings.Repeat("x\n", 32<<10))
	flood := func(task string) time.Duration { // the pipe holds 64 KiB: the writes end once the reader took nearly all
		f := writer(t, root, task)
		defer f.Close()
		t0 := time.Now()
		for i := 0; i < 1024; i++ {
			if _, err := f.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		took := time.Since(t0)
		f.WriteString("END " + strings.Repeat("b", 64) + "\n")
		return took
	}
	if err := os.Mkdir(filepath.Join(root, "copy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "copy", "witness"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(filepath.Join(root, "copy", "witness"), syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	cf := os.NewFile(uintptr(fd), "copy")
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := cf.Read(buf); err != nil {
				return
			}
		}
	}()
	floor := flood("copy")
	cf.Close()
	w, err := Create(root, "task_6", -1)
	if err != nil {
		t.Fatal(err)
	}
	took := flood("task_6")
	r := w.Drain()
	w.Remove()
	if lines := 1024 * 32 << 10; r.Bad != MaxKept/2 || r.Dropped != lines-MaxKept/2 || r.End != strings.Repeat("b", 64) || len(r.Lines) != 0 {
		t.Fatalf("bad %d, dropped %d, end %q", r.Bad, r.Dropped, r.End)
	}
	t.Logf("64 MiB: rootd's reader %v, a copy %v", took, floor)
	if took > 8*floor+100*time.Millisecond {
		t.Fatalf("64 MiB of lines past MaxKept took rootd's reader %v, a reader that only copies them %v", took, floor)
	}
}
