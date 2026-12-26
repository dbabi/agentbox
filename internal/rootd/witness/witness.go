// Package witness is rootd's side of the per-task witness FIFO (ARCHITECTURE.md §2.1, §4.2, §5.6 Witness): create it at
// task.start, hold the read end and keep at most 64 KiB of lines, drain it at task.stop, and remove the dir. The
// task's forwarders and agentbox mcp write `<id> <op> <code> <by>` lines; taskrun ends with `END <sha256>`. rootd
// checks the kept lines at task.stop (internal/rootd's checkWitness).
package witness

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/ops"
)

// Root is /run/agentbox-witness/t (tmpfiles, §2.1); a task's FIFO is <Root>/<task>/witness.
const Root = "/run/agentbox-witness/t"

// MaxKept is how many bytes of lines rootd keeps per task. Once one line is past it, every later line only counts in
// Dropped.
const MaxKept = 64 << 10

const maxLine = 256 // longer than any witness line: the rest of it counts as one bad line

// readSize is the reader's buffer: one read(2) takes up to a full pipe, not one line's worth (#222).
const readSize = 64 << 10

// maxPipe is the most a pipe can hold: a writer may grow it to fs.pipe-max-size, 1 MiB unless the box sets another.
const maxPipe = 1 << 20

var (
	nl     = []byte("\n")
	endTag = []byte("END ")
	nlEnd  = []byte("\nEND ")
)

var reTask = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Result is what rootd keeps of one task's witness.
type Result struct {
	Lines      []string `json:"lines"`      // well-formed lines within MaxKept, in order
	Bad        int      `json:"bad"`        // lines within MaxKept that fail the one anchored pattern
	Dropped    int      `json:"dropped"`    // lines past MaxKept
	End        string   `json:"end"`        // the last END line's sha256, kept even past MaxKept
	Incomplete bool     `json:"incomplete"` // rootd restarted mid-task: lines written while it was down are lost
}

// W is one open witness.
type W struct {
	dir  string
	f    *os.File
	done chan struct{}
	mu   sync.Mutex
	r    Result
	kept int
}

// Create makes <root>/<task>/ (root:gid 0750) holding the FIFO witness (root:gid 0620) and starts reading it. gid is
// the agent's group; gid < 0 leaves the group as is (tests). It fails if the dir already exists.
func Create(root, task string, gid int) (*W, error) {
	if !reTask.MatchString(task) {
		return nil, fmt.Errorf("bad task id %q", task)
	}
	dir := filepath.Join(root, task)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	fifo := filepath.Join(dir, "witness")
	err := syscall.Mkfifo(fifo, 0o600)
	if err == nil && gid >= 0 { // the owner stays rootd's: root
		err = errors.Join(os.Chown(fifo, -1, gid), os.Chown(dir, -1, gid))
	}
	if err == nil { // modes after the owner, so the agent's group never sees a wider file
		err = errors.Join(os.Chmod(fifo, 0o620), os.Chmod(dir, 0o750))
	}
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	w, err := open(dir, false)
	if err != nil {
		os.RemoveAll(dir)
	}
	return w, err
}

// Reopen opens an existing witness after a rootd restart. It is marked incomplete.
func Reopen(root, task string) (*W, error) {
	if !reTask.MatchString(task) {
		return nil, fmt.Errorf("bad task id %q", task)
	}
	return open(filepath.Join(root, task), true)
}

// open holds the FIFO read-write: a reader with no writer would see EOF, and an O_RDWR end keeps reads blocking until
// Drain. Lines a writer leaves in the pipe while no reader holds it are refused (ENXIO on its open), not queued.
func open(dir string, incomplete bool) (*W, error) {
	fi, err := os.Lstat(filepath.Join(dir, "witness"))
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeNamedPipe == 0 {
		return nil, fmt.Errorf("%s/witness is not a FIFO", dir)
	}
	fd, err := syscall.Open(filepath.Join(dir, "witness"), syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "witness") // non-blocking, so the runtime poller serves reads and Drain's deadline
	w := &W{dir: dir, f: f, done: make(chan struct{}), r: Result{Incomplete: incomplete}}
	go w.read()
	return w, nil
}

// fifo reads the FIFO. It waits for writers until Drain, whose deadline ends every wait. From then on it takes what the
// pipe still holds, and ends once the pipe is empty, so a rootd that gets no CPU for a while loses no line. It also ends
// after about left bytes, so a writer that is still there can't hold up the stop.
type fifo struct {
	f    *os.File
	left int
}

func (r *fifo) Read(b []byte) (n int, err error) {
	if n, err = r.f.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		return n, err
	}
	c, err := r.f.SyscallConn()
	if err != nil || r.left <= 0 {
		return 0, io.EOF
	}
	if cerr := c.Control(func(fd uintptr) { n, err = syscall.Read(int(fd), b) }); cerr != nil || err != nil { // EAGAIN: empty
		return 0, io.EOF
	}
	r.left -= n
	return n, nil
}

func (w *W) read() {
	defer close(w.done)
	br := bufio.NewReaderSize(&fifo{w.f, maxPipe}, readSize)
	for {
		if w.r.Dropped > 0 { // past MaxKept: the whole lines buffered go in bulk
			if err := w.skim(br); err != nil {
				return
			}
		}
		line, err := br.ReadSlice('\n')
		if n := len(line); n > maxLine || errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // skip the rest of an over-long line, but count every byte of it
				line, err = br.ReadSlice('\n')
				n += len(line)
			}
			w.add(nil, n)
		} else if n > 0 { // also a last line with no newline when Drain stops the read
			w.add(line, n)
		}
		if err != nil {
			return
		}
	}
}

// skim takes the whole lines buffered in br once a line was past MaxKept (#222). Each only counts in Dropped now, so it
// counts their newlines at once and parses only the END lines: a flood costs rootd a read(2) per 64 KiB and no pattern
// match per line. It returns once br holds no whole line.
func (w *W) skim(br *bufio.Reader) error {
	for {
		if _, err := br.Peek(1); err != nil { // one read(2) when the buffer is empty
			return err
		}
		b, _ := br.Peek(br.Buffered())
		i := bytes.LastIndexByte(b, '\n')
		if i < 0 {
			return nil // part of one line: read takes it
		}
		b = b[:i+1]
		n := bytes.Count(b, nl)
		w.mu.Lock()
		if bytes.HasPrefix(b, endTag) || bytes.Contains(b, nlEnd) {
			if e := lastEnd(b); e != "" {
				if w.r.End == "" {
					n-- // the first END never counts
				}
				w.r.End = e
			}
		}
		w.r.Dropped += n
		w.mu.Unlock()
		br.Discard(i + 1)
	}
}

// lastEnd is the sha256 of the last well-formed END line among b's whole lines, parsed from the back, so a run of END
// lines costs one pattern match.
func lastEnd(b []byte) string {
	for s := len(b); s > 0; {
		j := bytes.LastIndex(b[:s], nlEnd) + 1 // 0: none after b's first line
		if j == 0 && !bytes.HasPrefix(b, endTag) {
			return ""
		}
		e := j + bytes.IndexByte(b[j:], '\n')
		if e-j < maxLine { // a longer line counts as over-long, never as END
			if x, err := ops.ParseWitness(string(b[j:e])); err == nil && x.End != "" {
				return x.End
			}
		}
		s = j
	}
	return ""
}

// add counts one line of n bytes; b is nil for an over-long line. Every line counts against MaxKept but the first END,
// so no stream of END lines or of bytes with no newline gets past the budget without raising Dropped. Once one line
// is past MaxKept, every later one is too, and only an END line is parsed.
func (w *W) add(b []byte, n int) {
	long := b == nil
	line := strings.TrimSuffix(string(b), "\n")
	w.mu.Lock()
	defer w.mu.Unlock()
	past := w.r.Dropped > 0
	if past && !strings.HasPrefix(line, "END ") {
		w.r.Dropped++
		return
	}
	e, err := ops.ParseWitness(line)
	end := !long && err == nil && e.End != ""
	if end {
		first := w.r.End == ""
		w.r.End = e.End
		if first {
			return
		}
	}
	if past || w.kept+n > MaxKept {
		w.r.Dropped++
		return
	}
	w.kept += n
	switch {
	case end:
	case long || err != nil:
		w.r.Bad++
	default:
		w.r.Lines = append(w.r.Lines, line)
	}
}

// Drain reads what writers left in the pipe and stops reading. Call it once the task's cgroup is empty: with no writer
// left, everything written is already in the pipe.
func (w *W) Drain() Result {
	w.f.SetReadDeadline(time.Now()) // ends fifo's wait, not its reads
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.r
	r.Lines = append([]string(nil), w.r.Lines...)
	return r
}

// Remove closes the FIFO and deletes the task's dir (task.stop step 4).
func (w *W) Remove() error {
	w.f.Close()
	<-w.done
	return os.RemoveAll(w.dir)
}
