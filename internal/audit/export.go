package audit

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MaxSegment is the most bytes an export may hold for one segment (#133): auditd rotates at 64 MiB, so its own
// segments stay well under it.
const MaxSegment = 128 << 20

// Export writes dir's segments to w as a tar, ascending (rootd's audit.export, #133): each a regular file named by
// SegName, holding the bytes it had when Export opened it. Each opens as openSeg opens it, so a symlink, hard link or
// FIFO that the audit dir's owner planted is never read as root. An error leaves the tar without its end, and
// ReadExport refuses a tar without its end.
func Export(w io.Writer, dir string) error {
	ns, err := Segments(dir)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	for _, n := range ns {
		if err := exportSeg(tw, dir, n); err != nil {
			return err
		}
	}
	return tw.Close()
}

func exportSeg(tw *tar.Writer, dir string, n uint64) error {
	f, fi, err := OpenSegment(dir, n)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: fi.Name(), Size: fi.Size(), Mode: 0o640, ModTime: fi.ModTime()}); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, fi.Size()) // the newest segment grows meanwhile: only what fstat counted
	return err
}

// OpenSegment opens segment n of dir to read, as openSeg does. It refuses one over MaxSegment.
func OpenSegment(dir string, n uint64) (*os.File, os.FileInfo, error) {
	f, err := openSeg(filepath.Join(dir, SegName(n)), os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && fi.Size() > MaxSegment {
		err = fmt.Errorf("%s holds %d bytes, over %d", SegName(n), fi.Size(), MaxSegment)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// ReadChain checks the chain in dir as VerifyDir does, and hands each segment's bytes up to its last whole record to seg, in order:
// the chain as it is now (#117). What auditd is writing meanwhile, or a crash left after that record, isn't in the chain yet, and an
// empty newest segment, which the seal made, has nothing of it. seq and hash are the last record's.
func ReadChain(dir string, seg func(n uint64, data []byte) error) (seq uint64, hash string, err error) {
	ns, err := Segments(dir)
	if err != nil {
		return 0, "", err
	}
	var w walk
	for _, n := range ns {
		f, fi, err := OpenSegment(dir, n)
		if err != nil {
			return 0, "", err
		}
		data := make([]byte, fi.Size())
		_, err = io.ReadFull(f, data)
		f.Close()
		if err == nil {
			err = w.add(n, data)
		}
		if err == nil && w.last.Records > 0 {
			seq, hash = w.last.Last.Seq, w.last.LastHash
			err = seg(n, data[:w.last.End])
		}
		if err != nil {
			return 0, "", err
		}
	}
	return seq, hash, w.end()
}

// ReadExport reads an export from r and hands each segment to seg, in order (#133). An export is a tar of regular
// files, each named by SegName and holding at most MaxSegment bytes, in strictly ascending order, then the tar's end,
// then nothing. Anything else fails, as does an error from seg. archive/tar takes a stream cut between two entries for
// the archive's end, so ReadExport counts the bytes it reads to find the end's two zero blocks.
func ReadExport(r io.Reader, seg func(n uint64, data []byte) error) error {
	c := &counter{r: r}
	tr := tar.NewReader(c)
	var last uint64
	end := int64(0) // where the last entry's data and its padding end
	cut := errors.New("the export is cut short: it has no end")
	for i := 1; ; i++ {
		h, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF) && c.n != end+2*512, errors.Is(err, io.ErrUnexpectedEOF):
			return cut
		case errors.Is(err, io.EOF):
			if n, _ := io.ReadFull(r, make([]byte, 1)); n > 0 {
				return errors.New("the export has bytes after its end")
			}
			return nil
		case err != nil:
			return fmt.Errorf("the export's entry %d: %w", i, err)
		}
		n, ok := segNum(h.Name)
		switch {
		case !ok || h.Typeflag != tar.TypeReg || h.PAXRecords != nil:
			return fmt.Errorf("the export's entry %d, %q, is no segment file", i, h.Name)
		case i > 1 && n <= last:
			return fmt.Errorf("the export's %s comes after %s: each segment comes once, in ascending order", h.Name, SegName(last))
		case h.Size > MaxSegment:
			return fmt.Errorf("the export's %s holds %d bytes, over %d", h.Name, h.Size, MaxSegment)
		}
		data := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, data); errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return cut
		} else if err != nil {
			return fmt.Errorf("the export's %s: %w", h.Name, err)
		}
		end, last = c.n+(512-h.Size%512)%512, n
		if seg != nil {
			if err := seg(n, data); err != nil {
				return err
			}
		}
	}
}

// WalkExport is WalkDir on an export that ReadExport reads from r: it holds one segment at a time.
func WalkExport(r io.Reader, each func(seg uint64, r Record, hash string)) ([]SegReport, error) {
	w := walk{each: each}
	if err := ReadExport(r, w.add); err != nil {
		return w.out, err
	}
	return w.out, w.end()
}

// counter counts the bytes read through it.
type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
