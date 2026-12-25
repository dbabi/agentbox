// Package fetchunit is how a unit that downloads for rootd ends, osbuild-fetch@ or osbuild-pull@ (#919). A registry or a
// mirror that is down is no fault of the box, but systemd lists a transient unit that failed as failed until it collects
// it, some ms later, and os health, or the health check of a new generation's first boot, can look just then. So a unit's
// command that ends with an error fails no unit: it writes the error in its work dir (End), and Run reads it there. A
// crash, a kill, a unit that can't start and one that runs past RuntimeMaxSec= still fail theirs.
package fetchunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/escape"
)

// File is how a unit's work ended, in its work dir.
const File = "end.json"

// Grace is how long before RuntimeMaxSec= a unit's command ends its work by itself: a download that is too slow is an
// error like any other.
const Grace = 2 * time.Second

const (
	maxText = 1024
	maxFile = 8 << 10 // JSON takes at most 6 bytes for each of maxText's
)

type end struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// Failed is an error that a unit's command ended with, in the unit's words. Code is a refusal's or "": it is as the unit
// wrote it, so a caller takes only the codes that it knows. Detail is escaped and cut, so it prints as one short line.
type Failed struct{ Unit, Code, Detail string }

func (e *Failed) Error() string { return e.Unit + ": " + e.Detail }

// End ends a unit's command: it writes in the unit's work dir that the work is done, or err with its code, and returns
// err for the journal. A command that ends in another way counts as failed (Run).
func End(work, code string, err error) error {
	e := end{OK: err == nil, Code: code}
	if err != nil {
		text := err.Error()
		var u *url.Error
		if errors.As(err, &u) { // a redirect's query can be a signature of 2 KiB, which would leave no room for the reason
			if _, q, ok := strings.Cut(u.URL, "?"); ok {
				text = strings.Replace(text, "?"+q, "", 1)
			}
		}
		e.Error = cut(text)
	}
	b, _ := json.Marshal(e)
	return errors.Join(err, os.WriteFile(filepath.Join(work, File), b, 0o600))
}

// Run runs argv, a unit's systemd-run --wait, and says how the unit's work in the work dir work ended: nil, a *Failed, or
// what systemd-run says of a unit that failed. limit is the unit's RuntimeMaxSec=.
func Run(ctx context.Context, limit time.Duration, argv []string, work string) error {
	unit := strings.TrimPrefix(argv[1], "--unit=")
	// an earlier unit's in this dir. Only a broken unit makes it a dir with something in it, which stays an error
	if err := os.Remove(filepath.Join(work, File)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit+30*time.Second)
	defer cancel()
	// 1 is agentbox's exit status for an error. systemd-run then exits 0, so only this function gives a unit the property
	c := exec.CommandContext(ctx, argv[0], append([]string{"-p", "SuccessExitStatus=1"}, argv[1:]...)...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out // --quiet: a line or two of systemd-run's
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %v: %.1000q", unit, err, bytes.TrimSpace(out.Bytes()))
	}
	e, err := read(work)
	switch {
	case err != nil: // systemctl stop, which systemd counts as a good end, or a full disk
		return fmt.Errorf("%s ended without saying how, so its journal may say more: %v", unit, err)
	case !e.OK:
		s, _ := escape.String(e.Error)
		return &Failed{Unit: unit, Code: e.Code, Detail: cut(s)}
	}
	return nil
}

// read reads work's File, which the unit can have made anything: a link to a file of the host, say.
func read(work string) (e end, err error) {
	root, err := os.OpenRoot(work)
	if err != nil {
		return e, err
	}
	defer root.Close()
	fi, err := root.Lstat(File)
	if err != nil {
		return e, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return e, fmt.Errorf("%s is no file of at most %d bytes", File, maxFile)
	}
	b, err := root.ReadFile(File)
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(b, &e)
}

// cut is s's first maxText bytes, less a rune they would split.
func cut(s string) string {
	if len(s) <= maxText {
		return s
	}
	return strings.ToValidUTF8(s[:maxText], "")
}
