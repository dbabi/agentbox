package depreport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/escape"
)

// depcheck's second answer (#964): the commits of a workspace that only its git dirs hold, and what is staged there and in no file. It is
// a claim as the report is. A git that was taken over could write any text here, but not in the place of a line of agentbox's.

const historyVersion = "agentbox-history/v1"

// MaxLeft is the most commits that History names of those that it leaves out.
const MaxLeft = 10_000

// Why a git dir is unread.
const (
	BadObjects = "objects"   // one of its objects isn't what its name says, or a file that finds objects lies
	BadTable   = "table"     // its commit-graph or multi-pack-index says something else than its objects. git makes both anew
	BadIndex   = "index"     // its index names another directory than the staged files make
	Elsewhere  = "elsewhere" // its objects are in another place
	BadFormat  = "format"    // it has SHA-256
	GitFailed  = "git"       // git failed or took too long
)

// History has a GitDir for each git dir of the snapshot, by its path.
type History struct {
	V        string   `json:"v"`
	Dirs     []GitDir `json:"dirs"`
	NotShown int64    `json:"notShown"` // what the texts name and don't show, beside the commits in Left
}

// GitDir is what a git dir of the snapshot holds and none of the base does. Each commit is in one GitDir alone.
type GitDir struct {
	Dir     string    `json:"dir"`
	Unread  string    `json:"unread,omitempty"` // why it has nothing below but At
	At      string    `json:"at,omitempty"`     // the file in it that is why
	Alone   *Commits  `json:"alone,omitempty"`  // those that no branch, tag or HEAD reaches; and then what is staged and what tags say
	Other   *Commits  `json:"other,omitempty"`
	Covered int64     `json:"covered,omitempty"` // the number of those that a human has signed for with a branch: they are in neither list
	Left    []LeftOut `json:"left,omitempty"`    // those of both lists that Text lacks
	More    int64     `json:"leftMore,omitempty"`
}

// Commits is a list of commits: how many it has, and the text of those that show, escaped.
type Commits struct {
	Commits int64  `json:"commits"`
	Text    string `json:"text"`
}

// LeftOut is a commit without its text, and how long that is, 0 if nobody knows.
type LeftOut struct {
	OID  string `json:"oid"`
	Size int64  `json:"size,omitempty"`
}

// Encode is h as ParseHistory takes it.
func (h *History) Encode() ([]byte, error) {
	h.V = historyVersion
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // each < of a patch would take six bytes
	err := e.Encode(h)
	return b.Bytes(), err
}

var isCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// ParseHistory reads what depcheck wrote about the git dirs, which are the ones at dirs, in that order. It takes only what Encode writes,
// byte for byte, with numbers that fit together and texts that escape would leave as they are.
func ParseHistory(b []byte, dirs []string) (*History, error) {
	if len(b) > MaxReport {
		return nil, errors.New("the answer about the git dirs is over 16 MiB")
	}
	h := &History{}
	if err := json.Unmarshal(b, h); err != nil {
		return nil, fmt.Errorf("the answer about the git dirs: %w", err)
	}
	if v := h.V; v != historyVersion || h.Dirs == nil {
		return nil, errors.New("the answer about the git dirs has a wrong version, or no list")
	}
	if again, err := h.Encode(); err != nil || !bytes.Equal(again, b) {
		return nil, errors.New("the answer about the git dirs isn't in the form that depcheck writes")
	}
	if len(h.Dirs) != len(dirs) || !counts(h.NotShown) {
		return nil, fmt.Errorf("the answer about the git dirs has %d of them, and there are %d", len(h.Dirs), len(dirs))
	}
	left, more := 0, false
	for i := range h.Dirs {
		d := &h.Dirs[i]
		if left += len(d.Left); d.Dir != Shown(dirs[i]) || left > MaxLeft {
			return nil, fmt.Errorf("dirs[%d] of the answer isn't %s, or it names too many commits", i, Shown(dirs[i]))
		}
		if err := d.check(); err != nil {
			return nil, fmt.Errorf("dirs[%d] of the answer: %w", i, err)
		}
		more = more || d.More > 0
	}
	if more && left < MaxLeft {
		return nil, errors.New("the answer leaves out commits, and has room for their names")
	}
	return h, nil
}

// counts is whether n is a number of commits or the like. A sum of as many as an answer has room for fits an int64.
func counts(n int64) bool { return n >= 0 && n < 1<<38 }

func (d *GitDir) check() error {
	if d.Unread != "" {
		if !slices.Contains([]string{BadObjects, BadTable, BadIndex, Elsewhere, BadFormat, GitFailed}, d.Unread) || d.At != "" && !isPath(d.At) {
			return errors.New("nobody writes such a reason")
		}
		if d.Alone != nil || d.Other != nil || d.Covered != 0 || d.Left != nil || d.More != 0 {
			return errors.New("it is unread and has commits")
		}
		return nil
	}
	if d.At != "" || d.Alone == nil || d.Other == nil {
		return errors.New("it has no reason and no commits")
	}
	if !counts(d.Alone.Commits) || !counts(d.Other.Commits) || !counts(d.Covered) || !counts(d.More) ||
		int64(len(d.Left))+d.More > d.Alone.Commits+d.Other.Commits {
		return errors.New("its numbers don't add up")
	}
	for _, l := range d.Left {
		if !isCommit.MatchString(l.OID) || !counts(l.Size) {
			return errors.New("it leaves out what is no commit")
		}
	}
	for _, text := range []string{d.Alone.Text, d.Other.Text} {
		for line := range strings.Lines(text) {
			line, lf := strings.CutSuffix(line, "\n")
			if _, flagged := escape.String(line); !lf || flagged {
				return errors.New("a text of it isn't in the form that a page has")
			}
		}
	}
	return nil
}
