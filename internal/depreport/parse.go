package depreport

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/escape"
)

// What rootd takes from depcheck (#35). depcheck reads files that an attacker wrote, in a sandbox. So its report counts for nothing until
// Parse has read it and Covers has found each file of rootd's own list in it.

const version = "agentbox-depreport/v1"

// MaxReport is the most bytes of depcheck's report.
const MaxReport = 16 << 20

// The classes of the high-risk items, in the order of a report. The first two are the signs of an attack.
const (
	Drift   = "drift"
	Anomaly = "anomaly"
	NewCode = "new"
	NewPin  = "changed"
	noClass = ""     // a routine entry's
	Tree    = "tree" // of each item of a count
)

// Why an item is one. The texts are fixed, so nothing that a task wrote can stand in their place.
const (
	SameVersion = "files changed, same version"
	ZipDiffers  = "same version, the cached zip differs"
	NoZip       = "same version, no cached zip"
	NewHash     = "same version, new hash"
	NoLockfile  = "files changed, in no lockfile"

	Downgrade   = "downgrade"
	OtherHash   = "same version, other hash"
	NoHash      = "no hash"
	OtherSource = "other source"
	NoOrder     = "versions can't be compared"
	NoParse     = "doesn't parse"
	NoVersion   = "unknown lockfile version"
	TooMany     = "too many entries"
	TooLarge    = "over 16 MiB"
	OverLimit   = "over the limit of one run"
	NotRegular  = "not a regular file"
	CheckFailed = "check failed"

	Installed    = "new code"
	InstalledZip = "new code, same as the cached zip"

	Upgraded  = "new version, changed code"
	NoReader  = "no reader for it yet"
	Unhashed  = "the file has no hashes"
	OtherText = "same pins, other text"
	Bundled   = "bundled, no code changed"
	Copied    = "same files as another copy of it" // that the base has
	Linked    = "only links to it changed"         // or scripts in place of a link

	NoCode   = "no code changed"
	SameZip  = "same as the cached zip"
	Removed  = "removed"
	SamePins = "same pins"
)

// kind is a class, a why that goes with it, and what the numbers of such an item are.
type kind struct {
	class, why string
	fits       func(Item) bool
}

func anyFiles(Item) bool    { return true }
func someFiles(i Item) bool { return i.Files > 0 }
func noFiles(i Item) bool   { return i.Files == 0 }
func goFiles(i Item) bool   { return i.Files > 0 && i.Eco == "go" }
func onlyGone(i Item) bool  { return i.Added+i.Changed == 0 }

var (
	kinds = []kind{
		{Drift, SameVersion, someFiles}, {Drift, ZipDiffers, goFiles}, {Drift, NoZip, goFiles}, {Drift, NewHash, goFiles}, {Drift, NoLockfile, someFiles},
		{Anomaly, Downgrade, anyFiles}, {Anomaly, OtherHash, anyFiles}, {Anomaly, NoHash, anyFiles}, {Anomaly, OtherSource, anyFiles}, {Anomaly, NoOrder, anyFiles},
		{Anomaly, NoParse, noFiles}, {Anomaly, NoVersion, noFiles}, {Anomaly, TooMany, noFiles}, {Anomaly, TooLarge, noFiles}, {Anomaly, OverLimit, noFiles},
		{Anomaly, NotRegular, noFiles},
		{NewCode, Installed, someFiles}, {NewCode, InstalledZip, goFiles}, {NewCode, NoCode, noFiles},
		{NewPin, Upgraded, someFiles}, {NewPin, NoReader, noFiles}, {NewPin, Unhashed, noFiles}, {NewPin, OtherText, noFiles}, {NewPin, Bundled, noFiles}, {NewPin, NoCode, noFiles},
		{NewPin, Copied, someFiles}, {NewPin, Linked, someFiles},
		{noClass, NoCode, noFiles}, {noClass, SamePins, noFiles},
		{noClass, SameZip, func(i Item) bool { return i.Eco == "go" && i.Added+i.Changed > 0 }},
		{noClass, Removed, onlyGone}, {noClass, Linked, onlyGone},
	}
	classes = []string{Drift, Anomaly, NewCode, NewPin, noClass}
	ecos    = []string{"cargo", "go", "npm", "python"}
	verbs   = [3]string{"add", "change", "delete"} // in the order of an item's numbers
)

// Order compares two items as a report has them: by class, then what the project names itself, then by directory and name. The rest is for
// two that print alike: the same items always have the same order.
func Order(a, b Item) int {
	place := func(i Item) int {
		n := 2 * slices.Index(classes, i.Class)
		if !i.Direct {
			n++
		}
		return n
	}
	return cmp.Or(cmp.Compare(place(a), place(b)), cmp.Compare(a.Dir, b.Dir), cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Version, b.Version), cmp.Compare(a.From, b.From), cmp.Compare(a.Why, b.Why), cmp.Compare(a.Eco, b.Eco),
		slices.Compare(a.Paths, b.Paths), cmp.Compare(a.Added, b.Added), cmp.Compare(a.Changed, b.Changed), cmp.Compare(a.Deleted, b.Deleted))
}

// Parse reads the report that depcheck wrote. It takes only what depcheck itself writes, byte for byte: one JSON value in the one form
// that a report has, so no unknown or repeated key and no other type, with nothing but the fixed texts beside what a task wrote, numbers
// that add up, and its lists in order. rootd fills in the two snapshots.
func Parse(b []byte) (*Report, error) {
	if len(b) > MaxReport {
		return nil, errors.New("the report is over 16 MiB")
	}
	r := &Report{}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("the report: %w", err)
	}
	if again, err := json.Marshal(r); err != nil || !bytes.Equal(again, b) {
		return nil, errors.New("the report isn't in the form that depcheck writes")
	}
	if r.V != version || r.By != "depcheck" || r.Base+r.Snapshot+r.Failed != "" || r.High == nil || r.Routine.Direct == nil || r.Routine.Count != int64(len(r.Routine.Rest)) {
		return nil, errors.New("the report's own fields are wrong")
	}
	for _, list := range []struct {
		name    string
		items   []Item
		routine bool
		direct  bool // of a routine one
	}{{"high", r.High, false, false}, {"routine.direct", r.Routine.Direct, true, true}, {"routine.rest", r.Routine.Rest, true, false}} {
		for n, i := range list.items {
			err := i.check()
			switch {
			case err != nil:
			case list.routine != (i.Class == noClass) || list.routine && i.Direct != list.direct:
				err = errors.New("it is in the wrong list")
			case n > 0 && Order(list.items[n-1], i) > 0:
				err = errors.New("it is out of order")
			}
			if err != nil {
				return nil, fmt.Errorf("%s[%d] of the report: %w", list.name, n, err)
			}
		}
	}
	return r, nil
}

// check is what is wrong with an item of depcheck's report, or with a routine entry.
func (i *Item) check() error {
	at := slices.IndexFunc(kinds, func(k kind) bool { return k.class == i.Class && k.why == i.Why })
	switch {
	case at < 0: // so is CheckFailed: only rootd says that
		return errors.New("its class and its why don't go together")
	case !slices.Contains(ecos, i.Eco):
		return errors.New("its eco is unknown")
	case min(i.Added, i.Changed, i.Deleted) < 0 || max(i.Added, i.Changed, i.Deleted) > math.MaxInt32 || i.Files != i.Added+i.Changed+i.Deleted || !kinds[at].fits(*i):
		return errors.New("its numbers don't add up")
	case i.Class != noClass && i.Files != int64(len(i.Paths)) || i.Class == noClass && i.Paths != nil:
		return errors.New("it has other files than it counts")
	case i.Name == "" || !isShown(i.Name) || !isShown(i.Version) || !isShown(i.From) || i.Dir != "." && !isPath(i.Dir):
		return errors.New("a text of it isn't in the form that a page has")
	}
	for n, p := range i.Paths {
		if !isPath(p) || n > 0 && i.Paths[n-1] >= p {
			return errors.New("its paths aren't sorted, or one isn't in the form that a page has")
		}
	}
	return nil
}

var escaped = regexp.MustCompile(`\\u\{([0-9A-F]{4,6})\}`)

// raw is a text that Shown gives s for, if there is one.
func raw(s string) string {
	body, flagged := strings.CutPrefix(s, "!")
	if !flagged || !escaped.MatchString(body) {
		return s
	}
	return escaped.ReplaceAllStringFunc(body, func(e string) string {
		n, _ := strconv.ParseInt(e[len(`\u{`):len(e)-1], 16, 32)
		if n <= math.MaxUint8 && escape.Passes(rune(n)) {
			return string([]byte{byte(n)}) // such a rune is never escaped, but a byte that is no UTF-8 is
		}
		return string(rune(n))
	})
}

func isShown(s string) bool { return Shown(raw(s)) == s }

// isPath is whether s is a path below the workspace, in its shortest form, as a page has it.
func isPath(s string) bool {
	p := raw(s)
	return p != "." && p != ".." && !path.IsAbs(p) && !strings.HasPrefix(p, "../") && path.Clean(p) == p && isShown(s)
}

// Covers finds each of files, rootd's own list of what changed, in r: in is the index of its item in r.High, or -1 for one that is in
// none. It is an error if a file is in two items, or an item has one that isn't in the list. What is in none must be a deleted file or
// one below a vendor/, and be counted by the routine entries. Only three kinds may be in neither: a list of npm's or go's own (Package.IsList),
// and a file that rootd had no room left to compare.
func (r *Report) Covers(files []File) (in []int, err error) {
	at := make(map[string]int, len(files))
	for i, f := range files {
		p := Shown(f.Path)
		if _, twice := at[p]; twice {
			return nil, fmt.Errorf("two changed files print alike: %s", p)
		}
		at[p] = i
	}
	in = slices.Repeat([]int{-1}, len(files))
	for i, item := range r.High {
		var n [len(verbs)]int64
		for _, p := range item.Paths {
			f, ok := at[p]
			if !ok || in[f] >= 0 {
				return nil, fmt.Errorf("high[%d] of the report has a file that didn't change, or that another item has: %s", i, p)
			}
			in[f] = i
			n[slices.Index(verbs[:], files[f].Verb)]++
		}
		if n != [...]int64{item.Added, item.Changed, item.Deleted} {
			return nil, fmt.Errorf("high[%d] of the report counts its files wrong", i)
		}
	}
	var least, most [len(verbs)]int64 // that the routine entries have to count
	for i, f := range files {
		if in[i] >= 0 || f.Of.IsList(f.Path) {
			continue
		}
		v := slices.Index(verbs[:], f.Verb)
		switch {
		case f.Unsure && f.Of.Eco == "go":
			most[v]++
		case f.Unsure:
		case f.Verb == "delete" || f.Of.Eco == "go":
			least[v]++
			most[v]++
		default:
			return nil, fmt.Errorf("a changed file is in no item of the report: %s", Shown(f.Path))
		}
	}
	var n [len(verbs)]int64
	for _, i := range slices.Concat(r.Routine.Direct, r.Routine.Rest) {
		for v, more := range []int64{i.Added, i.Changed, i.Deleted} {
			n[v] += more
		}
	}
	for v := range n {
		if n[v] < least[v] || n[v] > most[v] {
			return nil, fmt.Errorf("the routine entries of the report have %d files to %s, and %d to %d are in no item", n[v], verbs[v], least[v], most[v])
		}
	}
	return in, nil
}

// IsList is whether the file at rel, in p, is the list that npm keeps in a node_modules/, or go in a vendor/. It changes with what it
// lists.
func (p Package) IsList(rel string) bool {
	switch p.Eco + " " + p.Name { // of the tree itself. An npm package can be called vendor, but no Go one
	case "npm node_modules":
		return rel == p.Dir+"/.package-lock.json"
	case "go vendor":
		return rel == p.Dir+"/modules.txt"
	}
	return false
}
