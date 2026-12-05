// Package policy loads the Cedar policies (ARCHITECTURE.md §5.2, Appendix D): Appendix D's set, embedded in the
// binary, and the box's custom forbids in control/policy/custom.cedar. Each policy joins the set by its @id, and every
// one is strictly validated against the schema the op registry generates. rootd and agentboxd load the set the same
// way, so both compute one policyDigest, the value every approval binds. Authorize decides one request against a set,
// and fails closed on every error; ResourcesFor builds the request's resources from the registry.
package policy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	xast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

// appD is Appendix D's policies byte for byte (TestDefaultIsAppendixD). The release ships no policy file: both
// daemons load these bytes from their own binary.
//
//go:embed default/app-d.cedar
var appD []byte

const (
	// CustomPath is the box's custom forbids. Only policy.set writes it; a missing file means Appendix D alone.
	CustomPath = "/var/lib/agentbox/control/policy/custom.cedar"
	// MaxCustom is the longest custom text Load takes.
	MaxCustom = 32 << 10
	// MaxProblems is the most problems Load reports.
	MaxProblems = 50

	defaultName = "app-d.cedar"
	customName  = "custom.cedar"
)

// reID is an @id: it names the policy in audit, the reply to an admin and (for two defaults) the agent's denial.
var reID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// Set is a loaded policy set: Appendix D and the custom forbids, every policy validated. A Set never changes; a
// reload loads a new one. Authorize may run on it from any number of goroutines.
type Set struct {
	ps          *cedar.PolicySet
	permits     *cedar.PolicySet // ps's permits alone: whether a pass has any permit, which a forbid hides in ps
	actions     types.EntityMap  // the action entities, each in its group: cedar-go misses a group policy without them
	v           *validate.Validator
	digest      string
	def, custom int
}

// Digest is policyDigest (§5.2): the hex SHA-256 of the RFC 8785 form of {@id: MarshalCedar text} over every policy,
// default and custom. MarshalCedar drops comments and layout, so only a change to a policy itself moves it.
func (s *Set) Digest() string { return s.digest }

// String is the set for a daemon's log line.
func (s *Set) String() string {
	return fmt.Sprintf("%d Appendix D and %d custom policies, policyDigest %s", s.def, s.custom, s.digest)
}

// Error is Load's refusal: every problem it found, each with its file and position, at most MaxProblems.
type Error struct{ Problems []string }

func (e *Error) Error() string { return strings.Join(e.Problems, "; ") }

// Problems is err's list: an *Error's problems, or err itself (a ReadCustom error).
func Problems(err error) []string {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Problems
	}
	return []string{err.Error()}
}

type problems []string

// add keeps the first MaxProblems; past them the last becomes a note that there are more.
func (p *problems) add(format string, a ...any) {
	if len(*p) < MaxProblems {
		*p = append(*p, fmt.Sprintf(format, a...))
		return
	}
	(*p)[MaxProblems-1] = "more problems: fix these and check again"
}

func at(p cedar.Position) string { return fmt.Sprintf("%s:%d:%d", p.Filename, p.Line, p.Column) }

// validator strict-validates against the registry's Cedar schema (§5.1): a policy that names an action, entity type,
// attribute or context key the schema lacks is refused, and so is any type error. cedar-go skips a policy whose
// evaluation errors, so without this a misspelled key would leave a forbid that never fires.
var validator = sync.OnceValues(func() (*validate.Validator, error) {
	var s schema.Schema
	s.SetFilename(ops.CedarFile)
	if err := s.UnmarshalCedar(ops.Generate(ops.Registry)[ops.CedarFile]); err != nil {
		return nil, err
	}
	r, err := s.Resolve()
	if err != nil {
		return nil, err
	}
	return validate.New(r, validate.WithStrict()), nil
})

// defaults is Appendix D parsed and checked once: its bytes never change in a process.
var defaults = sync.OnceValues(func() (cedar.PolicyList, problems) {
	var p problems
	pl := parse(&p, defaultName, appD)
	ps := cedar.NewPolicySet()
	for _, pol := range pl {
		check(&p, ps, pol, false)
	}
	return pl, p
})

// Load is the one loader both daemons use: Appendix D, then each custom policy, added by its @id. It refuses a
// missing or repeated @id (a custom one that repeats a default's included: PolicySet.Add would replace that policy), an
// @id outside ^[a-z][a-z0-9-]{0,63}$, a custom permit (a custom policy may only forbid), custom text over MaxCustom,
// invalid UTF-8, any rune but tab, LF, CR, space and the letters, marks, numbers, punctuation and symbols, and any
// policy that fails strict validation. It returns a new set only if every check passed, else an *Error.
func Load(custom []byte) (*Set, error) {
	if len(custom) > MaxCustom {
		return nil, &Error{[]string{fmt.Sprintf("%s: %d bytes, over the %d-byte limit", customName, len(custom), MaxCustom)}}
	}
	def, p := defaults()
	p = append(problems(nil), p...)
	if text(&p, customName, custom); len(p) > 0 {
		return nil, &Error{p} // no parse of text a human can't review as it reads
	}
	ps := cedar.NewPolicySet()
	for _, pol := range def {
		ps.Add(cedar.PolicyID(pol.Annotations()["id"]), pol)
	}
	cust := parse(&p, customName, custom)
	for _, pol := range cust {
		check(&p, ps, pol, true)
	}
	if len(p) > 0 {
		return nil, &Error{p}
	}
	d, err := digest(ps)
	if err != nil {
		return nil, &Error{[]string{err.Error()}}
	}
	v, err := validator()
	if err != nil {
		return nil, &Error{[]string{err.Error()}}
	}
	acts, err := actions()
	if err != nil {
		return nil, &Error{[]string{err.Error()}}
	}
	permits := cedar.NewPolicySet()
	for id, pol := range ps.All() {
		if pol.Effect() == cedar.Permit {
			permits.Add(id, pol)
		}
	}
	return &Set{ps: ps, permits: permits, actions: acts, v: v, digest: d, def: len(def), custom: len(cust)}, nil
}

// actions is the action entity of every Cedar op in the registry, its one parent the op's group, and the four groups,
// each checked against the schema once.
var actions = sync.OnceValues(func() (types.EntityMap, error) {
	v, err := validator()
	if err != nil {
		return nil, err
	}
	m := types.EntityMap{}
	for _, g := range []ops.Group{ops.GRead, ops.GSafe, ops.GSideEffect, ops.GCoord} {
		m[uid("Action", string(g))] = types.Entity{UID: uid("Action", string(g)), Parents: types.NewEntityUIDSet()}
	}
	for _, o := range ops.Registry {
		if o.Group != "" {
			m[uid("Action", o.Name)] = types.Entity{UID: uid("Action", o.Name), Parents: types.NewEntityUIDSet(uid("Action", string(o.Group)))}
		}
	}
	for u, e := range m {
		if err := v.Entity(e); err != nil {
			return nil, fmt.Errorf("action entity %s: %v", u, err)
		}
	}
	return m, nil
})

// text adds a problem for each invalid UTF-8 sequence and each rune outside the custom text's alphabet: no control,
// format (bidi among them), separator, private-use or unassigned rune can hide in a policy a human reviews.
func text(p *problems, name string, b []byte) {
	line, col := 1, 1
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			p.add("%s:%d:%d: invalid UTF-8", name, line, col)
		case r != '\t' && r != '\n' && r != '\r' && r != ' ' && !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S):
			p.add("%s:%d:%d: U+%04X is not allowed: only tab, LF, CR, space, letters, marks, numbers, punctuation and symbols", name, line, col, r)
		}
		if i, col = i+n, col+1; r == '\n' {
			line, col = line+1, 1
		}
	}
}

func parse(p *problems, name string, b []byte) cedar.PolicyList {
	pl, err := cedar.NewPolicyListFromBytes(name, b)
	if err != nil {
		p.add("%s", strings.Replace(err.Error(), "<input>", name, 1)) // cedar-go names the file only after the parse
	}
	return pl
}

// check adds pol to ps by its @id and strict-validates it; a custom policy must forbid. Each problem names pol's file
// and position, and its validation errors come sorted: cedar-go finds them in map order.
func check(p *problems, ps *cedar.PolicySet, pol *cedar.Policy, custom bool) {
	pos := at(pol.Position())
	id, ok := pol.Annotations()["id"]
	switch {
	case !ok:
		p.add("%s: no @id", pos)
	case !reID.MatchString(string(id)):
		p.add("%s: @id %q is not ^[a-z][a-z0-9-]{0,63}$", pos, id)
	case !ps.Add(cedar.PolicyID(id), pol):
		p.add("%s: @id %q is repeated: each policy needs its own, and a custom one can't take a default's", pos, id)
	}
	if custom && pol.Effect() == cedar.Permit {
		p.add("%s: a custom policy may only forbid", pos)
	}
	v, err := validator()
	if err != nil {
		p.add("%s: %v", ops.CedarFile, err)
		return
	}
	if err := v.Policy(string(id), (*xast.Policy)(pol.AST())); err != nil {
		var msgs []string
		for _, e := range flatten(err) {
			msgs = append(msgs, e.Error())
		}
		slices.Sort(msgs)
		for _, m := range slices.Compact(msgs) {
			p.add("%s: %s", pos, m)
		}
	}
}

func flatten(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var out []error
		for _, e := range j.Unwrap() {
			out = append(out, flatten(e)...)
		}
		return out
	}
	return []error{err}
}

func digest(ps *cedar.PolicySet) (string, error) {
	m := map[string]string{}
	for id, pol := range ps.All() {
		m[string(id)] = string(pol.MarshalCedar())
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	c, err := jcs.Canonical(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// ReadCustom reads custom.cedar at path for Load, at most MaxCustom+1 bytes, so Load refuses a longer file. Only ENOENT,
// for the file or its dir, means there is none: it returns nil. A symlink, a file that is not regular, or a file or
// dir not owned by root or writable by group or others is an error.
func ReadCustom(path string) ([]byte, error) { return readCustom(path, 0) }

// Fix is the remedy a daemon's refusal names when custom.cedar at path stops its start.
func Fix(path string) string {
	return fmt.Sprintf("fix or remove %s as root; agentbox policy check --file %s lists its problems", path, path)
}

// LoadFile is ReadCustom and Load: each daemon's start, and agentboxd's policy.reload.
func LoadFile(path string) (*Set, error) {
	b, err := ReadCustom(path)
	if err != nil {
		return nil, err
	}
	return Load(b)
}

func readCustom(path string, uid uint32) ([]byte, error) {
	dir := filepath.Dir(path)
	di, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := owned(dir, di, true, uid); err != nil {
		return nil, err
	}
	// O_NOFOLLOW: a symlink fails the open itself; O_NONBLOCK: a FIFO can't hold the start
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case errors.Is(err, syscall.ELOOP):
		return nil, fmt.Errorf("%s: a symlink; the policy file must be a regular file", path)
	case err != nil:
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := owned(path, fi, false, uid); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, MaxCustom+1))
}

// owned checks one path's type, owner and mode.
func owned(p string, fi fs.FileInfo, dir bool, uid uint32) error {
	want := "a regular file"
	if dir {
		want = "a directory"
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s: a symlink; it must be %s", p, want)
	case dir && !fi.IsDir() || !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s: not %s", p, want)
	case !ok || st.Uid != uid:
		return fmt.Errorf("%s: not owned by root", p)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s: mode %04o is writable by group or others", p, fi.Mode().Perm())
	}
	return nil
}
