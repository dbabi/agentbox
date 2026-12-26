// Package devcontainer reads a repo's devcontainer.json and reports what of it an agent's workbench takes (ARCHITECTURE.md
// §4.2, §5.3, #132): the Ubuntu base that the workbench has anyway, Ubuntu packages, and the commands that set the workspace
// up. The file is untrusted text that can also name commands for the host and paths to mount, so only a closed table of keys
// is read, nothing in it runs here, and the report lists all the rest by its JSON pointer. Parse runs in a sandbox unit
// (agentbox devcontainer parse), so rootd checks its report again with Check.
package devcontainer

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/escape"
	"agentbox/internal/ops"

	"github.com/go-json-experiment/json/jsontext"
)

// MaxBytes is the most a devcontainer.json may hold, and the most its report may.
const MaxBytes = 64 << 10

// Report is what a workbench takes of a file, and what it does not.
type Report struct {
	V         int      `json:"v"`         // 1
	Image     string   `json:"image"`     // the Ubuntu 26.04 base it names, or ""
	Packages  []string `json:"packages"`  // Ubuntu packages, sorted, each once
	Lifecycle []Step   `json:"lifecycle"` // the commands, in the order they run
	Refused   []string `json:"refused"`   // the JSON pointer (RFC 6901) of each part that is not taken, in the file's order
}

// Step is one command: Sh is a shell's text, and Argv a program and its arguments. It has one of them.
type Step struct {
	At   string   `json:"at"` // its JSON pointer
	Sh   string   `json:"sh,omitempty"`
	Argv []string `json:"argv,omitempty"`
}

// JSON is r's one encoding, which Check takes.
func (r Report) JSON() []byte {
	r.Packages, r.Lifecycle, r.Refused = append([]string{}, r.Packages...), append([]Step{}, r.Lifecycle...), append([]string{}, r.Refused...) // [], not null
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // a command full of && stays as short as in its file
	e.Encode(r)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// keys is the closed table: the top-level keys that are taken, and what reads each. Every other key is refused.
var keys = map[string]func(*parser, jsontext.Pointer, jsontext.Value){
	"image":                (*parser).image,
	"features":             (*parser).features,
	"onCreateCommand":      (*parser).commands,
	"updateContentCommand": (*parser).commands,
	"postCreateCommand":    (*parser).commands,
}

// phases are the keys that hold commands, in the order they run whatever the file's order is.
var phases = []string{"onCreateCommand", "updateContentCommand", "postCreateCommand"}

// reImage is an Ubuntu 26.04 base: Docker's own, or the dev container project's. A digest names one build of it, which the
// workbench is not made of, and latest or ubuntu another release one day, so none of them passes.
var reImage = regexp.MustCompile(`^((docker\.io/)?(library/)?ubuntu:(26\.04|resolute)|` +
	`mcr\.microsoft\.com/devcontainers/base:([0-9]{1,4}(\.[0-9]{1,4}){0,2}-)?(ubuntu-?26\.04|resolute))$`)

// features are the features that are taken, by name: true is one that installs the Ubuntu packages its option packages
// lists, and false one of a tool that the workbench's image has, which adds nothing.
var features = map[string]bool{
	"ghcr.io/rocker-org/devcontainer-features/apt-packages":   true,
	"ghcr.io/devcontainers-extra/features/apt-packages":       true,
	"ghcr.io/devcontainers-extra/features/apt-get-packages":   true,
	"ghcr.io/devcontainers-contrib/features/apt-packages":     true, // -extra's old name
	"ghcr.io/devcontainers-contrib/features/apt-get-packages": true,
	"ghcr.io/devcontainers/features/git":                      false,
	"ghcr.io/devcontainers/features/go":                       false,
	"ghcr.io/devcontainers/features/node":                     false,
	"ghcr.io/devcontainers/features/python":                   false,
	"ghcr.io/anthropics/devcontainer-features/claude-code":    false,
}

var reVersion = regexp.MustCompile(`^(latest|[0-9]{1,4}(\.[0-9]{1,4}){0,2})$`) // of a feature

// ErrInvalid is a file that has no report. No refusal's text holds a byte of the file.
var ErrInvalid = errors.New("refused")

// Parse reads a devcontainer.json: JSON with comments, and with the comma after a last member or element that editors take
// too. It refuses a file over MaxBytes, one that is no such object or repeats a key at any depth, and one whose report
// would be over MaxBytes. Whatever else it doesn't take is in the report's Refused.
func Parse(b []byte) (Report, error) {
	if len(b) > MaxBytes {
		return Report{}, fmt.Errorf("%w: it is over %d bytes", ErrInvalid, MaxBytes)
	}
	doc := jsontext.Value(strip(b))
	d := jsontext.NewDecoder(bytes.NewReader(doc))
	_, err := d.ReadValue() // refuses a repeated key and text that is not UTF-8 too
	if err == nil {
		if _, err = d.ReadToken(); err == io.EOF {
			err = nil
		} else if err == nil {
			err = &jsontext.SyntacticError{ByteOffset: d.InputOffset()}
		}
	}
	if err != nil {
		what, at := "not JSON with comments", int64(len(b))
		var se *jsontext.SyntacticError
		if errors.As(err, &se) {
			at = min(at, se.ByteOffset)
		}
		if errors.Is(err, jsontext.ErrDuplicateName) {
			what = "a repeated key"
		}
		return Report{}, fmt.Errorf("%w: %s, at line %d", ErrInvalid, what, 1+bytes.Count(b[:at], []byte("\n")))
	}
	if doc = bytes.TrimSpace(doc); doc.Kind() != '{' {
		return Report{}, fmt.Errorf("%w: it is no JSON object", ErrInvalid)
	}
	p := &parser{r: Report{V: 1}}
	members(doc, func(name string, v jsontext.Value) {
		at := jsontext.Pointer("").AppendToken(name)
		if read := keys[name]; read != nil {
			read(p, at, v)
		} else {
			p.refuse(at)
		}
	})
	slices.SortStableFunc(p.r.Lifecycle, func(a, b Step) int { return phase(a.At) - phase(b.At) })
	if p.refused > MaxBytes || len(p.r.JSON()) > MaxBytes {
		return Report{}, fmt.Errorf("%w: its report would be over %d bytes", ErrInvalid, MaxBytes)
	}
	return p.r, nil
}

// Check reads a report that came from the sandbox unit, and takes only one of the form that Parse writes: its one encoding,
// with the same bounds, names and order.
func Check(b []byte) (Report, error) {
	var r Report
	if len(b) > MaxBytes {
		return Report{}, fmt.Errorf("the report is over %d bytes", MaxBytes)
	}
	if err := json.Unmarshal(b, &r); err != nil || !bytes.Equal(r.JSON(), b) {
		return Report{}, errors.New("the report is not in its one encoding")
	}
	bad := func(what string) (Report, error) { return Report{}, fmt.Errorf("the report has a bad %s", what) }
	switch {
	case r.V != 1:
		return bad("version")
	case r.Image != "" && !reImage.MatchString(r.Image):
		return bad("image")
	case len(r.Packages) > 0 && !ops.KindPackages.Valid(r.Packages):
		return bad("package list")
	}
	seen, last := map[string]bool{}, 0
	for _, s := range r.Lifecycle {
		n := phase(s.At)
		if n < last || seen[s.At] || !pointer(s.At) || strings.Count(s.At, "/") > 2 || (s.Sh == "") == (len(s.Argv) == 0) || // one of them
			s.Sh == "" && s.Argv[0] == "" || slices.ContainsFunc(append(s.Argv, s.Sh), func(a string) bool { return !plain(a) }) {
			return bad("command")
		}
		seen[s.At], last = true, n
	}
	if slices.ContainsFunc(r.Refused, func(at string) bool { return !pointer(at) }) {
		return bad("pointer")
	}
	return r, nil
}

// pointer reports whether at is the JSON pointer of something in a file, so not of the whole file.
func pointer(at string) bool { return strings.HasPrefix(at, "/") && jsontext.Pointer(at).IsValid() }

// phase is the place, among phases, of the key that pointer at is of or below: -1 for another key.
func phase(at string) int {
	key, _, _ := strings.Cut(strings.TrimPrefix(at, "/"), "/")
	return slices.Index(phases, key)
}

// plain reports whether a person sees s as it is: each rune prints as itself or is a tab or a newline, so what the report
// shows is what runs. It has no variable either: a dev container's ${localEnv:HOME} looks like a shell's, so ${ is always one.
func plain(s string) bool {
	return !strings.Contains(s, "${") && !strings.ContainsFunc(s, func(r rune) bool { return !escape.Passes(r) && r != '\n' && r != '\t' })
}

// text is v's text, if v is a string that is plain.
func text(v jsontext.Value) (string, bool) {
	b, err := jsontext.AppendUnquote(nil, v)
	return string(b), err == nil && plain(string(b))
}

// members calls f with the name and the value of each member of object v, in order. v is known to be good JSON.
func members(v jsontext.Value, f func(name string, v jsontext.Value)) {
	d := jsontext.NewDecoder(bytes.NewReader(v))
	d.ReadToken()
	for d.PeekKind() == '"' {
		name, _ := d.ReadToken()
		n := name.String()
		v, _ := d.ReadValue()
		f(n, v)
	}
}

// strip makes JSON of b, each byte at its place: its comments are spaces, and so is a comma that only comments and white
// space part from the } or ] after it, unless the comma is all there is in there. A block comment with no end stays, which no
// JSON has.
func strip(b []byte) []byte {
	b = bytes.Clone(b)
	var prev, last byte // the last two bytes that are not blank, a string counting as its quote
	comma := 0          // where last is, if it is a comma
	for i := 0; i < len(b); {
		c, n := b[i], 1
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
			continue
		case bytes.HasPrefix(b[i:], []byte("//")):
			if n = bytes.IndexAny(b[i:], "\r\n"); n < 0 {
				n = len(b) - i
			}
			i += copy(b[i:], bytes.Repeat([]byte(" "), n))
			continue
		case bytes.HasPrefix(b[i:], []byte("/*")):
			if n = bytes.Index(b[i+2:], []byte("*/")); n < 0 {
				return b
			}
			i += copy(b[i:], bytes.Repeat([]byte(" "), n+4))
			continue
		case c == '"':
			for ; i+n < len(b) && b[i+n] != '"'; n++ {
				if b[i+n] == '\\' {
					n++
				}
			}
			n++
		case c == ',':
			comma = i
		case (c == '}' || c == ']') && last == ',' && prev != '{' && prev != '[':
			b[comma] = ' '
		}
		prev, last = last, c
		i += n
	}
	return b
}

type parser struct {
	r       Report
	refused int // the bytes of the pointers, which can repeat one long name
}

func (p *parser) refuse(at jsontext.Pointer) {
	if p.refused += len(at); p.refused <= MaxBytes {
		p.r.Refused = append(p.r.Refused, string(at))
	}
}

// image takes an Ubuntu 26.04 base. The workbench starts from the box's own, so it changes nothing.
func (p *parser) image(at jsontext.Pointer, v jsontext.Value) {
	if s, ok := text(v); ok && reImage.MatchString(s) {
		p.r.Image = s
		return
	}
	p.refuse(at)
}

// features takes the features of the table, whose value is an object of options. A tool's options are refused, as the image
// has one version of each tool.
func (p *parser) features(at jsontext.Pointer, v jsontext.Value) {
	if v.Kind() != '{' {
		p.refuse(at)
		return
	}
	members(v, func(ref string, opts jsontext.Value) {
		at := at.AppendToken(ref)
		name, version, pinned := strings.Cut(ref, ":")
		installs, known := features[name]
		if !known || pinned && !reVersion.MatchString(version) || opts.Kind() != '{' {
			p.refuse(at)
			return
		}
		members(opts, func(opt string, v jsontext.Value) {
			if at := at.AppendToken(opt); !installs || opt != "packages" || !p.install(v) {
				p.refuse(at)
			}
		})
	})
}

// install adds the packages of v, a feature's comma-separated list, unless one is no package name or there would be more
// than one signature may add.
func (p *parser) install(v jsontext.Value) bool {
	s, ok := text(v)
	all := slices.Clone(p.r.Packages)
	for n := range strings.SplitSeq(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			all = append(all, n)
		}
	}
	slices.Sort(all)
	if all = slices.Compact(all); !ok || len(all) > 0 && !ops.KindPackages.Valid(all) {
		return false
	}
	p.r.Packages = all
	return true
}

// commands takes a command, or an object of commands by name, which run one after another in the file's order.
func (p *parser) commands(at jsontext.Pointer, v jsontext.Value) {
	if v.Kind() != '{' {
		p.command(at, v)
		return
	}
	members(v, func(name string, v jsontext.Value) { p.command(at.AppendToken(name), v) })
}

// command takes one command: a string, or a list of a program and its arguments. An empty one is none, as for other tools.
func (p *parser) command(at jsontext.Pointer, v jsontext.Value) {
	s := Step{At: string(at)}
	switch v.Kind() {
	case '"':
		var ok bool
		if s.Sh, ok = text(v); !ok {
			p.refuse(at)
			return
		}
	case '[':
		d, bad := jsontext.NewDecoder(bytes.NewReader(v)), false
		d.ReadToken()
		for i := 0; d.PeekKind() != ']' && d.PeekKind() != jsontext.KindInvalid; i++ {
			v, _ := d.ReadValue()
			a, ok := text(v)
			if ok = ok && (i > 0 || a != ""); !ok {
				p.refuse(at.AppendToken(strconv.Itoa(i)))
				bad = true
			}
			s.Argv = append(s.Argv, a)
		}
		if bad {
			return
		}
	default:
		p.refuse(at)
		return
	}
	if s.Sh != "" || len(s.Argv) > 0 {
		p.r.Lifecycle = append(p.r.Lifecycle, s)
	}
}

// rePath is where the dev container tools look for the file.
var rePath = regexp.MustCompile(`^(?:(.+)/)?(?:\.devcontainer\.json|\.devcontainer/(?:[^/]+/)?devcontainer\.json)$`)

// Project is the dir of the project that the devcontainer.json at rel sets up, "." for the workspace itself. Both are
// relative to a workspace. ok is false for a path where no tool looks for the file, and for one that doesn't print as it is.
func Project(rel string) (dir string, ok bool) {
	m := rePath.FindStringSubmatch(rel)
	if _, odd := escape.String(rel); m == nil || path.Clean(rel) != rel || !filepath.IsLocal(rel) || odd {
		return "", false
	}
	return cmp.Or(m[1], "."), true
}
