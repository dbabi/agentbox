package appspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Rendered is a Containerfile in rootd's canonical form (#747), the text the approval shows and the build runs: one
// instruction a line, its keyword in upper case, its arguments as written with the line continuations joined and the
// outer white space trimmed, no comment and no blank line, and each FROM of a base by its config digest. Bases are the
// config digests the stages build on, sorted, each once.
type Rendered struct {
	Text  string
	Bases []string
}

// BaseDigest is baseDigest: the hex SHA-256 of the JCS array of the bases, so it binds every base a build trusts.
func (r Rendered) BaseDigest() string {
	b, _ := json.Marshal(r.Bases) // sorted "sha256:<hex>" strings: their JSON is their JCS
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// instructions are the closed grammar's. Anything else is refused by name: USER, as the image check refuses every
// USER after a build (internal/image Lint), so one here could only fail after a signature; ADD, which fetches URLs and
// unpacks archives; VOLUME, ONBUILD and HEALTHCHECK, which the image check refuses in a config.
var instructions = []string{"ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "LABEL", "RUN", "SHELL", "STOPSIGNAL", "WORKDIR"}

var (
	reKeyword = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`) // a pointer component, so a denial can name it
	reStage   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	reEscape  = regexp.MustCompile(`(?i)^#\s*escape\s*=`)
	reCont    = regexp.MustCompile(`\\[ \t]*$`) // the default escape at a line's end: the instruction goes on
)

func cfErr(field, expect, why string) error {
	return &Error{File: ContainerfileFile, Field: field, Expect: expect, Why: why}
}

// control reports a rune no Containerfile holds: a C0 control but tab, DEL, a C1 control or a bidi control.
func control(r rune) bool {
	return r < 0x20 && r != '\t' || r >= 0x7F && r <= 0x9F || unicode.Is(unicode.Bidi_Control, r)
}

// skipped reports a line a continued instruction skips, as BuildKit's parser does: blank, or a comment.
func skipped(l string) bool {
	l = strings.TrimLeft(l, " \t")
	return l == "" || l[0] == '#'
}

// Render reads the Containerfile in b, at most MaxContainerfile bytes of UTF-8 with no control but tab and LF (CRLF
// line ends pass), in the closed grammar, and renders it with each base by its config digest: bases maps each ref
// system.info lists to it ("sha256:<hex>"). Rules: no escape directive; only ARG before the first FROM; FROM <ref>
// [AS <stage>], ref a base or an earlier stage, with no flag or variable; RUN with no flag and no heredoc; COPY from
// the context, or --from an earlier stage, with no other flag and no heredoc; every instruction with arguments. Each
// refusal is an *Error naming the instruction, or the file.
func Render(b []byte, bases map[string]string) (Rendered, error) {
	if len(b) > MaxContainerfile {
		return Rendered{}, cfErr("", "valid", fmt.Sprintf("%d bytes, over %d", len(b), MaxContainerfile))
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && control(r) }) {
		return Rendered{}, cfErr("", "valid", "not UTF-8, or a control character")
	}
	lines := strings.Split(text, "\n")
	var out, used, stages []string
	for i := 0; i < len(lines); i++ {
		l := strings.TrimLeft(lines[i], " \t")
		if skipped(l) {
			if len(out) == 0 && reEscape.MatchString(l) {
				return Rendered{}, cfErr("", "valid", "an escape directive")
			}
			continue
		}
		// a continued instruction: the escape and the white space after it go, and the next line not skipped follows
		// as it is
		for reCont.MatchString(l) {
			l = reCont.ReplaceAllString(l, "")
			i++
			for i < len(lines) && skipped(lines[i]) {
				i++
			}
			if i == len(lines) {
				return Rendered{}, cfErr("", "valid", "a line continuation at the end of the file")
			}
			l += lines[i]
		}
		l = strings.TrimRight(l, " \t")
		word, args := l, ""
		if j := strings.IndexAny(l, " \t"); j >= 0 {
			word, args = l[:j], strings.TrimLeft(l[j:], " \t")
		}
		kw := "" // an ASCII keyword only: strings.ToUpper would make WORKDIR of a dotless i
		if reKeyword.MatchString(word) {
			kw = strings.ToUpper(word)
		}
		bad := func(why string) (Rendered, error) { return Rendered{}, cfErr(kw, "valid", why) }
		switch {
		case !slices.Contains(instructions, kw):
			return bad("an instruction outside the grammar")
		case len(stages) == 0 && kw != "FROM" && kw != "ARG":
			return bad("before the first FROM")
		case args == "":
			return bad("no arguments")
		}
		line := kw + " " + args
		switch kw {
		case "FROM":
			f := strings.Fields(args)
			if len(f) != 1 && (len(f) != 3 || !strings.EqualFold(f[1], "AS")) {
				return bad("not FROM <base or stage> [AS <stage>]")
			}
			line = "FROM " + f[0]
			switch cfg, ok := bases[f[0]]; {
			case slices.Contains(stages, f[0]): // a stage name is never a ref: it has no "/" or "@"
			case ok:
				used, line = append(used, cfg), "FROM "+cfg
			default:
				return bad("not a system.info base or an earlier stage")
			}
			name := "" // an unnamed stage: no later FROM or COPY --from can name it
			if len(f) == 3 {
				if name = f[2]; !reStage.MatchString(name) || slices.Contains(stages, name) {
					return bad("a stage name that is not a new lower-case name")
				}
				line += " AS " + name
			}
			stages = append(stages, name)
		case "RUN":
			if strings.HasPrefix(args, "--") || strings.Contains(args, "<<") {
				return bad("a flag or a heredoc")
			}
		case "COPY":
			if strings.Contains(args, "<<") {
				return bad("a heredoc")
			}
			rest := args
			for strings.HasPrefix(rest, "--") {
				flag, more := rest, ""
				if j := strings.IndexAny(rest, " \t"); j >= 0 {
					flag, more = rest[:j], rest[j:]
				}
				if name, ok := strings.CutPrefix(flag, "--from="); !ok || !reStage.MatchString(name) || !slices.Contains(stages, name) {
					return bad("a flag other than --from of an earlier stage")
				}
				rest = strings.TrimLeft(more, " \t")
			}
			if len(strings.Fields(rest)) < 2 && !strings.HasPrefix(rest, "[") {
				return bad("no source and destination")
			}
		}
		out = append(out, line)
	}
	if len(stages) == 0 {
		return Rendered{}, cfErr("FROM", "present", "no FROM")
	}
	slices.Sort(used)
	return Rendered{Text: strings.Join(out, "\n") + "\n", Bases: slices.Compact(used)}, nil
}
