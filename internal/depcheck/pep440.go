package depcheck

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// reVersion is the pattern of a version in PEP 440, appendix B, for a text in small letters: epoch, release, the kind of a pre-release and
// its number, three forms of a post-release, the number of a development release, and the local part.
var reVersion = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?` +
	`(?:(?:-([0-9]+))|(?:[-_.]?(post|rev|r)[-_.]?([0-9]+)?))?(?:[-_.]?(dev)[-_.]?([0-9]+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pyVersion is a version as PEP 440 orders it. A number is its digits, with no 0 before them, so it can be of any length.
type pyVersion struct {
	epoch          string
	release        []string // with no 0 at its end
	pre, post, dev part
	local          []string // nil for none. A number in it has no 0 before it either, so "" is one
}

// part is one of the three parts that a version can lack. place says where it stands: a lack can come before each number, or after.
type part struct {
	place  int
	number string
}

// parsePy reads a version. ok is false if s is none in PEP 440, or if no pin can have it.
func parsePy(s string) (v pyVersion, ok bool) {
	if len(s) > maxText || strings.ContainsFunc(s, func(c rune) bool { return c > '~' }) { // some of them become an ASCII letter in small letters
		return v, false
	}
	m := reVersion.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return v, false
	}
	number := func(s string) string { return strings.TrimLeft(s, "0") }
	v.epoch = number(m[1])
	for _, n := range strings.Split(m[2], ".") {
		v.release = append(v.release, number(n))
	}
	for len(v.release) > 0 && v.release[len(v.release)-1] == "" {
		v.release = v.release[:len(v.release)-1]
	}
	post, dev := m[5] != "" || m[6] != "", m[8] != ""
	switch kind := m[3]; {
	case kind == "" && !post && dev:
		v.pre.place = -1 // 1.0.dev1 comes before 1.0a1
	case kind == "":
		v.pre.place = 3
	default:
		v.pre = part{map[byte]int{'a': 0, 'b': 1}[kind[0]], number(m[4])}
		if kind[0] != 'a' && kind[0] != 'b' {
			v.pre.place = 2 // c, pre and preview are other names of rc
		}
	}
	if v.post.place = -1; post {
		v.post = part{0, number(m[5] + m[7])}
	}
	if v.dev.place = 1; dev {
		v.dev = part{0, number(m[9])}
	}
	if m[10] != "" {
		v.local = strings.FieldsFunc(m[10], func(c rune) bool { return strings.ContainsRune("-_.", c) })
		for i, s := range v.local {
			if isNumber(s) {
				v.local[i] = number(s)
			}
		}
	}
	return v, true
}

// isNumber is whether s has nothing but digits.
func isNumber(s string) bool { return strings.Trim(s, "0123456789") == "" }

// key is the same text for two versions if neither is the older one. It has a "|", which no version has.
func (v pyVersion) key() string {
	of := func(p part) string { return strconv.Itoa(p.place) + " " + p.number }
	k := []string{v.epoch, strings.Join(v.release, "."), of(v.pre), of(v.post), of(v.dev)}
	if v.local != nil {
		k = append(k, strings.Join(v.local, "."))
	}
	return strings.Join(k, "|")
}

func (v pyVersion) compare(w pyVersion) int {
	order := func(a, b part) int { return cmp.Or(cmp.Compare(a.place, b.place), numbers(a.number, b.number)) }
	return cmp.Or(numbers(v.epoch, w.epoch), slices.CompareFunc(v.release, w.release, numbers), order(v.pre, w.pre), order(v.post, w.post), order(v.dev, w.dev),
		slices.CompareFunc(v.local, w.local, func(a, b string) int {
			numA, numB := isNumber(a), isNumber(b)
			switch {
			case numA && numB:
				return numbers(a, b)
			case numA != numB: // a number is the newer one
				if numA {
					return 1
				}
				return -1
			}
			return strings.Compare(a, b)
		}))
}

// numbers compares two numbers by their digits.
func numbers(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) }

var (
	rePyName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	reSeps   = regexp.MustCompile(`[-_.]+`)
)

// pyName is the name of a Python package in its PEP 503 form, or "" if s is none.
func pyName(s string) string {
	if !rePyName.MatchString(s) {
		return ""
	}
	return strings.ToLower(reSeps.ReplaceAllString(s, "-"))
}
