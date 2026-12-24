// Package applog makes app.logs' text (ARCHITECTURE.md §5.3, #752) from the ends of an app's two log files: podman's
// output of its last build, and its container's k8s-file records, which it joins into the lines the app wrote.
//
// The app and its build wrote every byte of both, so terminal sequences and control characters go first. Then each of
// these becomes a fixed token: the credentials internal/secrets matches, a visitor's email address and Tailscale-User-*
// values, the tailnet's names, Services and label, every form of the app's M, uid and ports, which no agent may see
// (§4.1), and every IP literal. That is a filter, not a control: an app that encodes a secret gets it past. The control
// is the taint, which the reader has before rootd opens either file.
package applog

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"agentbox/internal/rootd/accounts"
	"agentbox/internal/secrets"
)

// File is the end of one log file. Cut says the file has more before B.
type File struct {
	B   []byte
	Cut bool
}

// App is the app whose log it is, with what else the redaction must know.
type App struct {
	accounts.App
	ServePort int    // its HTTPS port on the box's tailnet name
	Tailnet   string // the box's tailnet label, "" while rootd doesn't know it
}

// The limits: how much of each file is read, the most lines of each, and the most bytes of all the lines as the JSON
// array they go out as, of the build's part of that, and of one line. What is read is four times what goes out, so in a
// log of any use the cut at the start of a file is far before the first line shown.
const (
	ReadMax  = 1 << 20
	MaxBuild = 100
	MaxLines = 1000
	maxBytes = 256 << 10
	maxPart  = 64 << 10
	maxLine  = 8 << 10
)

// Lines is app.logs' answer: the newest build lines, at most MaxBuild, then the app's newest n, at most MaxLines, each
// part under a heading, since nothing else tells the two apart.
func Lines(build, app File, who App, n int) []string {
	out := newest("build log:", redact(plain(whole(build)), who), MaxBuild, maxPart)
	return append(out, newest("app log:", redact(plain(joined(app)), who), min(n, MaxLines), maxBytes-size(out))...)
}

// whole is f's text without the line its cut is in: the rest of a credential whose start is gone matches no rule.
func whole(f File) string {
	s := string(f.B)
	if f.Cut {
		_, s, _ = strings.Cut(s, "\n")
	}
	return s
}

// joined is the text of f's k8s-file records, `<time> <stream> <P|F> <text>`. conmon ends a record at a newline, F, or
// where a read ended with none, P, so a line is its stream's P records and the F after them, and goes where it ends. In
// a file that is cut, each stream's first line goes too: its first records can be before the cut. A P with no F yet goes
// last, as it stands: it can be a crash's last words. A line that is no record stays.
func joined(f File) string {
	var out strings.Builder
	var part [2]strings.Builder
	cut := [2]bool{f.Cut, f.Cut}
	for l := range strings.Lines(whole(f)) {
		l = strings.TrimSuffix(l, "\n")
		r := strings.SplitN(l, " ", 4)
		if len(r) < 4 || r[1] != "stdout" && r[1] != "stderr" || r[2] != "P" && r[2] != "F" {
			out.WriteString(l + "\n")
			continue
		}
		i := 0
		if r[1] == "stderr" {
			i = 1
		}
		part[i].WriteString(r[3])
		if r[2] == "P" {
			continue
		}
		if !cut[i] {
			out.WriteString(part[i].String() + "\n")
		}
		part[i].Reset()
		cut[i] = false
	}
	for i := range part {
		if !cut[i] && part[i].Len() > 0 {
			out.WriteString(part[i].String() + "\n")
		}
	}
	return out.String()
}

// sequence is a terminal's: a CSI, a string up to its end or its line's, or a short escape.
var sequence = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|[\]PX^_][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[ -/]*[0-~])`)

// plain is s as valid UTF-8 with no terminal sequence and no control or format character but newlines and tabs. It
// comes before the redaction: one of those inside a token would hide it from its rule.
func plain(s string) string {
	s = sequence.ReplaceAllString(strings.ToValidUTF8(s, ""), "")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
}

// The fixed tokens. None holds a digit, a dot or a colon, so no pass below finds anything in another's.
const (
	credential = "[credential]"
	visitor    = "[visitor]"
	email      = "[email]"
	host       = "[host]"
	service    = "[service]"
	tailnet    = "[tailnet]"
	ip         = "[ip]"
	appID      = "[app-id]"
)

var (
	// A visitor's header, in any case and with any separator. Its value is the rest of its line, or the next line when
	// the rest holds no letter or digit. Only the names Tailscale gives are kept: a value can follow after a space alone.
	visitorRe = regexp.MustCompile(`(?i)(tailscale[-_ ]?user(?:[-_ ]?(?:login|name|profile[-_ ]?pic))?)(?:[^\pL\pN\n]*\n)?[^\n]*`)
	// An address whose last label is letters, so a package's version is none, and Tailscale's logins with no domain.
	emailRe   = regexp.MustCompile(`(?i)[\pL\pN._%+'-]+(?:@|%40)(?:(?:[\pL\pN_-]+\.)+(?:xn--[a-z0-9-]+|\pL{2,})|github\b|passkey\b)`)
	hostRe    = regexp.MustCompile(`(?i)(?:[a-z0-9_-]+\.)+ts\.net\b\.?`)
	serviceRe = regexp.MustCompile(`(?i)svc:[a-z0-9_-]+`)
	// The names made from an app's M: its user, units and containers, its run dir, and its ingress unit.
	namedRe  = regexp.MustCompile(`(?i)(?:app-|agentbox-apps/|ingress@)([0-9]+)`)
	digitsRe = regexp.MustCompile(`[0-9]+`)
	v4Re     = regexp.MustCompile(`[0-9]+(?:\.[0-9]+){3,}`)
	v6Re     = regexp.MustCompile(`[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*`)
)

// redact is s, which plain made, with each thing the package comment names as its token. It runs on whole lines, before
// any limit cuts one. Credentials go first, since any other pass could break one up, and again until none is left: a
// token that goes can leave a word of its own beside it.
func redact(s string, who App) string {
	b := []byte(s)
	for t := secrets.Redact(b, credential); !bytes.Equal(t, b); t = secrets.Redact(b, credential) {
		b = t
	}
	s = visitorRe.ReplaceAllString(string(b), "$1 "+visitor)
	s = emailRe.ReplaceAllString(s, email)
	s = hostRe.ReplaceAllString(s, host)
	s = serviceRe.ReplaceAllString(s, service)
	if who.Tailnet != "" {
		s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(who.Tailnet)).ReplaceAllString(s, tailnet)
	}
	s = v4Re.ReplaceAllStringFunc(v6s(s), func(run string) string {
		if hasV4(run) {
			return ip
		}
		return run
	})
	s = namedRe.ReplaceAllStringFunc(s, func(name string) string {
		if n, err := strconv.Atoi(name[strings.IndexAny(name, "0123456789"):]); err == nil && n == who.M {
			return appID
		}
		return name
	})
	return digitsRe.ReplaceAllStringFunc(s, func(run string) string {
		n, err := strconv.Atoi(run)
		if err == nil && (n == who.UID() || n == who.IngressPort() || n == who.ServePort || n >= who.SubID() && n < who.SubID()+accounts.SubSize) {
			return appID
		}
		return run
	})
}

// hasV4 reports whether four of the numbers of run, joined by dots, are an IPv4 address, zeros in front or not.
func hasV4(run string) bool {
	good := 0
	for _, f := range strings.Split(run, ".") {
		if n, err := strconv.Atoi(f); err != nil || n > 255 || len(f) > 3 {
			good = 0
		} else if good++; good == 4 {
			return true
		}
	}
	return false
}

// v6s is s with each IPv6 literal as its token.
func v6s(s string) string {
	var out strings.Builder
	at := 0
	for _, m := range v6Re.FindAllStringIndex(s, -1) {
		for i := m[0]; i < m[1]; {
			if e := v6End(s, i, m[1]); e > 0 {
				out.WriteString(s[at:i] + ip)
				at, i = e, e
				continue
			}
			for i++; i < m[1] && s[i-1] != ':'; i++ { // to the next group
			}
		}
	}
	return out.String() + s[at:]
}

// v6End is where the IP literal at s[i:] ends, no further than end: the longest text up to a group's end that is one,
// 0 if none is. A word character right before or after it makes it a part of a name: std::string holds no address.
func v6End(s string, i, end int) (e int) {
	if i > 0 && wordChar(s[i-1]) {
		return 0
	}
	for p, colons := i, 0; p <= end && colons <= 8; p++ {
		if p > i && s[p-1] == ':' {
			colons++
		}
		if p < end && s[p] != ':' && (p == i || s[p-1] != ':') {
			continue // inside a group
		}
		q := i + len(strings.TrimRight(s[i:p], "."))
		if q < len(s) && wordChar(s[q]) {
			continue
		}
		if _, err := netip.ParseAddr(s[i:q]); err == nil {
			e = q
		}
	}
	return e
}

func wordChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// newest is head and the last n lines of text, as many as fit in room bytes of JSON; none for an empty text.
func newest(head, text string, n, room int) []string {
	out := []string{}
	if text == "" || n < 1 {
		return out
	}
	room -= size([]string{head})
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for _, l := range slices.Backward(lines[max(0, len(lines)-n):]) {
		if len(l) > maxLine {
			l = strings.ToValidUTF8(l[:maxLine], "") + " [cut]"
		}
		if room -= size([]string{l}); room < 0 {
			break
		}
		out = append(out, l)
	}
	slices.Reverse(out)
	return append([]string{head}, out...)
}

// size is how many bytes l takes as JSON.
func size(l []string) int {
	b, _ := json.Marshal(l)
	return len(b)
}
