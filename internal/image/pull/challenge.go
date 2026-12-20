package pull

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ParseChallenge reads a registry's WWW-Authenticate (RFC 7235's auth-params, RFC 6750's Bearer): the realm, an
// https URL with a host and no user, and the service if one is named, each printable ASCII. A scope it names is
// ignored: a pull asks for its own repo's.
func ParseChallenge(h string) (realm, service string, err error) {
	scheme, rest, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", "", fmt.Errorf("WWW-Authenticate %.80q: a pull takes Bearer only", h)
	}
	params := map[string]string{}
	for rest = trimWS(rest); rest != ""; rest = trimWS(rest) {
		if rest[0] == ',' {
			rest = rest[1:]
			continue
		}
		i := 0
		for i < len(rest) && tchar(rest[i]) {
			i++
		}
		name := strings.ToLower(rest[:i])
		if rest = trimWS(rest[i:]); name == "" || rest == "" || rest[0] != '=' {
			return "", "", fmt.Errorf("WWW-Authenticate %.80q: want name=value", h)
		}
		var v string
		if rest = trimWS(rest[1:]); strings.HasPrefix(rest, `"`) {
			var b strings.Builder
			j := 1
			for ; j < len(rest) && rest[j] != '"'; j++ {
				if rest[j] == '\\' && j+1 < len(rest) {
					j++
				}
				b.WriteByte(rest[j])
			}
			if j == len(rest) {
				return "", "", fmt.Errorf("WWW-Authenticate %.80q: an unclosed quote", h)
			}
			v, rest = b.String(), rest[j+1:]
		} else {
			j := 0
			for j < len(rest) && tchar(rest[j]) {
				j++
			}
			v, rest = rest[:j], rest[j:]
		}
		if _, dup := params[name]; dup {
			return "", "", fmt.Errorf("WWW-Authenticate %.80q: %s twice", h, name)
		}
		params[name] = v
		if rest = trimWS(rest); rest != "" && rest[0] != ',' {
			return "", "", fmt.Errorf("WWW-Authenticate %.80q: want a comma after %s", h, name)
		}
	}
	realm, service = params["realm"], params["service"]
	for _, v := range []string{realm, service} {
		if len(v) > 2048 || strings.IndexFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			return "", "", errors.New("WWW-Authenticate: a realm or service over 2 KiB or not printable ASCII")
		}
	}
	u, err := url.Parse(realm)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", "", fmt.Errorf("WWW-Authenticate: the realm %.80q is not an https URL", realm)
	}
	return realm, service, nil
}

func trimWS(s string) string { return strings.TrimLeft(s, " \t") }

// tchar is RFC 9110's token character.
func tchar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
