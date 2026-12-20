package image

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Ref is an image reference pinned by digest (#173): <registry>/<repo>[:<tag>]@sha256:<hex>. The tag is kept for
// people and never sent: every fetch names the digest.
type Ref struct {
	Registry string // host[:port]
	Repo     string
	Tag      string // "" when the ref names none
	Digest   string // sha256:<hex>
}

// MaxRef is the longest ref, system.info's bound on each of its bases (ops.KindBases).
const MaxRef = 512

// reRef is ops.KindBases' grammar, with a port of 1 to 65535 and no leading zero.
var reRef = regexp.MustCompile(`^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)` +
	`(?::([1-9][0-9]{0,4}))?/([a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*)` +
	`(?::([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?@(sha256:[0-9a-f]{64})$`)

// ParseRef reads s in the ref grammar. The registry must contain a dot or a port or be localhost, as Docker reads a
// ref's first component, so library/ubuntu@sha256:... names no host called library.
func ParseRef(s string) (Ref, error) {
	m := reRef.FindStringSubmatch(s)
	if len(s) > MaxRef || m == nil {
		return Ref{}, fmt.Errorf("image ref %.80q: want <registry>/<repo>[:<tag>]@sha256:<64 hex>, at most %d bytes", s, MaxRef)
	}
	host, port := m[1], m[2]
	if n, _ := strconv.Atoi(port); n > 65535 {
		return Ref{}, fmt.Errorf("image ref %.80q: port %s is over 65535", s, port)
	}
	if port == "" && host != "localhost" && !strings.Contains(host, ".") {
		return Ref{}, fmt.Errorf("image ref %.80q: %q is no registry (no dot, port or localhost)", s, host)
	}
	r := Ref{Registry: host, Repo: m[3], Tag: m[4], Digest: m[5]}
	if port != "" {
		r.Registry += ":" + port
	}
	return r, nil
}

func (r Ref) String() string {
	s := r.Registry + "/" + r.Repo
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	return s + "@" + r.Digest
}

// Hex is the pinned digest's hex: a base's archive is data/images/bases/<hex>.tar.
func (r Ref) Hex() string { return strings.TrimPrefix(r.Digest, "sha256:") }

// BaseName is the name podman load gives a base's archive, from its index.json: one per pinned digest, so two refs of
// one digest share it. Builds name a base by its config digest; this name only keeps podman from loading it unnamed.
func BaseName(r Ref) string { return "localhost/agentbox-base:" + r.Hex()[:16] }
