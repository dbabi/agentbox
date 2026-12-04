package ops

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"agentbox/internal/ids"
)

// Kind is a template field's grammar (ARCHITECTURE.md §5.4 CLI rendering step 2): P's value for the field must pass
// it, or the renderer refuses the P. gen/ops.schema.json's x-agentbox-kinds declares each one; the checks here are the
// ones enforced. Every grammar but text's is ASCII, so no control, format, mark or space character passes one.
type Kind string

const (
	KindHost        Kind = "host"        // a lowercase LDH A-label, at most 253 bytes
	KindPort        Kind = "port"        // 1 to 65535
	KindHostPort    Kind = "hostport"    // host:port
	KindOID         Kind = "oid"         // 40 or 64 lowercase hex
	KindDigest      Kind = "digest"      // 64 lowercase hex
	KindRemote      Kind = "remote"      // a remotes row id
	KindRef         Kind = "ref"         // a branch under refs/heads/
	KindNumber      Kind = "number"      // 1 to 2^53-1
	KindCount       Kind = "count"       // 0 to 2^53-1
	KindSnapshot    Kind = "snapshot"    // snap_<ULID>
	KindAgent       Kind = "agent"       // an agent name
	KindTask        Kind = "task"        // task_<ULID>
	KindIdent       Kind = "ident"       // any other identifier: a URL, a node id, a visibility, a project, an AAGUID
	KindSSHKey      Kind = "sshkey"      // <type> <base64>, an approver key type, at most 512 bytes decoded
	KindFingerprint Kind = "fingerprint" // SHA256: and 43 base64
	KindText        Kind = "text"        // a bound {sha256, len}; its plaintext travels in pending.get
)

// MaxSafe is the largest integer an arg or P may hold: JCS reads numbers as doubles.
const MaxSafe = 1<<53 - 1

var (
	reIdent       = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9_./:@+=-]{0,254}$`)
	reSSHKey      = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{4,684}={0,2}$`)
	reFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	rePortNum     = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	reUint        = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`) // a JSON integer with no sign, fraction or exponent
	hostPattern   = `([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?`
)

type kindDef struct {
	ok     func(any) bool
	schema js
}

func pattern(re *regexp.Regexp, more func(string) bool) kindDef {
	return kindDef{func(v any) bool {
		s, ok := v.(string)
		return ok && re.MatchString(s) && (more == nil || more(s))
	}, js{"type": "string", "pattern": re.String()}}
}

func integerIn(lo, hi int64) kindDef {
	return kindDef{func(v any) bool {
		n, ok := v.(json.Number)
		if !ok || !reUint.MatchString(string(n)) {
			return false
		}
		i, err := strconv.ParseInt(string(n), 10, 64)
		return err == nil && i >= lo && i <= hi
	}, js{"type": "integer", "minimum": lo, "maximum": hi}}
}

func withSchema(d kindDef, extra js) kindDef {
	d.schema = maps.Clone(d.schema)
	maps.Copy(d.schema, extra)
	return d
}

var count = integerIn(0, MaxSafe)

func validHostPort(s string) bool {
	h, p, ok := strings.Cut(s, ":")
	n, _ := strconv.Atoi(p)
	return ok && ValidHost(h) && rePortNum.MatchString(p) && n <= 65535
}

// validSSHKey: the blob is strict base64 of at most 512 bytes, an approver key's wire form.
func validSSHKey(s string) bool {
	_, blob, _ := strings.Cut(s, " ")
	b, err := base64.StdEncoding.Strict().DecodeString(blob)
	return err == nil && len(b) <= 512
}

func validFingerprint(s string) bool {
	b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return err == nil && len(b) == 32
}

var kinds = map[Kind]kindDef{
	KindHost: {func(v any) bool { s, ok := v.(string); return ok && ValidHost(s) }, js{"type": "string", "maxLength": 253, "pattern": "^" + hostPattern + "$"}},
	KindPort: integerIn(1, 65535),
	KindHostPort: {func(v any) bool { s, ok := v.(string); return ok && validHostPort(s) },
		js{"type": "string", "maxLength": 259, "pattern": "^" + hostPattern + `:[1-9][0-9]{0,4}$`, "description": "host:port, the port 1 to 65535"}},
	KindOID:      pattern(reOID, nil),
	KindDigest:   pattern(hexSHA, nil),
	KindRemote:   pattern(reRemote, nil),
	KindRef:      withSchema(pattern(reRef, validRef), js{"description": "no '..' or '//', and no trailing '/', '.' or '.lock'"}),
	KindNumber:   integerIn(1, MaxSafe),
	KindCount:    count,
	KindSnapshot: pattern(regexp.MustCompile(`^snap_[0-7][0-9A-HJKMNP-TV-Z]{25}$`), func(s string) bool { return ids.Is(ids.Snap, s) }),
	KindAgent:    pattern(reAgent, nil),
	KindTask:     pattern(regexp.MustCompile(`^task_[0-7][0-9A-HJKMNP-TV-Z]{25}$`), func(s string) bool { return ids.Is(ids.Task, s) }),
	KindIdent:    pattern(reIdent, nil),
	KindSSHKey:   withSchema(pattern(reSSHKey, validSSHKey), js{"description": "strict base64 of at most 512 bytes"}),
	KindFingerprint: withSchema(pattern(reFingerprint, validFingerprint),
		js{"description": "unpadded strict base64 of a 32-byte SHA-256"}),
	KindText: {func(v any) bool {
		m, ok := v.(map[string]any)
		s, _ := m["sha256"].(string)
		return ok && len(m) == 2 && hexSHA.MatchString(s) && count.ok(m["len"])
	}, js{"type": "object", "additionalProperties": false, "required": []string{"sha256", "len"},
		"properties": js{"sha256": js{"type": "string", "pattern": hexSHA.String()}, "len": count.schema}}},
}

// Valid reports whether v passes k. A string or a json.Number is checked as it is; any other value is read as its JSON
// encoding, so an int64, a float64 from json.Unmarshal or a typed {sha256, len} checks as P's own bytes would.
func (k Kind) Valid(v any) bool {
	d, ok := kinds[k]
	if !ok {
		return false
	}
	switch v.(type) {
	case string, json.Number:
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		if v, err = Decode(b); err != nil {
			return false
		}
	}
	return d.ok(v)
}

// integer reports whether a kind's values are JSON integers; text's are objects, every other kind's strings.
func (k Kind) integer() bool { return k == KindPort || k == KindNumber || k == KindCount }
