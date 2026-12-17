package ops

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/ids"
)

// Kind is a template field's grammar (ARCHITECTURE.md §5.4 CLI rendering step 2): P's value for the field must pass
// it, or the renderer refuses the P. An arg's kind is its grammar too (ValidateArgs), and an output's the in-task
// check's (CheckResult). gen/ops.schema.json's x-agentbox-kinds declares each one; the checks here are the ones
// enforced. Every grammar but text's is ASCII, so no control, format, mark or space character passes one.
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

	// The milestone 7 arg kinds (§5.3): an arg with one passes it, or ValidateArgs refuses it with INVALID_ARGS at its
	// pointer. #737's templates take the same grammars.
	KindApp      Kind = "app"      // an app name: a letter, then lowercase letters and digits
	KindContext  Kind = "context"  // "." or a clean relative dir of 1 to 16 components, at most 1024 bytes
	KindPath     Kind = "path"     // /srv/<app>/<rel>: clean, at most 1024 bytes, each component 1 to 255 bytes of 0x21-0x7E
	KindPackages Kind = "packages" // 1 to 64 Debian package names, sorted and unique
	KindPkgspecs Kind = "pkgspecs" // packages, each with an optional =<version>, sorted, no name twice
	KindUnit     Kind = "unit"     // a systemd unit name of a type the os ops take
	KindQuery    Kind = "query"    // a pkg.search term
	KindBool     Kind = "bool"     // true or false

	// The output kinds (§5.3 Op outputs): an output with one is agentbox's, so a task sees it, and the in-task check
	// (CheckResult) passes it only in its grammar. An output with none (GitHub's numbers and URLs) only humans see.
	KindRelease     Kind = "release"     // a release version, in install.sh's charset
	KindArch        Kind = "arch"        // the box's architecture
	KindBases       Kind = "bases"       // the checked app bases, <registry>/<repo>[:<tag>]@sha256:<hex>
	KindGenerations Kind = "generations" // the OS generations: {gen, kernel, committed, booted}
	KindPkgRows     Kind = "pkgrows"     // pkg.search rows: {name, version, arch, suite}
	KindAppState    Kind = "appstate"    // an app's live state
	KindExposure    Kind = "exposure"    // an app's signed exposure
)

// MaxSafe is the largest integer an arg or P may hold: JCS reads numbers as doubles.
const MaxSafe = 1<<53 - 1

var (
	reIdent      = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9_./:@+=-]{0,254}$`)
	reComponent  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`) // a context component: no dot first, so no . or ..
	rePath       = regexp.MustCompile(`^/srv/[a-z][a-z0-9]{0,31}(/[!-.0-~]{1,255})+$`)
	rePkgspec    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,62}(=[A-Za-z0-9.+~:-]{1,255})?$`)
	reQuery      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,63}$`)
	reRelease    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$`)
	reKernel     = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~_-]{0,63}$`)                       // a kernel release: 7.0.0-43-generic
	reDebVersion = regexp.MustCompile(`^[A-Za-z0-9.+~:-]{1,255}$`)                           // a Debian version, as pkgspecs' =<version>
	reDebArch    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)                           // a Debian architecture: arm64, amd64, all
	reSuite      = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}/[a-z0-9][a-z0-9.-]{0,63}$`) // <archive>/<suite> (#737)
	reImageRef   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?` +
		`/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$`)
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

// validContext: "." or 1 to 16 components, each reComponent's, in at most 1024 bytes (§5.3 app.deploy). Its schema
// pattern can't count the components, so the schema names the counts.
func validContext(s string) bool {
	c := strings.Split(s, "/")
	return s == "." || len(s) <= 1024 && len(c) <= 16 && !slices.ContainsFunc(c, func(x string) bool { return !reComponent.MatchString(x) })
}

// validPath: at most 1024 bytes, and no . or .. component (rePath has no empty one), so it is clean.
func validPath(s string) bool {
	return len(s) <= 1024 && !slices.ContainsFunc(strings.Split(s, "/"), func(x string) bool { return x == "." || x == ".." })
}

// enumOf is a kind of exactly one of vals: a pattern, so every reader of the schema refuses another string.
func enumOf(vals ...string) kindDef {
	return pattern(regexp.MustCompile(`^(`+strings.Join(vals, "|")+`)$`), nil)
}

// sortedList is a kind of lo to hi strings, each passing item, in strictly increasing byte order (sorted, no item
// twice), and then more.
func sortedList(item *regexp.Regexp, lo, hi int, more func([]string) bool, desc string) kindDef {
	return kindDef{func(v any) bool {
		a, ok := v.([]any)
		if !ok || len(a) < lo || len(a) > hi {
			return false
		}
		s := make([]string, len(a))
		for i, x := range a {
			if s[i], ok = x.(string); !ok || !item.MatchString(s[i]) || i > 0 && s[i-1] >= s[i] {
				return false
			}
		}
		return more == nil || more(s)
	}, js{"type": "array", "minItems": lo, "maxItems": hi, "uniqueItems": true, "items": js{"type": "string", "pattern": item.String()},
		"description": desc}}
}

// specNamesOnce: no package is named twice, with or without a version.
func specNamesOnce(s []string) bool {
	seen := map[string]bool{}
	for _, x := range s {
		n, _, _ := strings.Cut(x, "=")
		if seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// rows is a kind of at most hi objects, each with exactly cols' keys, each value passing its column's check.
func rows(hi int, cols map[string]kindDef) kindDef {
	props := js{}
	for k, d := range cols {
		props[k] = d.schema
	}
	return kindDef{func(v any) bool {
		a, ok := v.([]any)
		if !ok || len(a) > hi {
			return false
		}
		for _, it := range a {
			m, ok := it.(map[string]any)
			if !ok || len(m) != len(cols) {
				return false
			}
			for k, d := range cols {
				if x, ok := m[k]; !ok || !d.ok(x) {
					return false
				}
			}
		}
		return true
	}, js{"type": "array", "maxItems": hi, "items": js{"type": "object", "additionalProperties": false,
		"required": slices.Sorted(maps.Keys(cols)), "properties": props}}}
}

var boolKind = kindDef{func(v any) bool { _, ok := v.(bool); return ok }, js{"type": "boolean"}}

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

	KindApp: pattern(reApp, nil),
	KindContext: withSchema(pattern(regexp.MustCompile(`^(\.|[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*)$`), validContext),
		js{"maxLength": 1024, "description": "\".\" or 1 to 16 components of at most 128 bytes, none starting with a dot"}),
	KindPath:     withSchema(pattern(rePath, validPath), js{"maxLength": 1024, "description": "no . or .. component"}),
	KindPackages: sortedList(rePackage, 1, 64, nil, "sorted, unique"),
	KindPkgspecs: sortedList(rePkgspec, 1, 64, specNamesOnce, "sorted, unique, no package named twice"),
	KindUnit:     pattern(reUnit, nil),
	KindQuery:    pattern(reQuery, nil),
	KindBool:     boolKind,

	KindRelease: pattern(reRelease, nil),
	KindArch:    enumOf("amd64", "arm64"),
	KindBases: withSchema(kindDef{func(v any) bool {
		a, ok := v.([]any)
		return ok && len(a) <= 16 && !slices.ContainsFunc(a, func(x any) bool { s, ok := x.(string); return !ok || len(s) > 512 || !reImageRef.MatchString(s) })
	}, js{"type": "array", "maxItems": 16, "items": js{"type": "string", "maxLength": 512, "pattern": reImageRef.String()}}},
		js{"description": "<registry>/<repo>[:<tag>]@sha256:<hex>"}),
	KindGenerations: rows(64, map[string]kindDef{"gen": integerIn(1, MaxSafe), "kernel": pattern(reKernel, nil), "committed": boolKind,
		"booted": boolKind}),
	KindPkgRows: rows(50, map[string]kindDef{"name": pattern(rePackage, nil), "version": pattern(reDebVersion, nil),
		"arch": pattern(reDebArch, nil), "suite": pattern(reSuite, nil)}),
	KindAppState: enumOf("building", "running", "stopped", "failed"),
	KindExposure: enumOf("none", "tailnet", "service"),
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

// check is Valid for a value Decode made: its strings, json.Numbers, bools, []any and map[string]any are as P's bytes
// hold them, so no JSON round trip is needed, whatever its depth (ValidateArgs, CheckResult).
func (k Kind) check(v any) bool {
	d, ok := kinds[k]
	return ok && d.ok(v)
}
