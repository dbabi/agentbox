package ops

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/ids"
)

// Kind is a template field's grammar (ARCHITECTURE.md §5.4 CLI rendering step 2): P's value for the field must pass
// it, or the renderer refuses the P. An arg's kind is its grammar too (ValidateArgs), and an output's the in-task
// check's (CheckResult). gen/ops.schema.json's x-agentbox-kinds declares each one; the checks here are the ones
// enforced. Every grammar of a template field but text's is ASCII, so no control, format or mark character passes one, and
// no space but the one inside an SSH key. A kind that holds an agent's words, such as title or parts, takes any
// character, and no template has it.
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

	// The milestone 7 bound kinds (#737): what an os or app approval binds, each list item on a checked line of its own.
	KindEntries    Kind = "entries"    // a closure's actions: {op, package, arch, old, version, suite, key}
	KindDebs       Kind = "debs"       // a closure's .deb files: {file, size, algo, hash}
	KindLists      Kind = "lists"      // the signed lists a closure was planned from: <archive>/<suite> to its InRelease's SHA-256
	KindHostPorts  Kind = "hostports"  // at most 16 host:port, sorted and unique: the egress a deploy adds or removes
	KindPrevDigest Kind = "prevdigest" // the SHA-256 of the file a write replaces, or absent when there is none

	// The arg and bound kinds of a clear, the bus and shared memory (§7, §8), and then the ones that only an output has.
	// Their limits are in bus.go.
	KindSubject     Kind = "subject"     // a taint subject a human can clear: a workspace or a branch
	KindContentID   Kind = "contentid"   // what a review read: a snapshot, a git tree or a commit
	KindFact        Kind = "fact"        // fact_<ULID>
	KindMessage     Kind = "message"     // msg_<ULID>
	KindScope       Kind = "scope"       // a memory scope, as Cedar's resource takes it (policy.ResourcesFor)
	KindCLI         Kind = "cli"         // an agent CLI that agentbox task new --cli takes
	KindBusState    Kind = "busstate"    // the state of a bus task
	KindUpdateState Kind = "updatestate" // a state that its executor may set
	KindFactState   Kind = "factstate"   // the state of a fact
	KindDecision    Kind = "decision"    // a human's answer to a quarantined fact
	KindTitle       Kind = "title"       // a fact's title
	KindTime        Kind = "time"        // Unix ms, from 2001 to 2100
	KindAsks        Kind = "asks"        // the asks a bus.task.send gives
	KindWaitMs      Kind = "waitms"      // how long a read waits for a change
	KindTTLDays     Kind = "ttldays"     // the days until a fact expires
	KindParts       Kind = "parts"       // the texts of a message
	KindBusMessage  Kind = "busmessage"  // a message of a bus.task.send or a bus.task.update
	KindArtifacts   Kind = "artifacts"   // the artifacts of a bus.task.update
	KindBusTask     Kind = "bustask"     // a bus task, as bus.task.get returns it
	KindBusMessages Kind = "busmessages" // the messages of a bus.inbox.read
	KindAgentRows   Kind = "agentrows"   // the agents of a bus.agents.list
	KindFacts       Kind = "facts"       // the facts of a memory.read
)

// MaxSafe is the largest integer an arg or P may hold: JCS reads numbers as doubles.
const MaxSafe = 1<<53 - 1

// MaxBoundItems and MaxBoundKeys are the most items a bound list, and the most strings a bound object, may hold (#737):
// a closure of 1024 entries and its .debs fit P's 512 KiB.
const (
	MaxBoundItems = 1024
	MaxBoundKeys  = 16
)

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
	reKeyFpr     = regexp.MustCompile(`^[0-9A-F]{40}([0-9A-F]{24})?$`)                       // an OpenPGP fingerprint, as gpgv prints it
	reImageRef   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?` +
		`/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$`)
	reSSHKey      = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{4,684}={0,2}$`)
	reFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	rePortNum     = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	reUint        = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`) // a JSON integer with no sign, fraction or exponent
	hostPattern   = `([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?`
)

// reDebFile is apt's <name>_<version>_<arch>.deb, a version's epoch colon as %3a, and reDebHash its SHA-256 or SHA-512
// (#737).
var (
	reDebFile = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,62}_[A-Za-z0-9.+~%-]{1,255}_[a-z0-9][a-z0-9-]{0,31}\.deb$`)
	reDebHash = regexp.MustCompile(`^[0-9a-f]{64}([0-9a-f]{64})?$`)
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

// idOf is an id of kind, as internal/ids makes it.
func idOf(kind string) kindDef {
	return pattern(regexp.MustCompile(`^`+kind+`_[0-7][0-9A-HJKMNP-TV-Z]{25}$`), func(s string) bool { return ids.Is(kind, s) })
}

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

// CLIs are the agent CLIs that a task may run, for kind cli: those that taskrun.CLIFloors has a floor for (#122), which
// agentboxd takes.
var CLIs = []string{"claude", "codex", "opencode"}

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
	}, withMin(js{"type": "array", "maxItems": hi, "uniqueItems": true, "items": js{"type": "string", "pattern": item.String()},
		"description": desc}, lo)}
}

// withMin is schema s with minItems lo, unless lo is 0.
func withMin(s js, lo int) js {
	if lo > 0 {
		s["minItems"] = lo
	}
	return s
}

// allHostPorts: each item is a host:port with the port 1 to 65535, which its pattern alone can't count.
func allHostPorts(s []string) bool {
	return !slices.ContainsFunc(s, func(x string) bool { return !validHostPort(x) })
}

// orEmpty is re, or the empty string: a column a row leaves "" when it doesn't apply.
func orEmpty(re *regexp.Regexp) kindDef {
	return pattern(regexp.MustCompile(`^(`+strings.TrimSuffix(strings.TrimPrefix(re.String(), "^"), "$")+`)?$`), nil)
}

// filled reports whether row column k holds a string other than "".
func filled(row map[string]any, k string) bool { s, _ := row[k].(string); return s != "" }

// entryOK: an Inst names the version it installs, the suite it comes from and the key that signed that suite; a Remv
// names the version it removes and none of them (§3.3: an origin is a suite and its key).
func entryOK(r map[string]any) bool {
	if r["op"] == "Inst" {
		return filled(r, "version") && filled(r, "suite") && filled(r, "key")
	}
	return filled(r, "old") && !filled(r, "version") && !filled(r, "suite") && !filled(r, "key")
}

// debOK: a .deb binds its SHA-512, 128 hex, or else its SHA-256, 64 hex (#739).
func debOK(r map[string]any) bool {
	h, _ := r["hash"].(string)
	return len(h) == map[any]int{"sha512": 128, "sha256": 64}[r["algo"]]
}

// validLists: 1 to MaxBoundKeys <archive>/<suite> keys, each to its InRelease's SHA-256 (#737). JSON schema's
// propertyNames states the keys' grammar.
func validLists(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || len(m) < 1 || len(m) > MaxBoundKeys {
		return false
	}
	for k, x := range m {
		if s, ok := x.(string); !ok || !reSuite.MatchString(k) || !hexSHA.MatchString(s) {
			return false
		}
	}
	return true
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

// col is one key of an object kind and its check. A name that ends in ? may be missing.
type col struct {
	name string
	def  kindDef
}

// object is a kind of one object with cols' keys and no other, each value passing its key's check, and then more (nil:
// none). The schema's required list keeps cols' order, the one an approval shows an item's values in (Columns).
func object(more func(map[string]any) bool, cols ...col) kindDef {
	defs, props, need := map[string]kindDef{}, js{}, []string{}
	for _, c := range cols {
		k, opt := strings.CutSuffix(c.name, "?")
		if defs[k], props[k] = c.def, c.def.schema; !opt {
			need = append(need, k)
		}
	}
	return kindDef{func(v any) bool {
		m, ok := v.(map[string]any)
		if !ok || slices.ContainsFunc(need, func(k string) bool { _, ok := m[k]; return !ok }) {
			return false
		}
		for k, x := range m {
			if d, ok := defs[k]; !ok || !d.ok(x) {
				return false
			}
		}
		return more == nil || more(m)
	}, js{"type": "object", "additionalProperties": false, "required": need, "properties": props}}
}

// noMax is a list's hi when its number of items has no limit of its own.
const noMax = math.MaxInt

// listOf is a kind of lo to hi items, each passing item, which desc describes.
func listOf(lo, hi int, item kindDef, desc string) kindDef {
	s := withMin(js{"type": "array", "items": item.schema}, lo)
	if hi != noMax {
		s["maxItems"] = hi
	}
	if desc != "" {
		s["description"] = desc
	}
	return kindDef{func(v any) bool {
		a, ok := v.([]any)
		return ok && len(a) >= lo && len(a) <= hi && !slices.ContainsFunc(a, func(x any) bool { return !item.ok(x) })
	}, s}
}

// rows is a kind of lo to hi objects of cols, which pass more, as desc says.
func rows(lo, hi int, more func(map[string]any) bool, desc string, cols ...col) kindDef {
	return listOf(lo, hi, object(more, cols...), desc)
}

// Columns are a rows kind's keys, in the order an approval shows an item's values; nil for any other kind.
func (k Kind) Columns() []string {
	it, _ := kinds[k].schema["items"].(js)
	c, _ := it["required"].([]string)
	return c
}

// List reports whether k's values are a list an approval shows one line per item: an array, or an object of strings
// (lists); {sha256, len} is text, not a list.
func (k Kind) List() bool {
	t := kinds[k].schema["type"]
	return t == "array" || t == "object" && k != KindText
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
	KindSnapshot: idOf(ids.Snap),
	KindAgent:    pattern(reAgent, nil),
	KindTask:     idOf(ids.Task),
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
	KindGenerations: rows(0, 64, nil, "", col{"gen", integerIn(1, MaxSafe)}, col{"kernel", pattern(reKernel, nil)}, col{"committed", boolKind},
		col{"booted", boolKind}),
	KindPkgRows: rows(0, 50, nil, "", col{"name", pattern(rePackage, nil)}, col{"version", pattern(reDebVersion, nil)},
		col{"arch", pattern(reDebArch, nil)}, col{"suite", pattern(reSuite, nil)}),
	KindAppState: enumOf("building", "running", "stopped", "failed"),
	KindExposure: enumOf("none", "tailnet", "service"),

	KindEntries: rows(1, MaxBoundItems, entryOK, "an Inst has a version, a suite and a key, and a Remv an old version and none of them",
		col{"op", enumOf("Inst", "Remv")}, col{"package", pattern(rePackage, nil)}, col{"arch", pattern(reDebArch, nil)},
		col{"old", orEmpty(reDebVersion)}, col{"version", orEmpty(reDebVersion)}, col{"suite", orEmpty(reSuite)}, col{"key", orEmpty(reKeyFpr)}),
	KindDebs: rows(0, MaxBoundItems, debOK, "the hash is 128 hex digits for sha512, 64 for sha256", col{"file", pattern(reDebFile, nil)},
		col{"size", integerIn(1, MaxSafe)}, col{"algo", enumOf("sha512", "sha256")}, col{"hash", pattern(reDebHash, nil)}),
	KindLists: {validLists, js{"type": "object", "minProperties": 1, "maxProperties": MaxBoundKeys, "propertyNames": js{"pattern": reSuite.String()},
		"additionalProperties": js{"type": "string", "pattern": hexSHA.String()}, "description": "each archive/suite to the SHA-256 of its InRelease"}},
	KindHostPorts:  sortedList(regexp.MustCompile(`^`+hostPattern+`:[1-9][0-9]{0,4}$`), 0, 16, allHostPorts, "sorted, unique, each port 1 to 65535"),
	KindPrevDigest: pattern(regexp.MustCompile(`^([0-9a-f]{64}|absent)$`), nil),

	KindSubject: withSchema(pattern(reSubject, validSubject), js{"maxLength": MaxSubject, "description": fmt.Sprintf(
		"at most %d bytes; a branch has no '..' or '//', and no trailing '/', '.' or '.lock'", MaxSubject)}),
	KindContentID:   pattern(regexp.MustCompile(`^(snap_[0-7][0-9A-HJKMNP-TV-Z]{25}|[0-9a-f]{40}|[0-9a-f]{64})$`), nil),
	KindFact:        idOf(ids.Fact),
	KindMessage:     idOf(ids.Message),
	KindScope:       scope,
	KindCLI:         enumOf(CLIs...),
	KindBusState:    busState,
	KindUpdateState: enumOf("TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_COMPLETED", "TASK_STATE_FAILED"),
	KindFactState:   enumOf("active", "quarantined", "forgotten"),
	KindDecision:    enumOf("release", "reject"),
	KindTitle:       title,
	KindTime:        withSchema(unixMs, js{"description": "Unix time in ms"}),
	KindAsks:        integerIn(0, MaxAsks),
	KindWaitMs:      integerIn(0, MaxWaitMs),
	KindTTLDays:     integerIn(1, MaxTTLDays),
	KindParts:       partsOf(argMeta),
	KindBusMessage: object(nil, col{"parts", partsOf(argMeta)}, col{"metadata?", argMeta}, col{"role?", unread}, col{"messageId?", unread},
		col{"taskId?", unread}, col{"contextId?", unread}),
	KindArtifacts: listOf(1, MaxArtifacts, object(nil, append(artifactCols(argMeta), col{"artifactId?", unread})...), ""),

	KindBusTask: busTask,
	KindBusMessages: rows(0, MaxMessages, nil, "", col{"from", agentName}, col{"at", unixMs}, col{"taskId", idOf(ids.Task)},
		col{"message", storedMessage}),
	KindAgentRows: rows(0, MaxAgents, nil, "", col{"name", agentName}),
	KindFacts: rows(0, MaxFacts, nil, "", col{"id", idOf(ids.Fact)}, col{"scope", scope}, col{"title", title}, col{"body", textOf(0, MaxBody)},
		col{"author", agentName}, col{"createdAt", unixMs}, col{"expiresAt?", unixMs}, col{"tainted", boolKind}, col{"approved", boolKind},
		col{"bound", boolKind}),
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
