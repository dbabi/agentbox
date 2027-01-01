package approval

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

var (
	hexOf = func(c string) string { return strings.Repeat(c, 64) }
	oidA  = strings.Repeat("a", 40)
	empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // SHA-256 of no bytes: no update policy
)

const (
	task   = "task_01JF0000000000000000000000"
	trace  = "trace_01JF0000000000000000000000"
	marker = "pnd_01JF0000000000000000000001"
	nonce  = "00112233445566778899aabbccddeeff"
	sshPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop"
)

// ghBound is the bound inputs of a gh.* write's template (#737: P binds exactly its template's keys), plus kv.
func ghBound(kv ...any) map[string]any {
	m := map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": "private", "ghNodeId": "R_kgDOAbc",
		"project": "app", "marker": marker, "bodySha256": hexOf("3")}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// taskP is a task's gh.pr.create as rootd stores it: title and body as {sha256, len}, the body hash taken with the op
// marker appended.
func taskP() P {
	return P{Name: "gh.pr.create",
		Args: map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/fix", "base": "main",
			"title": Hashed{SHA256: hexOf("1"), Len: 13}, "body": Hashed{SHA256: hexOf("2"), Len: 4096}},
		Bound: ghBound("ref", "refs/heads/agent/claude/fix", "base", "main", "oid", oidA),
		Agent: "claude", Task: task, Chain: []string{"human:boxadmin", "agent:claude"}, Trace: trace,
		TaintEpochs:  map[string]int64{"task:" + task: 0, "workspace:claude#1": 3},
		FloorVersion: "0.6.0", PolicyDigest: hexOf("4"), UpdatePolicyDigest: empty,
		Quotes:    Quotes{TaskItems: 3, TaskDeny: 1, TraceItems: 8, TraceDeny: 2},
		AuditHead: Head{Segment: 2, Seq: 41, Hash: hexOf("5")}, Nonce: nonce, ExpiresAt: 1796000900000}
}

// humanP is a human-started approver.add (#347's humanP): no task or trace, the admin alone in the chain.
func humanP() P {
	return P{Name: "approver.add", Args: map[string]any{"name": "alice", "sshPub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbB alice"},
		Bound:       map[string]any{"name": "alice", "sshPub": sshPub, "fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"},
		Chain:       []string{"human:boxadmin"},
		TaintEpochs: map[string]int64{}, FloorVersion: "0.6.0", PolicyDigest: hexOf("4"), UpdatePolicyDigest: empty,
		AuditHead: Head{Segment: 1, Seq: 7, Hash: hexOf("6")}, Nonce: nonce, ExpiresAt: 1796000900000}
}

// batchP is a push+pr batch: the push's H, then the PR's.
func batchP() BatchP {
	return BatchP{Name: "ask.batch", Shape: "push+pr", Remote: "origin",
		Members: []Member{{Idx: 0, Name: "repo.push", H: hexOf("7")}, {Idx: 1, Name: "gh.pr.create", H: hexOf("8")}},
		Agent:   "claude", Task: task, Chain: []string{"human:boxadmin", "agent:claude"}, Trace: trace,
		Quotes:    Quotes{TaskItems: 2, TraceItems: 2},
		AuditHead: Head{Segment: 2, Seq: 42, Hash: hexOf("9")}, Nonce: nonce, ExpiresAt: 1796000900000}
}

// Golden H: P's key set and layout are what the laptop and the phone page hash, so a change here breaks every
// approval in flight. #737 changed no key: the BatchP is the bytes it was, the singles bind their templates' keys, and
// an os closure at the item caps hashes as pinned.
func TestGoldenH(t *testing.T) {
	tp, hp, bp, cp := taskP(), humanP(), batchP(), osP(ops.MaxBoundItems, 5)
	for _, c := range []struct {
		name      string
		canonical func() ([]byte, error)
		parse     func([]byte) error
		want, h   string
	}{
		{"task P", tp.Canonical, func(b []byte) error { _, err := ParseP(b); return err },
			`{"agent":"claude","args":{"base":"main","body":{"len":4096,"sha256":"` + hexOf("2") + `"},"head":"refs/heads/agent/claude/fix",` +
				`"remote":"origin","title":{"len":13,"sha256":"` + hexOf("1") + `"}},"auditHead":{"hash":"` + hexOf("5") + `","segment":2,"seq":41},` +
				`"bound":{"base":"main","bodySha256":"` + hexOf("3") + `","ghNodeId":"R_kgDOAbc","marker":"` + marker + `","oid":"` + oidA + `",` +
				`"project":"app","ref":"refs/heads/agent/claude/fix","remote":"origin","remoteUrl":"https://github.com/acme/app","visibility":"private"},` +
				`"chain":["human:boxadmin","agent:claude"],"expiresAt":1796000900000,` +
				`"floorVersion":"0.6.0","name":"gh.pr.create","nonce":"` + nonce + `","policyDigest":"` + hexOf("4") + `",` +
				`"quotes":{"taskDeny":1,"taskItems":3,"traceDeny":2,"traceItems":8},"taintEpochs":{"task:` + task + `":0,"workspace:claude#1":3},` +
				`"task":"` + task + `","trace":"` + trace + `","updatePolicyDigest":"` + empty + `"}`,
			"600dde46c62bbbe7d1674a255f1005517cf62bef02be5a0f8f2c77e9c3cbf8e4"},
		{"human-started P", hp.Canonical, func(b []byte) error { _, err := ParseP(b); return err },
			`{"agent":"","args":{"name":"alice","sshPub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbB alice"},"auditHead":{"hash":"` + hexOf("6") +
				`","segment":1,"seq":7},"bound":{"fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","name":"alice","sshPub":"` + sshPub + `"},` +
				`"chain":["human:boxadmin"],` +
				`"expiresAt":1796000900000,"floorVersion":"0.6.0","name":"approver.add","nonce":"` + nonce + `","policyDigest":"` + hexOf("4") + `",` +
				`"quotes":{"taskDeny":0,"taskItems":0,"traceDeny":0,"traceItems":0},"taintEpochs":{},"task":"","trace":"","updatePolicyDigest":"` + empty + `"}`,
			"c2459b407c4e1874ee1bca9ef5a350f373202c445a2041adca71656155b3d5ae"},
		{"BatchP", bp.Canonical, func(b []byte) error { _, err := ParseBatchP(b); return err },
			`{"agent":"claude","auditHead":{"hash":"` + hexOf("9") + `","segment":2,"seq":42},"chain":["human:boxadmin","agent:claude"],` +
				`"expiresAt":1796000900000,"members":[{"h":"` + hexOf("7") + `","idx":0,"name":"repo.push"},{"h":"` + hexOf("8") + `","idx":1,` +
				`"name":"gh.pr.create"}],"name":"ask.batch","nonce":"` + nonce + `","quotes":{"taskDeny":0,"taskItems":2,"traceDeny":0,"traceItems":2},` +
				`"remote":"origin","shape":"push+pr","task":"` + task + `","trace":"` + trace + `"}`,
			"c6ad111e8010c2fbc989ae2ec522f189ba4d68fa745398778c0406881b0a4d80"},
		// 1024 entries and .debs and 16 lists: too long to spell here, so only its H and length
		{"os closure at the caps", cp.Canonical, func(b []byte) error { _, err := ParseP(b); return err }, "",
			"63856ef553726f3848097016041e593d852fedf84dba71b427989876df2c8906"},
	} {
		got, err := c.canonical()
		if err != nil || c.want != "" && string(got) != c.want || c.want == "" && len(got) != 375186 {
			t.Errorf("%s: %.300s (%d bytes), %v\nwant %s", c.name, got, len(got), err, c.want)
			continue
		}
		if h := HashHex(got); h != c.h {
			t.Errorf("%s: H %s, want %s", c.name, h, c.h)
		}
		if err := c.parse(got); err != nil {
			t.Errorf("%s: its own bytes don't parse: %v", c.name, err)
		}
	}
}

// tree is v as JSON decoded with numbers as written, for a test to edit.
func tree(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// at walks path ("/a/0/b") in m to the container that holds its last token.
func at(t *testing.T, m map[string]any, path string) (any, string) {
	t.Helper()
	toks := strings.Split(path, "/")[1:]
	var c any = m
	for _, k := range toks[:len(toks)-1] {
		switch x := c.(type) {
		case map[string]any:
			c = x[k]
		case []any:
			i, _ := strconv.Atoi(k)
			c = x[i]
		}
	}
	return c, toks[len(toks)-1]
}

func set(t *testing.T, m map[string]any, path string, v any) {
	t.Helper()
	switch c, k := at(t, m, path); x := c.(type) {
	case map[string]any:
		x[k] = v
	case []any:
		i, _ := strconv.Atoi(k)
		x[i] = v
	default:
		t.Fatalf("%s: no container", path)
	}
}

func del(t *testing.T, m map[string]any, path string) {
	t.Helper()
	c, k := at(t, m, path)
	delete(c.(map[string]any), k)
}

func enc(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// memberP is a push+reply batch's second member: a gh.pr.comment, with an integer arg.
func memberP() P {
	p := taskP()
	p.Name, p.Args = "gh.pr.comment", map[string]any{"remote": "origin", "number": json.Number("7"), "body": Hashed{SHA256: hexOf("2"), Len: 9}}
	p.Bound = ghBound("number", int64(7))
	p.Batch = &Batch{ID: marker, Idx: 1, N: 2}
	return p
}

// refused fails unless ParseP refuses b with an error that names want and holds no "sk-" marker.
func refused(t *testing.T, what string, b []byte, want string, parse func([]byte) error) {
	t.Helper()
	err := parse(b)
	switch {
	case err == nil:
		t.Errorf("%s: parsed: %s", what, b)
	case !strings.Contains(err.Error(), want):
		t.Errorf("%s: %v, want it to name %s", what, err, want)
	case strings.Contains(err.Error(), "sk-"):
		t.Errorf("%s: the error quotes a value: %v", what, err)
	}
}

func parseP1(b []byte) error { _, err := ParseP(b); return err }
func parseB1(b []byte) error { _, err := ParseBatchP(b); return err }

// Each of ParseP's refusals: a number that is no integer from 0 to 2^53-1 at each place one sits, a lone surrogate,
// invalid UTF-8, an unknown, missing or repeated key at each depth, and each grammar.
func TestParsePRefusals(t *testing.T) {
	base := memberP()
	if _, err := base.Canonical(); err != nil {
		t.Fatalf("the base P: %v", err)
	}
	ep := "/taintEpochs/task:" + task
	for _, lit := range []string{"1.0", "1e2", "-0", "-1", "9007199254740992", "1e400", "1E2", "0.5", "-9007199254740991", "10e-1"} {
		for _, path := range []string{"/expiresAt", "/quotes/taskItems", "/auditHead/seq", "/auditHead/segment", ep, "/args/number", "/bound/number",
			"/args/body/len", "/batch/idx", "/batch/n"} {
			m := tree(t, base)
			set(t, m, path, json.Number(lit))
			want := path
			if lit == "1e400" {
				want = "jcs" // refused before any key is read
			} else if path == ep {
				want = "/taintEpochs/~x"
			}
			refused(t, lit+" at "+path, enc(t, m), want, parseP1)
		}
	}
	for _, path := range []string{"/expiresAt", "/quotes/taskItems", "/args/number", "/bound/number", "/args/body/len"} {
		m := tree(t, base)
		set(t, m, path, json.Number("9007199254740991"))
		if err := parseP1(enc(t, m)); err != nil {
			t.Errorf("2^53-1 at %s: %v", path, err)
		}
	}
	// a lone surrogate or invalid UTF-8 in an arg string, a bound string and a chain member
	for _, path := range []string{"/args/remote", "/bound/ghNodeId", "/chain/0"} {
		for _, bad := range []string{`\ud800`, `\udfff`, `sk-\ude00\ud83d`, "\xff", "\xed\xa0\x80"} {
			m := tree(t, base)
			set(t, m, path, "PLACEHOLDER")
			raw := bytes.Replace(enc(t, m), []byte("PLACEHOLDER"), []byte(bad), 1)
			refused(t, bad+" at "+path, raw, "jcs", parseP1)
		}
	}
	// an unknown key at each depth
	for _, path := range []string{"", "/args", "/args/body", "/quotes", "/auditHead", "/batch"} {
		m := tree(t, base)
		set(t, m, path+"/sk-x", json.Number("1"))
		refused(t, "an unknown key at "+path, enc(t, m), path+"/~x", parseP1)
		m = tree(t, base)
		set(t, m, path+"/extra", "v")
		refused(t, "the key extra at "+path, enc(t, m), path+"/extra", parseP1)
	}
	// a missing key at each depth: every key of P but batch, a required arg, and each nested key
	for _, path := range []string{"/name", "/args", "/bound", "/agent", "/task", "/chain", "/trace", "/taintEpochs", "/floorVersion", "/policyDigest",
		"/updatePolicyDigest", "/quotes", "/auditHead", "/nonce", "/expiresAt", "/args/remote", "/args/number", "/args/body", "/args/body/len",
		"/bound/marker", "/quotes/traceDeny", "/auditHead/hash", "/batch/id", "/batch/idx", "/batch/n"} {
		m := tree(t, base)
		del(t, m, path)
		refused(t, "no "+path, enc(t, m), path, parseP1)
	}
	m := tree(t, base)
	del(t, m, "/batch")
	if err := parseP1(enc(t, m)); err != nil {
		t.Errorf("a single, with no batch: %v", err)
	}
	// a repeated key at each depth, as JSON text: encoding/json would keep the second
	good, _ := base.Canonical()
	for _, kv := range []string{`"name":"gh.pr.comment"`, `"remote":"origin"`, `"len":9`, `"ghNodeId":"R_kgDOAbc"`, `"taskItems":3`, `"seq":41`, `"idx":1`,
		`"workspace:claude#1":3`} {
		if !bytes.Contains(good, []byte(kv)) {
			t.Fatalf("%s is not in %s", kv, good)
		}
		refused(t, "a repeated "+kv, bytes.Replace(good, []byte(kv), []byte(kv+","+kv), 1), "jcs", parseP1)
	}
	// the grammars
	long := make([]any, 7)
	for i := range long {
		long[i] = "agent:claude"
	}
	for _, c := range []struct {
		path string
		v    any
		want string
	}{
		{"/name", "no.such.op", "/name"}, {"/name", "ask.batch", "/name"}, {"/name", 7, "/name"},
		{"/chain", []any{}, "/chain"}, {"/chain", long, "/chain"}, {"/chain", "human:boxadmin", "/chain"},
		{"/chain", []any{"agent:claude", "human:boxadmin"}, "/chain/1"}, {"/chain", []any{"human:Box Admin", "agent:claude"}, "/chain/0"},
		{"/chain", []any{"root:x", "agent:claude"}, "/chain/0"}, {"/chain", []any{"human:boxadmin", "agent:other"}, "/chain"},
		{"/chain", []any{"human:boxadmin", "agent:Claude"}, "/chain/1"}, {"/chain", []any{"human:boxadmin", 7}, "/chain/1"},
		{"/nonce", strings.Repeat("a", 31), "/nonce"}, {"/nonce", strings.Repeat("a", 33), "/nonce"}, {"/nonce", strings.ToUpper(nonce), "/nonce"},
		{"/policyDigest", hexOf("A"), "/policyDigest"}, {"/policyDigest", strings.Repeat("a", 63), "/policyDigest"},
		{"/updatePolicyDigest", "", "/updatePolicyDigest"}, {"/auditHead/hash", hexOf("g"), "/auditHead/hash"},
		{"/auditHead/segment", json.Number("0"), "/auditHead/segment"}, {"/auditHead/seq", json.Number("0"), "/auditHead/seq"},
		{"/batch/n", json.Number("1"), "/batch/n"}, {"/batch/n", json.Number("5"), "/batch/n"}, {"/batch/idx", json.Number("2"), "/batch/idx"},
		{"/batch/id", "task_01JF0000000000000000000000", "/batch/id"}, {"/batch/id", "pnd_x", "/batch/id"},
		{"/agent", "Claude", "/agent"}, {"/agent", "", "/chain"}, {"/task", "T42", "/task"}, {"/trace", "x", "/trace"}, {"/trace", "", "/trace"},
		{"/floorVersion", "", "/floorVersion"}, {"/floorVersion", "0.6 0", "/floorVersion"}, {"/expiresAt", "1796000900000", "/expiresAt"},
		{"/taintEpochs", map[string]any{"task": json.Number("1")}, "/taintEpochs/task"}, {"/taintEpochs", []any{}, "/taintEpochs"},
		// args: the registry's fields, each of its type; a hash-class one as {sha256, len}
		{"/args/number", "7", "/args/number"}, {"/args/remote", json.Number("7"), "/args/remote"}, {"/args/body", "sk-plaintext", "/args/body"},
		{"/args/body", map[string]any{"sha256": hexOf("2"), "len": json.Number("9"), "text": "sk-x"}, "/args/body/text"},
		{"/args/remote", strings.Repeat("r", 1025), "/args/remote"},
		// bound is the template's keys, each of its kind (#737)
		{"/bound/x", map[string]any{"a": "b"}, "/bound/x"}, {"/bound/x", []any{"a"}, "/bound/x"}, {"/bound/x", nil, "/bound/x"},
		{"/bound/x", strings.Repeat("b", 1025), "/bound"}, {"/bound", []any{}, "/bound"}, {"/args", []any{}, "/args"},
		{"/bound/number", "7", "/bound/number"}, {"/bound/visibility", "", "/bound/visibility"}, {"/bound/marker", nil, "/bound/marker"},
		{"/bound/bodySha256", map[string]any{"sha256": hexOf("3"), "len": json.Number("9")}, "/bound/bodySha256"},
		{"/bound/remoteUrl", strings.Repeat("u", 1025), "/bound"},
	} {
		m := tree(t, base)
		set(t, m, c.path, c.v)
		refused(t, c.path, enc(t, m), c.want, parseP1)
	}
	// who asked: a human-started P has no task or trace and the human alone as its chain; a task's ends with its agent
	h := tree(t, humanP())
	if err := parseP1(enc(t, h)); err != nil {
		t.Fatalf("the human-started P: %v", err)
	}
	set(t, h, "/agent", "claude") // the agent a human-started op is for
	if err := parseP1(enc(t, h)); err != nil {
		t.Errorf("a human-started P naming its agent: %v", err)
	}
	for _, c := range []struct {
		path string
		v    any
	}{{"/trace", trace}, {"/chain", []any{"human:boxadmin", "agent:claude"}}, {"/chain", []any{"agent:claude"}}, {"/task", task}} {
		h := tree(t, humanP())
		set(t, h, c.path, c.v)
		refused(t, "human-started with "+c.path, enc(t, h), "/", parseP1)
	}
	// #737 at the caps: an os closure of 1024 entries and .debs passes, as does a P of exactly 512 KiB; past them, and
	// with a nested array, an object of objects or a null, it is refused
	capped := tree(t, osP(ops.MaxBoundItems, 5))
	if err := parseP1(enc(t, capped)); err != nil {
		t.Fatalf("an os closure at the caps: %v", err)
	}
	if err := parseP1(sized(t, MaxP)); err != nil {
		t.Errorf("a P of 512 KiB: %v", err)
	}
	refused(t, "a 513 KiB P", sized(t, MaxP+1024), "/: over 512 KiB", parseP1)
	for _, c := range []struct {
		path string
		v    any
		want string
	}{
		{"/bound/entries/0/old", []any{"1.0-1"}, "/bound/entries/0/old"},
		{"/bound/entries/0", []any{"Inst"}, "/bound/entries/0"},
		{"/bound/lists/ubuntu~1resolute-00", map[string]any{"sha256": hexOf("1")}, "/bound/lists/~x"},
		{"/bound/entries/0/old", nil, "/bound/entries/0/old"},
		{"/bound/entries/0/sk-epoch", "1", "/bound/entries"},
		{"/bound/snapshot", nil, "/bound/snapshot"},
		{"/bound/debs/0/size", json.Number("0"), "/bound/debs"},
		{"/bound/debs/0/hash", hexOf("e"), "/bound/debs"}, // sha512's hash is 128 hex digits
		{"/args/packages/0", nil, "/args/packages/0"},     // P holds no null, in an arg either
	} {
		m := tree(t, osP(ops.MaxBoundItems, 5))
		if strings.Contains(c.path, "~1") { // a JSON pointer's / in a key
			m["bound"].(map[string]any)["lists"].(map[string]any)["ubuntu/resolute-00"] = c.v
		} else {
			set(t, m, c.path, c.v)
		}
		refused(t, c.path, enc(t, m), c.want, parseP1)
	}
	m = tree(t, osP(ops.MaxBoundItems, 5))
	b := m["bound"].(map[string]any)
	b["entries"] = append(b["entries"].([]any), osEntry(ops.MaxBoundItems, 5))
	refused(t, "1025 entries", enc(t, m), "/bound/entries", parseP1)
	m = tree(t, osP(ops.MaxBoundItems, 5))
	m["bound"].(map[string]any)["lists"].(map[string]any)["ubuntu/resolute-16"] = hexOf("1")
	refused(t, "17 lists", enc(t, m), "/bound/lists", parseP1)
	// args the registry declares but P never holds: a drop-class secret, and members
	for _, c := range []struct{ name, args, want string }{
		{"secret.set", `{"name":"n","value":"sk-v"}`, "/args/value"},
		{"ask.quote", `{"ops":[]}`, "/args/ops"},
	} {
		m := tree(t, humanP())
		var a map[string]any
		json.Unmarshal([]byte(c.args), &a)
		set(t, m, "/name", c.name)
		set(t, m, "/args", a)
		refused(t, c.name, enc(t, m), c.want, parseP1)
	}
}

func TestBatchPRefusals(t *testing.T) {
	base := batchP()
	for _, c := range []struct {
		path string
		v    any
		want string
	}{
		{"/name", "repo.push", "/name"}, {"/shape", "push+merge", "/shape"}, {"/remote", "Origin", "/remote"}, {"/remote", "", "/remote"},
		{"/members", []any{map[string]any{"idx": json.Number("0"), "name": "repo.push", "h": hexOf("7")}}, "/members"},
		{"/members/1/idx", json.Number("0"), "/members/1/idx"}, {"/members/0/idx", json.Number("1"), "/members/0/idx"},
		{"/members/1/name", "gh.pr.comment", "/members/1/name"}, {"/members/1/name", "net.allow_domain", "/members/1/name"},
		{"/members/0/h", strings.ToUpper(hexOf("a")), "/members/0/h"}, {"/members/0/idx", json.Number("-0"), "/members/0/idx"},
		{"/quotes/traceItems", json.Number("1.0"), "/quotes/traceItems"}, {"/expiresAt", json.Number("1e2"), "/expiresAt"},
		{"/auditHead/seq", json.Number("0"), "/auditHead/seq"}, {"/nonce", "", "/nonce"},
		{"/sk-x", true, "/~x"}, {"/members/0/sk-x", true, "/members/0/~x"}, {"/quotes/sk-x", true, "/quotes/~x"}, {"/auditHead/sk-x", true, "/auditHead/~x"},
		{"/taintEpochs", map[string]any{}, "/taintEpochs"}, {"/bound", map[string]any{}, "/bound"},
	} {
		m := tree(t, base)
		set(t, m, c.path, c.v)
		refused(t, c.path, enc(t, m), c.want, parseB1)
	}
	// a batch is a task's: never human-started
	m := tree(t, base)
	set(t, m, "/task", "")
	set(t, m, "/trace", "")
	set(t, m, "/agent", "")
	set(t, m, "/chain", []any{"human:boxadmin"})
	refused(t, "a human-started batch", enc(t, m), "/task", parseB1)
	five := make([]any, 5)
	for i := range five {
		five[i] = map[string]any{"idx": json.Number(strconv.Itoa(i)), "name": "gh.pr.comment", "h": hexOf("7")}
	}
	m = tree(t, base)
	set(t, m, "/shape", "push+reply")
	set(t, m, "/members", five)
	refused(t, "five members", enc(t, m), "/members", parseB1)
	for _, path := range []string{"/name", "/shape", "/remote", "/members", "/agent", "/task", "/chain", "/trace", "/quotes", "/auditHead", "/nonce",
		"/expiresAt", "/members/1/h", "/quotes/taskDeny"} {
		m := tree(t, base)
		del(t, m, path)
		refused(t, "no "+path, enc(t, m), path, parseB1)
	}
	// push+reply: the push, then 1 to 3 replies
	m = tree(t, base)
	set(t, m, "/shape", "push+reply")
	set(t, m, "/members/1/name", "gh.pr.comment")
	set(t, m, "/members", append(m["members"].([]any), map[string]any{"idx": json.Number("2"), "name": "gh.pr.comment", "h": hexOf("9")}))
	if err := parseB1(enc(t, m)); err != nil {
		t.Errorf("a push+reply with two replies: %v", err)
	}
}

// Canonical(ParseP(b)) is JCS(b) for any spelling of P: indented, escaped, keys in any order; #737, an os closure at
// the caps and a new app's deploy too. The shared vectors' p-push is one, so the set the page's encoder must match holds
// a real P.
func TestRoundTrip(t *testing.T) {
	shared, err := os.ReadFile("../jcs/testdata/shared/p-push.json")
	if err != nil {
		t.Fatal(err)
	}
	ins := [][]byte{shared}
	deploy := taskP()
	deploy.Name, deploy.Args, deploy.Bound = "app.deploy", map[string]any{"app": "web", "context": "apps/web"}, deployBound()
	for _, v := range []any{taskP(), humanP(), memberP(), osP(ops.MaxBoundItems, 5), deploy} {
		b, _ := json.MarshalIndent(v, " ", "\t")
		ins = append(ins, b, bytes.ReplaceAll(b, []byte("/"), []byte(`\/`)), bytes.ReplaceAll(b, []byte(`"claude"`), []byte(`"\u0063lau\u0064e"`)))
	}
	for _, b := range ins {
		p, err := ParseP(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		got, err := p.Canonical()
		want, jerr := jcs.Canonical(b)
		if err != nil || jerr != nil || !bytes.Equal(got, want) {
			t.Errorf("%s:\n%s, %v\nwant %s, %v", b, got, err, want, jerr)
		}
	}
	bp := batchP()
	b, _ := json.MarshalIndent(bp, "", "  ")
	p, err := ParseBatchP(b)
	want, _ := jcs.Canonical(b)
	if got, cerr := p.Canonical(); err != nil || cerr != nil || !bytes.Equal(got, want) {
		t.Errorf("BatchP: %s, %v %v", got, err, cerr)
	}
}

// (*P).Canonical refuses what ParseP would, and what json.Marshal would hide: a string that is not UTF-8 (Marshal
// writes U+FFFD), or a value of a kind P never holds.
func TestCanonicalRefusals(t *testing.T) {
	for name, edit := range map[string]func(p *P){
		"invalid UTF-8 in an arg":     func(p *P) { p.Args["remote"] = "sk-\xff" },
		"invalid UTF-8 in bound":      func(p *P) { p.Bound["ghNodeId"] = "sk-\xc0\xaf" },
		"invalid UTF-8 in an arg key": func(p *P) { p.Args["sk-\xff"] = "x" },
		"invalid UTF-8 in a subject":  func(p *P) { p.TaintEpochs["fact:sk-\xff"] = 1 },
		"a float":                     func(p *P) { p.Args["number"] = 7.0 },
		"a pointer":                   func(p *P) { p.Args["body"] = &Hashed{SHA256: hexOf("2"), Len: 9} },
		"a negative integer":          func(p *P) { p.Bound["number"] = int64(-1) },
		"2^53":                        func(p *P) { p.Bound["number"] = int64(1 << 53) },
		"no args":                     func(p *P) { p.Args = nil },
		"no epochs":                   func(p *P) { p.TaintEpochs = nil },
		"no chain":                    func(p *P) { p.Chain = nil },
		"a nested bound":              func(p *P) { p.Bound["x"] = map[string]any{"sk-y": "z"} },
		"a hashed bound without len":  func(p *P) { p.Bound["body"] = map[string]any{"sha256": hexOf("3")} },
		"an unknown arg":              func(p *P) { p.Args["sk-x"] = "y" },
		"a missing arg":               func(p *P) { delete(p.Args, "remote") },
		"batch n 5":                   func(p *P) { p.Batch.N = 5 },
		"a negative expiry":           func(p *P) { p.ExpiresAt = -1 },
	} {
		p := memberP()
		edit(&p)
		if b, err := p.Canonical(); err == nil {
			t.Errorf("%s: %s", name, b)
		} else if strings.Contains(err.Error(), "sk-") {
			t.Errorf("%s: the error quotes a value: %v", name, err)
		}
	}
	// a builder's Hashed map and int64 integers are what ParseP's Hashed and json.Number give
	p, q := memberP(), memberP()
	q.Args["body"], q.Args["number"] = map[string]any{"sha256": hexOf("2"), "len": 9}, int64(7)
	a, err := p.Canonical()
	b, qerr := q.Canonical()
	if err != nil || qerr != nil || !bytes.Equal(a, b) {
		t.Fatalf("%s, %v\n%s, %v", a, err, b, qerr)
	}
	bp := batchP()
	bp.Members[1].Name = "gh.pr.comment"
	if b, err := bp.Canonical(); err == nil {
		t.Errorf("a push+pr with a reply: %s", b)
	}
}

// matchKey is §5.4 step 5's: the key covers the op, the structural args and the bound inputs, in any map order.
func TestMatchKey(t *testing.T) {
	structural := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/fix", "base": "main"}
	bound := map[string]any{"ghNodeId": "R_kgDOAbc", "headOid": oidA, "body": Hashed{SHA256: hexOf("3"), Len: 4096}, "number": json.Number("7")}
	k, err := MatchKey("gh.pr.create", structural, bound)
	want := HashHex([]byte(`{"args":{"base":"main","head":"refs/heads/agent/claude/fix","remote":"origin"},"bound":{"body":{"len":4096,"sha256":"` +
		hexOf("3") + `"},"ghNodeId":"R_kgDOAbc","headOid":"` + oidA + `","number":7},"op":"gh.pr.create"}`))
	if err != nil || k != want {
		t.Fatalf("%s, %v, want %s", k, err, want)
	}
	for name, kk := range map[string]func() (string, error){
		"another op": func() (string, error) { return MatchKey("gh.pr.comment", structural, bound) },
		"another base": func() (string, error) {
			return MatchKey("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/fix", "base": "dev"}, bound)
		},
		"another body": func() (string, error) {
			return MatchKey("gh.pr.create", structural, map[string]any{"ghNodeId": "R_kgDOAbc", "headOid": oidA,
				"body": Hashed{SHA256: hexOf("4"), Len: 4096}, "number": json.Number("7")})
		},
	} {
		if other, err := kk(); err != nil || other == k {
			t.Errorf("%s: the same key, or %v", name, err)
		}
	}
	if _, err := MatchKey("gh.pr.create", map[string]any{"base": "\xff"}, bound); err == nil {
		t.Error("a key over invalid UTF-8")
	}
	if _, err := MatchKey("gh.pr.create", structural, map[string]any{"n": json.Number("1e400")}); err == nil {
		t.Error("a key over an overflowing number")
	}
}

// What the laptop and the phone sign over H (§5.4): the 64 hex digits with no newline, under one namespace for a
// single op and another for a batch; WebAuthn's challenge is H's 32 bytes.
func TestSignedBytes(t *testing.T) {
	c, _ := func() ([]byte, error) { p := taskP(); return p.Canonical() }()
	h := HashHex(c)
	msg, err := Message(h)
	if err != nil || string(msg) != h || len(msg) != 64 || bytes.ContainsAny(msg, "\r\n") {
		t.Fatalf("Message(%s) = %q, %v", h, msg, err)
	}
	ch, err := Challenge(h)
	if raw, _ := hex.DecodeString(h); err != nil || len(ch) != 32 || !bytes.Equal(ch, raw) {
		t.Fatalf("Challenge(%s) = %x, %v", h, ch, err)
	}
	for _, bad := range []string{"", strings.ToUpper(h), h[:63], h + "0", h + "\n", " " + h[1:], strings.Repeat("g", 64)} {
		if _, err := Message(bad); err == nil || ValidH(bad) {
			t.Errorf("Message(%q) passed", bad)
		}
		if _, err := Challenge(bad); err == nil {
			t.Errorf("Challenge(%q) passed", bad)
		}
	}
	if Namespace != "agentbox-approve-v1" || BatchNamespace != "agentbox-approve-batch-v1" {
		t.Fatalf("namespaces %q, %q", Namespace, BatchNamespace)
	}
}

// osEntry is an os closure's action for package pkg, its version padded to pad characters.
func osEntry(i, pad int) map[string]any {
	v := "1.0-2" + strings.Repeat("~", max(pad-5, 0))
	return map[string]any{"op": "Inst", "package": fmt.Sprintf("p%04d", i), "arch": "arm64", "old": "1.0-1", "version": v,
		"suite": "ubuntu/resolute-security", "key": strings.Repeat("0F", 20)}
}

// osP is a task's os.pkg.install of n packages at the caps' shape (#737): n entries and n .debs, sixteen signed lists,
// each version pad characters long.
func osP(n, pad int) P {
	var entries, debs []any
	for i := range n {
		entries = append(entries, osEntry(i, pad))
		debs = append(debs, map[string]any{"file": fmt.Sprintf("p%04d_1.0-2_arm64.deb", i), "size": json.Number("226010"), "algo": "sha512",
			"hash": strings.Repeat("e", 128)})
	}
	lists := map[string]any{}
	for i := range ops.MaxBoundKeys {
		lists[fmt.Sprintf("ubuntu/resolute-%02d", i)] = hexOf("1")
	}
	p := taskP()
	p.Name, p.Args = "os.pkg.install", map[string]any{"packages": []any{"p0000"}}
	p.Bound = map[string]any{"closureHash": hexOf("c"), "entries": entries, "debs": debs, "baseGen": json.Number("3"), "baseDpkg": hexOf("d"),
		"endStateDigest": hexOf("e"), "lists": lists, "snapshot": "20261216T030000Z"}
	return p
}

// sized is osP padded, by its versions, to exactly n canonical bytes.
func sized(t *testing.T, n int) []byte {
	t.Helper()
	p := osP(ops.MaxBoundItems, 5)
	c, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	c, _ = jcs.Canonical(c)
	add := n - len(c) // each version character is one byte of P
	for i, e := range p.Bound["entries"].([]any) {
		k := min(add, 250)
		e.(map[string]any)["version"] = osEntry(i, 5+k)["version"]
		add -= k
	}
	if add != 0 {
		t.Fatalf("osP can't reach %d bytes", n)
	}
	b, _ := json.Marshal(p)
	c, _ = jcs.Canonical(b)
	if len(c) != n {
		t.Fatalf("sized: %d bytes, want %d", len(c), n)
	}
	return c
}

// deployBound is an app.deploy's bound inputs, a new app's (appId 0 beside new true: no null), plus kv.
func deployBound(kv ...any) map[string]any {
	m := map[string]any{"app": "web", "appId": json.Number("0"), "new": true, "casDigest": hexOf("c"), "baseDigest": hexOf("4"),
		"manifestHash": hexOf("5"), "containerfileDigest": hexOf("6"), "port": json.Number("8000"), "exposure": "tailnet",
		"egressAdded": []any{"api.example.com:443"}, "egressRemoved": []any{}, "secretsFound": json.Number("0"), "serviceReused": "",
		"containerfile": map[string]any{"sha256": hexOf("7"), "len": json.Number("42")}, "diff": map[string]any{"sha256": hexOf("8"), "len": json.Number("9")}}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// CheckBound and CheckBatch are P's rules for auditd's INTENT and RESULT. #737: CheckBound takes each op's own bound
// schema, at its caps: a raw Containerfile or diff, an unknown key inside an entry, a nested array, an object of
// objects, a null and 1025 items are each refused.
func TestCheckBoundAndBatch(t *testing.T) {
	tree := func(v any) any {
		b, _ := json.Marshal(v)
		x, err := ops.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	ok := ghBound("number", json.Number("7"))
	if err := CheckBound("gh.pr.comment", tree(ok)); err != nil {
		t.Fatal(err)
	}
	capped := osP(ops.MaxBoundItems, 5).Bound
	for op, v := range map[string]any{"os.pkg.install": capped, "app.deploy": deployBound(), "repo.create": map[string]any{"agent": "claude", "project": "x"},
		"procedural.set": map[string]any{}} { // no template: nothing bound
		if err := CheckBound(op, tree(v)); err != nil {
			t.Errorf("%s at its caps: %v", op, err)
		}
	}
	entry := func(edit func(m map[string]any)) any {
		m := maps.Clone(capped)
		e := slices.Clone(m["entries"].([]any))
		x := maps.Clone(e[0].(map[string]any))
		edit(x)
		e[0], m["entries"] = x, e
		return m
	}
	over := maps.Clone(capped)
	over["entries"] = append(slices.Clone(capped["entries"].([]any)), osEntry(ops.MaxBoundItems, 5))
	for _, c := range []struct {
		name, op string
		v        any
		want     string
	}{
		{"another op's bound", "gh.pr.create", ok, "/bound/number"},
		{"a missing key", "gh.pr.comment", func() any { m := maps.Clone(ok); delete(m, "marker"); return m }(), "/bound/marker"},
		{"an unknown key", "gh.pr.comment", ghBound("number", json.Number("7"), "private", true), "/bound/private"},
		{"a raw Containerfile", "app.deploy", deployBound("containerfile", "FROM scratch"), "/bound/containerfile"},
		{"a raw diff", "app.deploy", deployBound("diff", "add web/index.html"), "/bound/diff"},
		{"an unknown key inside an entry", "os.pkg.install", entry(func(m map[string]any) { m["epoch"] = "1" }), "/bound/entries"},
		{"an entry missing a key", "os.pkg.install", entry(func(m map[string]any) { delete(m, "key") }), "/bound/entries"},
		{"a nested array", "os.pkg.install", entry(func(m map[string]any) { m["old"] = []any{"1.0-1"} }), "/bound/entries/0/old"},
		{"an object of objects", "os.pkg.install", func() any {
			m := maps.Clone(capped)
			m["lists"] = map[string]any{"ubuntu/resolute": map[string]any{"sha256": hexOf("1")}}
			return m
		}(), "/bound/lists/~x"},
		{"a null", "app.deploy", deployBound("serviceReused", nil), "/bound/serviceReused"},
		{"a null new app id", "app.deploy", deployBound("appId", nil), "/bound/appId"},
		{"a null in an entry", "os.pkg.install", entry(func(m map[string]any) { m["old"] = nil }), "/bound/entries/0/old"},
		{"1025 entries", "os.pkg.install", over, "/bound/entries"},
		{"17 lists", "os.pkg.install", func() any {
			m := maps.Clone(capped)
			l := maps.Clone(m["lists"].(map[string]any))
			l["ubuntu/resolute-16"] = hexOf("1")
			m["lists"] = l
			return m
		}(), "/bound/lists"},
		{"an Inst with no key", "os.pkg.install", entry(func(m map[string]any) { m["key"] = "" }), "/bound/entries"},
		{"a negative count", "app.deploy", deployBound("secretsFound", json.Number("-1")), "/bound/secretsFound"},
		{"not an object", "gh.pr.comment", []any{}, "/bound"},
		{"no such op", "no.such.op", ok, "/name"},
	} {
		if err := CheckBound(c.op, tree(c.v)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal at %s", c.name, err, c.want)
		}
	}
	if err := CheckBatch(map[string]any{"id": marker, "idx": json.Number("1"), "n": json.Number("2")}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{nil, map[string]any{"id": marker, "idx": json.Number("2"), "n": json.Number("2")},
		map[string]any{"id": marker, "idx": json.Number("0"), "n": json.Number("5")}, map[string]any{"id": "x", "idx": json.Number("0"), "n": json.Number("2")},
		map[string]any{"id": marker, "idx": json.Number("0"), "n": json.Number("2"), "h": hexOf("1")}} {
		if err := CheckBatch(bad); err == nil {
			t.Errorf("CheckBatch(%v) passed", bad)
		}
	}
}

// m8Ps are milestone 8's approvals (#949): a clear of a workspace and one of a branch, a release, a purge, and a merge
// that taints main. The last is an export of the box (#117).
func m8Ps() []any {
	n := func(i int) json.Number { return json.Number(strconv.Itoa(i)) }
	human := func(name string, args, bound map[string]any) P {
		p := humanP()
		p.Name, p.Args, p.Bound = name, args, bound
		return p
	}
	clearing := func(subject, contentID, base, treeDigest, controlDigest, report string, highRisk, mismatch int) P {
		p := human("taint.clear", map[string]any{"subject": subject, "contentId": contentID}, map[string]any{"epoch": n(7), "base": base,
			"treeDigest": treeDigest, "controlPaths": n(1), "controlDigest": controlDigest, "added": n(40), "changed": n(3), "deleted": n(0),
			"notShown": n(1), "gitMoves": n(2), "commits": n(4), "report": report, "highRisk": n(highRisk), "mismatch": n(mismatch),
			"diff": Hashed{SHA256: hexOf("1"), Len: 85}})
		p.Agent, p.TaintEpochs = "claude", map[string]int64{subject: 7}
		return p
	}
	merge := taskP()
	merge.Name, merge.Args = "repo.merge", map[string]any{"p": "app", "srcOid": oidA, "dstOid": strings.Repeat("0", 40)}
	merge.Bound = map[string]any{"project": "app", "srcOid": oidA, "dstOid": "", "taintsMain": true}
	imported := human("repo.import", map[string]any{"agent": "claude", "repo": "app", "oid": oidA},
		map[string]any{"project": "app", "branch": "refs/heads/main", "oid": oidA, "dstOid": "", "commits": n(3), "files": n(12)})
	imported.Agent = "claude"
	return []any{
		clearing("workspace:claude#2", "snap_01JF0000000000000000000000", "snap_01JF0000000000000000000001", hexOf("7"), hexOf("8"), hexOf("9"), 51, 1),
		clearing("ref:claude/app:refs/heads/fix", oidA, "", "", "", "", 0, 0),
		human("memory.review", map[string]any{"factId": "fact_01JF0000000000000000000000", "decision": "release", "bodyHash": hexOf("2")},
			map[string]any{"scope": "agent/claude", "author": "claude", "tainted": true, "wsBound": false, "title": Hashed{SHA256: hexOf("3"), Len: 15},
				"body": Hashed{SHA256: hexOf("2"), Len: 33}}),
		human("memory.purge", map[string]any{"factId": "fact_01JF0000000000000000000000"},
			map[string]any{"bodyHash": hexOf("2"), "scope": "project/app", "state": "quarantined"}),
		merge,
		human("box.export", map[string]any{"recoveryPub": hexOf("4")},
			map[string]any{"recoveryPub": hexOf("4"), "manifest": hexOf("5"), "agents": n(2), "bytes": json.Number("5368709120")}),
		imported,
	}
}

// goodSeeds are FuzzParseP's seeds that parse; #737's are an os closure and a new app's deploy, small so each run stays
// fast.
func goodSeeds() [][]byte {
	var seeds [][]byte
	deploy := taskP()
	deploy.Name, deploy.Args, deploy.Bound = "app.deploy", map[string]any{"app": "web", "context": "apps/web"}, deployBound()
	for _, v := range append([]any{taskP(), humanP(), memberP(), batchP(), osP(2, 5), deploy}, m8Ps()...) {
		b, _ := json.Marshal(v)
		seeds = append(seeds, b)
	}
	return seeds
}

// TestGoodSeeds (#949): a seed that fails at the first check proves nothing, so each good one parses.
func TestGoodSeeds(t *testing.T) {
	for _, s := range goodSeeds() {
		_, err := ParseP(s)
		if bytes.Contains(s, []byte(`"members"`)) {
			_, err = ParseBatchP(s)
		}
		if err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// parsePSeeds are FuzzParseP's seeds: the good ones, and some that are no P.
func parsePSeeds() [][]byte {
	seeds := goodSeeds()
	for _, s := range []string{`{}`, `[]`, `null`, `{"name":"repo.push"}`, `{"name":"ask.batch","members":[]}`} {
		seeds = append(seeds, []byte(s))
	}
	if b, err := os.ReadFile("../jcs/testdata/shared/p-push.json"); err == nil {
		seeds = append(seeds, b)
	}
	return seeds
}

// checkParseP is FuzzParseP's property: a P (or BatchP) that parses canonicalizes to JCS of its input, and its own
// bytes parse back to the same bytes.
func checkParseP(t *testing.T, b []byte) {
	if p, err := ParseP(b); err == nil {
		c, err := p.Canonical()
		want, jerr := jcs.Canonical(b)
		if err != nil || jerr != nil || !bytes.Equal(c, want) {
			t.Fatalf("%q: %q, %v, JCS %q, %v", b, c, err, want, jerr)
		}
		if q, err := ParseP(c); err != nil {
			t.Fatalf("%q: its canonical form does not parse: %v", b, err)
		} else if again, _ := q.Canonical(); !bytes.Equal(again, c) {
			t.Fatalf("%q: %q, then %q", b, c, again)
		}
	}
	if p, err := ParseBatchP(b); err == nil {
		c, err := p.Canonical()
		want, _ := jcs.Canonical(b)
		if err != nil || !bytes.Equal(c, want) {
			t.Fatalf("%q: batch %q, %v, JCS %q", b, c, err, want)
		}
	}
}

// FuzzParseP: a P or BatchP that parses is the JCS of its input, and its canonical bytes parse back to themselves
// (#342, #361).
func FuzzParseP(f *testing.F) {
	for _, s := range parsePSeeds() {
		f.Add(s)
	}
	f.Fuzz(checkParseP)
}
