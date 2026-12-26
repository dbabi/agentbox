package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	pnd1   = "pnd_01JF0000000000000000000001"
	pnd2   = "pnd_01JF0000000000000000000002"
	batch1 = "pnd_01JF0000000000000000000003"
)

var (
	h1 = strings.Repeat("1", 64)
	h2 = strings.Repeat("2", 64)
	// repo.push's bound inputs, as its template has them (#737)
	bound1 = `{"remote":"origin","remoteUrl":"https://github.com/acme/app","visibility":"private","ghNodeId":"R_1","project":"app",` +
		`"ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}`
	armored = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n-----END SSH SIGNATURE-----"
)

// intent is rootd's INTENT of pending op id for repo.push, with the keys extra adds.
func intent(id, extra string) string {
	return `{"type":"INTENT","opId":"` + id + `","name":"repo.push","origin":"gate","signer":"boxadmin:ssh","args":{"remote":"origin",` +
		`"ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}` + extra + `}`
}

// #342: INTENT adds h, bound, sig, batch and batchH, and RESULT batch and batchH (§9 Records), with their pairing; each
// sig part is at most 1 KiB. #303: a run push's INTENT adds policyId, a pending id, with h and a signer and no sig.
func TestSignedOpKeys(t *testing.T) {
	b := newBox(t)
	sig := func(s string) string { return `,"sig":` + s }
	hb := `,"h":"` + h1 + `","bound":` + bound1
	mem := `,"batch":{"id":"` + batch1 + `","idx":0,"n":2},"batchH":"` + h2 + `"`
	b.ok(rootdProducer, intent(pnd1, hb))
	b.ok(rootdProducer, intent("pnd_01JF0000000000000000000004", hb+sig(`{"kind":"ssh","armored":"`+strings.ReplaceAll(armored, "\n", `\n`)+`"}`)))
	b.ok(rootdProducer, intent("pnd_01JF0000000000000000000005", hb+sig(`{"kind":"webauthn","authenticatorData":"AQ","clientDataJSON":"e30","signature":"AA"}`)))
	b.ok(rootdProducer, intent(pnd2, hb+mem))
	b.ok(rootdProducer, `{"type":"RESULT","opId":"`+pnd2+`","status":"executed"`+mem+`}`)
	b.ok(rootdProducer, intent("pnd_01JF0000000000000000000006", ""))                          // an INTENT with no H stays valid: an admin op, or today's admin approval
	b.ok(rootdProducer, intent("pnd_01JF0000000000000000000007", hb+`,"policyId":"`+pnd2+`"`)) // a run push under a standing policy (#303)
	// #737: an app.deploy with its texts hashed, and an os closure at the 1024-entry cap, still under the 1 MiB record
	b.ok(rootdProducer, deployIntent("pnd_01JF0000000000000000000008", deployBound))
	b.ok(rootdProducer, osIntent("pnd_01JF0000000000000000000009", 1024, ""))
	ch := b.chain()
	for _, want := range []string{`"h":"` + h1 + `"`, `"bound":` + bound1, `"batchH":"` + h2 + `"`, `"kind":"ssh"`} {
		if !strings.Contains(ch, want) {
			t.Errorf("the chain lacks %s", want)
		}
	}
	part := strings.Repeat("A", 1025)
	for name, rec := range map[string]string{
		"h without bound":             intent("pnd_01JF0000000000000000000010", `,"h":"`+h1+`"`),
		"bound without h":             intent("pnd_01JF0000000000000000000011", `,"bound":`+bound1),
		"sig without h":               intent("pnd_01JF0000000000000000000012", sig(`{"kind":"ssh","armored":"x"}`)),
		"sig without a signer":        strings.Replace(intent("pnd_01JF0000000000000000000013", hb+sig(`{"kind":"ssh","armored":"x"}`)), `"signer":"boxadmin:ssh",`, "", 1),
		"batch without batchH":        intent("pnd_01JF0000000000000000000014", hb+`,"batch":{"id":"`+batch1+`","idx":0,"n":2}`),
		"batchH without batch":        intent("pnd_01JF0000000000000000000015", hb+`,"batchH":"`+h2+`"`),
		"a member INTENT without h":   intent("pnd_01JF0000000000000000000016", mem),
		"h on an op id":               intent("op_01JF0000000000000000000017", hb),
		"an upper-case h":             intent("pnd_01JF0000000000000000000018", strings.Replace(hb, h1, strings.Repeat("A", 64), 1)),
		"a short batchH":              intent("pnd_01JF0000000000000000000019", hb+strings.Replace(mem, h2, h2[:63], 1)),
		"a nested bound":              intent("pnd_01JF000000000000000000001A", `,"h":"`+h1+`","bound":{"x":{"y":1}}`),
		"a negative bound":            intent("pnd_01JF000000000000000000001B", `,"h":"`+h1+`","bound":{"n":-1}`),
		"a bound array":               intent("pnd_01JF000000000000000000001C", `,"h":"`+h1+`","bound":[]`),
		"batch n 5":                   intent("pnd_01JF000000000000000000001D", hb+strings.Replace(mem, `"n":2`, `"n":5`, 1)),
		"batch idx 2 of 2":            intent("pnd_01JF000000000000000000001E", hb+strings.Replace(mem, `"idx":0`, `"idx":2`, 1)),
		"batch id not pending":        intent("pnd_01JF000000000000000000001F", hb+strings.Replace(mem, batch1, "op_01JF0000000000000000000003", 1)),
		"a batch key more":            intent("pnd_01JF000000000000000000001G", hb+strings.Replace(mem, `"n":2`, `"n":2,"h":"x"`, 1)),
		"a sig kind":                  intent("pnd_01JF000000000000000000001H", hb+sig(`{"kind":"pgp","armored":"x"}`)),
		"an ssh part more":            intent("pnd_01JF000000000000000000001J", hb+sig(`{"kind":"ssh","armored":"x","extra":"y"}`)),
		"an ssh sig with no armor":    intent("pnd_01JF000000000000000000001K", hb+sig(`{"kind":"ssh","signature":"x"}`)),
		"a sig part over 1 KiB":       intent("pnd_01JF000000000000000000001M", hb+sig(`{"kind":"webauthn","signature":"`+part+`"}`)),
		"an armor over 1 KiB":         intent("pnd_01JF000000000000000000001N", hb+sig(`{"kind":"ssh","armored":"`+part+`"}`)),
		"a sig part not a string":     intent("pnd_01JF000000000000000000001P", hb+sig(`{"kind":"webauthn","signature":7}`)),
		"a string sig":                intent("pnd_01JF000000000000000000001Q", hb+sig(`"`+strings.ReplaceAll(armored, "\n", `\n`)+`"`)),
		"a webauthn sig with no part": intent("pnd_01JF000000000000000000001R", hb+sig(`{"kind":"webauthn"}`)),
		"a RESULT with h":             `{"type":"RESULT","opId":"` + pnd1 + `","status":"executed","h":"` + h1 + `"}`,
		"a RESULT with batch alone":   `{"type":"RESULT","opId":"` + pnd1 + `","status":"executed","batch":{"id":"` + batch1 + `","idx":0,"n":2}}`,
		"a RESULT with a bad batchH":  `{"type":"RESULT","opId":"` + pnd1 + `","status":"executed"` + strings.Replace(mem, h2, "x", 1) + `}`,
		"a key case variant":          intent("pnd_01JF000000000000000000001S", hb+`,"BatchH":"`+h2+`"`),
		"a policyId without h":        intent("pnd_01JF000000000000000000001T", `,"policyId":"`+pnd2+`"`),
		"a policyId with a sig":       intent("pnd_01JF000000000000000000001V", hb+`,"policyId":"`+pnd2+`"`+sig(`{"kind":"ssh","armored":"x"}`)),
		"a policyId not pending":      intent("pnd_01JF000000000000000000001W", hb+`,"policyId":"op_01JF0000000000000000000002"`),
		"a policyId not a string":     intent("pnd_01JF000000000000000000001X", hb+`,"policyId":7`),
		"a policyId with no signer":   strings.Replace(intent("pnd_01JF000000000000000000001Y", hb+`,"policyId":"`+pnd2+`"`), `"signer":"boxadmin:ssh",`, "", 1),
		"a policyId on an op id":      intent("op_01JF000000000000000000001Z", hb+`,"policyId":"`+pnd2+`"`),
		"a RESULT with a policyId":    `{"type":"RESULT","opId":"` + pnd1 + `","status":"executed","policyId":"` + pnd2 + `"}`,
		// #737: each op's own bound schema
		"another op's bound":             intent("pnd_01JF0000000000000000000020", `,"h":"`+h1+`","bound":{"remote":"origin","number":7}`),
		"a bound key missing":            intent("pnd_01JF0000000000000000000021", `,"h":"`+h1+`","bound":`+strings.Replace(bound1, `"project":"app",`, "", 1)),
		"a raw Containerfile":            deployIntent("pnd_01JF0000000000000000000022", strings.Replace(deployBound, cfileHashed, `"FROM scratch"`, 1)),
		"a raw diff":                     deployIntent("pnd_01JF0000000000000000000023", strings.Replace(deployBound, diffHashed, `"add web/index.html"`, 1)),
		"an unknown key inside an entry": osIntent("pnd_01JF0000000000000000000024", 1, `,"epoch":"1"`),
		"1025 entries":                   osIntent("pnd_01JF0000000000000000000025", 1025, ""),
	} {
		if r := b.nack(rootdProducer, rec, CodeBadRecord); strings.Contains(r.Detail, "AAAA") || strings.Contains(r.Detail, "R_1") {
			t.Errorf("%s: the detail quotes a value: %s", name, r.Detail)
		}
	}
	b.verify()
}

var (
	cfileHashed = `{"sha256":"` + strings.Repeat("7", 64) + `","len":42}`
	diffHashed  = `{"sha256":"` + strings.Repeat("8", 64) + `","len":9}`
	// deployBound is a new app's app.deploy bound inputs: appId 0 beside new true, the texts as {sha256, len} (#737)
	deployBound = `{"app":"web","appId":0,"new":true,"casDigest":"` + h1 + `","baseDigest":"` + h1 + `","manifestHash":"` + h1 + `",` +
		`"containerfileDigest":"` + h1 + `","port":8000,"exposure":"tailnet","egressAdded":["api.example.com:443"],"egressRemoved":[],` +
		`"secretsFound":0,"serviceReused":"","containerfile":` + cfileHashed + `,"diff":` + diffHashed + `}`
)

// deployIntent is rootd's INTENT of an approved app.deploy, pending op id, with bound.
func deployIntent(id, bound string) string {
	return `{"type":"INTENT","opId":"` + id + `","name":"app.deploy","origin":"gate","signer":"boxadmin:ssh","args":{"app":"web",` +
		`"context":"apps/web"},"h":"` + h1 + `","bound":` + bound + `}`
}

// osIntent is rootd's INTENT of an approved os.pkg.install of n packages, pending op id, each entry with extra after its
// keys.
func osIntent(id string, n int, extra string) string {
	var e, d []string
	for i := range n {
		e = append(e, fmt.Sprintf(`{"op":"Inst","package":"p%04d","arch":"arm64","old":"1.0-1","version":"1.0-2","suite":"ubuntu/resolute",`+
			`"key":"%s"%s}`, i, strings.Repeat("0F", 20), extra))
		d = append(d, fmt.Sprintf(`{"file":"p%04d_1.0-2_arm64.deb","size":1000,"algo":"sha512","hash":"%s"}`, i, strings.Repeat("e", 128)))
	}
	return `{"type":"INTENT","opId":"` + id + `","name":"os.pkg.install","origin":"gate","signer":"boxadmin:ssh","args":{"packages":["p0000"]},` +
		`"h":"` + h1 + `","bound":{"closureHash":"` + h1 + `","entries":[` + strings.Join(e, ",") + `],"debs":[` + strings.Join(d, ",") + `],` +
		`"baseGen":3,"baseDpkg":"` + h1 + `","endStateDigest":"` + h1 + `","lists":{"ubuntu/resolute":"` + h1 + `"},"snapshot":"20261216T030000Z"}}`
}

// #342: an INTENT or RESULT under a pending id from any producer but rootd is a violation (§5.2: only rootd executes
// a P), even for an op agentboxd executes itself, and even with no name.
func TestPendingOpsRootd(t *testing.T) {
	b := newBox(t)
	v0 := len(b.reasons(TypeViolation))
	n := 0
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		for _, rec := range []string{
			`{"type":"INTENT","opId":"` + pnd1 + `","name":"bus.inbox.ack","args":{"messageId":"m1"}}`, // agentboxd's own op
			intent(pnd1, `,"h":"`+h1+`","bound":`+bound1),
			`{"type":"RESULT","opId":"` + pnd1 + `","status":"executed"}`,
			`{"type":"RESULT","opId":"` + pnd1 + `","status":"failed","errorCode":"EFFECT_FAILED"}`,
			`{"type":"RESULT","opId":"pnd_x","status":"executed"}`, // a malformed pending id is still one
		} {
			b.nack(p, rec, CodeViolation)
			n++
		}
	}
	// rootd logs both; agentboxd still logs its own op under its own id
	b.ok(rootdProducer, intent(pnd1, ""))
	b.ok(rootdProducer, `{"type":"RESULT","opId":"`+pnd1+`","status":"executed"}`)
	b.ok("agentboxd", `{"type":"INTENT","opId":"op_01JF0000000000000000000001","name":"bus.inbox.ack","args":{"messageId":"m1"}}`)
	b.ok("agentboxd", `{"type":"RESULT","opId":"op_01JF0000000000000000000001","status":"executed"}`)
	if got := len(b.reasons(TypeViolation)) - v0; got != n {
		t.Fatalf("%d violation records for %d violations", got, n)
	}
	b.verify()
}

// #143: op.get also gives the INTENT's origin and signer, which audit who checks a pending row against, with no key for
// one the INTENT doesn't have; it stays rootd's only.
func TestOpGetSigner(t *testing.T) {
	b := newBox(t)
	run, admin := "pnd_01JF0000000000000000000008", "op_01JF0000000000000000000009"
	b.ok(rootdProducer, intent(pnd1, ""))
	b.ok(rootdProducer, `{"type":"RESULT","opId":"`+pnd1+`","status":"executed"}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+pnd2+`","name":"push.policy.set","origin":"admin","signer":"boxadmin:pk:`+h1+`",`+
		`"args":{"remote":"origin","policy":"allow"}}`)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+run+`","name":"repo.create","origin":"gate","args":{"name":"x"}}`) // a run row's: no signer
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+admin+`","name":"app.start"}`)
	for _, c := range []struct{ id, name, origin, signer, status string }{
		{pnd1, "repo.push", "gate", "boxadmin:ssh", "executed"}, {pnd2, "push.policy.set", "admin", "boxadmin:pk:" + h1, ""},
		{run, "repo.create", "gate", "", ""}, {admin, "app.start", "", "", ""},
	} {
		o := b.ok(rootdProducer, `{"type":"op.get","opId":"`+c.id+`"}`).Op
		if o == nil || o.OpID != c.id || o.Name != c.name || o.Origin != c.origin || o.Signer != c.signer || o.Status != c.status || o.IntentSeq == 0 {
			t.Fatalf("op.get %s: %+v, want %+v", c.id, o, c)
		}
		j, _ := json.Marshal(o)
		if strings.Contains(string(j), `"origin"`) != (c.origin != "") || strings.Contains(string(j), `"signer"`) != (c.signer != "") {
			t.Errorf("op.get %s: %s", c.id, j)
		}
	}
	if o := b.ok(rootdProducer, `{"type":"op.get","opId":"pnd_01JF000000000000000000000A"}`).Op; o != nil {
		t.Errorf("op.get of an op with no INTENT: %+v", o)
	}
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		if r := b.nack(p, `{"type":"op.get","opId":"`+pnd1+`"}`, CodeViolation); r.Op != nil {
			t.Errorf("%s's op.get: %+v", p, r)
		}
	}
	b.verify()
}

// lastLine is the seq and line hash of seg's last complete record, read from the file.
func lastLine(t *testing.T, dir string, seg uint64) (uint64, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, SegName(seg)))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	l := lines[len(lines)-1]
	var r Record
	if len(data) == 0 || json.Unmarshal(l, &r) != nil {
		t.Fatalf("%s: no last record in %q", SegName(seg), data)
	}
	return r.Seq, lineHash(l)
}

// head asks audit.head and fails unless it names seg's last record.
func (b *box) head(t *testing.T, seg uint64) {
	t.Helper()
	before := b.chain()
	r := b.ok(rootdProducer, `{"type":"audit.head"}`)
	seq, hash := lastLine(t, b.dir, seg)
	if r.Head == nil || r.Head.Segment != int64(seg) || r.Head.Seq != int64(seq) || r.Head.Hash != hash {
		t.Fatalf("audit.head %+v, want %s seq %d %s", r.Head, SegName(seg), seq, hash)
	}
	if b.chain() != before {
		t.Fatal("audit.head wrote to the chain")
	}
}

// chain is every segment's bytes, in order.
func (b *box) chain() string {
	ns, _ := Segments(b.dir)
	var s strings.Builder
	for _, n := range ns {
		d, _ := os.ReadFile(filepath.Join(b.dir, SegName(n)))
		s.Write(d)
	}
	return s.String()
}

// #342: audit.head names the newest complete record on disk, its segment and its line's SHA-256, for P's auditHead:
// after records, after a seal, after a restart onto the empty segment a seal made, in disk-full mode, and never
// while an fdatasync failure is pending. It writes nothing, and it is rootd's only. #133 pins it after a failed
// fdatasync whose bytes did and did not reach the disk, and after a restart in the same boot and in a new one.
func TestAuditHead(t *testing.T) {
	b := newBox(t)
	b.head(t, 1) // the open record alone
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	b.head(t, 1)
	// after a seal: the new segment's open
	b.fill("proxy", `{"type":"TAINT","subject":"task:T1","source":"`+strings.Repeat("p", 200)+`"}`, 2)
	b.head(t, 2)
	// auditd killed right after the seal, before the next segment's open: a restart finds it empty, so the head is
	// the close in the segment before it, until the open is written
	b.rotate("sealed")
	n := b.newest()
	if fi, err := os.Stat(filepath.Join(b.dir, SegName(n))); err != nil || fi.Size() != 0 {
		t.Fatalf("%s after the seal: %v, %v", SegName(n), fi, err)
	}
	b.up()
	b.head(t, n-1)
	if !strings.Contains(lastRec(t, b.dir, n-1), `"type":"close"`) {
		t.Fatalf("the last record of %s is not its close", SegName(n-1))
	}
	b.settle()
	b.head(t, n)
	// a failed fdatasync: no head until the next record rereads the chain from the disk
	syncFault(t, "task:F", syscall.EIO, true)
	b.nack("proxy", `{"type":"TAINT","subject":"task:F","source":"s"}`, CodeUnavailable)
	if r := b.nack(rootdProducer, `{"type":"audit.head"}`, CodeUnavailable); r.Head != nil {
		t.Fatalf("a head while the fdatasync failure is pending: %+v", r.Head)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	b.head(t, b.newest())
	// #133: the same with the bytes on the disk: the reread keeps the record, which the head names after the next one
	syncFault(t, "task:G", syscall.EIO, false)
	b.nack("proxy", `{"type":"TAINT","subject":"task:G","source":"s"}`, CodeUnavailable)
	b.nack(rootdProducer, `{"type":"audit.head"}`, CodeUnavailable)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T4","source":"s"}`)
	if !strings.Contains(b.chain(), `"subject":"task:G"`) {
		t.Fatal("the record whose fdatasync failed is not in the chain")
	}
	b.head(t, b.newest())
	// #133: a restart in the same boot goes on in the open segment; one in a new boot closes it first, so the head is
	// that close until the seal is done, then the next segment's open
	b.start()
	b.head(t, b.newest())
	n = b.newest()
	b.bootID = "boot-2"
	b.up()
	b.head(t, n)
	if !strings.Contains(lastRec(t, b.dir, n), `"type":"close"`) {
		t.Fatalf("a start in a new boot: the last record of %s is not its close", SegName(n))
	}
	b.settle()
	b.head(t, n+1)
	// disk-full mode: refused records, but the head still answers (its alert record is the newest)
	b.avail = 1000
	b.nack("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`, CodeDiskFull)
	b.head(t, b.newest())
	b.avail = 100 << 30
	// P holds integers only up to 2^53-1: a head past them is no head
	seq := b.s.seq
	b.s.seq = 1 << 53
	b.nack(rootdProducer, `{"type":"audit.head"}`, CodeUnavailable)
	b.s.seq = seq
	b.head(t, b.newest())
	// rootd's only: from any other producer a violation, and no head
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		if r := b.nack(p, `{"type":"audit.head"}`, CodeViolation); r.Head != nil {
			t.Fatalf("%s got a head: %+v", p, r.Head)
		}
	}
	b.verify()
}

// lastRec is seg's last line.
func lastRec(t *testing.T, dir string, seg uint64) string {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(dir, SegName(seg)))
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	return lines[len(lines)-1]
}

// clearRec is rootd's INTENT of a taint.clear of subject at epoch, pending op id, as its executor sends it once approver
// boxadmin's SSH key signed its h (#951); content is what the review read.
func clearRec(id, subject, content string, epoch int64) string {
	return fmt.Sprintf(`{"type":"INTENT","opId":%q,"name":"taint.clear","origin":"admin","signer":"boxadmin:ssh","args":{"subject":%q,"contentId":%q},`+
		`"h":%q,"bound":%s,"sig":{"kind":"ssh","armored":"x"},"taintEpochs":{%q:%d}}`, id, subject, content, h1, clearBound(epoch), subject, epoch)
}

// clearBound is a taint.clear's bound inputs as its template has them (#949).
func clearBound(epoch int64) string {
	return fmt.Sprintf(`{"epoch":%d,"base":"","treeDigest":"%s","controlPaths":0,"controlDigest":"","added":1,"changed":0,"deleted":0,"notShown":0,`+
		`"gitMoves":0,"commits":0,"report":"","highRisk":0,"mismatch":0,"diff":{"sha256":"%s","len":5}}`, epoch, h1, h2)
}

// clearID is the pending id of a test's nth clear.
func clearID(n int) string { return fmt.Sprintf("pnd_01JF00000000000000000C%04d", n) }

// result is rootd's RESULT of op id.
func result(id, status string) string {
	return `{"type":"RESULT","opId":"` + id + `","status":"` + status + `"}`
}

// restoreRec is rootd's INTENT of an undo's workspace.restore of ws from snapshot snap, pending op id, as its executor
// sends it once approver boxadmin's SSH signature over its h approved it (#360).
func restoreRec(id, ws, snap string) string {
	agent, _, _ := strings.Cut(strings.TrimPrefix(ws, "workspace:"), "#")
	return `{"type":"INTENT","opId":"` + id + `","name":"workspace.restore","origin":"admin","signer":"boxadmin:ssh","agent":"` + agent + `",` +
		`"workspace":"` + ws + `","args":{"id":"` + snap + `"},"h":"` + h1 + `","bound":` + restoreBound(agent) + `,"sig":{"kind":"ssh","armored":"x"},` +
		`"taintEpochs":{}}`
}

// restoreBound is a workspace.restore's bound inputs as its template has them (#737).
func restoreBound(agent string) string {
	return `{"agent":"` + agent + `","createdBy":"task_01JF0000000000000000000000","kind":"task-start","snapshotTaint":1,"afterTaint":1,` +
		`"preRestore":"snap_01M835M8X3M3NJE9SMNZESK3EZ","treeDigest":"` + h1 + `","currentDigest":"` + h2 + `","controlPaths":0,` +
		`"deletes":0,"adds":1,"changes":0,"diff":{"sha256":"` + h2 + `","len":5}}`
}

// #360: auditd moves a workspace's epoch only for a restore INTENT with an h, a sig and an approver's signer, <name>:ssh
// or <name>:pk:<credIdHash>. One with any of them missing, or signed by an admin's login, is BAD_RECORD, and the
// workspace's taint and epoch stay.
func TestRestoreNeedsSignature(t *testing.T) {
	b := newBox(t)
	const ws, snap = "workspace:alice#1", "snap_01M835M8X3M3NJE9SMNZESK3EY"
	b.ok(rootdProducer, `{"type":"TAINT","subject":"snap:`+snap+`","source":"`+ws+`"}`)
	signed := restoreRec("pnd_01JF0000000000000000000R10", ws, snap)
	for name, rec := range map[string]string{
		"no sig":                     strings.Replace(signed, `,"sig":{"kind":"ssh","armored":"x"}`, "", 1),
		"no h, bound or sig":         strings.Replace(signed, `,"h":"`+h1+`","bound":`+restoreBound("alice")+`,"sig":{"kind":"ssh","armored":"x"}`, "", 1),
		"no signer":                  strings.Replace(signed, `"signer":"boxadmin:ssh",`, "", 1),
		"an admin's login":           strings.Replace(signed, `"boxadmin:ssh"`, `"rootd-admin:root"`, 1),
		"the admin peer":             strings.Replace(signed, `"boxadmin:ssh"`, `"boxadmin:admin"`, 1),
		"a passkey with no hash":     strings.Replace(signed, `"boxadmin:ssh"`, `"boxadmin:pk:"`, 1),
		"an approver's bad name":     strings.Replace(signed, `"boxadmin:ssh"`, `"Box:ssh"`, 1),
		"the old undo's form":        `{"type":"INTENT","opId":"op-u","name":"workspace.restore","origin":"admin","signer":"rootd-admin:root","agent":"alice","workspace":"` + ws + `","args":{"id":"` + snap + `"}}`,
		"a sig an op id can't carry": strings.Replace(signed, "pnd_01JF0000000000000000000R10", "op_01JF0000000000000000000R10", 1),
	} {
		b.nack(rootdProducer, rec, CodeBadRecord)
		if r := b.taint(ws); r.Tainted || r.Epoch != 0 {
			t.Fatalf("%s: the workspace moved to %+v", name, r)
		}
	}
	b.ok(rootdProducer, signed)
	if r := b.taint(ws); !r.Tainted || r.Epoch != 1 {
		t.Fatalf("a signed restore: want the snapshot's taint at epoch 1, got %+v", r)
	}
	pk := strings.Replace(strings.Replace(signed, "R10", "R11", 1), `"boxadmin:ssh"`, `"boxadmin:pk:`+strings.Repeat("c", 64)+`"`, 1)
	pk = strings.Replace(pk, `{"kind":"ssh","armored":"x"}`, `{"kind":"webauthn","authenticatorData":"AQ","clientDataJSON":"e30","signature":"AA"}`, 1)
	b.ok(rootdProducer, pk)
	if r := b.taint(ws); !r.Tainted || r.Epoch != 2 {
		t.Fatalf("a passkey's signed restore: want epoch 2, got %+v", r)
	}
	b.verify()
}

// #951: only an approver's SSH signature over its h clears a taint, so rootd's INTENT of a taint.clear has every part of it or
// is BAD_RECORD. Each copy of the good record differs from it in one thing, and the refusal's text is that thing's own; its
// RESULT finds no op, and no row moves. The good record then clears the same subject.
func TestClearNeedsSignature(t *testing.T) {
	b := newBox(t)
	const ws, snap = "workspace:claude#3", "snap_01M835M8X3M3NJE9SMNZESK3EY"
	for _, s := range []string{ws, "task:T1", "session:S1", "snap:" + snap, "fact:F1"} {
		b.ok("proxy", `{"type":"TAINT","subject":"`+s+`","source":"proxy:h.example:443"}`)
	}
	good, before := clearRec(clearID(1), ws, snap, 1), b.rows()
	but := func(old, new string) string { return strings.Replace(good, old, new, 1) }
	const sig = `,"sig":{"kind":"ssh","armored":"x"}`
	const unsigned, other, epoch = "signed by an approver's SSH key", "a workspace or a branch", "taintEpochs must bind the subject's epoch"
	for _, c := range []struct{ name, rec, why string }{
		{"no sig", but(sig, ""), unsigned},
		{"no h, bound or sig", but(`,"h":"`+h1+`","bound":`+clearBound(1)+sig, ""), unsigned},
		{"no signer", but(`"signer":"boxadmin:ssh",`, ""), "a sig needs h and a signer"},
		{"an admin's login", but(`"boxadmin:ssh"`, `"rootd-admin:root"`), unsigned},
		{"the admin peer", but(`"boxadmin:ssh"`, `"boxadmin:admin"`), unsigned},
		{"a passkey's signer", but(`"boxadmin:ssh"`, `"boxadmin:pk:`+h2+`"`), unsigned},
		{"a passkey's signature", but(sig, `,"sig":{"kind":"webauthn","authenticatorData":"AQ","clientDataJSON":"e30","signature":"AA"}`), unsigned},
		{"a passkey's signature with a Kind too", but(sig, `,"sig":{"kind":"webauthn","Kind":"ssh"}`), unsigned},
		{"an op id", but(clearID(1), "op_01JF00000000000000000C0001"), "belong to a pending op's records"},
		{"no origin", but(`"origin":"admin",`, ""), "an admin op"},
		{"an agent's origin", but(`"origin":"admin",`, `"origin":"gate",`), "an admin op"},
		{"no contentId", but(`"contentId":"`+snap+`"`, `"contentId":""`), "with a contentId"},
		{"a bound key missing", but(`"mismatch":0,`, ""), "/bound/mismatch: missing"},
		{"a bound key more", but(`"mismatch":0,`, `"mismatch":0,"agent":"claude",`), "/bound/agent: not a bound input"},
		{"another bound epoch", but(`"bound":{"epoch":1,`, `"bound":{"epoch":2,`), epoch},
		{"no epoch of the subject", but(`"taintEpochs":{"`+ws+`":1}`, `"taintEpochs":{"task:T1":1}`), epoch},
		{"a workspace field", but(`"args":`, `"workspace":"`+ws+`","args":`), "only a workspace.restore INTENT names a workspace"},
		{"a task", clearRec(clearID(1), "task:T1", snap, 1), other},
		{"a session", clearRec(clearID(1), "session:S1", snap, 1), other},
		{"a snapshot", clearRec(clearID(1), "snap:"+snap, snap, 1), other},
		{"a fact", clearRec(clearID(1), "fact:F1", snap, 1), other},
	} {
		if r := b.nack(rootdProducer, c.rec, CodeBadRecord); !strings.Contains(r.Detail, c.why) {
			t.Errorf("%s: refused for %q, want %q", c.name, r.Detail, c.why)
		}
		b.nack(rootdProducer, result(clearID(1), "executed"), CodeUnknownOp)
		b.nack(rootdProducer, result("op_01JF00000000000000000C0001", "executed"), CodeUnknownOp)
		if got := b.rows(); got != before {
			t.Fatalf("%s: the rows are\n%s\nwant\n%s", c.name, got, before)
		}
	}
	b.ok(rootdProducer, good)
	if rep := b.ok(rootdProducer, result(clearID(1), "executed")); rep.Applied == nil || !*rep.Applied || b.taint(ws).Tainted {
		t.Fatalf("the good record: %+v, and the workspace is %+v", rep, b.taint(ws))
	}
	b.verify()
}
