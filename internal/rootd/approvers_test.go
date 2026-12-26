package rootd

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/sshsig"

	"golang.org/x/crypto/ssh"
)

func newKey(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// addP is a human-started approver.add P for name and a new key, as an admin's approver add makes it.
func (g *gitRig) addP(t *testing.T, name string) (string, ssh.Signer) {
	t.Helper()
	k := newKey(t)
	line, fp := sshsig.Line(k.PublicKey()), ssh.FingerprintSHA256(k.PublicKey())
	o, _ := ops.Lookup("approver.add")
	rep := g.s.humanP(o, "boxadmin", "", map[string]any{"name": name, "sshPub": line}, map[string]any{"name": name, "sshPub": line, "fingerprint": fp}, nil)
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || id == "" {
		t.Fatalf("approver.add P for %s: %v", name, rep)
	}
	return id, k
}

func (g *gitRig) state(id string) (state, reason string) {
	var r sql.NullString
	g.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, id).Scan(&state, &r)
	return state, r.String
}

func (g *gitRig) remove(name string) reply {
	b, _ := json.Marshal(map[string]any{"name": name})
	return g.s.admin(request{Op: "approver.remove", Args: b}, peer{uid: uint32(os.Getuid())})
}

// #24, PLAN-G5 and each reply word: pending.approve answers not_found, then batch_member, then bad_signature for no
// signature or one over 1 KiB. A signature under file, git or the batch namespace, or one made for another P, is
// bad_signature; another key's, or a removed one's, is unknown_signer; an ask.batch row that holds no BatchP is
// not_found, verified or not (#358: TestBatchApprove approves one that does); an expired row is approval_stale. Each
// leaves the row as it was, and nothing runs. agentbox-approve-v1 by an approver approves at commit, with signer
// <name>:ssh and the signature, which the INTENT carries and which verifies.
func TestApproveReplies(t *testing.T) {
	g := newGitRig(t)
	id1, _ := g.addP(t, "p-one")
	id2, _ := g.addP(t, "p-two")
	member, _ := g.addP(t, "p-member")
	g.s.db.Exec(`UPDATE pending SET batch=?, batch_idx=0 WHERE id=?`, ids.New(ids.Pending), member)
	batch, now := ids.New(ids.Pending), time.Now().UnixMilli()
	if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES(?, '', '', '{"name":"ask.batch"}', '{}', ?, ?, 'pending', '', ?, ?)`, batch, strings.Repeat("7", 64), "n-batch", now+60_000, now); err != nil {
		t.Fatal(err)
	}
	other, gone := newKey(t), g.approver(t, "gone")
	g.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gone'`)
	v1, bns := approval.Namespace, approval.BatchNamespace
	sig := func(id, ns string) string { return g.sign(t, g.key, id, ns) }
	big := sig(id1, v1)
	big = strings.Replace(big, "\n-----END", strings.Repeat("A", 1025-len(big))+"\n-----END", 1)
	for _, c := range []struct{ what, id, sig, want string }{
		{"a malformed id", "pnd_x", sig(id1, v1), "not_found"},
		{"no such row", ids.New(ids.Pending), sig(id1, v1), "not_found"},
		{"a batch member", member, sig(member, v1), "batch_member"},
		{"a batch member, no signature", member, "", "batch_member"},
		{"no signature", id1, "", "bad_signature"},
		{"a signature over 1 KiB", id1, big, "bad_signature"},
		{"no SSHSIG", id1, "x", "bad_signature"},
		{"namespace file", id1, sig(id1, "file"), "bad_signature"},
		{"namespace git", id1, sig(id1, "git"), "bad_signature"},
		{"the batch namespace for one op", id1, sig(id1, bns), "bad_signature"},
		{"P1's signature for P2", id2, sig(id1, v1), "bad_signature"},
		{"another key", id1, g.sign(t, other, id1, v1), "unknown_signer"},
		{"a removed key", id1, g.sign(t, gone, id1, v1), "unknown_signer"},
		{"an ask.batch row with no BatchP, verified", batch, sig(batch, bns), "not_found"},
		{"an ask.batch row, the one-op namespace", batch, sig(batch, v1), "bad_signature"},
	} {
		rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: c.id, Sig: c.sig}, "boxadmin:admin")
		if rep["ok"] != false || rep["reason"] != c.want || len(rep) != 2 {
			t.Errorf("%s: %v, want %s", c.what, rep, c.want)
		}
		if st, _ := g.state(c.id); ids.Is(ids.Pending, c.id) && st != "pending" && st != "" {
			t.Errorf("%s: the row is %s", c.what, st)
		}
	}
	if big := len(big); big != 1025 {
		t.Fatalf("the long signature is %d bytes", big)
	}
	g.wait()
	var n int
	if g.s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name LIKE 'p-%'`).Scan(&n); n != 0 || g.record("INTENT", id1) != "" {
		t.Fatalf("a refused approval ran: %d approvers added, INTENT %q", n, g.record("INTENT", id1))
	}
	// expired: approval_stale, and the row ends expired
	g.s.db.Exec(`UPDATE pending SET expires_at=created_at+1 WHERE id=?`, id2)
	if rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: id2, Sig: sig(id2, v1)}, ""); rep["reason"] != "approval_stale" {
		t.Errorf("an expired row: %v", rep)
	}
	// the transaction's h predicate: an approval for another H approves nothing, and uses no nonce
	s1 := sig(id1, v1)
	if rep := g.s.approve(id1, strings.Repeat("0", 64), "boxadmin:ssh", sigJSON(s1), nil); rep["reason"] != "approval_stale" {
		t.Errorf("an approval at another h: %v", rep)
	}
	if st, _ := g.state(id1); st != "pending" {
		t.Fatalf("after an approval at another h: %s", st)
	}
	// approved at commit, then run: the signer and the signature in the row and in the INTENT, whose armor verifies
	rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: id1, Sig: s1}, "boxadmin:admin")
	if fmt.Sprint(rep) != "map[ok:true state:approved]" {
		t.Fatalf("the approval's reply: %v", rep)
	}
	g.wait()
	var signer, stored, h string
	g.s.db.QueryRow(`SELECT signer, sig, h FROM pending WHERE id=?`, id1).Scan(&signer, &stored, &h)
	in := g.record("INTENT", id1)
	var rec struct {
		Body struct {
			Signer string `json:"signer"`
			Sig    struct{ Kind, Armored string }
		} `json:"body"`
	}
	json.Unmarshal([]byte(in), &rec)
	if st, _ := g.state(id1); st != "executed" || signer != "boxadmin:ssh" || stored != sigJSON(s1) || rec.Body.Signer != signer ||
		rec.Body.Sig.Kind != "ssh" || rec.Body.Sig.Armored != s1 {
		t.Fatalf("approved: %s, signer %q, sig %q, INTENT %s", st, signer, stored, in)
	}
	if i, err := sshsig.Verify(rec.Body.Sig.Armored, v1, []byte(h), []ssh.PublicKey{g.key.PublicKey()}); i != 0 || err != nil {
		t.Errorf("the INTENT's armor: %d, %v", i, err)
	}
}

// #24: 200 races of an approval against the removal of its signer leave no approved row by a revoked key. The approver
// lock orders the two: a removal first makes the approval unknown_signer, and an approval first is denied by the
// removal. The test holds the drain's request lock, so no execution claims an approved row before the check.
func TestApproveRemoveRace(t *testing.T) {
	g := newGitRig(t)
	seen := map[string]int{}
	for i := range 200 {
		name := fmt.Sprintf("racer-%d", i)
		k := g.approver(t, name)
		id, _ := g.addP(t, fmt.Sprintf("added-%d", i))
		sig := g.sign(t, k, id, approval.Namespace)
		g.s.reqs.Lock()
		var wg sync.WaitGroup
		wg.Add(2)
		after := time.Duration(i%40-20) * 100 * time.Microsecond // the removal's start after the approval's, or before it (#879)
		go func() {
			defer wg.Done()
			time.Sleep(-after)
			g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: sig}, "")
		}()
		go func() { defer wg.Done(); time.Sleep(after); g.remove(name) }()
		wg.Wait()
		var n int
		g.s.db.QueryRow(`SELECT count(*) FROM pending p JOIN approvers a ON p.signer = a.name || ':ssh' WHERE p.state='approved' AND a.revoked_at IS NOT NULL`).
			Scan(&n)
		g.s.reqs.Unlock()
		if n != 0 {
			t.Fatalf("race %d: %d approved rows by a revoked key", i, n)
		}
		st, reason := g.state(id)
		seen[st+" "+reason]++
	}
	for k := range seen {
		if k != "denied STALE:signer_revoked" && k != "pending " {
			t.Errorf("a row ended %q", k)
		}
	}
	if len(seen) != 2 {
		t.Errorf("the races went one way only: %v", seen) // the removal both before and after the approval
	}
	t.Logf("outcomes: %v", seen)
}

// #24: no unsigned path approves. The one statement in rootd that moves a row to approved stores its signature too, and
// pending.approve with no signature, as root or as an admin, approves nothing.
func TestNoUnsignedApproval(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	set := regexp.MustCompile(`SET ([^` + "`" + `]*?)\s+WHERE`) // an UPDATE's assignments
	var hits []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range set.FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[1], "state='approved'") {
				hits = append(hits, f+": "+m[0])
			}
		}
	}
	if len(hits) != 1 || !strings.Contains(hits[0], "sig=:sig") {
		t.Errorf("the statements that approve a row: %q", hits)
	}
	g := newGitRig(t)
	id, _ := g.addP(t, "nosig")
	for _, p := range []peer{{uid: 0}, {uid: uint32(os.Getuid())}} {
		if rep := g.s.admin(request{Op: "pending.approve", ID: id}, p); rep["reason"] != "bad_signature" {
			t.Errorf("uid %d with no signature: %v", p.uid, rep)
		}
	}
	if st, _ := g.state(id); st != "pending" {
		t.Errorf("the row is %s", st)
	}
}

// skLine is an sk-ssh-ed25519@openssh.com key line whose key is n bytes on the wire.
func skLine(n int) string {
	b := ssh.Marshal(struct{ Type, Key, App string }{ssh.KeyAlgoSKED25519, string(make([]byte, 32)), "ssh:" + strings.Repeat("a", n-74)})
	return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(b)
}

// #24: approver.add from an admin peer is a human-started P bound to the name, the key without its comment and its
// fingerprint. Approved with approver #1's signature, before #350, it runs through the executor table, and the new
// key then approves. From uid 0 it adds at once, audited, with an ALERT and one ntfy alert. A taken name or key,
// revoked rows included, is refused; a bad name, another key type and a 513-byte key are bad_request, and 512 bytes
// is taken.
func TestApproverAdd(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the admin peer here must not be root")
	}
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	add := func(p peer, name, pub string) reply {
		b, _ := json.Marshal(map[string]any{"name": name, "sshPub": pub})
		return g.s.admin(request{Op: "approver.add", Args: b}, p)
	}
	alice := newKey(t)
	line, fp := sshsig.Line(alice.PublicKey()), ssh.FingerprintSHA256(alice.PublicKey())
	rep := add(admin, "alice", line+" alice@laptop")
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 3 {
		t.Fatalf("an admin's approver add: %v", rep)
	}
	p := g.pOf(t, id)
	if p.Name != "approver.add" || fmt.Sprint(p.Args) != fmt.Sprint(map[string]any{"name": "alice", "sshPub": line}) ||
		fmt.Sprint(p.Bound) != fmt.Sprint(map[string]any{"name": "alice", "sshPub": line, "fingerprint": fp}) || p.Task != "" {
		t.Fatalf("its P: %+v", p)
	}
	var n int
	if g.s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name='alice'`).Scan(&n); n != 0 {
		t.Fatal("alice is an approver before any approval")
	}
	if ex := g.s.executor("approver.add"); ex != (approverExec{}) {
		t.Fatalf("approver.add's executor: %T", ex)
	}
	if ap := g.approve(t, id); ap["state"] != "executed" {
		t.Fatalf("approved: %v", ap)
	}
	var pub, gotFP string
	var phone int
	var revoked sql.NullInt64
	g.s.db.QueryRow(`SELECT ssh_pub, fingerprint, phone_allowed, revoked_at FROM approvers WHERE name='alice'`).Scan(&pub, &gotFP, &phone, &revoked)
	in := g.record("INTENT", id)
	if pub != line || gotFP != fp || phone != 1 || revoked.Valid || !strings.Contains(in, `"origin":"admin"`) || !strings.Contains(in, `"signer":"boxadmin:ssh"`) ||
		!strings.Contains(in, `"kind":"ssh"`) {
		t.Fatalf("alice's row: %q %q %d %v; INTENT %s", pub, gotFP, phone, revoked, in)
	}
	id2, _ := g.addP(t, "bob")
	if ap := g.approveWith(t, alice, id2); ap["state"] != "executed" {
		t.Fatalf("alice's approval: %v", ap)
	}
	// taken, and still taken once revoked
	for _, revoke := range []bool{false, true} {
		if revoke {
			if r := g.remove("alice"); r["ok"] != true {
				t.Fatalf("remove alice: %v", r)
			}
		}
		if r := add(admin, "alice", sshsig.Line(newKey(t).PublicKey())); fmt.Sprint(r) != "map[ok:false reason:refused]" {
			t.Errorf("a taken name (revoked %v): %v", revoke, r)
		}
		if r := add(peer{uid: 0}, "carol", line); fmt.Sprint(r) != "map[ok:false reason:refused]" {
			t.Errorf("a taken key, as root (revoked %v): %v", revoke, r)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPub, _ := ssh.NewPublicKey(&ec.PublicKey)
	for what, a := range map[string][2]string{"an upper-case name": {"Alice", sshsig.Line(newKey(t).PublicKey())},
		"a name of 33": {strings.Repeat("a", 33), sshsig.Line(newKey(t).PublicKey())}, "a 513-byte key": {"eve", skLine(513)},
		"ECDSA": {"eve", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecPub)))}, "options": {"eve", "no-pty " + sshsig.Line(newKey(t).PublicKey())}} {
		if r := add(admin, a[0], a[1]); fmt.Sprint(r) != "map[ok:false reason:bad_request]" {
			t.Errorf("%s: %v", what, r)
		}
	}
	if r := add(admin, "eve", skLine(512)); r["ok"] != true {
		t.Errorf("a 512-byte sk key: %v", r)
	}
	// root: at once, audited, with an ALERT and one ntfy alert
	g.mu.Lock()
	alerts := len(g.alerts)
	g.mu.Unlock()
	root := newKey(t)
	rep = add(peer{uid: 0}, "root-added", sshsig.Line(root.PublicKey()))
	if fmt.Sprint(rep) != fmt.Sprint(reply{"ok": true, "name": "root-added", "fingerprint": ssh.FingerprintSHA256(root.PublicKey())}) {
		t.Fatalf("root's approver add: %v", rep)
	}
	if g.s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name='root-added' AND revoked_at IS NULL`).Scan(&n); n != 1 {
		t.Fatal("root's add is not in the table")
	}
	ch := ""
	for i := 0; i < 200 && !strings.Contains(ch, `"reason":"approver_break_glass"`); i++ {
		time.Sleep(10 * time.Millisecond)
		ch = g.chain()
	}
	g.mu.Lock()
	got := g.alerts[alerts:]
	g.mu.Unlock()
	if !strings.Contains(ch, `"name":"approver.add","opId":"op_`) || !strings.Contains(ch, `"sshPub":"`+sshsig.Line(root.PublicKey())+`"`) ||
		!strings.Contains(ch, `"reason":"approver_break_glass"`) || len(got) != 1 || !strings.HasPrefix(got[0], "agentbox: approver added by root: ") {
		t.Errorf("root's add: alerts %q; chain\n%s", got, ch)
	}
	// an approved add whose name was taken since fails, with no second row
	id3, _ := g.addP(t, "late")
	g.s.db.Exec(`INSERT INTO approvers(name, ssh_pub, fingerprint, created_at) VALUES('late', ?, ?, 1)`, sshsig.Line(newKey(t).PublicKey()), "SHA256:"+strings.Repeat("A", 43))
	if ap := g.approve(t, id3); ap["state"] != "failed" || ap["reason"] != "EFFECT_FAILED" {
		t.Errorf("an approved add of a name taken since: %v", ap)
	}
}

// #24, PLAN-G6: approver.remove revokes the key and, in the transaction that sets revoked_at, denies the approved rows
// signed <name>:ssh and <name>:pk:…, STALE:signer_revoked, with no INTENT for them; other rows don't change. A denial
// that fails leaves the key unrevoked. The removed key is unknown_signer and never comes back. The last unrevoked SSH
// key is last_approver, and a name with no live row is not_found.
func TestApproverRemove(t *testing.T) {
	g := newGitRig(t)
	alice := g.approver(t, "alice")
	g.approver(t, "alicex")
	approved := func(signer string) string {
		id, _ := g.addP(t, "row-"+strings.NewReplacer(":", "-").Replace(signer))
		if _, err := g.s.db.Exec(`UPDATE pending SET state='approved', signer=?, approved_at=? WHERE id=?`, signer, time.Now().UnixMilli(), id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	rows := map[string]string{}
	for _, s := range []string{"alice:ssh", "alice:pk:cred1", "bob:ssh", "alicex:ssh", "alicex:pk:cred2"} {
		rows[s] = approved(s)
	}
	waiting, _ := g.addP(t, "row-waiting")
	g.s.db.Exec(`CREATE TRIGGER deny_fails BEFORE UPDATE ON pending WHEN NEW.state='denied' BEGIN SELECT RAISE(ABORT, 'no'); END`)
	if r := g.remove("alice"); r["ok"] != false {
		t.Fatalf("with the denial failing: %v", r)
	}
	var revoked sql.NullInt64
	if g.s.db.QueryRow(`SELECT revoked_at FROM approvers WHERE name='alice'`).Scan(&revoked); revoked.Valid {
		t.Fatal("the key is revoked though its denial failed")
	}
	g.s.db.Exec(`DROP TRIGGER deny_fails`)
	if r := g.remove("alice"); r["ok"] != true || fmt.Sprint(r["denied"]) != "2" {
		t.Fatalf("remove alice: %v", r)
	}
	for s, id := range rows {
		st, reason := g.state(id)
		var plain sql.NullString
		g.s.db.QueryRow(`SELECT plaintext FROM pending WHERE id=?`, id).Scan(&plain)
		want := "approved "
		if strings.HasPrefix(s, "alice:") {
			want = "denied STALE:signer_revoked"
		}
		if st+" "+reason != want || g.record("INTENT", id) != "" || strings.HasPrefix(s, "alice:") && plain.Valid {
			t.Errorf("%s's row: %s %s, plaintext %v, INTENT %q", s, st, reason, plain, g.record("INTENT", id))
		}
	}
	if st, _ := g.state(waiting); st != "pending" {
		t.Errorf("a waiting row: %s", st)
	}
	if ch := g.chain(); !strings.Contains(ch, `"name":"approver.remove"`) || !strings.Contains(ch, `"args":{"name":"alice"}`) {
		t.Errorf("no approver.remove INTENT:\n%s", ch)
	}
	id, _ := g.addP(t, "after")
	if r := g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, alice, id, approval.Namespace)}, ""); r["reason"] != "unknown_signer" {
		t.Errorf("the removed key: %v", r)
	}
	if _, err := g.s.db.Exec(`UPDATE approvers SET revoked_at=NULL WHERE name='alice'`); err == nil {
		t.Error("a revoked key came back")
	}
	if _, err := g.s.db.Exec(`DELETE FROM approvers WHERE name='alice'`); err == nil {
		t.Error("an approvers row was deleted")
	}
	for name, want := range map[string]string{"alice": "not_found", "nobody": "not_found", "Bad Name": "bad_request"} {
		if r := g.remove(name); fmt.Sprint(r) != "map[ok:false reason:"+want+"]" {
			t.Errorf("remove %q: %v", name, r)
		}
	}
	if r := g.remove("alicex"); r["ok"] != true {
		t.Fatalf("remove alicex: %v", r)
	}
	if r := g.remove("boxadmin"); fmt.Sprint(r) != "map[ok:false reason:last_approver]" {
		t.Errorf("the last approver: %v", r)
	}
	if g.s.db.QueryRow(`SELECT revoked_at FROM approvers WHERE name='boxadmin'`).Scan(&revoked); revoked.Valid ||
		!strings.Contains(g.chain(), `"detail":"last_approver"`) {
		t.Error("the last approver was removed, or its RESULT does not say last_approver")
	}
}

// #24: while approvers has no row, rootd imports approver #1's file: root's, writable by no group or other, one line
// with the admin as its comment, as an audited add. Anything else, or auditd down, imports nothing. From READY=1 the
// import retries every importRetry; the first retry that still finds no approver raises one ALERT for the import and
// one ALERT and ntfy alert for the box, once per start, and the retry stops when the import lands.
func TestApproverImport(t *testing.T) {
	g := newGitRig(t)
	uid, retry := approverUID, importRetry
	approverUID, importRetry = os.Getuid(), 10*time.Millisecond
	t.Cleanup(func() { approverUID, importRetry = uid, retry })
	db, err := OpenDB(filepath.Join(g.dir, "box.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var mu sync.Mutex
	var alerts []string
	f := filepath.Join(g.dir, "approver-1.pub")
	s := &server{db: db, audit: g.s.audit, cfg: Config{ApproverFile: f, Alert: func(title, msg string) error {
		mu.Lock()
		alerts = append(alerts, title)
		mu.Unlock()
		return nil
	}}}
	k := newKey(t)
	good := sshsig.Line(k.PublicKey()) + " boxadmin\n"
	write := func(body string, mode os.FileMode) {
		os.Remove(f)
		os.WriteFile(f, []byte(body), mode)
		os.Chmod(f, mode)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPub, _ := ssh.NewPublicKey(&ec.PublicKey)
	for what, setup := range map[string]func(){
		"no file":                  func() { os.Remove(f) },
		"group-writable":           func() { write(good, 0o620) },
		"other-writable":           func() { write(good, 0o606) },
		"two lines":                func() { write(good+good, 0o644) },
		"no newline":               func() { write(strings.TrimSuffix(good, "\n"), 0o644) },
		"no comment":               func() { write(sshsig.Line(k.PublicKey())+"\n", 0o644) },
		"no approver name":         func() { write(sshsig.Line(k.PublicKey())+" Box Admin\n", 0o644) },
		"an ECDSA key":             func() { write(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecPub)))+" boxadmin\n", 0o644) },
		"a 513-byte key":           func() { write(skLine(513)+" boxadmin\n", 0o644) },
		"a symlink to a good file": func() { os.Remove(f); os.WriteFile(f+".real", []byte(good), 0o644); os.Symlink(f+".real", f) },
		"another owner":            func() { write(good, 0o644); approverUID = os.Getuid() + 1 },
	} {
		setup()
		have, err := s.importApprover()
		approverUID = os.Getuid()
		var n int
		if s.db.QueryRow(`SELECT count(*) FROM approvers`).Scan(&n); have || err == nil || n != 0 {
			t.Errorf("%s: imported %v, %v, %d rows", what, have, err, n)
		}
	}
	write(good, 0o644)
	s.audit = func(map[string]any) error { return errors.New("auditd is down") }
	if have, err := s.importApprover(); have || err == nil || !strings.Contains(err.Error(), "INTENT was not ACKed") {
		t.Errorf("auditd down: %v, %v", have, err)
	}
	s.audit = g.s.audit
	os.Remove(f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.importLoop(ctx, false); close(done) }()
	if !eventually(func() bool { mu.Lock(); defer mu.Unlock(); return len(alerts) > 0 }) {
		t.Error("no alert at the first retry")
	}
	time.Sleep(150 * time.Millisecond) // a dozen retries more fail
	mu.Lock()
	first := fmt.Sprint(alerts)
	mu.Unlock()
	write(good, 0o644)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry never imported the file")
	}
	var name, line string
	s.db.QueryRow(`SELECT name, ssh_pub FROM approvers`).Scan(&name, &line)
	mu.Lock()
	all := fmt.Sprint(alerts)
	mu.Unlock()
	if first != "[agentbox: no approver]" || all != first || name != "boxadmin" || line != sshsig.Line(k.PublicKey()) {
		t.Errorf("the retry: alerts %s then %s, row %q %q", first, all, name, line)
	}
	if !eventually(func() bool { // each ALERT record goes out on its own goroutine
		ch := g.chain()
		return strings.Count(ch, `"name":"approver.add"`) == 1 && strings.Contains(ch, `"reason":"approver_import"`) && strings.Contains(ch, `"reason":"no_approver"`)
	}) {
		t.Errorf("the chain:\n%s", g.chain())
	}
	if have, err := s.importApprover(); !have || err != nil || strings.Count(g.chain(), `"name":"approver.add"`) != 1 {
		t.Errorf("with a row, nothing to import: %v, %v", have, err)
	}
}

// #24, the upgrade: a rootd.db of the release before has no approvers table and no pending.sig, and its approved rows
// are an admin's, unsigned. OpenDB adds both, STRICT, and before rootd listens each unsigned approved row is denied
// STALE:signer_revoked; a waiting row stays to be signed, and a signed approval stays.
func TestApproverUpgrade(t *testing.T) {
	g := newGitRig(t)
	path := filepath.Join(g.dir, "old.db")
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE approvers`, `ALTER TABLE pending DROP COLUMN sig`, `DROP TRIGGER pending_start`, `DROP TRIGGER pending_move`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UnixMilli()
	for i, r := range [][2]string{{"approved", "boxadmin:admin"}, {"pending", ""}, {"approved", "alice:ssh"}, {"approved", ""}} {
		if _, err := db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, signer, match_key, expires_at, approved_at, created_at, plaintext)
			VALUES(?, '', '', '{"name":"approver.add"}', '{}', ?, ?, ?, nullif(?, ''), '', ?, ?, ?, '{"body":"agent text"}')`,
			fmt.Sprint("row", i), strings.Repeat(fmt.Sprint(i), 64), fmt.Sprint("n", i), r[0], r[1], now+60_000, now, now); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = OpenDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var strict, sig int
	db.QueryRow(`SELECT strict FROM pragma_table_list WHERE name='approvers'`).Scan(&strict)
	db.QueryRow(`SELECT count(*) FROM pragma_table_info('pending') WHERE name='sig'`).Scan(&sig)
	if strict != 1 || sig != 1 {
		t.Fatalf("the upgraded store: approvers STRICT %d, pending.sig %d", strict, sig)
	}
	s := &server{db: db}
	if err := s.denyUnsigned(); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"row0": "denied STALE:signer_revoked true", "row1": "pending  false", "row2": "approved  false",
		"row3": "denied STALE:signer_revoked true"} {
		var st string
		var reason, plain sql.NullString
		db.QueryRow(`SELECT state, reason, plaintext FROM pending WHERE id=?`, id).Scan(&st, &reason, &plain)
		if got := fmt.Sprint(st, " ", reason.String, " ", !plain.Valid); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
}
